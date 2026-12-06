# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7023: a remote poll's move into ``processed_subdir`` or ``error_subdir`` never replaces.

The move went to ``posixpath.join(dest_dir, name)`` whatever was there. RFC 959 leaves ``RNTO`` onto
an existing name undefined, so a server that refuses it (IIS answers 550) left a recurring name, such
as a daily ``ADT.hl7``, in the poll directory, and the poll handed it off again every second poll for
good. A server that replaces it, and SFTP's ``posix_rename``, silently dropped the copy archived
before. Each move now takes the plain name only while it is free, and otherwise a name with a random
suffix, and never replaces an entry.

The real FTP and SFTP clients run here, each over an in-memory share standing in for the server's
session, so the source's own calls reach the client code that decides.
"""

from __future__ import annotations

import ftplib
import io
import posixpath
import re
import stat
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.transports.remotefile import (
    PUBLISH_NAME_ATTEMPTS,
    _archive_names,
    _FtpClient,
    _RemoteError,
    _SftpClient,
)
from tests.test_remotefile_transport import _FakeClient, _RecordingHandler, _src

_V1 = b"MSH|^~\\&|A|B|||||ADT^A01|1"
_V2 = b"MSH|^~\\&|A|B|||||ADT^A01|2"
_BAD = b"this is not an HL7 message"


class _FtpShare:
    """An ``ftplib.FTP`` session over an in-memory tree. ``replaces`` picks what ``RNTO`` onto an
    existing name does, which RFC 959 leaves to the server."""

    def __init__(self, files: dict[str, bytes], *, replaces: bool) -> None:
        self.files = dict(files)
        self.dirs = {"/in"}
        self.replaces = replaces

    def sendcmd(self, command: str) -> str:
        src = command.removeprefix("RNFR ")
        if src not in self.files:
            raise ftplib.error_perm("550 no such file")
        self.renaming = src
        return "350 ready for RNTO"

    def voidcmd(self, command: str) -> str:
        if command.startswith("RNTO "):
            self.rename(self.renaming, command.removeprefix("RNTO "))
        return "200 OK"

    def size(self, path: str) -> int:
        if path not in self.files:
            raise ftplib.error_perm("550 not found")
        return len(self.files[path])

    def mlsd(self, path: str = "", facts: Any = None) -> Iterator[tuple[str, dict[str, str]]]:
        for name, body in list(self.files.items()):
            if posixpath.dirname(name) == path:
                yield posixpath.basename(name), {"type": "file", "size": str(len(body))}
        for directory in list(self.dirs):
            if posixpath.dirname(directory) == path:
                yield posixpath.basename(directory), {"type": "dir"}

    def retrbinary(self, command: str, callback: Any, blocksize: int = 8192) -> None:
        callback(self.files[command.removeprefix("RETR ")])

    def rename(self, src: str, dst: str) -> None:
        if src not in self.files:
            raise ftplib.error_perm("550 no such file")
        if dst in self.files and not self.replaces:
            raise ftplib.error_perm("550 Cannot create a file when that file already exists")
        self.files[dst] = self.files.pop(src)

    def delete(self, path: str) -> None:
        del self.files[path]

    def mkd(self, path: str) -> str:
        if path in self.dirs:
            raise ftplib.error_perm("550 exists")
        self.dirs.add(path)
        return path

    def quit(self) -> str:
        return "221 bye"


class _SftpShare:
    """A paramiko ``SFTPClient`` over an in-memory tree: plain ``rename`` refuses an existing name,
    as the SFTP version 3 draft says, and ``posix_rename`` replaces it."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = dict(files)
        self.dirs = {"/in"}

    def listdir_attr(self, path: str) -> list[Any]:
        return [
            SimpleNamespace(
                filename=posixpath.basename(name),
                st_mode=stat.S_IFREG | 0o644,
                st_size=len(body),
                st_mtime=1,
            )
            for name, body in self.files.items()
            if posixpath.dirname(name) == path
        ]

    def stat(self, path: str) -> Any:
        if path in self.dirs:
            return SimpleNamespace(st_size=0)
        if path not in self.files:
            raise FileNotFoundError(2, "synthetic")
        return SimpleNamespace(st_size=len(self.files[path]))

    lstat = stat

    def open(self, path: str, mode: str) -> Any:
        share = self

        class _Handle(io.BytesIO):
            def stat(self) -> Any:
                return share.stat(path)

        return _Handle(self.files[path])

    def rename(self, src: str, dst: str) -> None:
        if dst in self.files or dst in self.dirs:
            raise OSError("Failure")
        self.files[dst] = self.files.pop(src)

    def posix_rename(self, src: str, dst: str) -> None:
        self.files[dst] = self.files.pop(src)

    def remove(self, path: str) -> None:
        del self.files[path]

    def mkdir(self, path: str) -> None:
        self.dirs.add(path)


def _ftp_client(monkeypatch: pytest.MonkeyPatch, share: _FtpShare) -> _FtpClient:
    """The real client, with its real ``_op`` and its error mapping, over ``share``."""
    monkeypatch.setattr(_FtpClient, "_connect", lambda self: share)
    return _FtpClient({"host": "ftp.example.com"}, tls=False)


def _sftp_client(monkeypatch: pytest.MonkeyPatch, share: _SftpShare) -> _SftpClient:
    """The real client over ``share``. Its session needs a live transport, so ``_op`` is stood in
    for, with the one mapping that matters here: an ``OSError`` that escapes is transient."""

    def op(self: Any, fn: Any, **_: Any) -> Any:
        try:
            return fn(share)
        except _RemoteError:
            raise
        except OSError as exc:
            fault = type(exc).__name__
        raise _RemoteError(f"SFTP operation failed: {fault}", permanent=False)

    monkeypatch.setattr(_SftpClient, "_op", op)
    return _SftpClient({"host": "sftp.example.com"})


def _ftp_poller(monkeypatch: pytest.MonkeyPatch, share: _FtpShare) -> Any:
    return _poller(monkeypatch, _ftp_client(monkeypatch, share))


def _sftp_poller(monkeypatch: pytest.MonkeyPatch, share: _SftpShare) -> Any:
    return _poller(monkeypatch, _sftp_client(monkeypatch, share))


def _poller(monkeypatch: pytest.MonkeyPatch, client: Any) -> Any:
    src = _src(monkeypatch, client)  # installs this real client in place of the fake
    src._handler = _RecordingHandler()
    return src


def _archived(files: dict[str, bytes], directory: str) -> list[bytes]:
    return sorted(body for name, body in files.items() if posixpath.dirname(name) == directory)


async def _drop_twice(src: Any, files: dict[str, bytes], polls: int = 6) -> None:
    files["/in/ADT.hl7"] = _V1
    for _ in range(polls):
        await src._poll_once()
    files["/in/ADT.hl7"] = _V2  # the next day's file, under the same name
    for _ in range(polls):
        await src._poll_once()


async def test_ftp_that_refuses_rnto_onto_a_name_hands_a_recurring_file_off_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    share = _FtpShare({}, replaces=False)
    src = _ftp_poller(monkeypatch, share)
    await _drop_twice(src, share.files)
    assert src._handler.bodies == [_V1, _V2], "each version is handed off exactly once"
    assert "/in/ADT.hl7" not in share.files
    assert _archived(share.files, "/in/.processed") == [_V1, _V2]


async def test_ftp_that_replaces_on_rnto_keeps_the_copy_archived_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    share = _FtpShare({}, replaces=True)
    src = _ftp_poller(monkeypatch, share)
    await _drop_twice(src, share.files)
    assert src._handler.bodies == [_V1, _V2]
    assert _archived(share.files, "/in/.processed") == [_V1, _V2], "nothing archived is replaced"


async def test_sftp_keeps_the_copy_archived_before(monkeypatch: pytest.MonkeyPatch) -> None:
    share = _SftpShare({})
    src = _sftp_poller(monkeypatch, share)
    await _drop_twice(src, share.files)
    assert src._handler.bodies == [_V1, _V2]
    assert _archived(share.files, "/in/.processed") == [_V1, _V2], "nothing archived is replaced"


async def test_a_second_reject_of_one_name_keeps_the_first_in_the_error_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeClient(files={"/in/bad.hl7": _BAD})
    src = _src(monkeypatch, client)
    src._handler = _RecordingHandler()
    for _ in range(2):
        await src._poll_once()
    client.files["/in/bad.hl7"] = _BAD + b" again"
    for _ in range(2):
        await src._poll_once()
    assert _archived(client.files, "/in/.error") == [_BAD, _BAD + b" again"]


def test_an_archive_name_keeps_the_extension_and_adds_a_random_suffix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    share = _FtpShare({"/in/a.b.hl7": _V2, "/in/.processed/a.b.hl7": _V1}, replaces=True)
    share.dirs.add("/in/.processed")
    client = _ftp_client(monkeypatch, share)
    assert client.dispose_unless_changed("/in/a.b.hl7", len(_V2), "/in/.processed/a.b.hl7") is None
    [moved] = [name for name, body in share.files.items() if body == _V2]
    assert re.fullmatch(r"/in/\.processed/a-[0-9a-f]{12}\.b\.hl7", moved)


@pytest.mark.parametrize("protocol", ["ftp", "sftp"])
def test_a_move_with_every_name_taken_refuses_and_leaves_the_file(
    monkeypatch: pytest.MonkeyPatch, protocol: str
) -> None:
    """A name with a random suffix is taken only by a share that answers every name as present."""
    share: Any
    client: Any
    if protocol == "ftp":
        share = _FtpShare({"/in/a.hl7": _V1}, replaces=True)
        client = _ftp_client(monkeypatch, share)
        # The size check before the move reads the file's own size; every other name is present.
        monkeypatch.setattr(share, "size", lambda path: len(_V1) if path == "/in/a.hl7" else 1)
    else:
        share = _SftpShare({"/in/a.hl7": _V1})
        client = _sftp_client(monkeypatch, share)
        monkeypatch.setattr(share, "lstat", lambda path: SimpleNamespace(st_size=1))
    with pytest.raises(_RemoteError) as caught:
        client.dispose_unless_changed("/in/a.hl7", len(_V1), "/in/.processed/a.hl7")
    assert caught.value.permanent is False
    assert str(PUBLISH_NAME_ATTEMPTS) in str(caught.value)
    assert share.files == {"/in/a.hl7": _V1}


async def test_an_ftp_quarantine_needs_no_right_to_list_the_error_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An archive nothing prunes is never listed to check one name, so an account that may rename
    into ``.error`` but not list it still quarantines a reject."""
    share = _FtpShare({"/in/bad.hl7": _BAD}, replaces=False)
    share.dirs.add("/in/.error")
    real = share.mlsd

    def refusing(path: str = "", facts: Any = None) -> Iterator[tuple[str, dict[str, str]]]:
        if path == "/in/.error":
            raise ftplib.error_perm("550 permission denied")
        return real(path, facts)

    monkeypatch.setattr(share, "mlsd", refusing)
    src = _ftp_poller(monkeypatch, share)
    for _ in range(2):
        await src._poll_once()
    assert share.files == {"/in/.error/bad.hl7": _BAD}
    assert src._stuck == {}


def test_an_ftp_rnto_refused_with_a_4xx_moves_on_to_the_next_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A server that refuses ``SIZE`` and answers ``RNTO`` onto an existing name with a 4xx."""
    share = _FtpShare({"/in/a.hl7": _V2, "/in/.processed/a.hl7": _V1}, replaces=False)
    share.dirs.add("/in/.processed")
    plain = share.rename

    def temp_refusal(src: str, dst: str) -> None:
        if dst in share.files:
            raise ftplib.error_temp("450 file exists")
        plain(src, dst)

    def no_size(path: str) -> int:
        raise ftplib.error_perm("502 SIZE not implemented")

    monkeypatch.setattr(share, "rename", temp_refusal)
    monkeypatch.setattr(share, "size", no_size)
    client = _ftp_client(monkeypatch, share)
    assert client.dispose_unless_changed("/in/a.hl7", len(_V2), "/in/.processed/a.hl7") is None
    assert _archived(share.files, "/in/.processed") == [_V1, _V2]


@pytest.mark.parametrize(
    "name",
    ["é" * 125 + ".hl7", "a." + "b" * 248 + ".hl7"],  # a long stem; a long first-dot tail
)
def test_a_long_name_keeps_its_suffixed_archive_names_within_255_bytes(name: str) -> None:
    names = list(_archive_names(f"/in/.processed/{name}"))
    assert names[0] == f"/in/.processed/{name}", "the plain name is tried as it is"
    assert len(names) == PUBLISH_NAME_ATTEMPTS
    for candidate in names[1:]:
        leaf = posixpath.basename(candidate)
        assert len(leaf.encode()) <= 255
        assert leaf.endswith(".hl7")


def test_an_sftp_archive_move_needs_no_hard_link(monkeypatch: pytest.MonkeyPatch) -> None:
    """OpenSSH serves the plain ``RENAME`` as ``link`` then ``unlink``, which Linux
    ``fs.protected_hardlinks`` refuses for a partner's file; the archive move must not use it."""
    share = _SftpShare({"/in/a.hl7": _V2, "/in/.processed/a.hl7": _V1})

    def hard_link_refused(src: str, dst: str) -> None:
        raise PermissionError(1, "synthetic protected_hardlinks refusal")

    monkeypatch.setattr(share, "rename", hard_link_refused)
    client = _sftp_client(monkeypatch, share)
    assert client.dispose_unless_changed("/in/a.hl7", len(_V2), "/in/.processed/a.hl7") is None
    assert _archived(share.files, "/in/.processed") == [_V1, _V2]


def test_ftp_moves_on_when_rnto_onto_the_files_own_name_is_refused_and_listing_is_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A server that refuses ``SIZE``, refuses ``RNTO`` onto an existing name, and refuses a listing
    of the archive: the move needs no listing to go on to a suffixed name."""
    share = _FtpShare({"/in/a.hl7": _V2, "/in/.processed/a.hl7": _V1}, replaces=False)
    share.dirs.add("/in/.processed")

    def refused(*args: Any, **kwargs: Any) -> Any:
        raise ftplib.error_perm("550 refused")

    monkeypatch.setattr(share, "size", refused)
    monkeypatch.setattr(share, "mlsd", refused)
    client = _ftp_client(monkeypatch, share)
    assert client.dispose_unless_changed("/in/a.hl7", len(_V2), "/in/.processed/a.hl7") is None
    assert _archived(share.files, "/in/.processed") == [_V1, _V2]
