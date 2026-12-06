# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A file a partner is still writing in place must not pass as a complete message (BACKLOG #116).

A drop written in place, rather than to a temp name and then renamed, can be read while it is still
growing. Before #116 the File and REMOTEFILE sources took no stat between the read and the move. So the
engine emitted the prefix as if it were the whole message, then archived the full file with its unread
tail, and logged nothing. These tests pin both halves of the fix:

- a file that changes while it is read is not emitted on that poll; and
- a file that changes after it was read is not moved or deleted, so the next poll reads it whole.

In the second case the message already handed off cannot be recalled: the handler returns an ACK
string, not a handle on the stored row. The WARNING is what makes that visible. All HL7 is synthetic.
"""

from __future__ import annotations

import ftplib  # nosec B402 - a stub's error type only; nothing here opens a connection
import logging
import os
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _phi_log_capture import (
    IDENTIFIER_SHAPE,
    IDENTIFIER_SHAPED_NAMES,
    FilteredCapture,
    filtered_sink,
    strip_safe_labels,
)

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.transports import file as file_mod
from messagefoundry.transports import remotefile
from messagefoundry.transports.file import FileSource
from messagefoundry.transports.remotefile import _FtpClient, _SftpClient
from tests.test_remotefile_transport import _FakeClient, _src
from tests.test_remotefile_transport import _settle as _settle_remote

_FILE_LOGGER = "messagefoundry.transports.file"
_REMOTE_LOGGER = "messagefoundry.transports.remotefile"

#: A synthetic ORU cut off mid-OBX-5, as a partner writing in place leaves it between two writes.
_HEAD = (
    rb"MSH|^~\&|LAB|FAC|EHR|FAC|20260918||ORU^R01|CTRL1|P|2.5" + b"\rPID|1||SYN01\rOBX|1|NM|GLU||"
)
_TAIL = b"98|mg/dL\rOBX|2|NM|K||4.1|mmol/L\r"
_WHOLE = _HEAD + _TAIL

#: The client-level tests only need a path; the source-level ones take a name from
#: IDENTIFIER_SHAPED_NAMES, because the new WARNINGs must name a file by its safe label only (#1748).
_PATH = "/in/a.hl7"
_names = pytest.mark.parametrize("name", IDENTIFIER_SHAPED_NAMES)


def _assert_no_name(
    sink: FilteredCapture, caplog: pytest.LogCaptureFixture, name: str, *, strip: str = ""
) -> None:
    """The WARNINGs must name ``name`` by its safe label only, checked on two instruments.

    ``sink`` is what a shipped log would write, after the production redaction filters. ``caplog``
    sees each record before any handler filter runs, so it pins the call site itself: a filter that
    later learned to scrub file names could not hide a WARNING that logged the raw one.

    ``strip`` removes the operator's own directory path, which a WARNING may carry and which a
    pytest temp path (``pytest-21248``) can make look identifier-shaped. The last check is the
    control: an instrument that caught nothing would pass the first two by default."""
    for instrument, text in (("sink", sink.text), ("caplog", caplog.text)):
        assert name not in text, f"{instrument}: the raw file name was logged"
        assert IDENTIFIER_SHAPE.search(strip_safe_labels(text.replace(strip, ""))) is None
        assert "[name:" in text, f"{instrument}: no WARNING naming the file reached it"


class _Recorder:
    """A pipeline handler that records each hand-off and can run a partner's write on the first one."""

    def __init__(self, on_first: Callable[[], None] | None = None) -> None:
        self.got: list[bytes] = []
        self._on_first = on_first

    async def __call__(self, raw: bytes) -> str | None:
        self.got.append(raw)
        if len(self.got) == 1 and self._on_first is not None:
            self._on_first()
        return None


# === local File source ============================================================================


def _local(inbox: Path, **over: object) -> FileSource:
    settings: dict[str, object] = {"directory": str(inbox), "pattern": "*.hl7"}
    settings.update(over)
    src = FileSource(Source(type=ConnectorType.FILE, settings=settings))
    src._prepare_subdirs()
    return src


async def _settle(src: FileSource) -> None:
    """Take the settle poll (BACKLOG #1811): the first sighting of a file only records its stat, so the
    scan after this one is the one that reads it. These tests are about #116, which is the read."""
    await src._scan_once()


def _append_tail(path: Path) -> None:
    with path.open("ab") as fh:
        fh.write(_TAIL)


@_names
@pytest.mark.parametrize("after_read", ["move", "delete"])
async def test_a_file_that_grows_after_the_read_is_neither_archived_nor_deleted(
    tmp_path: Path, after_read: str, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The probe's case: the partner finishes writing while the message is in flight."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / name
    drop.write_bytes(_HEAD)
    src = _local(inbox, after_read=after_read)
    handler = _Recorder(on_first=lambda: _append_tail(drop))
    src._handler = handler
    await _settle(src)
    with filtered_sink(_FILE_LOGGER) as sink:
        await src._scan_once()
    assert handler.got == [_HEAD]  # handed off before the change; the source cannot recall it
    assert drop.exists(), "the file was archived or deleted with its unread tail"
    assert drop.read_bytes() == _WHOLE
    assert list((inbox / ".processed").iterdir()) == []
    assert "changed after it was read" in sink.text
    _assert_no_name(sink, caplog, name, strip=str(inbox))
    # The grown file settles again (#1811), then is read whole and only then disposed of.
    await _settle(src)
    await src._scan_once()
    assert handler.got == [_HEAD, _WHOLE]
    assert not drop.exists()


@_names
async def test_a_file_that_grows_during_the_read_is_not_emitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / name
    drop.write_bytes(_HEAD)
    real_read = file_mod._read_confined

    def read_then_partner_writes(path: Path, *rest: Any) -> tuple[bytes, tuple[int, int]]:
        data = real_read(path, *rest)
        if path.name == name:
            _append_tail(path)  # the partner's next write lands as the read finishes
        return data

    monkeypatch.setattr(file_mod, "_read_confined", read_then_partner_writes)
    src = _local(inbox)
    handler = _Recorder()
    src._handler = handler
    await _settle(src)
    with filtered_sink(_FILE_LOGGER) as sink:
        await src._scan_once()
    monkeypatch.undo()
    assert handler.got == [], "a file read mid-write was emitted as a complete message"
    assert drop.read_bytes() == _WHOLE  # left in place for the next poll
    assert "changed while it was read" in sink.text
    _assert_no_name(sink, caplog, name, strip=str(inbox))
    # The skip recorded the post-read stat, so the next poll finds it settled and reads it whole.
    await src._scan_once()
    assert handler.got == [_WHOLE]


async def test_a_same_length_rewrite_during_the_read_is_caught_by_the_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Size alone cannot see a rewrite that keeps the length; the modification time still moves."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "a.hl7"
    drop.write_bytes(_WHOLE)
    real_read = file_mod._read_confined

    def read_then_partner_rewrites(path: Path, *rest: Any) -> tuple[bytes, tuple[int, int]]:
        data = real_read(path, *rest)
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
        return data

    monkeypatch.setattr(file_mod, "_read_confined", read_then_partner_rewrites)
    src = _local(inbox)
    handler = _Recorder()
    src._handler = handler
    await _settle(src)
    # The settle poll reads nothing, so it proves nothing; the next scan is the one under test.
    assert handler.got == [] and drop.exists()
    with filtered_sink(_FILE_LOGGER) as sink:
        await src._scan_once()
    assert handler.got == []
    assert drop.exists()
    assert "changed while it was read" in sink.text  # the mtime arm fired, not the settle gate


@pytest.mark.parametrize("after_read", ["move", "delete", "leave"])
async def test_a_stable_file_is_processed_exactly_as_before(
    tmp_path: Path, after_read: str
) -> None:
    """The control: a file nobody is writing flows through once, with no new WARNING."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "a.hl7"
    drop.write_bytes(_WHOLE)
    src = _local(inbox, after_read=after_read)
    handler = _Recorder()
    src._handler = handler
    with filtered_sink(_FILE_LOGGER) as sink:
        await _settle(src)
        await src._scan_once()
        await src._scan_once()  # a later poll must not re-emit it, in any mode
    assert handler.got == [_WHOLE]
    assert "changed" not in sink.text
    archived = inbox / ".processed" / "a.hl7"
    if after_read == "move":
        assert archived.read_bytes() == _WHOLE and not drop.exists()
    elif after_read == "delete":
        assert not drop.exists() and not archived.exists()
    else:
        assert drop.read_bytes() == _WHOLE and not archived.exists()


async def test_leave_mode_warns_and_reingests_a_file_that_grew_after_the_read(
    tmp_path: Path,
) -> None:
    """``leave`` never lost the tail: its dedup key folds size and mtime, so the grown file gets a new
    key. What it lacked was any sign that the first message was partial."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "a.hl7"
    drop.write_bytes(_HEAD)
    src = _local(inbox, after_read="leave")
    handler = _Recorder(on_first=lambda: _append_tail(drop))
    src._handler = handler
    await _settle(src)
    with filtered_sink(_FILE_LOGGER) as sink:
        await src._scan_once()
    assert "changed after it was read" in sink.text
    await _settle(src)  # the grown file has a new dedup key and settles again (#1811)
    await src._scan_once()
    await src._scan_once()  # the settled file is ingested once, then deduplicated
    assert handler.got == [_HEAD, _WHOLE]
    assert drop.read_bytes() == _WHOLE


# === the settle gate across polls (BACKLOG #1811) =================================================
# #116 above compares a stat taken before and after ONE read. A partner that writes, pauses, and writes
# again leaves the file still for the whole read, so #116 alone passes the first part as complete.


@pytest.mark.parametrize("after_read", ["move", "delete", "leave"])
async def test_a_file_that_grows_between_polls_is_never_emitted_until_two_polls_agree(
    tmp_path: Path, after_read: str
) -> None:
    """The writer pauses between writes, across three polls, and no part of the file is emitted.

    Red mutation: make ``_settled`` return True. The first poll then emits ``_HEAD`` and the second a
    longer prefix, which is the row's "N corrupt messages followed by a complete one"."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "a.hl7"
    drop.write_bytes(_HEAD)
    src = _local(inbox, after_read=after_read)
    handler = _Recorder()
    src._handler = handler
    await src._scan_once()  # first sighting of the head
    with drop.open("ab") as fh:
        fh.write(_TAIL[:5])  # the partner's second write, between polls
    await src._scan_once()  # the size moved, so it must settle again
    _append_tail_rest(drop)
    await src._scan_once()  # and again
    assert handler.got == [], "a file still being written between polls was emitted"
    assert drop.read_bytes() == _WHOLE
    await src._scan_once()  # two polls now agree
    assert handler.got == [_WHOLE]
    await src._scan_once()
    assert handler.got == [_WHOLE]  # once, in every mode


def _append_tail_rest(path: Path) -> None:
    with path.open("ab") as fh:
        fh.write(_TAIL[5:])


async def test_a_same_length_rewrite_between_polls_waits_on_the_mtime(tmp_path: Path) -> None:
    """The settle key carries the mtime, so a rewrite that keeps the length still has to settle."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "a.hl7"
    drop.write_bytes(_WHOLE)
    src = _local(inbox)
    handler = _Recorder()
    src._handler = handler
    await src._scan_once()
    st = drop.stat()
    os.utime(drop, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    await src._scan_once()
    assert handler.got == []
    await src._scan_once()
    assert handler.got == [_WHOLE]


async def test_the_settle_memory_forgets_a_file_after_it_is_missing_for_several_scans(
    tmp_path: Path,
) -> None:
    """The poll-to-poll map forgets a file once ``SETTLE_MISS_LIMIT`` scans in a row have not listed
    it, so it is bounded by the directory rather than by every name it ever held.

    Red mutation: delete the ``_prune_settle`` call. The removed file's entry is never forgotten."""
    from messagefoundry.transports.file import SETTLE_MISS_LIMIT

    inbox = tmp_path / "in"
    inbox.mkdir()
    for n in range(3):
        (inbox / f"m{n}.hl7").write_bytes(_WHOLE)
    src = _local(inbox)
    src._handler = _Recorder()
    await src._scan_once()
    assert sorted(Path(k).name for k in src._settle_seen) == ["m0.hl7", "m1.hl7", "m2.hl7"]
    (inbox / "m1.hl7").unlink()  # renamed away or taken by someone else before it settled
    for _ in range(SETTLE_MISS_LIMIT - 1):
        await src._scan_once()
        assert "m1.hl7" in [Path(k).name for k in src._settle_seen]  # one miss is not enough
    await src._scan_once()
    assert src._settle_seen == {}  # m1 forgotten; m0 and m2 were admitted and left on their own


async def test_a_failed_listing_does_not_restart_the_wait(tmp_path: Path) -> None:
    """A listing that fails returns no candidates rather than raising (a missing directory globs to
    nothing). Forgetting on that would wipe every sighting, and a share whose listing failed every
    other poll would never let a file settle.

    Red mutation: set ``SETTLE_MISS_LIMIT`` to 1. The sighting is gone after the outage and the next
    poll re-records the file instead of admitting it."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    (inbox / "a.hl7").write_bytes(_WHOLE)
    src = _local(inbox)
    handler = _Recorder()
    src._handler = handler
    await src._scan_once()
    away = tmp_path / "away"
    inbox.rename(away)  # the share drops out for one poll
    await src._scan_once()
    away.rename(inbox)
    assert [Path(k).name for k in src._settle_seen] == ["a.hl7"]
    await src._scan_once()
    assert handler.got == [_WHOLE]


async def test_a_left_file_already_ingested_never_enters_the_settle_memory(tmp_path: Path) -> None:
    """Under ``leave`` the dedup check runs before the settle gate, so an ingested file that stays on
    the share does not cycle through the map on every poll and crowd out new files at the cap.

    Red mutation: move the ``_settled`` check above the leave-mode dedup. The ingested file is recorded
    again on the next poll and the map is not empty."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    (inbox / "a.hl7").write_bytes(_WHOLE)
    src = _local(inbox, after_read="leave")
    handler = _Recorder()
    src._handler = handler
    await src._scan_once()
    await src._scan_once()
    assert handler.got == [_WHOLE]
    await src._scan_once()
    assert src._settle_seen == {}
    assert handler.got == [_WHOLE]


async def test_the_settle_memory_cap_makes_new_files_wait_rather_than_evicting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """At the cap a new file is not recorded, and every file still settles in turn.

    Red mutation: evict the oldest entry to make room instead. With a cap of one and two files, each
    first sighting pushes the other out, neither ever settles, and nothing is emitted on any poll."""
    from messagefoundry.transports import file as file_mod

    monkeypatch.setattr(file_mod, "SETTLE_SEEN_MAX", 1)
    inbox = tmp_path / "in"
    inbox.mkdir()
    (inbox / "a.hl7").write_bytes(_WHOLE)
    (inbox / "b.hl7").write_bytes(_WHOLE)
    src = _local(inbox)
    handler = _Recorder()
    src._handler = handler
    with caplog.at_level(logging.DEBUG, logger=_FILE_LOGGER):
        await src._scan_once()
    assert [Path(k).name for k in src._settle_seen] == ["a.hl7"]  # b waits for room
    assert "settle memory is full" in caplog.text  # and the log does not promise the next poll
    await src._scan_once()  # a is admitted, which makes room for b's first sighting
    assert handler.got == [_WHOLE]
    await src._scan_once()
    assert handler.got == [_WHOLE, _WHOLE]
    assert src._settle_seen == {}


# === REMOTEFILE source ============================================================================
# The in-memory client is the shared _FakeClient, so a retrieve runs through the shipped bounded sink.


@_names
@pytest.mark.parametrize("after_read", ["move", "delete"])
async def test_a_remote_file_that_grows_after_the_read_is_neither_archived_nor_deleted(
    monkeypatch: pytest.MonkeyPatch,
    after_read: str,
    name: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    path = f"/in/{name}"
    client = _FakeClient(files={path: _HEAD})
    src = _src(monkeypatch, client, after_read=after_read)

    def partner_finishes() -> None:
        client.files[path] += _TAIL

    handler = _Recorder(on_first=partner_finishes)
    src._handler = handler
    await _settle_remote(src)
    with filtered_sink(_REMOTE_LOGGER) as sink:
        await src._poll_once()
    assert handler.got == [_HEAD]
    assert path in client.files, "the file was archived or deleted with its unread tail"
    assert client.files[path] == _WHOLE
    assert not any(p.startswith("/in/.processed/") for p in client.files)
    assert "changed after it was read" in sink.text
    _assert_no_name(sink, caplog, name)
    # The admitted file left the settle map, so its new size settles again first (#2071).
    await _settle_remote(src)
    assert handler.got == [_HEAD]
    await src._poll_once()
    assert handler.got == [_HEAD, _WHOLE]
    assert path not in client.files


@_names
async def test_a_remote_file_that_changed_during_the_retrieve_is_not_emitted(
    monkeypatch: pytest.MonkeyPatch, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The source's arm for the client's refusal. The clients' own detection is pinned below."""

    class _GrowingClient(_FakeClient):
        def retrieve(self, path: str, *, max_bytes: int | None = None) -> bytes:
            body = super().retrieve(path, max_bytes=max_bytes)
            if [op for op, _ in self.ops].count("retrieve") == 1:
                self.files[path] = body + _TAIL  # the partner writes as the transfer ends
                raise remotefile._RemoteChanged(
                    before=len(body), read=len(body), after=len(self.files[path])
                )
            return body

    path = f"/in/{name}"
    client = _GrowingClient(files={path: _HEAD})
    src = _src(monkeypatch, client)
    handler = _Recorder()
    src._handler = handler
    await _settle_remote(src)
    with filtered_sink(_REMOTE_LOGGER) as sink:
        await src._poll_once()
    assert handler.got == []
    assert client.files[path] == _WHOLE  # left in place, not quarantined
    assert "changed while it was retrieved" in sink.text
    _assert_no_name(sink, caplog, name)
    # No second settle poll: the refusal re-recorded the file at its size after the read (#2071).
    await src._poll_once()
    assert handler.got == [_WHOLE]
    assert client.files[f"/in/.processed/{name}"] == _WHOLE


async def test_a_stable_remote_file_is_processed_exactly_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeClient(files={_PATH: _WHOLE})
    src = _src(monkeypatch, client)
    handler = _Recorder()
    src._handler = handler
    await _settle_remote(src)
    with filtered_sink(_REMOTE_LOGGER) as sink:
        await src._poll_once()
    assert handler.got == [_WHOLE]
    assert client.files == {"/in/.processed/a.hl7": _WHOLE}
    assert "changed" not in sink.text


# --- the clients' own size reads -------------------------------------------------------------------


class _SftpFile:
    """A paramiko ``SFTPFile`` stand-in whose ``stat()`` reports ``sizes`` in turn."""

    def __init__(self, body: bytes, sizes: list[int]) -> None:
        self._body = body
        self._pos = 0
        self._sizes = sizes

    def stat(self) -> SimpleNamespace:
        size = self._sizes.pop(0) if len(self._sizes) > 1 else self._sizes[0]
        return SimpleNamespace(st_size=size)

    def read(self, n: int) -> bytes:
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self) -> _SftpFile:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _Sftp:
    """A paramiko ``SFTPClient`` stand-in: one open file, a path ``stat``, and the two dispositions."""

    def __init__(self, fh: _SftpFile | None = None, *, size: int = 0) -> None:
        self._fh = fh
        self._size = size
        self.calls: list[str] = []

    def open(self, path: str, mode: str) -> _SftpFile:
        assert self._fh is not None
        return self._fh

    def stat(self, path: str) -> SimpleNamespace:
        return SimpleNamespace(st_size=self._size)

    def lstat(self, path: str) -> SimpleNamespace:
        raise FileNotFoundError(2, "synthetic")  # the archive name is free (BACKLOG #7023)

    def posix_rename(self, src: str, dst: str) -> None:
        self.calls.append("rename")

    def remove(self, path: str) -> None:
        self.calls.append("remove")


class _Ftp:
    """An ``ftplib.FTP`` stand-in: ``SIZE`` answers from ``sizes`` in turn, or refuses when empty."""

    def __init__(self, body: bytes, sizes: list[int]) -> None:
        self._body = body
        self._sizes = sizes
        self.calls: list[str] = []

    def voidcmd(self, cmd: str) -> str:
        self.calls.append(cmd)
        return "200 OK"

    def size(self, path: str) -> int:
        if not self._sizes:
            raise ftplib.error_perm("502 SIZE not implemented")
        return self._sizes.pop(0) if len(self._sizes) > 1 else self._sizes[0]

    def retrbinary(self, cmd: str, callback: Any, blocksize: int = 8192) -> None:
        callback(self._body)

    def sendcmd(self, cmd: str) -> str:
        # The archive move sends RNFR and RNTO itself (BACKLOG #7023); RNFR is the rename here.
        if cmd.startswith("RNFR "):
            self.calls.append("rename")
        return "350 ready for RNTO"

    def delete(self, path: str) -> None:
        self.calls.append("delete")


def test_sftp_retrieve_refuses_a_file_that_grew_during_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fh = _SftpFile(_HEAD, [len(_HEAD), len(_WHOLE)])
    monkeypatch.setattr(_SftpClient, "_op", lambda self, fn: fn(_Sftp(fh)))
    client = _SftpClient({"host": "sftp.example.com"})
    with pytest.raises(remotefile._RemoteChanged) as caught:
        client.retrieve(_PATH, max_bytes=1024)
    assert (caught.value.before, caught.value.read, caught.value.after) == (
        len(_HEAD),
        len(_HEAD),
        len(_WHOLE),
    )


def test_ftp_retrieve_refuses_a_file_that_grew_during_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ftp = _Ftp(_HEAD, [len(_HEAD), len(_WHOLE)])
    monkeypatch.setattr(_FtpClient, "_op", lambda self, fn: fn(ftp))
    client = _FtpClient({"host": "ftp.example.com"}, tls=False)
    with pytest.raises(remotefile._RemoteChanged):
        client.retrieve(_PATH, max_bytes=1024)
    assert ftp.calls == ["TYPE I"]  # sent once, before SIZE: common servers refuse it in ASCII mode


def test_ftp_retrieve_without_size_support_still_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server that cannot report a size gives no evidence either way, so it never blocks a feed."""
    ftp = _Ftp(_WHOLE, [])
    monkeypatch.setattr(_FtpClient, "_op", lambda self, fn: fn(ftp))
    client = _FtpClient({"host": "ftp.example.com"}, tls=False)
    assert client.retrieve(_PATH, max_bytes=1024) == _WHOLE


@pytest.mark.parametrize(("dest", "call"), [("/in/.processed/a.hl7", "rename"), (None, "remove")])
def test_sftp_dispose_checks_the_size_first(
    monkeypatch: pytest.MonkeyPatch, dest: str | None, call: str
) -> None:
    sftp = _Sftp(size=len(_WHOLE))
    monkeypatch.setattr(_SftpClient, "_op", lambda self, fn: fn(sftp))
    client = _SftpClient({"host": "sftp.example.com"})
    assert client.dispose_unless_changed(_PATH, len(_HEAD), dest) == len(_WHOLE)
    assert sftp.calls == []  # it grew since the read: left in place
    assert client.dispose_unless_changed(_PATH, len(_WHOLE), dest) is None
    assert sftp.calls == [call]


@pytest.mark.parametrize(("dest", "call"), [("/in/.processed/a.hl7", "rename"), (None, "delete")])
def test_ftp_dispose_checks_the_size_first(
    monkeypatch: pytest.MonkeyPatch, dest: str | None, call: str
) -> None:
    grown = _Ftp(b"", [len(_WHOLE)])
    monkeypatch.setattr(_FtpClient, "_op", lambda self, fn: fn(grown))
    client = _FtpClient({"host": "ftp.example.com"}, tls=False)
    assert client.dispose_unless_changed(_PATH, len(_HEAD), dest) == len(_WHOLE)
    assert call not in grown.calls
    no_size = _Ftp(b"", [])  # SIZE unsupported: dispose as before rather than strand the file
    monkeypatch.setattr(_FtpClient, "_op", lambda self, fn: fn(no_size))
    assert client.dispose_unless_changed(_PATH, len(_HEAD), dest) is None
    assert call in no_size.calls
