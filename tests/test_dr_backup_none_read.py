# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6687: the DR copies and reads refuse a read that breaks the stream contract.

A non-blocking source answers ``None`` when it has nothing ready, and a copy loop that stops on
``if not buf: break``, or ``shutil.copyfileobj``, would read that as the end of the stream. The
reads in ``pipeline/dr_backup.py`` that go through :class:`dr_backup._CheckedReader`, held to the
codec's ``check_read``, include at least these. By way of :func:`dr_backup._read_chunks`: the
no-key build, the plaintext verify, the config-member restore, ``_extract_member``, the plaintext
branch of ``_restore_blocking`` and ``_sha256_file``. Handed to ``shutil.copyfileobj``: the copy
fallback of ``_place_restored_store``. The refusal is raised as an ``OSError``, so each site
reports it the way it reports any ``OSError`` in that copy. ``_looks_encrypted`` and
``_read_manifest_from_tar`` read a fixed-size prefix through the codec's ``read_up_to`` instead.

Each copy site is driven with a ``None`` read and, as the control, with a read that raises an
``OSError``; the store-member and plaintext-archive restores and the placement copy are also
driven with a ``None`` read after the copy has written part of the stream. A spy on
``_CheckedReader.read`` shows the site's own copy was entered, whatever the fault. The sources
are synthetic: a store with one made-up row, a one-table SQLite file of zeros, and a tar of
made-up config bytes."""

from __future__ import annotations

import builtins
import errno
import hashlib
import io
import json
import os
import sqlite3
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import BackupSettings, StoreSettings
from messagefoundry.pipeline import dr_backup as dr
from messagefoundry.pipeline.dr_backup import BackupError, BackupRunner
from messagefoundry.store import MessageStore
from messagefoundry.store.backup_codec import MAGIC, BackupCodecError

_CHUNK: int = dr._COPY_CHUNK_BYTES


class _Scripted:
    """A source that answers each ``read`` from a fixed script, and refuses a read past it."""

    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)
        self.reads = 0

    def read(self, size: int = -1, /) -> Any:
        self.reads += 1
        if not self._script:
            raise AssertionError("read again past an end of stream already returned")
        return self._script.pop(0)


class _Wrapper:
    """Wraps a real binary reader, answering a copy-sized read as the subclass says. ``faults``
    counts the reads the subclass changed."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.faults = 0

    def read(self, size: int = -1, /) -> bytes | None:
        data: bytes | None = self._inner.read(size)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __enter__(self) -> _Wrapper:
        return self

    def __exit__(self, *exc: object) -> None:
        self._inner.close()


class _Stalling(_Wrapper):
    """Each copy-sized read is answered ``None`` once before the real read, the way a non-blocking
    source with no data ready yet answers it."""

    def __init__(self, inner: Any) -> None:
        super().__init__(inner)
        self._owed = True

    def read(self, size: int = -1, /) -> bytes | None:
        if size == _CHUNK and self._owed:
            self._owed = False
            self.faults += 1
            return None
        self._owed = True
        return super().read(size)


class _StallingLate(_Wrapper):
    """A ``None`` read after the first copy-sized read has returned data, so the copy has already
    written part of the stream when the stall comes."""

    def __init__(self, inner: Any) -> None:
        super().__init__(inner)
        self._reads = 0

    def read(self, size: int = -1, /) -> bytes | None:
        if size == _CHUNK:
            self._reads += 1
            if self._reads == 2:
                self.faults += 1
                return None
        return super().read(size)


class _Failing(_Wrapper):
    """The control: each copy-sized read raises an ``OSError``, as a failed read of a file does."""

    def read(self, size: int = -1, /) -> bytes | None:
        if size == _CHUNK:
            self.faults += 1
            raise OSError(errno.EIO, "synthetic read fault")
        return super().read(size)


class _EndsEarly(_Wrapper):
    """An empty read after the first copy-sized read, an end of stream short of the file's size."""

    def read(self, size: int = -1, /) -> bytes | None:
        if size == _CHUNK and self.faults == 0:
            self.faults += 1
            return super().read(size)
        if size == _CHUNK:
            return b""
        return super().read(size)


class _Trickle(_Wrapper):
    """Every read returns at most one byte, a legal short read that is not the end of stream."""

    def read(self, size: int = -1, /) -> bytes | None:
        if size > 1:
            self.faults += 1
        return super().read(min(size, 1) if size > 0 else size)


class _StallsOnce(_Wrapper):
    """The first read of any size is answered ``None``."""

    def read(self, size: int = -1, /) -> bytes | None:
        if self.faults == 0:
            self.faults += 1
            return None
        return super().read(size)


_FAULTS: dict[str, tuple[type[_Wrapper], str]] = {
    "none-read": (_Stalling, "no data ready reading the {what}"),
    "none-read-midway": (_StallingLate, "no data ready reading the {what}"),
    "oserror": (_Failing, "synthetic read fault"),
}


def _wrap_open(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Wrapper], hit: Path | Callable[[Path], bool]
) -> list[_Wrapper]:
    """Wrap each binary read-open made in ``dr_backup`` of the path ``hit``, or of a path ``hit``
    accepts."""
    wrapped: list[_Wrapper] = []
    real_open = builtins.open
    accept = hit.resolve().__eq__ if isinstance(hit, Path) else hit

    def _open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        fh = real_open(file, mode, *args, **kwargs)
        if mode != "rb" or not accept(Path(file).resolve()):
            return fh
        reader = cls(fh)
        wrapped.append(reader)
        return reader

    monkeypatch.setattr(dr, "open", _open, raising=False)
    return wrapped


def _wrap_member(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Wrapper], name: str | None
) -> list[_Wrapper]:
    """Wrap the reader ``tarfile`` hands out for the member ``name``, or for every member."""
    wrapped: list[_Wrapper] = []
    real_extractfile = tarfile.TarFile.extractfile

    def _extractfile(self: tarfile.TarFile, member: Any) -> Any:
        fh = real_extractfile(self, member)
        member_name = member if isinstance(member, str) else member.name
        if fh is None or (name is not None and member_name != name):
            return fh
        reader = cls(fh)
        wrapped.append(reader)
        return reader

    monkeypatch.setattr(tarfile.TarFile, "extractfile", _extractfile)
    return wrapped


@pytest.fixture
def checked_reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """What each ``_CheckedReader.read`` call was reading, recorded before the read, so a fault the
    source raises still shows the site's own copy was entered."""
    seen: list[str] = []
    real_read = dr._CheckedReader.read

    def _read(self: Any, size: int = -1, /) -> bytes:
        seen.append(self._what)
        return real_read(self, size)

    monkeypatch.setattr(dr._CheckedReader, "read", _read)
    return seen


@pytest.fixture
def own_os_temp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A restore stages beside its destination, and may sweep the OS temp dir: make it the test's,
    and return it."""
    ostemp = tmp_path / "ostemp"
    ostemp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(ostemp))
    return ostemp


def _assert_no_staging_left(caught: BaseException, dest: Path, ostemp: Path) -> None:
    """The restore tore its staging down: it names no leftover, and nothing is left beside the
    destination or in the OS temp dir ``ostemp``."""
    assert "Separately" not in str(caught)
    assert not dest.parent.exists() or list(dest.parent.iterdir()) == []
    assert list(ostemp.iterdir()) == []


# --- the shared loop and the reader -----------------------------------------------------------


def test_a_none_read_is_refused_not_read_as_end_of_stream() -> None:
    src = _Scripted([b"ab", None, b"cd", b""])
    chunks = dr._read_chunks(src, "test copy")
    assert next(chunks) == b"ab"
    with pytest.raises(OSError, match="no data ready reading the test copy") as caught:
        next(chunks)
    assert caught.value.errno == errno.EIO
    assert isinstance(caught.value.__cause__, BackupCodecError)
    assert src.reads == 2


def test_an_empty_read_ends_the_stream_and_nothing_reads_past_it() -> None:
    # _Scripted raises on a read past its script, so a loop that kept reading would fail here.
    src = _Scripted([b"ab", b"cd", b""])
    assert list(dr._read_chunks(src, "test copy")) == [b"ab", b"cd"]


def test_the_scripted_source_refuses_a_read_past_its_end() -> None:
    # Positive control for the test above.
    src = _Scripted([b""])
    assert src.read(1) == b""
    with pytest.raises(AssertionError, match="past an end of stream"):
        src.read(1)


def test_the_stalling_wrapper_answers_none_before_each_copy_sized_read() -> None:
    # Positive control: the site tests below rest on this wrapper really answering None.
    src = _Stalling(io.BytesIO(b"xy"))
    assert src.read(_CHUNK) is None
    assert src.read(_CHUNK) == b"xy"
    assert src.read(_CHUNK) is None
    assert src.read(_CHUNK) == b""
    assert src.faults == 2


@pytest.mark.parametrize(
    ("script", "text"),
    [(["not bytes"], "returned str, not bytes"), ([b"x" * 9], "returned 9 bytes for a 8-byte")],
    ids=["str-read", "oversize-read"],
)
def test_the_checked_reader_refuses_a_read_that_is_not_bytes_or_over_the_size(
    script: list[Any], text: str
) -> None:
    """The reader's other per-read checks, which the placement copy also leans on."""
    reader = dr._CheckedReader(_Scripted(script), "staged store")
    with pytest.raises(OSError, match=f"{text}.* staged store") as caught:
        reader.read(8)
    assert caught.value.errno == errno.EIO
    assert isinstance(caught.value.__cause__, BackupCodecError)


@pytest.mark.parametrize("size", ["no-argument", -1, 0, None, 1.5, True])
def test_the_checked_reader_refuses_a_size_that_is_not_a_positive_int_before_reading(
    size: Any,
) -> None:
    """A ``read()``, ``read(-1)`` or ``read(0)``, or a size that is not an ``int``, is refused with
    no read: not answered with one chunk, the whole source, or an empty read that looks like the
    end."""
    src = _Scripted([b"synthetic"])
    reader = dr._CheckedReader(src, "staged store")
    with pytest.raises(ValueError, match="positive int"):
        if size == "no-argument":
            reader.read()
        else:
            reader.read(size)
    assert src.reads == 0


def test_an_error_the_source_raises_is_not_taken_for_a_refusal() -> None:
    """Only the check is translated to ``OSError``: a codec error the source's own ``read`` raises
    reaches the caller as raised."""

    class _Raises:
        def read(self, size: int = -1, /) -> bytes:
            raise BackupCodecError("synthetic error from inside the source")

    with pytest.raises(BackupCodecError, match="inside the source"):
        dr._CheckedReader(_Raises(), "staged store").read(8)


def test_the_capped_copy_refuses_before_writing_past_the_cap() -> None:
    out = io.BytesIO()

    class _OverCap(Exception):
        pass

    with pytest.raises(_OverCap):
        dr._copy_capped(_Scripted([b"abc", b"def", b""]), out, "test copy", 5, _OverCap())
    assert out.getvalue() == b"abc"
    out = io.BytesIO()
    assert dr._copy_capped(_Scripted([b"abc", b"de", b""]), out, "test copy", 5, _OverCap()) == 5
    assert out.getvalue() == b"abcde"


# --- the backup's own copies ------------------------------------------------------------------


async def _store_with_a_row(path: Path) -> MessageStore:
    store = await MessageStore.open(path)
    await store.enqueue_message(
        channel_id="c1",
        raw="MSH|^~\\&|synthetic-body",
        deliveries=[("d1", "OUT|synthetic-delivered")],
        control_id="CID-1",
        message_type="ADT^A01",
        summary="SYNTH001 TEST^PATIENT",
        now=1.0,
    )
    return store


def _plaintext_runner(store: MessageStore, db: Path, dest: Path) -> BackupRunner:
    return BackupRunner(
        store,
        BackupSettings.model_validate(
            {"enabled": True, "destination": str(dest), "allow_unencrypted": True}
        ),
        store_settings=StoreSettings(path=str(db), encryption_key=None),
        config_dir=None,
    )


@pytest.mark.parametrize("fault", ["none-read", "oserror"])
@pytest.mark.parametrize(
    ("site", "what", "kind"),
    [("build", "plaintext tar", "write"), ("verify", "plaintext archive", "verify")],
)
async def test_a_plaintext_backup_reports_a_none_read_as_it_reports_an_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    checked_reads: list[str],
    site: str,
    what: str,
    kind: str,
    fault: str,
) -> None:
    """The no-key build copies the staged tar to the archive, and verify copies the archive back to
    a tar. A refused read at either fails the run at that read, naming the copy, with the failure
    kind any ``OSError`` in that copy gets: ``write`` at the build, and at verify a ``FAIL`` not
    worded as a decrypt, since a no-key copy decrypts nothing."""
    dest = (tmp_path / "backups").resolve()
    cls, text = _FAULTS[fault]

    def hit(path: Path) -> bool:
        return path.name == "archive.tar" if site == "build" else path.is_relative_to(dest)

    wrapped = _wrap_open(monkeypatch, cls, hit)
    db = tmp_path / "msg.db"
    store = await _store_with_a_row(db)
    try:
        with pytest.raises(BackupError, match=text.format(what=what)) as caught:
            await _plaintext_runner(store, db, dest).run_once(now=1.0)
    finally:
        await store.close()
    assert sum(w.faults for w in wrapped) > 0, "no copy-sized read went through the wrapper"
    assert what in checked_reads
    assert caught.value.kind == kind
    assert "OSError" in str(caught.value)
    assert "decrypt" not in str(caught.value)


async def test_a_refused_build_copy_still_names_a_staging_leftover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The build's leftover arm: when the staging teardown after a refused read leaves a file, the
    ``write`` failure carries the teardown's sentence as well as the read's refusal."""
    dest = (tmp_path / "backups").resolve()
    wrapped = _wrap_open(monkeypatch, _Stalling, lambda path: path.name == "archive.tar")
    real_release = dr._Staging.release

    def _release(self: Any, **kwargs: Any) -> str | None:
        real_release(self, **kwargs)
        return "synthetic staging leftover sentence"

    monkeypatch.setattr(dr._Staging, "release", _release)
    db = tmp_path / "msg.db"
    store = await _store_with_a_row(db)
    try:
        with pytest.raises(BackupError, match="no data ready reading the plaintext tar") as caught:
            await _plaintext_runner(store, db, dest).run_once(now=1.0)
    finally:
        await store.close()
    assert sum(w.faults for w in wrapped) > 0
    assert caught.value.kind == "write"
    assert caught.value.staging_leftover is not None
    assert "synthetic staging leftover sentence" in caught.value.staging_leftover


@pytest.mark.parametrize("fault", ["none-read", "oserror"])
def test_a_config_restore_reports_a_none_read_as_it_reports_an_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checked_reads: list[str], fault: str
) -> None:
    payload = b"synthetic = true\n" * 1000
    tar_path = tmp_path / "archive.tar"
    with tarfile.open(tar_path, "w:") as tar:
        info = tarfile.TarInfo("config/settings.toml")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    cls, text = _FAULTS[fault]
    wrapped = _wrap_member(monkeypatch, cls, None)
    dest = tmp_path / "restored-config"
    written: list[Path] = []
    with pytest.raises(BackupError, match=text.format(what="config member")) as caught:
        dr._restore_config_members(tar_path, dest, written=written)
    assert sum(w.faults for w in wrapped) > 0
    assert "config member" in checked_reads
    assert caught.value.kind == "restore"
    # The file the refused copy opened is on the caller's rollback ledger.
    assert (dest / "settings.toml").resolve() in [p.resolve() for p in written]


def test_a_config_member_still_restores_whole_from_a_blocking_reader(tmp_path: Path) -> None:
    payload = b"synthetic = true\n" * 200_000  # over 3 MiB, so the copy takes several reads
    tar_path = tmp_path / "archive.tar"
    with tarfile.open(tar_path, "w:") as tar:
        info = tarfile.TarInfo("config/settings.toml")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    dest = tmp_path / "restored-config"
    assert dr._extract_config_members(tar_path, dest) == 1
    assert (dest / "settings.toml").read_bytes() == payload


# --- _HashingReader -------------------------


def test_the_hashing_reader_passes_a_none_read_through_and_hashes_the_bytes_after_it() -> None:
    raw = _Stalling(io.BytesIO(b"synthetic archive bytes"))
    reader = dr._HashingReader(raw)  # type: ignore[arg-type]
    assert reader.read(_CHUNK) is None
    assert reader.read(_CHUNK) == b"synthetic archive bytes"
    assert reader.digest.hexdigest() == hashlib.sha256(b"synthetic archive bytes").hexdigest()


# --- the store member, the restore's plaintext copy and the placement copy ---------------------


def _plaintext_archive(path: Path) -> str:
    """A plaintext archive: a manifest and a synthetic one-table ``store.db`` over 1 MiB, so the
    member copy takes more than one read."""
    db = path.with_suffix(".db")
    conn = sqlite3.connect(db)
    try:
        conn.execute("CREATE TABLE messages (id INTEGER, body BLOB)")
        conn.execute("INSERT INTO messages VALUES (1, zeroblob(1500000))")
        conn.commit()
    finally:
        conn.close()
    manifest = json.dumps({"row_counts": {"messages": 1}, "config_only": False}).encode("utf-8")
    with tarfile.open(path, "w:") as tar:
        for name, data in ((dr._MANIFEST_MEMBER, manifest), (dr._STORE_MEMBER, db.read_bytes())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return str(path)


def _restore(archive: str, dest: Path) -> None:
    dr._restore_blocking(
        archive_path=archive,
        dest_store_path=dest,
        config_dest=None,
        keys=[],
        max_age_seconds=None,
    )


def _verify(archive: str, tmp_path: Path) -> dr.VerifyResult:
    return dr._verify_archive_blocking(
        archive_path=archive, keys=[], full=False, staging_root=tmp_path / "staging", secure=True
    )


@pytest.mark.parametrize("fault", sorted(_FAULTS))
def test_verify_reports_a_none_read_of_the_store_member_as_it_reports_an_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checked_reads: list[str], fault: str
) -> None:
    """``_extract_member`` on the verify path: a refused read is a ``FAIL`` at the read, as an
    ``OSError`` there is, and not worded as a decrypt."""
    archive = _plaintext_archive(tmp_path / "plain.mfbak")
    cls, text = _FAULTS[fault]
    wrapped = _wrap_member(monkeypatch, cls, dr._STORE_MEMBER)
    result = _verify(archive, tmp_path)
    assert sum(w.faults for w in wrapped) > 0, "no copy-sized read went through the wrapper"
    assert "store.db member" in checked_reads
    assert result.status == "FAIL"
    assert result.reason is not None
    assert text.format(what="store.db member") in result.reason
    assert result.reason.startswith("OSError: ")


@pytest.mark.parametrize("fault", sorted(_FAULTS))
def test_restore_reports_a_none_read_of_the_store_member_as_it_reports_an_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    checked_reads: list[str],
    own_os_temp: Path,
    fault: str,
) -> None:
    """``_extract_member`` on the restore path: the refused read is the ``restore`` refusal an
    ``OSError`` at that read is. Nothing is placed."""
    archive = _plaintext_archive(tmp_path / "plain.mfbak")
    cls, text = _FAULTS[fault]
    wrapped = _wrap_member(monkeypatch, cls, dr._STORE_MEMBER)
    dest = tmp_path / "restored" / "store.db"
    with pytest.raises(BackupError, match=text.format(what="store.db member")) as caught:
        _restore(archive, dest)
    assert sum(w.faults for w in wrapped) > 0
    assert "store.db member" in checked_reads
    assert caught.value.kind == "restore"
    assert str(caught.value).startswith("the restore failed: OSError: [Errno 5] ")
    assert not dest.exists()
    _assert_no_staging_left(caught.value, dest, own_os_temp)


@pytest.mark.parametrize("fault", sorted(_FAULTS))
def test_restore_reports_a_none_read_of_a_plaintext_archive_as_it_reports_an_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    checked_reads: list[str],
    own_os_temp: Path,
    fault: str,
) -> None:
    """The plaintext branch of ``_restore_blocking`` copies the archive into the staged tar. A
    refused read there, on the first read or after the first 1 MiB, is the ``restore`` refusal an
    ``OSError`` at that read is."""
    archive = _plaintext_archive(tmp_path / "plain.mfbak")
    cls, text = _FAULTS[fault]
    wrapped = _wrap_open(monkeypatch, cls, Path(archive))
    dest = tmp_path / "restored" / "store.db"
    with pytest.raises(BackupError, match=text.format(what="plaintext archive")) as caught:
        _restore(archive, dest)
    assert sum(w.faults for w in wrapped) > 0
    assert "plaintext archive" in checked_reads
    assert caught.value.kind == "restore"
    assert str(caught.value).startswith("the restore failed: OSError: [Errno 5] ")
    assert not dest.exists()
    _assert_no_staging_left(caught.value, dest, own_os_temp)


def _refuse_links(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_link(*_a: object, **_k: object) -> None:
        raise OSError(errno.EPERM, "synthetic: links refused")

    monkeypatch.setattr(os, "link", _no_link)


@pytest.mark.parametrize("fault", sorted(_FAULTS))
def test_the_placement_copy_reports_a_none_read_as_it_reports_an_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checked_reads: list[str], fault: str
) -> None:
    """``_place_restored_store``'s copy fallback, taken where a hard link is refused. A refused
    read raises at the read, as an ``OSError`` there does, and the partial file is removed."""
    src = tmp_path / "staged.db"
    src.write_bytes(b"synthetic store bytes " * 100_000)  # over 2 MiB: several reads
    dest = tmp_path / "placed.db"
    _refuse_links(monkeypatch)
    cls, text = _FAULTS[fault]
    wrapped = _wrap_open(monkeypatch, cls, src)
    with pytest.raises(OSError, match=text.format(what="staged store")) as caught:
        dr._place_restored_store(src, dest)
    assert sum(w.faults for w in wrapped) > 0
    assert "staged store" in checked_reads
    assert caught.value.errno == errno.EIO
    assert not dest.exists()


def test_the_placement_copy_refuses_an_end_of_stream_short_of_the_staged_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty read before the staged store's size is reached is not a placed store: the copy
    raises, naming how far it got, and the partial file is removed."""
    src = tmp_path / "staged.db"
    src.write_bytes(b"synthetic store bytes " * 100_000)
    dest = tmp_path / "placed.db"
    _refuse_links(monkeypatch)
    wrapped = _wrap_open(monkeypatch, _EndsEarly, src)
    with pytest.raises(OSError, match=f"ended at {_CHUNK} of its {src.stat().st_size} bytes"):
        dr._place_restored_store(src, dest)
    assert sum(w.faults for w in wrapped) == 1
    assert not dest.exists()


def test_the_placement_copy_still_copies_whole_from_a_blocking_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "staged.db"
    payload = b"synthetic store bytes " * 100_000
    src.write_bytes(payload)
    dest = tmp_path / "placed.db"
    _refuse_links(monkeypatch)
    assert dr._place_restored_store(src, dest) == (len(payload), False)
    assert dest.read_bytes() == payload


# --- the verify's own plaintext cap -------------------------------------------


def test_the_plaintext_verify_copy_holds_the_staging_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plaintext limb of a verify copies an archive nothing authenticates, so it carries the
    same staging cap as the decrypt beside it, and an archive over it is a ``FAIL``."""
    archive = _plaintext_archive(tmp_path / "plain.mfbak")
    assert _verify(archive, tmp_path).status == "PASS"  # the control, under the real cap
    monkeypatch.setattr(dr, "_MAX_RESTORE_PLAINTEXT_BYTES", 4096)
    result = _verify(archive, tmp_path)
    assert result.status == "FAIL"
    assert result.reason is not None
    assert "exceeds the verify staging cap (4096 bytes)" in result.reason


# --- the reads of a fixed-size prefix and the file digest --------------


def test_the_file_digest_refuses_a_none_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"synthetic bytes")
    _wrap_open(monkeypatch, _Stalling, path)
    with pytest.raises(OSError, match="no data ready reading the file synthetic.bin") as caught:
        dr._sha256_file(path)
    assert caught.value.errno == errno.EIO


def test_the_file_digest_still_hashes_a_blocking_file_whole(tmp_path: Path) -> None:
    path = tmp_path / "synthetic.bin"
    data = b"synthetic bytes " * 200_000  # over 3 MiB: several reads
    path.write_bytes(data)
    assert dr._sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_the_magic_sniff_fills_a_short_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sealed.mfbak"
    path.write_bytes(MAGIC + b"\x02rest of a synthetic archive")
    assert dr._looks_encrypted(str(path))  # the control, without the wrapper
    wrapped = _wrap_open(monkeypatch, _Trickle, path)
    assert dr._looks_encrypted(str(path))
    assert sum(w.faults for w in wrapped) > 0, "no read was cut short"


def test_the_magic_sniff_reads_a_refused_read_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sealed.mfbak"
    path.write_bytes(MAGIC + b"\x02rest of a synthetic archive")
    wrapped = _wrap_open(monkeypatch, _StallsOnce, path)
    assert not dr._looks_encrypted(str(path))
    assert sum(w.faults for w in wrapped) == 1


def test_the_manifest_read_fills_a_short_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = Path(_plaintext_archive(tmp_path / "plain.mfbak"))
    wrapped = _wrap_member(monkeypatch, _Trickle, dr._MANIFEST_MEMBER)
    assert dr._read_manifest_from_tar(archive)["row_counts"] == {"messages": 1}
    assert sum(w.faults for w in wrapped) > 0, "no read was cut short"


def test_the_manifest_read_refuses_a_none_read_as_a_tar_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = Path(_plaintext_archive(tmp_path / "plain.mfbak"))
    wrapped = _wrap_member(monkeypatch, _StallsOnce, dr._MANIFEST_MEMBER)
    with pytest.raises(tarfile.TarError, match="no data ready reading the manifest.json member"):
        dr._read_manifest_from_tar(archive)
    assert sum(w.faults for w in wrapped) == 1
