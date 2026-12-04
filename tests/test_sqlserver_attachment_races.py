# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""SQL Server attachment read and sweep, against a scripted cursor (BACKLOG #5696, #5728).

These run on every leg, with no server. The cursor answers each statement from the state the
fake database holds when that statement runs, so a change scripted to land between two
statements is seen by the second and not the first: the read-committed-snapshot model, where
each statement reads its own snapshot. The live behaviour runs on the gated SQL Server leg in
``tests/test_sqlserver_store.py``.
"""

from __future__ import annotations

import contextlib
import hashlib
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.parsing.binary import make_doc_ref
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import AttachmentDamagedError, MessageStore, OutboxStatus
from messagefoundry.store import sqlserver as sqlserver_mod
from messagefoundry.store.crypto import AesGcmCipher, cell_aad, generate_key, make_cipher
from messagefoundry.store.sqlserver import SqlServerStore

_COLS = ["total_bytes", "seq", "ciphertext"]


class _Db:
    """One attachment's header and chunks, as the paged read's statement reads them."""

    def __init__(self, cipher: AesGcmCipher, chunks: list[str]) -> None:
        self.doc = "".join(chunks)
        self.ref = hashlib.sha256(self.doc.encode("utf-8")).hexdigest()
        self.header: dict[str, int] | None = {"total_bytes": len(self.doc.encode("utf-8"))}
        self.chunks: dict[int, str] = {
            seq: cipher.encrypt(c, aad=cell_aad("attachment_chunk", "ciphertext", self.ref, seq))
            for seq, c in enumerate(chunks)
        }
        self.statements: list[str] = []
        self.after_statement: dict[int, Callable[[], None]] = {}
        self.max_rows = 0

    def collect(self) -> None:
        self.header = None
        self.chunks = {}

    def answer(self, sql: str, params: tuple[Any, ...]) -> list[tuple[Any, ...]]:
        assert "OUTER APPLY (SELECT TOP (?) seq, ciphertext FROM attachment_chunk" in sql, sql
        page, after, ref = params
        assert ref == self.ref
        if self.header is None:
            return []
        total = self.header["total_bytes"]
        rows = [(total, s, self.chunks[s]) for s in sorted(self.chunks) if s > after][:page]
        return rows or [(total, None, None)]


class _Cursor:
    def __init__(self, db: _Db | _SweepDb) -> None:
        self._db = db
        self._rows: list[tuple[Any, ...]] = []
        self.rowcount = -1  # as under a session-wide SET NOCOUNT ON

    async def execute(self, sql: str, *args: Any) -> None:
        params: tuple[Any, ...] = tuple(args[0]) if args else ()
        self._db.statements.append(sql)
        self._rows = self._db.answer(sql, params)
        self._db.max_rows = max(self._db.max_rows, len(self._rows))
        hook = self._db.after_statement.get(len(self._db.statements))
        if hook is not None:
            hook()

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _Conn:
    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


def _store(cursor: _Cursor, cipher: Any) -> SqlServerStore:
    store = object.__new__(SqlServerStore)
    store._cipher = cipher
    store.committed_txns = 0

    @contextlib.asynccontextmanager
    async def _acquire() -> AsyncIterator[_Conn]:
        yield _Conn()

    @contextlib.asynccontextmanager
    async def _cursor(_conn: Any) -> AsyncIterator[Any]:
        yield cursor

    async def _commit(_conn: Any) -> None:
        return None

    async def _applock(cur: Any, resource: str, *, timeout_ms: int | None = None) -> None:
        cursor._db.statements.append(f"APPLOCK {resource}")

    store._acquire = _acquire  # type: ignore[method-assign]
    store._cursor = _cursor  # type: ignore[method-assign,assignment]
    store._commit = _commit  # type: ignore[method-assign,assignment]
    store._commit_read = _commit  # type: ignore[method-assign,assignment]
    store._applock = _applock  # type: ignore[method-assign]
    return store


def _cipher() -> AesGcmCipher:
    cipher = make_cipher(generate_key())
    assert isinstance(cipher, AesGcmCipher)
    return cipher


_CHUNKS = [f"QUJDRA=={n}::" for n in range(5)]
# The remedy's opening re-check, which must survive the cuts of the stored last_error.
_RE_CHECK = "Re-check first."


async def _read(store: SqlServerStore, ref: str) -> list[str]:
    return [c async for c in store.read_attachment(ref)]


async def test_a_collection_between_statements_never_reads_back_a_short_document() -> None:
    """BACKLOG #5728: a header read and a chunk read in two statements each see their own
    snapshot, so a collection landing between them gave back no chunks and no error."""
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    db.after_statement[1] = db.collect
    store = _store(_Cursor(db), cipher)
    # One page holds the document, so its one statement read the header and every chunk together.
    assert "".join(await _read(store, db.ref)) == db.doc
    assert len(db.statements) == 1


@pytest.mark.parametrize("n_chunks", [4, 5])
async def test_the_read_pages_the_chunks(monkeypatch: pytest.MonkeyPatch, n_chunks: int) -> None:
    """BACKLOG #5728: the whole chunk set was fetched into memory at once. With a page of two,
    no statement returns more than two rows, and the document still reads back whole, at an
    exact multiple of the page and past one."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS[:n_chunks])
    store = _store(_Cursor(db), cipher)
    assert await _read(store, db.ref) == _CHUNKS[:n_chunks]
    assert db.max_rows <= 2


async def test_a_collection_between_pages_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #5728: once the read spans statements, a collection between them must fail the
    read rather than end it early on a document the caller would take as whole."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    db.after_statement[1] = db.collect
    store = _store(_Cursor(db), cipher)
    with pytest.raises(KeyError):
        await _read(store, db.ref)


async def test_a_collection_after_the_last_full_page_is_the_retryable_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The read ends only on a short page, since a byte count reaching the header's is no proof
    of the end. A document that fills its last page exactly reads one page more, so a collection
    after that page fails the read with the plain KeyError of a race, never the damage refusal."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS[:4])
    db.after_statement[2] = db.collect
    store = _store(_Cursor(db), cipher)
    with pytest.raises(KeyError) as raised:
        await _read(store, db.ref)
    assert not isinstance(raised.value, AttachmentDamagedError)


async def test_a_lowered_byte_count_never_ends_the_read_early(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A full page whose bytes reached the header's count ended the read, so a header whose
    total_bytes was lowered to a page boundary served the document cut short with no error. The
    read now stops only on a short page, and the bytes past the header's count are refused."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    assert db.header is not None
    db.header["total_bytes"] = len("".join(_CHUNKS[:2]).encode("utf-8"))
    store = _store(_Cursor(db), cipher)
    with pytest.raises(AttachmentDamagedError):
        await _read(store, db.ref)


@pytest.mark.parametrize("missing", [2, 4])
async def test_a_read_missing_a_chunk_raises(missing: int) -> None:
    """BACKLOG #5728: a chunk set short of the header's byte count, in the middle or at the end,
    is refused rather than returned as the document."""
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    del db.chunks[missing]
    store = _store(_Cursor(db), cipher)
    with pytest.raises(AttachmentDamagedError) as refused:
        await _read(store, db.ref)
    # The refusal names its remedy, links included, so an operator can act on it.
    remedy = sqlserver_mod._ATTACHMENT_DAMAGED_REMEDY
    assert remedy in str(refused.value)
    assert "message_attachment" in remedy
    # Every holder is listed; nothing is cancelled or purged; the sender re-sends each holder with
    # a refused or dead row, never one delivered to every outbound that needed it, and a child's
    # edit is redone; the delete is one transaction; and the re-check comes first, since a race
    # reads as damage, and leads the text, so the cut of last_error keeps it. The re-check is a
    # dead-letter replay of the outbound, which takes every dead row there, never this row alone.
    assert "every message that holds it" in remedy
    assert "cancel and purge nothing" in remedy
    assert "have the sender re-send each listed source message" in remedy
    assert "with a row refused or dead-lettered for this attachment" in remedy
    assert "never one delivered to every outbound that needed the document" in remedy
    assert "redo the operator's edit-and-resend on the newly received message" in remedy
    assert "in one transaction" in remedy
    assert remedy.startswith(_RE_CHECK)
    assert "destination_name" in remedy and "replay this row" not in remedy


async def test_a_collection_mid_read_is_not_reported_as_damage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A collection between pages is a race a retry can outlast, so it keeps the plain KeyError,
    never the damage refusal delivery treats as permanent."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    db.after_statement[1] = db.collect
    store = _store(_Cursor(db), cipher)
    with pytest.raises(KeyError) as raised:
        await _read(store, db.ref)
    assert not isinstance(raised.value, AttachmentDamagedError)


_DEST = "OB_TEST_MDM"


class _Sender:
    """A non-framing outbound that keeps what it is sent."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send(self, payload: str, metadata: dict[str, str] | None = None) -> None:
        self.sent.append(payload)

    async def aclose(self) -> None:
        return None


async def _deliver_through(
    tmp_path: Path,
    db: _Db,
    cipher: AesGcmCipher,
    monkeypatch: pytest.MonkeyPatch,
    chunks: list[str] = _CHUNKS,
) -> tuple[MessageStore, str, _Sender, float | None]:
    """Deliver one message that holds ``db``'s document, under retry-forever, reading the document
    through the SQL Server read over ``db``. Returns the store, the message id, the sender and
    the retry time the delivery set (None when it did not re-pend). The caller closes the store."""
    store = await MessageStore.open(tmp_path / "damaged.db")
    ref = await store.put_attachment(chunks, "application/pdf")
    assert ref == db.ref
    await store.attachment_incref(ref)
    skeleton = (
        "MSH|^~\\&|APP|FAC|RCV|RCVF|20260101120000||MDM^T02|MSG1|P|2.5\r"
        "PID|1||TESTMRN1^^^FAC||TEST^PATIENT\r"
        f"OBX|1|ED|PDF^Report||^Application^PDF^Base64^{make_doc_ref(ref, 'application/pdf')}"
        "||||||F\r"
    )
    mid = await store.enqueue_message(
        channel_id="IB", raw=skeleton, deliveries=[(_DEST, skeleton)], now=100.0
    )
    await store._db.execute(
        "INSERT INTO message_attachment (message_id, attachment_id) VALUES (?,?)", (mid, ref)
    )
    await store._db.commit()
    sql_server = _store(_Cursor(db), cipher)
    monkeypatch.setattr(store, "read_attachment", sql_server.read_attachment)
    sender = _Sender()
    runner = RegistryRunner(Registry(), store, egress=EgressSettings(deny_by_default=False))
    runner._destinations[_DEST] = sender  # type: ignore[assignment]
    runner._retry[_DEST] = RetryPolicy(max_attempts=None, backoff_seconds=0.01)
    runner._simulate[_DEST] = False
    item = await store.claim_next_fifo(_DEST)
    assert item is not None
    _outcome, retry_until = await runner._process_delivery_item(_DEST, item)
    return store, mid, sender, retry_until


async def test_a_damaged_attachment_dead_letters_its_delivery_for_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The damage refusal raised the KeyError a transient race raises, so delivery re-pended it:
    under max_attempts=None it retried forever and held a strict-FIFO lane. A retry cannot mend
    the stored copy, so it is a permanent refusal now: the row dead-letters, kept for replay."""
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    del db.chunks[2]
    store, mid, sender, retry_until = await _deliver_through(tmp_path, db, cipher, monkeypatch)
    try:
        assert retry_until is None
        assert sender.sent == []
        row = (await store.outbox_for(mid))[0]
        assert row["status"] == OutboxStatus.DEAD.value
        assert await store.count_dead(allowed_channels=None) == 1
    finally:
        await store.close()


# Forty chunks of 300,000 base64 bytes: a two-digit chunk number and eight-digit byte counts.
_BIG = ["QUJD" * 75_000] * 40


@pytest.mark.parametrize(
    ("missing", "names"),
    [(37, "is missing chunk 37:"), (39, "read 11700000 of its 12000000 bytes:")],
)
async def test_the_stored_last_error_keeps_the_re_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: int, names: str
) -> None:
    """The dead-lettered row's last_error is cut at 200 characters twice, once by the refusal
    and once by the store, so the remedy's re-check must come first and survive both cuts, in
    both damage forms, with a real 64-hex attachment id."""
    cipher = _cipher()
    db = _Db(cipher, _BIG)
    assert len(db.ref) == 64
    del db.chunks[missing]
    store, mid, _sender, _retry = await _deliver_through(
        tmp_path, db, cipher, monkeypatch, chunks=_BIG
    )
    try:
        row = (await store.outbox_for(mid))[0]
        assert row["status"] == OutboxStatus.DEAD.value
        stored = str(row["last_error"])
        assert names in stored, stored
        assert _RE_CHECK in stored, stored
    finally:
        await store.close()


async def test_control_a_collection_mid_read_still_re_pends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A collection landing between pages is a race, not damage, so its delivery keeps the
    retryable arm."""
    monkeypatch.setattr(sqlserver_mod, "_ATTACHMENT_READ_PAGE", 2)
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    db.after_statement[1] = db.collect
    store, mid, sender, retry_until = await _deliver_through(tmp_path, db, cipher, monkeypatch)
    try:
        assert retry_until is not None
        assert sender.sent == []
        row = (await store.outbox_for(mid))[0]
        assert row["status"] == OutboxStatus.PENDING.value
        assert await store.count_dead(allowed_channels=None) == 0
    finally:
        await store.close()


async def test_the_read_decrypts_off_the_event_loop() -> None:
    """BACKLOG #5728: each chunk's AES-GCM open ran on the event loop, stalling it for the
    length of the document."""
    cipher = _cipher()
    db = _Db(cipher, _CHUNKS)
    threads: list[int] = []
    decrypt = cipher.decrypt

    def _recording_decrypt(stored: str, *, aad: bytes | None = None) -> str:
        threads.append(threading.get_ident())
        return decrypt(stored, aad=aad)

    cipher.decrypt = _recording_decrypt  # type: ignore[method-assign,assignment]
    store = _store(_Cursor(db), cipher)
    assert "".join(await _read(store, db.ref)) == db.doc
    assert threads, "nothing was decrypted"
    assert threading.get_ident() not in threads


_ZERO = ["0" * 64, "1" * 64]
_LIVE = "2" * 64
_ORPHAN = "3" * 64
_LATE = "4" * 64


class _SweepDb:
    """Headers by id with their refcounts, and chunk groups by id; each statement reads the
    state as it stands when that statement runs."""

    def __init__(self) -> None:
        self.headers: dict[str, int] = {_ZERO[0]: 0, _ZERO[1]: 0, _LIVE: 1}
        self.chunks: dict[str, int] = {_ZERO[0]: 2, _ZERO[1]: 1, _LIVE: 3, _ORPHAN: 2}
        self.statements: list[str] = []
        self.after_statement: dict[int, Callable[[], None]] = {}
        self.max_rows = 0

    def put_commits(self) -> None:
        """A put of a new document commits its header and chunks."""
        self.headers[_LATE] = 0
        self.chunks[_LATE] = 2

    def answer(self, sql: str, params: tuple[Any, ...]) -> list[tuple[Any, ...]]:
        if sql.startswith("SELECT DISTINCT attachment_id FROM attachment_chunk"):
            return [(i,) for i in sorted(self.chunks) if i not in self.headers]
        if sql.startswith("DELETE FROM attachment OUTPUT deleted.id WHERE refcount<=0"):
            gone = sorted(i for i, n in self.headers.items() if n <= 0)
            for i in gone:
                del self.headers[i]
            return [(i,) for i in gone]
        if sql == "DELETE FROM attachment_chunk WHERE attachment_id=?":
            (ref,) = params
            self.chunks.pop(ref, None)
            return []
        if sql.startswith("DELETE FROM attachment_chunk OUTPUT deleted.seq WHERE attachment_id=?"):
            assert "NOT EXISTS (SELECT 1 FROM attachment WITH (READCOMMITTEDLOCK)" in sql
            ref, header_ref = params
            assert ref == header_ref
            if ref in self.headers:
                return []
            return [(s,) for s in range(self.chunks.pop(ref, 0))]
        raise AssertionError(f"unexpected statement: {sql}")


async def test_the_sweep_counts_what_it_reclaims_under_nocount() -> None:
    """BACKLOG #5696 item 1 (S05-46): under a session-wide SET NOCOUNT ON the cursor's rowcount is
    -1, which the sweep clamped to 0, so it reported no reclaimed attachments."""
    db = _SweepDb()
    store = _store(_Cursor(db), _cipher())
    assert await store.sweep_orphan_attachments() == 3  # two refcount-0 headers, one group
    assert db.headers == {_LIVE: 1}
    assert db.chunks == {_LIVE: 3}


@pytest.mark.parametrize("lands_after", [1, 2, 3, 4, 5])
async def test_a_put_committing_during_the_sweep_keeps_its_chunks(lands_after: int) -> None:
    """BACKLOG #5696: a sweep-wide header-less chunk delete read the headers from its snapshot and
    the chunk rows as latest committed, so a put committing while it ran lost its chunks and kept
    its header. The sweep deletes chunks only for the ids it read or deleted itself, so the put's
    document either stays whole or, a refcount-0 header the unaged sweep reached, goes whole."""
    db = _SweepDb()
    db.after_statement[lands_after] = db.put_commits
    store = _store(_Cursor(db), _cipher())
    await store.sweep_orphan_attachments()
    assert (_LATE in db.headers) == (_LATE in db.chunks)
    # Statement 1 reads the orphans and 2 is the orphan's applock, so after 3 the put committed
    # after the header delete, and nothing of it is touched.
    if lands_after > 2:
        assert db.headers.get(_LATE) == 0 and db.chunks.get(_LATE) == 2


async def test_a_header_less_group_is_deleted_under_its_put_applock() -> None:
    """BACKLOG #5696: the orphan group is deleted only after the sweep holds the content-address
    applock a put of that address holds from its header insert to its commit."""
    db = _SweepDb()
    store = _store(_Cursor(db), _cipher())
    await store.sweep_orphan_attachments()
    lock = db.statements.index(f"APPLOCK mefor:attachment:{_ORPHAN}")
    orphan_delete = next(
        i
        for i, s in enumerate(db.statements)
        if s.startswith("DELETE FROM attachment_chunk OUTPUT")
    )
    assert lock < orphan_delete
    # Taken before the header DELETE takes any row lock, so a put holding it waits on none of
    # the sweep's locks.
    header_delete = next(
        i for i, s in enumerate(db.statements) if s.startswith("DELETE FROM attachment OUTPUT")
    )
    assert lock < header_delete
