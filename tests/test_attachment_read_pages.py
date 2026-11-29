# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``read_attachment`` on every backend reads a page at a time and checks what it read (BACKLOG
#5728, findings S05-08, S03-23, S04-53).

A read used to take the header and the chunks in two reads and trust the second, so a garbage
collection between them read as an empty or short document with no error. Postgres and SQL Server
also held every chunk in memory at once, and SQLite held its read, on ``:memory:`` the writer lock,
across every yield. SQLite runs here on a real store; Postgres and SQL Server run on offline fakes,
since their live legs are gated.
"""

from __future__ import annotations

import asyncio
import hashlib
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store import row_seal
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.row_seal import shutdown_transit_pools
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import ATTACHMENT_READ_PAGE, AttachmentIntegrityError, MessageStore

# More chunks than one page holds, so a whole read takes several pages.
CHUNKS = [f"QUJD{n:02d}==part::" for n in range(2 * ATTACHMENT_READ_PAGE + 1)]


def _ref(chunks: list[str]) -> str:
    return hashlib.sha256("".join(chunks).encode("utf-8")).hexdigest()


REF = _ref(CHUNKS)


async def _read(store: Any, ref: str) -> list[str]:
    return [c async for c in store.read_attachment(ref)]


# --- SQLite -----------------------------------------------------------------------------------


@pytest.fixture(params=["file", "memory"])
async def store(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[MessageStore]:
    path = tmp_path / "read.db" if request.param == "file" else ":memory:"
    s = await MessageStore.open(path, cipher=make_cipher(generate_key()))
    yield s
    await s.close()


async def _drop_chunks(store: MessageStore, ref: str, where: str = "") -> None:
    await store._db.execute(f"DELETE FROM attachment_chunk WHERE attachment_id=?{where}", (ref,))
    await store._db.commit()


async def test_a_multi_page_document_reads_whole(store: MessageStore) -> None:
    """The control: a document spanning several pages reads back verbatim."""
    ref = await store.put_attachment(CHUNKS, "application/pdf")
    assert ref == REF
    assert await _read(store, ref) == CHUNKS


@pytest.mark.parametrize(
    "where",
    ["", " AND seq=0", f" AND seq={ATTACHMENT_READ_PAGE}", f" AND seq={len(CHUNKS) - 1}"],
    ids=["all", "first", "page-boundary", "last"],
)
async def test_a_lost_chunk_raises(store: MessageStore, where: str) -> None:
    """Red before #5728: a header whose chunks were gone read as success, empty or short."""
    ref = await store.put_attachment(CHUNKS, "application/pdf")
    await _drop_chunks(store, ref, where)
    with pytest.raises(AttachmentIntegrityError, match="incomplete"):
        await _read(store, ref)


async def test_a_collection_during_the_read_is_a_plain_key_error(store: MessageStore) -> None:
    """Hold finding 1 on PR 3461: a collection between the header read and a page read took the
    header with the chunks, so the attachment is gone, not damaged. The read raises the plain
    ``not found`` KeyError a later read would, which delivery retries, never the
    AttachmentIntegrityError that reaches the internal-error policy and can stop the lane."""
    ref = await store.put_attachment(CHUNKS, "application/pdf")
    with pytest.raises(KeyError, match="not found") as gone:
        async for _chunk in store.read_attachment(ref):
            await _drop_chunks(store, ref)
            await store._db.execute("DELETE FROM attachment WHERE id=?", (ref,))
            await store._db.commit()
    assert not isinstance(gone.value, AttachmentIntegrityError)


async def test_an_empty_document_still_reads(store: MessageStore) -> None:
    """The control: zero chunks is right for a zero-byte document, whose header says 0."""
    ref = await store.put_attachment([], "text/plain")
    assert await _read(store, ref) == []


async def test_non_ascii_counts_utf8_bytes_as_the_put_does(store: MessageStore) -> None:
    """``total_bytes`` is UTF-8 bytes, so a non-ASCII document must not read as a mismatch."""
    chunks = ["café-", "文書"]
    ref = await store.put_attachment(chunks, "text/plain")
    assert await _read(store, ref) == chunks


async def test_a_consumer_may_use_the_store_mid_read(store: MessageStore) -> None:
    """Red before #5728 (S04-53) on ``:memory:``: the read held the writer lock across each yield,
    so a consumer that wrote to the store before finishing the read waited on itself."""
    ref = await store.put_attachment(CHUNKS, "application/pdf")
    got: list[str] = []
    async with asyncio.timeout(10):
        async for chunk in store.read_attachment(ref):
            if not got:
                await store.attachment_incref(ref)
            got.append(chunk)
    assert got == CHUNKS


# --- Postgres and SQL Server, offline ---------------------------------------------------------


class _Chunks:
    """A server's ``attachment`` and ``attachment_chunk`` rows. ``gc_after`` reads the header and
    then that many pages before every chunk is collected, as a GC between two statements would."""

    def __init__(
        self,
        chunks: list[str],
        *,
        gc_after: int | None = None,
        gc_header: bool = False,
        reput: bool = False,
    ) -> None:
        self.total: int | None = len("".join(chunks).encode("utf-8"))
        self.created = 1.0
        self.rows = list(enumerate(chunks))
        self.pages = 0
        self.gc_after = gc_after
        # A real collection deletes the header with the chunks; without it the chunks were lost
        # under a live header. ``reput`` then puts the same content back, a new header, before the
        # read looks again.
        self.gc_header = gc_header
        self.reput = reput

    def header(self) -> tuple[int, float] | None:
        return None if self.total is None else (self.total, self.created)

    def page(self, seq: int, limit: int) -> list[tuple[int, str]]:
        if self.gc_after is not None and self.pages >= self.gc_after:
            self.rows = []
            if self.gc_header:
                self.total = None
            if self.reput:
                self.created = 2.0
        self.pages += 1
        return [r for r in self.rows if r[0] >= seq][:limit]


class _MsCursor:
    def __init__(self, db: _Chunks) -> None:
        self._db = db
        self._rows: list[tuple[Any, ...]] = []
        self.description: list[tuple[str]] = []

    async def execute(self, sql: str, params: tuple[Any, ...]) -> None:
        # The pre-#5728 statements are answered too, so a red there is the read's, not the fake's.
        if sql.startswith("SELECT total_bytes, created_at FROM attachment"):
            header = self._db.header()
            self._rows = [] if header is None else [header]
        elif sql.startswith(("SELECT total_bytes FROM attachment", "SELECT 1 FROM attachment")):
            self._rows = [] if self._db.total is None else [(self._db.total,)]
        elif sql.startswith("SELECT TOP (?) seq, ciphertext FROM attachment_chunk"):
            limit, _, seq = params
            self._rows = list(self._db.page(seq, limit))
        elif sql.startswith("SELECT seq, ciphertext FROM attachment_chunk"):
            self.description = [("seq",), ("ciphertext",)]
            self._rows = list(self._db.page(0, len(self._db.rows)))
        else:
            raise AssertionError(f"unexpected statement: {sql}")

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


class _MsConn:
    async def rollback(self) -> None:
        pass


def _sqlserver(db: _Chunks) -> SqlServerStore:
    store = SqlServerStore.__new__(SqlServerStore)

    @asynccontextmanager
    async def _acquire(*args: Any, **kwargs: Any) -> AsyncIterator[_MsConn]:
        yield _MsConn()

    @asynccontextmanager
    async def _cursor(conn: Any) -> AsyncIterator[_MsCursor]:
        yield _MsCursor(db)

    async def _commit_read(conn: Any) -> None:
        pass

    store._acquire = _acquire  # type: ignore[method-assign]
    store._cursor = _cursor  # type: ignore[method-assign]
    store._commit_read = _commit_read  # type: ignore[method-assign]
    store._cipher = make_cipher(None)
    return store


class _PgConn:
    def __init__(self, db: _Chunks) -> None:
        self._db = db

    async def fetchval(self, sql: str, *args: Any) -> int | None:
        assert sql.startswith(("SELECT total_bytes", "SELECT 1")), sql
        return self._db.total

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        assert sql.startswith("SELECT total_bytes, created_at FROM attachment"), sql
        header = self._db.header()
        return None if header is None else {"total_bytes": header[0], "created_at": header[1]}

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        assert sql.startswith("SELECT seq, ciphertext FROM attachment_chunk"), sql
        # The pre-#5728 statement read every row in one statement.
        _, seq, limit = args if len(args) == 3 else (*args, 0, len(self._db.rows))
        return [{"seq": s, "ciphertext": c} for s, c in self._db.page(seq, limit)]


def _postgres(db: _Chunks) -> PostgresStore:
    store: Any = PostgresStore.__new__(PostgresStore)

    @asynccontextmanager
    async def _timed_acquire() -> AsyncIterator[_PgConn]:
        yield _PgConn(db)

    store._timed_acquire = _timed_acquire
    store._cipher = make_cipher(None)
    return store


_SERVERS = [pytest.param(_sqlserver, id="sqlserver"), pytest.param(_postgres, id="postgres")]


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_server_reads_a_multi_page_document_whole(make: Any) -> None:
    """The control, and the page bound: no page reads more than ``ATTACHMENT_READ_PAGE`` rows."""
    db = _Chunks(CHUNKS)
    assert await _read(make(db), REF) == CHUNKS
    assert db.pages == 3  # 4 + 4 + 1 chunks: the short last page ends the read


@pytest.mark.parametrize("make", _SERVERS)
@pytest.mark.parametrize("gc_after", [0, 1], ids=["before-the-chunks", "between-pages"])
async def test_a_server_read_raced_by_a_gc_raises(make: Any, gc_after: int) -> None:
    """Red before #5728: the header read found the attachment and the chunk read, after a GC,
    found nothing or only part of it, which read as an empty or short document."""
    with pytest.raises(AttachmentIntegrityError, match="incomplete"):
        await _read(make(_Chunks(CHUNKS, gc_after=gc_after)), REF)


@pytest.mark.parametrize("make", _SERVERS)
@pytest.mark.parametrize("gc_after", [0, 1], ids=["before-the-chunks", "between-pages"])
@pytest.mark.parametrize(
    ("gc_header", "reput"), [(True, False), (False, True)], ids=["header-gone", "put-again"]
)
async def test_a_server_read_raced_by_a_whole_collection_is_a_plain_key_error(
    make: Any, gc_after: int, gc_header: bool, reput: bool
) -> None:
    """Hold finding 1 on PR 3461: a collection that took the header too is a missing attachment,
    so the read raises the plain ``not found`` KeyError that delivery retries. So is one whose
    content was then put again: a new header, the same address, ``created_at`` changed."""
    db = _Chunks(CHUNKS, gc_after=gc_after, gc_header=gc_header, reput=reput)
    with pytest.raises(KeyError, match="not found") as gone:
        await _read(make(db), REF)
    assert not isinstance(gone.value, AttachmentIntegrityError)


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_server_read_of_a_missing_attachment_raises(make: Any) -> None:
    db = _Chunks(CHUNKS)
    db.total = None
    with pytest.raises(KeyError, match="not found"):
        await _read(make(db), REF)


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_server_read_finds_a_gap(make: Any) -> None:
    """A chunk missing mid-document is refused at its page, before the rest is read."""
    db = _Chunks(CHUNKS)
    del db.rows[1]
    with pytest.raises(AttachmentIntegrityError, match="chunk 1 missing"):
        await _read(make(db), REF)
    assert db.pages == 1


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_server_read_counts_utf8_bytes_as_the_put_does(make: Any) -> None:
    chunks = ["café-", "文書"]
    assert await _read(make(_Chunks(chunks)), _ref(chunks)) == chunks


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_server_read_decrypts_off_the_event_loop(make: Any) -> None:
    """Red before #5728: an in-process cipher decrypted every chunk on the event loop."""
    loop_thread = threading.get_ident()
    seen: list[int] = []
    store = make(_Chunks(CHUNKS))
    inner = store._cipher

    class _Recording:
        def decrypt(self, stored: str, *, aad: bytes | None = None) -> str:
            seen.append(threading.get_ident())
            return str(inner.decrypt(stored, aad=aad))

    store._cipher = _Recording()
    assert await _read(store, REF) == CHUNKS
    assert seen and loop_thread not in seen


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_read_that_reaches_the_length_on_a_full_page_stops(make: Any) -> None:
    """A document that fills its last page whole takes no further, empty, page read."""
    chunks = CHUNKS[: 2 * ATTACHMENT_READ_PAGE]
    db = _Chunks(chunks)
    assert await _read(make(db), _ref(chunks)) == chunks
    assert db.pages == 2


@pytest.mark.parametrize("make", _SERVERS)
async def test_rows_past_the_header_length_are_refused_at_once(make: Any) -> None:
    """Chunks that pass the header's ``total_bytes`` raise at the chunk that passes it, so the
    rows past it are not all read and held first."""
    db = _Chunks(CHUNKS)
    db.total = len(CHUNKS[0])
    with pytest.raises(AttachmentIntegrityError, match="damaged"):
        await _read(make(db), REF)
    assert db.pages == 1


@pytest.fixture
async def _fresh_pools() -> AsyncIterator[None]:
    await shutdown_transit_pools()
    yield
    await shutdown_transit_pools()


@pytest.mark.usefixtures("_fresh_pools")
@pytest.mark.parametrize("make", _SERVERS)
async def test_a_transit_read_decrypts_on_a_transit_pool(make: Any) -> None:
    """A cipher that makes a network round trip per call decrypts on a Transit pool thread, not
    on asyncio's default executor, which has no drain at stop (BACKLOG #3929)."""
    names: list[str] = []
    store = make(_Chunks(CHUNKS))
    inner = store._cipher

    class _Network:
        blocks_on_io = True

        def decrypt(self, stored: str, *, aad: bytes | None = None) -> str:
            names.append(threading.current_thread().name)
            return str(inner.decrypt(stored, aad=aad))

    store._cipher = _Network()
    assert await _read(store, REF) == CHUNKS
    assert names and all(n.startswith(f"{row_seal.TRANSIT_BULK_THREAD_PREFIX}_") for n in names)


@pytest.mark.parametrize("make", _SERVERS)
async def test_a_header_cut_short_on_a_page_boundary_is_refused(make: Any) -> None:
    """A header whose length ends on a page boundary stops the read there. The rows past it go
    unread, so the content address is what refuses the shorter document."""
    db = _Chunks(CHUNKS)
    db.total = len("".join(CHUNKS[:ATTACHMENT_READ_PAGE]))
    with pytest.raises(AttachmentIntegrityError, match="does not match its address"):
        await _read(make(db), REF)


@pytest.mark.parametrize("make", _SERVERS)
async def test_damage_that_keeps_the_length_is_refused(make: Any) -> None:
    """A chunk overwritten with text of the same length, as a keyless store cannot detect at
    decrypt, keeps every count; the content address refuses it."""
    db = _Chunks(CHUNKS)
    db.rows[2] = (2, CHUNKS[2].swapcase())
    with pytest.raises(AttachmentIntegrityError, match="does not match its address"):
        await _read(make(db), REF)
