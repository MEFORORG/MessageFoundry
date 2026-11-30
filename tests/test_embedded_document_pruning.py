# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Embedded-document (base64 attachment) pruning (#47, ADR 0042).

A per-connection ``prune_documents_after`` window drives an in-place strip of bulky base64 embedded
documents: on a ``RetentionRunner`` pass past the window, each ``mfb64:v1:`` carriage value / HL7 OBX-5
ED embed is replaced by a small self-describing tombstone (size + content-type + ``pruned <ts>``) while
the surrounding message stays byte-stable and parseable, the row is never deleted, and the message's
``documents_pruned`` flag is set (orthogonal to its disposition). One audit row per pass records the
windows + counts + bytes reclaimed (no content). Codec-driven (never raw string-slicing): the strip
goes through :mod:`messagefoundry.parsing.binary` / the parsed :class:`Message` model.

These cover the ADR 0042 EARS criteria AC-1..AC-7. The store-level cases run on **all three backends**
for parity (AC-4): SQLite always; Postgres / SQL Server skipif-gated on ``MEFOR_TEST_POSTGRES`` /
``MEFOR_TEST_SQLSERVER`` (+ ``MEFOR_STORE_*`` connection env), exactly like the sibling
``tests/test_per_connection_retention.py``."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sqlite3
import sys
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import pytest

from messagefoundry.config.settings import RetentionSettings
from messagefoundry.config.wiring import (
    MLLP,
    Registry,
    build_inbound_connection,
)
from messagefoundry.parsing import binary
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.retention import RetentionRunner
from messagefoundry.store import MessageStore, document_strip
from messagefoundry.store.cell_tag import CellTagError
from messagefoundry.store.crypto import CipherUnavailableError, IdentityCipher
from messagefoundry.store.document_strip import StripResult
from messagefoundry.store.store import OutboxStatus, load_audit_chain

DAY = 86_400.0
PRUNED_AT = 1_700_000_000.0

# A bulky synthetic document (no PHI — repeated ASCII), big enough to dwarf the tombstone.
DOC = b"SYNTHETIC-DOCUMENT-BYTES " * 400  # ~10 KB
MFB64_BODY = binary.encode(DOC)  # a whole-body mfb64:v1: carriage value
# An HL7 message carrying the same document as an OBX-5 ED embed.
_BASE_HL7 = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101000000||ORU^R01|MSG0001|P|2.5\rOBX|1|ED|||"


def _hl7_with_ed() -> str:
    msg = Message.parse(_BASE_HL7)
    binary.embed_obx_document(msg, DOC, data_subtype="PDF")
    return msg.encode()


HL7_ED_BODY = _hl7_with_ed()
_DB_NAME = "embedded_doc_pruning.db"


# --- backend fixtures (SQLite always; PG/SQLServer skipif-gated) ---------------
#
# The server cases run on the shared live databases of at least the postgres-store,
# postgres-store-windows and sqlserver-store CI legs (BACKLOG #5651). As in the sibling store
# suites, a setup failure closes the pool (BACKLOG #1629), and a close that fails too is logged
# rather than raised, so the setup error is the one reported. The audit chain is read again from
# the emptied log, because a keyed chain an earlier file left would make this keyless handle
# refuse every append.


async def _close_after_failed_setup(s: Any) -> None:
    """Close a server store whose fixture setup failed. A close error is logged, not raised: it
    would replace the setup error the run reports (BACKLOG #5651)."""
    try:
        await s.close()
    except Exception as close_exc:
        logging.getLogger(__name__).warning(
            "closing the store after its setup failed failed too: %r", close_exc
        )


_PG = pytest.mark.skipif(
    not os.getenv("MEFOR_TEST_POSTGRES"),
    reason="set MEFOR_TEST_POSTGRES=1 (+ MEFOR_STORE_* env) to run the Postgres parity case",
)
_MSSQL = pytest.mark.skipif(
    not os.getenv("MEFOR_TEST_SQLSERVER"),
    reason="set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* env) to run the SQL Server parity case",
)


async def _open_sqlite(tmp_path) -> MessageStore:
    return await MessageStore.open(tmp_path / _DB_NAME)


async def _open_postgres(_tmp_path):
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.postgres import PostgresStore

    settings = load_settings(environ=os.environ).store
    s = await PostgresStore.open(settings)
    try:
        async with s._pool.acquire() as conn:
            await conn.execute(
                "TRUNCATE message_events, audit_log, queue, response, delivered_keys, messages "
                "RESTART IDENTITY CASCADE"
            )
        await load_audit_chain(s, read_only=False)
    except BaseException:
        await _close_after_failed_setup(s)
        raise
    return s


async def _open_sqlserver(_tmp_path):
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    s = await SqlServerStore.open(settings)
    try:
        async with s._pool.acquire() as conn:
            cur = await conn.cursor()
            try:
                for table in (
                    "message_events",
                    "audit_log",
                    "queue",
                    "response",
                    "delivered_keys",
                    "messages",
                ):
                    await cur.execute(f"DELETE FROM {table}")
                await conn.commit()
            finally:
                # Closed before the pool is, so no statement handle outlives its connection.
                await cur.close()
        await load_audit_chain(s, read_only=False)
    except BaseException:
        await _close_after_failed_setup(s)
        raise
    return s


@pytest.fixture(
    params=[
        pytest.param(_open_sqlite, id="sqlite"),
        pytest.param(_open_postgres, id="postgres", marks=_PG),
        pytest.param(_open_sqlserver, id="sqlserver", marks=_MSSQL),
    ]
)
async def store(request, tmp_path) -> AsyncIterator[MessageStore]:
    s = await request.param(tmp_path)
    yield s
    await s.close()


# --- helpers: drive a message on a NAMED connection to a terminal state --------


async def _delivered(
    store: MessageStore, *, channel_id: str, raw: str, now: float, control: str
) -> str:
    """Enqueue → claim → mark_done so the message is fully terminal (no in-flight row)."""
    mid = await store.enqueue_message(
        channel_id=channel_id,
        raw=raw,
        deliveries=[("OB", "OUT|delivered")],
        control_id=control,
        now=now,
    )
    [row] = await store.outbox_for(mid)
    await store.claim_ready(now=now)
    await store.mark_done(row["id"], now=now)
    return mid


async def _get(store: MessageStore, mid: str) -> dict:
    rec = await store.get_message(mid)
    assert rec is not None
    return rec


# --- AC-1: mfb64 whole-body blob stripped to a tombstone -----------------------


async def test_mfb64_blob_stripped_to_tombstone(store: MessageStore) -> None:
    """AC-1: a connection past its ``prune_documents_after`` window has its ``mfb64:v1:`` embedded
    document replaced by a tombstone (size + content-type + pruned ts), and the rest of the body is
    left byte-stable (here the whole body WAS the blob)."""
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-MFB64")

    now = 5 * DAY
    result = await store.strip_embedded_documents(
        older_than=float("-inf"),  # no global default
        now=PRUNED_AT,
        connection_cutoffs={"IB": now - 1 * DAY},  # 1-day window, elapsed
        content_types={"IB": "application/pdf"},
    )

    assert (result.messages_stripped, result.documents_stripped) == (1, 1)
    assert result.bytes_reclaimed > 0
    stripped = (await _get(store, mid))["raw"]
    assert binary.is_document_tombstone(stripped)
    assert not binary.is_marked(stripped)  # no longer a binary-carriage value
    assert f"{len(DOC)}" in stripped and "application/pdf" in stripped  # self-describing
    assert DOC.decode() not in stripped  # the actual document bytes are gone


# --- AC-2: OBX-5 ED stripped via the parsed model and re-parses ----------------


async def test_obx5_ed_stripped_and_reparses(store: MessageStore) -> None:
    """AC-2: an HL7 OBX-5 ED embedded document is stripped via the parsed model (no raw string-slicing)
    and the stripped message re-parses cleanly — the surrounding segments survive, OBX-5.5 carries the
    tombstone, and OBX-5.4 (the Base64 encoding marker) is cleared so it is no longer decodable."""
    mid = await _delivered(store, channel_id="IB", raw=HL7_ED_BODY, now=0.0, control="C-ED")

    now = 5 * DAY
    result = await store.strip_embedded_documents(
        older_than=float("-inf"),
        now=PRUNED_AT,
        connection_cutoffs={"IB": now - 1 * DAY},
        content_types={"IB": "hl7v2"},
    )

    assert (result.messages_stripped, result.documents_stripped) == (1, 1)
    stripped = (await _get(store, mid))["raw"]
    msg = Message.parse(stripped)  # re-parses cleanly
    assert msg.segments() == ["MSH", "OBX"]
    assert binary.is_document_tombstone(msg.field("OBX-5.5") or "")
    assert msg.field("OBX-5.4") is None  # encoding marker dropped
    assert DOC.decode() not in stripped


# --- AC-3: an in-flight body is never stripped ---------------------------------


async def test_in_flight_body_not_stripped(store: MessageStore) -> None:
    """AC-3: a body still pending/inflight is NOT stripped even when its per-connection window has
    elapsed — the cutoff AND-s the never-strip-an-in-flight-body guard (at-least-once preserved)."""
    mid = await store.enqueue_message(
        channel_id="IB", raw=MFB64_BODY, deliveries=[("OB", "p")], control_id="C-INF", now=0.0
    )  # left PENDING (never claimed/delivered)

    now = 100 * DAY
    result = await store.strip_embedded_documents(
        older_than=float("-inf"),
        now=PRUNED_AT,
        connection_cutoffs={"IB": now - 1 * DAY},  # aggressive, long-elapsed window
    )

    assert result.messages_stripped == 0
    rec = await _get(store, mid)
    assert rec["raw"] == MFB64_BODY  # untouched
    assert rec["documents_pruned"] is None  # flag not set


# --- AC-4: three-backend parity (store cases run on each backend) --------------


async def test_three_backend_parity(store: MessageStore) -> None:
    """AC-4: the in-place strip produces identical results across SQLite / Postgres / SQL Server. The
    ``store`` fixture is parametrized over all three backends (PG/SQL Server skipif-gated), so this runs
    the combined mfb64 + OBX-5 ED scenario on each and a divergence in any backend's strip fails."""
    a = await _delivered(store, channel_id="IB_A", raw=MFB64_BODY, now=0.0, control="P-A")
    b = await _delivered(store, channel_id="IB_B", raw=HL7_ED_BODY, now=0.0, control="P-B")
    # An inheriting sibling with NO window (not in the cutoff map) is never stripped.
    c = await _delivered(store, channel_id="IB_NONE", raw=MFB64_BODY, now=0.0, control="P-C")

    now = 5 * DAY
    result = await store.strip_embedded_documents(
        older_than=float("-inf"),
        now=PRUNED_AT,
        connection_cutoffs={"IB_A": now - 1 * DAY, "IB_B": now - 1 * DAY},
    )

    assert (result.messages_stripped, result.documents_stripped) == (2, 2)
    assert binary.is_document_tombstone((await _get(store, a))["raw"])
    assert binary.is_document_tombstone(
        Message.parse((await _get(store, b))["raw"]).field("OBX-5.5") or ""
    )
    assert (await _get(store, c))["raw"] == MFB64_BODY  # no window → untouched


# --- AC-6: no window configured → nothing stripped (back-compat) ---------------


async def test_no_window_no_strip(store: MessageStore) -> None:
    """AC-6: with NO ``prune_documents_after`` (empty/omitted cutoff map), no document is stripped — a
    deployment that never opts in is byte-identical."""
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-NONE")

    result = await store.strip_embedded_documents(older_than=float("-inf"), now=PRUNED_AT)

    assert result.messages_stripped == 0
    rec = await _get(store, mid)
    assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None


# --- AC-7: sets the documents_pruned flag; disposition/count unchanged ---------


async def test_sets_pruned_flag_disposition_unchanged(store: MessageStore) -> None:
    """AC-7: a stripped message gets its distinct ``documents_pruned`` timestamp set (evicted vs never
    present) and its row is NOT deleted and its ``status`` (disposition) is unchanged."""
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-FLAG")
    before = await _get(store, mid)

    now = 5 * DAY
    await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": now - 1 * DAY}
    )

    after = await _get(store, mid)
    assert after["documents_pruned"] == PRUNED_AT  # flag set to the prune timestamp
    assert after["status"] == before["status"]  # disposition unchanged
    assert after["id"] == mid  # row not deleted


async def test_below_threshold_not_stripped(store: MessageStore) -> None:
    """A document smaller than ``min_bytes`` is left intact — the size threshold (ADR 0042 D1)."""
    small = binary.encode(b"tiny")
    mid = await _delivered(store, channel_id="IB", raw=small, now=0.0, control="C-SMALL")

    now = 5 * DAY
    result = await store.strip_embedded_documents(
        older_than=float("-inf"),
        now=PRUNED_AT,
        connection_cutoffs={"IB": now - 1 * DAY},
        min_bytes=1024,  # the 4-byte doc is far below
    )

    assert result.messages_stripped == 0
    assert (await _get(store, mid))["raw"] == small


async def test_a_short_msh2_row_is_stripped_like_any_other(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """A row whose MSH-2 is shorter than four characters is read under the delimiters the parser
    fills for it, so its document is stripped in its window like a readable row's, and nothing is
    logged as skipped (BACKLOG #5972; BACKLOG #5099 used to leave it as stored and warn)."""
    short = HL7_ED_BODY.replace("MSH|^~\\&|", "MSH|^~\\|", 1)
    assert short != HL7_ED_BODY
    first = await _delivered(store, channel_id="IB", raw=short, now=0.0, control="C-SHORT")
    await _delivered(store, channel_id="IB", raw=HL7_ED_BODY, now=0.0, control="C-READ")

    now = 5 * DAY
    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"),
            now=PRUNED_AT,
            connection_cutoffs={"IB": now - 1 * DAY},
        )

    assert (result.messages_stripped, result.documents_stripped) == (2, 2)
    assert (await _get(store, first))["raw"] != short
    assert [r for r in caplog.records if r.name == "messagefoundry.store.document_strip"] == []


async def test_an_unwritable_header_skip_is_logged_once_per_strip_call(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """A row whose short MSH-2 fills a delimiter with one it already uses cannot be written, so it
    is left as stored and its document outlives the window; the pass logs that at WARNING, once,
    naming the count and such a row's message id and no byte of a body (BACKLOG #5972, review
    finding 6). Under ``MSH|~|`` no OBX-5 component reads as written, and it is still reported.
    A readable row stripped in the same pass, and a colliding row with no ED document, add
    nothing to the record."""
    colliding = HL7_ED_BODY.replace("MSH|^~\\&|", "MSH|^~&|", 1)
    tilde = HL7_ED_BODY.replace("MSH|^~\\&|", "MSH|~|", 1)
    no_doc = "MSH|~|SEND|FAC|RECV|FAC|20240101000000||ORU~R01|MSG0002|P|2.5\rOBX|1|TX|||text\r"
    assert colliding != HL7_ED_BODY and tilde != HL7_ED_BODY
    first = await _delivered(store, channel_id="IB", raw=colliding, now=0.0, control="C-COL1")
    second = await _delivered(store, channel_id="IB", raw=tilde, now=0.0, control="C-COL2")
    quiet = await _delivered(store, channel_id="IB", raw=no_doc, now=0.0, control="C-QUIET")
    readable = await _delivered(store, channel_id="IB", raw=HL7_ED_BODY, now=0.0, control="C-READ")

    now = 5 * DAY
    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"),
            now=PRUNED_AT,
            connection_cutoffs={"IB": now - 1 * DAY},
        )

    assert (result.messages_stripped, result.documents_stripped) == (1, 1)
    assert (await _get(store, first))["raw"] == colliding
    assert (await _get(store, second))["raw"] == tilde
    records = [r for r in caplog.records if r.name == "messagefoundry.store.document_strip"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING and records[0].exc_info is None
    text = records[0].getMessage()
    assert "skipped 2 stored HL7 bodies" in text
    # The id it names is a colliding row's, never the readable one or the quiet one.
    assert f"message {first}" in text or f"message {second}" in text
    assert str(readable) not in text and str(quiet) not in text
    for piece in ("SEND", "RECV", "MSG0001", "ORU", "^~", DOC.decode()[:20], "C-COL"):
        assert piece not in text, piece


async def test_an_unparsed_body_skip_is_logged_once_per_strip_call(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Rows taken for HL7 that do not parse are left as stored and their documents outlive the
    window; the pass logs that at WARNING, once, naming the count and such a row's message id and
    no byte of a body (BACKLOG #5916 added item 1). Red on the code before it: the skip had no
    record at all, and a row whose MSH follows three leading CRLFs, six characters, was not
    stripped. That row is now stripped like a readable one, and adds nothing to the record."""
    unparsable = "xxx" + HL7_ED_BODY
    also_unparsable = "yyy" + HL7_ED_BODY
    spaced = "\r\n" * 3 + HL7_ED_BODY
    first = await _delivered(store, channel_id="IB", raw=unparsable, now=0.0, control="C-UNP1")
    second = await _delivered(
        store, channel_id="IB", raw=also_unparsable, now=0.0, control="C-UNP2"
    )
    lead = await _delivered(store, channel_id="IB", raw=spaced, now=0.0, control="C-LEAD")
    readable = await _delivered(store, channel_id="IB", raw=HL7_ED_BODY, now=0.0, control="C-READ")

    now = 5 * DAY
    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"),
            now=PRUNED_AT,
            connection_cutoffs={"IB": now - 1 * DAY},
        )

    assert (result.messages_stripped, result.documents_stripped) == (2, 2)
    assert (await _get(store, first))["raw"] == unparsable
    assert (await _get(store, second))["raw"] == also_unparsable
    assert (await _get(store, lead))["raw"] != spaced
    records = [r for r in caplog.records if r.name == "messagefoundry.store.document_strip"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING and records[0].exc_info is None
    text = records[0].getMessage()
    assert "skipped 2 stored bodies taken for HL7 that did not parse" in text
    assert f"message {first}" in text or f"message {second}" in text
    assert str(readable) not in text and str(lead) not in text
    for piece in ("SEND", "RECV", "MSG0001", "ORU", "^~", DOC.decode()[:20], "C-UNP"):
        assert piece not in text, piece


# --- BACKLOG #5651: the write-back is guarded, batched, and off the loop --------


def _spy_strip(monkeypatch: pytest.MonkeyPatch, before: Callable[[], None]) -> list[int]:
    """Wrap ``strip_documents`` so ``before`` runs ahead of each call, on whatever thread the strip
    runs it on, and return the thread idents the calls ran on."""
    real = binary.strip_documents
    threads: list[int] = []

    def spy(*args: Any, **kwargs: Any) -> tuple[str, int, int]:
        threads.append(threading.get_ident())
        before()
        return real(*args, **kwargs)

    monkeypatch.setattr(document_strip, "strip_documents", spy)
    return threads


_RESEALED = binary.encode(b"RE-SEALED-SYNTHETIC " * 300)
_PENDING = OutboxStatus.PENDING.value


def _change(kind: str, mid: str) -> tuple[str, tuple[Any, ...]]:
    """Another writer's statement, in ``?`` form, for one kind of concurrent change to ``mid``."""
    if kind == "body-purged":
        return "UPDATE messages SET raw=? WHERE id=?", ("", mid)
    if kind == "body-re-sealed":
        return "UPDATE messages SET raw=? WHERE id=?", (_RESEALED, mid)
    return "UPDATE queue SET status=? WHERE message_id=?", (_PENDING, mid)  # re-pended (replay)


async def _run_sql_on_server(store: Any, sql: str, params: tuple[Any, ...]) -> None:
    """Run one other writer's statement on a server backend, committed."""
    async with store._pool.acquire() as conn:
        if type(store).__name__ == "PostgresStore":
            await conn.execute(sql.replace("?", "$1", 1).replace("?", "$2", 1), *params)
            return
        # Closed and, on a failure, rolled back here: the connection goes back to the shared pool.
        cur = await conn.cursor()
        try:
            await cur.execute(sql, params)
            await conn.commit()
        except BaseException:
            try:
                await conn.rollback()
            except Exception as rollback_exc:  # the writer's own error is the one to raise
                logging.getLogger(__name__).warning(
                    "the concurrent writer's rollback failed too: %r", rollback_exc
                )
            raise
        finally:
            await cur.close()


def _concurrent_writer(
    store: Any, tmp_path: Any, sql: str, params: tuple[Any, ...], loop: asyncio.AbstractEventLoop
) -> Callable[[], None]:
    """A callable that, the first time it runs, commits ``sql`` as a separate writer: called from
    inside the strip's transform, it lands between the strip's read of a row and its write-back."""
    done: list[bool] = []
    loop_thread = threading.get_ident()

    def write() -> None:
        if done:
            return
        done.append(True)
        if isinstance(store, MessageStore):
            with contextlib.closing(sqlite3.connect(tmp_path / _DB_NAME, timeout=30)) as db, db:
                db.execute(sql, params)
            return
        if threading.get_ident() == loop_thread:
            pytest.fail("the strip ran its transform on the event loop thread")
        asyncio.run_coroutine_threadsafe(_run_sql_on_server(store, sql, params), loop).result(30)

    return write


@pytest.mark.parametrize(
    ("kind", "raw_after"),
    [
        pytest.param("body-purged", "", id="body-purged"),
        pytest.param("body-re-sealed", _RESEALED, id="body-re-sealed"),
        pytest.param("re-pended", MFB64_BODY, id="re-pended"),
    ],
)
async def test_a_write_between_the_strips_read_and_write_back_wins(
    store: MessageStore,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    kind: str,
    raw_after: str,
) -> None:
    """BACKLOG #5651: a body purge (``raw`` emptied), a key rotation (``raw`` re-sealed) or a replay
    (a queue row pending again) that commits after the strip read a row and before it writes the
    row back wins. The strip must not write the stripped copy of the old body over it, must not set
    the row's ``documents_pruned`` flag, and must not count it. The other writer runs from inside
    the strip's own transform, so the interleaving is forced rather than left to a scheduler."""
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-RACE")
    sql, params = _change(kind, mid)
    _spy_strip(
        monkeypatch, _concurrent_writer(store, tmp_path, sql, params, asyncio.get_running_loop())
    )

    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

    assert result == StripResult()
    # The guard refused the write; no batch failed and was contained with the same end state.
    assert not [r for r in caplog.records if "passed over a batch" in r.getMessage()]
    rec = await _get(store, mid)
    assert rec["raw"] == raw_after  # the other writer's state stands
    assert rec["documents_pruned"] is None
    if kind == "re-pended":
        # raw is unchanged in this case, so prove the other writer committed rather than failed,
        # which the strip would have contained as a skipped row with the same end state.
        [row] = await store.outbox_for(mid)
        assert row["status"] == _PENDING


async def test_the_transform_runs_off_the_event_loop(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: the decrypt, strip and encrypt of a pass run in a worker thread, never on the
    event loop thread."""
    await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-THREAD")
    threads = _spy_strip(monkeypatch, lambda: None)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result.messages_stripped == 1
    assert threads and threading.get_ident() not in threads


async def test_the_scan_reads_candidates_in_bounded_keyset_batches(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: the pass reads at most ``STRIP_BATCH_ROWS`` candidates at a time and walks the
    whole candidate set by ``(received_at, id)``, ties across a batch boundary included, so every
    eligible row is still stripped and counted once. An in-flight row and a row on a keep-forever
    connection, among them, stay as stored."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 2)
    batches: list[int] = []
    real = document_strip.transform_strip_batch

    def spy(cipher: Any, rows: Any, **kwargs: Any) -> Any:
        batches.append(len(rows))
        return real(cipher, rows, **kwargs)

    monkeypatch.setattr(document_strip, "transform_strip_batch", spy)
    eligible = [
        await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=at, control=f"C-B{i}")
        for i, at in enumerate((0.0, 0.0, 0.0, 1.0, 2.0))  # three tie on received_at
    ]
    in_flight = await store.enqueue_message(
        channel_id="IB", raw=MFB64_BODY, deliveries=[("OB", "p")], control_id="C-BINF", now=0.0
    )
    kept = await _delivered(store, channel_id="IB_KEEP", raw=MFB64_BODY, now=0.0, control="C-BK")

    result = await store.strip_embedded_documents(
        older_than=float("-inf"),
        now=PRUNED_AT,
        connection_cutoffs={"IB": 4 * DAY, "IB_KEEP": float("-inf")},
    )

    assert (result.messages_stripped, result.documents_stripped) == (5, 5)
    # Five eligible rows and the keep-forever row pass the loose scan bound; the in-flight row never.
    # PostgreSQL returns the keep-forever row with no body (BACKLOG #5651 step 11), still a row.
    assert batches and max(batches) <= 2 and sum(batches) == 6
    for mid in eligible:
        assert binary.is_document_tombstone((await _get(store, mid))["raw"])
    for mid in (in_flight, kept):
        rec = await _get(store, mid)
        assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None


async def test_a_batch_that_fails_is_passed_over_and_the_scan_goes_on(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5651: a batch whose transform fails is logged and passed over, and the keyset goes
    on past it, so no row can stall the strip for good. The WARNING names the error's type, never
    its text or a byte of a body."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    real = document_strip.transform_strip_batch
    calls: list[int] = []

    def flaky(cipher: Any, rows: Any, **kwargs: Any) -> Any:
        calls.append(len(rows))
        if len(calls) == 1:
            raise RuntimeError("synthetic transform failure SECRET-TEXT")
        return real(cipher, rows, **kwargs)

    monkeypatch.setattr(document_strip, "transform_strip_batch", flaky)
    first = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-F1")
    second = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-F2")

    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

    assert (result.messages_stripped, result.ended_early) == (1, False)
    assert (await _get(store, first))["raw"] == MFB64_BODY  # its batch failed
    assert binary.is_document_tombstone((await _get(store, second))["raw"])  # the scan went on
    [record] = [r for r in caplog.records if "passed over a batch" in r.getMessage()]
    text = record.getMessage()
    assert "RuntimeError" in text and "SECRET-TEXT" not in text and DOC.decode()[:20] not in text


async def test_a_write_that_fails_rolls_back_its_batch_and_the_scan_goes_on(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5651: a batch whose write fails is rolled back whole and counts nothing; the
    keyset moves past it and the next batch is stripped. The ERROR names the error's type, and
    the traceback goes to DEBUG."""
    if not isinstance(store, MessageStore) or type(store) is not MessageStore:
        pytest.skip("drives the SQLite write path")
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    first = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-W1")
    second = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-W2")
    real_commit = store._commit
    commits: list[int] = []

    async def failing_once() -> None:
        # The first batch's commit fails after its UPDATE ran, so the writer transaction must
        # roll that UPDATE back.
        commits.append(1)
        if len(commits) == 1:
            raise RuntimeError("synthetic write failure")
        await real_commit()

    monkeypatch.setattr(store, "_commit", failing_once)

    with caplog.at_level(logging.DEBUG, logger="messagefoundry.store.document_strip"):
        result = await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

    assert (result.messages_stripped, result.ended_early) == (1, False)
    rec = await _get(store, first)
    assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None  # rolled back
    assert binary.is_document_tombstone((await _get(store, second))["raw"])
    warned = [r for r in caplog.records if "passed over a batch" in r.getMessage()]
    assert len(warned) == 1 and "RuntimeError" in warned[0].getMessage()
    assert warned[0].levelno == logging.ERROR
    assert any(r.levelno == logging.DEBUG and r.exc_info for r in caplog.records)


async def test_one_row_that_fails_to_strip_is_skipped(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a row whose own strip raises is logged and skipped; the rows around it are
    still stripped."""
    bad = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-SB1")
    good = await _delivered(store, channel_id="IB", raw=HL7_ED_BODY, now=1.0, control="C-SB2")
    real = binary.strip_documents

    def one_bad(raw: str, **kwargs: Any) -> tuple[str, int, int]:
        if raw == MFB64_BODY:
            raise ValueError("synthetic strip failure")
        return real(raw, **kwargs)

    monkeypatch.setattr(document_strip, "strip_documents", one_bad)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert (result.messages_stripped, result.ended_early) == (1, False)
    assert (await _get(store, bad))["raw"] == MFB64_BODY
    assert (await _get(store, good))["raw"] != HL7_ED_BODY


async def test_a_batch_with_any_verdict_does_not_end_the_call(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: the call ends early only when every row of a batch got no verdict. A batch
    where some rows got one (here refused cells) is not an outage: its no-verdict rows are skipped,
    and the scan goes on."""
    ids = [
        await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=float(i), control=f"C-RS{i}")
        for i in range(5)
    ]
    calls: list[str] = []

    def alternate(*_args: Any, message_id: str, channel_id: str, **_kwargs: Any) -> str:
        calls.append(message_id)
        if ids.index(message_id) % 2:
            raise CellTagError("messages", "raw", message_id, channel_id)
        raise CipherUnavailableError("synthetic: no verdict")

    monkeypatch.setattr(document_strip, "open_message_cell", alternate)
    backend = sys.modules[type(store).__module__]

    async def no_audit(*_args: Any) -> None:
        return None

    monkeypatch.setattr(backend, "report_cell_tag_failures", no_audit)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result == StripResult()  # not ended early
    assert calls == ids


async def test_a_failed_audit_of_refused_cells_still_logs_what_was_committed(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5651: when auditing the refused cells, the pass's last step, raises after its
    batches committed, the part-way WARNING still names what was stripped, and the error
    propagates."""
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-AUD")

    async def broken_report(*_args: Any) -> None:
        raise RuntimeError("synthetic audit failure")

    backend = sys.modules[type(store).__module__]
    monkeypatch.setattr(backend, "report_cell_tag_failures", broken_report)

    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"),
        pytest.raises(RuntimeError, match="synthetic audit"),
    ):
        await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

    assert binary.is_document_tombstone((await _get(store, mid))["raw"])
    [record] = [r for r in caplog.records if "failed part way" in r.getMessage()]
    assert "1 documents in 1 messages" in record.getMessage()


async def test_a_key_service_outage_stops_the_pass(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a batch where at least ``OUTAGE_MIN_ROWS`` rows reached the key service and
    none got a verdict is an outage: the strip call ends after it, rather than failing, and timing
    out, once per row of every later batch. The call returns, flagged ``ended_early``, instead of
    raising."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 3)
    for i in range(5):
        await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=float(i), control=f"C-O{i}")
    calls: list[str] = []

    def unavailable(*_args: Any, message_id: str, **_kwargs: Any) -> str:
        calls.append(message_id)
        raise CipherUnavailableError("synthetic: the key service is unreachable")

    monkeypatch.setattr(document_strip, "open_message_cell", unavailable)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result == StripResult(ended_early=True)
    assert len(calls) == 3  # the first batch only


async def test_one_row_the_key_service_gives_no_verdict_on_is_skipped(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: one row that always gets no verdict (an oversized cell, say) is skipped like
    any unreadable row. It must not end the call, or every later pass would stop at it."""
    bad = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-NV1")
    good = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-NV2")
    from messagefoundry.store.cell_tag import open_message_cell as real

    def one_bad(cipher: Any, column: str, stored: Any, **kwargs: Any) -> Any:
        if kwargs["message_id"] == bad:
            raise CipherUnavailableError("synthetic: no verdict on this one cell")
        return real(cipher, column, stored, **kwargs)

    monkeypatch.setattr(document_strip, "open_message_cell", one_bad)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert (result.messages_stripped, result.ended_early) == (1, False)
    assert (await _get(store, bad))["raw"] == MFB64_BODY
    assert binary.is_document_tombstone((await _get(store, good))["raw"])


async def test_a_row_refused_alone_in_its_batch_is_skipped_and_does_not_end_the_call(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a row the key service always gives no verdict on is skipped, even when it is
    the only row of its batch to reach the service. Fewer than
    ``OUTAGE_MIN_ROWS`` such rows are not an outage, so the scan goes on to the rows after it."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    bad = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-AL1")
    good = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-AL2")
    from messagefoundry.store.cell_tag import open_message_cell as real

    def one_bad(cipher: Any, column: str, stored: Any, **kwargs: Any) -> Any:
        if kwargs["message_id"] == bad:
            raise CipherUnavailableError("synthetic: no verdict on this one cell")
        return real(cipher, column, stored, **kwargs)

    monkeypatch.setattr(document_strip, "open_message_cell", one_bad)

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert (result.messages_stripped, result.ended_early) == (1, False)
    assert binary.is_document_tombstone((await _get(store, good))["raw"])


async def test_a_store_wide_cipher_error_from_encrypt_propagates(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a store-wide fail-closed :class:`CipherError` from ``encrypt``, the AES-GCM
    invocation ceiling here, is not swallowed as one row's failure: it propagates out of the strip,
    so its instruction to rotate the store key reaches the operator."""
    from messagefoundry.store.crypto import CipherError

    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-CEIL")

    def ceiling(*_args: Any, **_kwargs: Any) -> str:
        raise CipherError(
            "AES-GCM invocation ceiling reached for this store's data key; rotate the store "
            "encryption key (`messagefoundry rotate-key`) and restart before encrypting further"
        )

    monkeypatch.setattr(store._cipher, "encrypt", ceiling)

    with pytest.raises(CipherError, match="rotate the store encryption key"):
        await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

    assert (await _get(store, mid))["raw"] == MFB64_BODY


async def test_a_failed_batch_read_ends_the_call_and_counts_as_audited_work() -> None:
    """BACKLOG #5651: a batch read that fails ends the call with ``read_failed`` set. Unlike an
    outage, a database fault is work for the retention audit row, so a pass whose only event it
    was still writes that row, recording it."""
    from messagefoundry.pipeline.retention import RetentionPass

    async def fetch(*_args: Any) -> list[Any]:
        raise RuntimeError("synthetic read failure")

    async def never(*_args: Any) -> list[Any]:
        raise AssertionError("no batch to write")

    async def report(_failures: Any) -> None:
        return None

    result = await document_strip.run_strip_pass(
        IdentityCipher(),
        fetch=fetch,
        write=never,
        report=report,
        now=PRUNED_AT,
        older_than=float("-inf"),
        connection_cutoffs={"IB": 4 * DAY},
        min_bytes=0,
        content_types={},
    )

    assert (result.ended_early, result.read_failed) == (True, True)
    quiet: dict[str, Any] = {
        "messages_purged": 0,
        "dead_purged": 0,
        "state_purged": 0,
        "conn_events_purged": 0,
        "wal_checkpointed": False,
        "vacuumed": False,
        "size_bytes": None,
        "over_limit": False,
    }
    assert RetentionPass(**quiet, documents_strip_read_failed=True).did_work
    assert not RetentionPass(**quiet, documents_strip_ended_early=True).did_work


async def test_a_key_service_outage_ends_only_the_strip_phase_of_a_retention_pass(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: an outage in the strip phase does not fail the retention pass: the pass
    completes and still writes its single ``retention_purge`` audit row, here for a body purge the
    same pass made."""
    # Two days old: past their one-day strip window, inside the three-day body window.
    kept = [
        await _delivered(
            store, channel_id="IB_PRUNE", raw=MFB64_BODY, now=3 * DAY, control=f"O1{i}"
        )
        for i in range(3)
    ]
    # Five days old: its body is purged by the same pass.
    await _delivered(store, channel_id="IB_KEEP", raw=MFB64_BODY, now=0.0, control="O2")
    calls: list[str] = []

    def unavailable(*_args: Any, message_id: str, **_kwargs: Any) -> str:
        calls.append(message_id)
        raise CipherUnavailableError("synthetic: the key service is unreachable")

    monkeypatch.setattr(document_strip, "open_message_cell", unavailable)
    reg = _registry()
    runner = RetentionRunner(
        store,
        RetentionSettings(messages_days=3),
        clock=lambda: 5 * DAY,
        registry_source=lambda: reg,
    )

    result = await runner.run_once()

    assert sorted(calls) == sorted(kept)  # the strip phase ran, and ended at the outage
    assert result.messages_purged == 1 and result.documents_messages_stripped == 0
    assert result.documents_strip_ended_early
    audit = [r for r in await store.list_audit(limit=10) if r["action"] == "retention_purge"]
    assert len(audit) == 1  # written for the body purge
    assert json.loads(audit[0]["detail"])["documents_strip_ended_early"] is True


async def test_an_outage_alone_writes_no_retention_audit_row(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: an early end is not work for the audit row: a pass whose only event is a
    key-service outage in its strip phase writes no audit row, since that row would go through the
    failing key service too. The strip logs the early end at WARNING."""
    for i in range(3):
        await _delivered(store, channel_id="IB_PRUNE", raw=MFB64_BODY, now=0.0, control=f"OA{i}")

    def unavailable(*_args: Any, **_kwargs: Any) -> str:
        raise CipherUnavailableError("synthetic: the key service is unreachable")

    monkeypatch.setattr(document_strip, "open_message_cell", unavailable)
    reg = _registry()
    no_floor = RetentionSettings(
        min_free_disk_mb=0, wal_checkpoint_seconds=0, audit_log_warn_rows=0
    )
    runner = RetentionRunner(store, no_floor, clock=lambda: 5 * DAY, registry_source=lambda: reg)

    result = await runner.run_once()

    assert result.documents_strip_ended_early and not result.did_work
    assert not [r for r in await store.list_audit(limit=10) if r["action"] == "retention_purge"]


def _plain_rows(n: int) -> list[dict[str, Any]]:
    return [
        {"id": f"M-{i}", "channel_id": "IB", "raw": MFB64_BODY, "received_at": float(i)}
        for i in range(n)
    ]


def _keyset_fetch(rows: list[dict[str, Any]]) -> Callable[..., Any]:
    async def fetch(_cutoff: float, after: Any, limit: int) -> list[dict[str, Any]]:
        start = 0 if after is None else [r["id"] for r in rows].index(after[1]) + 1
        return rows[start : start + limit]

    return fetch


async def _run_pass(fetch: Any, write: Any, report: Any, cipher: Any = None) -> StripResult:
    return await document_strip.run_strip_pass(
        IdentityCipher() if cipher is None else cipher,
        fetch=fetch,
        write=write,
        report=report,
        now=PRUNED_AT,
        older_than=float("-inf"),
        connection_cutoffs={"IB": 4 * DAY},
        min_bytes=0,
        content_types={},
    )


async def _no_report(_failures: Any) -> None:
    return None


async def test_two_adjacent_batches_whose_writes_fail_do_not_stop_the_rows_after_them(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5651: writes that fail for reasons of their own rows (a lock timeout on the two
    oldest batches, say) are passed over, and the pass still strips the rows after them: a fault on
    particular rows cannot stop the rows after the failing batch, so a fault at the head of the
    keyset cannot stop every pass at the same place. Each failure is logged at
    ERROR with its type only, and the call is flagged ``write_failed``."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    writes: list[str] = []

    async def locked_head(updates: Any) -> list[Any]:
        writes.append(updates[0].message_id)
        if updates[0].message_id in ("M-0", "M-1"):
            raise sqlite3.OperationalError("lock timeout on this row SECRET-TEXT")
        return list(updates)

    with caplog.at_level(logging.DEBUG, logger="messagefoundry.store.document_strip"):
        result = await _run_pass(_keyset_fetch(_plain_rows(5)), locked_head, _no_report)

    assert writes == ["M-0", "M-1", "M-2", "M-3", "M-4"]
    assert result == StripResult(
        messages_stripped=3,
        documents_stripped=3,
        bytes_reclaimed=result.bytes_reclaimed,
        write_failed=True,
    )
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 2
    assert all("OperationalError" in r.getMessage() for r in errors)
    assert not any("SECRET-TEXT" in r.getMessage() for r in caplog.records)


async def test_a_cipher_error_from_a_batch_write_propagates() -> None:
    """BACKLOG #5651: a store-wide :class:`CipherError` raised by a backend's write is not passed
    over as a failed write: it propagates, so its instruction reaches the operator."""
    from messagefoundry.store.crypto import CipherError

    async def sealing_write(_updates: Any) -> list[Any]:
        raise CipherError("AES-GCM invocation ceiling reached; rotate the store key")

    with pytest.raises(CipherError, match="rotate the store key"):
        await _run_pass(_keyset_fetch(_plain_rows(2)), sealing_write, _no_report)


async def test_a_write_that_returns_none_is_passed_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5651: a backend write that returns something malformed is passed over like any
    other failed batch, and the scan goes on, rather than failing the whole pass."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    writes: list[int] = []

    async def none_once(updates: Any) -> Any:
        writes.append(len(updates))
        return None if len(writes) == 1 else list(updates)

    result = await _run_pass(_keyset_fetch(_plain_rows(3)), none_once, _no_report)

    assert len(writes) == 3
    assert (result.messages_stripped, result.ended_early) == (2, False)


async def test_a_failed_batch_write_is_flagged_but_is_not_audited_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5651: a failed write is passed over and the scan goes on, but the call says a write
    failed. A retention pass records the flag in an audit row it writes, but does not write one for
    it alone: on a read-only store or a full disk that row's insert would fail too."""
    from messagefoundry.pipeline.retention import RetentionPass

    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    writes: list[int] = []

    async def failing_once(updates: Any) -> list[Any]:
        writes.append(len(updates))
        if len(writes) == 1:
            raise RuntimeError("synthetic write failure")
        return list(updates)

    result = await _run_pass(_keyset_fetch(_plain_rows(3)), failing_once, _no_report)

    assert len(writes) == 3
    assert (result.messages_stripped, result.ended_early, result.write_failed) == (2, False, True)
    quiet: dict[str, Any] = {
        "messages_purged": 0,
        "dead_purged": 0,
        "state_purged": 0,
        "conn_events_purged": 0,
        "wal_checkpointed": False,
        "vacuumed": False,
        "size_bytes": None,
        "over_limit": False,
    }
    assert not RetentionPass(**quiet, documents_strip_write_failed=True).did_work


async def test_refused_cells_of_a_batch_whose_transform_raises_are_still_audited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5651: a refused cell found before a store-wide cipher error in the same batch is
    still handed to the audit, not lost with the batch."""
    from messagefoundry.store.crypto import CipherError

    def first_refused(
        _cipher: Any, _column: str, stored: Any, *, message_id: str, channel_id: str
    ) -> str:
        if message_id == "M-0":
            raise CellTagError("messages", "raw", message_id, channel_id)
        return str(stored)

    class Ceiling(IdentityCipher):
        def encrypt(self, *_args: Any, **_kwargs: Any) -> str:
            raise CipherError("AES-GCM invocation ceiling reached; rotate the store key")

    monkeypatch.setattr(document_strip, "open_message_cell", first_refused)
    reported: list[list[Any]] = []

    async def report(failures: list[Any]) -> None:
        reported.append(list(failures))

    async def never(_updates: Any) -> list[Any]:
        raise AssertionError("no batch to write")

    with pytest.raises(CipherError, match="rotate the store key"):
        await _run_pass(_keyset_fetch(_plain_rows(2)), never, report, cipher=Ceiling())

    assert [[f.row_ref for f in r] for r in reported] == [["M-0"]]


async def test_a_failed_batch_read_logs_its_traceback_at_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #5651: the early end on a failed read names the error's type at WARNING, and its
    traceback goes to DEBUG for diagnosis, as a failed batch write's does."""

    async def fetch(*_args: Any) -> list[Any]:
        raise RuntimeError("synthetic read failure")

    async def never(_updates: Any) -> list[Any]:
        raise AssertionError("no batch to write")

    with caplog.at_level(logging.DEBUG, logger="messagefoundry.store.document_strip"):
        result = await _run_pass(fetch, never, _no_report)

    assert result.read_failed
    assert any(r.levelno == logging.DEBUG and r.exc_info for r in caplog.records)


_LOCK_ROW = {"id": "M-LOCK", "channel_id": "IB", "raw": MFB64_BODY, "received_at": 0.0}


class _RecordingPgConn:
    """A stand-in asyncpg connection for the Postgres strip write: it records each statement with
    how deep in a transaction it ran and the timeout it was given. It answers each row's lock
    statement with that row's id where ``locked`` keeps it, and each guarded UPDATE with the ids
    ``landed`` picks from its own."""

    def __init__(
        self,
        landed: Callable[[list[str]], list[str]] | None = None,
        locked: Callable[[list[str]], list[str]] | None = None,
    ) -> None:
        self.calls: list[tuple[str, int, tuple[Any, ...], float | None]] = []
        self.depth = 0
        self.max_depth = 0
        self.isolations: list[str | None] = []
        self._landed = landed or (lambda ids: ids)
        self._locked = locked or (lambda ids: ids)

    def transaction(self, *, isolation: str | None = None) -> Any:
        conn = self
        self.isolations.append(isolation)

        class Txn:
            async def __aenter__(self) -> None:
                conn.depth += 1
                conn.max_depth = max(conn.max_depth, conn.depth)

            async def __aexit__(self, *_exc: object) -> None:
                conn.depth -= 1

        return Txn()

    async def fetchval(self, sql: str, *args: Any, timeout: float | None = None) -> str | None:
        self.calls.append((sql, self.depth, args, timeout))
        return args[0] if self._locked([args[0]]) else None

    async def fetch(self, sql: str, *args: Any, timeout: float | None = None) -> list[Any]:
        self.calls.append((sql, self.depth, args, timeout))
        return [{"id": i} for i in self._landed(list(args[1]))]

    def updates(self) -> list[list[str]]:
        return [list(args[1]) for sql, _, args, _ in self.calls if sql.startswith("UPDATE")]

    def locks(self) -> list[str]:
        return [args[0] for sql, _, args, _ in self.calls if "FOR NO KEY UPDATE" in sql]


def _recording_pg_store(conn: _RecordingPgConn, pages: list[list[Any]]) -> Any:
    from types import SimpleNamespace

    from messagefoundry.store.postgres import PostgresStore

    @contextlib.asynccontextmanager
    async def acquire(**_kwargs: Any) -> AsyncIterator[_RecordingPgConn]:
        yield conn

    async def fetchall(_sql: str, *_args: Any) -> list[Any]:
        return pages.pop(0) if pages else []

    store: Any = object.__new__(PostgresStore)
    store._cipher = IdentityCipher()
    store._settings = SimpleNamespace(command_timeout=30.0)
    store._timed_acquire = acquire
    store._fetchall = fetchall
    return store


async def test_the_postgres_write_locks_in_keyset_order_then_runs_guarded_updates() -> None:
    """BACKLOG #5651 step 12: the Postgres write locks each row of a run of the batch in keyset
    order, one statement per row, then writes the run with one guarded UPDATE rather than one per
    row, all in one READ COMMITTED transaction with no savepoint, so a failure rolls back the whole
    batch. Only the rows the UPDATE returns are counted. The comparand is the SHA-256 of the stored
    cell, so the statement does not also carry the stored cell, and the lock takes only a row whose
    stored cell still has that digest. Each row's lock statement gets one command timeout, as each
    row's UPDATE did before BACKLOG #5651, and the UPDATE one per row it takes. No server runs here, so a
    recording connection stands in for one."""
    import hashlib

    from messagefoundry.store.postgres import _PG_STRIP_LOCK_SQL

    # The guard refuses the second row, as a concurrent writer's change would make it.
    conn = _RecordingPgConn(landed=lambda ids: ids[:1])
    second = {**_LOCK_ROW, "id": "M-LOCK-2"}
    store = _recording_pg_store(conn, [[_LOCK_ROW, second], []])

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result.messages_stripped == 1
    assert conn.isolations == ["read_committed"] and conn.max_depth == 1
    *lock_calls, (sql, in_txn, args, to) = conn.calls
    digest = hashlib.sha256(MFB64_BODY.encode("utf-8")).digest()
    assert lock_calls == [
        (_PG_STRIP_LOCK_SQL, 1, (mid, ["pending", "inflight"], digest), 30.0)
        for mid in ("M-LOCK", "M-LOCK-2")
    ]
    for part in (
        "m.id = $1 AND m.raw <> '' AND m.documents_pruned IS NULL",
        "pg_catalog.sha256(pg_catalog.convert_to(m.raw, 'UTF8')) = $3",
        "NOT EXISTS (SELECT 1 FROM queue",
        "FOR NO KEY UPDATE",
    ):
        assert part in _PG_STRIP_LOCK_SQL
    assert in_txn == 1 and to == 60.0
    assert sql.startswith("UPDATE messages")
    for part in (
        "documents_pruned IS NULL",
        "pg_catalog.sha256(pg_catalog.convert_to(m.raw, 'UTF8')) = u.digest",
        "NOT EXISTS (SELECT 1 FROM queue",
        "RETURNING m.id",
    ):
        assert part in sql
    assert args[1] == ["M-LOCK", "M-LOCK-2"] and args[3] == [digest, digest]
    # Neither array carries the stored cell; the digest stands in for it.
    assert all(MFB64_BODY not in a for a in args if isinstance(a, list))


async def test_the_postgres_scan_applies_each_connections_own_cutoff() -> None:
    """BACKLOG #5651 step 11: the Postgres batch read applies each row's own connection cutoff in
    SQL, as the body purge does, to decide whether it returns the body, so a keep-forever
    connection's rows, and a tighter connection's rows not yet due, come back without one. It is a
    column rather than a filter, so a statement still returns at most a batch of rows."""
    reads: list[tuple[str, tuple[Any, ...]]] = []

    async def fetchall(sql: str, *args: Any) -> list[Any]:
        reads.append((sql, args))
        return []

    store = _recording_pg_store(_RecordingPgConn(), [])
    store._fetchall = fetchall

    await store.strip_embedded_documents(
        older_than=4 * DAY,
        now=PRUNED_AT,
        connection_cutoffs={"IB_KEEP": float("-inf"), "IB_SHORT": DAY},
    )
    [(sql, args)] = reads
    assert (
        "CASE WHEN m.received_at < (CASE m.channel_id WHEN $6 THEN $7::double precision"
        " WHEN $8 THEN $9::double precision ELSE $10::double precision END) THEN m.raw END AS raw"
    ) in sql
    assert sql.index("AS raw") < sql.index(" FROM messages m")
    keep_floor = args[6]
    assert args[5:] == ("IB_KEEP", keep_floor, "IB_SHORT", DAY, 4 * DAY)
    assert keep_floor != float("-inf") and keep_floor < 0

    # No override: the one global cutoff, with no CASE.
    reads.clear()
    await store.strip_embedded_documents(older_than=4 * DAY, now=PRUNED_AT)
    [(sql, args)] = reads
    assert "CASE WHEN m.received_at < $6 THEN m.raw END AS raw" in sql and args[5:] == (4 * DAY,)


async def test_the_postgres_write_splits_a_batch_by_size_in_one_transaction() -> None:
    """BACKLOG #5651: a batch of large bodies is written in several runs, each locked row by row,
    then written by one guarded UPDATE under the size cap on stored and new cells, all in the batch's one transaction, so no
    statement nears PostgreSQL's 1 GiB limit on an array or a message, or hashes an unbounded
    amount within one timeout. A row over the cap still goes alone."""
    rows = [{**_LOCK_ROW, "id": f"M-{i}"} for i in range(5)]

    # Measure one row's stored and new cells, then cap a run at room for two rows, not three.
    probe = _RecordingPgConn()
    await _recording_pg_store(probe, [[rows[0]]]).strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )
    one = len(MFB64_BODY) + len(probe.calls[-1][2][2][0])

    conn = _RecordingPgConn()
    store = _recording_pg_store(conn, [list(rows)])
    store._STRIP_WRITE_CHARS = int(2.5 * one)
    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result.messages_stripped == 5
    assert conn.updates() == [["M-0", "M-1"], ["M-2", "M-3"], ["M-4"]]
    assert all(depth == 1 for _, depth, _, _ in conn.calls) and conn.isolations == [
        "read_committed"
    ]
    # Each row of a run is locked by its own statement right before the run's UPDATE, in the
    # batch's order.
    kinds = ["lock" if "FOR NO KEY UPDATE" in sql else "update" for sql, *_ in conn.calls]
    assert kinds == ["lock", "lock", "update"] * 2 + ["lock", "update"]
    assert conn.locks() == [f"M-{i}" for i in range(5)]
    # Each lock statement gets one command timeout; the UPDATE one per row of its run.
    assert [c[3] for c in conn.calls] == [30.0, 30.0, 60.0, 30.0, 30.0, 60.0, 30.0, 30.0]

    # A cap smaller than one row: each row is still written, alone, and none is dropped.
    conn = _RecordingPgConn()
    store = _recording_pg_store(conn, [list(rows)])
    store._STRIP_WRITE_CHARS = 1
    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )
    assert result.messages_stripped == 5
    assert conn.updates() == [[f"M-{i}"] for i in range(5)]


async def test_the_postgres_write_updates_only_the_rows_its_lock_returned() -> None:
    """BACKLOG #5651: the guarded UPDATE takes only the ids the run's lock statements returned, so
    a row the lock skipped is not written, and no row outside the locked set can make the UPDATE
    wait. A run whose rows the lock all skipped issues no UPDATE."""
    rows = [{**_LOCK_ROW, "id": f"M-{i}"} for i in range(3)]

    conn = _RecordingPgConn(locked=lambda ids: [i for i in ids if i != "M-1"])
    store = _recording_pg_store(conn, [list(rows)])
    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )
    assert result.messages_stripped == 2
    assert conn.updates() == [["M-0", "M-2"]]
    [(_, _, args, to)] = [c for c in conn.calls if c[0].startswith("UPDATE")]
    assert len(args[2]) == len(args[3]) == 2 and to == 60.0
    assert conn.locks() == ["M-0", "M-1", "M-2"]

    conn = _RecordingPgConn(locked=lambda _ids: [])
    store = _recording_pg_store(conn, [list(rows)])
    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )
    assert result.messages_stripped == 0
    assert conn.updates() == [] and conn.locks() == ["M-0", "M-1", "M-2"]


# --- live PostgreSQL only: the scan plan, the lock waits and the replay window (BACKLOG #5651) ---


@pytest.fixture
async def pg_store(tmp_path: Any) -> AsyncIterator[Any]:
    if not os.getenv("MEFOR_TEST_POSTGRES"):
        pytest.skip("set MEFOR_TEST_POSTGRES=1 (+ MEFOR_STORE_* env) to run the live Postgres case")
    s = await _open_postgres(tmp_path)
    yield s
    await s.close()


def _plan_nodes(plan: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield plan
    for child in plan.get("Plans", []):
        yield from _plan_nodes(child)


def _ordered_by_keyset(node: dict[str, Any]) -> bool:
    """Whether a plan node hands its rows on in ``(received_at, id)`` order: a Sort on those keys,
    or a forward scan of ``ix_messages_received``."""
    if node["Node Type"] == "Sort":
        return [k.split(".")[-1] for k in node["Sort Key"]] == ["received_at", "id"]
    return (
        node["Node Type"] in ("Index Scan", "Index Only Scan")
        and node.get("Index Name") == "ix_messages_received"
        and node.get("Scan Direction") == "Forward"
    )


async def test_the_postgres_scan_stays_in_keyset_order(
    pg_store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: the read must come off ``ix_messages_received`` in key order with no Sort,
    whatever the connection cutoffs: a plan on a ``channel_id`` index sorts each batch, and then
    every batch re-reads all the remaining rows of those connections. The write locks one row per
    statement, in the batch's order, so its order is the read's. Read with EXPLAIN on a live
    server, over sparse rows on a connection given a finite cutoff among keep-forever rows, as a
    custom plan and as the generic plan a cached prepared statement may switch to. The rows and
    their statistics are removed after, so later cases on the shared database do not plan on them."""
    reads: list[tuple[str, tuple[Any, ...]]] = []

    async def no_rows(sql: str, *args: Any) -> list[Any]:
        reads.append((sql, args))
        return []

    monkeypatch.setattr(pg_store, "_fetchall", no_rows)
    for older_than, cutoffs in (
        (float("-inf"), {"IB_DOCS": 1e12}),
        (float("-inf"), {"IB_DOCS": 1e12, "IB_KEEP": float("-inf")}),
        (1e12, {"IB_KEEP": float("-inf")}),
    ):
        await pg_store.strip_embedded_documents(
            older_than=older_than, now=PRUNED_AT, connection_cutoffs=cutoffs
        )
    assert len(reads) == 3

    plans: list[dict[str, Any]] = []
    async with pg_store._pool.acquire() as conn:
        try:
            await conn.execute(
                "INSERT INTO messages(id, channel_id, received_at, raw, status)"
                " SELECT 'P' || lpad(g::text, 7, '0'),"
                " CASE WHEN g % 200 = 0 THEN 'IB_DOCS' ELSE 'IB_KEEP' END, g::float8,"
                " repeat('x', 200), 'processed' FROM generate_series(1, 100000) g"
            )
            await conn.execute("ANALYZE messages")
            await conn.execute("ANALYZE queue")
            # A cached prepared statement may switch to a generic plan, made with its parameters
            # unknown; force_generic_plan makes EXECUTE use that plan whatever values it is given.
            for sql, args in reads:
                # A prepared statement outlives a rolled-back transaction, so it is deallocated
                # after the transaction ends: inside it, a failed EXPLAIN would leave the
                # transaction aborted, and the DEALLOCATE's own error would replace EXPLAIN's.
                prepared = False
                try:
                    async with conn.transaction():
                        explained = await conn.fetchval(f"EXPLAIN (FORMAT JSON) {sql}", *args)
                        plans.append(json.loads(explained)[0]["Plan"])
                        await conn.execute("SET LOCAL plan_cache_mode = force_generic_plan")
                        await conn.execute(f"PREPARE strip_plan_5651 AS {sql}")
                        prepared = True
                        nulls = ", ".join(["NULL"] * len(args))
                        explained = await conn.fetchval(
                            f"EXPLAIN (FORMAT JSON) EXECUTE strip_plan_5651({nulls})"
                        )
                finally:
                    if prepared:
                        await conn.execute("DEALLOCATE strip_plan_5651")
                plans.append(json.loads(explained)[0]["Plan"])
        finally:
            await conn.execute("DELETE FROM messages WHERE id LIKE 'P%'")
            await conn.execute("ANALYZE messages")

    assert len(plans) == 6
    for plan in plans:
        nodes = list(_plan_nodes(plan))
        assert not [n for n in nodes if n["Node Type"] == "Sort"], plan
        assert any(_ordered_by_keyset(n) for n in nodes), plan


async def _waits_on(probe: Any, holder: int) -> int:
    """How many sessions wait on a lock that ``holder``'s session holds, in a statement on
    ``messages``: the strip's write, in these cases."""
    return int(
        await probe.fetchval(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
            " AND $1 = ANY(pg_blocking_pids(pid)) AND query LIKE '%messages%'",
            holder,
        )
    )


async def test_a_replay_holding_the_row_when_the_postgres_write_starts_wins(
    pg_store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a replay that has re-pended a message's queue row, and holds the message row,
    when the strip comes to write that row back must win once it commits. A guarded UPDATE that
    began before the replay committed re-checks only the row it waited for, not the queue, so it
    would strip the body the replay is about to re-process. The write locks first, so its UPDATE
    starts after the replay commits and its in-flight check sees the pending row. The strip's
    transform waits for the replay to hold the row, so the interleaving is forced."""
    store = pg_store
    mid = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-REPLAY")
    loop = asyncio.get_running_loop()
    read_done = asyncio.Event()
    replay_holds = threading.Event()
    real = document_strip.transform_strip_batch

    def after_read(cipher: Any, rows: Any, **kwargs: Any) -> Any:
        loop.call_soon_threadsafe(read_done.set)
        if not replay_holds.wait(30):
            pytest.fail("the replay never took the message row")
        return real(cipher, rows, **kwargs)

    monkeypatch.setattr(document_strip, "transform_strip_batch", after_read)
    strip = asyncio.create_task(
        store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )
    )
    try:
        await asyncio.wait_for(read_done.wait(), 30)
        async with store._pool.acquire() as replay, store._pool.acquire() as probe:
            tx = replay.transaction()
            await tx.start()
            try:
                # The replay's own order: the queue row first, then the message row.
                await replay.execute(
                    "UPDATE queue SET status=$1 WHERE message_id=$2", _PENDING, mid
                )
                await replay.execute("UPDATE messages SET status='routed' WHERE id=$1", mid)
                holder = await replay.fetchval("SELECT pg_backend_pid()")
                replay_holds.set()
                # Only the strip's own write waiting on the replay's session counts.
                waiting = 0
                for _ in range(600):
                    waiting = await _waits_on(probe, holder)
                    if waiting or strip.done():
                        break
                    await asyncio.sleep(0.05)
                assert waiting, "the strip's write never waited on the row the replay holds"
            except BaseException:
                await tx.rollback()
                raise
            await tx.commit()
        result = await asyncio.wait_for(strip, 30)
    finally:
        replay_holds.set()
        if not strip.done():
            strip.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await strip

    assert result.messages_stripped == 0
    rec = await _get(store, mid)
    assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None
    [row] = await store.outbox_for(mid)
    assert row["status"] == _PENDING


async def test_a_row_the_postgres_lock_skipped_is_not_written(
    pg_store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: a row the write's lock statement skips is not written by the run's UPDATE,
    even when it could be by the time the UPDATE runs. One row's queue row is in flight, committed,
    when each lock statement runs, so its lock skips it; it is settled again, committed, before the
    UPDATE.
    An UPDATE that took every id in the run would strip it unlocked; this one leaves it."""
    from messagefoundry.store.postgres import _PG_STRIP_LOCK_SQL

    store = pg_store
    skipped = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-SKIP")
    kept = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-LOCKED")
    [before] = await store.outbox_for(skipped)
    settled = before["status"]
    real_acquire = store._timed_acquire

    async def set_status(status: str) -> None:
        async with store._pool.acquire() as other:
            await other.execute("UPDATE queue SET status=$1 WHERE message_id=$2", status, skipped)

    class Conn:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        async def fetchval(self, sql: str, *args: Any, **kwargs: Any) -> Any:
            if sql != _PG_STRIP_LOCK_SQL:
                return await self._inner.fetchval(sql, *args, **kwargs)
            await set_status(OutboxStatus.INFLIGHT.value)
            try:
                return await self._inner.fetchval(sql, *args, **kwargs)
            finally:
                await set_status(settled)

    @contextlib.asynccontextmanager
    async def acquire(**kwargs: Any) -> AsyncIterator[Any]:
        async with real_acquire(**kwargs) as conn:
            yield Conn(conn)

    monkeypatch.setattr(store, "_timed_acquire", acquire)
    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result.messages_stripped == 1
    rec = await _get(store, skipped)
    assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None
    [row] = await store.outbox_for(skipped)
    assert row["status"] == settled
    assert (await _get(store, kept))["documents_pruned"] == PRUNED_AT


_WAIT_TIMEOUT = 3  # seconds: the strip's command timeout in the live wait cases


async def _strip_with_held_rows(
    store: Any, holds: list[float]
) -> tuple[Any, list[float], list[str]]:
    """Strip a batch of ``len(holds)`` rows while another session holds each row's lock, under a
    command timeout of :data:`_WAIT_TIMEOUT`. Each holder releases its row ``holds[i]`` timeouts
    after the strip's write starts waiting on it, in the batch's order. Returns the strip's result,
    how long each observed wait lasted in seconds, and the rows' ids."""
    store._settings = store._settings.model_copy(update={"command_timeout": _WAIT_TIMEOUT})
    mids = [
        await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=float(i), control=f"C-W{i}")
        for i in range(len(holds))
    ]
    loop = asyncio.get_running_loop()
    waited: list[float] = []
    committed: list[Any] = []
    async with contextlib.AsyncExitStack() as stack:
        probe = await stack.enter_async_context(store._pool.acquire())
        holders: list[tuple[Any, int]] = []
        for mid in mids:
            conn = await stack.enter_async_context(store._pool.acquire())
            tx = conn.transaction()
            await tx.start()
            stack.push_async_callback(_rollback_unless_committed, tx, committed)
            await conn.execute("SELECT 1 FROM messages WHERE id=$1 FOR NO KEY UPDATE", mid)
            holders.append((tx, conn.get_server_pid()))
        strip = asyncio.create_task(
            store.strip_embedded_documents(
                older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
            )
        )
        try:
            for (tx, pid), hold in zip(holders, holds, strict=True):
                # Release this row only once the strip's write is waiting on its holder.
                while not strip.done():
                    if await _waits_on(probe, pid):
                        break
                    await asyncio.sleep(0.01)
                if strip.done():
                    break
                began = loop.time()
                await asyncio.sleep(hold * _WAIT_TIMEOUT)
                await tx.commit()
                committed.append(tx)
                waited.append(loop.time() - began)
            result = await asyncio.wait_for(strip, 30)
        finally:
            if not strip.done():
                strip.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await strip
    return result, waited, mids


async def test_postgres_lock_waits_that_add_up_past_the_command_timeout_still_strip(
    pg_store: Any,
) -> None:
    """BACKLOG #5651: before #5651 each row's guarded UPDATE waited for its row under its own
    command timeout, so a batch whose rows each wait under the timeout is stripped whole, even
    when the waits together pass it. The write must strip every such row too, so each row's lock
    is its own statement with its own command timeout. Three other sessions each hold one row of
    the batch and release it half a timeout after the strip starts waiting on it, so each wait is
    under the timeout, with room for a slow runner, and the three together are about 1.5
    timeouts."""
    result, waited, mids = await _strip_with_held_rows(pg_store, [0.5, 0.5, 0.5])

    # Every row main would strip under these waits is stripped.
    assert result.messages_stripped == 3, waited
    for mid in mids:
        assert (await _get(pg_store, mid))["documents_pruned"] == PRUNED_AT
    # The setup did what it says: three waits, each under the timeout, together past it.
    assert len(waited) == 3 and all(w < _WAIT_TIMEOUT for w in waited), waited
    assert sum(waited) > _WAIT_TIMEOUT, waited


async def test_a_postgres_row_held_past_the_command_timeout_fails_the_batch(
    pg_store: Any,
) -> None:
    """BACKLOG #5651, the negative control of the case above: one row held past the command
    timeout fails the batch's write, as its own UPDATE's timeout did before #5651, even though
    the run's three waits together are under three timeouts. A bound shared by the run would let
    it through. Nothing is stripped, and the write is flagged failed."""
    result, waited, mids = await _strip_with_held_rows(pg_store, [0.2, 1.5, 0.2])

    assert result.messages_stripped == 0 and result.write_failed, waited
    for mid in mids:
        assert (await _get(pg_store, mid))["documents_pruned"] is None
    assert waited[0] < _WAIT_TIMEOUT < waited[1], waited


async def _rollback_unless_committed(tx: Any, committed: list[Any]) -> None:
    """End a holder's transaction the test did not commit, so its row lock never outlives it."""
    if tx not in committed:
        await tx.rollback()


async def test_the_sqlserver_write_rolls_back_the_whole_batch_on_a_failure() -> None:
    """BACKLOG #5651: the SQL Server write takes no row locks and catches no per-row error: a
    failed UPDATE rolls back the whole batch and counts nothing, and the pass goes on. No server
    runs here, so a recording cursor stands in for one."""
    from messagefoundry.store.sqlserver import SqlServerStore

    events: list[str] = []

    class Cur:
        async def execute(self, sql: str, _params: Any = ()) -> None:
            events.append(sql)
            raise RuntimeError("synthetic write failure")

        async def fetchall(self) -> list[Any]:
            return []

    @contextlib.asynccontextmanager
    async def acquire() -> AsyncIterator[object]:
        yield object()

    @contextlib.asynccontextmanager
    async def cursor(_conn: object) -> AsyncIterator[Cur]:
        yield Cur()

    async def commit(_conn: object) -> None:
        events.append("COMMIT")

    async def rollback(_conn: object, **_kwargs: Any) -> None:
        events.append("ROLLBACK")

    pages = [[dict(_LOCK_ROW), {**_LOCK_ROW, "id": "M-LOCK-2"}], []]

    async def fetchall(_sql: str, _params: Any = ()) -> list[dict[str, Any]]:
        return pages.pop(0)

    store: Any = object.__new__(SqlServerStore)
    store._cipher = IdentityCipher()
    store._acquire = acquire
    store._cursor = cursor
    store._commit = commit
    store._rollback_or_discard = rollback
    store._fetchall = fetchall

    result = await store.strip_embedded_documents(
        older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
    )

    assert result == StripResult(write_failed=True)
    assert len(events) == 2 and events[0].startswith("UPDATE messages") and events[1] == "ROLLBACK"


def test_a_row_read_without_a_body_is_skipped_alone(caplog: pytest.LogCaptureFixture) -> None:
    """BACKLOG #5651: the PostgreSQL read returns no body for a row not past its own cutoff, and
    cutoff_for skips such a row first. Where the two disagree, the bodiless row is logged and
    skipped on its own, and the rest of the batch is still stripped."""
    rows = [
        {"id": "M-NULL", "channel_id": "IB", "raw": None, "received_at": 0.0},
        {"id": "M-BODY", "channel_id": "IB", "raw": MFB64_BODY, "received_at": 0.0},
    ]
    with caplog.at_level(logging.WARNING, logger=document_strip.__name__):
        batch = document_strip.transform_strip_batch(
            IdentityCipher(),
            rows,
            now=PRUNED_AT,
            older_than=1.0,
            connection_cutoffs=None,
            min_bytes=0,
            content_types={},
        )

    assert [u.message_id for u in batch.updates] == ["M-BODY"]
    assert "document strip skipped message M-NULL: the read returned no body" in caplog.text


def test_a_refused_cell_is_returned_with_its_traceback_cleared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5651: a refused cell's error is returned, not raised, so its traceback is cleared;
    its frames would otherwise keep the batch's bodies alive until the pass ends."""

    def refused(*_args: Any, message_id: str, channel_id: str, **_kwargs: Any) -> str:
        raise CellTagError("messages", "raw", message_id, channel_id)

    monkeypatch.setattr(document_strip, "open_message_cell", refused)
    rows = [{"id": "M-1", "channel_id": "IB", "raw": "sealed", "received_at": 0.0}]

    batch = document_strip.transform_strip_batch(
        IdentityCipher(),
        rows,
        now=PRUNED_AT,
        older_than=1.0,
        connection_cutoffs=None,
        min_bytes=0,
        content_types={},
    )

    assert (batch.updates, batch.unwritable, batch.outage) == ([], [], False)
    [failure] = batch.refused
    assert failure.__traceback__ is None


# --- AC-5: one audit row per pass via the runner, recording counts -------------


def _registry(min_bytes: int | None = None) -> Registry:
    """A registry with one inbound that opts into document pruning (1-day window) and one that does not
    (None = never strip) — resolved each pass by the runner."""
    reg = Registry()
    reg.add_inbound(
        build_inbound_connection(
            "IB_PRUNE",
            MLLP(port=2700),
            router="r",
            prune_documents_after=1,
            prune_documents_min_bytes=min_bytes,
        )
    )
    reg.add_inbound(build_inbound_connection("IB_KEEP", MLLP(port=2701), router="r"))  # never
    return reg


async def test_a_failed_strip_write_reaches_the_audit_row_across_threshold_groups(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5651: ``write_failed`` from any strip call of the pass, not only the last, reaches
    the pass result and the audit row it writes."""
    parts = iter(
        [StripResult(messages_stripped=1, documents_stripped=1, write_failed=True), StripResult()]
    )

    async def strip(**_kwargs: Any) -> StripResult:
        return next(parts)

    monkeypatch.setattr(store, "strip_embedded_documents", strip)
    reg = Registry()
    for port, (name, min_bytes) in enumerate((("IB_A", 0), ("IB_B", 10)), start=2702):
        reg.add_inbound(
            build_inbound_connection(
                name,
                MLLP(port=port),
                router="r",
                prune_documents_after=1,
                prune_documents_min_bytes=min_bytes,
            )
        )
    runner = RetentionRunner(
        store, RetentionSettings(), clock=lambda: 5 * DAY, registry_source=lambda: reg
    )

    result = await runner.run_once()

    assert result.documents_strip_write_failed
    audit = [r for r in await store.list_audit(limit=10) if r["action"] == "retention_purge"]
    assert len(audit) == 1
    assert json.loads(audit[0]["detail"])["documents_strip_write_failed"] is True


async def test_audit_records_strip_counts(store: MessageStore) -> None:
    """AC-5: a strip pass writes EXACTLY ONE ``retention_purge`` audit row recording the per-connection
    windows + counts (documents stripped / bytes reclaimed) and NO message content (no PHI)."""
    pruned = await _delivered(store, channel_id="IB_PRUNE", raw=MFB64_BODY, now=0.0, control="A-P")
    kept = await _delivered(store, channel_id="IB_KEEP", raw=MFB64_BODY, now=0.0, control="A-K")

    reg = _registry()
    runner = RetentionRunner(
        store,
        RetentionSettings(),  # NO global retention — document pruning is purely per-connection
        clock=lambda: 5 * DAY,
        registry_source=lambda: reg,
    )

    result = await runner.run_once()

    assert result.documents_messages_stripped == 1 and result.documents_stripped == 1
    assert result.documents_bytes_reclaimed > 0
    # IB_PRUNE stripped on its 1-day window; IB_KEEP (no window) untouched.
    assert binary.is_document_tombstone((await _get(store, pruned))["raw"])
    assert (await _get(store, kept))["raw"] == MFB64_BODY

    audit = [r for r in await store.list_audit(limit=10) if r["action"] == "retention_purge"]
    assert len(audit) == 1  # exactly one row per pass
    detail = json.loads(audit[0]["detail"])
    assert detail["document_prune_overrides"] == {"IB_PRUNE": 1}  # the per-connection window
    assert detail["documents_stripped"] == 1 and detail["documents_messages_stripped"] == 1
    assert detail["documents_bytes_reclaimed"] > 0
    # No message content / PHI in the audit detail.
    assert DOC.decode() not in audit[0]["detail"]


async def test_runner_enabled_for_document_pruning_only(store: MessageStore) -> None:
    """The runner starts (``enabled``) when an inbound sets ``prune_documents_after`` even with NO
    ``[retention]`` settings — document pruning has no global window."""
    reg = _registry()
    # The low-disk floor (BACKLOG #290) is turned off here: it ships on and enables the runner on a
    # SQLite store by itself, which would make both assertions below say nothing about pruning. The
    # hourly WAL truncate ships on too since vault BACKLOG #2619, and is turned off for the same reason.
    # So does the audit-log growth warning since BACKLOG #1421, on every backend.
    no_floor = RetentionSettings(
        min_free_disk_mb=0, wal_checkpoint_seconds=0, audit_log_warn_rows=0
    )
    runner = RetentionRunner(store, no_floor, clock=lambda: 5 * DAY, registry_source=lambda: reg)
    assert runner.enabled is True

    # And with neither global retention nor any document-prune window, it is disabled.
    empty = Registry()
    empty.add_inbound(build_inbound_connection("IB", MLLP(port=2702), router="r"))
    off = RetentionRunner(store, no_floor, clock=lambda: 5 * DAY, registry_source=lambda: empty)
    assert off.enabled is False


# --- BACKLOG #5651, PR 2922's closing steps 1 (the breaker), 10, 17 and 21 --------------------


async def test_batch_writes_failing_in_a_row_end_the_call(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a write fault that hits every batch (a full disk, a read-only store) has no
    breaker, so the call re-seals every candidate in the store for nothing and logs one ERROR per
    batch (closing step 1). It ends after ``WRITE_FAULT_MAX_BATCHES`` failed writes in a row."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    writes: list[str] = []

    async def read_only(updates: Any) -> list[Any]:
        writes.append(updates[0].message_id)
        raise sqlite3.OperationalError("attempt to write a readonly database")

    with caplog.at_level(logging.WARNING, logger="messagefoundry.store.document_strip"):
        result = await _run_pass(_keyset_fetch(_plain_rows(8)), read_only, _no_report)

    assert len(writes) == document_strip.WRITE_FAULT_MAX_BATCHES
    assert result == StripResult(ended_early=True, write_failed=True)
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == document_strip.WRITE_FAULT_MAX_BATCHES
    [early] = [r.getMessage() for r in caplog.records if "ended early" in r.getMessage()]
    assert "batch writes in a row failed" in early and "OperationalError" in early


async def test_a_write_that_lands_resets_the_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for the breaker: failures on particular rows, broken up by writes that land,
    never add up to it, so the scan reaches the end of the keyset."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    below = document_strip.WRITE_FAULT_MAX_BATCHES - 1
    failing = {f"M-{i}" for i in range(8) if i % (below + 1) != below}
    writes: list[str] = []

    async def some_rows_locked(updates: Any) -> list[Any]:
        writes.append(updates[0].message_id)
        if updates[0].message_id in failing:
            raise sqlite3.OperationalError("lock timeout on this row")
        return list(updates)

    result = await _run_pass(_keyset_fetch(_plain_rows(8)), some_rows_locked, _no_report)

    assert len(writes) == 8
    assert (result.ended_early, result.write_failed) == (False, True)
    assert result.messages_stripped == 8 - len(failing)


class _Row(dict[str, Any]):
    """A candidate row a weak reference can watch."""


async def test_a_call_holds_one_batch_of_bodies_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """RED when: the previous batch's rows and write-backs are still referenced while the next
    batch is read, so a call holds two batches of bodies at once (closing step 10)."""
    import gc
    import weakref

    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 2)
    watched: list[weakref.ref[Any]] = []
    alive_at_each_read: list[int] = []

    async def fetch(_cutoff: float, after: Any, limit: int) -> list[_Row]:
        # A real backend's read gives the loop turns, which drop asyncio's own hold on the last
        # worker thread's result; only the strip's own references are left to measure.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        gc.collect()
        alive_at_each_read.append(sum(ref() is not None for ref in watched))
        start = 0 if after is None else int(after[1].removeprefix("M-")) + 1
        rows = [
            _Row(id=f"M-{i}", channel_id="IB", raw=MFB64_BODY, received_at=float(i))
            for i in range(start, min(start + limit, 6))
        ]
        watched.extend(weakref.ref(row) for row in rows)
        return rows

    async def write(updates: Any) -> list[Any]:
        watched.extend(weakref.ref(u) for u in updates)
        return list(updates)

    result = await _run_pass(fetch, write, _no_report)

    assert result.messages_stripped == 6
    # Rows and write-backs were watched from the first batch on; none outlived its batch.
    assert len(alive_at_each_read) == 4 and len(watched) == 12
    assert alive_at_each_read == [0, 0, 0, 0]


async def test_the_guard_compares_sealed_cells_on_a_keyed_store(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the compare-and-swap is only ever run keyless, comparing plaintext (closing step
    17). On a keyed store every cell is sealed under its row's AAD with a fresh nonce, so a key
    rotation that re-seals the same body leaves a different cell. The guard must refuse the
    strip's write-back over it, and with no concurrent writer it must still strip."""
    from messagefoundry.store.cell_tag import message_cell_aad
    from messagefoundry.store.crypto import generate_key, make_cipher

    store = await MessageStore.open(tmp_path / _DB_NAME, cipher=make_cipher(generate_key()))
    try:
        raced = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=0.0, control="C-K1")
        alone = await _delivered(store, channel_id="IB", raw=MFB64_BODY, now=1.0, control="C-K2")
        with contextlib.closing(sqlite3.connect(tmp_path / _DB_NAME)) as db:
            [sealed_before] = db.execute("SELECT raw FROM messages WHERE id=?", (raced,)).fetchone()
        assert sealed_before != MFB64_BODY  # sealed, so the guard compares ciphertext
        aad = message_cell_aad("raw", message_id=raced, channel_id="IB")
        resealed = store.cipher().encrypt(MFB64_BODY, aad=aad)  # same body, fresh nonce
        assert resealed != sealed_before
        resealed_once = _concurrent_writer(
            store,
            tmp_path,
            "UPDATE messages SET raw=? WHERE id=?",
            (resealed, raced),
            asyncio.get_running_loop(),
        )
        _spy_strip(monkeypatch, resealed_once)

        result = await store.strip_embedded_documents(
            older_than=float("-inf"), now=PRUNED_AT, connection_cutoffs={"IB": 4 * DAY}
        )

        assert result.messages_stripped == 1  # the row nobody else touched
        with contextlib.closing(sqlite3.connect(tmp_path / _DB_NAME)) as db:
            [raw_after] = db.execute("SELECT raw FROM messages WHERE id=?", (raced,)).fetchone()
        assert raw_after == resealed  # the rotation's cell stands
        rec = await _get(store, raced)
        assert rec["raw"] == MFB64_BODY and rec["documents_pruned"] is None
        stripped = await _get(store, alone)
        assert stripped["documents_pruned"] == PRUNED_AT and stripped["raw"] != MFB64_BODY
    finally:
        await store.close()


class _FailingSetupStore:
    """A server store whose setup fails, and whose close then fails too."""

    def __init__(self) -> None:
        self.close_calls = 0
        self._pool = self

    @contextlib.asynccontextmanager
    async def acquire(self) -> AsyncIterator[Any]:
        raise RuntimeError("SETUP-FAILED")
        yield  # pragma: no cover - makes this an async generator

    async def close(self) -> None:
        self.close_calls += 1
        raise RuntimeError("CLOSE-FAILED")


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_a_failed_server_fixture_setup_closes_and_raises_the_setup_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, backend: str
) -> None:
    """RED when: a server fixture's setup fails and its close then fails too, and the close error
    replaces the setup error the run reports (closing step 21). Runs with no server: the store's
    ``open`` is replaced, so only the fixture's own failure branch is exercised."""
    from messagefoundry.store import postgres, sqlserver

    fake = _FailingSetupStore()

    async def fake_open(_settings: Any) -> _FailingSetupStore:
        return fake

    if backend == "postgres":
        monkeypatch.setattr(postgres.PostgresStore, "open", fake_open)
        opener = _open_postgres
    else:
        monkeypatch.setattr(sqlserver.SqlServerStore, "open", fake_open)
        opener = _open_sqlserver
    with caplog.at_level(logging.WARNING), pytest.raises(RuntimeError, match="SETUP-FAILED"):
        await opener(None)
    assert fake.close_calls == 1
    assert any("CLOSE-FAILED" in r.getMessage() for r in caplog.records)


async def test_the_breaker_does_not_trip_on_the_last_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    """A third failed write on a short, last batch: the scan did reach its end, so the call does
    not report an early end, and a retention pass goes on to its other thresholds."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 2)
    writes: list[int] = []

    async def read_only(updates: Any) -> list[Any]:
        writes.append(len(updates))
        raise sqlite3.OperationalError("attempt to write a readonly database")

    result = await _run_pass(_keyset_fetch(_plain_rows(5)), read_only, _no_report)

    assert writes == [2, 2, 1]
    assert result == StripResult(write_failed=True)


async def test_the_breaker_does_not_trip_on_a_full_last_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: a third failed write on a FULL last batch, at a candidate count that is an exact
    multiple of the batch size, reports an early end the scan did not have (BACKLOG #5651)."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 2)
    writes: list[int] = []

    async def read_only(updates: Any) -> list[Any]:
        writes.append(len(updates))
        raise sqlite3.OperationalError("attempt to write a readonly database")

    result = await _run_pass(_keyset_fetch(_plain_rows(6)), read_only, _no_report)

    assert writes == [2, 2, 2]
    assert result == StripResult(write_failed=True)


async def test_a_committed_write_with_a_malformed_return_resets_the_breaker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: a write that returned, so committed, but returned something malformed leaves the
    failure count standing, so fail, fail, malformed, fail ends the call though a write landed in
    between (BACKLOG #5651)."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    outcomes = ["fail", "fail", "malformed", "fail", "ok", "ok"]
    writes: list[str] = []

    async def mixed(updates: Any) -> Any:
        outcome = outcomes[len(writes)]
        writes.append(outcome)
        if outcome == "fail":
            raise sqlite3.OperationalError("lock timeout on this row")
        return None if outcome == "malformed" else list(updates)

    result = await _run_pass(_keyset_fetch(_plain_rows(6)), mixed, _no_report)

    assert writes == outcomes
    assert (result.ended_early, result.write_failed, result.messages_stripped) == (False, True, 2)


async def test_a_batch_with_nothing_to_write_breaks_a_run_of_failed_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: write failures far apart across the keyset, with batches between them that had
    nothing to write, add up to the breaker and end the call (BACKLOG #5651). Only consecutive
    batches that write count."""
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    has_document = [True, True, False, True, False, True, True]
    rows = [
        {
            "id": f"M-{i}",
            "channel_id": "IB",
            "raw": MFB64_BODY if doc else _BASE_HL7 + "\r",
            "received_at": float(i),
        }
        for i, doc in enumerate(has_document)
    ]
    writes: list[str] = []

    async def locked_rows(updates: Any) -> list[Any]:
        writes.append(updates[0].message_id)
        if updates[0].message_id != "M-6":
            raise sqlite3.OperationalError("lock timeout on this row")
        return list(updates)

    result = await _run_pass(_keyset_fetch(rows), locked_rows, _no_report)

    assert writes == ["M-0", "M-1", "M-3", "M-5", "M-6"]
    assert (result.ended_early, result.write_failed, result.messages_stripped) == (False, True, 1)


async def test_consecutive_writing_batches_that_fail_still_trip_the_breaker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control: three writing batches in a row that fail, with a later batch to read, end the
    # call, and the rows after them are not written.
    monkeypatch.setattr(document_strip, "STRIP_BATCH_ROWS", 1)
    writes: list[str] = []

    async def read_only(updates: Any) -> list[Any]:
        writes.append(updates[0].message_id)
        raise sqlite3.OperationalError("attempt to write a readonly database")

    result = await _run_pass(_keyset_fetch(_plain_rows(5)), read_only, _no_report)

    assert writes == ["M-0", "M-1", "M-2"]
    assert result == StripResult(ended_early=True, write_failed=True)
