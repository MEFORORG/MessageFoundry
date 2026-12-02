# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1803: the SQLite short-writer guard, and what it closes.

The defect and the guard's three exits are described once, in
``messagefoundry.store.store._writer_guard``'s docstring.

The CONTRACT tests drive :func:`_writer_guard` on a bare connection, so they prove the helper itself
and not whichever writer happens to use it. The STORE tests drive the real writers the census found
reachable on an ordinary path, each through a refusal it can really hit, then check the two things
the defect broke: nothing is left open, and the next writer that opens its own transaction succeeds
on the first try. The last one is the torn write, where a cipher failing between two statements used
to leave a partial claim for an unrelated writer to commit.
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from pathlib import Path

import aiosqlite
import pytest

from messagefoundry.store import store as store_mod
from messagefoundry.store.crypto import CipherError, IdentityCipher
from messagefoundry.store.store import (
    AbandonedTransactionError,
    MessageStatus,
    MessageStore,
    OutboxStatus,
    UncommittedWriteError,
    _writer_guard,
)
from tests._webauthn_store_contract import _cred

# Bound on every handshake with a parked writer, so a wedged case fails as a timeout, not a hang.
WAIT = 5.0


class _Boom(Exception):
    """An ordinary failure raised after the block's first DML."""


async def _fresh(tmp_path: Path) -> aiosqlite.Connection:
    db = await aiosqlite.connect(str(tmp_path / "guard.db"))
    await db.execute("CREATE TABLE t (k TEXT PRIMARY KEY)")
    await db.commit()
    return db


async def _keys(db: aiosqlite.Connection) -> list[str]:
    cur = await db.execute("SELECT k FROM t ORDER BY k")
    return [row[0] for row in await cur.fetchall()]


# --- the guard's own contract --------------------------------------------------------------------


async def test_clean_exit_with_an_uncommitted_write_raises_and_rolls_back(tmp_path: Path) -> None:
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    try:
        with pytest.raises(UncommittedWriteError, match="without committing"):
            async with _writer_guard(db, lock):
                await db.execute("INSERT INTO t VALUES ('forgot-to-commit')")
        assert not db.in_transaction, "the guard let a block leave its write open"
        assert not lock.locked()
        assert await _keys(db) == []
    finally:
        await db.close()


async def test_a_read_only_early_exit_passes_and_opens_nothing(tmp_path: Path) -> None:
    """The reason the guard is not ``_writer_txn``: a block that only read must exit for free. A
    guard that BEGINs would leave this exit holding an open, empty transaction and raise on it."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()

    async def consume(key: str) -> bool:
        async with _writer_guard(db, lock):
            cur = await db.execute("SELECT 1 FROM t WHERE k=?", (key,))
            if await cur.fetchone() is None:
                return False  # the early exit: nothing written, nothing to commit
            await db.execute("DELETE FROM t WHERE k=?", (key,))
            await db.commit()
            return True

    try:
        assert await consume("absent") is False
        assert not db.in_transaction
        # ... and the committing path is untouched by the clean-exit check.
        await db.execute("INSERT INTO t VALUES ('present')")
        await db.commit()
        assert await consume("present") is True
        assert not db.in_transaction
        assert await _keys(db) == []
    finally:
        await db.close()


async def test_an_ordinary_failure_after_a_write_rolls_back_and_propagates(tmp_path: Path) -> None:
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    try:
        with pytest.raises(_Boom):
            async with _writer_guard(db, lock):
                await db.execute("INSERT INTO t VALUES ('half')")
                raise _Boom("the second statement's cipher call failed")
        assert not db.in_transaction
        assert await _keys(db) == []
    finally:
        await db.close()


async def test_a_cancellation_after_a_write_rolls_back(tmp_path: Path) -> None:
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    wrote = asyncio.Event()

    async def writer() -> None:
        async with _writer_guard(db, lock):
            await db.execute("INSERT INTO t VALUES ('cancelled')")
            wrote.set()
            await asyncio.Event().wait()  # parked mid-block until cancelled

    try:
        task = asyncio.create_task(writer())
        await asyncio.wait_for(wrote.wait(), WAIT)
        assert db.in_transaction  # the write really is open at the cancel point
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, WAIT)
        assert not db.in_transaction
        assert not lock.locked()
        assert await _keys(db) == []
    finally:
        await db.close()


async def test_a_cancel_during_the_clean_exit_rollback_wins(tmp_path: Path) -> None:
    """The clean-exit rollback goes through the same shared unwind as a failure, so a cancellation
    landing inside it is honoured, and the uncommitted-write error rides along as its cause."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    real_rollback = db.rollback
    rollback_started = asyncio.Event()
    release = asyncio.Event()

    async def slow_rollback() -> None:
        rollback_started.set()
        await release.wait()  # held open until the test has delivered its cancel
        await real_rollback()

    db.rollback = slow_rollback  # type: ignore[method-assign]

    async def writer() -> None:
        async with _writer_guard(db, lock):
            await db.execute("INSERT INTO t VALUES ('forgot-to-commit')")

    try:
        task = asyncio.create_task(writer())
        await asyncio.wait_for(rollback_started.wait(), WAIT)
        task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError) as caught:
            await asyncio.wait_for(task, WAIT)
        assert isinstance(caught.value.__cause__, UncommittedWriteError)
        assert not db.in_transaction
        assert not lock.locked()
        assert await _keys(db) == []
    finally:
        db.rollback = real_rollback  # type: ignore[method-assign]
        await db.close()


async def test_a_transaction_left_open_by_another_block_is_rolled_back_on_entry(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Defence in depth. A transaction open when the guard takes the lock was abandoned by a block
    that already let go. The guard must neither commit it with this writer's work nor fail this
    writer for it: it logs at ERROR and rolls the stranger's work back."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    try:
        await db.execute("INSERT INTO t VALUES ('stranger')")  # left open, as a leaking block would
        assert db.in_transaction
        with caplog.at_level(logging.ERROR, logger="messagefoundry.store.store"):
            async with _writer_guard(db, lock):
                await db.execute("INSERT INTO t VALUES ('mine')")
                await db.commit()
        assert await _keys(db) == ["mine"], "the stranger's write rode out on this writer's COMMIT"
        assert any("still open" in r.getMessage() for r in caplog.records), caplog.text

        # A read-only exit after a leak must not raise on the stranger's behalf either.
        await db.execute("INSERT INTO t VALUES ('stranger-2')")
        async with _writer_guard(db, lock):
            await db.execute("SELECT 1 FROM t")
        assert not db.in_transaction
        assert await _keys(db) == ["mine"]
    finally:
        await db.close()


async def _bounded_unwind_gave_up(_db: aiosqlite.Connection, *, role: str) -> bool:
    """Stands in for `_unwind_txn` after it timed out or logged a failure: nothing rolled back."""
    return False


async def test_an_entry_rollback_that_gave_up_is_retried_before_the_block_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a bounded rollback times out, the guard's second rollback queues behind the pending one
    and clears the stranger's transaction, so an innocent writer still runs, and runs clean."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    monkeypatch.setattr(store_mod, "_unwind_txn", _bounded_unwind_gave_up)
    try:
        await db.execute("INSERT INTO t VALUES ('stranger')")
        async with _writer_guard(db, lock):
            assert not db.in_transaction, "the block ran inside the stranger's transaction"
            await db.execute("INSERT INTO t VALUES ('mine')")
            await db.commit()
        assert await _keys(db) == ["mine"]
    finally:
        await db.close()


async def test_an_entry_rollback_that_fails_refuses_the_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rollback that fails leaves the stranger's transaction open. The failure propagates and the
    block never runs, because its DML would join that transaction."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    real_rollback = db.rollback
    monkeypatch.setattr(store_mod, "_unwind_txn", _bounded_unwind_gave_up)

    async def failing_rollback() -> None:
        raise sqlite3.OperationalError("disk I/O error")

    ran = False
    try:
        await db.execute("INSERT INTO t VALUES ('stranger')")
        db.rollback = failing_rollback  # type: ignore[method-assign]
        with pytest.raises(sqlite3.OperationalError, match="disk I/O"):
            async with _writer_guard(db, lock):
                ran = True
        assert not ran, "the guard ran a writer on a connection holding a stranger's transaction"
        assert not lock.locked()
    finally:
        db.rollback = real_rollback  # type: ignore[method-assign]
        await db.rollback()
        await db.close()


async def test_a_transaction_that_survives_both_rollbacks_refuses_the_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last line: if the transaction is still open after both rollbacks, the guard raises
    rather than run the block inside it."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    real_rollback = db.rollback
    monkeypatch.setattr(store_mod, "_unwind_txn", _bounded_unwind_gave_up)

    async def rollback_that_does_nothing() -> None:
        return None

    ran = False
    try:
        await db.execute("INSERT INTO t VALUES ('stranger')")
        db.rollback = rollback_that_does_nothing  # type: ignore[method-assign]
        with pytest.raises(AbandonedTransactionError):
            async with _writer_guard(db, lock):
                ran = True
        assert not ran
        assert not lock.locked()
    finally:
        db.rollback = real_rollback  # type: ignore[method-assign]
        await db.rollback()
        await db.close()


async def test_a_cancel_during_the_entry_rollback_is_honoured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancellation swallowed while the entry rollback finished is re-raised, and the block does
    not run."""
    db = await _fresh(tmp_path)
    lock = asyncio.Lock()
    real_unwind = store_mod._unwind_txn

    async def unwind_then_report_a_cancel(conn: aiosqlite.Connection, *, role: str) -> bool:
        await real_unwind(conn, role=role)
        return True  # a cancellation landed mid-rollback and was held until it finished

    monkeypatch.setattr(store_mod, "_unwind_txn", unwind_then_report_a_cancel)
    ran = False
    try:
        await db.execute("INSERT INTO t VALUES ('stranger')")
        with pytest.raises(asyncio.CancelledError):
            async with _writer_guard(db, lock):
                ran = True
        assert not ran
        assert not db.in_transaction
        assert not lock.locked()
        assert await _keys(db) == []
    finally:
        await db.close()


# --- the writers the census found reachable on an ordinary path ----------------------------------


async def _store(tmp_path: Path, cipher: IdentityCipher | None = None) -> MessageStore:
    # A file database, so reads go through the pooled read connections and never mask the writer.
    return await MessageStore.open(str(tmp_path / "store.db"), cipher=cipher)


async def _assert_writer_clean(store: MessageStore, bystander: str) -> None:
    """The two things the defect broke, checked in the order it broke them."""
    assert not store._db.in_transaction, "the refused write left the writer inside a transaction"
    # A writer that opens its OWN transaction. With the refusal's transaction left open, its BEGIN
    # failed with "cannot start a transaction within a transaction".
    await store.delete_user(bystander)
    assert await store.get_user(bystander) is None


async def test_a_duplicate_passkey_label_leaves_no_open_transaction(tmp_path: Path) -> None:
    """BACKLOG #1804: two enrolments, or a double-submit, of one label for one user."""
    store = await _store(tmp_path)
    try:
        for uid in ("alice", "bystander"):
            await store.create_user(
                user_id=uid,
                username=uid,
                auth_provider="local",
                now=1_000.0,
                password_generated=False,
                audits=(),
            )
        await store.add_webauthn_credential(_cred("alice", "laptop", id_hash="h1"))
        # The refusal still reaches the caller: auth/service.py renders it as "label in use".
        with pytest.raises(sqlite3.IntegrityError, match="webauthn_credentials.label"):
            await store.add_webauthn_credential(_cred("alice", "laptop", id_hash="h2"))
        await _assert_writer_clean(store, "bystander")
        creds = await store.list_webauthn_credentials("alice")
        assert [c.credential_id_hash for c in creds] == ["h1"]
    finally:
        await store.close()


async def test_a_duplicate_username_leaves_no_open_transaction(tmp_path: Path) -> None:
    """A double-submit of POST /users, or two admins racing, past the endpoint's pre-check."""
    store = await _store(tmp_path)
    try:
        for uid in ("alice", "bystander"):
            await store.create_user(
                user_id=uid,
                username=uid,
                auth_provider="local",
                now=1_000.0,
                password_generated=False,
                audits=(),
            )
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            await store.create_user(
                user_id="alice-2",
                username="alice",
                auth_provider="local",
                now=2_000.0,
                password_generated=False,
                audits=(),
            )
        # The double-submit shape: the WINNER's own next step opens a transaction of its own. With
        # the loser's refusal left open, that BEGIN failed and the winner got a 500.
        await store.set_user_roles("alice", [], audits=())
        await _assert_writer_clean(store, "bystander")
        assert await store.get_user("alice-2") is None
    finally:
        await store.close()


async def test_a_session_for_a_deleted_user_leaves_no_open_transaction(tmp_path: Path) -> None:
    """A login between authentication and session issue, racing an admin deleting the account."""
    store = await _store(tmp_path)
    try:
        for uid in ("alice", "bystander"):
            await store.create_user(
                user_id=uid,
                username=uid,
                auth_provider="local",
                now=1_000.0,
                password_generated=False,
                audits=(),
            )
        await store.delete_user("alice")
        # BACKLOG #2733: refused before the INSERT, through the refusal's own rollback.
        assert (
            await store.create_session(token_hash="t" * 64, user_id="alice", expires_at=9e9)
            is False
        )
        await _assert_writer_clean(store, "bystander")
    finally:
        await store.close()


class _FlakyTransit(IdentityCipher):
    """Stands in for a Vault Transit cipher whose encrypt round trip fails mid-claim."""

    fail = False

    def encrypt(self, plaintext: str, *, aad: bytes | None = None) -> str:
        if self.fail:
            raise CipherError("Transit encrypt failed (key='k'): ConnectError")
        return super().encrypt(plaintext, aad=aad)


async def test_a_cipher_failure_mid_claim_leaves_no_torn_write(tmp_path: Path) -> None:
    """``claim_next_fifo``'s already-delivered skip path writes two UPDATEs, then encrypts the
    delivered event. A Transit failure there used to leave both UPDATEs open for the next unrelated
    short writer to commit: a queue row DONE with no event recording the skip."""
    cipher = _FlakyTransit()
    store = await _store(tmp_path, cipher)
    db = store._db
    try:
        # Seeded through the public API, the shape tests/test_store.py uses for this path: deliver
        # the row, then re-pend it WITHOUT clearing its ledger entry, as a failover re-claim would.
        mid = await store.enqueue_message(
            channel_id="IB", raw="MSH|x", deliveries=[("OB", "body")], now=100.0
        )
        item = await store.claim_next_fifo("OB", now=100.0)
        assert item is not None
        await store.mark_done(item.id, now=101.0)
        await db.execute(
            "UPDATE queue SET status=? WHERE id=?", (OutboxStatus.PENDING.value, item.id)
        )
        await db.commit()
        await store.create_user(
            user_id="bystander",
            username="b",
            auth_provider="local",
            password_generated=False,
            audits=(),
        )

        async def state() -> tuple[str, int, int]:
            cur = await db.execute("SELECT status, attempts FROM queue WHERE id=?", (item.id,))
            queue = await cur.fetchone()
            cur = await db.execute("SELECT COUNT(*) FROM message_events WHERE message_id=?", (mid,))
            events = await cur.fetchone()
            assert queue is not None and events is not None
            return queue[0], queue[1], events[0]

        before = await state()
        assert before[0] == OutboxStatus.PENDING.value

        cipher.fail = True
        with pytest.raises(CipherError):
            await store.claim_next_fifo("OB", now=200.0)
        cipher.fail = False
        assert not db.in_transaction, "the failed claim left its partial write open"

        # An unrelated SHORT writer takes the lock next and commits.
        await store.record_login_success("bystander", audits=())
        # Nothing of the failed claim became durable: same status, attempts and events as before.
        assert await state() == before

        # And the claim re-runs to the complete, consistent outcome (at-least-once).
        assert await store.claim_next_fifo("OB", now=200.0) is None
        assert await state() == (OutboxStatus.DONE.value, before[1] + 1, before[2] + 1)
        message = await store.get_message(mid)
        assert message is not None and message["status"] == MessageStatus.PROCESSED.value
    finally:
        await store.close()


async def test_an_incref_of_a_missing_attachment_leaves_no_open_transaction(
    tmp_path: Path,
) -> None:
    """The not-found path raises with no rollback of its own. The guard's exception arm closes the
    implicit transaction that the no-op UPDATE opened."""
    store = await _store(tmp_path)
    try:
        await store.create_user(
            user_id="bystander",
            username="bystander",
            auth_provider="local",
            now=1_000.0,
            password_generated=False,
            audits=(),
        )
        with pytest.raises(KeyError):
            await store.attachment_incref("f" * 64)
        await _assert_writer_clean(store, "bystander")
    finally:
        await store.close()


@pytest.mark.parametrize(
    "writer",
    [
        "wal_checkpoint",
        "vacuum",
        "snapshot_to",
        "withdraw_ad_channel_scope",
        "set_user_channel_scope_if_source",
        "set_ad_channel_scope_if_unchanged",
        "consume_totp_step",
    ],
)
async def test_a_maintenance_or_late_writer_never_passes_on_a_strangers_transaction(
    tmp_path: Path, writer: str
) -> None:
    """``wal_checkpoint``, ``vacuum`` and ``snapshot_to`` used to open with a bare ``COMMIT`` to
    clear the connection, which made any transaction another block had abandoned durable.
    ``withdraw_ad_channel_scope`` was added after the 2026-09-18 census and took the lock bare.
    ``consume_totp_step`` stands for the early-return writers: taken bare, its read-only exit handed
    the open transaction on to the next writer. All of them now run under the guard, so a stranger's
    open write is rolled back on entry instead of riding out on a commit or being handed on."""
    store = await _store(tmp_path)
    try:
        # Left open on the writer, as a leaking block would leave it.
        await store._db.execute(
            "INSERT INTO ad_group_scope_map (ad_group, channel) VALUES ('stranger', 'X')"
        )
        assert store._db.in_transaction
        if writer == "withdraw_ad_channel_scope":
            assert await store.withdraw_ad_channel_scope("nobody", "[]") is False
        elif writer == "set_user_channel_scope_if_source":  # BACKLOG #2098
            cas = store.set_user_channel_scope_if_source
            assert await cas("nobody", None, source="manual", expected_source=None) is False
        elif writer == "set_ad_channel_scope_if_unchanged":  # BACKLOG #6887
            ad_cas = store.set_ad_channel_scope_if_unchanged
            assert await ad_cas("nobody", "[]", expected_scope=None, expected_source=None) is False
        elif writer == "consume_totp_step":
            assert await store.consume_totp_step("nobody", 1) is False  # the early return
        elif writer == "snapshot_to":
            await store.snapshot_to(tmp_path / "snapshot.db")
        else:
            await getattr(store, writer)()
        assert not store._db.in_transaction
        cur = await store._db.execute("SELECT COUNT(*) AS n FROM ad_group_scope_map")
        row = await cur.fetchone()
        assert row is not None and row["n"] == 0, "the stranger's write was made durable"
    finally:
        await store.close()


@pytest.mark.parametrize("writer", ["replay", "replay_dead", "cancel_queued"])
async def test_an_immediate_writer_rolls_back_a_strangers_transaction_first(
    tmp_path: Path, writer: str
) -> None:
    """PR 3461 hold, item 7. ``replay``, ``replay_dead`` and ``cancel_queued`` moved from the guard
    to ``_writer_txn(immediate=True)``, whose ``BEGIN IMMEDIATE`` failed once, with an
    ``OperationalError``, on a transaction left open where the guard would have rolled it back.
    ``_writer_txn`` now runs the guard's entry check before that ``BEGIN``, so each succeeds the
    first time and the stranger's write is not made durable."""
    from tests._store_audit import no_operator_audit

    store = await _store(tmp_path)
    try:
        mid = await store.enqueue_message(channel_id="c", raw="a", deliveries=[("d", "p")], now=1.0)
        if writer != "cancel_queued":
            await store._db.execute(
                "UPDATE queue SET status=? WHERE message_id=?", (OutboxStatus.DEAD.value, mid)
            )
            await store._db.commit()
        # Left open on the writer, as a leaking block would leave it.
        await store._db.execute(
            "INSERT INTO ad_group_scope_map (ad_group, channel) VALUES ('stranger', 'X')"
        )
        assert store._db.in_transaction
        if writer == "replay":
            n = await store.replay(mid, now=2.0, audit=no_operator_audit)
        elif writer == "replay_dead":
            n = await store.replay_dead(now=2.0, audit=no_operator_audit)
        else:
            n = await store.cancel_queued(None, "d", now=2.0, audit=no_operator_audit)
        assert n == 1
        assert not store._db.in_transaction
        cur = await store._db.execute("SELECT COUNT(*) AS n FROM ad_group_scope_map")
        row = await cur.fetchone()
        assert row is not None and row["n"] == 0, "the stranger's write was made durable"
    finally:
        await store.close()
