# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5688: on SQLite, every path that holds both the store's writer lock and the AES-GCM
bound's pass lock takes the writer lock first (the LOCK ORDER comment in ``store.py``).

``put_attachment`` used to hand ``reserve_invocations_ahead`` the public
``add_cipher_invocations``: the pass lock first, then the writer lock inside the add. A checkpoint
takes them the other way round. When the checkpoint holds the writer lock and waits on the pass
lock the put holds, and the put waits on the writer lock, both wedge for good, and every later
writer on the store queues behind them. No third writer is needed for that; the test uses one only
to order the two deterministically.

The test bounds its wait, so a deadlock fails it rather than hanging the run, and then cancels the
tasks it started, the add task a wedged pass spawned included, so the store can still close.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from pathlib import Path

import pytest

from messagefoundry.store import MessageStore, crypto
from messagefoundry.store.crypto import AesGcmCipher, generate_key, make_cipher
from messagefoundry.store.gcm_bound import _pass_lock, reserve_ahead_is_idle

_WAIT = 10.0  # seconds; far above a healthy run, far below a CI job's timeout


async def _open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[MessageStore, AesGcmCipher]:
    # A small block, so a handful of encrypts spends the reserve and every pass must add.
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    cipher = make_cipher(generate_key())
    assert isinstance(cipher, AesGcmCipher)
    store = await MessageStore.open(
        tmp_path / "order.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    return store, cipher


def _spend_reserve(cipher: AesGcmCipher) -> None:
    for i in range(8):
        cipher.encrypt("synthetic", aad=crypto.cell_aad("t", "c", str(i)))
    assert cipher.invocation_reserve_shortfall(), "the reserve was not spent"


def _writer_waiters(store: MessageStore) -> int:
    # CPython's private asyncio.Lock._waiters, which holds a deque once a waiter has queued.
    return len(store._lock._waiters or ())


async def _until(predicate: Callable[[], bool], what: str, *watched: asyncio.Task[object]) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _WAIT
    while not predicate():
        for task in watched:
            if task.done():
                task.result()  # a task that failed early raises its own error here
        if loop.time() > deadline:
            pytest.fail(f"timed out waiting until {what}")
        await asyncio.sleep(0.01)


async def test_an_attachment_put_and_a_checkpoint_never_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, cipher = await _open(tmp_path, monkeypatch)
    before = asyncio.all_tasks()
    try:
        assert hasattr(store._lock, "_waiters"), "asyncio.Lock no longer exposes _waiters"
        _spend_reserve(cipher)
        persisted = await store.cipher_invocations(cipher.invocation_key_id)
        # A third writer holds the writer lock, so both paths queue behind it: the checkpoint ahead.
        await store._lock.acquire()
        released = False
        try:
            ahead = asyncio.create_task(store.checkpoint_cipher_invocations())
            await _until(lambda: _writer_waiters(store) >= 1, "the checkpoint queues", ahead)
            # Five chunks: more than the refilled reserve covers, so the put still has to add after
            # the checkpoint's refill, and its own add runs under the writer lock too.
            put = asyncio.create_task(store.put_attachment(["synthetic chunk"] * 5, "text/plain"))
            # The put hashes and probes off the loop, then reserves: either way it ends up queued on
            # the writer lock, behind the checkpoint (directly, or through the add of its pass).
            await _until(lambda: _writer_waiters(store) >= 2, "the put queues", ahead, put)
            store._lock.release()
            released = True
            _, pending = await asyncio.wait({ahead, put}, timeout=_WAIT)
            if pending:
                pytest.fail(
                    "a checkpoint and put_attachment deadlocked on the writer and pass locks"
                )
            ahead.result()
            put.result()
            # Two refills: the checkpoint's, then the put's own reservation ahead of its seals.
            grown = await store.cipher_invocations(cipher.invocation_key_id) - persisted
            assert grown == 2 * crypto._GCM_RESERVE_BLOCK, grown
        finally:
            if not released:
                store._lock.release()
            # Only what this test started: the suite shares one event loop across tests.
            mine = [t for t in asyncio.all_tasks() - before if not t.done()]
            for task in mine:
                task.cancel()
            if mine:
                await asyncio.wait(mine, timeout=_WAIT)
    finally:
        await store.close()


def test_no_sqlite_path_hands_a_pass_the_lock_taking_add() -> None:
    """The LOCK ORDER rule, pinned at its source: no attribute access in the SQLite store's own
    source names the public ``add_cipher_invocations``, which takes the writer lock, so none of
    its passes is handed it that way. It does not see a ``getattr`` by string, or a closure that
    takes the writer lock itself. Its outside callers, such as the DR backup codec, run in no
    pass."""
    src = inspect.getsource(MessageStore)
    assert "._add_cipher_invocations_unwinding" in src, "the source read is blind"
    assert ".add_cipher_invocations" not in src


async def test_the_idle_reservation_read_skips_only_a_covered_quiet_hydrated_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert reserve_ahead_is_idle(None, 5)
    store, cipher = await _open(tmp_path, monkeypatch)
    try:
        assert cipher.invocation_bound_hydrated
        assert reserve_ahead_is_idle(cipher, 0)
        assert reserve_ahead_is_idle(cipher, 1), "a covered burst should skip the locks"
        assert not reserve_ahead_is_idle(cipher, 5), "a burst past the reserve must reserve"
        async with _pass_lock(cipher):
            assert not reserve_ahead_is_idle(cipher, 1), "a running pass must not be skipped past"
        assert reserve_ahead_is_idle(cipher, 1)
    finally:
        await store.close()
    fresh = make_cipher(generate_key())
    assert isinstance(fresh, AesGcmCipher)
    fresh.enable_invocation_bound()
    assert not fresh.invocation_bound_hydrated
    assert not reserve_ahead_is_idle(fresh, 1), "an unhydrated bound must run its pass"
