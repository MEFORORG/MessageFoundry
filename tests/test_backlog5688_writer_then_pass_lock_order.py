# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5688: on SQLite, every path that holds both the store's writer lock and the AES-GCM
bound's pass lock takes the writer lock first (the LOCK ORDER comment in ``store.py``).

``put_attachment`` used to hand ``reserve_invocations_ahead`` the public
``add_cipher_invocations``: the pass lock first, then the writer lock inside the add. A checkpoint
takes them the other way round. With a third writer holding the writer lock while both queue, the
checkpoint gets the writer lock first and waits on the pass lock the attachment put holds, and the
put waits on the writer lock: both wedge for good, and every later writer on the store queues
behind them.

The test bounds its wait, so a deadlock fails it rather than hanging the run, and then cancels
every task it left, so the store can still close.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from pathlib import Path

import pytest

from messagefoundry.store import MessageStore, crypto
from messagefoundry.store.crypto import AesGcmCipher, generate_key, make_cipher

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
    # CPython's private asyncio.Lock._waiters; if it ever goes, this reads 0 and _until fails at
    # _WAIT rather than hanging.
    return len(getattr(store._lock, "_waiters", None) or ())


async def _until(predicate: Callable[[], bool], what: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _WAIT
    while not predicate():
        if loop.time() > deadline:
            pytest.fail(f"timed out waiting until {what}")
        await asyncio.sleep(0.01)


async def _cancel_the_rest() -> None:
    """Cancel every task but this one, the add task a wedged pass spawned included, and wait."""
    me = asyncio.current_task()
    rest = [t for t in asyncio.all_tasks() if t is not me and not t.done()]
    for task in rest:
        task.cancel()
    if rest:
        await asyncio.wait(rest, timeout=_WAIT)


async def test_an_attachment_put_and_a_checkpoint_never_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, cipher = await _open(tmp_path, monkeypatch)
    try:
        _spend_reserve(cipher)
        # A third writer holds the writer lock, so both paths queue behind it: the checkpoint ahead.
        await store._lock.acquire()
        released = False
        try:
            ahead = asyncio.create_task(store.checkpoint_cipher_invocations())
            await _until(lambda: _writer_waiters(store) >= 1, "the checkpoint queues on the writer")
            put = asyncio.create_task(store.put_attachment(["synthetic chunk"], "text/plain"))
            # The put hashes and probes off the loop, then reserves: either way it ends up queued on
            # the writer lock, behind the checkpoint (directly, or through the add of its pass).
            await _until(lambda: _writer_waiters(store) >= 2, "the put queues on the writer")
            store._lock.release()
            released = True
            done, pending = await asyncio.wait({ahead, put}, timeout=_WAIT)
            if pending:
                await _cancel_the_rest()
                pytest.fail(
                    "a checkpoint and put_attachment deadlocked on the writer and pass locks"
                )
            for task in done:
                task.result()
        finally:
            if not released:
                store._lock.release()
    finally:
        await store.close()


def test_no_sqlite_path_hands_a_pass_the_lock_taking_add() -> None:
    """The LOCK ORDER rule, pinned at its source: a gcm_bound pass on SQLite never gets the public
    ``add_cipher_invocations``, which takes the writer lock under the pass lock."""
    src = inspect.getsource(MessageStore)
    assert "self.add_cipher_invocations," not in src
    assert "self.add_cipher_invocations)" not in src
