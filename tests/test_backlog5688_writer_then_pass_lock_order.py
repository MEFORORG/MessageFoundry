# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5688: on SQLite, every path that holds both the store's writer lock and the AES-GCM
bound's pass lock takes the writer lock first (the LOCK ORDER comment in ``store.py``).

``put_attachment`` used to hand ``reserve_invocations_ahead`` the public
``add_cipher_invocations``: the pass lock first, then the writer lock inside the add. A checkpoint,
and the reference snapshot's reservation, take them the other way round. With a third writer
holding the writer lock while both queue, the first in line gets the writer lock and waits on the
pass lock the attachment put holds, and the put waits on the writer lock: both wedge for good, and
every later writer on the store queues behind them.

Each test bounds its wait, so a deadlock fails the test rather than hanging the run, and then
cancels every task it left, the wedged add task included, so the store can still close.

The settlement test covers the other half the parked branch was held for: a close must not square
the bound while an off-loop burst is still spending its reservation.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store import MessageStore, crypto
from messagefoundry.store.crypto import AesGcmCipher, encrypt_many, generate_key, make_cipher

_ROWS = {f"k{i}": {"code": f"C{i}"} for i in range(30)}
_WAIT = 10.0  # seconds; far above a healthy run, far below a CI job's timeout


def _aes() -> AesGcmCipher:
    cipher = make_cipher(generate_key())
    assert isinstance(cipher, AesGcmCipher)
    return cipher


async def _open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[MessageStore, AesGcmCipher]:
    # A small block, so a handful of encrypts spends the reserve and every pass must add.
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "order.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    return store, cipher


def _spend_reserve(cipher: AesGcmCipher) -> None:
    for i in range(8):
        cipher.encrypt("synthetic", aad=crypto.cell_aad("t", "c", str(i)))
    assert cipher.invocation_reserve_shortfall(), "the reserve was not spent"


def _writer_waiters(store: MessageStore) -> int:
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


def _first_in_line(store: MessageStore, first: str) -> Callable[[], Coroutine[Any, Any, Any]]:
    if first == "checkpoint":
        return store.checkpoint_cipher_invocations
    return lambda: store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)


@pytest.mark.parametrize("first", ["checkpoint", "snapshot"])
async def test_an_attachment_put_and_a_writer_then_pass_path_never_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    store, cipher = await _open(tmp_path, monkeypatch)
    try:
        _spend_reserve(cipher)
        # A third writer holds the writer lock, so both paths queue behind it: `first` ahead.
        await store._lock.acquire()
        released = False
        try:
            ahead = asyncio.create_task(_first_in_line(store, first)())
            await _until(lambda: _writer_waiters(store) >= 1, f"the {first} queues on the writer")
            put = asyncio.create_task(store.put_attachment(["synthetic chunk"], "text/plain"))
            # The put hashes and probes off the loop, then reserves: either way it ends up queued on
            # the writer lock, behind `ahead` (directly, or through the add task of its pass).
            await _until(lambda: _writer_waiters(store) >= 2, "the put queues on the writer")
            store._lock.release()
            released = True
            done, pending = await asyncio.wait({ahead, put}, timeout=_WAIT)
            if pending:
                await _cancel_the_rest()
                pytest.fail(
                    f"the {first} and put_attachment deadlocked on the writer and pass locks"
                )
            for task in done:
                task.result()
        finally:
            if not released:
                store._lock.release()
    finally:
        await store.close()


async def test_a_close_does_not_settle_the_bound_mid_burst(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The snapshot's burst runs outside every lock. A close that settled while it ran would
    refund reserve the burst then spends, leaving the persisted total behind the spend."""
    store, cipher = await _open(tmp_path, monkeypatch)
    started = threading.Event()
    release = threading.Event()

    def held_encrypt_many(c: Any, items: Any) -> Any:
        started.set()
        release.wait(_WAIT)
        return encrypt_many(c, items)

    monkeypatch.setattr("messagefoundry.store.store.encrypt_many", held_encrypt_many)
    write = asyncio.create_task(
        store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
    )
    close: asyncio.Task[None] | None = None
    try:
        await _until(started.is_set, "the snapshot's burst starts")
        close = asyncio.create_task(store.close())
        await asyncio.sleep(0.2)
        assert not close.done(), "the close finished while the burst was still encrypting"
        release.set()
        await asyncio.wait({close}, timeout=_WAIT)
        assert close.done(), "the close never finished after the burst ended"
        close.result()
        # Square: the persisted total equals what was spent, the burst's encrypts included.
        assert cipher.invocation_settlement() == 0, (
            "the close settled the bound before the burst spent its reservation"
        )
    finally:
        release.set()
        await asyncio.wait({write}, timeout=_WAIT)
        if write.done() and not write.cancelled():
            write.exception()  # read either way: a write racing the close may fail on the closed db
        if close is None:
            await store.close()
        elif not close.done():
            await _cancel_the_rest()
