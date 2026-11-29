# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5688, review round 3: an off-loop encrypt burst never spends past the persisted bound.

The invariant (ASVS 11.3.4): the key's PERSISTED invocation total is always at least the encrypts
performed, so an unclean exit can only over-count. Each test reads the persisted total without a
close, which is what an unclean exit right then would leave behind.

* **A refund between the check and the registration.** SQLite's ``_reserve_burst_ahead`` used to
  check the reserve without the pass lock and then register without checking again. A settlement
  that refunded in between left the burst spending a reserve the store no longer held.
* **Overlapping bursts.** The reserve was shared, not earmarked, so two bursts that each fit it
  alone could together spend past it.
* **The plaintext.** The burst object kept ``put_attachment``'s plaintext chunks alive after the
  seal, for as long as the burst object lived.
"""

from __future__ import annotations

import asyncio
import functools
import gc
import weakref
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store import MessageStore, crypto, gcm_bound, row_seal
from messagefoundry.store.crypto import AesGcmCipher, generate_key, make_cipher

_ROWS = {f"k{i}": {"code": f"C{i}"} for i in range(30)}
_WAIT = 10.0


def _aes() -> AesGcmCipher:
    cipher = make_cipher(generate_key())
    assert isinstance(cipher, AesGcmCipher)
    return cipher


async def _until(predicate: Any, what: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _WAIT
    while not predicate():
        if loop.time() > deadline:
            pytest.fail(f"timed out waiting until {what}")
        await asyncio.sleep(0.01)


async def test_a_refund_before_a_covered_burst_registers_is_seen(tmp_path: Path) -> None:
    """A settlement holding the pass lock refunds the whole reserve while a snapshot, which found
    the reserve covered it, waits on that lock. The snapshot must see the refund and charge."""
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "ref.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    try:
        assert not cipher.invocation_reserve_shortfall(len(_ROWS)), "the reserve must cover it"
        entered = asyncio.Event()
        go = asyncio.Event()

        async def gated_add(key_id: str, count: int) -> int:
            entered.set()
            await go.wait()
            return await store.add_cipher_invocations(key_id, count)

        settle = asyncio.create_task(
            gcm_bound.checkpoint_invocations(cipher, gated_add, settle=True)
        )
        await asyncio.wait_for(entered.wait(), timeout=_WAIT)
        lock = gcm_bound._pass_lock(cipher)
        write = asyncio.create_task(
            store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
        )
        await _until(lambda: bool(getattr(lock, "_waiters", None)), "the snapshot waits")
        go.set()
        await asyncio.wait_for(settle, timeout=_WAIT)
        await asyncio.wait_for(write, timeout=_WAIT)
        persisted = await store.cipher_invocations(cipher.active_key_id)
        assert persisted >= cipher.cumulative_invocations(), (
            f"the persisted total {persisted} trails the "
            f"{cipher.cumulative_invocations()} encrypts performed"
        )
    finally:
        await store.close()


async def test_two_overlapping_bursts_never_spend_past_the_persisted_total(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each burst fits the reserve alone; together they do not. The second must charge for both."""
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    cipher = _aes()
    persisted = [0]

    async def add(key_id: str, count: int) -> int:
        persisted[0] += count
        return persisted[0]

    await gcm_bound.checkpoint_invocations(cipher, add)  # hydrate: a reserve of one block
    await gcm_bound.reserve_invocations_ahead(cipher, add, 10)  # a reserve of three blocks
    remaining = persisted[0] - cipher.cumulative_invocations()
    each = remaining - crypto._GCM_RESERVE_REFILL_AT - 1
    assert not cipher.invocation_reserve_shortfall(each), "each burst must fit the reserve alone"
    assert 2 * each > remaining, "together the two bursts must not fit"

    def spend(tag: str) -> None:
        for i in range(each):
            cipher.encrypt("synthetic", aad=crypto.cell_aad("t", "c", tag, str(i)))

    first = await gcm_bound.reserve_off_loop_burst(cipher, add, each, lambda: spend("a"))
    second = await gcm_bound.reserve_off_loop_burst(cipher, add, each, lambda: spend("b"))
    await asyncio.gather(
        row_seal.cipher_bulk_off_loop(cipher, first),
        row_seal.cipher_bulk_off_loop(cipher, second),
    )
    assert cipher.cumulative_invocations() >= 2 * each
    assert persisted[0] >= cipher.cumulative_invocations(), (
        f"the persisted total {persisted[0]} trails the "
        f"{cipher.cumulative_invocations()} encrypts performed"
    )


class _Plaintext:
    """Stands in for a caller's plaintext: a list of str cannot be weakly referenced."""


async def test_a_burst_drops_its_call_once_it_has_run() -> None:
    cipher = _aes()

    async def add(key_id: str, count: int) -> int:
        return 1_000_000 + count

    await gcm_bound.checkpoint_invocations(cipher, add)
    payload = _Plaintext()
    ref = weakref.ref(payload)
    burst = await gcm_bound.reserve_off_loop_burst(
        cipher, add, 1, functools.partial(lambda p: None, payload)
    )
    del payload
    await row_seal.cipher_bulk_off_loop(cipher, burst)
    gc.collect()
    assert ref() is None, "the burst kept its plaintext alive after its call ran"
    assert burst is not None  # still alive here, so the drop is the burst's own


async def test_an_abandoned_burst_drops_its_call() -> None:
    cipher = _aes()

    async def add(key_id: str, count: int) -> int:
        return 1_000_000 + count

    await gcm_bound.checkpoint_invocations(cipher, add)
    payload = _Plaintext()
    ref = weakref.ref(payload)
    burst = await gcm_bound.reserve_off_loop_burst(
        cipher, add, 1, functools.partial(lambda p: None, payload)
    )
    del payload
    ended: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    ended.cancel()
    burst.on_done(ended)
    gc.collect()
    assert ref() is None, "an abandoned burst kept its plaintext alive"


async def test_put_attachment_s_burst_holds_no_plaintext_after_the_seal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``put_attachment`` drops its chunks right after the seal, as on origin/main; the burst must
    hold no path to them by then."""
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "att.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    real = row_seal.cipher_bulk_off_loop
    held: list[object] = []

    async def spy(c: Any, burst: Any, **kwargs: Any) -> Any:
        out = await real(c, burst, **kwargs)
        held.append(burst._call)
        return out

    monkeypatch.setattr("messagefoundry.store.store.cipher_bulk_off_loop", spy)
    try:
        await store.put_attachment(["synthetic chunk one", "synthetic chunk two"], "text/plain")
        assert held == [None], "the burst still held the seal call and its plaintext chunks"
    finally:
        await store.close()
