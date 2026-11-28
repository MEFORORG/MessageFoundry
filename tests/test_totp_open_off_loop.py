# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3929: the auth service opens a TOTP cell OFF the event loop, on every path that reaches
it.

Under the ``vault_transit`` cipher a decrypt is a blocking HTTP call (``crypto_transit.py``,
``decrypt_data``). The combined sign-in opens the cell before it knows the password is right, so a
username alone reaches it; on the loop, each attempt would hold every request the engine serves for
one Transit round trip (CLAUDE.md section 6). These tests put a cipher that blocks for a measured
time in place of the store's opener, and measure the loop itself, with a second task standing in for
another request.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from messagefoundry.auth import service as service_module
from messagefoundry.auth import totp
from messagefoundry.auth.identity import Identity
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.store import MessageStore, VerifiedUser
from tests._admin_account import ADMIN_USERNAME, login_admin
from tests._totp_clock import pin_totp_clock

#: How long the stub cipher holds each open: long against a loop tick, so a stall is unmistakable.
_BLOCK = 0.6
#: The longest loop stall the off-loop arm tolerates: well under one blocked open, and well over a
#: scheduler hiccup on a loaded runner.
_TOLERATED_STALL = _BLOCK / 2

_Opener = Callable[[str, str | None], str | None]


class _Steps:
    """Pins the TOTP clock and hands out the code of a fresh step on every call, so no code is
    refused as a replay of the step the enrolment consumed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, secret: str) -> None:
        self._monkeypatch = monkeypatch
        self._secret = secret
        self._now = 3_000_000.0

    def next_code(self) -> str:
        self._now += totp.DEFAULT_PERIOD
        pin_totp_clock(self._monkeypatch, self._now)
        return totp.totp(self._secret, now=self._now)


async def _totp_admin(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, *, before_confirm: Callable[[], None]
) -> tuple[AuthService, Identity, str, _Steps, list[str]]:
    """An Administrator with TOTP active, and a padding seam that does not wait. ``before_confirm``
    runs between the enrolment's begin and its confirm, so a spy can see the confirm's open.
    Returns the service, the identity, the password, the code stepper and the recovery codes."""

    async def no_pad(_deadline: float) -> None:
        return None

    monkeypatch.setattr(service_module, "_sleep_until", no_pad)
    # A blocked open overruns the failure budget, and that warning latches once per process; a
    # private latch keeps this file from silencing it for a later test that asserts it.
    monkeypatch.setattr(service_module, "_BUDGET_OVERRUN_WARNED", set())
    service = AuthService(
        store, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    identity, token, password = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    steps = _Steps(monkeypatch, enroll.secret)
    before_confirm()
    confirmed = await service.confirm_mfa_enrollment(identity, steps.next_code(), token=token)
    assert confirmed.ok and confirmed.recovery_codes
    return service, identity, password, steps, list(confirmed.recovery_codes)


def _blocking_cipher(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> tuple[_Opener, list[threading.Thread]]:
    """Stand a cipher that blocks for :data:`_BLOCK` in place of the store's TOTP opener, as a
    Transit ``decrypt_data`` round trip would. Returns the stub and the threads it ran on."""
    real_open = store.open_totp_secret
    threads: list[threading.Thread] = []

    def blocking_open(user_id: str, cell: str | None) -> str | None:
        threads.append(threading.current_thread())
        time.sleep(_BLOCK)
        return real_open(user_id, cell)

    monkeypatch.setattr(store, "open_totp_secret", blocking_open)
    return blocking_open, threads


async def _longest_stall[T](work: Awaitable[T]) -> tuple[T, float]:
    """``work``'s result, and the longest the event loop went without running another task while
    ``work`` ran. A heartbeat task, standing in for any other request the engine serves, notes the
    time between each of its turns."""
    stalls = [0.0]
    stop = asyncio.Event()

    async def heartbeat() -> None:
        last = time.perf_counter()
        while not stop.is_set():
            await asyncio.sleep(0.005)
            now = time.perf_counter()
            stalls.append(now - last)
            last = now

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0)  # the heartbeat takes its first turn before the work starts
    try:
        result = await work
    finally:
        stop.set()
        await beat
    return result, max(stalls)


@pytest.fixture
async def store() -> AsyncIterator[MessageStore]:
    """An in-memory store, closed at teardown."""
    s = await MessageStore.open(":memory:")
    yield s
    await s.close()


@pytest.mark.parametrize("on_loop", [False, True], ids=["off-loop", "control-on-loop"])
async def test_a_combined_sign_in_does_not_stall_the_loop_on_a_blocking_decrypt(
    monkeypatch: pytest.MonkeyPatch, on_loop: bool
) -> None:
    """A combined sign-in with a WRONG password, as anyone who knows the username can send, waits on
    a decrypt that blocks for :data:`_BLOCK`; the loop keeps serving the heartbeat meanwhile.

    The control runs the same blocking cipher ON the loop, by making the service's hand-off run the
    stub inline, and shows the instrument sees the stall, so the off-loop arm can fail."""
    store = await MessageStore.open(":memory:")
    try:
        service, _identity, _password, steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        loop_thread = threading.current_thread()
        blocking_open, threads = _blocking_cipher(store, monkeypatch)
        if on_loop:
            real_to_thread = asyncio.to_thread

            async def inline_for_the_cipher(fn: Callable[..., Any], /, *a: Any, **kw: Any) -> Any:
                if fn is blocking_open:
                    return fn(*a, **kw)
                return await real_to_thread(fn, *a, **kw)

            monkeypatch.setattr(asyncio, "to_thread", inline_for_the_cipher)
        out, stall = await _longest_stall(
            service.login(ADMIN_USERNAME, "not-the-passphrase", totp_code=steps.next_code())
        )
        assert not out.ok
        assert threads, "the combined sign-in opened no cell, so the stub measured nothing"
        if on_loop:
            assert stall >= _BLOCK * 0.9, f"the control saw no stall ({stall:.3f}s)"
            assert loop_thread in threads
            return
        assert stall < _TOLERATED_STALL, f"the loop stalled {stall:.3f}s on a blocking decrypt"
        assert loop_thread not in threads, "a TOTP cell was opened on the event loop"
    finally:
        await store.close()


@pytest.mark.parametrize("on_loop", [False, True], ids=["off-loop", "control-on-loop"])
async def test_the_lockable_account_census_does_not_stall_the_loop_on_a_blocking_decrypt(
    monkeypatch: pytest.MonkeyPatch, on_loop: bool
) -> None:
    """The lockable-account census reads every enrolled account's TOTP cell through the store's
    ``get_totp_secret``, at startup and in ``verify``. Each open runs in a worker thread, so a
    decrypt that blocks for :data:`_BLOCK` leaves the loop serving the heartbeat (BACKLOG #3929).

    The control makes the store's hand-off run the blocking stub inline, and shows the instrument
    sees the stall, so the off-loop arm can fail."""
    store = await MessageStore.open(":memory:")
    try:
        service, _identity, _password, _steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        loop_thread = threading.current_thread()
        blocking_open, threads = _blocking_cipher(store, monkeypatch)
        if on_loop:
            real_to_thread = asyncio.to_thread

            async def inline_for_the_cipher(fn: Callable[..., Any], /, *a: Any, **kw: Any) -> Any:
                if fn is blocking_open:
                    return fn(*a, **kw)
                return await real_to_thread(fn, *a, **kw)

            monkeypatch.setattr(asyncio, "to_thread", inline_for_the_cipher)
        census, stall = await _longest_stall(service.lockable_account_census())
        assert census.clean, census
        assert len(threads) == 1, f"the census opened {len(threads)} cells, not the admin's one"
        if on_loop:
            assert stall >= _BLOCK * 0.9, f"the control saw no stall ({stall:.3f}s)"
            assert threads == [loop_thread]
            return
        assert stall < _TOLERATED_STALL, f"the loop stalled {stall:.3f}s on a blocking decrypt"
        assert threads[0] is not loop_thread, "the census opened a TOTP cell on the event loop"
    finally:
        await store.close()


async def test_the_service_paths_that_open_the_totp_cell_open_it_off_the_loop(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore
) -> None:
    """At least these service paths open the TOTP cell in a worker thread: the enrolment's confirm,
    the combined sign-in, the two-step verify (its one open before the code check, BACKLOG #5781), a
    replayed code's failed spend (the same one open), a way-past gate (``_totp_state``), and the
    status read where a re-enrolment is possible. The lockable-account census reads through the
    store's ``get_totp_secret``, which has its own test above."""
    real_open = store.open_totp_secret
    seen: dict[str, list[threading.Thread]] = {}
    path = ["setup"]

    def spy(user_id: str, cell: str | None) -> str | None:
        seen.setdefault(path[0], []).append(threading.current_thread())
        return real_open(user_id, cell)

    def install() -> None:
        path[0] = "confirm"
        monkeypatch.setattr(store, "open_totp_secret", spy)

    service, identity, password, steps, _codes = await _totp_admin(
        store, monkeypatch, before_confirm=install
    )
    path[0] = "combined"
    assert (await service.login(ADMIN_USERNAME, password, totp_code=steps.next_code())).ok
    path[0] = "two-step"
    pending = await service.login(ADMIN_USERNAME, password)
    assert pending.ok and pending.mfa_required and pending.token is not None
    code = steps.next_code()
    assert (await service.verify_mfa(pending.token, code)).ok
    path[0] = "replayed"
    again = await service.login(ADMIN_USERNAME, password)
    assert again.ok and again.token is not None
    assert not (await service.verify_mfa(again.token, code)).ok  # its step is spent
    path[0] = "gate"
    await service.must_enrol_before_rotating(identity)
    path[0] = "status"
    monkeypatch.setattr(totp, "reenrolment_possible", lambda: True)
    await service.mfa_status(identity)
    assert set(seen) == {"confirm", "combined", "two-step", "replayed", "gate", "status"}, sorted(
        seen
    )
    # Cannot fail once the equality above passes. It restates that census in a form the
    # vacuous-absence lint reads as a guard on the on-loop walk below; the equality is the check.
    assert seen, "the spy recorded no open, so the on-loop walk below would inspect nothing"
    # BACKLOG #5781: a verify opens the cell ONCE, for the enrolment it checks, and checks the code
    # against that secret; the after-check reads find the row's TOTP columns unmoved, so they open
    # nothing, on a replay's failed spend too. Three each before the fix.
    assert len(seen["two-step"]) == 1 and len(seen["replayed"]) == 1, seen
    loop_thread = threading.current_thread()
    on_loop = sorted(p for p, threads in seen.items() if loop_thread in threads)
    assert on_loop == [], f"a TOTP cell was opened on the event loop by: {on_loop}"


def _cell_never_opens(store: MessageStore, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand a cipher that refuses every open of the TOTP cell, as a Transit service whose key is
    gone does."""
    from messagefoundry.store.crypto import CipherError

    def never_opens(_user_id: str, _cell: str | None) -> str | None:
        raise CipherError("synthetic: the cipher service refused this request")

    monkeypatch.setattr(store, "open_totp_secret", never_opens)


async def _second_step_failures(store: MessageStore, user_id: str) -> int:
    user = await store.get_user(user_id)
    assert user is not None
    return user.second_step_failed_attempts


async def test_a_cell_that_does_not_open_still_takes_a_recovery_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Owner ruling 2026-11-28 (BACKLOG #5783): where the TOTP cell will not open, the two-step
    verify still accepts a valid recovery code, and spends it. RED when the verify refuses
    ``factor_unverified`` before the check, as it did before the ruling."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, password, _steps, codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        _cell_never_opens(store, monkeypatch)
        held = len(await store.get_recovery_code_hashes(identity.user_id))
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        assert (await service.verify_mfa(pending.token, codes[0])).ok
        assert len(await store.get_recovery_code_hashes(identity.user_id)) == held - 1
    finally:
        await store.close()


async def test_a_cell_that_does_not_open_refuses_a_totp_code_uncharged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5783: with the cell unopened no secret is read, so a TOTP code, even the right one,
    cannot be judged. It is refused ``factor_unverified`` before the check and charged nothing, so
    an outage cannot lock the holder out of the recovery codes the ruling keeps working; no
    recovery code is spent. RED when a TOTP code passes or is charged."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, password, steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        _cell_never_opens(store, monkeypatch)
        held = len(await store.get_recovery_code_hashes(identity.user_id))
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        assert not (await service.verify_mfa(pending.token, steps.next_code())).ok
        assert not await service.mfa_satisfied(pending.token)
        assert await _second_step_failures(store, identity.user_id) == 0
        rows = await store.list_audit(action="auth.mfa_failed")
        assert any((r["detail"] or "").find("factor_unverified") >= 0 for r in rows), rows
        assert len(await store.get_recovery_code_hashes(identity.user_id)) == held
    finally:
        await store.close()


async def test_a_cell_that_does_not_open_refuses_and_counts_a_wrong_recovery_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5783: a wrong recovery code beside an unopened cell is refused and charged to the
    second-step lockout, as any wrong code is. RED when it is refused uncharged before the check,
    as before the ruling."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, password, _steps, codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        _cell_never_opens(store, monkeypatch)
        held = len(await store.get_recovery_code_hashes(identity.user_id))
        wrong = codes[0][:-1] + ("B" if codes[0][-1] == "A" else "A")
        assert wrong not in codes
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        assert not (await service.verify_mfa(pending.token, wrong)).ok
        assert await _second_step_failures(store, identity.user_id) == 1
        assert len(await store.get_recovery_code_hashes(identity.user_id)) == held
    finally:
        await store.close()


async def test_a_moved_cell_that_does_not_open_spends_no_recovery_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5783: with the cell unopened there is no secret to compare a moved row against, so
    a row whose TOTP columns moved during the check is refused ``factor_unverified``. That is asked
    right before the spend, so the recovery code is neither spent nor charged. The move is stood in
    for on the holder read during the recovery-code walk. RED when the code is spent and then
    refused."""
    from dataclasses import replace

    store = await MessageStore.open(":memory:")
    try:
        service, identity, password, _steps, codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        _cell_never_opens(store, monkeypatch)
        real_argon2 = service._argon2
        walking: list[bool] = []

        async def note_the_walk(*args: Any, **kwargs: Any) -> Any:
            walking.append(True)
            return await real_argon2(*args, **kwargs)

        real_current = service._factor_holder_current
        moved: list[bool] = []

        async def cell_moved_meanwhile(*args: Any, **kwargs: Any) -> Any:
            held = await real_current(*args, **kwargs)
            if (
                not walking
                or not isinstance(held, VerifiedUser)
                or held.row is None
                or held.row.totp_secret is None
            ):
                return held
            moved.append(True)
            return replace(held, row=replace(held.row, totp_secret="moved:" + held.row.totp_secret))

        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        held = len(await store.get_recovery_code_hashes(identity.user_id))
        monkeypatch.setattr(service, "_argon2", note_the_walk)
        monkeypatch.setattr(service, "_factor_holder_current", cell_moved_meanwhile)
        assert not (await service.verify_mfa(pending.token, codes[0])).ok
        assert moved, "no row read ran after the walk, so nothing moved"
        rows = await store.list_audit(action="auth.mfa_failed")
        assert any((r["detail"] or "").find("factor_unverified") >= 0 for r in rows), rows
        assert len(await store.get_recovery_code_hashes(identity.user_id)) == held
        assert await _second_step_failures(store, identity.user_id) == 0
    finally:
        await store.close()


async def test_a_verify_checks_its_code_against_the_one_open_of_the_cell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5781: the two-step verify opens the TOTP cell once, for the enrolment it reads
    before the check, and checks the code against that secret; the after-check comparison of an
    unmoved row opens nothing. A cipher that refuses every open after the first, as a Transit
    service that starts failing mid-request does, therefore still lets a good code through. RED
    when the check, or the after-check comparison of an unmoved row, opens the cell again: that
    open is refused, and the verify answers ``factor_unverified``."""
    from messagefoundry.store.crypto import CipherError

    store = await MessageStore.open(":memory:")
    try:
        service, _identity, password, steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        real_open = store.open_totp_secret
        opens = [0]

        def only_the_first_opens(user_id: str, cell: str | None) -> str | None:
            opens[0] += 1
            if opens[0] > 1:
                raise CipherError("synthetic: the cipher service refused this request")
            return real_open(user_id, cell)

        monkeypatch.setattr(store, "open_totp_secret", only_the_first_opens)
        assert (await service.verify_mfa(pending.token, steps.next_code())).ok
        assert opens[0] == 1, f"the verify opened the cell {opens[0]} times"
    finally:
        await store.close()


async def test_a_cell_re_encrypted_during_the_check_is_opened_and_refuses_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5781: the after-check comparison opens nothing for an unmoved row, and DOES open a
    row whose cell moved. A store-key rotation landing during the check rewrites the cell to other
    bytes that open to the same secret under the same stamp, so the comparison opens it, finds the
    enrolment the code proved, and the verify succeeds. The rotation is stood in for on the first
    holder re-read, with an opener that reads the rewritten cell. RED when a moved cell that opens
    is refused without comparing its secret, or when it is never opened."""
    from dataclasses import replace

    store = await MessageStore.open(":memory:")
    try:
        service, _identity, password, steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        rotated = "rotated:"
        real_open = store.open_totp_secret
        opened_rotated: list[str] = []

        def open_rotated(user_id: str, cell: str | None) -> str | None:
            if cell is not None and cell.startswith(rotated):
                opened_rotated.append(user_id)
                cell = cell.removeprefix(rotated)
            return real_open(user_id, cell)

        real_current = service._factor_holder_current
        rewrites: list[bool] = []

        async def rotation_lands_meanwhile(*args: Any, **kwargs: Any) -> Any:
            held = await real_current(*args, **kwargs)
            if (
                rewrites
                or not isinstance(held, VerifiedUser)
                or held.row is None
                or held.row.totp_secret is None
            ):
                return held
            rewrites.append(True)
            return replace(held, row=replace(held.row, totp_secret=rotated + held.row.totp_secret))

        monkeypatch.setattr(store, "open_totp_secret", open_rotated)
        monkeypatch.setattr(service, "_factor_holder_current", rotation_lands_meanwhile)
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        assert (await service.verify_mfa(pending.token, steps.next_code())).ok
        assert rewrites, "no holder re-read ran, so no rotation landed"
        assert opened_rotated, "the moved cell was never opened"
    finally:
        await store.close()


async def test_a_disable_during_the_after_check_comparison_stops_the_factor_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The after-check comparison awaits, and opens the cell in a worker thread when the row's TOTP
    columns moved (BACKLOG #5781), so a self-service disable, which takes no account queue, can land
    during it; the wrapper below lands one there. The holder is read again after it, so the
    disable is seen: the verify is refused ``factor_removed`` and the session's factor is not
    marked. RED when the factor is written after the comparison with no read of the holder."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, password, steps, _codes = await _totp_admin(
            store, monkeypatch, before_confirm=lambda: None
        )
        real_moved = service._totp_enrolment_moved
        landed: list[bool] = []

        async def disable_lands_meanwhile(*args: Any, **kwargs: Any) -> Any:
            moved = await real_moved(*args, **kwargs)
            if not landed:
                landed.append(True)
                await store.disable_totp(identity.user_id)
            return moved

        monkeypatch.setattr(service, "_totp_enrolment_moved", disable_lands_meanwhile)
        pending = await service.login(ADMIN_USERNAME, password)
        assert pending.ok and pending.token is not None
        assert not (await service.verify_mfa(pending.token, steps.next_code())).ok
        assert landed, "the comparison never ran, so nothing landed during it"
        assert not await service.mfa_satisfied(pending.token)
        rows = await store.list_audit(action="auth.mfa_failed")
        assert any((r["detail"] or "").find("factor_removed") >= 0 for r in rows), rows
    finally:
        await store.close()


async def test_the_gates_and_the_store_judge_a_totp_cell_with_one_helper(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore
) -> None:
    """BACKLOG #3948 finding 17: the service's way-past gates (``_totp_state``) and the store's
    judgement for its conditional writes (``judge_totp``) both judge a cell through the store's
    ``judge_totp_cell``, so the two cannot drift apart. A spy on that one helper sees both calls.
    RED when either side restates the judgement beside it."""
    from messagefoundry.auth.service import _opened_totp_state
    from messagefoundry.store import store as store_module

    service, identity, _password, _steps, _codes = await _totp_admin(
        store, monkeypatch, before_confirm=lambda: None
    )
    real_judge = store_module.judge_totp_cell
    calls: list[str] = []

    async def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(str(args[2]))
        return await real_judge(*args, **kwargs)

    monkeypatch.setattr(store_module, "judge_totp_cell", spy)
    monkeypatch.setattr(service_module, "judge_totp_cell", spy)
    assert not await service.must_enrol_before_rotating(identity)
    assert calls == [identity.user_id], calls
    judgement = await store_module.judge_totp(
        store.open_totp_secret, _opened_totp_state, await store.get_user(identity.user_id)
    )
    assert isinstance(judgement, store_module.TotpJudgement) and judgement.state == "usable"
    assert calls == [identity.user_id, identity.user_id], calls


async def test_a_password_change_currently_opens_the_totp_cell_twice(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore
) -> None:
    """BACKLOG #3948: this characterises the OPEN remainder of the row, not a desired contract.
    A password change by a covered account with TOTP on opens the TOTP cell twice, once in the
    early refusal before the argon2 hash and once in the store's conditional write after it. Under
    a Transit cipher each open is one round trip. RED when either site stops opening the cell, or
    a third open is added; fixing the row to open it once is meant to turn this RED."""
    service, identity, _password, _steps, _codes = await _totp_admin(
        store, monkeypatch, before_confirm=lambda: None
    )
    real_open = store.open_totp_secret
    real_argon2 = service._argon2
    events: list[str] = []

    def counting(user_id: str, cell: str | None) -> str | None:
        events.append(f"open:{user_id}")
        return real_open(user_id, cell)

    async def marking(fn: Callable[..., Any], *args: Any) -> Any:
        events.append("hash")
        return await real_argon2(fn, *args)

    monkeypatch.setattr(store, "open_totp_secret", counting)
    monkeypatch.setattr(service, "_argon2", marking)
    assert await service.change_password(identity, "a fresh synthetic passphrase 7341") == []
    opened = f"open:{identity.user_id}"
    assert events == [opened, "hash", opened], events
