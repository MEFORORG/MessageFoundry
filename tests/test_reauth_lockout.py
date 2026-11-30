# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1138, ASVS 6.3.5: re-proof failures count toward the account lockout, and each session
gets a bounded number of them.

Owner ruling 2026-09-23: failed re-authentication and step-up attempts count toward engine account
lockout, directory (AD) accounts included. Before this change the post-session credential ceremonies
-- ``POST /me/reauth`` (and the console's ``POST /ui/reauth``, which calls the same
``AuthService.reauth``) and ``POST /me/password`` -- verified a password without counting a failure.
So someone holding a stolen session could guess the password with no bound but the per-actor
ceremony budget.

How the tests read the ruling (design E, Manager decision 2026-09-24): a re-proof failure counts on
the account's shared counter, so it can lock the account and fire ``ACCOUNT_LOCKED``; the lock gates
SIGN-IN, not the re-proofs of a session that already exists; and each session may fail at most
``lockout_threshold`` re-proofs before that session is revoked. A stolen session therefore gets that
many guesses in total, and an attacker who can only lock the account from the sign-in page cannot
take step-up away from the owner's live sessions.

All credentials and directory data here are synthetic.
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from _totp_clock import fresh_totp

from messagefoundry.api import create_app
from messagefoundry.auth import Role
from messagefoundry.auth import service as service_module
from messagefoundry.auth.identity import Identity
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind, LdapError
from messagefoundry.auth.notifications import (
    ACCOUNT_LOCKED,
    LOGIN_AFTER_FAILURES,
    SUSPICIOUS_LOGIN_FAILURE_THRESHOLD,
    SecurityEvent,
)
from messagefoundry.auth.passwords import hash_password, verify_password
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.base import AuthStore
from messagefoundry.store.row_seal import RowSealError
from messagefoundry.store.store import MessageStore
from tests._admin_account import create_admin, create_local_user_chosen

GOOD = "Synth3tic-Pass-Phrase!!"
WRONG = "not-the-password"
NEW_GOOD = "Another-synth3tic-phrase!!"
AD_GOOD = "synthetic-ad-good"


@pytest.fixture(autouse=True)
def _no_failure_pad(monkeypatch: pytest.MonkeyPatch) -> None:
    # The login leg pads a failure to a deadline in real time; tests/test_asvs_login_deadline.py owns
    # that property and nothing here asserts on timing.
    async def _no_sleep(deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", _no_sleep)


class _FakeNotifier:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    async def notify(self, event: SecurityEvent) -> bool:
        self.events.append(event)
        return True


def _actions(feed: list[dict[str, Any]], action: str) -> list[dict[str, Any]]:
    return [e for e in feed if e["action"] == action]


async def _local_user(store: MessageStore, username: str = "bob") -> None:
    await store.upsert_role(role_id="viewer", display_name="Viewer")
    await store.create_user(
        user_id=f"u-{username}",
        username=username,
        auth_provider="local",
        email=None,
        password_hash=hash_password(GOOD),
        password_generated=False,
        audits=(),
    )


async def _signed_in(service: AuthService, username: str = "bob") -> tuple[Identity, str]:
    out = await service.login(username, GOOD, client="10.0.0.7")
    assert out.ok and out.identity is not None and out.token is not None, out.error
    return out.identity, out.token


async def _lock_state(store: MessageStore, user_id: str) -> tuple[int, float | None]:
    user = await store.get_user(user_id)
    assert user is not None
    return user.failed_attempts, user.locked_until


async def _session_revoked(store: AuthStore, token: str) -> bool:
    session = await store.get_session(hash_token(token))
    return session is None or session.revoked_at is not None


async def _lock_by_sign_in(service: AuthService, username: str, attempts: int) -> None:
    for _ in range(attempts):
        assert not (await service.login(username, WRONG)).ok


# --- (a) re-auth failures lock the account at the login threshold -------------------------------


async def test_failed_reauth_attempts_lock_the_account_at_the_login_threshold() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)

        for _ in range(2):
            out = await service.reauth(identity, WRONG, token=token, client="10.0.0.7")
            assert not out.ok and not out.session_lost
        attempts, locked_until = await _lock_state(store, "u-bob")
        assert attempts == 2, "every failed re-auth must be counted on the account's row"
        assert locked_until is None, "below the threshold the account stays unlocked"

        # The crossing attempt.
        await service.reauth(identity, WRONG, token=token, client="10.0.0.7")
        _, locked_until = await _lock_state(store, "u-bob")
        assert locked_until is not None and locked_until > time.time()

        # The SAME lock the login leg enforces: a correct password at sign-in is now refused.
        refused = await service.login("bob", GOOD)
        assert not refused.ok and refused.error == "account locked"
    finally:
        await store.close()


async def test_reauth_and_login_failures_share_one_counter() -> None:
    """Not a parallel counter: one wrong sign-in plus two wrong re-auths is three, and locks."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)  # a clean sign-in, counter at zero

        assert not (await service.login("bob", WRONG)).ok
        for _ in range(2):
            assert not (await service.reauth(identity, WRONG, token=token)).ok
        _, locked_until = await _lock_state(store, "u-bob")
        assert locked_until is not None, "login and re-auth failures must feed one counter"
    finally:
        await store.close()


# --- (b) the lock gates sign-in, not the re-proofs of a live session ------------------------------


async def test_a_sign_in_lock_does_not_block_step_up_on_a_live_session() -> None:
    """An attacker who only knows the username can lock the account from the sign-in page, every
    lock window, indefinitely. If that lock also refused re-proofs, the owner's live sessions would
    lose step-up for as long as the attacker kept it up. The lock gates sign-in only."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        await _lock_by_sign_in(service, "bob", service.policy.lockout_threshold)
        attempts, locked_until = await _lock_state(store, "u-bob")
        assert locked_until is not None

        out = await service.reauth(identity, GOOD, token=token)
        assert out.ok and out.token is not None, "a live session must keep step-up during a lock"
        # The lock stands: a good re-proof during it neither lifts nor restarts the counter.
        assert await _lock_state(store, "u-bob") == (attempts, locked_until)
        assert not (await service.login("bob", GOOD)).ok, "sign-in stays locked"
    finally:
        await store.close()


async def _api_user(service: AuthService, username: str = "carol") -> None:
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=GOOD,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "reauth-lockout.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _api_login(c: httpx.AsyncClient, username: str = "carol") -> dict[str, str]:
    r = await c.post(
        "/auth/login", json={"username": username, "password": GOOD, "provider": "local"}
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


async def test_a_sign_in_lock_does_not_block_a_password_change_on_a_live_session(
    engine: Engine,
) -> None:
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    await _api_user(service)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        headers = await _api_login(c)
        await _lock_by_sign_in(service, "carol", service.policy.lockout_threshold)
        locked = await service.store.get_user_by_username("carol")
        assert locked is not None and locked.locked_until is not None

        r = await c.post(
            "/me/password",
            headers=headers,
            json={"current_password": GOOD, "new_password": NEW_GOOD},
        )
        assert r.status_code == 200, r.text
    changed = await service.store.get_user_by_username("carol")
    assert changed is not None and changed.password_hash != locked.password_hash
    # The owner's own rotation is an in-band way out of the lock again, as it was before #1138.
    assert changed.locked_until is None


async def test_a_reproof_failure_does_not_extend_a_live_lock() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        await _lock_by_sign_in(service, "bob", service.policy.lockout_threshold)
        before = await _lock_state(store, "u-bob")
        assert before[1] is not None

        out = await service.reauth(identity, WRONG, token=token)
        assert not out.ok and not out.locked, "checked as a wrong password, not refused as locked"
        assert await _lock_state(store, "u-bob") == before, "the lock must not be re-armed"
        # It is still charged to the session.
        assert service._reproof_session_failures[hash_token(token)][0] == 1
    finally:
        await store.close()


# --- (b2) each session gets at most lockout_threshold failed re-proofs ----------------------------


async def test_a_sessions_reproof_budget_revokes_it_at_the_threshold(engine: Engine) -> None:
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    await _api_user(service)
    identity, token = await _signed_in(service, "carol")
    threshold = service.policy.lockout_threshold
    for _ in range(threshold - 1):
        out = await service.reauth(identity, WRONG, token=token)
        assert not out.ok and not out.session_lost
    out = await service.reauth(identity, WRONG, token=token)
    assert out.session_lost, "the threshold-th failure must end the session"
    assert await _session_revoked(service.store, token)

    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.post(
            "/me/reauth", headers={"Authorization": f"Bearer {token}"}, json={"password": GOOD}
        )
        assert r.status_code == 401


async def test_a_stolen_session_gets_at_most_threshold_guesses_across_lock_cycles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The account lock releases itself every lock window. Charged only to the account, a stolen
    session would get ``threshold`` guesses per window, forever. Charged to the session, it gets
    ``threshold`` in total."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        verifies = 0
        real_argon2 = service._argon2

        async def counting(fn: Any, *args: Any) -> Any:
            nonlocal verifies
            verifies += 1
            return await real_argon2(fn, *args)

        monkeypatch.setattr(service, "_argon2", counting)
        for _ in range(4 * service.policy.lockout_threshold):
            await service.reauth(identity, WRONG, token=token)
            attempts, locked_until = await _lock_state(store, "u-bob")
            if locked_until is not None:  # the lock window passes, as the clock would move it
                await store.record_login_failure(
                    "u-bob", failed_attempts=attempts, locked_until=time.time() - 1
                )
        assert verifies == service.policy.lockout_threshold
    finally:
        await store.close()


async def test_a_parallel_burst_on_one_session_is_capped_at_the_threshold() -> None:
    """Re-proofs for one account run one at a time and check the session first, so a burst queued
    on one session cannot be verified past its budget, and a correct guess behind it is refused."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        burst = [service.reauth(identity, WRONG, token=token) for _ in range(8)]
        burst.append(service.reauth(identity, GOOD, token=token))
        results = await asyncio.gather(*burst)
        assert not results[-1].ok, "a correct guess queued behind the cap must be refused"
        attempts, locked_until = await _lock_state(store, "u-bob")
        assert attempts == 3 and locked_until is not None
        assert await _session_revoked(store, token)
        assert service._reproof_locks == {}, "the per-account lock entry must not leak"
        assert hash_token(token) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_a_failed_revoke_keeps_the_session_at_its_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The count is dropped only after the revoke commits. If the revoke write fails, the next
    attempt must revoke again without verifying, not start the session on a fresh budget."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(2):
            await service.reauth(identity, WRONG, token=token)
        real_revoke = store.revoke_session

        async def failing_revoke(token_hash: str, *, now: float | None = None) -> None:
            raise RuntimeError("synthetic: store write failed")

        monkeypatch.setattr(store, "revoke_session", failing_revoke)
        with pytest.raises(RuntimeError):
            await service.reauth(identity, WRONG, token=token)
        assert not await _session_revoked(store, token)
        # The attempt and the lockout it crossed were recorded before the revoke was tried.
        feed = await service.security_events_for("bob")
        assert len(_actions(feed, "auth.reauth")) == 3
        assert len(_actions(feed, "auth.account_locked")) == 1
        monkeypatch.setattr(store, "revoke_session", real_revoke)

        verifies = 0
        real_argon2 = service._argon2

        async def counting(fn: Any, *args: Any) -> Any:
            nonlocal verifies
            verifies += 1
            return await real_argon2(fn, *args)

        monkeypatch.setattr(service, "_argon2", counting)
        out = await service.reauth(identity, GOOD, token=token)
        assert out.session_lost and verifies == 0, "a session at its cap must not be verified again"
        assert await _session_revoked(store, token)
    finally:
        await store.close()


async def test_the_password_change_leg_does_not_reset_the_budget_on_a_refused_change() -> None:
    """A good current password followed by a change the policy refuses rotates nothing, so it must
    not wipe the session's failure count either."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        await service.reauth(identity, WRONG, token=token)
        await service.verify_current_password(identity, GOOD, token=token)
        assert service._reproof_session_failures[hash_token(token)][0] == 1
    finally:
        await store.close()


async def test_a_rotation_during_the_verify_cannot_strand_the_charge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rotation (a verified code, a passkey) that lands while a password re-proof is mid-verify
    would move the count to the new hash, and the failure would be charged to the retired one. The
    live session would then never count it: an uncharged guess per rotation. Rotation waits for the
    re-proof instead, and then carries the charge across."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        real_argon2 = service._argon2
        rotation: list[asyncio.Task[str | None]] = []

        async def rotate_mid_verify(fn: Any, *args: Any) -> Any:
            rotation.append(asyncio.create_task(service._rotate_session_token(token)))
            for _ in range(20):
                await asyncio.sleep(0)
            return await real_argon2(fn, *args)

        monkeypatch.setattr(service, "_argon2", rotate_mid_verify)
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        rotated = await rotation[0]
        assert rotated is not None
        assert service._session_reproof_failures(hash_token(rotated)) == 1
        assert hash_token(token) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_a_threshold_of_zero_revokes_on_the_first_failure_not_on_every_reproof() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=0, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        out = await service.reauth(identity, GOOD, token=token)
        assert out.ok, "a correct re-proof must not be refused by a zero threshold"
        assert out.token is not None
        assert (await service.reauth(identity, WRONG, token=out.token)).session_lost
    finally:
        await store.close()


async def test_one_account_cannot_evict_another_sessions_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Evicting a live count hands that session a fresh budget. One account's entries are capped, and
    at its cap or with the map full a new session is answered at the cap, so its caller revokes it on
    its first failure, instead of anything being evicted (BACKLOG #5336)."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_MAX", 3)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        assert service._charge_reproof_failure("victim", "u-victim") == 1
        for i in range(10):  # an attacker's own account, looping sign in and fail once
            service._charge_reproof_failure(f"attacker-{i}", "u-attacker")
        assert service._session_reproof_failures("victim") == 1, "the victim's count was evicted"
        owned = [
            h for h, (_, _, uid) in service._reproof_session_failures.items() if uid == "u-attacker"
        ]
        assert sorted(owned)[:2] == ["attacker-0", "attacker-1"], "a live count was evicted"
        assert all(service._session_reproof_failures(h) == 5 for h in sorted(owned)[2:])
        # Full: a third account's new session is answered at the cap, so its caller revokes it.
        assert service._charge_reproof_failure("other", "u-other") == 5
        assert service._session_reproof_failures("victim") == 1
    finally:
        await store.close()


async def test_an_account_at_its_cap_keeps_every_live_count_and_a_new_session_meets_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: at the per-account cap the account's oldest LIVE count was dropped, so round-
    robin guesses over more sessions than the cap each got a fresh budget. Now no live count goes:
    a new session is answered at the cap, so its caller revokes it."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        assert service._charge_reproof_failure("s-0", "u-bob") == 1
        assert service._charge_reproof_failure("s-0", "u-bob") == 2
        assert service._charge_reproof_failure("s-1", "u-bob") == 1
        assert service._charge_reproof_failure("s-2", "u-bob") == 5, "a new session was tracked"
        assert service._session_reproof_failures("s-0") == 2, "a live count was evicted"
        assert service._session_reproof_failures("s-1") == 1
        # Held AT the cap, so a revoke that fails still leaves the next attempt revoking unverified.
        assert service._session_reproof_failures("s-2") == 5
        # Another account is not touched by bob's cap.
        assert service._charge_reproof_failure("s-other", "u-other") == 1
    finally:
        await store.close()


async def test_a_reauth_past_the_account_cap_revokes_the_session_on_its_first_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336, end to end: with the account's live counts at the cap, a wrong re-proof on a
    new session ends that session rather than evicting another's count."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 1)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        first_identity, first = await _signed_in(service)
        assert not (await service.reauth(first_identity, WRONG, token=first)).ok
        assert service._session_reproof_failures(hash_token(first)) == 1
        identity, token = await _signed_in(service)
        out = await service.reauth(identity, WRONG, token=token)
        assert out.session_lost, "a session past the cap kept its budget"
        assert service._session_reproof_failures(hash_token(first)) == 1, "a live count went"
        assert hash_token(token) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_a_busy_account_whose_old_sessions_ended_is_not_revoked_on_its_first_typo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: a session the store ends without the service, here by a revoke, keeps its
    re-proof count, so at the account's cap the counts of sessions the store shows as revoked or
    holds no row for are dropped before the verify. Otherwise the cap
    would fill with dead sessions' counts and revoke every new session of the account on its first
    typo."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        ended: list[str] = []
        for _ in range(2):
            identity, token = await _signed_in(service)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            await store.revoke_session(hash_token(token))  # ended outside the service
            ended.append(hash_token(token))
        assert all(service._session_reproof_failures(h) == 1 for h in ended)
        identity, token = await _signed_in(service)
        out = await service.reauth(identity, WRONG, token=token)
        assert not out.ok and not out.session_lost, "revoked on its first typo"
        assert service._session_reproof_failures(hash_token(token)) == 1
        assert all(h not in service._reproof_session_failures for h in ended)
    finally:
        await store.close()


async def test_a_session_row_that_does_not_parse_keeps_its_count_at_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5505: the drop at the account's cap read a listing that leaves out a session row
    that does not parse, so that unrevoked session's count was dropped and a cap slot opened.
    Its count is kept, as every unrevoked row's is."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    path = tmp_path / "reproof-cap.db"
    store = await MessageStore.open(path)
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        held: list[tuple[Identity, str]] = []
        for _ in range(2):
            identity, token = await _signed_in(service)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            held.append((identity, token))
        bad = hash_token(held[0][1])
        conn = sqlite3.connect(path)
        try:
            conn.execute("UPDATE sessions SET last_used_at='x' WHERE token_hash=?", (bad,))
            conn.commit()
        finally:
            conn.close()
        identity, token = held[1]
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        assert service._session_reproof_failures(bad) == 1, "an unrevoked session's count went"
        assert service._session_reproof_failures(hash_token(token)) == 2
    finally:
        await store.close()


def _count_password_verifies(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Wrap the service's ``verify_password`` and return the list each call appends to."""
    verified: list[object] = []
    real_verify = verify_password

    def counting_verify(*args: Any, **kwargs: Any) -> bool:
        verified.append(args)
        return bool(real_verify(*args, **kwargs))

    monkeypatch.setattr("messagefoundry.auth.service.verify_password", counting_verify)
    return verified


async def _session_ended(store: AuthStore, token: str) -> bool:
    """The row is still there under this token and carries a revoke. Unlike
    :func:`_session_revoked`, a missing row does not count, since a step-up re-keys the row away."""
    session = await store.get_session(hash_token(token))
    return session is not None and session.revoked_at is not None


async def test_a_reproof_on_a_session_past_its_expiry_is_gone_and_never_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: a just-expired session whose re-proofs queued behind the lock is one the
    validator refuses, so it is refused as gone and ended before any verify, never verified on the
    budget it had or on a fresh one. The session is kept in use up to the step, so only its absolute
    expiry, not its idle window, refuses it."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 1)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        verified = _count_password_verifies(monkeypatch)
        for _ in range(3):
            assert not (await service.reauth(identity, WRONG, token=token)).ok
        assert len(verified) == 3, "the verify counter does not see a re-proof"
        verified.clear()
        assert service._session_reproof_failures(hash_token(token)) == 3
        lifetime = service._settings.session_absolute_hours * 3600
        later = time.time() + lifetime + 60
        await store.touch_session(hash_token(token), now=later - 60)
        monkeypatch.setattr(time, "time", lambda: later)
        out = await service.reauth(identity, WRONG, token=token)
        assert out.session_lost and not out.ok
        assert verified == [], "a guess on an expired session was verified"
        assert await _session_ended(store, token)
        assert hash_token(token) not in service._reproof_session_failures
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("last_use", "clock"),
    [
        # Stepped back before both stamps.
        pytest.param(None, -600.0, id="both_stamps"),
        # A used session, stepped back to between its creation and its last use: only
        # ``last_used_at`` lies ahead, and the idle window would read as reset.
        pytest.param(300.0, 150.0, id="last_use_only"),
        # A last use stamped before creation, so only ``created_at`` lies ahead of the clock.
        pytest.param(-300.0, -150.0, id="creation_only"),
    ],
)
async def test_a_reproof_after_the_clock_steps_back_is_gone_and_never_verified(
    monkeypatch: pytest.MonkeyPatch, last_use: float | None, clock: float
) -> None:
    """BACKLOG #5336: after a backward clock step a session stamp lies ahead of the clock, which the
    validator refuses, so a re-proof on it is refused as gone and ended before any verify -- even
    with the right password, which would otherwise step the session up. ``last_use`` and ``clock``
    are offsets from the session's creation stamp."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        verified = _count_password_verifies(monkeypatch)
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        assert len(verified) == 1, "the verify counter does not see a re-proof"
        verified.clear()
        assert service._session_reproof_failures(hash_token(token)) == 1
        attempts_before, _ = await _lock_state(store, "u-bob")
        row = await store.get_session(hash_token(token))
        assert row is not None
        if last_use is not None:
            await store.touch_session(hash_token(token), now=row.created_at + last_use)
        stepped_clock = row.created_at + clock
        monkeypatch.setattr(time, "time", lambda: stepped_clock)
        out = await service.reauth(identity, GOOD, token=token)
        assert out.session_lost and not out.ok, "a session stamped ahead of the clock stepped up"
        assert verified == [], "a re-proof on a session ahead of the clock was verified"
        assert await _lock_state(store, "u-bob") == (attempts_before, None)
        assert await _session_ended(store, token)
        assert hash_token(token) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_a_refused_revoke_of_a_lapsed_session_is_still_refused_as_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: the revoke a re-proof makes of a lapsed session is refused here with the
    closed connection's bare ``ValueError``. The re-proof is still refused as gone, never a 500,
    and the session keeps its count, since the revoke did not commit."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=token)).ok

        async def refused(*_args: object, **_kwargs: object) -> object:
            raise ValueError("no active connection")

        monkeypatch.setattr(store, "revoke_session", refused)
        later = time.time() + service._settings.session_absolute_hours * 3600 + 60
        monkeypatch.setattr(time, "time", lambda: later)
        out = await service.reauth(identity, WRONG, token=token)
        assert out.session_lost and not out.ok
        assert service._session_reproof_failures(hash_token(token)) == 1
    finally:
        await store.close()


async def test_many_accounts_ended_sessions_do_not_fill_the_global_map(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: no account here reaches its own cap, so only the drop at each sign-out keeps
    the whole map from filling with dead counts and revoking every new session on its first typo."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_MAX", 3)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        for name in ("ann", "ben", "cat", "dan"):
            await _local_user(store, name)
            identity, token = await _signed_in(service, name)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            await service.logout(token, client=None, proven_at=None)
        assert service._reproof_session_failures == {}, "an ended session kept its count"
        await _local_user(store, "eve")
        identity, token = await _signed_in(service, "eve")
        out = await service.reauth(identity, WRONG, token=token)
        assert not out.ok and not out.session_lost, "revoked on its first typo"
        assert service._session_reproof_failures(hash_token(token)) == 1
    finally:
        await store.close()


async def test_a_deleted_accounts_counts_are_dropped() -> None:
    """BACKLOG #5336: deleting an account ends its sessions, so their counts go with it. Kept,
    they would sit under a user id nobody can re-prove as, which no drop at a cap ever reaches."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        assert service._session_reproof_failures(hash_token(token)) == 1
        await service.delete_user("u-bob", actor="admin")
        assert service._reproof_session_failures == {}
    finally:
        await store.close()


async def test_the_reproved_session_keeps_its_count_whatever_the_listing_says(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: the session was found live, but the listing the cap's drop reads comes a
    moment later, and a session ended in between is not listed. Its own count is kept, so the
    guess is charged on the budget it has, not a fresh one."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 1)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=token)).ok

        async def expired_meanwhile(*_args: object, **_kwargs: object) -> list[object]:
            return []

        monkeypatch.setattr(store, "list_sessions", expired_meanwhile)
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        assert service._session_reproof_failures(hash_token(token)) == 2, "a fresh budget"
    finally:
        await store.close()


async def test_a_forward_clock_step_does_not_reset_a_live_sessions_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: the drop at the account's cap read the store's listing, which filters on
    ``expires_at >= now``. During a forward wall-clock step past the session lifetime every older
    session dropped out of it, so their counts were dropped; once the clock was set right those
    sessions came back live on a fresh budget. Only a revoked or deleted session's count goes.
    The session cap is off, because its own revoke ends the older sessions at the stepped sign-in,
    and a count of a session the store ended is rightly dropped."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(
            store, AuthSettings(lockout_threshold=5, require_mfa=False, max_sessions_per_user=0)
        )
        await _local_user(store)
        old: list[str] = []
        for _ in range(2):
            identity, token = await _signed_in(service)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            old.append(hash_token(token))
        real_time = time.time
        stepped = real_time() + service._settings.session_absolute_hours * 3600 + 60
        monkeypatch.setattr(time, "time", lambda: stepped)
        identity, token = await _signed_in(service)
        out = await service.reauth(identity, WRONG, token=token)
        monkeypatch.setattr(time, "time", real_time)
        assert all(service._session_reproof_failures(h) == 1 for h in old), "a budget was reset"
        for h in old:  # control: the store never ended them, so they are live again now
            row = await store.get_session(h)
            assert row is not None and row.revoked_at is None
        # The account had no room left, so the new session was answered at the cap (fail closed).
        assert out.session_lost and not out.ok
    finally:
        await store.close()


async def test_a_refused_read_at_the_reproof_cap_leaves_the_reproof_to_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: the drop at the account's cap is housekeeping. A refused read of the
    account's sessions, here the closed connection's bare ``ValueError``, is logged, the counts
    stay, and the re-proof is verified and charged as before, never a 500."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 1)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=token)).ok

        async def refused(*_args: object, **_kwargs: object) -> object:
            raise ValueError("no active connection")

        monkeypatch.setattr(store, "list_sessions", refused)
        out = await service.reauth(identity, WRONG, token=token)
        assert not out.ok and not out.session_lost
        assert service._session_reproof_failures(hash_token(token)) == 2
    finally:
        await store.close()


async def test_an_admin_revoke_drops_the_accounts_counts_and_keeps_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: a revoke of every session of one account drops that account's counts, and
    no other account's."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store)
        await _local_user(store, "ann")
        identity, token = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=token)).ok
        other_identity, other = await _signed_in(service, "ann")
        assert not (await service.reauth(other_identity, WRONG, token=other)).ok
        assert await service.revoke_sessions_for_user("u-bob", actor="admin") == 1
        assert hash_token(token) not in service._reproof_session_failures
        assert service._session_reproof_failures(hash_token(other)) == 1
    finally:
        await store.close()


@pytest.mark.parametrize("refusal", ["operational", "closed"])
async def test_a_refused_read_after_the_session_cap_loses_neither_its_row_nor_the_token(
    monkeypatch: pytest.MonkeyPatch, refusal: str
) -> None:
    """BACKLOG #5336: the session cap's revoke names no hash, so the counts it ended are found by
    reading the account's sessions again. That read comes after the cap's ``auth.session_revoked``
    row, and a refusal of it is logged: the sign-in still returns its token, and the row stands.
    ``closed`` is the bare ``ValueError`` aiosqlite raises for a closed connection, which the
    session-write set does not take."""
    import json

    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(
            store, AuthSettings(lockout_threshold=5, require_mfa=False, max_sessions_per_user=1)
        )
        await _local_user(store)
        identity, first = await _signed_in(service)
        assert not (await service.reauth(identity, WRONG, token=first)).ok
        assert service._session_reproof_failures(hash_token(first)) == 1

        async def refused(*_args: object, **_kwargs: object) -> object:
            if refusal == "closed":
                raise ValueError("no active connection")
            raise sqlite3.OperationalError("synthetic: the read was refused")

        monkeypatch.setattr(store, "list_sessions", refused)
        out = await service.login("bob", GOOD, client="10.0.0.7")
        assert out.ok and out.token is not None, out.error
        cap_rows = [
            json.loads(str(row["detail"]))
            for row in await store.list_audit()
            if row["action"] == "auth.session_revoked" and row["detail"]
        ]
        assert any(d.get("scope") == "cap" for d in cap_rows), cap_rows
        # The read was refused, so the ended session's count stays, to a later drop.
        assert service._session_reproof_failures(hash_token(first)) == 1
    finally:
        await store.close()


async def test_an_account_at_its_cap_prunes_its_expired_counts_before_refusing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: an entry older than the absolute session lifetime belongs to no live session,
    so it goes first when the account is at its cap, even with the map itself far from full."""
    monkeypatch.setattr("messagefoundry.auth.service._REPROOF_SESSION_PER_USER", 2)
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        lifetime = service._settings.session_absolute_hours * 3600
        long_ago = time.monotonic() - lifetime - 60
        service._reproof_session_failures["old"] = (3, long_ago, "u-bob")
        assert service._charge_reproof_failure("live", "u-bob") == 1
        assert service._charge_reproof_failure("new", "u-bob") == 1, "the expired entry stayed"
        assert "old" not in service._reproof_session_failures
        assert service._session_reproof_failures("live") == 1
    finally:
        await store.close()


async def test_a_lock_set_by_another_leg_during_the_verify_does_not_block_or_get_cleared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A sign-in failure can lock the account while a re-proof waits on its verify. The re-proof
    still succeeds, since the lock gates sign-in only, and it must not clear the lock it did not see
    at the start."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        assert not (await service.login("bob", WRONG)).ok  # one earlier failure on the row
        real_argon2 = service._argon2

        async def lock_lands_mid_verify(fn: Any, *args: Any) -> Any:
            result = await real_argon2(fn, *args)
            await store.record_login_failure(
                "u-bob", failed_attempts=3, locked_until=time.time() + 900
            )
            return result

        monkeypatch.setattr(service, "_argon2", lock_lands_mid_verify)
        out = await service.reauth(identity, GOOD, token=token)
        assert out.ok
        attempts, locked_until = await _lock_state(store, "u-bob")
        assert locked_until is not None and attempts == 3, "the re-proof lifted a live lock"
    finally:
        await store.close()


async def test_a_wrong_current_password_counts_and_is_audited_once() -> None:
    """``POST /me/password`` re-proves the current password, so it is a re-auth ceremony too."""
    # Imported here so the module still collects against a tree that predates the type.
    from messagefoundry.auth.service import CurrentPasswordCheck

    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(2):
            got = await service.verify_current_password(
                identity, WRONG, token=token, client="10.0.0.8"
            )
            assert got is CurrentPasswordCheck.WRONG
        got = await service.verify_current_password(identity, WRONG, token=token, client="10.0.0.8")
        assert got is CurrentPasswordCheck.SESSION_ENDED
        assert (await _lock_state(store, "u-bob"))[1] is not None

        feed = await service.security_events_for("bob")
        locked = _actions(feed, "auth.account_locked")
        assert len(locked) == 1
        assert locked[0]["detail"] is None  # no richer than the attempt's own row
        failed = _actions(feed, "auth.password_change_failed")
        assert [f["detail"] for f in failed] == [
            '{"reason": "session_revoked"}',
            '{"reason": "bad_password"}',
            '{"reason": "bad_password"}',
        ]
    finally:
        await store.close()


# --- (c) the crossing attempt is audited and reaches the feed -----------------------------------


async def test_the_reauth_crossing_attempt_audits_account_locked_once_and_notifies() -> None:
    store = await MessageStore.open(":memory:")
    notifier = _FakeNotifier()
    service = AuthService(
        store,
        AuthSettings(lockout_threshold=3, require_mfa=False),
        security_notifier=notifier,
    )
    try:
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(3):
            await service.reauth(identity, WRONG, token=token, client="10.0.0.9")

        feed = await service.security_events_for("bob")
        locked = _actions(feed, "auth.account_locked")
        assert len(locked) == 1
        # Mirrors the auth.reauth row beside it; the failure count stays in the notice.
        assert locked[0]["detail"] == '{"provider": "local"}'
        reauths = _actions(feed, "auth.reauth")
        assert len(reauths) == 3, "each attempt audited exactly once"
        assert '"session_revoked": true' in str(reauths[0]["detail"])
        assert '"session_revoked": false' in str(reauths[-1]["detail"])

        # The lock notice runs as a background task (BACKLOG #2216); finish it, never sleep.
        await service.drain_background()
        notices = [e for e in notifier.events if e.event_type == ACCOUNT_LOCKED]
        assert len(notices) == 1
        # ADR 0197: the notice also names the lock and its cycle count, a closed-set detail.
        assert notices[0].detail == {"failed_attempts": 3, "lock": "sign_in", "cycle": 1}
        assert notices[0].client_ip == "10.0.0.9"
    finally:
        # Again here, so a failure above cannot leave the notice running (vault BACKLOG #3120).
        await service.drain_background(timeout=20.0)
        await store.close()


async def test_the_json_routes_count_end_the_session_and_the_feed_shows_it(
    engine: Engine,
) -> None:
    service = AuthService(engine.store, AuthSettings(lockout_threshold=3, require_mfa=False))
    await service.initialize()
    await _api_user(service)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        headers = await _api_login(c)
        before = await service.store.get_user_by_username("carol")
        assert before is not None

        # Two wrong re-auths and one wrong current password: one counter, three failures. The third
        # also exhausts this session's budget, so it ends the session.
        for _ in range(2):
            r = await c.post("/me/reauth", headers=headers, json={"password": WRONG})
            assert r.status_code == 403
        r = await c.post(
            "/me/password",
            headers=headers,
            json={"current_password": WRONG, "new_password": NEW_GOOD},
        )
        assert r.status_code == 401 and r.json()["detail"] == "session ended; sign in again"

        # The session is gone: even the right password gets nowhere on it.
        r = await c.post("/me/reauth", headers=headers, json={"password": GOOD})
        assert r.status_code == 401
        r = await c.post(
            "/me/password",
            headers=headers,
            json={"current_password": GOOD, "new_password": NEW_GOOD},
        )
        assert r.status_code == 401
    after = await service.store.get_user_by_username("carol")
    assert after is not None and after.password_hash == before.password_hash
    assert after.locked_until is not None
    feed = await service.security_events_for("carol")
    assert [e["action"] for e in feed].count("auth.account_locked") == 1


# --- (d) a directory account's failed re-bind counts toward ENGINE lockout ----------------------


def _principal() -> AdPrincipal:
    return AdPrincipal(
        username="dana",
        display_name="Dana",
        email="dana@test.invalid",
        dn="CN=dana,OU=Staff,DC=test,DC=invalid",
        groups=frozenset({"CN=mf-operators,OU=Groups,DC=test,DC=invalid"}),
        directory_object_id="a79c897c-1793-5458-bd1b-b3ae0642c0e3",
    )


class _FakeDirectory:
    """Accepts one synthetic credential; ``down`` simulates an unreachable directory."""

    def __init__(self) -> None:
        self.binds = 0
        self.down = False
        self.known = True  # False = the directory has no such principal (renamed, disabled, ...)

    def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
        self.binds += 1
        if self.down:
            raise LdapError("synthetic: directory unreachable")
        if not self.known:
            return DirectoryBind(DirectoryAnswer.NOT_FOUND)
        return DirectoryBind(DirectoryAnswer.FOUND, _principal() if password == AD_GOOD else None)

    def resolve_principal(self, username: str, **_: object) -> AdPrincipal | None:
        return _principal() if self.known else None


async def _ad_service(
    store: MessageStore, directory: _FakeDirectory, *, threshold: int = 3
) -> AuthService:
    settings = AuthSettings(
        ad_enabled=True,
        ad_server="ldaps://dc.test.invalid",
        ad_user_search_base="OU=Staff,DC=test,DC=invalid",
        ad_bind_dn="CN=svc,OU=Service,DC=test,DC=invalid",
        ad_bind_password="synthetic",
        lockout_threshold=threshold,
        require_mfa=False,
    )
    service = AuthService(store, settings, ldap=directory)  # type: ignore[arg-type]
    await service.initialize()
    await service.set_ad_group_map(
        [("CN=mf-operators,OU=Groups,DC=test,DC=invalid", Role.VIEWER.value)], actor="test"
    )
    return service


async def test_a_directory_accounts_failed_rebind_counts_toward_engine_lockout() -> None:
    store = await MessageStore.open(":memory:")
    try:
        directory = _FakeDirectory()
        service = await _ad_service(store, directory)
        out = await service._complete_ad_login(_principal(), None, mfa_verified=True)
        assert out.ok and out.identity is not None and out.token is not None, out.error
        identity, token = out.identity, out.token

        # A directory OUTAGE is not a guess: it must not count, or a DC blip would lock every
        # operator who tried to step up during it.
        directory.down = True
        assert not (await service.reauth(identity, AD_GOOD, token=token)).ok
        assert (await _lock_state(store, identity.user_id))[0] == 0
        directory.down = False

        # Nor is a principal the directory cannot find: every re-bind fails whatever is typed, so
        # counting it would lock the engine row, and so the Kerberos and OIDC sign-ins, for nothing.
        directory.known = False
        for _ in range(3):
            assert not (await service.reauth(identity, AD_GOOD, token=token)).ok
        assert (await _lock_state(store, identity.user_id))[0] == 0
        directory.known = True

        for _ in range(3):
            assert not (await service.reauth(identity, WRONG, token=token)).ok
        _, locked_until = await _lock_state(store, identity.user_id)
        assert locked_until is not None, (
            "a rejected directory re-bind must count toward engine lockout"
        )

        feed = await service.security_events_for("dana")
        locked = _actions(feed, "auth.account_locked")
        assert len(locked) == 1
        assert locked[0]["detail"] == '{"provider": "ad"}'

        # The third rejected bind also spent the session's budget: it is revoked, and nothing more
        # reaches the directory through it.
        assert await _session_revoked(store, token)
        binds_before = directory.binds
        assert (await service.reauth(identity, AD_GOOD, token=token)).session_lost
        assert directory.binds == binds_before
    finally:
        await store.close()


async def test_an_ad_session_sends_at_most_threshold_binds() -> None:
    """Each rejected re-bind reaches the DC and counts there too. Charged only to the engine lock,
    a stolen session would send ``threshold`` binds every lock window, which a domain lockout policy
    can turn into a domain lockout. Charged to the session, it sends ``threshold`` in total."""
    store = await MessageStore.open(":memory:")
    try:
        directory = _FakeDirectory()
        service = await _ad_service(store, directory, threshold=5)
        out = await service._complete_ad_login(_principal(), None, mfa_verified=True)
        assert out.ok and out.identity is not None and out.token is not None, out.error
        for _ in range(20):
            await service.reauth(out.identity, WRONG, token=out.token)
            attempts, locked_until = await _lock_state(store, out.identity.user_id)
            if locked_until is not None:  # the lock window passes
                await store.record_login_failure(
                    out.identity.user_id, failed_attempts=attempts, locked_until=time.time() - 1
                )
        assert directory.binds == 5, "the 6th attempt must never reach the directory"
    finally:
        await store.close()


def test_the_security_doc_says_reauth_counts_and_does_not_lock_the_directory() -> None:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SECURITY.md").read_text(encoding="utf-8")
    assert "auth.account_locked" in doc and "auth.login_after_failures" in doc
    assert "auth.password_change_failed" in doc
    assert "never writes a lock to the directory account" in doc


# --- (e) a successful re-auth after failures is labelled like a login after failures ------------


async def test_a_reauth_success_after_failures_is_flagged_and_clears_the_counter() -> None:
    store = await MessageStore.open(":memory:")
    try:
        notifier = _FakeNotifier()
        service = AuthService(
            store,
            AuthSettings(lockout_threshold=10, require_mfa=False),
            security_notifier=notifier,
        )
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(SUSPICIOUS_LOGIN_FAILURE_THRESHOLD):
            await service.reauth(identity, WRONG, token=token)
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
        assert out.ok and out.token is not None

        feed = await service.security_events_for("bob")
        flagged = _actions(feed, "auth.login_after_failures")
        assert len(flagged) == 1
        assert flagged[0]["detail"] == '{"provider": "local"}'
        notices = [e for e in notifier.events if e.event_type == LOGIN_AFTER_FAILURES]
        assert [n.detail for n in notices] == [
            {"failed_attempts": SUSPICIOUS_LOGIN_FAILURE_THRESHOLD}
        ]
        # Full authentication on a session that owes no factor clears the counter, as login does.
        assert (await _lock_state(store, "u-bob"))[0] == 0
        assert (await service.reauth(identity, GOOD, token=out.token)).ok
        assert (
            len(_actions(await service.security_events_for("bob"), "auth.login_after_failures"))
            == 1
        )
    finally:
        await store.close()


async def test_a_reauth_success_one_failure_short_is_not_flagged() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=10, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(SUSPICIOUS_LOGIN_FAILURE_THRESHOLD - 1):
            await service.reauth(identity, WRONG, token=token)
        assert (await service.reauth(identity, GOOD, token=token)).ok
        assert not _actions(await service.security_events_for("bob"), "auth.login_after_failures")
    finally:
        await store.close()


async def test_a_password_reauth_on_an_mfa_pending_session_does_not_clear_code_failures() -> None:
    """BACKLOG #1638 parity. The counter clears at FULL authentication. A password re-auth on a
    session still owing its second factor is not that, so it must not shed a run of wrong codes --
    otherwise password, four wrong codes, re-auth, four wrong codes would never lock."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(
            store,
            AuthSettings(
                mfa_verify_min_elapsed_seconds=0, lockout_threshold=5, mfa_recovery_code_count=2
            ),
        )
        admin = await create_admin(service)
        first = await service.login(admin.username, admin.password)
        assert first.ok and first.identity is not None and first.token is not None
        enroll = await service.begin_mfa_enrollment(first.identity)
        assert (
            await service.confirm_mfa_enrollment(
                first.identity, fresh_totp(enroll.secret), token=first.token
            )
        ).ok

        pending = await service.login(admin.username, admin.password)
        assert pending.ok and pending.identity is not None and pending.token is not None
        live = fresh_totp(enroll.secret)
        wrong_code = f"{(int(live[0]) + 1) % 10}{live[1:]}"
        for _ in range(2):
            assert not (await service.verify_mfa(pending.token, wrong_code)).ok
        assert (await service.reauth(pending.identity, admin.password, token=pending.token)).ok
        user = await store.get_user_by_username(admin.username)
        # ADR 0197: wrong codes feed the SECOND-STEP counter.
        assert user is not None and user.second_step_failed_attempts == 2
    finally:
        await store.close()


# --- (4) clearing rules match login's ------------------------------------------------------------


async def test_a_reauth_lock_expires_on_the_login_clock_and_an_admin_reset_clears_it() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
        await _local_user(store)
        identity, token = await _signed_in(service)
        for _ in range(3):
            await service.reauth(identity, WRONG, token=token)
        attempts, locked_until = await _lock_state(store, "u-bob")
        assert locked_until is not None

        assert not (await service.login("bob", GOOD)).ok, "sign-in is locked"
        # Timed expiry: move the stored deadline into the past, as the clock would. The session that
        # failed three times was revoked, so the proof is a fresh sign-in.
        await store.record_login_failure("u-bob", failed_attempts=attempts, locked_until=1.0)
        assert (await service.login("bob", GOOD)).ok

        identity, token = await _signed_in(service)
        for _ in range(3):
            await service.reauth(identity, WRONG, token=token)
        assert (await _lock_state(store, "u-bob"))[1] is not None
        await service.admin_reset_password("u-bob", actor="test-admin")
        assert (await _lock_state(store, "u-bob"))[1] is None, "the admin reset clears the lock"
    finally:
        await store.close()


def test_the_admin_unlock_cli_clears_a_lock_set_by_reauth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)
    db = tmp_path / "reauth-unlock.db"

    async def lock() -> tuple[Identity, str]:
        store = await MessageStore.open(db)
        try:
            service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
            await _local_user(store, "admin")
            identity, token = await _signed_in(service, "admin")
            for _ in range(3):
                await service.reauth(identity, WRONG, token=token)
            assert (await _lock_state(store, "u-admin"))[1] is not None
            return identity, token
        finally:
            await store.close()

    asyncio.run(lock())
    assert main(["admin-unlock", "--username", "admin", "--db", str(db)]) == 0
    capsys.readouterr()

    async def sign_in_after_unlock() -> bool:
        store = await MessageStore.open(db)
        try:
            service = AuthService(store, AuthSettings(lockout_threshold=3, require_mfa=False))
            # The session that failed three times was revoked, so the proof is a fresh sign-in.
            return (await service.login("admin", GOOD)).ok
        finally:
            await store.close()

    assert asyncio.run(sign_in_after_unlock()), "admin-unlock must lift a lock that re-auth set"


_FAR_FUTURE = 10 * 365 * 86400.0


async def test_the_reapers_purged_sessions_lose_their_counts() -> None:
    """BACKLOG #5336: the session reaper ends rows without naming them by hash, so its follow-up
    drops the counts of the sessions it took and keeps a live session's. Without it, many accounts'
    purged sessions would hold the whole map, which no drop at one account's cap reaches."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        await _local_user(store, "ann")
        identity, purged = await _signed_in(service, "ann")
        assert not (await service.reauth(identity, WRONG, token=purged)).ok
        assert await store.purge_expired_sessions(now=time.time() + _FAR_FUTURE) >= 1
        await _local_user(store, "ben")
        identity, live = await _signed_in(service, "ben")
        assert not (await service.reauth(identity, WRONG, token=live)).ok
        assert hash_token(purged) in service._reproof_session_failures
        await service.drop_reaped_reproof_counts()
        assert hash_token(purged) not in service._reproof_session_failures
        assert service._session_reproof_failures(hash_token(live)) == 1
    finally:
        await store.close()


async def test_a_refused_read_keeps_the_reaped_counts(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5336: the drop after a purge is housekeeping, so a store that refuses the read
    leaves the counts in place (fail closed), logged, rather than failing the reaper's pass. Three
    refusals in a row end the pass, so an outage costs three reads, not one per account."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        tokens = []
        for name in ("ann", "ben", "cat", "dan", "eve"):
            await _local_user(store, name)
            identity, token = await _signed_in(service, name)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            tokens.append(token)
        await store.purge_expired_sessions(now=time.time() + _FAR_FUTURE)
        reads = []

        async def refused(*args: object, **_kwargs: object) -> object:
            reads.append(args)
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(store, "list_sessions", refused)
        with caplog.at_level("WARNING", logger="messagefoundry.auth.service"):
            await service.drop_reaped_reproof_counts()
        assert all(service._session_reproof_failures(hash_token(t)) == 1 for t in tokens)
        assert len(reads) == service_module._REAPED_DROP_REFUSALS
        assert any("this pass drops no more" in r.getMessage() for r in caplog.records)
    finally:
        await store.close()


async def test_an_unparseable_account_between_refusals_resets_the_refused_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5336: pins one case of the reset as built. An account whose row does not parse
    keeps its counts and still starts the run of refusals again, so refused, unparseable, refused,
    refused is not three in a run while the bound is three, and the account after them is read."""
    # The walk below discriminates reset from no reset only at a bound of three.
    assert service_module._REAPED_DROP_REFUSALS == 3
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        tokens = {}
        for name in ("ann", "ben", "cat", "dan", "eve"):
            await _local_user(store, name)
            identity, token = await _signed_in(service, name)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            tokens[name] = token
        await store.purge_expired_sessions(now=time.time() + _FAR_FUTURE)
        real = store.list_sessions
        reads: list[str] = []

        async def walk(user_id: str, *args: Any, **kwargs: Any) -> Any:
            reads.append(user_id)
            if user_id == "u-ben":
                raise RowSealError("session")
            if user_id in {"u-ann", "u-cat", "u-dan"}:
                raise sqlite3.OperationalError("database is locked")
            return await real(user_id, *args, **kwargs)

        monkeypatch.setattr(store, "list_sessions", walk)
        with caplog.at_level("WARNING", logger="messagefoundry.auth.service"):
            await service.drop_reaped_reproof_counts()
        assert reads == ["u-ann", "u-ben", "u-cat", "u-dan", "u-eve"]
        assert not any("this pass drops no more" in r.getMessage() for r in caplog.records)
        for name in ("ann", "ben", "cat", "dan"):
            assert service._session_reproof_failures(hash_token(tokens[name])) == 1
        assert hash_token(tokens["eve"]) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_one_accounts_refused_read_does_not_starve_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: an account whose read the store keeps refusing, such as one with a row the
    driver cannot decode, keeps its own counts, and the drop still reaches every other account,
    on every pass and whatever order the accounts come in."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        tokens = {}
        for name in ("ann", "ben", "cat"):
            await _local_user(store, name)
            identity, token = await _signed_in(service, name)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            tokens[name] = token
        await store.purge_expired_sessions(now=time.time() + _FAR_FUTURE)
        real = store.list_sessions

        async def flaky(user_id: str, *args: Any, **kwargs: Any) -> Any:
            if user_id == "u-ann":
                raise sqlite3.OperationalError("Could not decode to UTF-8 column 'user_id'")
            return await real(user_id, *args, **kwargs)

        monkeypatch.setattr(store, "list_sessions", flaky)
        await service.drop_reaped_reproof_counts()
        assert service._session_reproof_failures(hash_token(tokens["ann"])) == 1
        assert hash_token(tokens["ben"]) not in service._reproof_session_failures
        assert hash_token(tokens["cat"]) not in service._reproof_session_failures
    finally:
        await store.close()


async def test_a_defect_for_one_account_does_not_starve_the_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5336: a defect reading one account's sessions is raised only after the other
    accounts were tried, so one bad account cannot keep every account after it from its drop."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(lockout_threshold=5, require_mfa=False))
        tokens = {}
        for name in ("ann", "ben"):
            await _local_user(store, name)
            identity, token = await _signed_in(service, name)
            assert not (await service.reauth(identity, WRONG, token=token)).ok
            tokens[name] = token
        await store.purge_expired_sessions(now=time.time() + _FAR_FUTURE)
        real = store.list_sessions

        async def flaky(user_id: str, *args: Any, **kwargs: Any) -> Any:
            if user_id == "u-ann":
                raise sqlite3.ProgrammingError("synthetic defect")
            return await real(user_id, *args, **kwargs)

        monkeypatch.setattr(store, "list_sessions", flaky)
        with pytest.raises(sqlite3.ProgrammingError):
            await service.drop_reaped_reproof_counts()
        assert service._session_reproof_failures(hash_token(tokens["ann"])) == 1
        assert hash_token(tokens["ben"]) not in service._reproof_session_failures
    finally:
        await store.close()
