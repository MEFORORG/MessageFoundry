# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8289: a re-auth whose stamp write commits and then raises, with every later store
write refused, must not leave the original token live, stamped and unrotated.

``AuthService.reauth`` stamps the session against its old hash, then rotates it, and only then
clears the account's lockout counters (BACKLOG #5900). The stamp window revokes the stamped hash
when anything raises before the rotation, but under this fault that revoke is refused too, so the
store row stays live with a fresh ``reauth_at``. The revoke that ends it here is the service's own,
kept in process, so it depends on no later store write. Once the store answers again, the store
revoke is asked again and lands.

All credentials here are synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.auth.identity import Identity
from messagefoundry.auth.notifications import SUSPICIOUS_LOGIN_FAILURE_THRESHOLD
from messagefoundry.auth.passwords import hash_password
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.store import MessageStore

GOOD = "Synth3tic-Pass-Phrase!!"
WRONG = "not-the-password"

#: The store writes a re-auth can make after its stamp. Each is refused while the fault holds.
_LATER_WRITES = (
    "revoke_session",
    "record_audit",
    "rotate_session",
    "record_login_success",
    "record_login_failure",
    "touch_session",
    "supersede_session",
)


@pytest.fixture(autouse=True)
def _no_failure_pad(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_sleep(deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", _no_sleep)


async def _setup(store: MessageStore) -> tuple[AuthService, Identity, str]:
    service = AuthService(store, AuthSettings(lockout_threshold=10, require_mfa=False))
    await store.upsert_role(role_id="viewer", display_name="Viewer")
    await store.create_user(
        user_id="u-bob",
        username="bob",
        auth_provider="local",
        email=None,
        password_hash=hash_password(GOOD),
        password_generated=False,
        audits=(),
    )
    out = await service.login("bob", GOOD, client="10.0.0.7")
    assert out.ok and out.identity is not None and out.token is not None, out.error
    # A run of failures, so the correct re-auth below is due a clear (the residual's case).
    for _ in range(SUSPICIOUS_LOGIN_FAILURE_THRESHOLD):
        bad = await service.reauth(out.identity, WRONG, token=out.token)
        assert not bad.ok and not bad.session_lost
    return service, out.identity, out.token


class _StampFault:
    """The stamp commits and then raises; from then on, every later write is refused until
    :meth:`recover`. ``revoke_error`` is what a refused ``revoke_session`` raises: by default the
    ``OSError`` every other refused write raises, or a type such as aiosqlite's closed-connection
    ``ValueError``, which the service's narrow store-refusal tuple does not take."""

    def __init__(
        self,
        store: MessageStore,
        monkeypatch: pytest.MonkeyPatch,
        *,
        revoke_error: type[Exception] = OSError,
    ) -> None:
        self.holding = False
        self.stamped: list[str] = []
        real_stamp = store.mark_session_reauthed

        async def committed_then_lost(token_hash: str, **kwargs: Any) -> Any:
            await real_stamp(token_hash, **kwargs)
            self.stamped.append(token_hash)
            self.holding = True
            raise OSError("synthetic connection lost after the stamp committed")

        monkeypatch.setattr(store, "mark_session_reauthed", committed_then_lost)
        for name in _LATER_WRITES:
            error = revoke_error if name == "revoke_session" else OSError
            monkeypatch.setattr(
                store, name, self._refused_while_holding(getattr(store, name), error)
            )

    def _refused_while_holding(self, real: Any, error: type[Exception]) -> Any:
        async def write(*args: Any, **kwargs: Any) -> Any:
            if self.holding:
                raise error("synthetic store refusal")
            return await real(*args, **kwargs)

        return write

    def recover(self) -> None:
        self.holding = False


async def _reauth_under_the_fault(
    service: AuthService,
    identity: Identity,
    token: str,
    *,
    may_raise: tuple[type[Exception], ...] = (),
) -> None:
    """Re-auth under the fault. The default ``OSError`` fault must be answered ``session_lost``;
    only a fault named in ``may_raise`` may propagate instead, which hands back no token either."""
    try:
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
    except may_raise:
        return
    assert out.session_lost and not out.ok and out.token is None


async def test_a_stamp_that_commits_then_raises_leaves_the_old_token_granting_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Under the fault the stamped row stays live in the store, but the old token authenticates
    nothing and carries no step-up window, so the stamp the fault left behind grants nothing."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        fault = _StampFault(store, monkeypatch)
        await _reauth_under_the_fault(service, identity, token)
        assert fault.stamped == [hash_token(token)], "the fault did not reach the stamp"
        row = await store.get_session(hash_token(token))
        assert row is not None and row.revoked_at is None, "the fault did not hold the row live"
        assert row.reauth_at is not None, "the stamp did not commit"
        assert not await service.has_recent_step_up(token), (
            "the stamped, unrotated old token still carries a step-up window"
        )
    finally:
        await store.close()


async def test_once_the_store_answers_again_the_old_token_is_ended_there_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After the fault clears, the old token is refused, and resolving it asks the store again, so
    the row is revoked in the store and not only in this process."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        fault = _StampFault(store, monkeypatch)
        await _reauth_under_the_fault(service, identity, token)
        fault.recover()
        assert await service.identity_for_token(token) is None, (
            "the stamped, unrotated old token still authenticates"
        )
        row = await store.get_session(hash_token(token))
        assert row is not None and row.revoked_at is not None, "the store row was left live"
    finally:
        await store.close()


async def test_a_revoke_that_fails_outside_the_refusal_tuple_is_owed_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stamp window's revoke raises a ``ValueError``, aiosqlite's closed-connection refusal,
    which the store-refusal tuple does not take. The hash is still owed, so after the fault clears
    the old token carries no step-up window."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        fault = _StampFault(store, monkeypatch, revoke_error=ValueError)
        await _reauth_under_the_fault(service, identity, token, may_raise=(ValueError,))
        assert fault.stamped == [hash_token(token)], "the fault did not reach the stamp"
        fault.recover()
        assert not await service.has_recent_step_up(token), (
            "a revoke that raised ValueError left the stamped old token a step-up window"
        )
        row = await store.get_session(hash_token(token))
        assert row is not None and row.revoked_at is not None, "the store row was left live"
    finally:
        await store.close()


async def test_an_owed_revoke_is_dropped_after_its_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The record is kept for one absolute session lifetime only: once its deadline has passed,
    the next load drops it and reads the store row as it stands, with no revoke asked."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        fault = _StampFault(store, monkeypatch)
        await _reauth_under_the_fault(service, identity, token)
        fault.recover()
        token_hash = hash_token(token)
        assert token_hash in service._revokes_owed, "the refused revoke was not recorded"
        service._revokes_owed[token_hash] = 0.0  # a monotonic deadline long past
        revokes: list[str] = []
        real_revoke = store.revoke_session

        async def counted(h: str, *args: Any, **kwargs: Any) -> Any:
            revokes.append(h)
            return await real_revoke(h, *args, **kwargs)

        monkeypatch.setattr(store, "revoke_session", counted)
        assert await service.identity_for_token(token) is not None, (
            "an expired record still refused the token"
        )
        assert token_hash not in service._revokes_owed and revokes == []
    finally:
        await store.close()


async def test_a_revoke_owed_while_the_read_is_in_flight_still_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A load that passed the owed check before the record existed, and is awaiting the store's
    read when it is made, resolves nothing either."""
    store = await MessageStore.open(":memory:")
    try:
        service, _identity, token = await _setup(store)
        token_hash = hash_token(token)
        real_get = store.get_session

        async def owed_meanwhile(h: str, *args: Any, **kwargs: Any) -> Any:
            row = await real_get(h, *args, **kwargs)
            service._owe_revoke(h)
            return row

        monkeypatch.setattr(store, "get_session", owed_meanwhile)
        assert await service.identity_for_token(token) is None
        assert token_hash in service._revokes_owed
    finally:
        await store.close()


async def test_a_debt_recorded_while_a_rotation_waits_moves_to_the_new_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rotation that loaded the session before the hash was owed, and re-keys it after, carries
    the debt to the new hash, so the stamped row does not live on unowed under the new one."""
    store = await MessageStore.open(":memory:")
    try:
        service, _identity, token = await _setup(store)
        old_hash = hash_token(token)
        real_rotate = store.rotate_session

        async def owed_meanwhile(h: str, *args: Any, **kwargs: Any) -> Any:
            service._owe_revoke(h)  # recorded after the rotation's load, before its re-key
            return await real_rotate(h, *args, **kwargs)

        monkeypatch.setattr(store, "rotate_session", owed_meanwhile)
        new_token = await service._rotate_session_token(token)
        assert new_token is not None, "the setup did not rotate"
        assert old_hash not in service._revokes_owed
        assert hash_token(new_token) in service._revokes_owed, "the debt stayed on the old hash"
        assert await service.identity_for_token(new_token) is None
        row = await store.get_session(hash_token(new_token))
        assert row is not None and row.revoked_at is not None, "the re-keyed row was left live"
    finally:
        await store.close()


async def test_control_the_same_setup_without_the_fault_rotates_and_keeps_the_new_token() -> None:
    """The control: with no fault the re-auth succeeds, the old token stops resolving because it
    was rotated, and the new one authenticates with a step-up window, so the absences above are not
    an artefact of the setup."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
        assert out.ok and out.token is not None
        assert await service.identity_for_token(token) is None
        assert await service.identity_for_token(out.token) is not None
        assert await service.has_recent_step_up(out.token)
    finally:
        await store.close()
