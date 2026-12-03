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

import json
import logging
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


def _owe_during_rekey(service: AuthService, store: MessageStore, monkeypatch: Any) -> list[str]:
    """Record the debt after the rotation's load and before its re-key; returns the new hashes the
    re-key was asked to write."""
    real_rotate = store.rotate_session
    new_hashes: list[str] = []

    async def owed_meanwhile(h: str, *args: Any, **kwargs: Any) -> Any:
        service._owe_revoke(h)
        new_hashes.append(kwargs["new_token_hash"])
        return await real_rotate(h, *args, **kwargs)

    monkeypatch.setattr(store, "rotate_session", owed_meanwhile)
    return new_hashes


async def test_a_debt_recorded_while_a_rotation_waits_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rotation that loaded the session before the hash was owed, and re-keys it after, hands
    back no token: the debt moves to the new hash, whose revoke is asked at once, and once that
    lands the debt is dropped and the stamped row does not live on under the new hash."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        old_hash = hash_token(token)
        new_hashes = _owe_during_rekey(service, store, monkeypatch)
        assert await service._rotate_session_token(token) is None, "a dead token was handed back"
        assert len(new_hashes) == 1, "the setup did not re-key"
        assert old_hash not in service._revokes_owed
        assert new_hashes[0] not in service._revokes_owed, "a landed revoke left the debt"
        row = await store.get_session(new_hashes[0])
        assert row is not None and row.revoked_at is not None, "the re-keyed row was left live"
        assert await store.list_sessions(identity.user_id) == []
    finally:
        await store.close()


async def test_a_moved_debt_whose_revoke_is_refused_stays_owed_on_the_new_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """As above, with the new hash's revoke refused: no token, and the debt stays on the new hash,
    so the re-keyed row is refused in this process though the store holds it live."""
    store = await MessageStore.open(":memory:")
    try:
        service, _identity, token = await _setup(store)
        new_hashes = _owe_during_rekey(service, store, monkeypatch)

        async def revoke_refused(*args: Any, **kwargs: Any) -> None:
            raise OSError("synthetic store refusal")

        monkeypatch.setattr(store, "revoke_session", revoke_refused)
        assert await service._rotate_session_token(token) is None, "a dead token was handed back"
        assert len(new_hashes) == 1, "the setup did not re-key"
        assert new_hashes[0] in service._revokes_owed, "the refused revoke dropped the debt"
        row = await store.get_session(new_hashes[0])
        assert row is not None and row.revoked_at is None, "the refusal did not hold the row"
    finally:
        await store.close()


async def test_a_reauth_whose_debt_moved_reports_no_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A re-auth whose debt moved to the rotated hash answers ``session_lost`` with no token, does
    not run the BACKLOG #5900 clear, and writes no ``auth.reauth`` row that reads as a success."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        before = len(await service.security_events_for("bob"))
        new_hashes = _owe_during_rekey(service, store, monkeypatch)
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
        assert len(new_hashes) == 1, "the setup did not re-key"
        assert out.session_lost and not out.ok and out.token is None
        user = await store.get_user("u-bob")
        assert user is not None
        failures = user.failed_attempts + user.second_step_failed_attempts
        assert failures >= SUSPICIOUS_LOGIN_FAILURE_THRESHOLD, "the #5900 clear ran"
        # Newest first, so the rows this re-auth wrote are the head of the list.
        events = (await service.security_events_for("bob"))[: -before or None]
        assert not any(e["action"] == "auth.login_after_failures" for e in events)

        def rows(action: str) -> list[dict[str, Any]]:
            return [json.loads(str(e["detail"])) for e in events if e["action"] == action]

        reauths = rows("auth.reauth")
        assert reauths, "the re-auth wrote no auth.reauth row"
        assert all(d["session_lost"] is True for d in reauths), (
            "an auth.reauth row reads as a success"
        )
        assert rows("auth.session_rotation_failed") == [
            {"ceremony": "reauth", "reason": "revoke_owed", "revokes_landed": True}
        ]
    finally:
        await store.close()


async def test_a_moved_debt_whose_revoke_fails_outside_the_refusal_tuple_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The new hash's revoke raises a ``ValueError``, aiosqlite's closed-connection refusal, which
    the store-refusal tuple does not take. The re-auth still answers ``session_lost`` rather than
    raising, the debt stays on the new hash, and the row says the revoke did not land."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)
        before = len(await service.security_events_for("bob"))
        new_hashes = _owe_during_rekey(service, store, monkeypatch)

        async def revoke_broken(*args: Any, **kwargs: Any) -> None:
            raise ValueError("synthetic closed connection")

        monkeypatch.setattr(store, "revoke_session", revoke_broken)
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
        assert len(new_hashes) == 1, "the setup did not re-key"
        assert out.session_lost and out.token is None
        assert new_hashes[0] in service._revokes_owed
        events = (await service.security_events_for("bob"))[: -before or None]
        failed = [
            json.loads(str(e["detail"]))
            for e in events
            if e["action"] == "auth.session_rotation_failed"
        ]
        assert failed == [{"ceremony": "reauth", "reason": "revoke_owed", "revokes_landed": False}]
    finally:
        await store.close()


async def test_a_stamped_session_whose_lapse_check_and_revoke_are_refused_is_owed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a clean stamp, a refused lapse-check read followed by a refused revoke records the
    stamped hash as owed, so the old token is refused on its next presentation."""
    store = await MessageStore.open(":memory:")
    try:
        service, identity, token = await _setup(store)

        async def lapse_check_refused(*args: Any, **kwargs: Any) -> bool:
            raise OSError("synthetic store refusal")

        async def revoke_refused(*args: Any, **kwargs: Any) -> None:
            raise OSError("synthetic store refusal")

        monkeypatch.setattr(service, "_rotation_lapsed", lapse_check_refused)
        monkeypatch.setattr(store, "revoke_session", revoke_refused)
        out = await service.reauth(identity, GOOD, token=token, client="10.0.0.4")
        assert out.session_lost and out.token is None
        row = await store.get_session(hash_token(token))
        assert row is not None and row.revoked_at is None and row.reauth_at is not None
        assert hash_token(token) in service._revokes_owed, "the stamped hash was not recorded"
        assert await service.identity_for_token(token) is None, "the stamped old token resolves"
    finally:
        await store.close()


@pytest.mark.parametrize("revoke_lands", [False, True])
async def test_the_owed_revoke_log_cannot_carry_a_line_break(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, revoke_lands: bool
) -> None:
    """Both of the owed-revoke retry's log lines, the refused one and the landed one, escape a
    line break in the hash they name, so a crafted value cannot forge a second log line."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        crafted = "ab\r\ncd\nforged-line-0123456789"
        if not revoke_lands:

            async def revoke_refused(*args: Any, **kwargs: Any) -> None:
                raise OSError("synthetic store refusal")

            monkeypatch.setattr(store, "revoke_session", revoke_refused)
        service._owe_revoke(crafted)
        with caplog.at_level(logging.DEBUG, logger="messagefoundry.auth.service"):
            assert await service._owed_revoke_refuses(crafted) is True
        # Each branch's own line, so a run that took the other branch fails here.
        phrase = "has now accepted the owed revoke" if revoke_lands else "still owed a revoke"
        messages = [r.getMessage() for r in caplog.records if phrase in r.getMessage()]
        assert messages, f"the retry did not log {phrase!r}"
        assert not any("\n" in m or "\r" in m for m in messages), messages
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
