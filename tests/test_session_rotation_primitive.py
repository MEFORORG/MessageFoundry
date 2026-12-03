# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 7.2.4 — the SERVICE-level rotation primitive, above the store contract.

``tests/_session_rotation_contract.py`` pins the store op on all three backends. This pins the layer
above it: ``AuthService._rotate_session_token`` and the process-local state ``_rekey_token_state``
must carry with it.

Why this file exists at all. The primitive landed ahead of its call sites — wiring rotation into the
five in-place elevation sites was the remaining 7.2.4 work, researched under BACKLOG #1146 — so it
had NO coverage and no caller, and its job is precisely the part that fails *silently*: three
in-memory maps keyed on the session's token hash, each of which strands differently if it is missed.
Untested code whose failure mode is silence is worse than absent code, so it was tested here rather
than left to the wiring commit.

**That wiring has since landed**, so this file now pins the primitive BENEATH live callers rather
than ahead of them. What the five sites do to the caller's token is measured in
``tests/test_session_token_at_elevation_sites.py``, at the ``identity_for_token`` seam rather than by
grepping for this primitive's name — and those assertions were written to invert exactly when the
wiring arrived, which is what they now record.

Each test names the mutation that must turn it RED.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from messagefoundry.auth import webauthn
from messagefoundry.auth.service import (
    STEP_UP_ACTION_MFA_ENROLL,
    AuthService,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.base import StoreAcquireTimeout
from tests._admin_account import create_local_user_chosen

PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms — satisfies the ASVS policy (WP-3)


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "rot_primitive.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _service_and_token(engine: Engine) -> tuple[AuthService, str]:
    """An initialized service plus a live session token for a local user."""
    service = AuthService(engine.store, AuthSettings(login_rate_limit_enabled=False))
    await service.initialize()
    user_id = await create_local_user_chosen(
        service,
        username="rot",
        password=PW,
        display_name=None,
        email=None,
        roles=[],
        actor="test",
    )
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
    )
    outcome = await service.login("rot", PW)
    assert outcome.ok and outcome.token is not None
    return service, outcome.token


# --- the primitive itself ---------------------------------------------------


async def test_rotation_returns_a_new_token_and_kills_the_old_one(engine: Engine) -> None:
    """RED when: _rotate_session_token stops calling the store op, or returns the same token.

    Asserted through ``identity_for_token`` — the seam every gate actually authenticates on — rather
    than by inspecting the store, so a primitive that re-keys the row but hands back the stale token
    still fails.
    """
    service, token = await _service_and_token(engine)
    assert await service.identity_for_token(token) is not None

    rotated = await service._rotate_session_token(token)
    assert rotated is not None and rotated != token

    assert await service.identity_for_token(token) is None, "the old token must stop authenticating"
    assert await service.identity_for_token(rotated) is not None


async def test_rotation_fails_closed_when_the_session_is_gone(engine: Engine) -> None:
    """RED when: the primitive stops checking the store op's rowcount.

    A revoked session must yield None, never a freshly minted token that authenticates nothing — the
    caller hands this straight to a user, so a truthy return on a dead row is a broken sign-in.
    """
    service, token = await _service_and_token(engine)
    await service.store.revoke_session(hash_token(token))
    assert await service._rotate_session_token(token) is None


# --- the process-local state that must travel with it -----------------------


async def test_the_action_step_up_grant_survives_rotation(engine: Engine) -> None:
    """RED when: _rekey_token_state stops moving _action_step_up_grants.

    Stranded, the ceremony the user just completed silently no-ops and the next route demands another
    step-up — a confusing loop rather than an error.
    """
    service, token = await _service_and_token(engine)
    service._grant_action_step_up(hash_token(token), STEP_UP_ACTION_MFA_ENROLL)

    rotated = await service._rotate_session_token(token)
    assert rotated is not None

    # has_action_step_up is single-use, so this both proves the move and spends it.
    assert await service.has_action_step_up(rotated, STEP_UP_ACTION_MFA_ENROLL) is True
    # ...and the grant is NOT still sitting under the retired hash.
    assert await service.has_action_step_up(token, STEP_UP_ACTION_MFA_ENROLL) is False


async def test_a_pending_webauthn_ceremony_survives_rotation(engine: Engine) -> None:
    """RED when: _rekey_token_state stops calling ChallengeCache.rekey.

    Stranded, a passkey ceremony begun before the rotation can NEVER be finished — the challenge is
    single-use, so the user is dead-ended rather than able to retry.
    """
    service, token = await _service_and_token(engine)
    challenge = webauthn.new_challenge()
    service._webauthn_challenges.put((hash_token(token), "register"), "u-rot", challenge)

    rotated = await service._rotate_session_token(token)
    assert rotated is not None

    assert service._webauthn_challenges.pop((hash_token(token), "register")) is None
    carried = service._webauthn_challenges.pop((hash_token(rotated), "register"))
    assert carried is not None and carried.challenge == challenge


async def test_the_new_ip_dedupe_survives_rotation(engine: Engine) -> None:
    """RED when: _rekey_token_state stops moving _new_ip_seen.

    Stranded, a rotation that is not a re-verification would re-audit and re-notify every address
    the session already reported this epoch (BACKLOG #2159). The epoch-level behaviour is pinned in
    tests/test_admin_new_ip.py; this pins only that the entry moves.
    """
    service, token = await _service_and_token(engine)
    flagged = {"10.11.12.13"}
    service._new_ip_seen[hash_token(token)] = flagged

    rotated = await service._rotate_session_token(token)
    assert rotated is not None

    assert hash_token(token) not in service._new_ip_seen
    assert service._new_ip_seen.get(hash_token(rotated)) is flagged


async def test_the_reproof_budget_survives_rotation(engine: Engine) -> None:
    """RED when: _rekey_token_state stops moving _reproof_session_failures.

    Stranded, any rotation -- a verified code, a passkey, an enrollment confirm -- would hand the
    session a fresh budget of password guesses (BACKLOG #1138).
    """
    service, token = await _service_and_token(engine)
    service._reproof_session_failures[hash_token(token)] = (4, 1.0, "u-reproof")

    rotated = await service._rotate_session_token(token)
    assert rotated is not None

    assert hash_token(token) not in service._reproof_session_failures
    assert service._reproof_session_failures.get(hash_token(rotated)) == (4, 1.0, "u-reproof")


def test_rekey_carries_the_ceremony_deadline_rather_than_refreshing_it() -> None:
    """RED when: ChallengeCache.rekey re-stamps the deadline instead of carrying it.

    A session rotation must not extend an in-flight ceremony's TTL — otherwise repeated rotation is a
    way to hold a challenge open indefinitely. Driven at the cache directly so the assertion is about
    the deadline value, not about timing.
    """
    now = [1000.0]
    cache = webauthn.ChallengeCache(ttl_seconds=120.0, clock=lambda: now[0])
    cache.put(("old", "register"), "u1", webauthn.new_challenge())
    before = cache._entries[("old", "register")].deadline

    now[0] += 60.0  # time passes; a refresh here would be visible
    assert cache.rekey("old", "new") == 1

    assert cache._entries[("new", "register")].deadline == before
    assert ("old", "register") not in cache._entries


def test_rekey_leaves_other_sessions_alone() -> None:
    """RED when: rekey moves entries it does not own (e.g. drops the token-hash predicate).

    One session's rotation must not disturb another's in-flight ceremony.
    """
    cache = webauthn.ChallengeCache(ttl_seconds=120.0, clock=lambda: 1000.0)
    cache.put(("mine", "register"), "u1", webauthn.new_challenge())
    cache.put(("theirs", "register"), "u2", webauthn.new_challenge())

    assert cache.rekey("mine", "moved") == 1

    assert cache.pop(("theirs", "register")) is not None, "a sibling session was disturbed"
    assert cache.pop(("moved", "register")) is not None


# --- a rotation the store refuses (BACKLOG #3023) ---------------------------


async def _refuse_rotation(service: AuthService, monkeypatch: pytest.MonkeyPatch) -> None:
    async def refused(token_hash: str, *, new_token_hash: str) -> bool:
        raise StoreAcquireTimeout("sqlserver: store pool acquire timed out after 30s")

    monkeypatch.setattr(service.store, "rotate_session", refused)


async def _rotation_failures(service: AuthService) -> list[dict[str, object]]:
    return [
        json.loads(str(e["detail"]))
        for e in await service.security_events_for("rot")
        if e["action"] == "auth.session_rotation_failed"
    ]


async def test_a_rotation_the_store_refuses_fails_closed_and_revokes_the_old_token(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a raising ``rotate_session`` escapes the elevation, or the branch stops revoking.

    The ceremony's stamp is already on the old hash when the rotation runs, so a raise that left the
    old token live would leave it elevated and unrotated, the outcome the rotation exists to
    prevent. A raise is answered like a session gone: ``session_lost``, no token, an audit row, and
    the old token no longer resolves.
    """
    service, token = await _service_and_token(engine)
    await _refuse_rotation(service, monkeypatch)

    elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    assert await service.identity_for_token(token) is None, "the unrotated token still resolves"
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": True}
    ]


async def test_a_refused_rotation_still_fails_closed_when_the_revoke_is_refused_too(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a second refusal, on the revoke, escapes the elevation or is recorded as a revoke,
    or, after a clean stamp, leaves the stamped old token resolving (BACKLOG #8289).

    The test above shows the revoke normally lands. Here a ceremony's stamp lands cleanly in its
    stamp window and then the re-key and every revoke are refused. The audit row says the revoke
    did not land rather than claiming one that never happened, and the stamped hash is recorded as
    owed, so the old token is refused on its next presentation though its store row stays live."""
    service, token = await _service_and_token(engine)
    old_hash = hash_token(token)
    async with service._stamp_to_rotation(ceremony="mfa_verify", actor="rot", client=None):
        async with service._sealed_stamp(old_hash):
            await service.store.mark_session_reauthed(old_hash, client=None)
        await _refuse_rotation(service, monkeypatch)

        async def revoke_refused(token_hash: str, *, now: float | None = None) -> None:
            raise StoreAcquireTimeout("sqlserver: store pool acquire timed out after 30s")

        monkeypatch.setattr(service.store, "revoke_session", revoke_refused)

        elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    row = await service.store.get_session(old_hash)
    assert row is not None and row.revoked_at is None, "the refused revoke did not hold the row"
    assert old_hash in service._revokes_owed, "the refused stamped revoke was not recorded"
    assert await service.identity_for_token(token) is None, "the stamped old token still resolves"
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": False}
    ]


async def test_a_refused_load_after_a_clean_stamp_owes_the_revoke_the_store_refused(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the rotation's load branch stops recording the stamped hash as owed (BACKLOG
    #8289). The lapse check passes, the rotation's own load is refused, and so is the revoke."""
    service, token = await _service_and_token(engine)
    old_hash = hash_token(token)

    async def not_lapsed(token_hash: str, *, ceremony: str, client: str | None) -> bool:
        return False

    async def refused(*args: object, **kwargs: object) -> None:
        raise StoreAcquireTimeout("sqlserver: store pool acquire timed out after 30s")

    async with service._stamp_to_rotation(ceremony="mfa_verify", actor="rot", client=None):
        async with service._sealed_stamp(old_hash):
            await service.store.mark_session_reauthed(old_hash, client=None)
        monkeypatch.setattr(service, "_rotation_lapsed", not_lapsed)
        monkeypatch.setattr(service.store, "get_session", refused)
        monkeypatch.setattr(service.store, "revoke_session", refused)
        elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    assert old_hash in service._revokes_owed, "the refused load's revoke was not recorded"
    assert await service.identity_for_token(token) is None, "the stamped old token still resolves"
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": False}
    ]


async def test_control_a_refused_rotation_with_no_stamp_window_records_no_debt(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the two tests above: with no stamp window, a refused re-key and a refused
    revoke record nothing as owed (BACKLOG #8289 covers the stamped case only)."""
    service, token = await _service_and_token(engine)
    await _refuse_rotation(service, monkeypatch)

    async def revoke_refused(token_hash: str, *, now: float | None = None) -> None:
        raise StoreAcquireTimeout("sqlserver: store pool acquire timed out after 30s")

    monkeypatch.setattr(service.store, "revoke_session", revoke_refused)
    elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    assert service._revokes_owed == {}, "an unstamped refused revoke was recorded"
    assert await service.identity_for_token(token) is not None, "the unstamped path changed"
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": False}
    ]


async def test_a_rotation_whose_commit_landed_before_the_raise_leaves_no_live_session(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the branch revokes only the old hash. A re-key whose commit landed before a lost
    connection reached us has already moved the row to the new hash, which nobody holds."""
    service, token = await _service_and_token(engine)
    identity = await service.identity_for_token(token)
    assert identity is not None
    real_rotate = service.store.rotate_session

    async def landed_then_lost(token_hash: str, *, new_token_hash: str) -> bool:
        await real_rotate(token_hash, new_token_hash=new_token_hash)
        raise ConnectionResetError("lost after the commit")

    monkeypatch.setattr(service.store, "rotate_session", landed_then_lost)

    elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    assert await service.store.list_sessions(identity.user_id) == []
    assert (await _rotation_failures(service))[0]["revokes_landed"] is True


async def test_a_refused_read_before_the_rotation_fails_closed_too(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the lapse check's reads sit outside the branch. They run after the ceremony's
    stamp and before the re-key, so a raise there would leave the old token elevated."""
    service, token = await _service_and_token(engine)

    async def lapse_check_refused(token_hash: str, *, ceremony: str, client: str | None) -> bool:
        raise StoreAcquireTimeout("postgres: store pool acquire timed out after 30s")

    monkeypatch.setattr(service, "_rotation_lapsed", lapse_check_refused)

    elevation = await service._elevated(token, ceremony="mfa_verify", actor="rot")

    assert elevation.session_lost is True and elevation.token is None
    assert await service.identity_for_token(token) is None
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": True}
    ]


async def test_a_hung_sqlserver_post_commit_borrow_fails_the_rotation_closed_within_its_bound(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3023, PR 2350 repair. RED when: the SQL Server post-commit borrow waits without a
    limit (the elevation then hangs until the outer ``wait_for`` fails the test), or its
    ``StoreAcquireTimeout`` no longer reaches the fail-closed branch.

    The real ``SqlServerStore.rotate_session``, on a pool whose acquire never returns, stands in for
    the SQLite store's: the rotation must give up at the longer limit and be answered as a lost
    session, with the old token revoked and the refusal audited."""
    from messagefoundry.config.settings import StoreSettings
    from messagefoundry.store.pool_metrics import AcquireWaitHistogram
    from messagefoundry.store.sqlserver import _AFTER_COMMIT_ACQUIRE_FACTOR, SqlServerStore

    class HangingPool:
        async def acquire(self) -> None:
            await asyncio.Event().wait()

        async def release(self, conn: object) -> None:
            return None

    acquire_timeout = 0.05
    hung = SqlServerStore.__new__(SqlServerStore)
    hung._pool = HangingPool()
    hung._settings = StoreSettings(acquire_timeout=acquire_timeout)
    hung._acquire_wait = AcquireWaitHistogram()

    service, token = await _service_and_token(engine)
    monkeypatch.setattr(service.store, "rotate_session", hung.rotate_session)
    bound = acquire_timeout * _AFTER_COMMIT_ACQUIRE_FACTOR

    loop = asyncio.get_running_loop()
    t0 = loop.time()
    elevation = await asyncio.wait_for(
        service._elevated(token, ceremony="mfa_verify", actor="rot"), timeout=bound + 5
    )
    assert loop.time() - t0 >= bound * 0.9, "the rotation gave up before its longer limit"

    assert elevation.session_lost is True and elevation.token is None
    assert await service.identity_for_token(token) is None, "the unrotated token still resolves"
    assert await _rotation_failures(service) == [
        {"ceremony": "mfa_verify", "reason": "store_error", "revokes_landed": True}
    ]


async def test_the_primitive_answers_a_refused_rotation_with_none(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``_rotate_session_token`` stops keeping its ``None`` contract for a store raise."""
    service, token = await _service_and_token(engine)
    await _refuse_rotation(service, monkeypatch)
    assert await service._rotate_session_token(token) is None
    assert await service.identity_for_token(token) is None


async def test_a_defect_in_the_rotation_is_not_mistaken_for_a_refusal(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the branch widens to a broad ``except Exception``. A defect must surface, not be
    filed as a store refusal."""
    service, token = await _service_and_token(engine)

    async def broken(token_hash: str, *, new_token_hash: str) -> bool:
        raise TypeError("a defect, not a refusal")

    monkeypatch.setattr(service.store, "rotate_session", broken)
    with pytest.raises(TypeError):
        await service._elevated(token, ceremony="mfa_verify", actor="rot")
