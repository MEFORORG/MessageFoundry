# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Login-side session supersession in the service (ASVS 7.2.4, BACKLOG #1146).

A console sign-in passes the session token its browser presented as ``supersedes``, and the engine
ends that one session inside the new session's mint. The console suite drives the three legs end to
end. These pin what a route test cannot see:

* the ORDER against the per-user session cap -- superseding after the cap would let the cap evict
  another device's oldest session to make room for one that was about to go anyway;
* which inputs are no-ops, and that a no-op writes no audit row;
* that the federated flow stages a HASH and supersedes only when the IdP proof succeeds.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import pytest

from messagefoundry.auth import Role
from messagefoundry.auth.ldap import AdPrincipal
from messagefoundry.auth.oidc import FederatedPrincipal
from messagefoundry.auth.service import (
    _LOGOUT_LINEAGE_SECONDS,
    _LOGOUT_MISS_ROW_WINDOW_SECONDS,
    _LOGOUT_MISS_ROWS_ALL,
    _LOGOUT_MISS_ROWS_PER_SOURCE,
    AuthService,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.store import MessageStore
from tests._admin_account import create_local_user_chosen
from tests._logout_rows import (
    logout_details,
    logout_entries,
    logout_rows,
    seal_failed_details,
    temp_password_expired_rows,
)
from tests._session_cap_contract import _revoked
from tests._session_race import rotate_after_first_call
from tests._session_rotation_contract import age_sqlite_session_links

PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms -- satisfies the ASVS policy (WP-3)

_PRINCIPAL = AdPrincipal(
    username="jdoe",
    display_name="J Doe",
    email="j@x",
    dn="CN=jdoe,DC=x",
    groups=frozenset({"cn=mf-ops,dc=x"}),
    # BACKLOG #1143 slice C: a bindable row carries the directory's objectGUID, so the directory
    # answers with it too, and the mirror row the sign-in creates carries the same value.
    directory_object_id="guid-jdoe",
)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "supersede.db")
    yield s
    await s.close()


class _FakeLdap:
    def resolve_principal(
        self, username: str, *, object_id: str | None = None
    ) -> AdPrincipal | None:
        return _PRINCIPAL if username == "jdoe" else None


async def _service(store: MessageStore, **over: object) -> AuthService:
    # The start-to-callback floor is off: these callbacks return at machine speed (BACKLOG #2301).
    settings: dict[str, object] = {"require_mfa": False, "oidc_callback_min_elapsed_seconds": 0}
    settings.update(over)
    service = AuthService(store, AuthSettings(**settings), ldap=_FakeLdap())  # type: ignore[arg-type]
    await service.initialize()
    for name in ("op", "other"):
        user_id = await create_local_user_chosen(
            service,
            username=name,
            password=PW,
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="test",
        )
        user = await store.get_user(user_id)
        assert user is not None and user.password_hash is not None
        await store.set_password(
            user_id,
            password_hash=user.password_hash,
            must_change_password=False,
            password_generated=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
    return service


async def _token(service: AuthService, username: str = "op", supersedes: str | None = None) -> str:
    outcome = await service.login(username, PW, supersedes=supersedes)
    assert outcome.ok and outcome.token is not None
    return outcome.token


async def _live(service: AuthService, token: str) -> bool:
    return await service.identity_for_token(token, activity=False) is not None


async def _superseded(store: MessageStore, scope: str = "superseded") -> list[dict[str, object]]:
    """Each ``auth.session_revoked`` row of ``scope`` as its detail plus the row's ``actor``."""
    out: list[dict[str, object]] = []
    for row in await store.list_audit(action="auth.session_revoked"):
        if row["detail"]:
            detail = json.loads(str(row["detail"]))
            if detail.get("scope") == scope:
                out.append({**detail, "actor": row["actor"]})
    return out


async def test_a_sign_in_ends_only_the_presented_session_and_audits_it(
    store: MessageStore,
) -> None:
    service = await _service(store)
    prior, elsewhere = await _token(service), await _token(service)
    new = await _token(service, supersedes=prior)
    assert not await _live(service, prior)
    assert await _live(service, elsewhere), "a whole-user revoke, not a supersession"
    assert await _live(service, new)
    assert await _superseded(store) == [
        {"scope": "superseded", "session": hash_token(prior)[:12], "actor": "op"}
    ]


async def test_superseding_at_the_session_cap_signs_no_other_device_out(
    store: MessageStore,
) -> None:
    # The review finding this pins: at the cap, a same-browser re-sign-in used to evict the OLDEST
    # session of another device as well as the one it replaced, because the cap ran first.
    service = await _service(store, max_sessions_per_user=3)
    devices = [await _token(service), await _token(service)]
    browser = await _token(service)  # the cap is now full: 3 of 3
    new = await _token(service, supersedes=browser)
    assert [await _live(service, t) for t in devices] == [True, True], "the cap evicted a device"
    assert not await _live(service, browser)
    assert await _live(service, new)


async def test_a_prior_session_of_another_user_is_ended_under_its_owner(
    store: MessageStore,
) -> None:
    # A shared workstation: another operator's session was in the browser. It can never be presented
    # from here again, so it is ended too. The row is filed under its OWNER, because
    # /me/security-events selects by actor: it belongs in their feed, and nothing of theirs belongs
    # in the feed of whoever signed in.
    service = await _service(store)
    theirs = await _token(service, "other")
    await _token(service, "op", supersedes=theirs)
    assert not await _live(service, theirs)
    rows = await _superseded(store)
    assert [r["actor"] for r in rows] == ["other"]
    assert all("user_id" not in r for r in rows)


async def test_a_lapsed_prior_at_the_cap_is_still_revoked_so_no_device_is_evicted(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Round-2 finding: a prior session over its idle limit but not yet lazily revoked used to count
    # toward the cap, so leaving it unrevoked let the cap evict a LIVE device in its place. Since
    # BACKLOG #1900 the cap counts only live rows and revokes lapsed ones itself, so this now pins
    # the joint outcome rather than supersession alone. Supersession's own halves are measured by
    # test_a_lapsed_prior_is_revoked_by_supersession_itself (the revoke) and
    # test_a_session_already_over_is_not_recorded_as_superseded (no audit row). The device
    # must be OLDER than the lapsed session and still live, or the test could not fail.
    service = await _service(store, max_sessions_per_user=3, session_idle_timeout_minutes=30)
    clock = {"offset": 0.0}
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + clock["offset"])
    device = await _token(service)  # oldest, and kept live below
    browser = await _token(service)  # newer, and about to lapse
    clock["offset"] = 20 * 60
    assert await service.identity_for_token(device) is not None  # the device is in use
    clock["offset"] = 40 * 60  # browser idle 40 min: lapsed; device idle 20 min: live
    second = await _token(service)  # 3 of 3 unrevoked: device, browser, second
    await _token(service, supersedes=browser)
    assert [await _live(service, t) for t in (device, second)] == [True, True], (
        "the cap evicted a live device"
    )
    record = await store.get_session(hash_token(browser))
    assert record is not None and record.revoked_at is not None
    assert await _superseded(store) == [], "a lapsed session was recorded as superseded"


async def test_a_lapsed_prior_is_revoked_by_supersession_itself(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The test above now passes on the cap alone, which revokes the user's lapsed rows since BACKLOG
    # #1900. With the cap off, supersession is the only thing that ends a lapsed presented token.
    # Left unrevoked, the row would validate again if the idle setting were later raised.
    service = await _service(store, max_sessions_per_user=0, session_idle_timeout_minutes=30)
    browser = await _token(service)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 40 * 60)  # browser idle 40 min: lapsed
    await _token(service, supersedes=browser)
    record = await store.get_session(hash_token(browser))
    assert record is not None and record.revoked_at is not None
    assert await _superseded(store) == [], "a lapsed session was recorded as superseded"


async def test_a_rotation_racing_the_supersession_cannot_keep_the_session_live(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #2146. A step-up on the same session re-keys it. The supersession used to read the row
    # by hash and then revoke by hash, two store calls with an await between them, so a rotation
    # landing in that gap moved the row to a new hash and the revoke matched nothing. The session
    # lived on under the rotated token. This drives the rotation in right after the supersession's
    # FIRST store call that names the presented hash, whichever call that is, so it measures the
    # gap rather than one method name. Once that call has run, the session must end: the rotation
    # fails closed, or its new token does not validate. A rotation that commits BEFORE that call is
    # followed through the session lineage (vault BACKLOG #3028), which
    # tests/test_session_supersession_lineage.py pins. If a later change reads the
    # presented hash earlier in the sign-in, this fires there, and that read must not decide the
    # revoke, or the gap is back.
    service = await _service(store)
    prior = await _token(service)
    rotations = rotate_after_first_call(monkeypatch, store, service, prior)
    new = await _token(service, supersedes=prior)

    assert rotations, "the injection never fired, so this measured nothing"
    rotated = rotations[0]
    assert rotated is None or not await _live(service, rotated), (
        "a rotation between the supersession's read and its revoke kept the session live"
    )
    assert not await _live(service, prior)
    assert await _live(service, new)


async def test_a_touch_just_before_the_revoke_still_audits_a_live_session(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review finding on BACKLOG #2146. A request on the old cookie can touch the session after the
    # supersession read its clock but before the revoke. That touch must not make a live session
    # look stamped ahead, or the audit row is lost. The clock STEPS on every read, so the touch is
    # strictly later than the clock the revoke was stamped with; equal readings could not tell the
    # two orders apart.
    service = await _service(store)
    prior = await _token(service)
    prior_hash = hash_token(prior)
    real_supersede = store.supersede_session
    base, reads = time.time(), [0]
    touches: list[str] = []

    def _stepping() -> float:
        reads[0] += 1
        return base + reads[0] * 0.001

    async def _touched_first(
        token_hash: str, *, now: float, lineage_seconds: float | None = None
    ) -> object:
        touched = time.time()
        assert touched > now, "the stepping clock did not separate the touch from the revoke stamp"
        await store.touch_session(token_hash, now=touched)
        touches.append(token_hash)
        return await real_supersede(token_hash, now=now, lineage_seconds=lineage_seconds)

    monkeypatch.setattr(store, "supersede_session", _touched_first)
    monkeypatch.setattr(time, "time", _stepping)
    await _token(service, supersedes=prior)
    # BACKLOG #3029, finding 2 of the review of engine PR 2028: without this, a supersession that
    # never calls supersede_session (the old read-then-revoke body) passed with nothing touched.
    assert touches == [prior_hash], "the injection never fired, so this measured nothing"
    assert not await _live(service, prior)
    assert await _superseded(store) == [
        {"scope": "superseded", "session": prior_hash[:12], "actor": "op"}
    ]


async def test_a_session_live_when_the_revoke_began_is_audited_though_it_lapsed_during_it(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #3029, finding 1 of the review of engine PR 2028. The supersession judges liveness at
    # a moment clamped between its two clock reads. Judged at the LATER read, a session still live
    # when the revoke began, but over its idle limit by the time the call returned, would lose its
    # audit row. The clock STEPS across the call, so the two reads straddle the idle limit; with
    # equal reads, every placement of the moment would agree.
    service = await _service(store, session_idle_timeout_minutes=30)
    prior = await _token(service)
    prior_hash = hash_token(prior)
    record = await store.get_session(prior_hash)
    assert record is not None
    real_supersede = store.supersede_session
    # The clock is PINNED, from the row's own stamp rather than from wall time, so the sign-in's
    # password hash cannot eat the margin on a slow runner.
    clock = {"now": record.last_used_at + 30 * 60 - 2.0}  # 2 seconds of idle time left

    async def _slow(token_hash: str, *, now: float, lineage_seconds: float | None = None) -> object:
        if token_hash == prior_hash:
            clock["now"] += 4.0  # the call returns 2 seconds past the idle limit
        return await real_supersede(token_hash, now=now, lineage_seconds=lineage_seconds)

    monkeypatch.setattr(time, "time", lambda: clock["now"])
    monkeypatch.setattr(store, "supersede_session", _slow)
    await _token(service, supersedes=prior)
    assert clock["now"] > record.last_used_at + 30 * 60, "the clock never stepped in the call"
    assert not await _live(service, prior)
    assert await _superseded(store) == [
        {"scope": "superseded", "session": prior_hash[:12], "actor": "op"}
    ], "a session live when the revoke began was judged at the clock read after it"


async def test_a_logout_records_whether_it_ended_a_session(store: MessageStore) -> None:
    # BACKLOG #3029: the auth.logout row says what happened, and a logout of a token that names no
    # unrevoked session (a replay of a dead token) still writes its row.
    # The return value is the same outcome the row records, in both cases.
    service = await _service(store)
    token = await _token(service)
    first = await service.logout(token, actor="op", client=None, proven_at=None)
    replay = await service.logout(token, actor="op", client=None, proven_at=None)
    assert not await _live(service, token)
    assert [first, replay] == ["revoked", "nothing_to_revoke"]
    assert await logout_rows(store) == [
        ("op", None, "nothing_to_revoke"),
        ("op", None, "revoked"),
    ], "newest first: the replay, then the logout"


async def test_a_logout_with_no_actor_names_the_owner_of_the_session_it_ended(
    store: MessageStore,
) -> None:
    # BACKLOG #3029: /ui/logout has no auth dependency, so it passes no actor. The row used to carry
    # a NULL actor even when a session ended; it now names that session's owner. A token naming no
    # session has no owner, so its row keeps a NULL actor. "other" signs out, so the row cannot be
    # matching a default of "op".
    service = await _service(store)
    token = await _token(service, "other")
    first = await service.logout(token, client="203.0.113.5", proven_at=None)
    replay = await service.logout(token, client="203.0.113.6", proven_at=None)
    assert [first, replay] == ["revoked", "nothing_to_revoke"]
    # BACKLOG #3339: each row records the address that call passed, on both branches.
    assert await logout_rows(store) == [
        (None, "203.0.113.6", "nothing_to_revoke"),
        ("other", "203.0.113.5", "revoked"),
    ]


async def test_a_logout_with_no_token_returns_nothing_to_revoke_and_writes_no_row(
    store: MessageStore,
) -> None:
    service = await _service(store)
    assert await service.logout(None, client=None, proven_at=None) == "nothing_to_revoke"
    assert await service.logout("", client=None, proven_at=None) == "nothing_to_revoke"
    assert await logout_rows(store) == []


async def test_a_rotation_racing_a_self_revoke_is_not_reported_as_a_revoke(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #3029. revoke_own_session reads the session by id (its hash), then revokes by that
    # hash. A step-up on the target session that re-keys it between the two used to leave the revoke
    # matching nothing while the call still returned True and audited a revoke. Modelled on
    # test_a_rotation_racing_the_supersession_cannot_keep_the_session_live: the rotation runs right
    # after the FIRST store call naming the target's hash, which is the read, so the rotation always
    # lands and the session lives on under its new token. The call must then return False and write
    # no row. Ending it under its rotated token is the self-revoke half of BACKLOG #3715, still
    # open. The branch where the revoke lands is test_api_auth.py::test_list_and_revoke_own_session.
    service = await _service(store)
    target = await _token(service)
    target_hash = hash_token(target)
    caller = await service.identity_for_token(await _token(service), activity=False)
    assert caller is not None
    rotations = rotate_after_first_call(monkeypatch, store, service, target)
    revoked = await service.revoke_own_session(caller, target_hash, actor="op", client=None)

    assert rotations, "the injection never fired, so this measured nothing"
    rotated = rotations[0]
    assert rotated is not None and await _live(service, rotated), "the race was not driven"
    assert revoked is False, "revoke_own_session reported a revoke that did not happen"
    assert await _superseded(store, "self") == [], "an audit row recorded a revoke that missed"
    # Vault BACKLOG #3260, limb 2: the miss answers the same 404 as an unknown id, so it writes the
    # same miss row, naming the id the caller sent.
    missed = await store.list_audit(action="auth.session_revoke_missed")
    assert [(row["actor"], json.loads(str(row["detail"]))) for row in missed] == [
        ("op", {"session": target_hash[:12]})
    ], "the race's 404 left no miss row"


async def test_a_self_revoke_that_lands_returns_true_and_audits_it(store: MessageStore) -> None:
    # The positive control for the race test above: the same reader sees the row when it is written.
    service = await _service(store)
    target = await _token(service)
    caller = await service.identity_for_token(await _token(service), activity=False)
    assert caller is not None
    assert (
        await service.revoke_own_session(caller, hash_token(target), actor="op", client=None)
        is True
    )
    assert not await _live(service, target)
    assert await _superseded(store, "self") == [
        {"scope": "self", "session": hash_token(target)[:12], "actor": "op"}
    ]


async def test_a_failed_sign_in_ends_nothing(store: MessageStore) -> None:
    service = await _service(store)
    prior = await _token(service)
    outcome = await service.login("op", "not-the-password", supersedes=prior)
    assert not outcome.ok
    assert await _live(service, prior)
    assert await _superseded(store) == []


@pytest.mark.parametrize("case", ["none", "empty", "unknown", "already_revoked"])
async def test_the_no_op_inputs_revoke_nothing_and_write_no_row(
    store: MessageStore, case: str
) -> None:
    service = await _service(store)
    dead = await _token(service)
    await service.logout(dead, client=None, proven_at=None)
    prior: str | None = {
        "none": None,
        "empty": "",
        "unknown": "not-a-session-token",
        "already_revoked": dead,
    }[case]
    await _token(service, supersedes=prior)
    assert await _superseded(store) == []


@pytest.mark.parametrize(
    ("case", "shift_minutes"),
    # Each case trips exactly ONE of the two liveness limits, so each guard is measured alone:
    # past the 60-minute absolute cap but inside the 90-minute idle window, and the reverse.
    [("absolute_expired", 61), ("idle_expired", 31)],
)
async def test_a_session_already_over_is_not_recorded_as_superseded(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, case: str, shift_minutes: int
) -> None:
    # Over but not yet lazily revoked. It had already ended, so the trail must not say a sign-in
    # ended it.
    over = (
        {"session_absolute_hours": 1, "session_idle_timeout_minutes": 90}
        if case == "absolute_expired"
        else {"session_absolute_hours": 12, "session_idle_timeout_minutes": 30}
    )
    service = await _service(store, **over)
    prior = await _token(service)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + shift_minutes * 60)
    await _token(service, supersedes=prior)
    assert await _superseded(store) == []


async def test_the_bearer_default_supersedes_nothing(store: MessageStore) -> None:
    # POST /auth/login passes no `supersedes`; a bearer caller may run several sessions at once.
    service = await _service(store)
    first = await _token(service)
    await _token(service)
    assert await _live(service, first)
    assert await _superseded(store) == []


# --- the federated leg: the start stages a hash, the callback supersedes on success only ----------


def _oidc_settings() -> dict[str, object]:
    return {
        "ad_enabled": True,
        "ad_server": "ldaps://x",
        "ad_user_search_base": "DC=x",
        "ad_bind_dn": "CN=svc,DC=x",
        "ad_bind_password": "x",
        "ad_domain": "corp.example",
        "oidc_enabled": True,
        "oidc_issuer": "https://idp.example",
        "oidc_client_id": "mefor-console",
        "oidc_client_secret": "shhh",
        "oidc_authorization_endpoint": "https://idp.example/authorize",
        "oidc_token_endpoint": "https://idp.example/token",
        "oidc_jwks_uri": "https://idp.example/jwks",
        "oidc_allowed_endpoints": ["idp.example"],
    }


async def test_the_flow_stages_the_hash_never_the_token(store: MessageStore) -> None:
    service = await _service(store, **_oidc_settings())
    prior = await _token(service)
    flow_id, _url = await service.begin_oidc_login(
        client="10.0.0.5", public_origin="https://ops.example", prior_session=prior
    )
    assert service._oidc_flows is not None
    flow = service._oidc_flows.peek(flow_id)
    assert flow is not None
    assert flow.prior_session_hash == hash_token(prior)
    assert prior not in repr(flow)
    assert await _live(service, prior), "the START leg must revoke nothing"


@pytest.mark.parametrize("ok", [True, False])
async def test_the_callback_supersedes_only_after_the_proof_succeeds(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, ok: bool
) -> None:
    # The IdP exchange is replaced at the one seam the service calls. The directory resolve, the
    # AD mirror row and the mint all run for real, so the supersession is reached the way it is live.
    service = await _service(store, **_oidc_settings())
    await service.set_ad_group_map([("cn=mf-ops,dc=x", Role.OPERATOR.value)], actor="admin")
    # BACKLOG #1143 (ADR 0184): a federated login selects its account by the (issuer, sub) pair and
    # never binds, so the account is bound through the admin path first. The refused case presents a
    # subject nobody bound, which is what makes it fail since the claimed name no longer selects.
    jdoe_id = uuid4().hex
    await store.create_user(
        user_id=jdoe_id,
        username="jdoe",
        auth_provider="ad",
        directory_object_id="guid-jdoe",
        password_generated=False,
        audits=(),
    )
    await service.bind_federated_subject(
        jdoe_id, "S-1-5-21-fed", expected_issuer=None, expected_subject=None, actor="admin"
    )
    prior = await _token(service)

    def _exchange(*_a: object, **_k: object) -> FederatedPrincipal:
        return FederatedPrincipal(
            username="jdoe" if ok else "stranger",
            subject="S-1-5-21-fed" if ok else "S-1-5-21-stranger",
            issuer="https://idp.example",
            amr=("pwd", "mfa"),
            acr=None,
            expires_at=time.time() + 600,
            # A fresh IdP authentication, inside the max_age bound (BACKLOG #296).
            auth_time=time.time(),
        )

    monkeypatch.setattr(service, "_exchange_and_validate", _exchange)
    flow_id, url = await service.begin_oidc_login(
        client=None, public_origin="https://ops.example", prior_session=prior
    )
    outcome = await service.complete_oidc_login(
        flow_id=flow_id,
        state=dict(parse_qsl(urlsplit(url).query))["state"],
        code="authcode",
        client=None,
        public_origin="https://ops.example",
    )
    assert outcome.ok is ok, outcome
    assert await _live(service, prior) is not ok
    assert len(await _superseded(store)) == (1 if ok else 0)


# --- BACKLOG #3715, #3749: the lineage a logout follows, a lapsed row, every miss writes ---


async def _rotated(service: AuthService, token: str) -> str:
    """Re-key ``token``'s session, as an elevation in another tab does, and return the new token."""
    new = await service._rotate_session_token(token)
    assert new is not None, "the rotation failed closed"
    return new


async def test_a_lapsed_session_is_recorded_as_lapsed_and_names_its_owner(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #3749 item 4. The revoke still ends a row over its idle limit, but the row used to
    # say "revoked", which put the end of a live session in the owner's feed. It is judged as the
    # sign-in supersession judges it, and the owner stays the actor so the user still sees it.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 40 * 60)  # idle 40 min, limit 30: lapsed
    assert await service.logout(token, client=None, proven_at=None) == "lapsed"
    assert await logout_rows(store) == [("op", None, "lapsed")]


async def test_a_logout_follows_no_rotation_older_than_its_bound_before_proven_at(
    store: MessageStore,
) -> None:
    # BACKLOG #3715. POST /auth/logout passes the moment its request arrived as proven_at, and a
    # link retired more than _LOGOUT_LINEAGE_SECONDS before that is not followed. The link is aged
    # past the bound on the store's clock, which is the one the window is measured on (vault
    # BACKLOG #4276), so the rotation lands strictly before it.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    successor = await _rotated(service, token)
    await age_sqlite_session_links(store, _LOGOUT_LINEAGE_SECONDS + 1.0)
    outcome = await service.logout(token, client=None, actor="op", proven_at=time.monotonic())
    assert outcome == "nothing_to_revoke"
    assert await _live(service, successor), "a link older than the bound was followed"


async def test_a_logout_follows_a_link_retired_after_an_earlier_proof(
    store: MessageStore,
) -> None:
    # Vault BACKLOG #4276. The window is a length back from the store's clock: the bound plus the
    # time since proven_at. A link 6 seconds old is past the bound alone, and inside it once the
    # proof is 10 seconds old, as a link written after that proof would be.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    successor = await _rotated(service, token)
    await age_sqlite_session_links(store, _LOGOUT_LINEAGE_SECONDS + 1.0)
    proven = time.monotonic() - (_LOGOUT_LINEAGE_SECONDS + 5.0)
    outcome = await service.logout(token, client=None, actor="op", proven_at=proven)
    assert outcome == "revoked"
    assert not await _live(service, successor)


async def test_a_logout_refuses_a_wall_clock_proven_at(store: MessageStore) -> None:
    # Vault BACKLOG #4276. proven_at is a monotonic reading now. A wall-clock one, which this
    # argument took before, would narrow the window silently, so it is refused before any revoke.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    with pytest.raises(ValueError, match="monotonic"):
        await service.logout(token, client=None, actor="op", proven_at=time.time())
    assert await _live(service, token), "the refused sign-out ended the session anyway"


async def test_a_logout_after_a_forward_step_of_this_process_clock_still_follows_the_link(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Vault BACKLOG #4276. The process clock jumps past the bound after the rotation. The link's
    # stamp and the window are both the store's clock, so the step drops nothing. The patch moves
    # Python's clock and not SQLite's, so this models an engine whose clock differs from its store's
    # (a server store); on SQLite a real host step moves both, which this does not cover.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    successor = await _rotated(service, token)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + _LOGOUT_LINEAGE_SECONDS + 60.0)
    outcome = await service.logout(token, client=None, actor="op", proven_at=time.monotonic())
    assert outcome == "revoked"
    assert not await _live(service, successor), "a forward step of the process clock dropped a link"


async def test_a_logout_ends_the_session_a_rotation_in_flight_re_keyed(
    store: MessageStore,
) -> None:
    # The positive control for the test above: proven before the rotation, the retired token
    # ends its successor, and the row names both hashes.
    service = await _service(store, session_idle_timeout_minutes=30)
    token = await _token(service)
    proven = time.monotonic()
    successor = await _rotated(service, token)
    outcome = await service.logout(token, client=None, actor="op", proven_at=proven)
    assert outcome == "revoked"
    assert not await _live(service, successor)
    assert await logout_details(store) == [
        {
            "outcome": "revoked",
            "session": hash_token(successor)[:12],
            "presented": hash_token(token)[:12],
        }
    ]


# --- BACKLOG #4735, #3749 item 6: the bound on the rows of sign-outs that name no caller and end
# nothing. It replaces the test that wrote 150 rows for 150 misses (#4735 step 2a). ---


_MISS_ROWS = 2 * _LOGOUT_MISS_ROWS_ALL  # room for every row the tests below can write
_SERVICE_LOG = "messagefoundry.auth.service"


@pytest.fixture
def miss_clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The bound's monotonic clock, frozen, so every miss of a test lands in one window however
    slow the runner; a test steps it by adding to the one item."""
    clock = [time.monotonic()]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    return clock


async def _misses(service: AuthService, count: int, client: str | None) -> None:
    """``count`` sign-outs from ``client`` that name no caller and end nothing."""
    for n in range(count):
        token = f"no-such-token-{client}-{n}-{uuid4().hex}"
        assert await service.logout(token, client=client, proven_at=None) == "nothing_to_revoke"


async def _own_miss_rows(store: MessageStore, *, limit: int = _MISS_ROWS) -> list[object]:
    """The client address of each ``nothing_to_revoke`` row a miss wrote for itself, newest first."""
    return [
        client
        for _, client, detail in await logout_entries(store, limit=limit)
        if detail.get("outcome") == "nothing_to_revoke"
    ]


async def _counted(
    store: MessageStore, *, limit: int = _MISS_ROWS
) -> list[tuple[object, object, object]]:
    """Each count row, oldest first, as its actor, client address and ``count``."""
    entries = await logout_entries(store, limit=limit)
    return [
        (actor, client, detail.get("count"))
        for actor, client, detail in reversed(entries)
        if detail.get("outcome") == "unrecorded"
    ]


async def test_a_source_writes_its_share_of_miss_rows_and_its_next_miss_is_counted(
    store: MessageStore, miss_clock: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a source's share is not the stated one, or a miss past it is dropped uncounted,
    or its count row raises no WARNING line giving the same count."""
    service = await _service(store)

    def _warnings() -> list[str]:
        return [
            r.getMessage()
            for r in caplog.records
            if r.name == "messagefoundry.auth.service" and r.levelno == logging.WARNING
        ]

    with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
        await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "203.0.113.9")
        # CONTROL: at its share, every miss wrote its own row, and nothing was counted.
        assert await _own_miss_rows(store) == ["203.0.113.9"] * _LOGOUT_MISS_ROWS_PER_SOURCE
        assert await _counted(store) == []
        assert _warnings() == []
        await _misses(service, 1, "203.0.113.9")
    assert len(await _own_miss_rows(store)) == _LOGOUT_MISS_ROWS_PER_SOURCE
    assert await _counted(store) == [(None, None, 1)], "the first miss past the bound was dropped"
    assert _warnings() == [
        "1 sign-outs that ended nothing went past the audit bound; one auth.logout row counts them"
    ]


async def test_ten_flooding_sources_and_the_unaddressed_leave_another_source_its_rows(
    store: MessageStore, miss_clock: list[float]
) -> None:
    """RED when: a set of sources, the hold's ten addresses among them, or callers with no address,
    can spend the rows of a source that has not flooded (BACKLOG #4735 step 1 (b))."""
    service = await _service(store)
    flooders = [f"198.51.100.{n}" for n in range(1, 11)]
    for address in flooders:
        await _misses(service, 2 * _LOGOUT_MISS_ROWS_PER_SOURCE, address)
    await _misses(service, 2 * _LOGOUT_MISS_ROWS_PER_SOURCE, None)
    flooded = await _own_miss_rows(store)
    assert len(flooded) == (len(flooders) + 1) * _LOGOUT_MISS_ROWS_PER_SOURCE
    assert flooded.count(None) == _LOGOUT_MISS_ROWS_PER_SOURCE, "no address is one shared source"
    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "192.0.2.77")
    rows = await _own_miss_rows(store)
    assert rows.count("192.0.2.77") == _LOGOUT_MISS_ROWS_PER_SOURCE, "a flood silenced a source"


async def test_a_flood_from_many_sources_stops_at_the_aggregate_and_is_counted(
    store: MessageStore, miss_clock: list[float]
) -> None:
    """RED when: misses spread over many sources grow the rows past the stated aggregate, the
    aggregate fires before it is reached, or a miss past it leaves no count (step 1 (a))."""
    service = await _service(store)
    sources = [
        f"2001:db8::{n:x}" for n in range(_LOGOUT_MISS_ROWS_ALL // _LOGOUT_MISS_ROWS_PER_SOURCE)
    ]
    for address in sources:
        await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, address)
    # CONTROL: at the aggregate exactly, every miss wrote its own row and none was counted.
    assert len(await _own_miss_rows(store)) == _LOGOUT_MISS_ROWS_ALL
    assert await _counted(store) == []
    await _misses(service, 3, "192.0.2.80")
    assert len(await _own_miss_rows(store)) == _LOGOUT_MISS_ROWS_ALL
    # The first miss past it is counted at once; the rest wait for the window to pass.
    assert [n for _, _, n in await _counted(store)] == [1]
    miss_clock[0] += _LOGOUT_MISS_ROW_WINDOW_SECONDS + 1
    await _misses(service, 1, "192.0.2.81")
    counts = [n for _, _, n in await _counted(store)]
    assert counts == [1, 2], "the misses past the bound were not all counted"
    assert (await _own_miss_rows(store))[0] == "192.0.2.81", "a new window wrote no row"


async def _flood(service: AuthService) -> int:
    """Caller-less misses from more sources than the aggregate admits, each past its share, then
    from callers with no address, all in one window. Returns how many misses were sent."""
    sources = _LOGOUT_MISS_ROWS_ALL // _LOGOUT_MISS_ROWS_PER_SOURCE + 5
    for n in range(sources):
        await _misses(service, 2 * _LOGOUT_MISS_ROWS_PER_SOURCE, f"2001:db8::{n:x}")
    await _misses(service, 2 * _LOGOUT_MISS_ROWS_PER_SOURCE, None)
    return (sources + 1) * 2 * _LOGOUT_MISS_ROWS_PER_SOURCE


async def test_every_miss_of_a_flood_is_written_or_counted_and_the_bound_is_what_holds_it(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    miss_clock: list[float],
) -> None:
    """BACKLOG #3749 item 6, carried on #4735 step 1: the bound on the ``auth.logout`` rows that
    sign-outs naming no caller and ending nothing can append, as ``/ui/logout``'s are, with a
    control. RED when: a flood in one window writes more of its own rows than the aggregate, or a
    miss is neither its own row nor in a count row once the next window's first miss has written
    the count. The NEGATIVE CONTROL runs the same flood with the bound lifted, on a store of its
    own, and reads one row per miss through the same reader, so the reader can see a flood the
    bound does not hold. On code whose admit always allows, the bounded half's row-count
    assertion, the one after the precondition that the flood passes the aggregate, is the one that
    fails."""
    unbounded_store = await MessageStore.open(tmp_path / "unbounded.db")
    try:
        unbounded = await _service(unbounded_store)
        monkeypatch.setattr(unbounded, "_admit_logout_miss_row", lambda client: True)
        sent = await _flood(unbounded)
        assert len(await _own_miss_rows(unbounded_store, limit=2 * sent)) == sent
        assert await _counted(unbounded_store, limit=2 * sent) == []
    finally:
        await unbounded_store.close()

    service = await _service(store)
    sent = await _flood(service)
    assert sent > _LOGOUT_MISS_ROWS_ALL, "the flood must pass the aggregate to test it"
    assert len(await _own_miss_rows(store, limit=2 * sent)) == _LOGOUT_MISS_ROWS_ALL
    # The count row is written on the leading edge only, so the misses after the first one past
    # the bound wait for the next window's first miss, which also writes its own row.
    miss_clock[0] += _LOGOUT_MISS_ROW_WINDOW_SECONDS + 1
    await _misses(service, 1, "192.0.2.99")
    sent += 1
    own = await _own_miss_rows(store, limit=2 * sent)
    counts = await _counted(store, limit=2 * sent)
    assert own[0] == "192.0.2.99"
    assert [(actor, client) for actor, client, _ in counts] == [(None, None), (None, None)]
    tallies = [n for _, _, n in counts if isinstance(n, int)]
    assert len(tallies) == len(counts) and tallies[0] == 1, "the first miss past it was not counted"
    assert len(own) + sum(tallies) == sent, "a miss went unrecorded"


async def test_a_cancelled_count_row_keeps_its_count_for_the_next_one(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, miss_clock: list[float]
) -> None:
    """RED when: a count row whose write is cancelled loses its count, which no ERROR line logs."""
    service = await _service(store)
    real = service._audit

    async def _cancel_count(
        action: str,
        *,
        actor: str | None = None,
        detail: str | None = None,
        client: str | None = None,
    ) -> None:
        if '"unrecorded"' in str(detail):
            raise asyncio.CancelledError
        await real(action, actor=actor, detail=detail, client=client)

    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "203.0.113.9")
    monkeypatch.setattr(service, "_audit", _cancel_count)
    with pytest.raises(asyncio.CancelledError):
        await _misses(service, 1, "203.0.113.9")
    monkeypatch.setattr(service, "_audit", real)
    miss_clock[0] += _LOGOUT_MISS_ROW_WINDOW_SECONDS + 1
    # Admitted misses only, so the one count row can only be the cancelled row's 1.
    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "203.0.113.9")
    assert [n for _, _, n in await _counted(store)] == [1]


async def test_a_sign_out_that_names_its_caller_is_never_bounded(
    store: MessageStore, miss_clock: list[float]
) -> None:
    """RED when: the bound drops a row of a sign-out that names its caller, as POST /auth/logout
    does, or such sign-outs charge the caller-less budget. Every such sign-out writes its row, so
    concurrent calls on one token write one each, kept on purpose (step 2)."""
    service = await _service(store)
    count = _LOGOUT_MISS_ROWS_ALL + 5
    for n in range(count):
        outcome = await service.logout(
            f"no-such-token-{n}", client="203.0.113.9", proven_at=None, actor="op"
        )
        assert outcome == "nothing_to_revoke"
    rows = await logout_rows(store, limit=count * 2)
    assert rows == [("op", "203.0.113.9", "nothing_to_revoke")] * count
    assert await _counted(store) == []
    # The budget is untouched: a caller-less miss from the same address still writes its row.
    await _misses(service, 1, "203.0.113.9")
    assert (await logout_rows(store, limit=1)) == [(None, "203.0.113.9", "nothing_to_revoke")]


async def test_a_sign_out_that_ends_a_session_is_audited_past_the_bound(
    store: MessageStore, miss_clock: list[float]
) -> None:
    """RED when: a spent bound costs a sign-out that ended a session its row."""
    service = await _service(store)
    token = await _token(service)
    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE + 1, "203.0.113.9")
    for n in range(_LOGOUT_MISS_ROWS_ALL // _LOGOUT_MISS_ROWS_PER_SOURCE):
        await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, f"198.51.100.{n}")
    # CONTROL: the bound is spent, so a fresh source's miss writes no row of its own.
    await _misses(service, 1, "192.0.2.90")
    assert "192.0.2.90" not in await _own_miss_rows(store)
    assert await service.logout(token, client="203.0.113.9", proven_at=None) == "revoked"
    assert (await logout_rows(store, limit=_MISS_ROWS))[0] == ("op", "203.0.113.9", "revoked")


async def test_a_refusing_audit_store_logs_at_most_one_error_line_per_bounded_row(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    miss_clock: list[float],
) -> None:
    """RED when: with the audit store refusing writes, a flood of misses logs an ERROR line per
    request past the bound (#4735 step 3, the QA comment's critic note 4)."""
    service = await _service(store)

    async def _refuse(*_: object, **__: object) -> None:
        raise RuntimeError("audit store refused the write")

    monkeypatch.setattr(service, "_audit", _refuse)
    sources = _LOGOUT_MISS_ROWS_ALL // _LOGOUT_MISS_ROWS_PER_SOURCE + 10
    with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
        for n in range(sources):
            await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, f"2001:db8::{n:x}")
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    # Each row the bound admits, plus the one count row its first refusal writes.
    assert len(errors) == _LOGOUT_MISS_ROWS_ALL + 1
    assert errors[-1].startswith("1 sign-outs that ended nothing went past the audit bound")


async def test_a_refused_count_row_keeps_its_count_and_names_no_row_it_did_not_write(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    miss_clock: list[float],
) -> None:
    """RED when: a count row the store refuses loses its count, or its WARNING line still says a
    row counts the misses (round-3 findings 2 and 3 on BACKLOG #4735)."""
    service = await _service(store)
    real = service._audit

    async def _refuse_count(
        action: str,
        *,
        actor: str | None = None,
        detail: str | None = None,
        client: str | None = None,
    ) -> None:
        if '"unrecorded"' in str(detail):
            raise RuntimeError("audit store refused the write")
        await real(action, actor=actor, detail=detail, client=client)

    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "203.0.113.9")
    monkeypatch.setattr(service, "_audit", _refuse_count)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
        await _misses(service, 1, "203.0.113.9")
    assert not [
        r for r in caplog.records if r.name == _SERVICE_LOG and r.levelno == logging.WARNING
    ], "a WARNING line named a count row that was never written"
    monkeypatch.setattr(service, "_audit", real)
    miss_clock[0] += _LOGOUT_MISS_ROW_WINDOW_SECONDS + 1
    # Admitted misses only, so the one count row can only be the refused row's 1.
    await _misses(service, _LOGOUT_MISS_ROWS_PER_SOURCE, "203.0.113.9")
    assert [n for _, _, n in await _counted(store)] == [1]


async def test_a_sign_out_reads_the_owner_of_the_session_it_ended_once(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sign-out, and a sign-in's supersession, each read the owner of the session it ended once,
    and the row names that owner. A pin, not a fix: both already did so before BACKLOG #4771 item
    18 asked for one owner lookup, so this test was green before it was written."""
    service = await _service(store, session_idle_timeout_minutes=30)
    owner = await store.get_user_by_username("op")
    assert owner is not None
    reads: list[str] = []
    real = service._load_user

    async def _counting(user_id: str) -> object:
        reads.append(user_id)
        return await real(user_id)

    token = await _token(service)
    monkeypatch.setattr(service, "_load_user", _counting)
    assert await service.logout(token, client=None, proven_at=None) == "revoked"
    assert reads.count(owner.id) == 1
    assert (await logout_rows(store))[0] == ("op", None, "revoked")
    monkeypatch.setattr(service, "_load_user", real)
    prior = await _token(service)
    monkeypatch.setattr(service, "_load_user", _counting)
    reads.clear()
    await service._supersede_session_hash(hash_token(prior), client=None)
    assert reads.count(owner.id) == 1
    assert (await _superseded(store))[0]["actor"] == "op"


# --- BACKLOG #3749: a session the gate would refuse is not recorded as the end of a live one ---

_EXPIRY_HOURS = 72


async def _lapse_the_credential(store: MessageStore, username: str) -> None:
    """Give ``username`` an admin-issued temporary credential whose deadline passed a minute ago."""
    await store._db.execute(
        "UPDATE users SET must_change_password=1, password_changed_at=? WHERE username=?",
        (time.time() - _EXPIRY_HOURS * 3600 - 60, username),
    )
    await store._db.commit()


async def _stale_the_epoch(store: MessageStore, username: str) -> None:
    """Raise ``username``'s session epoch outside the store's own revoke, so a session sealed under
    the old epoch stays unrevoked: the row the gate refuses as one that fails its seal (#2592)."""
    await store._db.execute(
        "UPDATE users SET session_epoch=session_epoch+1 WHERE username=?", (username,)
    )
    await store._db.commit()


async def test_a_superseded_prior_whose_temporary_credential_lapsed_writes_the_gates_row(
    store: MessageStore,
) -> None:
    """RED when: a sign-in that ends a prior session whose owner's temporary credential lapsed
    audits it as the end of a live session (``auth.session_revoked``), or writes no
    ``auth.temp_password_expired`` row for it (BACKLOG #3749). The gate would refuse that session
    and write that row, so the supersession records what the gate would, naming the session."""
    service = await _service(store, initial_password_expiry_hours=_EXPIRY_HOURS)
    prior = await _token(service, "op")
    await _lapse_the_credential(store, "op")
    outcome = await service.login("other", PW, client="192.0.2.4", supersedes=prior)
    assert outcome.ok
    assert await _revoked(store, hash_token(prior))
    assert await _superseded(store) == [], "a session the gate refuses was recorded as live"
    assert await temp_password_expired_rows(store) == [
        (
            "op",
            "192.0.2.4",
            {
                "provider": "local",
                "expiry_hours": _EXPIRY_HOURS,
                "at": "superseded",
                "session": hash_token(prior)[:12],
            },
        )
    ]


async def test_a_lapse_row_reached_through_a_followed_link_names_both_hashes(
    store: MessageStore,
) -> None:
    """RED when: the lapse row a supersession writes in place of ``auth.session_revoked`` drops
    the references that row carries, so a followed link, the retired token's power, leaves no
    trace (BACKLOG #3749, ADR 0210)."""
    service = await _service(store, initial_password_expiry_hours=_EXPIRY_HOURS)
    prior = await _token(service, "op")
    successor = await _rotated(service, prior)
    await _lapse_the_credential(store, "op")
    assert (await _token(service, "other", supersedes=prior)) is not None
    assert await _revoked(store, hash_token(successor))
    assert await _superseded(store) == []
    rows = await temp_password_expired_rows(store)
    assert [detail for _, _, detail in rows] == [
        {
            "provider": "local",
            "expiry_hours": _EXPIRY_HOURS,
            "at": "superseded",
            "session": hash_token(successor)[:12],
            "presented": hash_token(prior)[:12],
        }
    ]


async def test_a_lapse_row_that_fails_is_logged_and_the_sign_in_still_succeeds(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a refused ``auth.temp_password_expired`` row raises out of the supersession, which
    runs after the new session was minted and the prior one ended, so the sign-in would fail with
    a session already live (BACKLOG #3749). It is logged instead, naming the session."""
    service = await _service(store, initial_password_expiry_hours=_EXPIRY_HOURS)
    prior = await _token(service, "op")
    await _lapse_the_credential(store, "op")
    real_record = store.record_audit

    async def _refuse_lapse_row(action: str, **kwargs: object) -> None:
        if action == "auth.temp_password_expired":
            raise OSError("the audit store refused the row")
        await real_record(action, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(store, "record_audit", _refuse_lapse_row)
    with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
        outcome = await service.login("other", PW, supersedes=prior)
    assert outcome.ok and outcome.token is not None
    assert await _revoked(store, hash_token(prior))
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == [
        f"a sign-in's supersession ended session {hash_token(prior)[:12]}, whose temporary"
        " credential had lapsed, but its auth.temp_password_expired row failed"
    ]


# An epoch-stale session is one a gate would end (BACKLOG #2592), but a sign-out and a supersession
# read the account after their own revoke, so a whole-account revoke landing between the two would
# make a live session look stale. They record it as they record a live session, and write no
# integrity report. These two pin that decision; see AuthService._gate_refusal.


async def test_a_superseded_prior_from_a_stale_epoch_is_recorded_as_superseded(
    store: MessageStore,
) -> None:
    service = await _service(store)
    prior = await _token(service, "op")
    await _stale_the_epoch(store, "op")
    assert (await _token(service, "other", supersedes=prior)) is not None
    assert await _revoked(store, hash_token(prior))
    assert await _superseded(store) == [
        {"scope": "superseded", "session": hash_token(prior)[:12], "actor": "op"}
    ]
    assert await seal_failed_details(store) == []
    assert await temp_password_expired_rows(store) == []


async def test_a_logout_of_a_session_from_a_stale_epoch_records_revoked(
    store: MessageStore,
) -> None:
    service = await _service(store)
    token = await _token(service, "op")
    await _stale_the_epoch(store, "op")
    assert await service.logout(token, client="192.0.2.5", proven_at=None) == "revoked"
    assert await logout_rows(store) == [("op", "192.0.2.5", "revoked")]
    assert await seal_failed_details(store) == []
    assert await temp_password_expired_rows(store) == []
