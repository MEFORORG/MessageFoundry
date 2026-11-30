# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Phase-8 PR C3 — AD-group → channel-scope mapping (store + service sync + admin API)."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.auth.identity import SessionMechanism
from messagefoundry.auth.ldap import AdPrincipal
from messagefoundry.auth.permissions import Role
from messagefoundry.auth.service import (
    _AD_SCOPE_WRITE_ATTEMPTS,
    _SIGN_IN_UNAVAILABLE,
    ACCOUNT_DELETED,
    ACCOUNT_REFUSED,
    CHANNEL_SCOPE_CHANGE_REFUSED_ACTION,
    SCOPE_SYNC_CONTENDED,
    AuthService,
    LoginOutcome,
    _AdChannelScopeContended,
    _AdChannelScopeRefused,
    _allowed_channels,
)
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.store import SCOPE_SOURCE_AD, SCOPE_SOURCE_MANUAL, MessageStore
from tests._admin_account import create_local_user_chosen

PW = "Sup3rSecret!!"


# --- store level -------------------------------------------------------------


async def test_scope_map_roundtrip_and_lookup(tmp_path: Path) -> None:
    s = await MessageStore.open(tmp_path / "s.db")
    try:
        await s.set_ad_group_scope_map([("GRP-A", "IB_A"), ("grp-a", "IB_B"), ("grp-all", "*")])
        rows = await s.list_ad_group_scope_map()
        assert {(r["ad_group"], r["channel"]) for r in rows} == {
            ("grp-a", "IB_A"),
            ("grp-a", "IB_B"),
            ("grp-all", "*"),
        }  # ad_group lower-cased, deduped
        assert await s.channels_for_ad_groups(["GRP-A"]) == {"IB_A", "IB_B"}
        assert await s.channels_for_ad_groups(["grp-all"]) == {"*"}
        assert await s.channels_for_ad_groups(["unmapped"]) == set()
    finally:
        await s.close()


async def test_scope_writes_record_their_source(tmp_path: Path) -> None:
    """Every scope write carries its writer, in the same statement (BACKLOG #1927)."""
    s = await MessageStore.open(tmp_path / "src.db")
    try:
        await s.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        assert (await s.get_user("u")).channel_scope_source is None  # never written
        await s.set_user_channel_scope("u", json.dumps(["IB_A"]), source=SCOPE_SOURCE_AD)
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
        await s.set_user_channel_scope("u", None, source=SCOPE_SOURCE_MANUAL)
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == (None, SCOPE_SOURCE_MANUAL)
    finally:
        await s.close()


async def test_the_scope_write_compare_and_sets_on_its_source(tmp_path: Path) -> None:
    """BACKLOG #2098: ``set_user_channel_scope_if_source`` writes only when the stored source is the
    expected one, and a ``None`` expectation matches a NULL source. Each refusal is paired with the
    write that does go through, so a method that refused everything would fail here."""
    s = await MessageStore.open(tmp_path / "cas.db")
    try:
        await s.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        cas = s.set_user_channel_scope_if_source
        assert (await s.get_user("u")).channel_scope_source is None
        # A named source does not match a NULL one; None does.
        assert await cas("u", '["IB_X"]', source=SCOPE_SOURCE_MANUAL, expected_source="ad") is False
        assert await cas("u", '["IB_A"]', source=SCOPE_SOURCE_MANUAL, expected_source=None) is True
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_MANUAL)
        # A sign-in takes the scope over: a write decided on "manual" is refused, and the grant
        # the sign-in wrote survives.
        await s.set_user_channel_scope("u", '["IB_B"]', source=SCOPE_SOURCE_AD)
        assert await cas("u", '["IB_C"]', source=SCOPE_SOURCE_MANUAL, expected_source="manual") is (
            False
        )
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_B"]', SCOPE_SOURCE_AD)
        assert await cas("u", '["IB_C"]', source=SCOPE_SOURCE_MANUAL, expected_source="ad") is True
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_C"]', SCOPE_SOURCE_MANUAL)
        assert await cas("nobody", None, source=SCOPE_SOURCE_MANUAL, expected_source=None) is False
    finally:
        await s.close()


async def test_the_scope_source_column_upgrade_reruns_clean(tmp_path: Path) -> None:
    """A database opened before BACKLOG #1927 lacks ``channel_scope_source``; the ALTER adds it.

    Driven against a table that really lacks the column, because a fresh open runs the CREATE
    TABLE that already has it and would never reach the guarded ALTER. The existing scope survives
    with NULL provenance, and a second open must not raise ``duplicate column name``."""
    db = tmp_path / "pre-source.db"
    s = await MessageStore.open(str(db))
    try:
        await s.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        await s.set_user_channel_scope("u", json.dumps(["IB_A"]), source=SCOPE_SOURCE_MANUAL)
    finally:
        await s.close()
    with closing(sqlite3.connect(db)) as raw:
        raw.execute("ALTER TABLE users DROP COLUMN channel_scope_source")
        raw.commit()
        cols = {r[1] for r in raw.execute("PRAGMA table_info(users)")}
        assert "channel_scope_source" not in cols  # positive control: the column really is gone

    for _ in range(2):
        s = await MessageStore.open(str(db))
        try:
            row = await s.get_user("u")
            assert row is not None and row.channel_scope == '["IB_A"]'
            assert row.channel_scope_source is None  # no backfill: nothing recorded the writer
        finally:
            await s.close()
        # Read the CATALOGUE, not the record: ``from_mapping`` decodes a missing column to None,
        # so the assertion above would still hold if the ALTER were deleted.
        with closing(sqlite3.connect(db)) as raw:
            cols = {r[1] for r in raw.execute("PRAGMA table_info(users)")}
        assert "channel_scope_source" in cols

    s = await MessageStore.open(str(db))
    try:  # and the restored column takes a write, which every AD login now makes
        await s.set_user_channel_scope("u", json.dumps(["IB_B"]), source=SCOPE_SOURCE_AD)
        assert (await s.get_user("u")).channel_scope_source == SCOPE_SOURCE_AD
    finally:
        await s.close()


# --- service sync ------------------------------------------------------------


async def _ad_user(store: MessageStore, username: str) -> object:
    await store.create_user(
        user_id=username, username=username, auth_provider="ad", password_generated=False, audits=()
    )
    return await store.get_user(username)


async def test_sync_persists_group_scope_and_audits(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "svc.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A"), ("grp-a", "IB_B")])
        user = await _ad_user(store, "ada")

        refreshed = await service._sync_ad_channel_scope(user, frozenset(), ["GRP-A"])
        assert json.loads(refreshed.channel_scope) == ["IB_A", "IB_B"]  # persisted, sorted
        assert any(a["action"] == "auth.ad_scope_resynced" for a in await store.list_audit())
    finally:
        await store.close()


async def test_sync_star_means_all_and_admin_is_untouched(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "svc2.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-all", "*"), ("grp-a", "IB_A")])

        await _ad_user(store, "eve")
        await store.set_user_channel_scope(
            "eve", json.dumps(["IB_A"]), source=SCOPE_SOURCE_MANUAL
        )  # previously scoped
        scoped = await store.get_user("eve")
        refreshed = await service._sync_ad_channel_scope(scoped, frozenset(), ["grp-all"])
        # BACKLOG #1152: '*' persists the EXPLICIT all-channels grant. It used to persist SQL NULL
        # and lean on NULL meaning "all"; NULL now denies, so that collapse would have inverted a
        # deliberate wildcard mapping into a deny-everything one.
        assert json.loads(refreshed.channel_scope) == ["*"]
        assert _allowed_channels(refreshed, frozenset()) is None  # and it resolves to all channels

        admin = await _ad_user(store, "boss")
        out = await service._sync_ad_channel_scope(
            admin, frozenset({Role.ADMINISTRATOR}), ["grp-a"]
        )
        assert out.channel_scope is None  # admins always all; never scoped
    finally:
        await store.close()


async def test_sync_no_matching_group_leaves_scope_untouched(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "svc3.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await store.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        # A manual per-user scope, set the way an administrator sets one.
        await service.set_channel_scope("u", ["MANUAL"], actor="admin")
        user = await store.get_user("u")
        assert user is not None and user.channel_scope_source == SCOPE_SOURCE_MANUAL
        out = await service._sync_ad_channel_scope(user, frozenset(), ["other-group"])
        assert json.loads(out.channel_scope) == [
            "MANUAL"
        ]  # opt-in: an administrator's scope is untouched when no group matches
    finally:
        await store.close()


# --- BACKLOG #1927: a scope the DIRECTORY granted is withdrawn when no mapped group matches ---


async def test_leaving_the_last_mapped_group_withdraws_the_ad_derived_scope(
    tmp_path: Path,
) -> None:
    """The directory granted the scope, so the directory can take it back.

    Before BACKLOG #1927 a no-match login returned early, so a user removed from their LAST
    scope-mapped group kept the channels an earlier login derived from it, for as long as the
    account existed. The session is the control on the revoke: it must be live before the sync and
    gone after, so a sync that wrote the scope but skipped the revoke fails here."""
    store = await MessageStore.open(tmp_path / "svc4.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")

        granted = await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])
        assert json.loads(granted.channel_scope) == ["IB_A"]
        assert granted.channel_scope_source == SCOPE_SOURCE_AD
        await _session_for(store, "ada", "h-ada-1927")
        assert await store.list_sessions("ada"), "no session to revoke -- test proves nothing"

        # The directory now reports no mapped group for this user.
        out = await service._sync_ad_channel_scope(granted, frozenset(), ["other-group"])

        assert out.channel_scope is None, "the directory-granted scope survived leaving the group"
        assert _allowed_channels(out, frozenset()) == frozenset()  # and it resolves to a deny
        assert await store.list_sessions("ada") == [], "a stale-scope session is still live"
        rows = [a for a in await store.list_audit() if a["action"] == "auth.ad_scope_resynced"]
        assert len(rows) == 2, "the grant and the withdrawal must each write one audit row"
        # list_audit is newest first, so rows[0] is the withdrawal.
        assert json.loads(rows[0]["detail"]) == {"channels": None, "withdrawn": '["IB_A"]'}
    finally:
        await store.close()


async def test_a_withdrawn_scope_is_not_rewritten_on_the_next_login(tmp_path: Path) -> None:
    """Idempotence: once withdrawn, a second no-match login writes, revokes and audits nothing."""
    store = await MessageStore.open(tmp_path / "svc5.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")
        user = await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])
        user = await service._sync_ad_channel_scope(user, frozenset(), [])
        assert user.channel_scope is None
        action = "auth.ad_scope_resynced"
        before = len(await store.list_audit(action=action))
        assert before == 2  # the grant and the withdrawal; also keeps clear of the list cap
        await _session_for(store, "ada", "h-ada-1927-b")

        await service._sync_ad_channel_scope(user, frozenset(), [])

        assert len(await store.list_audit(action=action)) == before
        assert await store.list_sessions("ada"), "a no-op sync revoked a session"
    finally:
        await store.close()


async def test_a_scope_with_no_recorded_source_is_withdrawn(tmp_path: Path) -> None:
    """A scope nobody recorded a writer for is treated as the directory's, which fails CLOSED.

    Only a scope marked as an administrator's survives a no-match login. Every writer records its
    source, so an unmarked scope can only be a row written before the column existed; withdrawing
    it denies until an administrator re-grants, rather than keeping a grant nobody can vouch for."""
    store = await MessageStore.open(tmp_path / "svc6.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await _ad_user(store, "old")
        await store._db.execute(
            "UPDATE users SET channel_scope=?, channel_scope_source=NULL WHERE id=?",
            (json.dumps(["IB_A"]), "old"),
        )
        await store._db.commit()
        user = await store.get_user("old")
        assert user is not None and user.channel_scope is not None  # positive control
        assert user.channel_scope_source is None

        out = await service._sync_ad_channel_scope(user, frozenset(), [])

        assert out.channel_scope is None
    finally:
        await store.close()


async def test_an_admin_scope_set_during_the_login_is_not_withdrawn(tmp_path: Path) -> None:
    """The withdrawal is a compare-and-set, so it cannot overwrite a scope set after the read.

    The login reads the user row, then spends several awaits before the scope sync. An
    administrator who sets a scope in that window must keep it. Passing the STALE record, read
    before the administrator's write, reproduces the window deterministically."""
    store = await MessageStore.open(tmp_path / "svc9.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await _ad_user(store, "ada")
        stale = await service._sync_ad_channel_scope(
            await store.get_user("ada"), frozenset(), ["grp-a"]
        )
        assert stale.channel_scope_source == SCOPE_SOURCE_AD  # what the login read

        # Lands mid-login. Over a directory scope, so it states the intent (BACKLOG #2098).
        await service.set_channel_scope("ada", ["MANUAL"], actor="admin", expected_source="ad")
        await _session_for(store, "ada", "h-ada-1927-d")

        out = await service._sync_ad_channel_scope(stale, frozenset(), [])

        assert json.loads(out.channel_scope) == ["MANUAL"], "the withdrawal overwrote the admin"
        assert out.channel_scope_source == SCOPE_SOURCE_MANUAL
        assert await store.list_sessions("ada"), "a withdrawal that did not happen revoked"
    finally:
        await store.close()


async def test_a_withdrawal_that_misses_decides_again_and_never_adopts_the_other_grant(
    tmp_path: Path,
) -> None:
    """A withdrawal is bound to the scope it decided on, and a miss does not adopt what replaced it.

    Login A reads ``["IB_A"]`` and finds no mapped group. Before A writes, login B finds the user in
    a mapped group and writes ``["IB_B"]``, also marked ``"ad"``. A's withdrawal misses, because
    the value it decided on is gone. A then reads the row again and decides again from its own
    groups, which map to no channel, so it withdraws ``["IB_B"]`` too: a sign-in whose groups grant
    nothing must not mint on another writer's grant, which may come from an older group read
    (BACKLOG #6887). Before that, the miss returned B's row and A signed in holding ``IB_B``."""
    store = await MessageStore.open(tmp_path / "svc11.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A"), ("grp-b", "IB_B")])
        await _ad_user(store, "ada")
        stale = await service._sync_ad_channel_scope(
            await store.get_user("ada"), frozenset(), ["grp-a"]
        )
        await service._sync_ad_channel_scope(stale, frozenset(), ["grp-b"])  # login B
        await _session_for(store, "ada", "h-ada-6887-w")

        out = await service._sync_ad_channel_scope(stale, frozenset(), [])  # login A, late

        assert out.channel_scope is None, "a login whose groups grant nothing adopted a grant"
        assert _allowed_channels(out, frozenset()) == frozenset()
        assert await store.list_sessions("ada") == [], "a session on the withdrawn grant survived"
        rows = await store.list_audit(action="auth.ad_scope_resynced")
        assert json.loads(rows[0]["detail"]) == {"channels": None, "withdrawn": '["IB_B"]'}
    finally:
        await store.close()


async def test_a_withdrawal_that_misses_onto_a_scope_already_withdrawn_revokes_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another writer withdraws the scope between this sign-in's read and its write. The miss
    finds the target already stored, so this sign-in writes no row, and revokes as the role write
    does when it finds its roles already written, in case the other writer's revoke failed."""
    store = await MessageStore.open(tmp_path / "svc6887w2.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await _ad_user(store, "ada")
        stale = await service._sync_ad_channel_scope(
            await store.get_user("ada"), frozenset(), ["grp-a"]
        )
        real_withdraw = store.withdraw_ad_channel_scope

        async def other_writer_first(user_id: str, expected: str, **kw: Any) -> bool:
            await real_withdraw(user_id, expected)  # the other writer's withdrawal
            await _session_for(store, "ada", "h-ada-6887-w2")  # left live by its failed revoke
            return await real_withdraw(user_id, expected, **kw)

        monkeypatch.setattr(store, "withdraw_ad_channel_scope", other_writer_first)
        before = len(await store.list_audit(action="auth.ad_scope_resynced"))

        out = await service._sync_ad_channel_scope(stale, frozenset(), [])

        assert out.channel_scope is None
        assert await store.list_sessions("ada") == [], "a stale-scope session survived"
        assert len(await store.list_audit(action="auth.ad_scope_resynced")) == before
    finally:
        await store.close()


async def test_a_scope_that_already_denies_is_left_alone(tmp_path: Path) -> None:
    """An unmarked ``[]`` already denies, so a no-match login rewrites nothing and revokes nothing.

    Rewriting it to NULL would change no decision, erase the "somebody chose this" meaning that
    ``[]`` carries over NULL, and sign the user out of every other session for no reason."""
    store = await MessageStore.open(tmp_path / "svc10.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await _ad_user(store, "old")
        await store._db.execute(
            "UPDATE users SET channel_scope='[]', channel_scope_source=NULL WHERE id=?", ("old",)
        )
        await store._db.commit()
        await _session_for(store, "old", "h-old-1927")
        user = await store.get_user("old")
        assert user is not None and user.channel_scope == "[]"  # positive control

        out = await service._sync_ad_channel_scope(user, frozenset(), [])

        assert out.channel_scope == "[]"
        assert await store.list_sessions("old")
        assert await store.list_audit(action="auth.ad_scope_resynced") == []
    finally:
        await store.close()


async def test_a_directory_grant_replaces_a_manual_scope_and_is_then_withdrawable(
    tmp_path: Path,
) -> None:
    """A matching group still overrides a manual scope, as it always did, and takes its provenance.

    This pins the existing half of the rule: the directory is authoritative whenever a mapped group
    matches. Once it has written the scope the scope is the directory's, so leaving the group then
    withdraws it rather than restoring the administrator's earlier value."""
    store = await MessageStore.open(tmp_path / "svc7.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await _ad_user(store, "ada")
        await service.set_channel_scope("ada", ["MANUAL"], actor="admin")
        user = await store.get_user("ada")
        assert user is not None

        user = await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])
        assert json.loads(user.channel_scope) == ["IB_A"]
        assert user.channel_scope_source == SCOPE_SOURCE_AD

        user = await service._sync_ad_channel_scope(user, frozenset(), [])
        assert user.channel_scope is None
    finally:
        await store.close()


async def test_an_identical_manual_scope_is_taken_over_without_a_revoke(tmp_path: Path) -> None:
    """A matching group whose scope equals an administrator's takes provenance and revokes nothing.

    The effective scope does not change, so no live session holds a stale grant. The write is still
    audited, because it changes whether a later group removal will withdraw the scope."""
    store = await MessageStore.open(tmp_path / "svc8.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        await _ad_user(store, "ada")
        await service.set_channel_scope("ada", ["IB_A"], actor="admin")
        user = await store.get_user("ada")
        assert user is not None and user.channel_scope_source == SCOPE_SOURCE_MANUAL
        await _session_for(store, "ada", "h-ada-1927-c")

        out = await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])

        assert out.channel_scope_source == SCOPE_SOURCE_AD
        assert json.loads(out.channel_scope) == ["IB_A"]
        assert await store.list_sessions("ada"), "an unchanged scope revoked a live session"
        assert any(a["action"] == "auth.ad_scope_resynced" for a in await store.list_audit())
    finally:
        await store.close()


# --- admin API ---------------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "api.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _admin_service(engine: Engine) -> AuthService:
    """An auth service holding one usable local administrator, ``boss``.

    Step-up admin endpoint tests, not MFA tests: ``require_mfa=False`` so the admin's PUT isn't
    blocked first by the BACKLOG #187 secure default (require_mfa now ON)."""
    service = AuthService(
        engine.store, AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
    )
    await service.initialize()
    boss_id = await create_local_user_chosen(
        service,
        username="boss",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    # Admin-created accounts force first-login rotation (WP-L3-12); clear it (keep the same hash).
    boss = await service.store.get_user(boss_id)
    assert boss is not None and boss.password_hash is not None
    await service.store.set_password(
        boss_id,
        password_hash=boss.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    return service


async def _boss_headers(c: httpx.AsyncClient) -> dict[str, str]:
    body = {"username": "boss", "password": PW, "provider": "local"}
    tok = (await c.post("/auth/login", json=body)).json()["token"]
    return {"Authorization": f"Bearer {tok}"}


async def test_the_users_list_shows_who_wrote_each_scope(engine: Engine) -> None:
    """BACKLOG #1958: ``GET /users`` carries ``channel_scope_source`` beside each scope.

    Without it an administrator cannot see that a scope is the directory's, so nothing warns them
    that saving it makes it manual. This also pins what that save does: an administrator's PUT of
    the SAME directory scope, with the ``expected_source`` BACKLOG #2098 requires, marks it manual,
    and a later sign-in that matches no mapped group then keeps it. The console's warning exists
    because of that second half."""
    service = await _admin_service(engine)
    await engine.store.set_ad_group_scope_map([("grp-a", "IB_A")])
    # Hex ids, because the JSON route takes a ResourceId in its path.
    ada_id, len_id = uuid.uuid4().hex, uuid.uuid4().hex
    await engine.store.create_user(
        user_id=ada_id, username="ada", auth_provider="ad", password_generated=False, audits=()
    )
    await engine.store.create_user(
        user_id=len_id, username="len", auth_provider="local", password_generated=False, audits=()
    )
    ada = await service._sync_ad_channel_scope(
        await engine.store.get_user(ada_id), frozenset(), ["grp-a"]
    )
    assert ada.channel_scope_source == SCOPE_SOURCE_AD  # positive control on the setup

    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)

        async def sources() -> dict[str, tuple[object, object]]:
            users = (await c.get("/users", headers=h)).json()
            return {u["username"]: (u["channel_scope"], u["channel_scope_source"]) for u in users}

        got = await sources()
        assert got["ada"] == (["IB_A"], "ad")
        assert got["len"] == (None, None)  # no scope writer has run

        # The re-save: the same scope, unchanged, through the admin API.
        body = {"channels": ["IB_A"], "expected_source": "ad"}
        r = await c.put(f"/users/{ada_id}/channel-scope", json=body, headers=h)
        assert r.status_code == 200
        assert (await sources())["ada"] == (["IB_A"], "manual")

    # And manual is what keeps it: leaving the last mapped group no longer withdraws it.
    user = await engine.store.get_user(ada_id)
    assert user is not None
    out = await service._sync_ad_channel_scope(user, frozenset(), [])
    assert json.loads(out.channel_scope) == ["IB_A"]


async def _directory_scoped_user(engine: Engine, service: AuthService) -> str:
    """An AD account whose scope ``["IB_A"]`` the login sync wrote, so its source is ``"ad"``."""
    await engine.store.set_ad_group_scope_map([("grp-a", "IB_A")])
    ada_id = uuid.uuid4().hex  # hex, because the JSON route takes a ResourceId in its path
    await engine.store.create_user(
        user_id=ada_id, username="ada", auth_provider="ad", password_generated=False, audits=()
    )
    ada = await service._sync_ad_channel_scope(
        await engine.store.get_user(ada_id), frozenset(), ["grp-a"]
    )
    assert (ada.channel_scope, ada.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
    return ada_id


async def _scope_row(engine: Engine, user_id: str) -> tuple[str | None, str | None]:
    user = await engine.store.get_user(user_id)
    assert user is not None
    return user.channel_scope, user.channel_scope_source


async def test_saving_over_a_directory_scope_needs_expected_source(engine: Engine) -> None:
    """BACKLOG #2098, owner ruling 2026-09-27. A PUT that would turn a directory scope manual is
    refused 409 unless it sends ``expected_source: "ad"``; with it, the same body goes through.

    Fails on the tree before #2098, where the bare PUT answered 200 and pinned the scope manual.
    The 409 detail names the conflict and not the scope."""
    service = await _admin_service(engine)
    ada_id = await _directory_scoped_user(engine, service)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        url = f"/users/{ada_id}/channel-scope"

        r = await c.put(url, json={"channels": ["IB_Z"]}, headers=h)
        assert r.status_code == 409
        assert "expected_source" in r.json()["detail"]
        assert "IB_A" not in r.text and "IB_Z" not in r.text
        assert await _scope_row(engine, ada_id) == ('["IB_A"]', SCOPE_SOURCE_AD)  # untouched

        # A mismatched expectation is refused the same way.
        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "manual"}, headers=h)
        assert r.status_code == 409
        assert await _scope_row(engine, ada_id) == ('["IB_A"]', SCOPE_SOURCE_AD)

        # The explicit path: the control, same scope, plus the intent.
        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "ad"}, headers=h)
        assert r.status_code == 200
        assert await _scope_row(engine, ada_id) == ('["IB_Z"]', SCOPE_SOURCE_MANUAL)

        # Now manual, so "ad" is the mismatch, and "manual" or nothing both save.
        r = await c.put(url, json={"channels": ["IB_Y"], "expected_source": "ad"}, headers=h)
        assert r.status_code == 409
        assert await _scope_row(engine, ada_id) == ('["IB_Z"]', SCOPE_SOURCE_MANUAL)
        r = await c.put(url, json={"channels": ["IB_Y"], "expected_source": "manual"}, headers=h)
        assert r.status_code == 200
        r = await c.put(url, json={"channels": ["IB_X"]}, headers=h)
        assert r.status_code == 200
        assert await _scope_row(engine, ada_id) == ('["IB_X"]', SCOPE_SOURCE_MANUAL)

        # A value outside the two sources is a malformed request, not a conflict.
        r = await c.put(url, json={"channels": ["IB_X"], "expected_source": "AD"}, headers=h)
        assert r.status_code == 422


async def test_a_scope_the_directory_does_not_own_saves_without_expected_source(
    engine: Engine,
) -> None:
    """BACKLOG #2098: a client that never touches directory scopes is unaffected. A local account
    with no recorded writer, then a manual scope, saves with the body it always sent, and the GET
    payload still carries only ``channels`` -- the older client's strict reader refuses any other
    key."""
    service = await _admin_service(engine)
    len_id = uuid.uuid4().hex
    await engine.store.create_user(
        user_id=len_id, username="len", auth_provider="local", password_generated=False, audits=()
    )
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        url = f"/users/{len_id}/channel-scope"
        assert await _scope_row(engine, len_id) == (None, None)
        assert (await c.put(url, json={"channels": ["IB_A"]}, headers=h)).status_code == 200
        assert (await c.put(url, json={"channels": ["IB_B"]}, headers=h)).status_code == 200
        assert await _scope_row(engine, len_id) == ('["IB_B"]', SCOPE_SOURCE_MANUAL)
        assert (await c.get(url, headers=h)).json() == {"channels": ["IB_B"]}
        missing = f"/users/{uuid.uuid4().hex}/channel-scope"
        assert (await c.put(missing, json={"channels": ["IB_A"]}, headers=h)).status_code == 404


async def _legacy_scoped_user(engine: Engine, provider: str, scope_json: str | None) -> str:
    """An account whose scope was stored before BACKLOG #1927 added the source column, so its
    source is NULL. Every writer now records a source, so the row is written with ``None``
    directly; nothing else can produce it."""
    user_id = uuid.uuid4().hex  # hex, because the JSON route takes a ResourceId in its path
    await engine.store.create_user(
        user_id=user_id,
        username=f"u{user_id[:8]}",
        auth_provider=provider,
        password_generated=False,
        audits=(),
    )
    await engine.store.set_user_channel_scope(
        user_id,
        scope_json,
        source=None,  # type: ignore[arg-type]  # the legacy row's NULL, which no writer now makes
    )
    assert await _scope_row(engine, user_id) == (scope_json, None)  # positive control on the setup
    return user_id


async def test_a_legacy_directory_scope_needs_expected_source(engine: Engine) -> None:
    """BACKLOG #2252. An AD account's stored scope with no recorded writer is the directory's: the
    login sync withdraws it like an ``"ad"`` one. So the bare PUT is refused 409 instead of pinning
    it manual, and ``expected_source: "ad"`` saves it. Fails on the tree before #2252, where the
    bare PUT answered 200 and wrote ``manual``, and the ``"ad"`` PUT answered 409."""
    service = await _admin_service(engine)
    ada_id = await _legacy_scoped_user(engine, "ad", '["IB_A"]')
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        url = f"/users/{ada_id}/channel-scope"
        # The GET still reports the raw NULL; the save's rule is the one that changed.
        users = (await c.get("/users", headers=h)).json()
        assert [u["channel_scope_source"] for u in users if u["id"] == ada_id] == [None]

        r = await c.put(url, json={"channels": ["IB_Z"]}, headers=h)
        assert r.status_code == 409
        assert "expected_source='ad'" in r.json()["detail"]
        assert "IB_A" not in r.text and "IB_Z" not in r.text
        assert await _scope_row(engine, ada_id) == ('["IB_A"]', None)  # untouched

        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "manual"}, headers=h)
        assert r.status_code == 409
        assert await _scope_row(engine, ada_id) == ('["IB_A"]', None)

        # The control: the same body with the intent saves, and the compare-and-set still matched
        # the raw NULL the row holds.
        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "ad"}, headers=h)
        assert r.status_code == 200
        assert await _scope_row(engine, ada_id) == ('["IB_Z"]', SCOPE_SOURCE_MANUAL)


async def test_a_sign_in_that_takes_over_a_legacy_scope_mid_save_is_a_conflict(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2252: the intent check reads the legacy NULL as the directory's, but the
    compare-and-set still expects the NULL the row holds. A sign-in that writes the scope between
    the two leaves its grant, and the confirmed save answers 409 rather than overwriting it."""
    service = await _admin_service(engine)
    ada_id = await _legacy_scoped_user(engine, "ad", '["IB_A"]')
    store = engine.store
    real = store.set_user_channel_scope_if_source

    async def sign_in_lands_first(*args: object, **kwargs: object) -> bool:
        await store.set_user_channel_scope(ada_id, '["IB_B"]', source=SCOPE_SOURCE_AD)
        return await real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(store, "set_user_channel_scope_if_source", sign_in_lands_first)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        body = {"channels": ["IB_Z"], "expected_source": "ad"}
        r = await c.put(f"/users/{ada_id}/channel-scope", json=body, headers=h)
    assert r.status_code == 409
    assert "changed hands" in r.json()["detail"]
    assert await _scope_row(engine, ada_id) == ('["IB_B"]', SCOPE_SOURCE_AD)  # the sign-in's
    # BACKLOG #2271: one row, whose owner is the one read after the failed write.
    [row] = await _audit_rows(engine)
    assert (row["reason"], row["expected_source"], row["read_source"], row["owner"]) == (
        "source_changed",
        "ad",
        None,  # the legacy NULL the compare-and-set expected
        "ad",
    )


@pytest.mark.parametrize(
    ("provider", "scope_json"),
    [
        ("local", '["IB_A"]'),  # a local account never meets the login sync
        ("ad", None),  # nothing stored, so nothing for the sync to withdraw
    ],
)
async def test_a_null_source_the_directory_does_not_own_saves_without_expected_source(
    engine: Engine, provider: str, scope_json: str | None
) -> None:
    """BACKLOG #2252 is scoped to the AD account with a stored scope. A NULL source anywhere else
    still saves with the body an older client sends, and ``"ad"`` there is still the mismatch."""
    service = await _admin_service(engine)
    user_id = await _legacy_scoped_user(engine, provider, scope_json)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        url = f"/users/{user_id}/channel-scope"
        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "ad"}, headers=h)
        assert r.status_code == 409
        assert await _scope_row(engine, user_id) == (scope_json, None)
        assert (await c.put(url, json={"channels": ["IB_Z"]}, headers=h)).status_code == 200
        assert await _scope_row(engine, user_id) == ('["IB_Z"]', SCOPE_SOURCE_MANUAL)


@pytest.mark.parametrize("expected_source", [None, "manual"])
async def test_a_sign_in_between_the_read_and_the_write_is_a_conflict(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, expected_source: str | None
) -> None:
    """BACKLOG #2098: the write is a compare-and-set on the source it read. An AD sign-in that takes
    a manual scope over after that read gets its grant kept, and the administrator's write answers
    409 instead of silently overwriting it. Fails on the tree before #2098: the service called the
    plain write, so this hook never ran and the PUT answered 200."""
    service = await _admin_service(engine)
    ada_id = await _directory_scoped_user(engine, service)
    await service.set_channel_scope(ada_id, ["IB_M"], actor="boss", expected_source="ad")
    assert await _scope_row(engine, ada_id) == ('["IB_M"]', SCOPE_SOURCE_MANUAL)

    store = engine.store
    real = store.set_user_channel_scope_if_source

    async def sign_in_lands_first(*args: object, **kwargs: object) -> bool:
        # The sign-in's own write, as `_sync_ad_channel_scope` makes it for a matching group.
        await store.set_user_channel_scope(ada_id, '["IB_A"]', source=SCOPE_SOURCE_AD)
        return await real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(store, "set_user_channel_scope_if_source", sign_in_lands_first)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        body: dict[str, object] = {"channels": ["IB_Z"]}
        if expected_source is not None:
            body["expected_source"] = expected_source
        r = await c.put(f"/users/{ada_id}/channel-scope", json=body, headers=h)
    assert r.status_code == 409
    assert "IB_A" not in r.text and "IB_Z" not in r.text
    assert await _scope_row(engine, ada_id) == ('["IB_A"]', SCOPE_SOURCE_AD)  # the sign-in's
    [row] = await _audit_rows(engine)
    assert row == {
        "actor": "boss",
        "user_id": ada_id,
        "username": "ada",
        "reason": "source_changed",
        "expected_source": expected_source,
        "read_source": SCOPE_SOURCE_MANUAL,
        "owner": SCOPE_SOURCE_AD,  # who took it, read after the write failed
    }


async def _audit_rows(
    engine: Engine, action: str = CHANNEL_SCOPE_CHANGE_REFUSED_ACTION
) -> list[dict[str, object]]:
    """The ``action`` rows, oldest first, each detail with its actor. By default the refusals."""
    rows = await engine.store.list_audit(action=action, limit=50)
    return [{"actor": r["actor"], **json.loads(r["detail"])} for r in reversed(rows)]


async def test_each_refused_save_writes_one_audit_row(engine: Engine) -> None:
    """BACKLOG #2271: a 409 from ``PUT /users/{id}/channel-scope`` writes exactly one audit row,
    naming the administrator, the account and the conflict, and never the scope. The save that goes
    through writes ``user.channel_scope_changed`` as before and no refusal row.

    Fails on the tree before #2271, where only the successful write was audited."""
    service = await _admin_service(engine)
    ada_id = await _directory_scoped_user(engine, service)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        url = f"/users/{ada_id}/channel-scope"
        assert await _audit_rows(engine) == []  # control: the setup refused nothing

        r = await c.put(url, json={"channels": ["IB_Z"]}, headers=h)
        assert r.status_code == 409
        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "manual"}, headers=h)
        assert r.status_code == 409
        expected = {
            "actor": "boss",
            "user_id": ada_id,
            "username": "ada",
            "read_source": SCOPE_SOURCE_AD,
            "owner": SCOPE_SOURCE_AD,
        }
        assert await _audit_rows(engine) == [
            {**expected, "reason": "directory_owned", "expected_source": None},
            {**expected, "reason": "expected_source_mismatch", "expected_source": "manual"},
        ]

        r = await c.put(url, json={"channels": ["IB_Z"], "expected_source": "ad"}, headers=h)
        assert r.status_code == 200
    assert len(await _audit_rows(engine)) == 2  # the save added no refusal row
    assert await _audit_rows(engine, "user.channel_scope_changed") == [
        {"actor": "boss", "user_id": ada_id, "channels": ["IB_Z"]}
    ]


async def test_a_refusal_whose_audit_row_fails_still_answers_409(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #2271: a store that refuses the refusal's audit row does not turn the 409 into a
    500, so the console still shows a refused save with the edits kept."""
    service = await _admin_service(engine)
    ada_id = await _directory_scoped_user(engine, service)
    store = engine.store
    real = store.record_audit
    attempts: list[str] = []

    async def refuse_the_refusal_row(action: str, **kwargs: object) -> None:
        if action == CHANNEL_SCOPE_CHANGE_REFUSED_ACTION:
            attempts.append(action)
            raise RuntimeError("audit append refused")
        await real(action, **kwargs)  # type: ignore[arg-type]

    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        monkeypatch.setattr(store, "record_audit", refuse_the_refusal_row)
        r = await c.put(f"/users/{ada_id}/channel-scope", json={"channels": ["IB_Z"]}, headers=h)
    assert r.status_code == 409
    assert attempts == [CHANNEL_SCOPE_CHANGE_REFUSED_ACTION]  # the row was tried, then refused
    assert await _scope_row(engine, ada_id) == ('["IB_A"]', SCOPE_SOURCE_AD)
    # The ERROR line is the only record left, so it must be there and name the action.
    [logged] = [
        rec
        for rec in caplog.records
        if rec.levelno == logging.ERROR and CHANNEL_SCOPE_CHANGE_REFUSED_ACTION in rec.getMessage()
    ]
    assert "boss" in logged.getMessage()


async def test_a_defect_in_the_refusal_row_is_raised(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2271: a defect in the audit write is raised, not logged and passed over, so a
    broken backend cannot leave every refusal silently rowless."""
    service = await _admin_service(engine)
    ada_id = await _directory_scoped_user(engine, service)

    async def not_built(action: str, **kwargs: object) -> None:
        raise NotImplementedError("record_audit")

    monkeypatch.setattr(engine.store, "record_audit", not_built)
    with pytest.raises(NotImplementedError):
        await service.set_channel_scope(ada_id, ["IB_Z"], actor="boss")


async def test_ad_group_scope_map_admin_endpoint(engine: Engine) -> None:
    service = await _admin_service(engine)
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _boss_headers(c)
        assert (await c.get("/ad-group-scope-map", headers=h)).json()["entries"] == []
        # A full DN: a short name is refused (BACKLOG #2610, tests/test_ad_group_dn_only.py).
        group = "CN=Lab-Ops,OU=Groups,DC=example,DC=invalid"
        body = {"entries": [{"ad_group": group, "channel": "IB_LAB"}]}
        assert (await c.put("/ad-group-scope-map", json=body, headers=h)).status_code == 200
        got = (await c.get("/ad-group-scope-map", headers=h)).json()["entries"]
        assert got == [{"ad_group": group.lower(), "channel": "IB_LAB"}]  # lower-cased group
        assert any(
            a["action"] == "ad_group_scope_map.updated" for a in await engine.store.list_audit()
        )


# --- BACKLOG #1154 (ASVS 8.3.2): a map edit must apply immediately -----------


async def _session_for(store: MessageStore, user_id: str, token: str) -> None:
    """Give ``user_id`` one live session. Uses the store directly so the test does not depend on a
    working directory bind, which is what the login path would need for an AD account."""
    await store.create_session(
        token_hash=token, user_id=user_id, expires_at=time.time() + 3600, client="pytest"
    )


@pytest.mark.parametrize(
    ("setter", "action", "entry"),
    [
        # The two maps take DIFFERENT right-hand values -- a role id and a channel name -- and the
        # role map has a foreign key onto the roles table, so a channel here fails the constraint
        # rather than the assertion. Parametrised so each setter gets a value it will accept.
        ("set_ad_group_map", "ad_group_map.updated", (Role.OPERATOR.value)),
        ("set_ad_group_scope_map", "ad_group_scope_map.updated", "IB_A"),
    ],
)
async def test_editing_an_ad_map_revokes_directory_sessions(
    tmp_path: Path, setter: str, action: str, entry: str
) -> None:
    """Both AD map setters are authorization-value mutators, so both must revoke.

    The group maps resolve to role sets and to channel scope, which is what an authorization
    decision reads. Before BACKLOG #1154 neither setter revoked anything, so an edit did not reach a
    session already running -- it waited for that principal's next login. Every sibling mutator
    (`set_roles`, `set_channel_scope`, disable, password reset) already revoked.

    The LOCAL account is the control, and it is the half that makes this test mean something: a
    revoke-everything implementation would satisfy the AD assertion just as well, and this is what
    tells the two apart. Neither map is read for a local account, so its session must survive.
    """
    store = await MessageStore.open(tmp_path / f"{setter}.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()

        await store.create_user(
            user_id="ada", username="ada", auth_provider="ad", password_generated=False, audits=()
        )
        await store.create_user(
            user_id="len",
            username="len",
            auth_provider="local",
            password_generated=False,
            audits=(),
        )
        await _session_for(store, "ada", f"h-ada-{setter}")
        await _session_for(store, "len", f"h-len-{setter}")
        # Liveness receipt: assert the precondition rather than assuming it. If session creation
        # silently no-opped, every assertion below would pass on an empty table.
        assert await store.list_sessions("ada"), "no AD session to revoke -- test proves nothing"
        assert await store.list_sessions("len"), "no local session -- the control is not armed"

        await getattr(service, setter)([("grp-a", entry)], actor="admin")

        assert await store.list_sessions("ada") == [], (
            f"{setter} left a directory session running on the pre-edit mapping"
        )
        assert await store.list_sessions("len"), (
            f"{setter} revoked a LOCAL account's session; neither AD map is read for a local user"
        )

        rows = [a for a in await store.list_audit() if a["action"] == action]
        assert len(rows) == 1, f"expected one {action} audit row, got {len(rows)}"
        assert json.loads(rows[0]["detail"])["sessions_revoked"] == 1, (
            "the audit row must record how many sessions the edit revoked, so an operator can see "
            "the blast radius of a map change without reconstructing it"
        )
    finally:
        await store.close()


# --- BACKLOG #6887: the AD scope write is bound to the scope it was decided on ---------------

_OPS = "cn=mf-ops,dc=x"


def _ops_principal() -> AdPrincipal:
    return AdPrincipal(
        username="jdoe",
        display_name="J Doe",
        email=None,
        dn="CN=jdoe,DC=x",
        groups=frozenset({_OPS}),
        directory_object_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "jdoe")),
    )


async def _directory_service(engine: Engine) -> AuthService:
    """A directory-enabled service whose one mapped group grants Operator and channel ``IB_A``."""
    settings = AuthSettings(
        ad_enabled=True,
        kerberos_enabled=True,
        kerberos_realm="EXAMPLE.COM",
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
        login_rate_limit_enabled=False,
        require_mfa=False,
    )
    service = AuthService(engine.store, settings)
    await service.initialize()
    await engine.store.set_ad_group_role_map([(_OPS, Role.OPERATOR.value)])
    await engine.store.set_ad_group_scope_map([(_OPS, "IB_A")])
    return service


async def _unqueued_sign_in(service: AuthService, principal: AdPrincipal) -> Any:
    """The directory completion OUTSIDE the per-process queue (BACKLOG #5653's ``__wrapped__``).

    The queue orders sign-ins of one account inside one API process only. Each engine shard serves
    its own API over one shared store, so two sign-ins of one account can still interleave there;
    bypassing the queue is how a single-process test reproduces that."""
    complete = AuthService._complete_ad_login.__wrapped__  # type: ignore[attr-defined]
    return await complete(
        service, principal, None, mfa_verified=False, session_mechanism=SessionMechanism.KERBEROS
    )


async def test_two_unqueued_sign_ins_after_a_scope_change_write_and_audit_the_scope_once(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both sign-ins read the account before either writes the new scope. Sign-in A writes it,
    revokes the stale-scope sessions and mints. Before the fix, sign-in B then wrote the same scope
    over A's, judged ``changes`` against the value it had read, and audited the resync a second
    time. The write is now a compare-and-set on the scope B decided from: it misses, B reads the
    row again, finds its target already stored, and writes and audits nothing. It still revokes,
    deliberately, as the role write does on finding its roles already written, so a failed revoke
    by A cannot leave stale-scope sessions live: A's new session is ended by that revoke.

    A is whichever sign-in finishes reading first, not whichever task was created first: the two
    reads race, and a role fixed by task order deadlocks when the second task reads first."""
    service = await _directory_service(engine)
    assert (await _unqueued_sign_in(service, _ops_principal())).ok  # stores ["IB_A"]
    await engine.store.set_ad_group_scope_map([(_OPS, "IB_B")])
    b_read = asyncio.Event()
    leader: asyncio.Task[Any] | None = None
    calls = 0
    original = service._upsert_ad_user

    async def upsert(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls, leader
        result = await original(*args, **kwargs)
        calls += 1
        if leader is None:
            leader = asyncio.current_task()
            await asyncio.wait_for(b_read.wait(), timeout=60.0)  # A holds until B has read
        else:
            b_read.set()
            # B resumes once A has minted, or failed: either way A is done.
            await asyncio.wait({leader}, timeout=60.0)
        return result

    monkeypatch.setattr(service, "_upsert_ad_user", upsert)
    tasks = [asyncio.create_task(_unqueued_sign_in(service, _ops_principal())) for _ in range(2)]
    try:
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=120.0)
    finally:
        # A failing task must not leave the other one waiting past the test.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    assert calls == 2 and leader is not None, (
        "the interleave did not run -- the test proves nothing"
    )
    first = leader.result()
    second = next(task for task in tasks if task is not leader).result()
    assert first.ok and second.ok
    user = await engine.store.get_user_by_username("jdoe")
    assert user is not None and json.loads(user.channel_scope) == ["IB_B"]
    assert await service.identity_for_token(first.token, activity=False) is None, (
        "the late sign-in found its target written and did not revoke"
    )
    assert await service.identity_for_token(second.token, activity=False) is not None
    rows = await engine.store.list_audit(action="auth.ad_scope_resynced")
    assert len(rows) == 2, "the first sign-in's grant and A's resync; B's write duplicated A's"


async def test_a_grant_already_written_by_a_concurrent_sign_in_is_not_written_again(
    tmp_path: Path,
) -> None:
    """The deterministic half of the race above, on the sync alone: the snapshot is read, another
    writer stores this sign-in's target, and the late sync writes and audits nothing. It revokes,
    as the role write does on finding its roles already written, so a session the other writer's
    failed revoke left live on the old scope is ended (BACKLOG #6887)."""
    store = await MessageStore.open(tmp_path / "svc6887a.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A"), ("grp-b", "IB_B")])
        await _ad_user(store, "ada")
        stale = await service._sync_ad_channel_scope(
            await store.get_user("ada"), frozenset(), ["grp-a"]
        )
        await service._sync_ad_channel_scope(stale, frozenset(), ["grp-b"])  # the other sign-in
        await _session_for(store, "ada", "h-ada-6887-a")
        action = "auth.ad_scope_resynced"
        before = len(await store.list_audit(action=action))

        out = await service._sync_ad_channel_scope(stale, frozenset(), ["grp-b"])  # late

        assert json.loads(out.channel_scope) == ["IB_B"]
        assert await store.list_sessions("ada") == [], "a found-at-target sync kept a session"
        assert len(await store.list_audit(action=action)) == before
    finally:
        await store.close()


async def test_a_miss_decides_again_from_this_sign_ins_own_groups(tmp_path: Path) -> None:
    """On a miss the late sign-in does not take the other writer's scope: that writer may have read
    older group memberships. It reads the row again, decides from its own groups, writes its own
    grant, and revokes the sessions that carry the other writer's."""
    store = await MessageStore.open(tmp_path / "svc6887b.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map(
            [("grp-a", "IB_A"), ("grp-b", "IB_B"), ("grp-c", "IB_C")]
        )
        await _ad_user(store, "ada")
        stale = await service._sync_ad_channel_scope(
            await store.get_user("ada"), frozenset(), ["grp-a"]
        )
        await service._sync_ad_channel_scope(stale, frozenset(), ["grp-c"])  # the other writer
        await _session_for(store, "ada", "h-ada-6887-b")
        assert await store.list_sessions("ada"), "no session to revoke -- test proves nothing"

        out = await service._sync_ad_channel_scope(stale, frozenset(), ["grp-b"])

        assert json.loads(out.channel_scope) == ["IB_B"], "the late sign-in adopted another scope"
        assert out.channel_scope_source == SCOPE_SOURCE_AD
        assert await store.list_sessions("ada") == [], "a session on the other scope survived"
    finally:
        await store.close()


async def test_a_scope_write_that_misses_on_every_attempt_fails_the_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the bound the sync raises, so a write that keeps missing mints no session under a
    scope another writer chose; a miss inside the bound decides again instead. Nothing is revoked
    or audited."""
    store = await MessageStore.open(tmp_path / "svc6887c.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")
        await _session_for(store, "ada", "h-ada-6887-c")
        tries = 0

        async def always_moved(*args: Any, **kwargs: Any) -> bool:
            nonlocal tries
            tries += 1
            return False

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", always_moved)
        with pytest.raises(_AdChannelScopeContended):
            await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])

        assert tries == _AD_SCOPE_WRITE_ATTEMPTS
        assert await store.list_sessions("ada"), "a write that never happened revoked"
        assert await store.list_audit(action="auth.ad_scope_resynced") == []
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("held", "reason"), [(False, ACCOUNT_DELETED), (True, ACCOUNT_REFUSED)], ids=["gone", "sealed"]
)
@pytest.mark.parametrize("on_try", [1, _AD_SCOPE_WRITE_ATTEMPTS])
async def test_a_miss_whose_re_read_finds_no_row_refuses_the_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on_try: int, held: bool, reason: str
) -> None:
    """A miss whose settled re-read returns no user refuses the sign-in, with nothing written, on
    the first attempt and the last. A row gone is ``account_deleted``, as the caller's pre-mint
    read names it (BACKLOG #5624); a row failing its seal is ``account_refused``. It is not
    returned for the caller to judge: the caller's own re-read could find the row readable again
    and mint on a scope this sign-in neither wrote nor checked. Nor is it reported as contention."""
    store = await MessageStore.open(tmp_path / f"svc6887d{on_try}{held}.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")
        await _session_for(store, "ada", f"h-ada-6887-d{on_try}")
        tries = 0
        real_lookup = service._lookup_user_settled

        async def always_moved(*args: Any, **kwargs: Any) -> bool:
            nonlocal tries
            tries += 1
            return False

        async def gone_on_try(user_id: str) -> Any:
            if tries >= on_try:
                return SimpleNamespace(user=None, held=held)
            return await real_lookup(user_id)

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", always_moved)
        monkeypatch.setattr(service, "_lookup_user_settled", gone_on_try)

        with pytest.raises(_AdChannelScopeRefused) as refused:
            await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])

        assert refused.value.reason == reason
        assert tries == on_try  # positive control: the refusing attempt ran, and no later one
        assert (await store.get_user("ada")).channel_scope is None  # nothing written
        assert await store.list_sessions("ada"), "a refused sync revoked"
        assert await store.list_audit(action="auth.ad_scope_resynced") == []
    finally:
        await store.close()


async def test_a_miss_whose_re_read_finds_the_account_disabled_refuses_the_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The re-read decides eligibility as the role write's does: an account disabled since the
    sign-in's own gate is refused with ``disabled``, and its scope is not written."""
    store = await MessageStore.open(tmp_path / "svc6887f.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")
        await _session_for(store, "ada", "h-ada-6887-f")
        real_cas = store.set_ad_channel_scope_if_unchanged

        async def disabled_first(*args: Any, **kwargs: Any) -> bool:
            # An administrator sets a scope and disables the account between the sign-in's read
            # and its write, so the write misses and the re-read finds the account disabled.
            await store.set_user_channel_scope("ada", '["IB_X"]', source=SCOPE_SOURCE_MANUAL)
            await store.set_user_disabled("ada", disabled=True)
            return await real_cas(*args, **kwargs)

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", disabled_first)

        with pytest.raises(_AdChannelScopeRefused) as refused:
            await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])

        assert refused.value.reason == "disabled"
        got = await store.get_user("ada")
        assert got.disabled  # positive control
        assert got.channel_scope == '["IB_X"]', "the sync wrote over a refused row"
        assert await store.list_audit(action="auth.ad_scope_resynced") == []
    finally:
        await store.close()


async def test_a_last_miss_onto_this_sign_ins_own_scope_is_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last attempt misses because another writer has just stored exactly this sign-in's
    scope. The re-read is decided before the bound is checked, so the sync returns that row
    rather than failing a sign-in whose scope is already right."""
    store = await MessageStore.open(tmp_path / "svc6887e.db")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.set_ad_group_scope_map([("grp-a", "IB_A")])
        user = await _ad_user(store, "ada")
        tries = 0

        async def lands_on_last(*args: Any, **kwargs: Any) -> bool:
            nonlocal tries
            tries += 1
            if tries == _AD_SCOPE_WRITE_ATTEMPTS:  # the other writer stores this target
                await store.set_user_channel_scope("ada", '["IB_A"]', source=SCOPE_SOURCE_AD)
            return False

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", lands_on_last)

        out = await service._sync_ad_channel_scope(user, frozenset(), ["grp-a"])

        assert tries == _AD_SCOPE_WRITE_ATTEMPTS  # positive control: the last attempt ran
        assert (out.channel_scope, out.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
    finally:
        await store.close()


async def test_the_ad_scope_write_compare_and_sets_on_scope_and_source(tmp_path: Path) -> None:
    """``set_ad_channel_scope_if_unchanged`` writes only while the row holds both the expected
    scope and the expected source (``None`` matching NULL), and marks what it writes ``ad``. Each
    refusal is paired with the write that does go through."""
    s = await MessageStore.open(tmp_path / "cas6887.db")
    try:
        await s.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        cas = s.set_ad_channel_scope_if_unchanged
        assert await cas("u", '["IB_A"]', expected_scope="[]", expected_source=None) is False
        assert await cas("u", '["IB_A"]', expected_scope=None, expected_source="ad") is False
        assert await cas("u", '["IB_A"]', expected_scope=None, expected_source=None) is True
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
        # The same value under another source is not the row the decision read.
        await s.set_user_channel_scope("u", '["IB_A"]', source=SCOPE_SOURCE_MANUAL)
        assert await cas("u", '["IB_B"]', expected_scope='["IB_A"]', expected_source="ad") is False
        assert (await s.get_user("u")).channel_scope == '["IB_A"]'
        assert (
            await cas("u", '["IB_B"]', expected_scope='["IB_A"]', expected_source="manual") is True
        )
        got = await s.get_user("u")
        assert (got.channel_scope, got.channel_scope_source) == ('["IB_B"]', SCOPE_SOURCE_AD)
        assert await cas("nobody", "[]", expected_scope=None, expected_source=None) is False
    finally:
        await s.close()


# --- BACKLOG #6887: an unwritten scope is an audited refusal of the sign-in ------------------

_SCOPE_PAIR = ("https://idp.example/tenant", "S-1-scope-sync-6887")
_SCOPE_LEGS = ("kerberos", "oidc")


async def _scope_sign_in(service: AuthService, leg: str) -> LoginOutcome:
    """The completion both directory legs call; the OIDC leg presents the bound pair."""
    if leg == "kerberos":
        return await service._complete_ad_login(_ops_principal(), None, mfa_verified=True)
    return await service._complete_ad_login(
        _ops_principal(),
        None,
        mfa_verified=True,
        mech="oidc",
        session_mechanism=SessionMechanism.OIDC,
        federated_subject=_SCOPE_PAIR,
        idp_auth_time=time.time(),
    )


async def _scope_signed_in(store: MessageStore, leg: str) -> tuple[AuthService, str, str]:
    """jdoe signed in once on ``leg`` with scope ``IB_A``, bound to :data:`_SCOPE_PAIR` on the
    OIDC leg; the scope map then moves to ``IB_B``, so the next sign-in writes the scope. Returns
    the service, the account id and that first sign-in's live token."""
    service = AuthService(
        store,
        AuthSettings(
            ad_enabled=True,
            ad_server="ldaps://x",
            ad_user_search_base="DC=x",
            ad_bind_dn="CN=svc,DC=x",
            ad_bind_password="x",
        ),
    )
    await service.initialize()
    await store.set_ad_group_role_map([(_OPS, Role.OPERATOR.value)])
    await store.set_ad_group_scope_map([(_OPS, "IB_A")])
    first = await _scope_sign_in(service, "kerberos")
    user = await store.get_user_by_username("jdoe")
    assert user is not None
    if leg == "oidc":
        assert await store.set_user_federated_subject(user.id, *_SCOPE_PAIR) is not None
        first = await _scope_sign_in(service, leg)
    assert first.ok and first.token is not None
    await store.set_ad_group_scope_map([(_OPS, "IB_B")])
    return service, user.id, first.token


async def _refusal_rows(store: MessageStore, reason: str) -> list[dict[str, Any]]:
    rows = [json.loads(r["detail"] or "{}") for r in await store.list_audit()]
    return [r for r in rows if r.get("reason") == reason]


@pytest.mark.parametrize("leg", _SCOPE_LEGS)
async def test_an_account_deleted_before_the_scope_write_is_an_audited_account_deleted_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leg: str
) -> None:
    """The account is deleted between the sign-in's read and its scope write. The write misses,
    the re-read finds no row, and the sign-in is refused as ``account_deleted`` with its audit row
    (BACKLOG #5624), as the pre-mint read refused it before the compare-and-set. No session is
    minted. Before this was rendered at the call site the refusal raised out of the sign-in."""
    store = await MessageStore.open(tmp_path / f"del6887{leg}.db")
    try:
        service, user_id, _ = await _scope_signed_in(store, leg)
        real_cas = store.set_ad_channel_scope_if_unchanged

        async def deleted_first(*args: Any, **kwargs: Any) -> bool:
            await store.delete_user(user_id)
            return await real_cas(*args, **kwargs)

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", deleted_first)

        out = await _scope_sign_in(service, leg)

        assert not out.ok and out.token is None
        assert out.reason == ACCOUNT_DELETED
        assert await store.get_user(user_id) is None  # positive control: the delete ran
        assert await store.list_sessions(user_id) == [], "a refused sign-in minted a session"
        assert len(await _refusal_rows(store, ACCOUNT_DELETED)) == 1
    finally:
        await store.close()


@pytest.mark.parametrize("leg", _SCOPE_LEGS)
async def test_a_scope_write_contended_past_the_bound_is_an_audited_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leg: str
) -> None:
    """Every compare-and-set misses. The sign-in is refused as ``scope_sync_contended``, answered
    as a temporary failure like the session insert's contention, with one audit row naming it. No
    session is minted, and the first sign-in's session stands: nothing was written to revoke for."""
    store = await MessageStore.open(tmp_path / f"cont6887{leg}.db")
    try:
        service, user_id, first = await _scope_signed_in(store, leg)
        tries = 0

        async def always_moved(*args: Any, **kwargs: Any) -> bool:
            nonlocal tries
            tries += 1
            return False

        monkeypatch.setattr(store, "set_ad_channel_scope_if_unchanged", always_moved)

        out = await _scope_sign_in(service, leg)

        assert tries == _AD_SCOPE_WRITE_ATTEMPTS  # positive control: the bound was reached
        assert not out.ok and out.token is None
        assert out.reason == SCOPE_SYNC_CONTENDED
        assert out.error == _SIGN_IN_UNAVAILABLE
        rows = await _refusal_rows(store, SCOPE_SYNC_CONTENDED)
        assert len(rows) == 1 and rows[0].get("provider") == "ad"
        if leg == "oidc":
            assert rows[0].get("mech") == "oidc"
        assert len(await store.list_sessions(user_id)) == 1, "a refused sign-in minted a session"
        assert await service.identity_for_token(first) is not None, "a refusal ended a session"
    finally:
        await store.close()
