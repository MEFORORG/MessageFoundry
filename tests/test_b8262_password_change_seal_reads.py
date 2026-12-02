# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8262: the reads ``POST /me/password`` makes before the change itself.

The route asks the enrolment check and then the current-password check before it asks for the
change. Both read the caller's record. A record Vault transit could not verify there, or a Vault
transit Outage, raised out of the route as a 500, with no report and no page. They are now the
change's own answers: 423, reported, and 503 with ``Retry-After``, paged. A record that fails its
seal at the current-password check is refused and reported as a seal failure, not audited as a
wrong password, and an account the check could not read at all is audited as such. The seal
check itself is the one stand-in, so the service's own reads, reports and pages run as shipped.
Synthetic accounts only.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.auth import service as service_module
from messagefoundry.auth.passwords import hash_password
from messagefoundry.auth.service import (
    AUTHORITY_SEAL_FAILED_ACTION,
    AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
    USER_SEAL_REFUSED,
    AuthService,
    UserSealRefused,
)
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.row_seal import (
    TRANSIT_OUTAGE_SUBJECT,
    UNVERIFIABLE_SUBJECT_PREFIX,
    USER_KIND,
    TransitSealUnavailableError,
    TransitSealUnverifiableError,
)
from messagefoundry.store.store import MessageStore, user_seal_ok_async
from tests.test_api_auth import _auth, _login

_PASSWORD = "Str0ng-Synthetic-Pass!!"
_NEW_PASSWORD = "An0ther-Synthetic-Pass!!"


class _SealFault:
    """Every record seal check the service makes raises :attr:`armed` once it is set."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.armed: Exception | None = None
        real = user_seal_ok_async

        async def check(sealer: Any, record: Any) -> bool:
            if self.armed is not None:
                raise self.armed
            return await real(sealer, record)

        monkeypatch.setattr(service_module, "user_seal_ok_async", check)


@pytest.fixture
async def sealed(tmp_path: Path) -> AsyncIterator[MessageStore]:
    """A keyed store, so every account read checks the record's seal."""
    s = await MessageStore.open(
        tmp_path / "b8262.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        yield s
    finally:
        await s.close()


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "b8262-engine.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _account(store: MessageStore) -> AuthService:
    """Local account u1, named bob, holding viewer, under no MFA requirement, so the enrolment
    check answers and the route goes on to the current-password check."""
    service = AuthService(store, AuthSettings(require_mfa=False))
    await service.initialize()
    await store.create_user(
        user_id="u1",
        username="bob",
        auth_provider="local",
        email="bob@example.org",
        password_hash=hash_password(_PASSWORD),
        password_generated=False,
        audits=(),
    )
    await store.set_user_roles("u1", ["viewer"], assigned_by="test", audits=())
    return service


def _pages(store: MessageStore) -> list[str]:
    """The subject of every seal page ``store`` sends from now on."""
    seen: list[str] = []
    store.seal_pager().arm(lambda subject, _reason: seen.append(subject))
    return seen


async def _changed_rows(store: MessageStore) -> list[Any]:
    return [r for r in await store.list_audit(limit=200) if r["action"] == "auth.password_changed"]


async def _failed_reasons(store: MessageStore) -> list[str | None]:
    return [
        r["detail"]
        for r in await store.list_audit(limit=200)
        if r["action"] == "auth.password_change_failed"
    ]


def _arm_at(
    monkeypatch: pytest.MonkeyPatch,
    service: AuthService,
    fault: _SealFault,
    stage: str,
    refusal: Exception,
) -> None:
    """Arm ``refusal`` once the route reaches ``stage``: ``enrolment``, the first read the route
    makes after its gate, or ``current_password``, once the enrolment check has answered."""
    if stage == "enrolment":
        real_allow = service.allow_reauth_attempt

        def allow(user_id: str) -> bool:
            fault.armed = refusal
            return real_allow(user_id)

        monkeypatch.setattr(service, "allow_reauth_attempt", allow)
        return
    real_enrol = service.must_enrol_before_rotating

    async def enrol(identity: Any) -> bool:
        answer = await real_enrol(identity)
        fault.armed = refusal
        return answer

    monkeypatch.setattr(service, "must_enrol_before_rotating", enrol)


async def _post_change(engine: Engine, service: AuthService) -> httpx.Response:
    transport = httpx.ASGITransport(app=create_app(engine, auth=service), client=("127.0.0.1", 123))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        login = await _login(c, "bob", _PASSWORD)
        assert login.status_code == 200, login.text
        return await c.post(
            "/me/password",
            headers=_auth(login.json()["token"]),
            json={"current_password": _PASSWORD, "new_password": _NEW_PASSWORD},
        )


@pytest.mark.parametrize("stage", ["enrolment", "current_password"])
async def test_an_unverifiable_record_before_the_change_is_a_reported_423(
    engine: Engine, sealed: MessageStore, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    service = await _account(sealed)
    fault = _SealFault(monkeypatch)
    pages = _pages(sealed)
    _arm_at(monkeypatch, service, fault, stage, TransitSealUnverifiableError(USER_KIND, 1, 2))
    r = await _post_change(engine, service)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == USER_SEAL_REFUSED
    assert [p for p in pages if p.startswith(UNVERIFIABLE_SUBJECT_PREFIX)], pages
    assert len(await sealed.list_audit(action=AUTHORITY_SEAL_UNVERIFIABLE_ACTION)) == 1
    assert await _changed_rows(sealed) == []
    assert await _failed_reasons(sealed) == []  # not audited as a wrong password
    fault.armed = None
    assert (await service.login("bob", _PASSWORD)).ok


@pytest.mark.parametrize("stage", ["enrolment", "current_password"])
async def test_an_outage_before_the_change_is_a_paged_503(
    engine: Engine, sealed: MessageStore, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    service = await _account(sealed)
    fault = _SealFault(monkeypatch)
    pages = _pages(sealed)
    _arm_at(monkeypatch, service, fault, stage, TransitSealUnavailableError())
    r = await _post_change(engine, service)
    assert r.status_code == 503, r.text
    assert "Retry-After" in r.headers
    assert TRANSIT_OUTAGE_SUBJECT in pages
    assert await _changed_rows(sealed) == []
    assert await _failed_reasons(sealed) == []
    fault.armed = None
    assert (await service.login("bob", _PASSWORD)).ok


async def test_a_record_failing_its_seal_at_the_check_is_not_a_wrong_password(
    sealed: MessageStore, tmp_path: Path
) -> None:
    service = await _account(sealed)
    out = await service.login("bob", _PASSWORD)
    assert out.ok and out.identity is not None and out.token is not None
    # Bend a sealed field behind the store's back, so the record fails its seal on every read.
    conn = sqlite3.connect(tmp_path / "b8262.db")
    try:
        conn.execute("UPDATE users SET display_name=? WHERE id=?", ("bent", "u1"))
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(UserSealRefused):
        await service.verify_current_password(out.identity, _PASSWORD, token=out.token)
    assert await _failed_reasons(sealed) == []
    assert len(await sealed.list_audit(action=AUTHORITY_SEAL_FAILED_ACTION)) == 1


async def test_an_account_the_check_cannot_read_is_not_audited_as_a_wrong_password(
    sealed: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record passes the check's first read and is gone by the re-proof's own read."""
    service = await _account(sealed)
    out = await service.login("bob", _PASSWORD)
    assert out.ok and out.identity is not None and out.token is not None
    real_load = service._load_user

    async def gone(user_id: str) -> Any:
        await sealed.delete_user(user_id)
        return await real_load(user_id)

    monkeypatch.setattr(service, "_load_user", gone)
    await service.verify_current_password(out.identity, _PASSWORD, token=out.token)
    assert await _failed_reasons(sealed) == ['{"reason": "account_unavailable"}']


async def test_an_outage_at_the_change_s_passkey_read_is_paged(
    sealed: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The change's early way-past check reads the passkeys, which may re-read the record. An
    Outage there refuses the change and is paged, as the store write's own Outage is."""
    store = sealed
    service = AuthService(store, AuthSettings(require_mfa=True))
    await service.initialize()
    await store.create_user(
        user_id="u1",
        username="bob",
        auth_provider="local",
        email="bob@example.org",
        password_hash=hash_password(_PASSWORD),
        password_generated=False,
        audits=(),
    )
    await store.set_user_roles("u1", ["viewer"], assigned_by="test", audits=())
    out = await service.login("bob", _PASSWORD)
    assert out.ok and out.identity is not None
    pages = _pages(store)

    async def outage(_user: Any) -> bool:
        raise TransitSealUnavailableError()

    monkeypatch.setattr(service, "_holds_gate_passkey", outage)
    with pytest.raises(TransitSealUnavailableError):
        await service.change_password(out.identity, _NEW_PASSWORD)
    assert pages == [TRANSIT_OUTAGE_SUBJECT]
    assert await _changed_rows(store) == []
