# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The stamp-to-rotation window (ADR 0217; decided by the Manager under the Owner's standing
instruction of 2026-10-22, widening "Revoke both"). Synthetic data only.

Once a ceremony's session stamp lands, a refusal :func:`_rotation_store_errors` names, raised
before the rotation begins, revokes the stamped hash and answers ``session_lost`` with an
``auth.session_rotation_failed`` row, as a refused rotation does. One test per site the decision
names. Each injects the refusal at that one call: a Transit Outage
(``TransitSealUnavailableError``) where the call is sealed, and a store refusal (``OSError``, a
connection lost at the socket) at the audit row. The control is a refusal before any stamp landed,
which propagates as before.

Decision d20261109T200352805-599b24 (item 1) widens it: once armed, ANY exception revokes the
stamped hash, shielded from a cancel. The success audit row's ``CipherError`` is answered too; every
other exception (Forged, Unverifiable, any other ``CipherError``, a cancel, a defect) is re-raised.

Decision d20261110T004920629-fb8ff6 (Q4) arms the window before the first stamp's write, so the
control above no longer holds: the first stamp's own refusal revokes too.

BACKLOG #5782 moved ``verify_mfa``'s counter clear and ``auth.mfa_verified`` row out of the window
to after the rotation. A refusal there keeps the window's fail-closed answer, on the ROTATED
session: it is revoked, and the row says ``after_rotation``.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import pytest
from _extras_probe import OPTIONAL_EXTRAS, extra_is_installed
from _totp_clock import pin_totp_clock
from cryptography.hazmat.primitives.asymmetric import rsa

from messagefoundry.auth import service as auth_service
from messagefoundry.auth import totp
from messagefoundry.auth.service import STEP_UP_ACTION_SESSION_TERMINATE, AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.crypto import CipherError
from messagefoundry.store.row_seal import (
    RowSealError,
    RowSealUnverifiableError,
    TransitSealUnavailableError,
)
from messagefoundry.store.store import MessageStore
from tests._admin_account import ADMIN_USERNAME, login_admin
from tests.test_oidc_step_up import _begin, _oidc_session, _return_from_idp
from tests.test_session_token_at_elevation_sites import (
    _assert_passkey,
    _enroll_passkey,
    _enroll_totp,
)

requires_webauthn = pytest.mark.skipif(
    not extra_is_installed(OPTIONAL_EXTRAS["webauthn"]),
    reason="the [webauthn] extra is not installed",
)


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(autouse=True)
def _no_failure_pad(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_sleep(deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", _no_sleep)


def _window_armed() -> bool:
    """Whether a stamp window is armed and the rotation has not begun, read at a fault site."""
    window = auth_service._STAMP_WINDOW.get()
    return window is not None and window.stamped is not None and not window.closed


def _raising(exc: Exception) -> Any:
    async def refused(*_args: object, **_kwargs: object) -> Any:
        raise exc

    return refused


async def _service() -> tuple[MessageStore, AuthService]:
    store = await MessageStore.open(":memory:")
    return store, AuthService(
        store,
        AuthSettings(mfa_verify_min_elapsed_seconds=0, mfa_recovery_code_count=1),
    )


async def _assert_lost(
    store: MessageStore, service: AuthService, token: str, *, ceremony: str, reason: str
) -> None:
    """The stamped hash is revoked and the refusal is recorded as a refused rotation."""
    session = await store.get_session(hash_token(token))
    assert session is not None and session.revoked_at is not None
    rows = await store.list_audit(action="auth.session_rotation_failed")
    assert [json.loads(str(r["detail"])) for r in rows] == [
        {"ceremony": ceremony, "reason": reason, "revokes_landed": True}
    ]
    rotated = await store.list_audit(action="auth.session_rotated")
    assert all(json.loads(str(r["detail"]))["ceremony"] != ceremony for r in rotated)
    assert await service.identity_for_token(token) is None


async def _pre_mfa(service: AuthService, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str, float]:
    """An enrolled admin's pre-MFA session: ``(token, secret, the TOTP time to verify at)``."""
    identity, enrolling, password = await login_admin(service)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    secret, _ = await _enroll_totp(service, identity, enrolling, now=t0)
    out = await service.login(ADMIN_USERNAME, password)
    assert out.ok and out.token is not None
    t1 = t0 + totp.DEFAULT_PERIOD
    pin_totp_clock(monkeypatch, t1)
    return out.token, secret, t1


def _capture_rotations(monkeypatch: pytest.MonkeyPatch, service: AuthService) -> list[str]:
    """The tokens ``_elevated`` hands back, so a test can find the ROTATED session."""
    rotated: list[str] = []
    elevated = service._elevated

    async def capturing(*args: Any, **kwargs: Any) -> Any:
        elevation = await elevated(*args, **kwargs)
        if elevation.token is not None:
            rotated.append(elevation.token)
        return elevation

    monkeypatch.setattr(service, "_elevated", capturing)
    return rotated


async def _rotated_revoked(
    store: MessageStore, service: AuthService, token: str, rotated: list[str]
) -> None:
    """BACKLOG #5782: the session rotated, then a success write after it failed, so the ROTATED
    session is revoked, the old hash is gone with the re-key, and no success row is on record."""
    assert len(rotated) == 1
    assert await store.get_session(hash_token(token)) is None
    session = await store.get_session(hash_token(rotated[0]))
    assert session is not None and session.revoked_at is not None
    assert await service.identity_for_token(rotated[0]) is None
    assert await service.identity_for_token(token) is None
    assert await store.list_audit(action="auth.mfa_verified") == []


async def _assert_lost_after_rotation(
    store: MessageStore, service: AuthService, token: str, rotated: list[str], *, reason: str
) -> None:
    await _rotated_revoked(store, service, token, rotated)
    rows = await store.list_audit(action="auth.session_rotation_failed")
    assert [json.loads(str(r["detail"])) for r in rows] == [
        {
            "ceremony": "mfa_verify",
            "reason": reason,
            "revokes_landed": True,
            "after_rotation": True,
        }
    ]


async def _rotated_revoked_unanswered(
    store: MessageStore, service: AuthService, token: str, rotated: list[str]
) -> None:
    await _rotated_revoked(store, service, token, rotated)
    assert await store.list_audit(action="auth.session_rotation_failed") == []


async def test_verify_mfa_after_its_stamp_answers_session_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second stamp is the window's last store call before the rotation."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        monkeypatch.setattr(store, "mark_session_reauthed", _raising(TransitSealUnavailableError()))
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost(
            store, service, token, ceremony="mfa_verify", reason="transit_unavailable"
        )
        assert await store.list_audit(action="auth.mfa_verified") == []
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("site", "exc", "reason"),
    [
        ("record_login_success", TransitSealUnavailableError(), "transit_unavailable"),
        ("record_audit", OSError("synthetic socket loss"), "store_error"),
    ],
    ids=["record_login_success", "audit_after_the_rotation"],
)
async def test_verify_mfa_success_writes_after_its_rotation_answer_session_lost(
    monkeypatch: pytest.MonkeyPatch, site: str, exc: Exception, reason: str
) -> None:
    """BACKLOG #5782: a refused success write after the rotation revokes the ROTATED session."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        if site == "record_audit":
            record_audit = store.record_audit

            async def refused(action: str, **kwargs: Any) -> Any:
                if action == "auth.mfa_verified":
                    raise exc
                return await record_audit(action, **kwargs)

            monkeypatch.setattr(store, "record_audit", refused)
        else:
            monkeypatch.setattr(store, site, _raising(exc))
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost_after_rotation(store, service, token, rotated, reason=reason)
    finally:
        await store.close()


@pytest.mark.parametrize(
    "commit_landed", [True, False], ids=["commit_landed", "commit_never_landed"]
)
async def test_the_first_stamps_own_refusal_revokes_the_hash(
    monkeypatch: pytest.MonkeyPatch, commit_landed: bool
) -> None:
    """Decision d20261110T004920629-fb8ff6, Q4: the window is armed before the first stamp's
    write, so a write that raised, whether or not its commit landed first, revokes the hash and
    answers session_lost. Revoking where it never landed is the accepted availability cost."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        stamp = store.mark_session_mfa_verified

        async def ambiguous(*args: Any, **kwargs: Any) -> Any:
            if commit_landed:
                await stamp(*args, **kwargs)
            raise OSError("synthetic: the connection dropped before the commit's ack")

        monkeypatch.setattr(store, "mark_session_mfa_verified", ambiguous)
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost(store, service, token, ceremony="mfa_verify", reason="store_error")
    finally:
        await store.close()


@requires_webauthn
async def test_the_passkey_assertion_after_its_stamp_answers_session_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, service = await _service()
    try:
        identity, enrolling, password = await login_admin(service)
        _, enrolled = await _enroll_totp(service, identity, enrolling)
        soft, _ = await _enroll_passkey(service, identity, enrolled)
        out = await service.login(ADMIN_USERNAME, password)
        assert out.ok and out.token is not None
        monkeypatch.setattr(store, "record_login_success", _raising(TransitSealUnavailableError()))
        ok, after = await _assert_passkey(service, out.token, soft)
        assert not ok and after == out.token  # no rotated token came back
        await _assert_lost(
            store,
            service,
            out.token,
            ceremony="webauthn_assert",
            reason="transit_unavailable",
        )
    finally:
        await store.close()


async def test_reauth_after_its_stamp_answers_session_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The factor-binding check runs between the stamp and the rotation."""
    store, service = await _service()
    try:
        identity, token, password = await login_admin(service)
        monkeypatch.setattr(
            service, "_factor_binding_is_blocked", _raising(TransitSealUnavailableError())
        )
        lost = await service.reauth(
            identity, password, token=token, purpose=STEP_UP_ACTION_SESSION_TERMINATE
        )
        assert lost.session_lost and lost.token is None
        await _assert_lost(store, service, token, ceremony="reauth", reason="transit_unavailable")
        rows = await store.list_audit(action="auth.reauth")
        assert json.loads(str(rows[-1]["detail"]))["session_lost"] is True
    finally:
        await store.close()


async def test_the_federated_callback_after_its_stamp_answers_session_lost(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_auth_oidc_service import _service as _oidc_service

    store = await MessageStore.open(":memory:")
    try:
        service = await _oidc_service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, purpose=STEP_UP_ACTION_SESSION_TERMINATE)
        monkeypatch.setattr(
            service, "_factor_binding_is_blocked_hash", _raising(TransitSealUnavailableError())
        )
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=time.time())
        assert out.elevation.session_lost and out.elevation.token is None
        await _assert_lost(
            store, service, token, ceremony="reauth_oidc", reason="transit_unavailable"
        )
    finally:
        await store.close()


# --- decision d20261109T200352805-599b24, item 3: the lost step-up's auth.reauth row ---------------


def _refuse_audit(monkeypatch: pytest.MonkeyPatch, store: MessageStore, action: str) -> list[str]:
    """Refuse ``action``'s audit write; the returned list grows by one per refused write, so a
    test asserting the row is absent can first show the write was attempted."""
    record_audit = store.record_audit
    refusals: list[str] = []

    async def refused(name: str, **kwargs: Any) -> Any:
        if name == action:
            refusals.append(name)
            raise CipherError("synthetic audit MAC outage")
        return await record_audit(name, **kwargs)

    monkeypatch.setattr(store, "record_audit", refused)
    return refusals


@pytest.mark.parametrize("audit_up", [True, False], ids=["audit_up", "audit_refused"])
async def test_a_lost_reauth_writes_its_row_softly_with_no_grant_verdict(
    monkeypatch: pytest.MonkeyPatch, audit_up: bool
) -> None:
    store, service = await _service()
    try:
        identity, token, password = await login_admin(service)
        monkeypatch.setattr(
            service, "_factor_binding_is_blocked", _raising(TransitSealUnavailableError())
        )
        refusals: list[str] = []
        if not audit_up:
            refusals = _refuse_audit(monkeypatch, store, "auth.reauth")
        lost = await service.reauth(
            identity, password, token=token, purpose=STEP_UP_ACTION_SESSION_TERMINATE
        )
        assert lost.session_lost and lost.token is None
        rows = [json.loads(str(r["detail"])) for r in await store.list_audit(action="auth.reauth")]
        if audit_up:
            assert rows[-1]["session_lost"] is True and rows[-1]["grant_refused"] is None
        else:
            assert len(refusals) >= 1  # the soft write was attempted and refused
            assert await store.list_audit(action="auth.reauth") == []
    finally:
        await store.close()


@pytest.mark.parametrize("audit_up", [True, False], ids=["audit_up", "audit_refused"])
async def test_a_lost_federated_step_up_writes_its_row_softly_with_no_grant_verdict(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, audit_up: bool
) -> None:
    from tests.test_auth_oidc_service import _service as _oidc_service

    store = await MessageStore.open(":memory:")
    try:
        service = await _oidc_service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, purpose=STEP_UP_ACTION_SESSION_TERMINATE)
        monkeypatch.setattr(
            service, "_factor_binding_is_blocked_hash", _raising(TransitSealUnavailableError())
        )
        refusals: list[str] = []
        if not audit_up:
            refusals = _refuse_audit(monkeypatch, store, "auth.reauth")
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=time.time())
        assert out.elevation.session_lost and out.elevation.token is None
        rows = [json.loads(str(r["detail"])) for r in await store.list_audit(action="auth.reauth")]
        if audit_up:
            assert rows[-1]["session_lost"] is True and rows[-1]["grant_refused"] is None
        else:
            assert len(refusals) >= 1  # the soft write was attempted and refused
            assert await store.list_audit(action="auth.reauth") == []
    finally:
        await store.close()


# --- decision d20261109T200352805-599b24, item 1: any exception revokes once armed -----------------


async def _revoked_unanswered(store: MessageStore, service: AuthService, token: str) -> None:
    """The stamped hash is revoked, and no refused-rotation row answers for it."""
    session = await store.get_session(hash_token(token))
    assert session is not None and session.revoked_at is not None
    assert await service.identity_for_token(token) is None
    assert await store.list_audit(action="auth.session_rotation_failed") == []


@pytest.mark.parametrize(
    "exc",
    [
        RowSealUnverifiableError("session", ""),
        CipherError("synthetic: not the audit row"),
        KeyError("synthetic code defect"),
        asyncio.CancelledError(),
    ],
    ids=["unverifiable", "cipher_error_elsewhere", "code_defect", "cancelled"],
)
async def test_any_other_exception_after_the_stamp_revokes_then_reraises(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    """The second stamp raises after the first armed the window, before the rotation. The window
    revokes the stamped OLD hash, re-raises, and writes no refused-rotation row. ``_sealed_stamp``
    answers a Forged row at a stamp itself, but not an Unverifiable one, so the window takes it."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)

        async def raising(*_args: object, **_kwargs: object) -> None:
            raise exc

        monkeypatch.setattr(store, "mark_session_reauthed", raising)
        with pytest.raises(type(exc)):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        monkeypatch.undo()
        await _revoked_unanswered(store, service, token)
    finally:
        await store.close()


async def test_a_real_cancel_after_the_stamp_still_lands_the_revoke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The task is cancelled while its second stamp waits, before the rotation; the revoke of the
    stamped OLD hash is shielded."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        entered = asyncio.Event()

        async def hang(*_args: object, **_kwargs: object) -> None:
            entered.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(store, "mark_session_reauthed", hang)
        task = asyncio.ensure_future(service.verify_mfa(token, totp.totp(secret, now=t1)))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        monkeypatch.undo()
        await _revoked_unanswered(store, service, token)
    finally:
        await store.close()


@pytest.mark.parametrize(
    "exc",
    [
        RowSealError("session", ""),
        RowSealUnverifiableError("session", ""),
        CipherError("synthetic: not the audit row"),
        KeyError("synthetic code defect"),
        asyncio.CancelledError(),
    ],
    ids=["forged_not_the_account", "unverifiable_not_the_account", "cipher_error_elsewhere"]
    + ["code_defect", "cancelled"],
)
async def test_any_other_exception_after_the_rotation_revokes_then_reraises(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    """BACKLOG #5782: the counter clear runs after the rotation, and any exception there revokes
    the ROTATED session before it propagates, as the window does before the rotation."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)

        async def raising(*_args: object, **_kwargs: object) -> None:
            raise exc

        monkeypatch.setattr(store, "record_login_success", raising)
        with pytest.raises(type(exc)):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        monkeypatch.undo()
        await _rotated_revoked_unanswered(store, service, token, rotated)
    finally:
        await store.close()


@pytest.mark.parametrize(
    "exc",
    [
        RowSealError("session", ""),
        RowSealUnverifiableError("session", ""),
        KeyError("synthetic code defect"),
    ],
    ids=["forged", "unverifiable", "code_defect"],
)
async def test_an_exception_at_the_lapse_check_still_revokes_the_stamped_hash(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    """The lapse check runs before the rotation, so an exception there that the rotation's own
    handlers do not take is still the window's: it revokes the stamped hash, then re-raises. An
    Unverifiable answer there is revoked by the rotation step itself and recorded softly as
    ``transit_unverifiable`` (decision d20261110T063908944-857965, item 2)."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)

        async def raising(*_args: object, **_kwargs: object) -> bool:
            raise exc

        monkeypatch.setattr(service, "_rotation_lapsed", raising)
        with pytest.raises(type(exc)):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        monkeypatch.undo()
        if isinstance(exc, RowSealUnverifiableError):
            await _assert_lost(
                store, service, token, ceremony="mfa_verify", reason="transit_unverifiable"
            )
        else:
            await _revoked_unanswered(store, service, token)
    finally:
        await store.close()


async def test_a_real_cancel_after_the_rotation_still_lands_the_revoke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The task is cancelled while its counter clear waits after the rotation (BACKLOG #5782); the
    revoke of the rotated session is shielded."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        entered = asyncio.Event()

        async def hang(*_args: object, **_kwargs: object) -> None:
            entered.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(store, "record_login_success", hang)
        task = asyncio.ensure_future(service.verify_mfa(token, totp.totp(secret, now=t1)))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        monkeypatch.undo()
        await _rotated_revoked_unanswered(store, service, token, rotated)
    finally:
        await store.close()


#: Where a fault is injected, and whether the stamp window is armed there: the second stamp is
#: inside the window, and the counter clear runs after the rotation (BACKLOG #5782).
_WINDOW_SITES = pytest.mark.parametrize(
    ("site", "in_window"),
    [("mark_session_reauthed", True), ("record_login_success", False)],
    ids=["second_stamp", "after_the_rotation"],
)


@_WINDOW_SITES
@pytest.mark.parametrize(
    "exc_type",
    [asyncio.CancelledError, TransitSealUnavailableError],
    ids=["cancelled", "answered_outage"],
)
async def test_a_failed_window_revoke_never_replaces_the_windows_own_exception(
    monkeypatch: pytest.MonkeyPatch, exc_type: type[BaseException], site: str, in_window: bool
) -> None:
    """At the second stamp, inside the window, before the rotation, the window's revoke of the
    stamped OLD hash fails with an error ``_revoke_unrotated`` does not take: a closed aiosqlite
    connection's ``ValueError``. A cancel is still re-raised as a cancel. An answered Outage still
    answers ``session_lost``, and its row says the revoke did not land. Neither turns into that
    error. The counter clear after the rotation is held to the same, for its revoke of the rotated
    session, which it tries twice."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        armed: list[bool] = []
        attempts: list[object] = []

        async def raising(*_args: object, **_kwargs: object) -> None:
            armed.append(_window_armed())
            raise exc_type()

        async def closed(token_hash: object, *_args: object, **_kwargs: object) -> None:
            attempts.append(token_hash)
            raise ValueError("synthetic: no active connection")

        monkeypatch.setattr(store, site, raising)
        monkeypatch.setattr(store, "revoke_session", closed)
        if exc_type is asyncio.CancelledError:
            with pytest.raises(asyncio.CancelledError):
                await service.verify_mfa(token, totp.totp(secret, now=t1))
            expected_rows: list[dict[str, object]] = []
        else:
            elevation = await service.verify_mfa(token, totp.totp(secret, now=t1))
            assert elevation.session_lost
            expected_rows = [
                {"ceremony": "mfa_verify", "reason": "transit_unavailable", "revokes_landed": False}
                | ({} if in_window else {"after_rotation": True})
            ]
        assert armed == [in_window]
        assert len(rotated) == (0 if in_window else 1)
        revoked = token if in_window else rotated[0]
        assert attempts == [hash_token(revoked)] * (1 if in_window else 2)
        rows = await store.list_audit(action="auth.session_rotation_failed")
        assert [json.loads(str(r["detail"])) for r in rows] == expected_rows
    finally:
        await store.close()


async def test_verify_mfa_answers_a_refused_success_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The audit set's CipherError at ``auth.mfa_verified`` (on vault_transit, the audit MAC under
    a Transit Outage) answers session_lost. The row is written after the rotation (BACKLOG
    #5782), so it is the ROTATED session that is revoked."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        record_audit = store.record_audit

        async def refused(action: str, **kwargs: Any) -> Any:
            if action == "auth.mfa_verified":
                raise CipherError("synthetic audit MAC outage")
            return await record_audit(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", refused)
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost_after_rotation(store, service, token, rotated, reason="audit_refused")
    finally:
        await store.close()


@requires_webauthn
async def test_the_passkey_assertion_answers_a_refused_success_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, service = await _service()
    try:
        identity, enrolling, password = await login_admin(service)
        _, enrolled = await _enroll_totp(service, identity, enrolling)
        soft, _ = await _enroll_passkey(service, identity, enrolled)
        out = await service.login(ADMIN_USERNAME, password)
        assert out.ok and out.token is not None
        record_audit = store.record_audit

        async def refused(action: str, **kwargs: Any) -> Any:
            if action == "auth.webauthn_verified":
                raise CipherError("synthetic audit MAC outage")
            return await record_audit(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", refused)
        ok, after = await _assert_passkey(service, out.token, soft)
        assert not ok and after == out.token
        await _assert_lost(
            store, service, out.token, ceremony="webauthn_assert", reason="audit_refused"
        )
    finally:
        await store.close()


# --- decision d20261110T004916856-814db8, Q1: a step-up lost at the rotation writes softly --------


@pytest.mark.parametrize("site", ["rotate_session", "lapse_check"])
async def test_a_reauth_lost_at_the_rotation_writes_its_row_softly(
    monkeypatch: pytest.MonkeyPatch, site: str
) -> None:
    """A Transit Outage at the re-key, or at the lapse check, answers session_lost from
    ``_elevated_hash`` with the window closed; the ``auth.reauth`` row, refused by the same
    Outage's audit MAC, is then written softly rather than turning the answer into an error."""
    store, service = await _service()
    try:
        identity, token, password = await login_admin(service)
        if site == "rotate_session":
            monkeypatch.setattr(store, "rotate_session", _raising(TransitSealUnavailableError()))
        else:
            monkeypatch.setattr(
                service, "_rotation_lapsed", _raising(TransitSealUnavailableError())
            )
        _refuse_audit(monkeypatch, store, "auth.reauth")
        lost = await service.reauth(identity, password, token=token)
        assert lost.session_lost and lost.token is None
        assert await store.list_audit(action="auth.reauth") == []
    finally:
        await store.close()


async def test_a_federated_step_up_lost_at_the_rotation_writes_its_row_softly(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_auth_oidc_service import _service as _oidc_service

    store = await MessageStore.open(":memory:")
    try:
        service = await _oidc_service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, purpose=None)
        monkeypatch.setattr(store, "rotate_session", _raising(TransitSealUnavailableError()))
        _refuse_audit(monkeypatch, store, "auth.reauth")
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=time.time())
        assert out.elevation.session_lost and out.elevation.token is None
        assert await store.list_audit(action="auth.reauth") == []
    finally:
        await store.close()


async def test_a_reproof_budget_exhaustion_row_stays_hard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The flag is the rotation's, not ``Elevation.session_lost``: a failed re-proof that spends
    the session's budget also answers session_lost, and its ``auth.reauth`` row stays hard."""
    store, service = await _service()
    try:
        identity, token, _password = await login_admin(service)
        threshold = service.policy.lockout_threshold
        for _ in range(threshold - 1):
            out = await service.reauth(identity, "synthetic-wrong-password", token=token)
            assert not out.ok and not out.session_lost
        _refuse_audit(monkeypatch, store, "auth.reauth")
        with pytest.raises(CipherError):
            await service.reauth(identity, "synthetic-wrong-password", token=token)
    finally:
        await store.close()


# --- decision d20261110T004916856-814db8, Q3: an Unverifiable answer at the rotation revokes -----


@pytest.mark.parametrize("audit_up", [True, False], ids=["audit_up", "audit_refused"])
@pytest.mark.parametrize("site", ["load", "rekey"])
async def test_an_unverifiable_answer_at_the_rotation_revokes_the_stamped_hash(
    monkeypatch: pytest.MonkeyPatch, site: str, audit_up: bool
) -> None:
    """``TransitSealUnverifiableError`` at the rotation's load, or ``RowSealUnverifiableError`` at
    its re-key, arrives after the window has closed; the rotation itself revokes the stamped old
    hash, writes ``auth.session_rotation_failed`` softly (decision d20261110T042322305-2ffc60),
    then re-raises the Unverifiable answer, even when that row is refused."""
    from messagefoundry.store.row_seal import TransitSealUnverifiableError

    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        refusals: list[str] = []
        if not audit_up:
            refusals = _refuse_audit(monkeypatch, store, "auth.session_rotation_failed")
        exc: Exception
        if site == "rekey":
            exc = RowSealUnverifiableError("session", "")
            monkeypatch.setattr(store, "rotate_session", _raising(exc))
        else:
            exc = TransitSealUnverifiableError("session", 2, 3)
            rotating: list[bool] = []
            load_session = service._load_session

            async def lapsed(*_args: object, **_kwargs: object) -> bool:
                rotating.append(True)
                return False

            async def load(token_hash: str) -> Any:
                if rotating:
                    raise exc
                return await load_session(token_hash)

            monkeypatch.setattr(service, "_rotation_lapsed", lapsed)
            monkeypatch.setattr(service, "_load_session", load)
        with pytest.raises(type(exc)):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        monkeypatch.undo()
        if audit_up:
            await _assert_lost(
                store, service, token, ceremony="mfa_verify", reason="transit_unverifiable"
            )
        else:
            assert refusals == ["auth.session_rotation_failed"]
            await _revoked_unanswered(store, service, token)
    finally:
        await store.close()


# --- decision d20261110T042322305-2ffc60: the two enrolment ceremonies arm the window too -------


async def _enrolling(
    service: AuthService, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, str, str, float]:
    """An admin's enrolling session with a TOTP enrolment begun: ``(identity, token, secret, the
    TOTP time to confirm at)``."""
    identity, token, _password = await login_admin(service)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    enroll = await service.begin_mfa_enrollment(identity)
    return identity, token, enroll.secret, t0


def _lapse_check_unverifiable(monkeypatch: pytest.MonkeyPatch, service: AuthService) -> Exception:
    from messagefoundry.store.row_seal import TransitSealUnverifiableError

    exc = TransitSealUnverifiableError("session", 2, 3)
    monkeypatch.setattr(service, "_rotation_lapsed", _raising(exc))
    return exc


def _ambiguous_stamp(monkeypatch: pytest.MonkeyPatch, store: MessageStore) -> None:
    """The stamp's write lands, then its connection drops before the commit's ack."""
    stamp = store.mark_session_mfa_verified

    async def ambiguous(*args: Any, **kwargs: Any) -> Any:
        await stamp(*args, **kwargs)
        raise OSError("synthetic: the connection dropped before the commit's ack")

    monkeypatch.setattr(store, "mark_session_mfa_verified", ambiguous)


async def test_an_unverifiable_lapse_check_at_enrolment_revokes_the_stamped_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An Unverifiable answer at the lapse check of a TOTP enrolment's confirm revokes the
    MFA-stamped hash, records it as ``transit_unverifiable`` and re-raises; MFA stays off."""
    store, service = await _service()
    try:
        identity, token, secret, t0 = await _enrolling(service, monkeypatch)
        exc = _lapse_check_unverifiable(monkeypatch, service)
        with pytest.raises(type(exc)):
            await service.confirm_mfa_enrollment(identity, totp.totp(secret, now=t0), token=token)
        monkeypatch.undo()
        await _assert_lost(
            store, service, token, ceremony="mfa_enroll_confirm", reason="transit_unverifiable"
        )
        assert await store.list_audit(action="auth.mfa_enrolled") == []
    finally:
        await store.close()


async def test_a_refused_stamp_at_enrolment_answers_session_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A store refusal of the enrolment's stamp, after its write landed, revokes the stamped hash
    and answers session_lost with the refused-rotation row; MFA stays off."""
    store, service = await _service()
    try:
        identity, token, secret, t0 = await _enrolling(service, monkeypatch)
        _ambiguous_stamp(monkeypatch, store)
        lost = await service.confirm_mfa_enrollment(
            identity, totp.totp(secret, now=t0), token=token
        )
        assert lost.session_lost and lost.token is None and not lost.recovery_codes
        monkeypatch.undo()
        await _assert_lost(
            store, service, token, ceremony="mfa_enroll_confirm", reason="store_error"
        )
        assert await store.list_audit(action="auth.mfa_enrolled") == []
    finally:
        await store.close()


async def _register(service: AuthService, identity: Any, token: str) -> Any:
    """A passkey registration ceremony's answer, which may raise."""
    from webauthn.helpers import base64url_to_bytes

    from tests._soft_webauthn import SoftAuthenticator
    from tests.test_session_token_at_elevation_sites import ORIGIN, RP

    soft = SoftAuthenticator(rp_id=RP, origin=ORIGIN)
    options = await service.begin_webauthn_registration(
        identity, token=token, rp_id=RP, rp_name="MessageFoundry"
    )
    challenge = base64url_to_bytes(json.loads(options)["challenge"])
    return await service.finish_webauthn_registration(
        identity,
        soft.create_response(challenge, transports=["usb"]),
        label="test key",
        token=token,
        rp_id=RP,
        origin=ORIGIN,
    )


@requires_webauthn
@pytest.mark.parametrize("fault", ["lapse_unverifiable", "ambiguous_stamp"])
async def test_a_passkey_registration_revokes_its_stamped_hash(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """A passkey registration arms the window as a TOTP enrolment does: an Unverifiable lapse
    check revokes, is recorded and re-raises, and a refused stamp answers session_lost with the
    row."""
    store, service = await _service()
    try:
        identity, enrolling, _password = await login_admin(service)
        _, token = await _enroll_totp(service, identity, enrolling)
        if fault == "lapse_unverifiable":
            exc = _lapse_check_unverifiable(monkeypatch, service)
            with pytest.raises(type(exc)):
                await _register(service, identity, token)
            monkeypatch.undo()
            await _assert_lost(
                store, service, token, ceremony="webauthn_enroll", reason="transit_unverifiable"
            )
        else:
            _ambiguous_stamp(monkeypatch, store)
            lost = await _register(service, identity, token)
            assert lost.session_lost and lost.token is None
            monkeypatch.undo()
            await _assert_lost(
                store, service, token, ceremony="webauthn_enroll", reason="store_error"
            )
    finally:
        await store.close()


@requires_webauthn
async def test_a_lost_registration_writes_its_enrolled_row_softly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decision d20261110T063908944-857965, item 1, as Q1 for ``auth.reauth``: a registration
    whose window answered session_lost writes ``auth.webauthn_enrolled`` softly, so a refused row
    (the audit MAC's CipherError on a vault_transit store) still answers session_lost, not a 500."""
    store, service = await _service()
    try:
        identity, enrolling, _password = await login_admin(service)
        _, token = await _enroll_totp(service, identity, enrolling)
        _ambiguous_stamp(monkeypatch, store)
        refusals = _refuse_audit(monkeypatch, store, "auth.webauthn_enrolled")
        lost = await _register(service, identity, token)
        assert lost.session_lost and lost.token is None
        assert refusals == ["auth.webauthn_enrolled"]  # attempted, refused, and not raised
    finally:
        await store.close()


# --- BACKLOG #5782: verify_mfa records its success only after the rotation ----------------------


async def test_a_session_revoked_before_the_rotation_records_no_mfa_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5782: a revoke that lands between the factor stamp and the rotation loses the
    session at the rotation, so the good code leaves no ``auth.mfa_verified`` row and does not
    clear the second-step failure counter. Before the fix both were written ahead of the
    rotation."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        good = totp.totp(secret, now=t1)
        wrong = await service.verify_mfa(token, "000000" if good != "000000" else "111111")
        assert not wrong.ok and not wrong.session_lost
        session = await store.get_session(hash_token(token))
        assert session is not None
        charged = await store.get_user(session.user_id)
        assert charged is not None and charged.second_step_failed_attempts == 1
        stamp = store.mark_session_mfa_verified

        async def revoked_meanwhile(token_hash: str, *args: Any, **kwargs: Any) -> Any:
            result = await stamp(token_hash, *args, **kwargs)
            await store.revoke_session(token_hash)  # a concurrent sign-out, synthetic
            return result

        monkeypatch.setattr(store, "mark_session_mfa_verified", revoked_meanwhile)
        lost = await service.verify_mfa(token, good)
        assert lost.session_lost and lost.token is None
        assert await store.list_audit(action="auth.mfa_verified") == []
        after = await store.get_user(session.user_id)
        assert after is not None and after.second_step_failed_attempts == 1
        assert await service.identity_for_token(token) is None
    finally:
        await store.close()


async def _wrong_code(service: AuthService, token: str, secret: str, t1: float) -> None:
    good = totp.totp(secret, now=t1)
    wrong = await service.verify_mfa(token, "000000" if good != "000000" else "111111")
    assert not wrong.ok and not wrong.session_lost


def _during_the_rotation(monkeypatch: pytest.MonkeyPatch, store: MessageStore, step: Any) -> None:
    """Run ``step`` just before the store re-keys the session, as another session's write landing
    while the rotation waits for the account's re-proof lock would."""
    rotate = store.rotate_session

    async def rotating(*args: Any, **kwargs: Any) -> Any:
        await step()
        return await rotate(*args, **kwargs)

    monkeypatch.setattr(store, "rotate_session", rotating)


async def test_a_lock_committed_during_the_rotation_survives_the_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The clear is a compare-and-set on the row read before the stamp, so a sign-in failure
    another session commits while the rotation waits is not erased. The code was proved, so the
    session is kept and the success row is still written."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        session = await store.get_session(hash_token(token))
        assert session is not None
        user_id = session.user_id
        locked_until = time.time() + 600

        async def a_failure_elsewhere() -> None:
            await store.record_login_failure(user_id, failed_attempts=3, locked_until=locked_until)

        _during_the_rotation(monkeypatch, store, a_failure_elsewhere)
        ok = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert ok.ok and ok.token is not None
        after = await store.get_user(user_id)
        assert after is not None
        assert after.failed_attempts == 3 and after.locked_until == locked_until
        assert len(await store.list_audit(action="auth.mfa_verified")) == 1
        assert await store.list_audit(action="auth.session_rotation_failed") == []
    finally:
        await store.close()


async def test_an_account_disabled_during_the_rotation_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An account that changed after the proof is no full authentication: the rotated session is
    ended, nothing is cleared, no success row is written, and the ceremony answers session_lost.
    The revoke's log line names that event, not an exception nothing raised."""
    import logging

    caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        await _wrong_code(service, token, secret, t1)
        session = await store.get_session(hash_token(token))
        assert session is not None
        user_id = session.user_id
        rotated = _capture_rotations(monkeypatch, service)

        async def disabled_elsewhere() -> None:
            await store.set_user_disabled(user_id, disabled=True)

        _during_the_rotation(monkeypatch, store, disabled_elsewhere)
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost_after_rotation(store, service, token, rotated, reason="account_changed")
        after = await store.get_user(user_id)
        assert after is not None and after.second_step_failed_attempts == 1
        messages = [r.getMessage() for r in caplog.records]
        window = [m for m in messages if "ceremony did not complete" in m]
        assert window and all("on _AccountChangedAfterProof" in m for m in window)
    finally:
        await store.close()


# --- BACKLOG #8289 items 17 and 28: the passkey leg's clear is a compare-and-set too ------------


def _during_the_factor_write(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore, step: Any
) -> None:
    """Run ``step`` just after the store writes the session's factor stamp, as another session's
    write landing between the holder re-read and the counter clear would."""
    stamp = store.mark_session_mfa_verified

    async def stamping(*args: Any, **kwargs: Any) -> Any:
        result = await stamp(*args, **kwargs)
        await step()
        return result

    monkeypatch.setattr(store, "mark_session_mfa_verified", stamping)


async def _passkey_session(service: AuthService) -> tuple[object, str, str]:
    """An admin with TOTP and a passkey enrolled, and a fresh pre-MFA session: ``(the
    authenticator, the session token, the account id)``."""
    identity, enrolling, password = await login_admin(service)
    _, enrolled = await _enroll_totp(service, identity, enrolling)
    soft, _ = await _enroll_passkey(service, identity, enrolled)
    out = await service.login(ADMIN_USERNAME, password)
    assert out.ok and out.token is not None
    return soft, out.token, identity.user_id


@requires_webauthn
async def test_a_lock_committed_during_the_passkey_factor_write_survives_the_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The passkey leg's clear passes ``expected=``, so a sign-in failure another session commits
    during the factor write is not erased. The assertion was proved, so the session still rotates
    and the success row is written. RED when: the clear is unconditional, as on main, and the
    failure and its lock are wiped."""
    store, service = await _service()
    try:
        soft, token, user_id = await _passkey_session(service)
        locked_until = time.time() + 600

        async def a_failure_elsewhere() -> None:
            await store.record_login_failure(user_id, failed_attempts=3, locked_until=locked_until)

        _during_the_factor_write(monkeypatch, store, a_failure_elsewhere)
        ok, after = await _assert_passkey(service, token, soft)
        assert ok and after != token
        user = await store.get_user(user_id)
        assert user is not None
        assert user.failed_attempts == 3 and user.locked_until == locked_until
        assert len(await store.list_audit(action="auth.webauthn_verified")) == 1
        assert await store.list_audit(action="auth.session_rotation_failed") == []
    finally:
        await store.close()


@requires_webauthn
async def test_an_account_disabled_during_the_passkey_factor_write_ends_the_session(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An account changed between the holder re-read and the clear is no full authentication:
    nothing is cleared and no success row is written. The session still rotates, so the stamped
    pre-factor token is retired whatever the revoke does, then the ROTATED session is ended, as
    the code leg ends its own, and the ceremony answers ``session_lost`` with the refusal
    recorded as a refused rotation. RED when: the clear is unconditional, as on main, and the
    counters are cleared for a disabled account."""
    import logging

    caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
    store, service = await _service()
    try:
        soft, token, user_id = await _passkey_session(service)
        await store.record_login_failure(user_id, failed_attempts=2, locked_until=None)
        rotated = _capture_rotations(monkeypatch, service)

        async def disabled_elsewhere() -> None:
            await store.set_user_disabled(user_id, disabled=True)

        _during_the_factor_write(monkeypatch, store, disabled_elsewhere)
        ok, after = await _assert_passkey(service, token, soft)
        assert not ok and after == token  # no rotated token came back
        await _rotated_revoked(store, service, token, rotated)
        rows = await store.list_audit(action="auth.session_rotation_failed")
        assert [json.loads(str(r["detail"])) for r in rows] == [
            {
                "ceremony": "webauthn_assert",
                "reason": "account_changed",
                "revokes_landed": True,
                "after_rotation": True,
            }
        ]
        assert await store.list_audit(action="auth.webauthn_verified") == []
        user = await store.get_user(user_id)
        assert user is not None and user.failed_attempts == 2
        messages = [r.getMessage() for r in caplog.records]
        window = [m for m in messages if "ceremony did not complete" in m]
        assert window and all("on _AccountChangedAfterProof" in m for m in window)
    finally:
        await store.close()


@requires_webauthn
async def test_a_refused_revoke_on_the_passkey_account_change_is_tried_again_and_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The passkey leg's revoke on a changed account is tried once more, as the code leg's is, and
    the row records that neither landed; the ceremony still answers ``session_lost``, and the
    pre-factor token, rotated away first, no longer authenticates. RED when: one attempt only,
    the refusal reads as landed, or the stamped token is left live (review round-6f9e54f017)."""
    store, service = await _service()
    try:
        soft, token, user_id = await _passkey_session(service)
        rotated = _capture_rotations(monkeypatch, service)
        attempts: list[str] = []

        async def refused(token_hash: str, **_kwargs: Any) -> None:
            attempts.append(token_hash)
            raise OSError("synthetic connection reset")

        async def disabled_elsewhere() -> None:
            await store.set_user_disabled(user_id, disabled=True)
            monkeypatch.setattr(store, "revoke_session", refused)

        _during_the_factor_write(monkeypatch, store, disabled_elsewhere)
        ok, after = await _assert_passkey(service, token, soft)
        assert not ok and after == token
        assert len(rotated) == 1 and attempts == [hash_token(rotated[0])] * 2
        assert await store.get_session(hash_token(token)) is None  # re-keyed away
        rows = await store.list_audit(action="auth.session_rotation_failed")
        assert [json.loads(str(r["detail"])) for r in rows] == [
            {
                "ceremony": "webauthn_assert",
                "reason": "account_changed",
                "revokes_landed": False,
                "after_rotation": True,
            }
        ]
        assert await store.list_audit(action="auth.webauthn_verified") == []
    finally:
        await store.close()


@pytest.mark.parametrize(
    "exc",
    [KeyError("synthetic code defect"), asyncio.CancelledError()],
    ids=["code_defect", "cancelled"],
)
async def test_an_unanswered_exception_at_the_success_row_revokes_then_reraises(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    """The second write's classification: only a CipherError or a rotation store error at the
    ``auth.mfa_verified`` row is answered; anything else revokes the rotated session and
    propagates."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        record_audit = store.record_audit

        async def refused(action: str, **kwargs: Any) -> Any:
            if action == "auth.mfa_verified":
                raise exc
            return await record_audit(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", refused)
        with pytest.raises(type(exc)):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        monkeypatch.undo()
        await _rotated_revoked_unanswered(store, service, token, rotated)
    finally:
        await store.close()


@pytest.mark.parametrize(
    "exc",
    [RowSealError("user", ""), RowSealUnverifiableError("user", "")],
    ids=["forged", "unverifiable"],
)
async def test_an_account_record_failing_its_seal_at_the_clear_is_answered(
    monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    """verify_mfa never raises for a bad row: the account record's seal answer at the clear ends
    the rotated session and answers session_lost, recorded ``account_unverified``."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        monkeypatch.setattr(store, "record_login_success", _raising(exc))
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        await _assert_lost_after_rotation(
            store, service, token, rotated, reason="account_unverified"
        )
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("refusals", "landed"), [(1, True), (2, False)], ids=["retry_lands", "refused_twice"]
)
async def test_a_refused_revoke_of_the_rotated_session_is_tried_again_and_recorded(
    monkeypatch: pytest.MonkeyPatch, refusals: int, landed: bool
) -> None:
    """The first revoke is refused, the retry lands; a revoke refused twice is recorded with
    ``revokes_landed`` false."""
    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        monkeypatch.setattr(store, "record_login_success", _raising(TransitSealUnavailableError()))
        revoke = store.revoke_session
        left = [refusals]

        async def flaky(*args: Any, **kwargs: Any) -> Any:
            if left[0]:
                left[0] -= 1
                raise OSError("synthetic socket loss at the revoke")
            return await revoke(*args, **kwargs)

        monkeypatch.setattr(store, "revoke_session", flaky)
        lost = await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert lost.session_lost and lost.token is None
        rows = await store.list_audit(action="auth.session_rotation_failed")
        assert [json.loads(str(r["detail"]))["revokes_landed"] for r in rows] == [landed]
        session = await store.get_session(hash_token(rotated[0]))
        assert session is not None and (session.revoked_at is not None) is landed
    finally:
        await store.close()


# --- CLAUDE.md section 9: the window's revoke logs no message text or traceback at WARNING --------


@_WINDOW_SITES
async def test_the_window_revoke_logs_the_class_and_ref_only(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, site: str, in_window: bool
) -> None:
    """A defect whose message names a row value is raised at the second stamp, inside the window.
    The window revokes the stamped OLD session. At WARNING the log names the class and that
    session's 12-character ref, with no message, no full hash and no traceback. The counter clear
    after the rotation logs its revoke of the rotated session the same way, under the rotated
    session's ref."""
    import logging

    store, service = await _service()
    try:
        token, secret, t1 = await _pre_mfa(service, monkeypatch)
        rotated = _capture_rotations(monkeypatch, service)
        armed: list[bool] = []

        async def raising(*_args: object, **_kwargs: object) -> None:
            armed.append(_window_armed())
            raise KeyError("synthetic-row-value-7f3a")

        monkeypatch.setattr(store, site, raising)
        caplog.set_level(logging.DEBUG, logger="messagefoundry.auth.service")
        with pytest.raises(KeyError):
            await service.verify_mfa(token, totp.totp(secret, now=t1))
        assert armed == [in_window]
        assert len(rotated) == (0 if in_window else 1)
        revoked = token if in_window else rotated[0]
        warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        window = [r for r in warnings if "ceremony did not complete" in r.getMessage()]
        assert len(window) == 1
        assert "KeyError" in window[0].getMessage()
        assert hash_token(revoked)[:12] in window[0].getMessage()
        for record in warnings:
            assert "synthetic-row-value-7f3a" not in record.getMessage()
            assert hash_token(revoked) not in record.getMessage()
            assert hash_token(token) not in record.getMessage()
            assert record.exc_info is None
        assert any(r.levelno == logging.DEBUG and r.exc_info is not None for r in caplog.records)
    finally:
        await store.close()
