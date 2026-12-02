# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A TOTP enrolment confirm that raises after its rotation (BACKLOG #8156).

The confirm stamps the session MFA-verified and rotates it before it enables TOTP (#1902). A raise
or a cancellation after the rotation hands the rotated token back to nobody, so the rotated
session must be ended rather than left live, stamped MFA-verified. Once TOTP is on, a failed
success row must not cost the recovery codes, and a store's bare ``ValueError`` must not reach the
route as a refusal it echoes."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import pytest
from _totp_clock import fresh_totp, pin_totp_clock

from messagefoundry.auth import totp
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.store import MessageStore
from tests._admin_account import ADMIN_USERNAME, login_admin

_LOGGER = "messagefoundry.auth.service"


async def _store() -> MessageStore:
    return await MessageStore.open(":memory:")


def _service(store: MessageStore) -> AuthService:
    return AuthService(store, AuthSettings(mfa_verify_min_elapsed_seconds=0))


def _fail_audit(
    monkeypatch: pytest.MonkeyPatch, service: AuthService, action: str, fault: BaseException
) -> list[str]:
    """Make the service's audit write of ``action`` raise ``fault``; the list records each try."""
    real_audit = service._audit
    tried: list[str] = []

    async def audit(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == action:
            tried.append(name)
            raise type(fault)(*fault.args)
        return await real_audit(name, *args, **kwargs)

    monkeypatch.setattr(service, "_audit", audit)
    return tried


def _spy_address_mark(monkeypatch: pytest.MonkeyPatch, service: AuthService) -> list[str]:
    """Record each account id the confirm marks a sign-in address known for."""
    real_mark = service._mark_login_address_known
    marked: list[str] = []

    async def mark(user_id: str, *args: Any, **kwargs: Any) -> None:
        marked.append(user_id)
        await real_mark(user_id, *args, **kwargs)

    monkeypatch.setattr(service, "_mark_login_address_known", mark)
    return marked


async def _rotation_failed_rows(store: MessageStore) -> list[dict[str, Any]]:
    rows = await store.list_audit(
        actor=ADMIN_USERNAME, action="auth.session_rotation_failed", limit=10
    )
    return [json.loads(str(r["detail"])) for r in rows]


@pytest.mark.parametrize(
    "fault",
    [RuntimeError("the store refused the enable"), asyncio.CancelledError()],
    ids=["refusal", "cancelled"],
)
async def test_an_enable_that_raises_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch, fault: BaseException
) -> None:
    """RED when: ``enable_totp`` raising after the rotation leaves the rotated session live,
    stamped MFA-verified with TOTP off (BACKLOG #8156 items 17 and 20)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_enable(*args: Any, **kwargs: Any) -> bool:
            raise type(fault)(*fault.args)

        monkeypatch.setattr(store, "enable_totp", broken_enable)
        with pytest.raises(type(fault)):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert await store.list_sessions(identity.user_id) == [], (
            "the rotated session, stamped MFA-verified, is still live"
        )
        assert (await service.mfa_status(identity)).enabled is False
        assert await _rotation_failed_rows(store) == [
            {
                "ceremony": "mfa_enroll_confirm",
                "reason": "raised_after_rotation",
                "revokes_landed": True,
                "after_rotation": True,
            }
        ], "the revoke after the raise left no audit row"
    finally:
        await store.close()


async def test_a_closed_connection_at_the_enable_is_not_answered_as_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: aiosqlite's bare ``ValueError`` for a closed connection, raised by the enable,
    leaves the confirm as a ``ValueError``, which both routes answer 400 with the driver's text,
    or leaves the rotated session live (BACKLOG #8156 items 12 and 15)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def closed_enable(*args: Any, **kwargs: Any) -> bool:
            raise ValueError("Connection closed")

        monkeypatch.setattr(store, "enable_totp", closed_enable)
        with pytest.raises(Exception) as raised:
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert not isinstance(raised.value, ValueError), (
            "a store fault after the rotation reached the route as a ValueError"
        )
        assert isinstance(raised.value.__cause__, ValueError)
        assert await store.list_sessions(identity.user_id) == []
    finally:
        await store.close()


@pytest.mark.parametrize(
    "fault",
    [RuntimeError("the audit write was refused"), asyncio.CancelledError()],
    ids=["refusal", "cancelled"],
)
async def test_a_rotation_row_that_raises_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch, fault: BaseException
) -> None:
    """RED when: the ``auth.session_rotated`` row raising, after the rotation and before the
    enable, leaves the rotated session live (BACKLOG #8156 item 20)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        tried = _fail_audit(monkeypatch, service, "auth.session_rotated", fault)
        with pytest.raises(type(fault)):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert tried == ["auth.session_rotated"]
        assert await store.list_sessions(identity.user_id) == []
        assert (await service.mfa_status(identity)).enabled is False
    finally:
        await store.close()


async def test_a_closed_connection_at_the_rotation_row_is_not_answered_as_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: a bare ``ValueError`` from the ``auth.session_rotated`` row reaches the route as a
    ``ValueError``, which it answers 400 with the driver's text (BACKLOG #8156 items 12 and 15)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _fail_audit(monkeypatch, service, "auth.session_rotated", ValueError("Connection closed"))
        with pytest.raises(Exception) as raised:
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert not isinstance(raised.value, ValueError)
        assert isinstance(raised.value.__cause__, ValueError)
        assert await store.list_sessions(identity.user_id) == []
    finally:
        await store.close()


async def test_another_ceremony_whose_rotation_row_raises_ends_its_rotated_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: the ``_elevated_hash`` guard covers the TOTP confirm only. A ``verify_mfa`` whose
    ``auth.session_rotated`` row raises must not leave its rotated session live (BACKLOG #8156)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, password = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        confirmed = await service.confirm_mfa_enrollment(
            identity, totp.totp(enroll.secret, now=t0), token=token
        )
        assert confirmed.ok and confirmed.token is not None
        again = await service.login(ADMIN_USERNAME, password)
        assert again.token is not None
        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        tried = _fail_audit(
            monkeypatch,
            service,
            "auth.session_rotated",
            RuntimeError("the audit write was refused"),
        )
        with pytest.raises(RuntimeError):
            await service.verify_mfa(again.token, totp.totp(enroll.secret, now=t1))
        assert tried == ["auth.session_rotated"]
        live = {s.token_hash for s in await store.list_sessions(identity.user_id)}
        assert live == {hash_token(confirmed.token)}, "the verify's rotated session is still live"
    finally:
        await store.close()


async def test_an_exception_after_the_enable_still_returns_the_codes(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: an exception from a step after the enable, other than a cancel, loses the token
    and the recovery codes with TOTP on, or ends the session (BACKLOG #8156 item 14, #1902)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_clear(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("an unexpected fault after the enable")

        monkeypatch.setattr(service, "_clear_stale_enrolment_code", broken_clear)
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok and confirmed.token is not None
        assert len(confirmed.recovery_codes) > 0
        assert (await service.mfa_status(identity)).enabled is True
        assert await service.identity_for_token(confirmed.token) is not None
        # The ERROR names the step that failed and the error's class (PR 3519 hold item 4).
        assert any(
            r.levelno == logging.ERROR
            and "clear" in r.getMessage()
            and "RuntimeError" in r.getMessage()
            for r in caplog.records
        )
    finally:
        await store.close()


async def test_a_cancel_during_the_cap_run_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: a cancellation during the session-cap run that follows the rotation leaves the
    rotated session live (BACKLOG #8156 item 20)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        ran: list[str] = []

        async def cancelled_cap(rotated: str, *, client: str | None = None) -> None:
            ran.append(rotated)
            raise asyncio.CancelledError

        monkeypatch.setattr(service, "_enforce_session_cap_after_elevation", cancelled_cap)
        with pytest.raises(asyncio.CancelledError):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert len(ran) == 1
        assert await store.list_sessions(identity.user_id) == []
        assert (await service.mfa_status(identity)).enabled is False
    finally:
        await store.close()


async def test_a_refused_enrolled_row_keeps_the_codes_and_the_session(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: the ``auth.mfa_enrolled`` row raising, after the enable turned TOTP on, loses the
    recovery codes and the token, leaving TOTP on with codes nobody saw (BACKLOG #8156 item 14,
    the #1902 invariant). The lost row is logged at ERROR."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        tried = _fail_audit(
            monkeypatch, service, "auth.mfa_enrolled", RuntimeError("the audit write was refused")
        )
        marked = _spy_address_mark(monkeypatch, service)
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert tried == ["auth.mfa_enrolled"]
        assert confirmed.ok and confirmed.token is not None
        assert len(confirmed.recovery_codes) > 0
        assert (await service.mfa_status(identity)).enabled is True
        assert await service.identity_for_token(confirmed.token) is not None
        assert any(
            r.levelno == logging.ERROR and "auth.mfa_enrolled" in r.getMessage()
            for r in caplog.records
        ), "the lost auth.mfa_enrolled row was not logged at ERROR"
        assert marked == [], "an address was marked known for an enrolment with no audit row"
    finally:
        await store.close()


async def test_a_written_enrolled_row_still_marks_the_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control for the test above: with the ``auth.mfa_enrolled`` row written, the confirm
    still marks its address (BACKLOG #2145), so that test's empty list is the gate's doing."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        marked = _spy_address_mark(monkeypatch, service)
        confirmed = await service.confirm_mfa_enrollment(
            identity, fresh_totp(enroll.secret), token=token
        )
        assert confirmed.ok
        assert marked == [identity.user_id]
    finally:
        await store.close()


async def test_a_cancel_after_the_enable_ends_the_rotated_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: a cancellation after the enable, which hands the token back to nobody, leaves
    the rotated session live (BACKLOG #8156 items 17 and 20). TOTP stays on with recovery codes
    nobody saw: that residual is item 16's, and this test does not claim it closed."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def cancelled_mark(*args: Any, **kwargs: Any) -> None:
            raise asyncio.CancelledError

        monkeypatch.setattr(service, "_mark_login_address_known", cancelled_mark)
        with pytest.raises(asyncio.CancelledError):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        assert await store.list_sessions(identity.user_id) == []
    finally:
        await store.close()


async def test_a_refusal_row_whose_write_is_refused_is_logged_and_still_answers_lost(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a store refusal of the ``auth.mfa_enroll_refused`` row's own write replaces the
    ``session_lost`` answer, or is not logged at ERROR (BACKLOG #8156 item 4)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def enable_loses(*args: Any, **kwargs: Any) -> bool:
            return False

        async def refused_row(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("the store refused the audit row")

        monkeypatch.setattr(store, "enable_totp", enable_loses)
        monkeypatch.setattr(service, "_audit_enroll_refused", refused_row)
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            refused = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert refused.ok is False and refused.session_lost is True
        assert await store.list_sessions(identity.user_id) == []
        refusal_lines = [
            r.getMessage()
            for r in caplog.records
            if r.levelno == logging.ERROR and "refusal row" in r.getMessage()
        ]
        assert refusal_lines, "the refused row write was not logged at ERROR"
        # The store may have saved the row, or part of it, before the error (PR 3519 third hold,
        # item 3), so the line must not claim the row was not written.
        assert not any("could not write" in m for m in refusal_lines), refusal_lines
    finally:
        await store.close()
