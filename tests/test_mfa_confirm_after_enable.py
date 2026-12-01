# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""What a TOTP enrolment confirm logs and still does after a fault (BACKLOG #8156, PR 3519 hold).

Once TOTP is on, a failing step must not stop the separate steps after it, and its ERROR line must
name the step and the error's class without the error's message. A log line must not claim that a
row was lost when the store may have saved it, nor that the security-events feed holds an event
whose row may never be written. A failed ``auth.session_rotation_failed`` write after a raise must
not replace the error or the cancel that is propagating."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from _totp_clock import fresh_totp

from messagefoundry.auth import Role
from messagefoundry.auth import service as service_module
from messagefoundry.auth.service import (
    STEP_UP_ACTION_MFA_CONFIRM,
    STEP_UP_ACTION_MFA_ENROLL,
    AuthService,
)
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.store import EnrolmentCodeOutcome, MessageStore
from tests._admin_account import login_admin
from tests._bound_proof import prove
from tests.test_api_auth import PW, _add, _auth, _client
from tests.test_api_auth import _login as _api_login
from tests.test_api_auth import _service as _api_service

_LOGGER = "messagefoundry.auth.service"

#: A message no log line may carry: it stands for a row value an exception's text can hold.
_SECRET_TEXT = "row-value-that-must-not-be-logged"


async def _store() -> MessageStore:
    return await MessageStore.open(":memory:")


def _service(store: MessageStore, **kwargs: Any) -> AuthService:
    return AuthService(store, AuthSettings(mfa_verify_min_elapsed_seconds=0), **kwargs)


def _wrap_audit(
    monkeypatch: pytest.MonkeyPatch,
    service: AuthService,
    action: str,
    fault: BaseException,
    *,
    write_first: bool = False,
    seen: list[str] | None = None,
) -> None:
    """Make the audit write of ``action`` raise ``fault``, after writing the row when
    ``write_first`` is set (a store that saved the row and still answered an error)."""
    real_audit = service._audit

    async def audit(name: str, *args: Any, **kwargs: Any) -> Any:
        if seen is not None:
            seen.append(f"audit:{name}")
        if name != action:
            return await real_audit(name, *args, **kwargs)
        if write_first:
            await real_audit(name, *args, **kwargs)
        raise type(fault)(*fault.args)

    monkeypatch.setattr(service, "_audit", audit)


def _spy(monkeypatch: pytest.MonkeyPatch, service: AuthService, name: str) -> list[str]:
    """Record each call of the service method ``name``, then run it."""
    real = getattr(service, name)
    calls: list[str] = []

    async def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(name)
        return await real(*args, **kwargs)

    monkeypatch.setattr(service, name, spy)
    return calls


def _errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


# --- item 1: no line claims the feed has an event before its row --------------------------------


async def test_the_dropped_notice_warning_does_not_claim_the_feed_has_the_event(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: with no notifier configured, the dropped-notice WARNING for an enrolment says the
    security-events feed records the event, although its ``auth.mfa_enrolled`` row was not
    written. The notice now goes before the row, so that claim can be false. No fail-first result:
    the wording was changed before this test was written."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _wrap_audit(monkeypatch, service, "auth.mfa_enrolled", RuntimeError("refused"))
        with caplog.at_level(logging.WARNING, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok
        dropped = [m for m in (r.getMessage() for r in caplog.records) if "dropped" in m]
        assert dropped, "the dropped-notice WARNING was not logged"
        assert not any("still records" in m for m in dropped)
    finally:
        await store.close()


# --- item 2: a failed write is not called lost ----------------------------------------------------


async def test_an_enrolled_row_saved_then_refused_is_not_called_lost(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a store that saved the ``auth.mfa_enrolled`` row and still answered an error is
    logged as having lost the row. Postgres and SQL Server can do that, so the line may say only
    that the write failed or could not be confirmed."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _wrap_audit(
            monkeypatch, service, "auth.mfa_enrolled", RuntimeError("refused"), write_first=True
        )
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok
        rows = await store.list_audit(action="auth.mfa_enrolled", limit=10)
        assert len(rows) == 1, "the test's store did not save the row first"
        lines = [m for m in _errors(caplog) if "auth.mfa_enrolled" in m]
        assert lines, "the failed write was not logged at ERROR"
        assert not any("lost" in m for m in lines), "the log claims a saved row was lost"
    finally:
        await store.close()


# --- item 3: a failed rotation-failed row does not replace the propagating error -----------------


@pytest.mark.parametrize(
    "row_fault",
    [sqlite3.ProgrammingError("a defect"), TypeError(_SECRET_TEXT)],
    ids=["listed-defect", "outside-audit-errors"],
)
@pytest.mark.parametrize(
    "original",
    [ValueError("Connection closed"), asyncio.CancelledError()],
    ids=["valueerror", "cancelled"],
)
async def test_a_failed_rotation_failed_row_does_not_replace_the_original(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    original: BaseException,
    row_fault: Exception,
) -> None:
    """RED when: an exception escaping the soft ``auth.session_rotation_failed`` write in
    ``_end_unreturned_rotation`` replaces the error or the cancel that is propagating, or is not
    logged. A ValueError still propagates as ``_AfterRotationFault``."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_enable(*args: Any, **kwargs: Any) -> bool:
            raise type(original)(*original.args)

        monkeypatch.setattr(store, "enable_totp", broken_enable)
        _wrap_audit(monkeypatch, service, "auth.session_rotation_failed", row_fault)
        with (
            caplog.at_level(logging.ERROR, logger=_LOGGER),
            pytest.raises(BaseException) as raised,
        ):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        if isinstance(original, ValueError):
            assert type(raised.value).__name__ == "_AfterRotationFault", raised.value
            assert isinstance(raised.value.__cause__, ValueError)
        else:
            assert isinstance(raised.value, asyncio.CancelledError), raised.value
        assert await store.list_sessions(identity.user_id) == []
        lines = [m for m in _errors(caplog) if "auth.session_rotation_failed" in m]
        assert lines, "the failed rotation-failed row was not logged at ERROR"
        assert any(type(row_fault).__name__ in m for m in lines)
        assert not any(_SECRET_TEXT in m for m in _errors(caplog))
    finally:
        await store.close()


# --- item 4: a failing step after the enable does not stop the separate steps -------------------


async def test_a_defect_in_the_enrolled_row_still_runs_the_later_steps(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a defect from the ``auth.mfa_enrolled`` write, which the soft write re-raises,
    skips the enrolment-code clear, or is logged without naming its step. The address is not
    marked, since the row is not confirmed."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _wrap_audit(
            monkeypatch, service, "auth.mfa_enrolled", sqlite3.ProgrammingError(_SECRET_TEXT)
        )
        cleared = _spy(monkeypatch, service, "_clear_stale_enrolment_code")
        marked = _spy(monkeypatch, service, "_mark_login_address_known")
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok and len(confirmed.recovery_codes) > 0
        assert cleared == ["_clear_stale_enrolment_code"], "the clear was skipped"
        assert marked == []
        lines = [m for m in _errors(caplog) if "auth.mfa_enrolled" in m]
        assert any("ProgrammingError" in m for m in lines), _errors(caplog)
    finally:
        await store.close()


async def test_a_failed_code_clear_is_logged_and_the_address_is_still_marked(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: an exception escaping ``_clear_stale_enrolment_code`` skips the address mark, or
    its ERROR does not say the clear failed and name the class, or carries the error's text."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_clear(*args: Any, **kwargs: Any) -> None:
            raise TypeError(_SECRET_TEXT)

        monkeypatch.setattr(service, "_clear_stale_enrolment_code", broken_clear)
        marked = _spy(monkeypatch, service, "_mark_login_address_known")
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok and len(confirmed.recovery_codes) > 0
        assert marked == ["_mark_login_address_known"], "the address mark was skipped"
        errors = _errors(caplog)
        assert any("clear" in m and "TypeError" in m for m in errors), errors
        assert not any(_SECRET_TEXT in m for m in errors)
    finally:
        await store.close()


async def test_a_failed_code_spend_record_is_logged_and_the_address_is_still_marked(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: an exception escaping ``_record_code_spent`` skips the address mark, or its ERROR
    does not name the step and the class, or carries the error's text. The enrolment-code path is
    reached by standing in for the directory checks that owe and read a code."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def owed(*args: Any, **kwargs: Any) -> bool:
            return True

        async def read_code(*args: Any, **kwargs: Any) -> str:
            return "a-digest"

        real_enable = store.enable_totp

        async def enable_spending(
            user_id: str,
            *,
            recovery_code_hashes: list[str],
            expected_secret_cell: str | None,
            code_digest: str,
        ) -> EnrolmentCodeOutcome | None:
            enabled = await real_enable(
                user_id,
                recovery_code_hashes=recovery_code_hashes,
                expected_secret_cell=expected_secret_cell,
            )
            return EnrolmentCodeOutcome() if enabled else None

        async def broken_record(*args: Any, **kwargs: Any) -> None:
            raise TypeError(_SECRET_TEXT)

        monkeypatch.setattr(service, "_enrolment_code_owed", owed)
        monkeypatch.setattr(service, "_read_enrolment_code", read_code)
        monkeypatch.setattr(store, "enable_totp_spending_enrolment_code", enable_spending)
        monkeypatch.setattr(service, "_record_code_spent", broken_record)
        marked = _spy(monkeypatch, service, "_mark_login_address_known")
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok and len(confirmed.recovery_codes) > 0
        assert marked == ["_mark_login_address_known"], "the address mark was skipped"
        errors = _errors(caplog)
        assert any("enrolment code" in m and "TypeError" in m for m in errors), errors
        assert not any(_SECRET_TEXT in m for m in errors)
    finally:
        await store.close()


# --- second hold round: what the log lines must not claim ------------------------------------


async def test_the_dropped_notice_warning_names_no_feed_for_an_administrator_reset(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RED when: the shared no-notifier WARNING suggests the event reaches the named user's
    security-events feed. An administrator's password reset writes its row under the
    administrator, so that user's feed never shows it (PR 3519 second hold, item 1)."""
    store = await _store()
    try:
        service = _service(store)
        identity, _, _ = await login_admin(service)
        with caplog.at_level(logging.WARNING, logger=_LOGGER):
            await service.admin_reset_password(identity.user_id, actor="another-admin")
        dropped = [m for m in (r.getMessage() for r in caplog.records) if "dropped" in m]
        assert dropped, "the dropped-notice WARNING was not logged"
        assert not any("security-events" in m or "feed" in m for m in dropped), dropped
    finally:
        await store.close()


async def test_a_failed_step_log_promises_no_later_step(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a failed step's ERROR promises which steps run next. A failed enrolled-row write
    skips the address mark on purpose (PR 3519 second hold, item 2). The step and the class stay."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _wrap_audit(
            monkeypatch, service, "auth.mfa_enrolled", sqlite3.ProgrammingError(_SECRET_TEXT)
        )
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok
        lines = [m for m in _errors(caplog) if "auth.mfa_enrolled" in m]
        assert any("ProgrammingError" in m for m in lines), lines
        assert not any("still run" in m or "steps after" in m for m in lines), lines
    finally:
        await store.close()


async def test_the_cleanup_error_claims_neither_a_lost_row_nor_an_unchanged_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: the cleanup's ERROR for a failed ``auth.session_rotation_failed`` write says the
    row was not written, when it may have been saved, or that the original error propagates
    unchanged, when a ValueError propagates as ``_AfterRotationFault`` (second hold, item 5)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_enable(*args: Any, **kwargs: Any) -> bool:
            raise ValueError("Connection closed")

        monkeypatch.setattr(store, "enable_totp", broken_enable)
        _wrap_audit(
            monkeypatch, service, "auth.session_rotation_failed", sqlite3.ProgrammingError("x")
        )
        with caplog.at_level(logging.ERROR, logger=_LOGGER), pytest.raises(RuntimeError):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        lines = [m for m in _errors(caplog) if "auth.session_rotation_failed" in m]
        assert lines, "the cleanup ERROR was not logged"
        assert not any("could not be written" in m for m in lines), lines
        assert not any("original error still propagates" in m for m in lines), lines
    finally:
        await store.close()


async def test_the_outer_guard_keeps_the_codes_token_and_session(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The confirm's outer guard: an error that escapes ``_enrolment_confirmed`` after TOTP is on
    is logged, and the codes, the token and the session survive (#1902, BACKLOG #8156)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        escaped: list[str] = []

        async def escaping(*args: Any, **kwargs: Any) -> None:
            escaped.append("escaped")
            raise RuntimeError(_SECRET_TEXT)

        monkeypatch.setattr(service, "_enrolment_confirmed", escaping)
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert escaped == ["escaped"]
        assert confirmed.ok and confirmed.token is not None
        assert len(confirmed.recovery_codes) > 0
        assert await service.identity_for_token(confirmed.token) is not None
        assert (await service.mfa_status(identity)).enabled is True
        assert any("RuntimeError" in m for m in _errors(caplog))
        assert not any(_SECRET_TEXT in m for m in _errors(caplog))
    finally:
        await store.close()


# --- third hold round: refused-write log lines claim no unwritten row ---------------------------

#: The old claims a refused-write line may not make: the store may have saved the row, or some of
#: its rows, before the error (PR 3519 third hold, item 3).
_UNWRITTEN_CLAIMS = ("could not be written", "could not write", "could not record")


async def test_a_refused_rotation_failed_row_is_not_called_unwritten(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a store refusal of the ``auth.session_rotation_failed`` write is logged as the row
    not being written. This PR's cleanup is a new way to reach that line."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_enable(*args: Any, **kwargs: Any) -> bool:
            raise RuntimeError("the store refused the enable")

        monkeypatch.setattr(store, "enable_totp", broken_enable)
        _wrap_audit(monkeypatch, service, "auth.session_rotation_failed", RuntimeError("refused"))
        with caplog.at_level(logging.ERROR, logger=_LOGGER), pytest.raises(RuntimeError):
            await service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        lines = [m for m in _errors(caplog) if "auth.session_rotation_failed" in m]
        assert lines, "the refused write was not logged at ERROR"
        assert not any(claim in m for m in lines for claim in _UNWRITTEN_CLAIMS), lines
    finally:
        await store.close()


async def test_a_refused_code_spend_record_is_not_called_unrecorded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RED when: a store refusal of the enrolment code's spend rows is logged as the rows not
    being recorded, though some may have been saved. The enrolment-code path is reached by
    standing in for the directory checks that owe and read a code."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def owed(*args: Any, **kwargs: Any) -> bool:
            return True

        async def read_code(*args: Any, **kwargs: Any) -> str:
            return "a-digest"

        real_enable = store.enable_totp

        async def enable_spending(
            user_id: str,
            *,
            recovery_code_hashes: list[str],
            expected_secret_cell: str | None,
            code_digest: str,
        ) -> EnrolmentCodeOutcome | None:
            enabled = await real_enable(
                user_id,
                recovery_code_hashes=recovery_code_hashes,
                expected_secret_cell=expected_secret_cell,
            )
            return EnrolmentCodeOutcome() if enabled else None

        async def refused_record(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("the store refused the spend rows")

        monkeypatch.setattr(service, "_enrolment_code_owed", owed)
        monkeypatch.setattr(service, "_read_enrolment_code", read_code)
        monkeypatch.setattr(store, "enable_totp_spending_enrolment_code", enable_spending)
        monkeypatch.setattr(service, "_record_code_spent", refused_record)
        with caplog.at_level(logging.ERROR, logger=_LOGGER):
            confirmed = await service.confirm_mfa_enrollment(
                identity, fresh_totp(enroll.secret), token=token
            )
        assert confirmed.ok
        lines = [m for m in _errors(caplog) if "enrolment code" in m]
        assert lines, "the refused spend rows were not logged at ERROR"
        assert not any(claim in m for m in lines for claim in _UNWRITTEN_CLAIMS), lines
    finally:
        await store.close()


def test_no_refused_write_line_in_the_service_claims_an_unwritten_row() -> None:
    """RED when: any of the three refused-write log messages the third hold names still claims the
    row, or the rows, were not written. The passkey finish keeps its own copy of the code-spend
    line, which no test here drives, so the message text is read from the module source."""
    source = Path(service_module.__file__).read_text(encoding="utf-8")
    for old in (
        "the auth.session_rotation_failed audit row could not be written",
        "could not write its refusal row",
        "could not record its rows",
    ):
        assert old not in source, old


# --- guards the hold lists; these may pass first ------------------------------------------------


async def test_a_real_cancel_during_the_revoke_still_ends_the_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A task cancelled while the rotated session's revoke runs: the revoke still finishes, and
    the cancel still reaches the caller (BACKLOG #8156)."""
    store = await _store()
    try:
        service = _service(store)
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)

        async def broken_enable(*args: Any, **kwargs: Any) -> bool:
            raise RuntimeError("the store refused the enable")

        real_revoke = store.revoke_session
        started = asyncio.Event()
        release = asyncio.Event()

        async def held_revoke(token_hash: str, *, now: float | None = None) -> None:
            started.set()
            await release.wait()
            await real_revoke(token_hash, now=now)

        monkeypatch.setattr(store, "enable_totp", broken_enable)
        monkeypatch.setattr(store, "revoke_session", held_revoke)
        task = asyncio.create_task(
            service.confirm_mfa_enrollment(identity, fresh_totp(enroll.secret), token=token)
        )
        await asyncio.wait_for(started.wait(), timeout=10)
        task.cancel()
        await asyncio.sleep(0)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await store.list_sessions(identity.user_id) == [], "the revoke did not finish"
    finally:
        await store.close()


class _RecordingNotifier:
    """A notifier that records each event it is handed, in the shared ``seen`` order."""

    def __init__(self, seen: list[str]) -> None:
        self.seen = seen

    async def notify(self, event: Any) -> bool:
        self.seen.append(f"notify:{event.event_type}")
        return True


async def test_the_notice_is_attempted_before_the_enrolled_row_and_survives_a_later_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ``MFA_ENABLED`` notice is attempted before the ``auth.mfa_enrolled`` row, so a fault
    in that row or a later step does not stop it (BACKLOG #8156)."""
    store = await _store()
    try:
        seen: list[str] = []
        service = _service(store, security_notifier=_RecordingNotifier(seen))
        identity, token, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        _wrap_audit(
            monkeypatch,
            service,
            "auth.mfa_enrolled",
            sqlite3.ProgrammingError("a defect"),
            seen=seen,
        )
        confirmed = await service.confirm_mfa_enrollment(
            identity, fresh_totp(enroll.secret), token=token
        )
        assert confirmed.ok
        assert "notify:mfa_enabled" in seen
        assert seen.index("notify:mfa_enabled") < seen.index("audit:auth.mfa_enrolled")
    finally:
        await store.close()


# --- the route: POST /me/mfa/confirm --------------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "mfa-confirm.db", poll_interval=0.02, egress_settings=EgressSettings()
    )
    yield eng
    await eng.stop()


async def _route_service(engine: Engine) -> AuthService:
    return await _api_service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            mfa_verify_min_elapsed_seconds=0,
            mfa_recovery_code_count=1,
            login_rate_limit_enabled=False,
            require_mfa=True,
        ),
    )


async def _staged_confirmer(c: httpx.AsyncClient) -> tuple[str, str]:
    r = await _api_login(c, "op")
    assert r.status_code == 200, r.text
    token = await prove(c, r.json()["token"], PW, STEP_UP_ACTION_MFA_ENROLL)
    r = await c.post("/me/mfa/enroll", headers=_auth(token))
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    token = await prove(c, token, PW, STEP_UP_ACTION_MFA_CONFIRM)
    return token, secret


async def test_the_route_answers_a_valueerror_from_the_enable_with_a_generic_500(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At ``POST /me/mfa/confirm``, a ValueError from the enable answers a generic 500 that does
    not carry the driver's text (BACKLOG #8156)."""
    service = await _route_service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service, raise_app_exceptions=False) as c:
        token, secret = await _staged_confirmer(c)
        ran: list[str] = []

        async def closed_enable(*args: Any, **kwargs: Any) -> bool:
            ran.append("enable")
            raise ValueError(_SECRET_TEXT)

        monkeypatch.setattr(engine.store, "enable_totp", closed_enable)
        r = await c.post("/me/mfa/confirm", json={"code": fresh_totp(secret)}, headers=_auth(token))
        assert ran == ["enable"], "the enable stub did not run, so the 500 came from elsewhere"
        assert r.status_code == 500, r.text
        assert r.json() == {"detail": "internal error"}
        assert _SECRET_TEXT not in r.text


async def test_the_route_answers_a_valueerror_from_the_enrolled_row_with_the_codes(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At ``POST /me/mfa/confirm``, a ValueError from the ``auth.mfa_enrolled`` write, a store
    refusal once TOTP is on, still answers 200 with the recovery codes (BACKLOG #8156)."""
    service = await _route_service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service, raise_app_exceptions=False) as c:
        token, secret = await _staged_confirmer(c)
        seen: list[str] = []
        _wrap_audit(monkeypatch, service, "auth.mfa_enrolled", ValueError(_SECRET_TEXT), seen=seen)
        r = await c.post("/me/mfa/confirm", json={"code": fresh_totp(secret)}, headers=_auth(token))
        assert "audit:auth.mfa_enrolled" in seen, "the planted error never happened"
        assert r.status_code == 200, r.text
        assert len(r.json()["recovery_codes"]) == 1
