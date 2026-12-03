# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6720: callers of ``base.is_store_shape_error`` that the widened
``schema_verify._SHAPE_MESSAGES`` reaches.

An expected name held by an object of another kind (a view, an index, a table) now reads as a store
shape error. At least these callers outside the schema step act on that, and this file pins them:

* ``auth.service._is_revoke_defect``: the post-commit session revoke raises such an error at once,
  unretried, and records no ``auth.sessions_revoke_failed`` row, as it does for any other defect.
* ``store.note_audit_chain_read``: the open no longer tags such an error as row evidence about the
  audit chain, so it is reported as a store this build cannot read.
* ``audit-verify``'s walk in ``__main__``: such an error raised by ``verify_audit_chain`` is
  "could not start", exit 2, rather than the stopped-walk FAIL line and exit 1.
* ``auth.service._revoke_with_row``, the reconciler's revoke with its row (BACKLOG #3018 step 4):
  such an error on the revoke is raised after one try without the row, through the defect rule
  above.

One non-caller is pinned here too: ``auth.service._is_held_write_error`` does NOT hold such an
error, by ruling, so a revocation whose audit row alone is refused still revokes and returns.

Each case is a real SQLite error from every collision ``test_schema_verify_6719_6720`` measures, so
the code and the text are SQLite's own and a collision added there is pinned here too. The control
is a syntax error: the same ``SQLITE_ERROR`` code, but not a shape message, which keeps the old
handling.
"""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.__main__ import main
from messagefoundry.auth import reconcile
from messagefoundry.auth import service as service_module
from messagefoundry.auth.audit_visibility import AD_SESSION_REVOKED_ACTION
from messagefoundry.auth.passwords import hash_password
from messagefoundry.auth.service import SESSIONS_REVOKE_FAILED_ACTION, AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.base import is_store_shape_error
from messagefoundry.store.crypto import generate_key
from messagefoundry.store.store import (
    AUDIT_CHAIN_READ_NOTE,
    MessageStore,
    no_audit_row,
    note_audit_chain_read,
)
from tests.test_audit_keyless_chain_flagged import _AT_REST_ENV
from tests.test_keyless_chain_every_command import _keyed_chain
from tests.test_schema_verify_6719_6720 import _COLLISIONS

_PASSWORD = "Str0ng-Synthetic-Pass!!"


def _sqlite_error(*statements: str) -> sqlite3.OperationalError:
    """The error SQLite raises on the last of ``statements``, run in a fresh in-memory database."""
    conn = sqlite3.connect(":memory:")
    try:
        for statement in statements[:-1]:
            conn.execute(statement)
        with pytest.raises(sqlite3.OperationalError) as info:
            conn.execute(statements[-1])
    finally:
        conn.close()
    return info.value


#: Same ``SQLITE_ERROR`` code, not a shape message: the old handling applies.
_SYNTAX = ("SELEC 1",)


def _not_shape() -> sqlite3.OperationalError:
    exc = _sqlite_error(*_SYNTAX)
    assert exc.sqlite_errorcode & 0xFF == sqlite3.SQLITE_ERROR  # control: same primary code
    assert not is_store_shape_error(exc), str(exc)
    return exc


# --- auth.service._is_revoke_defect ----------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BACKOFF_SECONDS", 0.0)


async def _account(store: MessageStore) -> AuthService:
    service = AuthService(store, AuthSettings(require_mfa=False))
    for role in ("viewer", "operator"):
        await store.upsert_role(role_id=role, display_name=role)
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
    assert out.ok
    return service


async def _set_roles(service: AuthService) -> object:
    await service.set_roles("u1", ["operator"], actor="admin")
    return None


async def _revoke_raising(
    exc: Exception, act: Callable[[AuthService], Awaitable[object]] = _set_roles
) -> tuple[int, list[Any]]:
    """Run ``act``, by default a role change, with every session revoke raising ``exc``; ``act``
    must raise it. Returns how many times the revoke ran and the audit rows written."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _account(store)
        calls = [0]

        async def refusing(user_id: str, **kwargs: Any) -> Any:
            calls[0] += 1
            raise exc

        store.revoke_user_sessions = refusing  # type: ignore[method-assign]
        with pytest.raises(type(exc)) as raised:
            await act(service)
        assert raised.value is exc
        return calls[0], list(await store.list_audit(limit=200))
    finally:
        await store.close()


def _assert_role_row_kept(rows: list[Any]) -> None:
    """BACKLOG #2221: the ``user.roles_changed`` row commits with the role write, ahead of the
    revoke, so a revoke that raises after it does not cost the row."""
    assert [json.loads(r["detail"]) for r in rows if r["action"] == "user.roles_changed"] == [
        {"user_id": "u1", "roles": ["operator"]}
    ], "the in-transaction role row did not survive a raising post-commit revoke"


@pytest.mark.parametrize(("existing", "step"), _COLLISIONS)
async def test_a_name_held_by_another_kind_of_object_is_a_revoke_defect(
    existing: str, step: str
) -> None:
    exc = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)
    assert service_module._is_revoke_defect(exc)
    calls, rows = await _revoke_raising(exc)
    assert calls == 1, "a shape error was retried"
    assert not any(r["action"] == SESSIONS_REVOKE_FAILED_ACTION for r in rows)
    _assert_role_row_kept(rows)


async def test_a_sqlite_error_that_is_not_a_shape_is_still_retried_and_recorded() -> None:
    exc = _not_shape()
    assert not service_module._is_revoke_defect(exc)
    calls, rows = await _revoke_raising(exc)
    assert calls == service_module._POST_COMMIT_REVOKE_ATTEMPTS
    assert any(r["action"] == SESSIONS_REVOKE_FAILED_ACTION for r in rows)
    _assert_role_row_kept(rows)


# --- the reconciler's revoke with its row (BACKLOG #3018 step 4) -----------------------------------


def _disabled() -> reconcile.SessionRevocation:
    return reconcile.SessionRevocation(
        "u1", "bob", reconcile.REVOKE_REASONS[reconcile.ProbeOutcome.DISABLED]
    )


async def _reconciler_revoke(service: AuthService) -> object:
    return await service._revoke_with_row(
        _disabled(), maps_held=True, not_attempted=0, committed="nothing"
    )


@pytest.mark.parametrize(("existing", "step"), _COLLISIONS)
async def test_a_shape_error_on_the_reconcilers_revoke_is_raised_after_one_try_without_its_row(
    existing: str, step: str
) -> None:
    """The reconciler's ``_revoke_with_row`` meets the shape error with its row, then once more
    without it through ``_revoke_after_commit``, which raises a defect at once: no third attempt
    and no ``auth.sessions_revoke_failed`` row, as on the post-commit revoke above."""
    exc = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)

    calls, rows = await _revoke_raising(exc, _reconciler_revoke)
    assert calls == 2, "a shape error was retried past the attempt without the row"
    assert not any(r["action"] == SESSIONS_REVOKE_FAILED_ACTION for r in rows)


async def test_a_sqlite_error_that_is_not_a_shape_on_the_reconcilers_revoke_is_retried() -> None:
    """The control for the test above: an ordinary store refusal on the reconciler's revoke gets
    ``_revoke_after_commit``'s attempts, counting the one with the row, and its miss row."""
    calls, rows = await _revoke_raising(_not_shape(), _reconciler_revoke)
    assert calls == service_module._POST_COMMIT_REVOKE_ATTEMPTS
    assert any(r["action"] == SESSIONS_REVOKE_FAILED_ACTION for r in rows)


@pytest.mark.parametrize(("existing", "step"), _COLLISIONS)
async def test_a_shape_error_on_the_revocation_row_alone_still_revokes_and_returns(
    existing: str, step: str
) -> None:
    """The direction ruled for ``_is_held_write_error`` (BACKLOG #3018 step 4): a store-shape error
    is NOT held, so a store whose audit table refuses the row, such as an engine role without
    INSERT on it, still has its sessions ended and its row noted as refused, and the revocation
    returns rather than raising. A raise there is what would end the reconcile pass. Adding
    ``is_store_shape_error`` to that classifier makes this fail."""
    # Two errors of the same shape, one per failure, as two real statements would raise.
    with_row = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)
    alone = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)
    assert not service_module._is_held_write_error(with_row)
    store = await MessageStore.open(":memory:")
    try:
        service = await _account(store)
        assert len(await store.list_sessions("u1")) == 1
        real_revoke = store.revoke_user_sessions
        real_audit = service._audit

        async def revoke(user_id: str, **kwargs: Any) -> Any:
            if kwargs.get("audit") is not no_audit_row:
                raise with_row  # the row in the revoke's own transaction
            return await real_revoke(user_id, **kwargs)

        async def audit(action: str, **kwargs: Any) -> Any:
            if action == AD_SESSION_REVOKED_ACTION:
                raise alone  # the row on its own
            return await real_audit(action, **kwargs)

        store.revoke_user_sessions = revoke  # type: ignore[method-assign]
        service._audit = audit  # type: ignore[method-assign]
        outcome = await service._apply_reconcile_revocation(
            _disabled(), watermark=None, maps_held=True
        )
        assert outcome == "reported"
        assert await store.list_sessions("u1") == [], "the revoke did not land"
        assert service._reconcile_refused_rows == [AD_SESSION_REVOKED_ACTION]
    finally:
        await store.close()


# --- store.note_audit_chain_read -------------------------------------------------------------------


@pytest.mark.parametrize(("existing", "step"), _COLLISIONS)
def test_a_name_held_by_another_kind_of_object_is_not_tagged_as_row_evidence(
    existing: str, step: str
) -> None:
    exc = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)
    note_audit_chain_read(exc)
    assert AUDIT_CHAIN_READ_NOTE not in getattr(exc, "__notes__", ())


def test_a_sqlite_error_that_is_not_a_shape_is_still_tagged() -> None:
    exc = _not_shape()
    note_audit_chain_read(exc)
    assert AUDIT_CHAIN_READ_NOTE in getattr(exc, "__notes__", ())


# --- audit-verify's walk ---------------------------------------------------------------------------


def _audit_verify_with_a_walk_raising(
    exc: Exception, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[int, str, str]:
    """``audit-verify`` against a real keyed chain whose walk raises ``exc``. Returns the exit code,
    stdout and stderr."""
    monkeypatch.chdir(tmp_path)
    for name in _AT_REST_ENV:
        monkeypatch.delenv(name, raising=False)
    key = generate_key()
    db = tmp_path / "keyed.db"
    _keyed_chain(db, key)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key)

    async def raising(self: MessageStore, **kwargs: object) -> object:
        raise exc

    monkeypatch.setattr(MessageStore, "verify_audit_chain", raising)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(["audit-verify", "--db", str(db)])
    return rc, out.getvalue(), err.getvalue()


@pytest.mark.parametrize(("existing", "step"), _COLLISIONS)
def test_a_name_held_by_another_kind_of_object_stops_audit_verify_as_could_not_start(
    existing: str, step: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exc = _sqlite_error("CREATE TABLE other (a TEXT)", existing, step)
    rc, out, err = _audit_verify_with_a_walk_raising(exc, tmp_path, monkeypatch)
    assert rc == 2, (out, err)
    assert "cannot open the store" in err, err
    assert not out.startswith("FAIL: "), out


def test_a_sqlite_error_that_is_not_a_shape_still_stops_audit_verify_with_a_fail_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rc, out, err = _audit_verify_with_a_walk_raising(_not_shape(), tmp_path, monkeypatch)
    assert rc == 1, (out, err)
    assert out.startswith("FAIL: the audit chain check stopped part way"), out
