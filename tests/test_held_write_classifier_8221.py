# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8221: pins on the write-with-row helpers of ``auth.service`` (BACKLOG #2221, #3018).

* Item 22 and 24: ``_is_held_write_error`` sorts a store shape error that the audit-write tuple
  names as a store refusal, not as a held error. That is the ruled direction: on a store whose
  engine role lacks INSERT on ``audit_log``, a held error would raise out of the reconciler's
  revocation and end the pass at its first account. Re-adding ``or is_store_shape_error(exc)`` to
  the classifier fails both tests here.
* Item 21: a role change whose post-commit revoke raises keeps its ``user.roles_changed`` row,
  which committed in the role write's own transaction.
* Item 10: ``_hold`` returns the first held error, else the one passed after it, so the caller in
  ``_apply_reconcile_revocation`` needs no ``or`` fallback.
"""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest

from messagefoundry.auth import service as service_module
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.base import audit_write_errors, is_store_shape_error
from messagefoundry.store.store import MessageStore
from tests.test_shape_error_callers_6720 import _not_shape, _revoke_raising, _sqlite_error


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BACKOFF_SECONDS", 0.0)


def _shape_error() -> sqlite3.OperationalError:
    """A real SQLite store shape error, of a type the audit-write tuple names (both checked)."""
    exc = _sqlite_error("SELECT * FROM audit_log_gone")
    assert is_store_shape_error(exc), str(exc)  # control: it is a shape error
    assert isinstance(exc, audit_write_errors())  # control: the store's refusal tuple names it
    return exc


def test_a_store_shape_error_is_not_a_held_write_error() -> None:
    assert not service_module._is_held_write_error(_shape_error())
    # Control: the same classifier holds an error the refusal tuple does not name.
    assert service_module._is_held_write_error(TypeError("a bug"))


async def test_a_shape_error_on_the_row_is_paged_as_refused_and_not_held() -> None:
    """The write with its row raises a shape error, the retry without the row lands, and the row
    written on its own raises it again: the change counts, the row is refused and paged, and
    nothing is held for the caller to raise."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        shape = _shape_error()
        paged: list[str] = []
        tries: list[bool] = []

        async def write(with_row: bool) -> bool:
            tries.append(with_row)
            if with_row:
                raise shape
            return True

        async def write_row(_result: bool) -> None:
            raise shape

        out = await service._write_with_row(
            write,
            write_row,
            action="auth.ad_roles_resynced",
            actor="bob",
            where="test",
            on_refused=paged.append,
            landed=bool,
        )
    finally:
        await store.close()
    assert tries == [True, False]
    assert out.result is True and out.retried and not out.written
    assert out.held is None, "a shape error was held, so the caller would raise it"
    assert out.refused is shape
    assert paged == ["auth.ad_roles_resynced"]


async def test_a_raising_post_commit_revoke_keeps_the_role_change_row() -> None:
    calls, rows = await _revoke_raising(_not_shape())
    assert calls == service_module._POST_COMMIT_REVOKE_ATTEMPTS
    changed = [r for r in rows if r["action"] == "user.roles_changed"]
    assert len(changed) == 1, [r["action"] for r in rows]
    assert '"operator"' in str(changed[0]["detail"])


def test_hold_returns_the_first_held_error_and_names_the_second() -> None:
    first, second = RuntimeError("first"), ValueError("second")
    assert service_module._hold(None, second) is second
    held: Any = service_module._hold(first, second)
    assert held is first
    assert any("ValueError" in note for note in held.__notes__)
