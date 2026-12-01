# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8221: pins on the write-with-row helpers of ``auth.service`` (BACKLOG #2221, #3018).

* Item 22 and 24: ``_is_held_write_error`` sorts a store shape error that the audit-write tuple
  names as a store refusal, not as a held error, the direction item 22 keeps: on a store whose
  engine role lacks INSERT on ``audit_log``, a held error would raise out of the reconciler's
  revocation and end the pass at its first account. Adding ``or is_store_shape_error(exc)`` to the
  classifier fails the shape tests here. Each case is a SQLite shape error, and a server driver's
  denied permission (SQLSTATE 42501, as asyncpg names it on its ``sqlstate``) under a stand-in
  class added to the tuple the service reads, since this leg may not have a server driver.
* Item 21: a role change whose post-commit revoke raises keeps its ``user.roles_changed`` row,
  which committed in the role write's own transaction.
* Item 10: ``_hold`` returns the first held error, else the one passed after it, so the caller in
  ``_apply_reconcile_revocation`` needs no ``or`` fallback.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry.auth import service as service_module
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.base import audit_write_errors, is_store_shape_error
from messagefoundry.store.store import MessageStore
from tests.test_shape_error_callers_6720 import _not_shape, _revoke_raising, _sqlite_error


class _ServerDriverError(Exception):
    """Stands in for asyncpg's error base, which this leg may not have installed."""


@pytest.fixture
def _server_driver_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """The audit-write tuple the service reads, with the stand-in added as an installed driver's
    class would be."""
    real = audit_write_errors()
    monkeypatch.setattr(service_module, "audit_write_errors", lambda: (*real, _ServerDriverError))


def _service_tuple() -> tuple[type[Exception], ...]:
    """The audit-write tuple as the service module reads it, a patch included."""
    errors: Callable[[], tuple[type[Exception], ...]] = vars(service_module)["audit_write_errors"]
    return errors()


def _sqlite_shape() -> Exception:
    return _sqlite_error("SELECT * FROM audit_log_gone")


def _server_denial() -> Exception:
    exc = _ServerDriverError("permission denied for table audit_log")
    exc.sqlstate = "42501"  # type: ignore[attr-defined]
    return exc


_SHAPES: list[Callable[[], Exception]] = [_sqlite_shape, _server_denial]


def _checked(make: Callable[[], Exception]) -> Exception:
    """A fresh shape error of a type the service's audit-write tuple names (both checked)."""
    exc = make()
    assert is_store_shape_error(exc), str(exc)
    assert isinstance(exc, _service_tuple()), type(exc)
    return exc


@pytest.mark.usefixtures("_server_driver_named")
@pytest.mark.parametrize("make", _SHAPES, ids=lambda f: f.__name__)
def test_a_store_shape_error_is_not_a_held_write_error(make: Callable[[], Exception]) -> None:
    assert not service_module._is_held_write_error(_checked(make))
    # Control: the same classifier holds an error the refusal tuple does not name.
    assert service_module._is_held_write_error(TypeError("a bug"))


async def _row_raising(first: Exception, lost: Exception) -> tuple[Any, list[bool], list[str]]:
    """``_write_with_row`` where the write with its row raises ``first``, the retry without the
    row lands, and the row written on its own raises ``lost``. Returns what it returned, the
    writes tried, and the actions paged."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        paged: list[str] = []
        tries: list[bool] = []

        async def write(with_row: bool) -> bool:
            tries.append(with_row)
            if with_row:
                raise first
            return True

        async def write_row(_result: bool) -> None:
            raise lost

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
    return out, tries, paged


@pytest.mark.usefixtures("_server_driver_named")
@pytest.mark.parametrize("make", _SHAPES, ids=lambda f: f.__name__)
async def test_a_shape_error_on_the_row_is_paged_as_refused_and_not_held(
    make: Callable[[], Exception],
) -> None:
    first, lost = _checked(make), _checked(make)
    out, tries, paged = await _row_raising(first, lost)
    assert tries == [True, False]
    assert out.result is True and out.retried and not out.written
    assert out.held is None, "a shape error was held, so the caller would raise it"
    assert out.refused is lost and lost.__cause__ is first
    assert paged == ["auth.ad_roles_resynced"]


async def test_a_defect_on_the_row_is_held_and_not_paged() -> None:
    """Control through the same helper: an error the refusal tuple does not name is held for the
    caller to raise, and nothing is paged."""
    first, lost = TypeError("first"), TypeError("lost")
    out, tries, paged = await _row_raising(first, lost)
    assert tries == [True, False]
    assert out.result is True and out.retried and not out.written
    assert out.held is first and out.refused is None
    assert paged == []


async def test_a_raising_post_commit_revoke_keeps_the_role_change_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``set_roles`` commits ``user.roles_changed`` in the role write's transaction (BACKLOG
    #2221), so a post-commit revoke that raises on every attempt leaves the row."""
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BACKOFF_SECONDS", 0.0)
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


def test_a_sqlite_shape_error_is_the_sqlite_kind() -> None:
    """Control for the SQLite case: SQLite's generic code, so the shape test reads its message."""
    exc = _sqlite_shape()
    assert isinstance(exc, sqlite3.OperationalError)
    assert exc.sqlite_errorcode & 0xFF == sqlite3.SQLITE_ERROR
