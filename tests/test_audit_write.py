# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The one fail-soft audit write (vault BACKLOG #2260): it logs a store refusal at ERROR and swallows
it, raises a defect when the caller asks, and lets a cancellation through. The call sites that
promise nothing escapes are pinned here too, since dropping their ``defects=()`` would pass every
other test."""

from __future__ import annotations

import ast
import asyncio
import logging
import sqlite3
import sys
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, cast

import pytest

from messagefoundry import integrity as integrity_module
from messagefoundry import redaction
from messagefoundry.api import app as app_module
from messagefoundry.api import approvals as approvals_module
from messagefoundry.api import tls as tls_module
from messagefoundry.api.approvals import ApprovalGate
from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS, write_audit_soft
from messagefoundry.auth import service as auth_service_module
from messagefoundry.config.fingerprint import ConfigDirMissing
from messagefoundry.store.base import (
    audit_write_errors,
    sealed_read_errors,
    store_call_errors,
)
from tests._ast_sites import call_sites, parse_source
from tests._log_absence import assert_capture_sees

_LOG = logging.getLogger("tests.audit_write")
_ENGINE = Path(__file__).resolve().parents[1] / "messagefoundry"


def _raising(exc: BaseException) -> Callable[[], Awaitable[None]]:
    async def write() -> None:
        raise exc

    return write


async def _ok() -> None:
    return None


def test_a_written_row_returns_true_and_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG, logger=_LOG.name):
        assert asyncio.run(
            write_audit_soft(_ok, log=_LOG, message="lost %s", args=("row",), defects=())
        )
        # Inside the act's capture, at its level (vault BACKLOG #3766 item 28).
        assert_capture_sees(caplog, _LOG, logging.DEBUG)
    # Only this logger: asyncio.run may log its selector at DEBUG, depending on the root level.
    assert [r for r in caplog.records if r.name == _LOG.name] == []


async def _caller_named_like_a_call_site() -> bool:
    return await write_audit_soft(
        _raising(OSError("audit log full")),
        log=_LOG,
        message="lost %s row: %s",
        args=("config_reload", "detail"),
        defects=AUDIT_WRITE_DEFECTS,
    )


def test_a_store_refusal_is_logged_at_error_and_swallowed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR, logger=_LOG.name):
        written = asyncio.run(_caller_named_like_a_call_site())
    assert written is False
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    assert record.getMessage() == "lost config_reload row: detail"
    assert record.exc_info is not None and isinstance(record.exc_info[1], OSError)
    # The record names the call site, not the helper, as it did before the copies were merged.
    assert record.funcName == "_caller_named_like_a_call_site"


def test_callable_args_are_read_only_on_a_failure(caplog: pytest.LogCaptureFixture) -> None:
    seen: list[str] = []
    built: str | None = None

    async def write() -> None:
        nonlocal built
        built = "half-built"
        raise RuntimeError("store refused")

    def args() -> tuple[object, ...]:
        seen.append("read")
        return (built,)

    assert asyncio.run(write_audit_soft(_ok, log=_LOG, message="%s", args=args, defects=()))
    assert seen == []
    with caplog.at_level(logging.ERROR, logger=_LOG.name):
        assert not asyncio.run(
            write_audit_soft(write, log=_LOG, message="lost %s", args=args, defects=())
        )
    assert seen == ["read"]
    assert caplog.records[-1].getMessage() == "lost half-built"


@pytest.mark.parametrize(
    "defect", [NotImplementedError(), RecursionError(), sqlite3.ProgrammingError()]
)
def test_a_defect_is_raised_not_logged(defect: Exception, caplog: pytest.LogCaptureFixture) -> None:
    assert isinstance(defect, AUDIT_WRITE_DEFECTS)
    # RuntimeError, the parent of the first two, is in the catch, so the defect check must win.
    with caplog.at_level(logging.ERROR, logger=_LOG.name), pytest.raises(type(defect)):
        asyncio.run(
            write_audit_soft(
                _raising(defect),
                log=_LOG,
                message="lost",
                errors=(RuntimeError, sqlite3.Error),
                defects=AUDIT_WRITE_DEFECTS,
            )
        )
    assert caplog.records == []


def test_defects_empty_swallows_a_defect_too(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR, logger=_LOG.name):
        written = asyncio.run(
            write_audit_soft(_raising(NotImplementedError()), log=_LOG, message="lost", defects=())
        )
    assert written is False
    assert len(caplog.records) == 1


def test_a_fault_outside_the_catch_escapes(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR, logger=_LOG.name), pytest.raises(ValueError):
        asyncio.run(
            write_audit_soft(
                _raising(ValueError("not a store refusal")),
                log=_LOG,
                message="lost",
                errors=(OSError,),
                defects=(),
            )
        )
    assert caplog.records == []


def test_a_cancellation_propagates() -> None:
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            write_audit_soft(
                _raising(asyncio.CancelledError()), log=_LOG, message="lost", defects=()
            )
        )


# --- call sites that promise nothing escapes ---------------------------------------------------


def _engine_whose_audit_raises(exc: Exception) -> Any:
    async def record_audit(*_a: object, **_k: object) -> None:
        raise exc

    return SimpleNamespace(
        store=SimpleNamespace(record_audit=record_audit),
        coordinator=SimpleNamespace(node_id="node-a"),
    )


def test_a_reload_row_defect_after_the_swap_reports_the_audit_step(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A raise here would turn a reload that ran into a 500 (BACKLOG #1940)."""
    engine = _engine_whose_audit_raises(NotImplementedError())
    with caplog.at_level(logging.ERROR, logger=app_module._log.name):
        failures = asyncio.run(
            app_module._record_reload_audit(
                engine,
                actor="alice",
                failed_steps=["references"],
                loaded=None,
            )
        )
    assert failures == ["references", app_module._RELOAD_AUDIT_STEP]
    [record] = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert record.funcName == "_record_reload_audit"


def test_a_refused_reload_row_defect_still_answers_the_refusal() -> None:
    engine = _engine_whose_audit_raises(sqlite3.ProgrammingError())
    status, _answer = asyncio.run(
        app_module._audit_refused_reload(
            engine, ConfigDirMissing("gone"), actor="alice", requested="/x", dry_run=False
        )
    )
    assert status == 404


def test_a_gate_row_defect_is_logged_and_paged(caplog: pytest.LogCaptureFixture) -> None:
    """Some gate rows are written after a release executed; a raise would skip the page."""
    paged: list[tuple[str, str]] = []

    async def record_audit(*_a: object, **_k: object) -> None:
        raise RecursionError

    gate = object.__new__(ApprovalGate)
    gate._store = cast(Any, SimpleNamespace(record_audit=record_audit))
    gate._alert_sink = cast(
        Any,
        SimpleNamespace(audit_write_failed=lambda name, *, action: paged.append((name, action))),
    )
    with caplog.at_level(logging.ERROR, logger=approvals_module.log.name):
        asyncio.run(
            gate._record_audit_soft(
                "a1", "approval.too_early", actor="bob", detail="{}", client=None, context="refused"
            )
        )
    assert paged == [("approval:a1", "approval.too_early")]
    [record] = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert record.getMessage() == (
        "approval a1: refused, but its approval.too_early audit row failed. Lost detail: {}"
    )


def test_an_integrity_row_defect_still_pages_the_drift(caplog: pytest.LogCaptureFixture) -> None:
    drifts: list[str] = []
    engine = _engine_whose_audit_raises(NotImplementedError())
    sink = SimpleNamespace(integrity_drift=lambda label, **_k: drifts.append(label))
    with caplog.at_level(logging.ERROR, logger=integrity_module.log.name):
        asyncio.run(
            integrity_module._record_and_alert(
                engine.store,
                cast(Any, sink),
                detail={},
                label="engine",
                reason="drift",
                drift_count=1,
            )
        )
    assert drifts == ["engine"]
    assert any(r.funcName == "_record_and_alert" for r in caplog.records)


def test_a_tls_replacement_row_defect_does_not_stop_the_start() -> None:
    engine = _engine_whose_audit_raises(sqlite3.ProgrammingError())
    event = SimpleNamespace(audit_detail=lambda: "{}")
    asyncio.run(tls_module.record_generated_pair_replacements(engine.store, [cast(Any, event)] * 2))


def _soft_write_messages() -> list[str]:
    """Every literal ``message=`` passed to :func:`write_audit_soft` in the engine package."""
    found: list[str] = []
    for path in sorted(_ENGINE.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "write_audit_soft(" not in text:
            continue
        for call in call_sites(parse_source(text), "write_audit_soft", bare_only=True):
            found.extend(ast.literal_eval(kw.value) for kw in call.keywords if kw.arg == "message")
    return found


def test_the_soft_write_messages_survive_the_console_and_redaction() -> None:
    """The log-text gates read a logger method's first argument, so they cannot see a message that
    reaches the log through this helper. This holds those messages to two of the same rules: a
    stock cp1252 console can print them, and the PHI name heuristic leaves them whole."""
    messages = _soft_write_messages()
    # CONTROL: the nine call sites this module replaced. A scan that finds none proves nothing.
    assert len(messages) >= 9
    for message in messages:
        assert message.encode("cp1252", "replace").decode("cp1252") == message, message
        assert redaction.redact(message) == message, message


class _PyodbcError(Exception):
    """A stand-in for pyodbc's ``Error`` root, for a venv without pyodbc."""


class _PyodbcDatabaseError(_PyodbcError):
    pass


class _PyodbcInterfaceError(_PyodbcError):
    """Beside ``DatabaseError``, not under it, as in pyodbc: a failed login (28000)."""


@pytest.fixture
def fake_pyodbc(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    """A stand-in ``pyodbc`` module with pyodbc's error tree, imported the way the store's guarded
    imports read it. The cached catch sets are cleared on the way in and out, so each is rebuilt
    once against the stand-in and once without it."""
    module = ModuleType("pyodbc")
    module.Error = _PyodbcError  # type: ignore[attr-defined]
    module.DatabaseError = _PyodbcDatabaseError  # type: ignore[attr-defined]
    module.InterfaceError = _PyodbcInterfaceError  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pyodbc", module)
    caches = (
        audit_write_errors,
        store_call_errors,
        sealed_read_errors,
        auth_service_module._session_write_errors,
        auth_service_module._passkey_read_errors,
    )
    for cached in caches:
        cached.cache_clear()
    yield module
    for cached in caches:
        cached.cache_clear()


def test_the_audit_write_catch_set_takes_the_driver_roots(fake_pyodbc: ModuleType) -> None:
    """BACKLOG #3403: the shared catch set reaches the driver roots ``store_call_errors`` stops
    beneath. ``sqlite3.InterfaceError`` is not a ``DatabaseError``, and pyodbc raises its ``Error``
    root for a deadlock victim and its ``InterfaceError`` for a failed re-login. CONTROL: the
    narrower set really misses them, so the widening is what catches them."""
    caught = audit_write_errors()
    narrow = store_call_errors()
    for exc in (sqlite3.InterfaceError(), _PyodbcError("40001"), _PyodbcInterfaceError("28000")):
        assert isinstance(exc, caught), exc
        assert not isinstance(exc, narrow), exc
    assert not isinstance(TypeError(), caught)


def test_every_audit_write_defect_is_inside_the_catch_set() -> None:
    """A defect a caller re-raises must be one the catch set would otherwise take, or passing
    ``defects=AUDIT_WRITE_DEFECTS`` would change nothing and a defect class could drop out of view
    unnoticed. ``write_audit_soft`` tries ``defects`` first, so these still raise."""
    for defect in AUDIT_WRITE_DEFECTS:
        assert issubclass(defect, audit_write_errors()), defect


def test_the_auth_service_and_the_alert_rules_row_share_one_catch_set() -> None:
    """BACKLOG #3403: neither file keeps a private copy of the old audit-write catch set, the
    function or its inlined tuple, beside the shared one. It checks those known shapes, not every
    way to spell a catch set."""
    copies = (
        "def _audit_write_errors",
        "(CipherError, *store_call_errors())",
        "(*store_call_errors(), CipherError)",
    )
    for name in ("auth/service.py", "api/app.py"):
        text = (_ENGINE / name).read_text(encoding="utf-8")
        assert not [c for c in copies if c in text], name
        assert "audit_write_errors()" in text, name
