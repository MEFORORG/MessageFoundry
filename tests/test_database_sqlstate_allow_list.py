# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Only an allow-listed driver's ``args[0]`` names a SQLSTATE in text (vault BACKLOG #1661, #8353
items 2 and 4).

pyodbc's error holds ``(sqlstate, message)``; aioodbc raises pyodbc's and has none of its own,
so it is not listed. Every other driver's
``args[0]`` may be its message: asyncpg's, psycopg's, psycopg2's and duckdb's are. The list was a
deny-list naming asyncpg alone, so a psycopg message of five letters or digits, such as an
identifier, printed as a SQLSTATE on the traceback line and in the connector's text. It is an
allow-list now, so an unknown driver names no state from ``args[0]``. A driver's own ``sqlstate``
attribute still names one. Classification by shape is unchanged (#8353 item 1, kept by decision).

Item 4: a withheld driver message reads the same whether or not it had a SQLSTATE's shape.

The tests marked red were red on origin/main 78963cedfe1. All values are synthetic.
"""

from __future__ import annotations

import ast
import sys
import types
from pathlib import Path

import pytest

from messagefoundry import redaction
from messagefoundry.redaction import driver_sqlstate_of, safe_traceback
from messagefoundry.transports import database
from messagefoundry.transports.base import NegativeAckError
from tests._fake_dbapi_driver import PYODBC_STAND_INS

_VALUE = "MRN42"  # five characters of the SQLSTATE alphabet, as an identifier can be
_PLAIN = "mrn 42"  # the same value with no SQLSTATE's shape


def _driver_module(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Stand in a DB-API 2.0 module named ``name``, unless a real one is loaded."""
    if name not in sys.modules:
        module = types.ModuleType(name)
        module.apilevel = "2.0"  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, name, module)


def _error_class(module: str) -> type[Exception]:
    return type("DriverError", (Exception,), {"__module__": module})


def _line(exc: BaseException) -> str:
    return safe_traceback((type(exc), exc, None))


#: Drivers whose ``args[0]`` is their message, by the module their errors are defined in, and the
#: top-level package the DB-API ``apilevel`` is read from. Shapes read from each project's
#: documentation, not from an installed copy: none is installed in this venv.
_MESSAGE_IN_ARGS = [
    pytest.param("psycopg.errors", "psycopg", id="psycopg"),
    pytest.param("psycopg2.errors", "psycopg2", id="psycopg2"),
    pytest.param("duckdb", "duckdb", id="duckdb"),
    pytest.param(
        "synthetic_unlisted_dbapi_driver", "synthetic_unlisted_dbapi_driver", id="unknown"
    ),
]


@pytest.mark.parametrize(("module", "package"), _MESSAGE_IN_ARGS)
def test_an_unlisted_drivers_message_is_never_named_as_a_sqlstate(
    monkeypatch: pytest.MonkeyPatch, module: str, package: str
) -> None:
    """Red on main: the deny-list named asyncpg alone, so ``args[0]`` of any other driver printed
    as ``[MRN42] [driver message withheld]`` on the traceback line and ``[MRN42]`` on the
    connector's log line and stored error. Classification still reads the shape, as on main."""
    _driver_module(monkeypatch, package)
    exc = _error_class(module)(_VALUE)
    assert redaction.raised_by_a_driver(exc)
    assert driver_sqlstate_of(exc) is None
    assert _VALUE not in _line(exc)
    assert "DriverError: [driver message withheld]" in _line(exc)
    assert database._log_sqlstate(exc) == _VALUE  # classified by shape, unchanged
    assert database._shown_state(_VALUE, exc) is None
    assert database._safe_db_error(exc) == "DriverError [driver message withheld]"
    refused = database._send_refusal(_VALUE, exc)
    assert isinstance(refused, NegativeAckError)
    assert str(refused) == "database rejected the statement [SQLSTATE withheld]"
    assert refused.code == "db"


def test_a_sqlstate_attribute_still_names_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control: psycopg's ``sqlstate`` attribute, as asyncpg's, still names the state. psycopg2
    has no such attribute (its state is ``pgcode``), so its errors name none."""
    _driver_module(monkeypatch, "psycopg")
    exc = _error_class("psycopg.errors")(f"duplicate key ({_VALUE})")
    exc.sqlstate = "23505"  # type: ignore[attr-defined]
    assert driver_sqlstate_of(exc) == "23505"
    assert "[23505] [driver message withheld]" in _line(exc)
    assert database._safe_db_error(exc) == "DriverError [23505]"


def test_pyodbcs_args_still_name_its_sqlstate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control: pyodbc's ``(sqlstate, message)`` still names its state, and never its message."""
    _driver_module(monkeypatch, "pyodbc")
    exc = _error_class("pyodbc")("23000", f"duplicate key ({_VALUE}) (2627) (SQLExecDirectW)")
    assert driver_sqlstate_of(exc) == "23000"
    assert "[23000] [driver message withheld]" in _line(exc)
    assert _VALUE not in _line(exc)
    assert database._safe_db_error(exc) == "DriverError [23000] driver error 2627"


def test_the_real_pyodbc_error_is_on_the_allow_list() -> None:
    """Every test above builds a class named for pyodbc; this reads the installed driver's own,
    so a pyodbc whose classes report another module fails here, not as every SQLSTATE withheld.
    Runs where the ``sqlserver`` extra is installed."""
    pyodbc = pytest.importorskip("pyodbc")
    exc = pyodbc.IntegrityError("23000", f"duplicate key ({_VALUE})")
    assert redaction.args_hold_a_sqlstate(exc)
    assert driver_sqlstate_of(exc) == "23000"


def _shipped_allow_list() -> set[str]:
    """``_SQLSTATE_IN_ARGS_DRIVERS`` as ``redaction.py`` assigns it, not as the conftest's session
    fixture has widened it for the tests' stand-ins."""
    tree = ast.parse(Path(redaction.__file__).read_text(encoding="utf-8"))
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and [getattr(t, "id", None) for t in node.targets] == ["_SQLSTATE_IN_ARGS_DRIVERS"]
            and isinstance(node.value, ast.Call)
        ):
            return set(ast.literal_eval(node.value.args[0]))
    raise AssertionError("_SQLSTATE_IN_ARGS_DRIVERS is not assigned in redaction.py")


def test_the_shipped_allow_list_is_pyodbc_alone() -> None:
    """Pin: the member has a shape test above. A new member needs evidence that its ``args[0]``
    is a SQLSTATE; the conftest adds only the tests' stand-ins."""
    assert _shipped_allow_list() == {"pyodbc"}
    widened = redaction._SQLSTATE_IN_ARGS_DRIVERS
    assert widened - PYODBC_STAND_INS == {"pyodbc"}


def test_a_class_that_cannot_be_read_names_no_sqlstate_from_args() -> None:
    """The allow-list test fails closed: a class whose MRO raises is not pyodbc's."""

    class _Meta(type):
        @property
        def __mro__(cls) -> tuple[type, ...]:
            raise RuntimeError("unclassable")

    unreadable = _Meta("Unreadable", (Exception,), {})
    assert not redaction.args_hold_a_sqlstate(unreadable("23000"))


# --- #8353 item 4: a withheld message does not show whether it was SQLSTATE-shaped -----------


def test_a_withheld_driver_message_reads_the_same_shaped_or_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red on main: a driver error whose shaped ``args[0]`` was withheld printed
    ``[message withheld]``, and one with no such shape ``[driver message withheld]``, so the line
    said which the message was."""
    _driver_module(monkeypatch, "psycopg")
    kind = _error_class("psycopg.errors")
    shaped, plain = kind(_VALUE), kind(_PLAIN)
    assert database._safe_db_error(shaped) == database._safe_db_error(plain)
    assert database._credential_free_detail(shaped) == database._credential_free_detail(plain)
    assert database._poll_log_line(shaped, under=False) == database._poll_log_line(
        plain, under=False
    )


def test_the_credential_free_detail_does_not_show_a_shaped_value() -> None:
    """Red on main: ``KeyError('MRN42')`` gave ``KeyError [message withheld]`` and
    ``KeyError('mrn 42')`` gave ``KeyError``. Both are named by type alone now."""
    assert database._credential_free_detail(KeyError(_VALUE)) == "KeyError"
    assert database._credential_free_detail(KeyError(_PLAIN)) == "KeyError"
