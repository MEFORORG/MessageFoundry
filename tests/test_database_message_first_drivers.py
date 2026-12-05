# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Drivers whose error holds its MESSAGE in ``args[0]`` (vault BACKLOG #1661).

psycopg, psycopg2 and DuckDB raise their errors with the driver's message as the first argument,
as asyncpg does, never a SQLSTATE. A message of five digits or uppercase letters, such as an
identifier the statement carried, read as a SQLSTATE, so it printed on the traceback line, in
``safe_exc``, in the DATABASE connector's log line and in its delivery error. And a withheld
message rendered differently when it had a SQLSTATE's shape, so the line told a reader that much
about the text it withheld.

Each test was red on the code before its fix, except where its docstring calls it a control. All
values are synthetic.
"""

from __future__ import annotations

import sys
import types
from collections.abc import Iterator

import pytest

from messagefoundry.redaction import safe_exc, safe_traceback
from messagefoundry.transports import database

#: A value of a SQLSTATE's shape that a driver's message could be: five uppercase letters and digits.
_VALUE = "MRN42"

#: (driver package, the module its error class reports). ``_duckdb`` is the extension module a
#: DuckDB build may define its error classes in; that case was added with its fix, so it has no
#: red run before it.
_MESSAGE_FIRST = [
    ("psycopg2", "psycopg2.errors"),
    ("psycopg", "psycopg.errors"),
    ("duckdb", "duckdb"),
    ("_duckdb", "_duckdb"),
]
_MESSAGE_FIRST_IDS = ["psycopg2", "psycopg", "duckdb", "_duckdb"]


def _driver_class(package: str, module: str) -> type[Exception]:
    """An error class from ``module``, which belongs to the driver package ``package``."""
    return type(f"{package.title()}Error", (Exception,), {"__module__": module})


@pytest.fixture
def driver_package(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Iterator[str]:
    """The package named by the test's parameter, stood up as a DB-API 2.0 driver."""
    package: str = request.param
    module = types.ModuleType(package)
    module.apilevel = "2.0"  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, package, module)
    yield package


def _error(package: str, module: str, *args: object) -> Exception:
    try:
        raise _driver_class(package, module)(*args)
    except Exception as caught:  # noqa: BLE001 - only to give it a traceback
        return caught


@pytest.mark.parametrize(
    ("driver_package", "module"),
    _MESSAGE_FIRST,
    indirect=["driver_package"],
    ids=_MESSAGE_FIRST_IDS,
)
def test_a_message_of_sqlstate_shape_is_not_printed(driver_package: str, module: str) -> None:
    """The traceback line, ``safe_exc``, the connector's log line and its delivery error all named
    ``[MRN42]`` as the error's SQLSTATE."""
    exc = _error(driver_package, module, _VALUE)
    assert _VALUE not in safe_traceback((type(exc), exc, exc.__traceback__))
    assert _VALUE not in safe_exc(exc)
    assert _VALUE not in database._safe_db_error(exc)
    state = database._sqlstate(exc)
    if state is not None:  # classified by shape, as the connector classifies every error
        assert _VALUE not in str(database._send_refusal(state, exc))


@pytest.mark.parametrize(
    ("driver_package", "module"),
    _MESSAGE_FIRST,
    indirect=["driver_package"],
    ids=_MESSAGE_FIRST_IDS,
)
def test_a_withheld_message_reads_the_same_whatever_its_shape(
    driver_package: str, module: str
) -> None:
    """The connector's log line withheld both messages, but under two different labels, so the
    line said which one had a SQLSTATE's shape."""
    shaped = _error(driver_package, module, _VALUE)
    prose = _error(driver_package, module, "duplicate key value violates unique constraint")
    assert database._safe_db_error(shaped) == database._safe_db_error(prose)
    assert safe_exc(shaped) == safe_exc(prose)
    # The connect, probe and lookup failures' text, added with its fix, so no red run before it.
    assert database._credential_free_detail(shaped) == database._credential_free_detail(prose)


def test_an_asyncpg_withheld_message_reads_the_same_whatever_its_shape() -> None:
    """The same tell on asyncpg, whose message was already never NAMED as a SQLSTATE: a message of
    a SQLSTATE's shape rendered as ``[message withheld]`` and any other as ``[driver message
    withheld]``."""
    shaped = _error("asyncpg", "asyncpg.exceptions", _VALUE)
    prose = _error("asyncpg", "asyncpg.exceptions", "invalid input for query argument $1")
    assert _VALUE not in database._safe_db_error(shaped)
    assert database._safe_db_error(shaped) == database._safe_db_error(prose)
    assert database._credential_free_detail(shaped) == database._credential_free_detail(prose)


@pytest.mark.parametrize(
    "driver_package", ["psycopg"], indirect=["driver_package"], ids=["psycopg"]
)
def test_a_sqlstate_attribute_is_still_named(driver_package: str) -> None:
    """Control: psycopg names its state in a ``sqlstate`` attribute, which is still read, and the
    message beside it is still withheld."""
    exc = _error(driver_package, "psycopg.errors", _VALUE)
    exc.sqlstate = "23505"  # type: ignore[attr-defined]
    line = safe_traceback((type(exc), exc, exc.__traceback__))
    assert "[23505]" in line
    assert _VALUE not in line
    assert "[23505]" in database._safe_db_error(exc)
    assert _VALUE not in database._safe_db_error(exc)


def test_a_pyodbc_shaped_sqlstate_is_still_named() -> None:
    """Control: a driver whose ``args[0]`` IS its SQLSTATE, as pyodbc's is, still names it."""
    from tests._fake_dbapi_driver import DriverError

    exc = DriverError("23000", "synthetic message")
    assert "[23000]" in safe_exc(exc)
    assert "[23000]" in database._safe_db_error(exc)
