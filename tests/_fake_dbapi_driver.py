# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A stand-in DB-API 2.0 driver for tests that fake a driver's error.

:func:`messagefoundry.redaction.raised_by_a_driver` counts an exception class whose module, or a
package above it, declares the DB-API ``apilevel``, and only such an error is read for a SQLSTATE
(vault BACKLOG #1661; engine PR 3150, finding 1). This module declares it, so every class here is a
driver's. A fake cursor that raised ``Exception("08S01", ...)`` stood in for pyodbc's error; it now
raises :class:`DriverError`, which carries the same arguments.

Only pyodbc's error names a SQLSTATE from ``args[0]`` (``redaction._SQLSTATE_IN_ARGS_DRIVERS``,
vault BACKLOG #8353 item 2), so the conftest adds :data:`PYODBC_STAND_INS` to that allow-list for
the session: this module, under the ``tests`` package, and the synthetic driver modules some test
files build for pyodbc's shape. A test of a driver that is NOT pyodbc names a module outside it.
"""

from __future__ import annotations

#: The DB-API 2.0 marker that makes this module a driver's.
apilevel = "2.0"

#: Top-level package names whose driver errors the tests read as pyodbc's, ``args[0]`` a SQLSTATE:
#: this module's package, and the modules ``tests/test_database_driver_error_text.py`` and
#: ``tests/test_b611_database_connector.py`` build. Matching is by top-level package, so the whole
#: ``tests`` package counts; this module is the only one in it that declares ``apilevel``, so it
#: is the only one whose classes are a driver's. A fake of any other driver lives outside it.
PYODBC_STAND_INS = frozenset({"tests", "synthetic_w5_dbapi_driver", "b611_fake_driver"})


class DriverError(Exception):
    """pyodbc's shape: ``args[0]`` the SQLSTATE, ``args[1]`` the driver's message."""


class RuntimeDriverError(RuntimeError):
    """:class:`DriverError`'s shape on a ``RuntimeError`` base, for a fake that raised one."""


class ConnectionDriverError(ConnectionError):
    """:class:`DriverError`'s shape on a ``ConnectionError`` base, for a fake that raised one."""


__all__ = [
    "PYODBC_STAND_INS",
    "ConnectionDriverError",
    "DriverError",
    "RuntimeDriverError",
    "apilevel",
]
