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
the session. The classes here report their module as :data:`STAND_IN_MODULE`, a top-level name of
their own registered in ``sys.modules`` as this module, so the widening names this stand-in and
not the whole ``tests`` package.
"""

from __future__ import annotations

import sys

#: The DB-API 2.0 marker that makes this module a driver's.
apilevel = "2.0"

#: The top-level module name this stand-in's classes report, read as pyodbc's for the session.
STAND_IN_MODULE = "pyodbc_stand_in"
sys.modules.setdefault(STAND_IN_MODULE, sys.modules[__name__])

#: Top-level module names whose errors the tests read as pyodbc's, ``args[0]`` a SQLSTATE: this
#: stand-in, and the synthetic modules ``tests/test_database_driver_error_text.py`` and
#: ``tests/test_b611_database_connector.py`` build for pyodbc's shape. The allow-list reads only
#: the error's exact type's module, so a test subclass of :class:`DriverError` that stands in for
#: pyodbc sets ``__module__ = STAND_IN_MODULE`` itself; one that does not is read as no pyodbc
#: error. A fake of any other driver is built under a module name not listed here.
PYODBC_STAND_INS = frozenset({STAND_IN_MODULE, "synthetic_w5_dbapi_driver", "b611_fake_driver"})


class DriverError(Exception):
    """pyodbc's shape: ``args[0]`` the SQLSTATE, ``args[1]`` the driver's message."""

    __module__ = STAND_IN_MODULE


class RuntimeDriverError(RuntimeError):
    """:class:`DriverError`'s shape on a ``RuntimeError`` base, for a fake that raised one."""

    __module__ = STAND_IN_MODULE


class ConnectionDriverError(ConnectionError):
    """:class:`DriverError`'s shape on a ``ConnectionError`` base, for a fake that raised one."""

    __module__ = STAND_IN_MODULE


__all__ = [
    "PYODBC_STAND_INS",
    "STAND_IN_MODULE",
    "ConnectionDriverError",
    "DriverError",
    "RuntimeDriverError",
    "apilevel",
]
