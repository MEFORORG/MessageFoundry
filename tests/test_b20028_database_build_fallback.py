# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Where a generic ODBC DATABASE build reads its driver files: BACKLOG #5747.

Engine PR 2815 moved every async connector build off the event loop through ``_build_off_loop``,
so the ``sslca``, ``sslcert`` and ``sslkey`` reads :func:`database._read_driver_file` makes run on
a worker thread. The control below pins that.

One path is still open, and the second test pins it as a known residual, so a fix reads red: a
build the default executor refused at submit runs on the event loop with a WARNING, so on that
path the driver file is read on the loop thread. The fix is not in ``database.py``: it belongs in
``_build_off_loop`` (``pipeline/wiring_runner.py``), which could fall back to a thread of its own
as :func:`messagefoundry.threadhop.to_thread_or_loop` does. When it is built, flip the residual
assertion.

Synthetic certificates only.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.pipeline import wiring_runner
from messagefoundry.transports import database
from messagefoundry.transports.database import _build_odbc_dsn
from tests.test_reload_executor_fallback import _refuse_default_executor

_CONNECTION = "OB_DB_GEN"


@pytest.fixture(autouse=True)
async def _restore_default_executor() -> AsyncIterator[None]:
    """The loop outlives a test, so each test hands back the default executor it found."""
    loop = asyncio.get_running_loop()
    original = getattr(loop, "_default_executor", None)
    yield
    loop._default_executor = original  # type: ignore[attr-defined]


def _ca_file(tmp_path: Path) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca.synthetic.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "ca.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _build(ca: str) -> Callable[[], str]:
    settings: dict[str, Any] = {
        "dialect": "generic",
        "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
        "server": "db.synthetic.test",
        "odbc_params": {"SSLmode": "VERIFY_IDENTITY", "sslca": ca},
    }
    return lambda: _build_odbc_dsn(settings, connection=_CONNECTION)


def _record_reads(monkeypatch: pytest.MonkeyPatch) -> list[threading.Thread]:
    seen: list[threading.Thread] = []
    real = database._read_driver_file

    def recording(*args: Any, **kwargs: Any) -> Any:
        seen.append(threading.current_thread())
        return real(*args, **kwargs)

    monkeypatch.setattr(database, "_read_driver_file", recording)
    return seen


async def test_a_build_reads_its_driver_files_off_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: with a working executor the ``sslca`` read runs on a worker thread."""
    seen = _record_reads(monkeypatch)
    dsn = await wiring_runner._build_off_loop(None, _build(_ca_file(tmp_path)))
    assert "sslca" in dsn.lower()
    assert seen, "the control: the build read the sslca file"
    assert all(t is not threading.current_thread() for t in seen)


async def test_a_build_the_executor_refused_still_reads_its_driver_files_on_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Known residual of #5747, pinned so a fix reads red. The default executor is shut down, so
    ``run_in_executor`` refuses the build at submit and ``_build_off_loop`` runs it on the loop."""
    _refuse_default_executor()
    seen = _record_reads(monkeypatch)
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        await wiring_runner._build_off_loop(None, _build(_ca_file(tmp_path)))
    assert "never began a connector build, so it runs on the event loop" in caplog.text
    assert seen, "the control: the build read the sslca file"
    assert all(t is threading.current_thread() for t in seen), "the residual is fixed: flip this"
