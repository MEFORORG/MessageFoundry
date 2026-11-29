# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Each new pool connection of a generic DATABASE lane re-checks its ``odbc_params`` ``sslca``
before the driver reads it (vault BACKLOG #3090, step 7).

Before this the lane check judged the file when the lane was built, and the pool's later
connects, at its first fill, at a grow and at a replacement, handed the driver the file with no
check. Now the pool's executor runs the lane check's own judgement, with no store, on the worker
thread right before ``pyodbc.connect`` (``transports.database._CaGatedExecutor``).

``aioodbc`` and ``pyodbc`` are the optional ``sqlserver`` extra, so recording modules stand in for
them through ``sys.modules``, as ``tests/test_store_pin_connect_refusal.py`` does. The stand-in
``create_pool`` submits its connect as aioodbc 0.5.0 does, a ``functools.partial`` of
``pyodbc.connect`` through ``run_in_executor``. The canary at the end drives the installed aioodbc
where the extra is installed, and skips otherwise. Synthetic certificates only; no server is
reached.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import sys
import threading
import types
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.auth import trust_anchors as ta
from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.tls_policy import HopPosture, active_hop_posture
from messagefoundry.transports import database
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from tests._encrypted_pem_probe import PRIVATE_KEY_LABELS
from tests.test_foreign_tls_ca_encryption_header import _certificate, _headered
from tests.test_trust_anchors import _block, _path_ok

_OUT = "OB_DB_GEN"
_IN = "IB_DB_GEN"


class _Dialled(Exception):
    """The stub ``pyodbc.connect`` was reached: the driver would have read the file."""


@pytest.fixture
def dialled(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A stub ``pyodbc`` and ``aioodbc``. ``create_pool`` submits one connect per pool, as
    aioodbc 0.5.0 fills a pool of ``minsize=1``, and the stub connect records the DSN and stops."""
    calls: list[str] = []
    pyodbc = types.ModuleType("pyodbc")

    def connect(dsn: str, **_kwargs: Any) -> object:
        calls.append(dsn)
        raise _Dialled(dsn)

    pyodbc.connect = connect  # type: ignore[attr-defined]
    pyodbc.Error = type("Error", (Exception,), {})  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pyodbc", pyodbc)
    aioodbc = types.ModuleType("aioodbc")

    async def create_pool(*, dsn: str, executor: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(executor, partial(pyodbc.connect, dsn, **kwargs))
        raise AssertionError("the stub connect always raises")

    aioodbc.create_pool = create_pool  # type: ignore[attr-defined]
    monkeypatch.setattr(database, "_import_aioodbc", lambda: aioodbc)
    return calls


@pytest.fixture
def judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ACL and path read as owner-only, so a test varies only what it is about."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)


def _ca(tmp_path: Path) -> Path:
    path = tmp_path / "db-ca.pem"
    path.write_bytes(_block(b"db-ca"))
    return path


def _settings(ca: Path, **extra: Any) -> dict[str, Any]:
    return {
        "dialect": "generic",
        "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
        "server": "db.synthetic.test",
        "odbc_params": {"SSLMODE": "VERIFY_IDENTITY", "SSLCA": str(ca)},
        **extra,
    }


def _destination(ca: Path, *, enforcing: bool = True) -> database.DatabaseDestination:
    settings = _settings(ca, statement="INSERT INTO t (a) VALUES (:a)")
    with active_hop_posture(HopPosture(enforcing=enforcing)):
        return database.DatabaseDestination(
            Destination(name=_OUT, type=ConnectorType.DATABASE, settings=settings)
        )


def _source(ca: Path) -> database.DatabaseSource:
    settings = _settings(ca, poll_statement="SELECT a FROM t")
    with active_hop_posture(HopPosture(enforcing=True)):
        return database.DatabaseSource(
            Source(name=_IN, type=ConnectorType.DATABASE, settings=settings)
        )


def _key_block(label: str) -> bytes:
    return f"-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n".encode("ascii")


async def test_a_clean_sslca_is_checked_off_the_loop_and_then_dialled(
    tmp_path: Path, dialled: list[str], judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a file that still passes is dialled. The check reads the file on the pool's
    worker thread, never on the event loop's. Red with the gate taken out of ``_make_pool``: no
    read at connect."""
    reads: list[int] = []
    evaluate = ta.evaluate_anchor

    def recording(spec: Any) -> Any:
        reads.append(threading.get_ident())
        return evaluate(spec)

    dest = _destination(_ca(tmp_path))
    monkeypatch.setattr(ta, "evaluate_anchor", recording)
    with pytest.raises(Exception, match="dialled|DATABASE connect failed"):
        await dest.send('{"a": 1}')
    assert len(dialled) == 1
    assert reads and threading.get_ident() not in reads


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(lambda: _headered(_certificate()).encode("ascii"), id="encryption-header"),
        *(
            pytest.param(lambda label=label: _block(b"db-ca") + _key_block(label), id=label)
            for label in PRIVATE_KEY_LABELS
        ),
    ],
)
async def test_a_file_swapped_after_the_build_refuses_the_next_pool_connect(
    tmp_path: Path, dialled: list[str], judged: None, content: Any
) -> None:
    """The build checked a clean file; a file swapped in since, holding content the lane check
    refuses, refuses the pool's connect before it dials, as a ``config_fault`` that stops the lane.
    Red on main: the connect dials the swapped file."""
    ca = _ca(tmp_path)
    dest = _destination(ca)
    ca.write_bytes(content())
    with pytest.raises(NegativeAckError) as refused:
        await dest.send('{"a": 1}')
    assert dialled == []
    assert refused.value.config_fault and refused.value.permanent
    text = str(refused.value)
    assert f"outbound connection '{_OUT}' odbc_params sslca" in text
    assert str(ca) not in text  # the path goes to the server log only


async def test_a_writable_sslca_refuses_the_connect_at_enforce_and_dials_at_warn(
    tmp_path: Path, dialled: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ACL is judged at each connect with the lane check's posture fork. Red on main: the
    enforce connect dials."""
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)
    ca = _ca(tmp_path)
    enforcing, warning = _destination(ca), _destination(ca, enforcing=False)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: False)
    with pytest.raises(NegativeAckError) as refused:
        await enforcing.send('{"a": 1}')
    assert refused.value.config_fault
    assert dialled == []
    with pytest.raises(Exception, match="dialled|DATABASE connect failed"):
        await warning.send('{"a": 1}')
    assert len(dialled) == 1


async def test_a_file_the_check_cannot_read_refuses_the_connect(
    tmp_path: Path, dialled: list[str], judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read fault never skips the check. A read of the found file that fails with a fault the
    engine counts as transient, here a ``FileNotFoundError`` at the read, is retried rather than
    stop the lane; a denied read or a file that is not regular stops it. Red on main: the
    connect dials."""
    dest = _destination(_ca(tmp_path))
    fault: list[OSError] = [FileNotFoundError(errno.ENOENT, "No such file")]

    def unreadable(_spec: Any) -> Any:
        raise fault[0]

    monkeypatch.setattr(ta, "evaluate_anchor", unreadable)
    with pytest.raises(DeliveryError) as transient:
        await dest.send('{"a": 1}')
    assert not isinstance(transient.value, NegativeAckError)
    for stops in (PermissionError(13, "Access is denied"), OSError(errno.EINVAL, "irregular")):
        fault[0] = stops
        with pytest.raises(NegativeAckError) as refused:
            await dest.send('{"a": 1}')
        assert refused.value.config_fault
    assert dialled == []


async def test_a_ca_stat_that_fails_refuses_the_connect_rather_than_skip_it(
    tmp_path: Path, dialled: list[str], judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Picking the spelling used to read any stat failure as no file, so the check returned
    nothing for that spelling. A stat that fails for any reason but a missing name now refuses
    the connect. Not red on c7702b1708c on Windows, measured: there the remote-path walk of the
    same path met the stat failure first and refused the connect; it pins the outcome either
    way."""
    ca = _ca(tmp_path)
    dest = _destination(ca)
    real_stat = os.stat

    def stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if os.fspath(path) == str(ca):
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    with pytest.raises(NegativeAckError) as refused:
        await dest.send('{"a": 1}')
    assert refused.value.config_fault
    assert dialled == []


async def test_a_ca_the_build_found_and_is_now_gone_refuses_the_connect(
    tmp_path: Path, dialled: list[str], judged: None
) -> None:
    """The build checked a file; with it removed, the connect is refused, not left to the driver.
    A lane whose build found no file still leaves it to the driver. Red on c7702b1708c: the
    connect dials."""
    ca = _ca(tmp_path)
    dest = _destination(ca)
    ca.unlink()
    with pytest.raises(NegativeAckError) as refused:
        await dest.send('{"a": 1}')
    assert refused.value.config_fault
    assert dialled == []
    never = tmp_path / "never.pem"
    with pytest.raises(Exception, match="dialled|DATABASE connect failed"):
        await _destination(never).send('{"a": 1}')
    assert len(dialled) == 1


async def test_a_file_past_the_build_cap_refuses_the_connect(
    tmp_path: Path, dialled: list[str], judged: None
) -> None:
    """A file swapped for one larger than the build's 1 MiB read cap is refused at connect, as
    the build refuses it, and is not read whole."""
    ca = _ca(tmp_path)
    dest = _destination(ca)
    ca.write_bytes(_block(b"db-ca") + b"\n" * (database._MAX_DRIVER_CA_FILE_BYTES + 1))
    with pytest.raises(NegativeAckError) as refused:
        await dest.send('{"a": 1}')
    assert refused.value.config_fault
    assert dialled == []


async def test_a_poller_pool_connect_is_checked_too(
    tmp_path: Path, dialled: list[str], judged: None, caplog: pytest.LogCaptureFixture
) -> None:
    """A ``DatabasePoll`` pool takes the same check under its inbound label, and the refusal's own
    text goes to the server log once, then at DEBUG while it repeats. Red on main: it dials."""
    ca = _ca(tmp_path)
    source = _source(ca)
    ca.write_bytes(_block(b"db-ca") + _key_block("PRIVATE KEY"))
    with caplog.at_level(logging.DEBUG, logger=database.logger.name):
        for _ in range(2):
            with pytest.raises(database.CaRefusedAtConnect, match=f"inbound connection '{_IN}'"):
                await source._get_pool()
    assert dialled == []
    lines = [
        r for r in caplog.records if "trust anchor" in r.getMessage() or str(ca) in r.getMessage()
    ]
    assert [r.levelno for r in lines] == [logging.WARNING, logging.DEBUG]


def test_the_executor_checks_every_connect_and_nothing_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each connect is checked, the pool's first fill and every grow or replacement alike; any
    other call runs unchecked. A check that raises means the connect never runs."""
    pyodbc = types.ModuleType("pyodbc")
    pyodbc.connect = lambda *_a, **_k: "conn"  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pyodbc", pyodbc)
    checks: list[int] = []
    refuse = [False]

    def check() -> None:
        checks.append(threading.get_ident())
        if refuse[0]:
            raise database.CaRefusedAtConnect("refused")

    executor = database._CaGatedExecutor(check, max_workers=1)
    try:
        assert executor.submit(partial(pyodbc.connect, "DSN=a")).result() == "conn"
        assert executor.submit(pyodbc.connect, "DSN=a").result() == "conn"
        assert executor.submit(len, "abc").result() == 3
        assert len(checks) == 2 and threading.get_ident() not in checks
        refuse[0] = True
        with pytest.raises(database.CaRefusedAtConnect):
            executor.submit(partial(pyodbc.connect, "DSN=a")).result()
    finally:
        executor.shutdown(wait=True)


def test_a_lane_with_no_driver_file_gets_no_gate(tmp_path: Path) -> None:
    """The SQL Server preset, a generic lane naming no driver file, and an unnamed connection
    take no connect check, as no lane check reads a file for them."""
    ca = str(_ca(tmp_path))
    preset = {"server": "sql.synthetic.test", "database": "MF", "odbc_params": {"SSLCA": ca}}
    generic = {"dialect": "generic", "server": "db.synthetic.test", "odbc_params": {}}
    assert database._sslca_connect_check("outbound", _OUT, preset) is None
    assert database._sslca_connect_check("outbound", _OUT, generic) is None
    assert database._sslca_connect_check("outbound", None, _settings(_ca(tmp_path))) is None
    assert database._sslca_connect_check("outbound", _OUT, _settings(_ca(tmp_path))) is not None


def test_a_value_the_build_refuses_as_remote_refuses_the_connect(
    tmp_path: Path, judged: None
) -> None:
    """The build's remote-path rules run again at connect: a value that names another host is
    refused as a setting, unread. Here a UNC path stands in for one a later edit could not reach,
    since the check reads the settings the lane was built with."""
    check = database._sslca_connect_check(
        "outbound", _OUT, _settings(Path(r"\\fileserver.synthetic.test\share\ca.pem"))
    )
    assert check is not None
    with pytest.raises(database.CaRefusedAtConnect, match=f"outbound connection '{_OUT}'"):
        check()


@pytest.mark.parametrize("minsize", [1, 0], ids=["pool-fill", "pool-grow"])
async def test_the_installed_aioodbc_connect_runs_the_check(
    monkeypatch: pytest.MonkeyPatch, minsize: int
) -> None:
    """The canary for the gate's dependency on aioodbc's shape: the installed aioodbc's own
    ``create_pool``, given the gated executor, runs the check before its stub connect, at the fill
    and at a grow, and a refusing check means no dial. Skipped without the ``sqlserver`` extra."""
    aioodbc = pytest.importorskip("aioodbc")
    pytest.importorskip("pyodbc")
    dials: list[str] = []

    def connect(dsn: str, **_kwargs: Any) -> object:
        dials.append(dsn)
        raise _Dialled(dsn)

    def refuse() -> None:
        raise database.CaRefusedAtConnect("refused")

    monkeypatch.setattr(sys.modules["pyodbc"], "connect", connect)
    executor = database._CaGatedExecutor(refuse, max_workers=1)
    try:
        with pytest.raises(database.CaRefusedAtConnect):
            pool = await aioodbc.create_pool(
                dsn="DRIVER=x", minsize=minsize, maxsize=1, executor=executor
            )
            try:
                await pool.acquire()
            finally:
                pool.close()
                await pool.wait_closed()
    finally:
        executor.shutdown(wait=True)
    assert dials == []
