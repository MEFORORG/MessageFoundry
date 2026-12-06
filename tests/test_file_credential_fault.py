# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8269 (engine PR 3109 findings 2/41, 1/37, 38): a FILE destination's refused alternate
credential is a credential fault, a closed credential context retries, and an OS error keeps its
Win32 code.

Under the default ``credential_fault_policy`` a credential fault stops the lane and keeps its queue,
so a bad credential is not retried logon after logon toward a lockout. The refusal arrives two ways,
each carrying a code from ``wincred.LOGON_REFUSED_WINERRORS`` (1326 and its kin): a
:class:`~messagefoundry.transports.wincred.CredentialLogonError` from the logon itself, and, since
``LOGON32_LOGON_NEW_CREDENTIALS`` does not check the password, an error on the share operation. Any
other code, a transient logon failure's included, still retries. The win32 primitives are
monkeypatched, so this runs on any platform.
Synthetic data only (CLAUDE.md section 9).
"""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner, _ItemOutcome
from messagefoundry.store.store import MessageStatus, MessageStore, OutboxStatus, Stage
from messagefoundry.transports import build_destination, wincred
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from messagefoundry.transports.file import FileDestination, _describe_os_error

MRN = "SYN900031"
BODY = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||{MRN}^^^H^MR||SYNTHETIC^PAT\r"
DEST = "OB_FILE_CRED"
CHANNEL = "IB_TEST"


def _fake_win32(
    monkeypatch: pytest.MonkeyPatch, *, fail_logon: bool = False, logon_code: int = 1326
) -> None:
    """Stand-ins for the four win32 primitives, so the credential context runs on any platform.
    ``fail_logon`` makes the logon fail with Win32 code ``logon_code``, as ``wincred._logon`` does."""

    def logon(username: str, domain: str | None, password: str) -> object:
        if fail_logon:
            raise wincred.CredentialLogonError(
                f"alternate Windows credential logon failed (LogonUser win32 error {logon_code})",
                code=logon_code,
            )
        return object()

    monkeypatch.setattr(wincred, "is_supported", lambda: True)
    monkeypatch.setattr(wincred, "_logon", logon)
    monkeypatch.setattr(wincred, "_impersonate", lambda token: None)
    monkeypatch.setattr(wincred, "_revert", lambda: None)
    monkeypatch.setattr(wincred, "_close_handle", lambda token: None)


def _destination(directory: Path, *, credential: bool = True) -> FileDestination:
    settings: dict[str, object] = {"directory": str(directory), "filename": "{PID-3.1}.hl7"}
    if credential:
        settings |= {"credential_username": "svc", "credential_password": "synthetic"}
    d = build_destination(
        Destination(name=DEST, type=ConnectorType.FILE, settings=settings),
        egress=EgressSettings(deny_by_default=False),
    )
    assert isinstance(d, FileDestination)
    return d


def _win_error(cls: type[OSError], code: int, text: str, path: str) -> OSError:
    """An OS error as Windows raises it, carrying ``code`` as its Win32 code, built on any platform."""
    exc = cls(errno.EACCES, text, path)
    exc.winerror = code  # type: ignore[attr-defined,unused-ignore]
    return exc


async def test_a_logon_error_is_a_credential_fault(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_win32(monkeypatch, fail_logon=True)
    dest = _destination(tmp_path)
    with pytest.raises(NegativeAckError) as caught:
        await dest.send(BODY)
    assert caught.value.permanent and caught.value.credential_fault
    assert "CredentialLogonError" in str(caught.value)
    await dest.aclose()


@pytest.mark.parametrize("code", [8, 1450, 1311])
async def test_a_transient_logon_error_still_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: int
) -> None:
    # Low memory (8), low system resources (1450) and no logon server (1311) say nothing about the
    # credential, so the lane is not stopped on them; they keep the ordinary retry.
    _fake_win32(monkeypatch, fail_logon=True, logon_code=code)
    dest = _destination(tmp_path)
    with pytest.raises(DeliveryError) as caught:
        await dest.send(BODY)
    assert not isinstance(caught.value, NegativeAckError)
    assert f"win32 error {code}" in str(caught.value)
    await dest.aclose()


def test_a_logon_error_with_no_code_is_no_refusal() -> None:
    # A logon error built without its Win32 code cannot be shown to be a refusal, so it retries.
    assert not wincred.is_logon_refusal(wincred.CredentialLogonError("LogonUser win32 error 1326"))
    assert wincred.logon_refusal_code(wincred.CredentialLogonError("x", code=1909)) == 1909


@pytest.mark.parametrize("code", [1326, 1909, 86])
async def test_a_share_refusing_the_credential_is_a_credential_fault(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: int
) -> None:
    # The logon itself passes, as LOGON32_LOGON_NEW_CREDENTIALS does with any password; the share
    # refuses the write. The OS error quotes the rendered name, which never reaches the text.
    _fake_win32(monkeypatch)
    dest = _destination(tmp_path)

    def refuse(name: str, target: Path, payload: str) -> None:
        raise _win_error(
            PermissionError, code, "The user name or password is incorrect", str(target)
        )

    monkeypatch.setattr(dest, "_write_as", refuse)
    with pytest.raises(NegativeAckError) as caught:
        await dest.send(BODY)
    assert caught.value.permanent and caught.value.credential_fault
    assert f"[WinError {code}]" in str(caught.value)
    assert caught.value.code == f"file WinError {code}"
    assert MRN not in str(caught.value)
    await dest.aclose()


async def test_access_denied_under_a_credential_still_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Access denied (5) can be one path's permissions, so it stays an ordinary retryable failure.
    _fake_win32(monkeypatch)
    dest = _destination(tmp_path)

    def refuse(name: str, target: Path, payload: str) -> None:
        raise _win_error(PermissionError, 5, "Access is denied", str(target))

    monkeypatch.setattr(dest, "_write_as", refuse)
    with pytest.raises(DeliveryError) as caught:
        await dest.send(BODY)
    assert not isinstance(caught.value, NegativeAckError)
    assert MRN not in str(caught.value)
    await dest.aclose()


async def test_a_logon_code_without_a_credential_still_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # With no alternate credential the refused identity is the service account's own, which this
    # connection's configuration cannot fix, so the lane is not stopped on it.
    dest = _destination(tmp_path, credential=False)

    def refuse(name: str, target: Path, payload: str) -> None:
        raise _win_error(
            PermissionError, 1326, "The user name or password is incorrect", str(target)
        )

    monkeypatch.setattr(dest, "_write_as", refuse)
    with pytest.raises(DeliveryError) as caught:
        await dest.send(BODY)
    assert not isinstance(caught.value, NegativeAckError)
    assert MRN not in str(caught.value)


async def test_a_closed_credential_context_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A send that reaches a context a stop or reload has closed raised CredentialError, which is no
    # OSError, so it escaped send as an internal error. It is a retryable DeliveryError now.
    _fake_win32(monkeypatch)
    dest = _destination(tmp_path)
    await dest.aclose()
    with pytest.raises(DeliveryError) as caught:
        await dest.send(BODY)
    assert not isinstance(caught.value, NegativeAckError)
    assert "context is closed" in str(caught.value)


def test_a_windows_error_keeps_its_win32_code() -> None:
    # The errno of a Win32 share fault is only the C runtime's mapping, often 22 (EINVAL), so the
    # Win32 code is the one that names the cause. A POSIX error keeps its errno.
    share = _win_error(OSError, 1231, "The network location cannot be reached", r"\\host\share\x")
    assert _describe_os_error(share) == (
        "PermissionError: [WinError 1231] The network location cannot be reached"
    )
    posix = PermissionError(errno.EACCES, "Permission denied", "/drops/x")
    assert _describe_os_error(posix) == f"PermissionError: [Errno {errno.EACCES}] Permission denied"


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "cred.db")
    yield s
    await s.close()


class _Sink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stopped: list[tuple[str, str]] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self.stopped.append((name, detail))


@pytest.mark.parametrize("where", ["logon", "share"])
async def test_the_runner_stops_the_lane_on_a_refused_file_credential(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, store: MessageStore, where: str
) -> None:
    # End to end through the delivery worker: one attempt, the lane stops, and the row stays
    # pending and un-errored, so a backlog never re-runs the refused logon. The share path is the
    # one LOGON32_LOGON_NEW_CREDENTIALS takes with a bad password.
    _fake_win32(monkeypatch, fail_logon=where == "logon")
    mid = await store.enqueue_ingress(channel_id=CHANNEL, raw=BODY, now=0.0)
    ing = await store.claim_next_fifo(CHANNEL, stage=Stage.INGRESS.value, now=0.0)
    assert ing is not None
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id=CHANNEL,
        handlers=[("h1", BODY)],
        disposition=MessageStatus.ROUTED,
        now=0.0,
    )
    routed = await store.claim_next_fifo(CHANNEL, stage=Stage.ROUTED.value, now=0.0)
    assert routed is not None
    await store.transform_handoff(
        routed_id=routed.id, message_id=mid, channel_id=CHANNEL, deliveries=[(DEST, BODY)], now=0.0
    )
    sink = _Sink()
    runner = RegistryRunner(
        Registry(),
        store,
        poll_interval=0.02,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    dest = _destination(tmp_path)
    if where == "share":

        def refuse(name: str, target: Path, payload: str) -> None:
            raise _win_error(
                PermissionError, 1326, "The user name or password is incorrect", str(target)
            )

        monkeypatch.setattr(dest, "_write_as", refuse)
    runner._destinations[DEST] = dest

    item = await store.claim_next_fifo(DEST, now=1.0)
    assert item is not None
    outcome = await runner._process_delivery_item(DEST, item)

    assert outcome[0] is _ItemOutcome.STOPPED
    cur = await store._db.execute(
        "SELECT status, attempts, last_error FROM queue WHERE message_id=? AND stage=?",
        (mid, Stage.OUTBOUND.value),
    )
    row = await cur.fetchone()
    assert row is not None
    assert (row[0], row[1], row[2]) == (OutboxStatus.PENDING.value, 0, None)
    assert sink.stopped and sink.stopped[0][0] == DEST
    assert "credential fault" in sink.stopped[0][1]
    # The stop alert names the fault by its code alone, so the Win32 code must ride in it.
    assert "WinError 1326" in sink.stopped[0][1]
    await dest.aclose()
