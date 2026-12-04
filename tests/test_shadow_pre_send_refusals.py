# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A shadow (simulate) outbound refuses what a live send would refuse before it dials (BACKLOG #2829).

Shadow mode never calls ``connector.send()``, so a refusal that lives inside ``send()`` used to be
skipped: the row was marked delivered where a live send would have dead-lettered it. Only the MLLP
and TCP frame checks (ADR 0205 rule 1) ran in shadow. ``DestinationConnector.check_send`` is the
general pre-send hook: each connector family puts there the permanent refusals its ``send()`` makes
on the payload before any byte leaves the box, and the delivery stage runs it on a shadow row.

One test per connector family shows a refused payload dead-letters in shadow, with ``send()`` never
called. Synthetic data only. Non-ASCII characters are built from code points, so the source is
ASCII.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import aclosing
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Destination, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import FHIR, DICOMweb, Registry, Rest, Sftp, Soap
from messagefoundry.pipeline import wiring_runner
from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus
from messagefoundry.transports import build_destination, remotefile
from messagefoundry.transports.base import DeliveryError, DestinationConnector, NegativeAckError
from messagefoundry.transports.database import DatabaseDestination
from messagefoundry.transports.dicom import DicomScuDestination
from messagefoundry.transports.direct import DirectDestination
from messagefoundry.transports.email import EmailDestination
from messagefoundry.transports.file import FileDestination
from messagefoundry.transports.remotefile import RemoteFileDestination
from messagefoundry.transports.rest import RestDestination
from messagefoundry.transports.x12 import X12Destination
from tests.test_direct_transport import _dest as _direct_settings
from tests.test_direct_transport import pki  # noqa: F401  # the fixture the DIRECT builder reads

DEST = "OB_SHADOW"
DONE = (MessageStatus.PROCESSED.value, OutboxStatus.DONE.value)
DEAD = (MessageStatus.ERROR.value, OutboxStatus.DEAD.value)
#: A Latin-1 letter (O with diaeresis) and a CJK one, built from code points so the source stays ASCII.
LATIN1_LETTER = chr(0xD6)
CJK_LETTER = chr(0x4E2D)
#: A body an ``ascii`` connection cannot encode: the live send refuses it permanently.
UNENCODABLE = f"MSH|^~\\&|SND|FAC|RCV|FAC|20260101||ADT^A01|C1|P|2.5\rPID|1||1||D{LATIN1_LETTER}E\r"
CLEAN = "MSH|^~\\&|SND|FAC|RCV|FAC|20260101||ADT^A01|C1|P|2.5\rPID|1||1||DOE\r"
_EGRESS = EgressSettings(deny_by_default=False)


class _NoClient:
    """Stands in for the remote-file client: nothing here reaches the network."""

    tls_context = None


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "shadow.db")
    yield s
    await s.close()


Builder = Callable[[pytest.FixtureRequest, Path], DestinationConnector]


def _database(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = {
        "server": "db.example",
        "database": "d",
        "statement": "INSERT INTO t (a) VALUES (:a)",
    }
    return DatabaseDestination(
        Destination(name=DEST, type=ConnectorType.DATABASE, settings=settings)
    )


def _dicom(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = {"ae_title": "MEFOR_SCU", "host": "127.0.0.1", "port": 9, "called_ae_title": "PACS"}
    return DicomScuDestination(Destination(name=DEST, type=ConnectorType.DIMSE, settings=settings))


def _dicomweb(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = DICOMweb(url="https://pacs.example.com/dicom-web").settings
    return build_destination(
        Destination(name=DEST, type=ConnectorType.DICOMWEB, settings=settings), egress=_EGRESS
    )


def _fhir(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = FHIR(url="https://fhir.example.com/r4").settings
    return build_destination(
        Destination(name=DEST, type=ConnectorType.FHIR, settings=settings), egress=_EGRESS
    )


def _rest(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = Rest(url="https://api.example.com/ingest", encoding="ascii").settings
    return build_destination(
        Destination(name=DEST, type=ConnectorType.REST, settings=settings), egress=_EGRESS
    )


def _soap(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = Soap(url="https://api.example.com/svc", encoding="ascii").settings
    return build_destination(
        Destination(name=DEST, type=ConnectorType.SOAP, settings=settings), egress=_EGRESS
    )


def _email(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = {
        "host": "smtp.partner.org",
        "sender": "engine@hospital.org",
        "recipients": ["clinician@partner.org"],
        "encoding": "ascii",
    }
    return EmailDestination(Destination(name=DEST, type=ConnectorType.EMAIL, settings=settings))


def _direct(request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    return DirectDestination(_direct_settings(request.getfixturevalue("pki"), encoding="ascii"))


def _x12(_request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    settings = {"host": "127.0.0.1", "port": 9, "encoding": "ascii"}
    return X12Destination(Destination(name=DEST, type=ConnectorType.X12, settings=settings))


def _file(_request: pytest.FixtureRequest, tmp: Path) -> DestinationConnector:
    settings = {"directory": str(tmp / "out"), "encoding": "ascii"}
    return FileDestination(Destination(name=DEST, type=ConnectorType.FILE, settings=settings))


def _remotefile(request: pytest.FixtureRequest, _tmp: Path) -> DestinationConnector:
    monkeypatch = request.getfixturevalue("monkeypatch")
    monkeypatch.setattr(remotefile, "_make_client", lambda settings, **_: _NoClient())
    settings = dict(Sftp(host="sftp.example.com", remote_dir="/in").settings)
    settings["encoding"] = "ascii"
    return RemoteFileDestination(
        Destination(name=DEST, type=ConnectorType.REMOTEFILE, settings=settings)
    )


#: (family, builder, a body its live send refuses before it dials, a body it accepts there).
FAMILIES: list[Any] = [
    pytest.param(_database, "not json", '{"a": 1}', id="database"),
    pytest.param(_dicom, "not a carried DICOM object", None, id="dicom"),
    pytest.param(_dicomweb, "not a carried DICOM object", None, id="dicomweb"),
    pytest.param(_fhir, "not json", '{"resourceType": "Patient"}', id="fhir"),
    pytest.param(_rest, UNENCODABLE, CLEAN, id="rest"),
    pytest.param(_soap, UNENCODABLE, "<op/>", id="soap"),
    pytest.param(_email, UNENCODABLE, CLEAN, id="email"),
    pytest.param(_direct, UNENCODABLE, CLEAN, id="direct"),
    pytest.param(_x12, UNENCODABLE, CLEAN, id="x12"),
    pytest.param(_file, UNENCODABLE, CLEAN, id="file"),
    pytest.param(_remotefile, UNENCODABLE, CLEAN, id="remotefile"),
]


async def _shadow_deliver(
    store: MessageStore, dest: DestinationConnector, body: str, monkeypatch: pytest.MonkeyPatch
) -> tuple[tuple[str, str], str]:
    """Deliver ``body`` once on a shadow lane holding ``dest``; return the dispositions and the
    stored error. ``send`` fails the test if anything calls it: shadow sends nothing."""

    async def _no_send(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("a shadow outbound called send()")

    monkeypatch.setattr(dest, "send", _no_send)
    mid = await store.enqueue_message(
        channel_id="c1", raw=body, deliveries=[(DEST, body)], now=100.0
    )
    runner = wiring_runner.RegistryRunner(Registry(), store, poll_interval=0.02, egress=_EGRESS)
    runner._destinations[DEST] = dest
    runner._retry[DEST] = RetryPolicy()
    runner._simulate[DEST] = True
    item = await store.claim_next_fifo(DEST)
    assert item is not None
    await runner._process_delivery_item(DEST, item)
    msg = await store.get_message(mid)
    (row,) = await store.outbox_for(mid)
    assert msg is not None
    return (msg["status"], row["status"]), str(row["last_error"] or "")


@pytest.mark.parametrize(("build", "refused", "accepted"), FAMILIES)
async def test_a_shadow_outbound_dead_letters_what_its_live_send_refuses(
    store: MessageStore,
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    build: Builder,
    refused: str,
    accepted: str | None,
) -> None:
    dest = build(request, tmp_path)
    async with aclosing(dest):
        with pytest.raises(NegativeAckError) as caught:
            dest.check_send(refused)
        assert caught.value.permanent is True
        dispositions, error = await _shadow_deliver(store, dest, refused, monkeypatch)
    assert dispositions == DEAD
    # The stored refusal names no content of the message.
    assert f"D{LATIN1_LETTER}E" not in error and "not json" not in error


@pytest.mark.parametrize(("build", "refused", "accepted"), FAMILIES)
async def test_a_shadow_outbound_still_completes_what_its_live_send_accepts(
    store: MessageStore,
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    build: Builder,
    refused: str,
    accepted: str | None,
) -> None:
    # Control: the hook refuses only what a live send would. A DICOM body that passes needs a real
    # Part-10 object, which the DICOM suites cover; those two families have no control here.
    if accepted is None:
        pytest.skip("no synthetic accepted body for this family")
    dest = build(request, tmp_path)
    async with aclosing(dest):
        dest.check_send(accepted)
        dispositions, _ = await _shadow_deliver(store, dest, accepted, monkeypatch)
    assert dispositions == DONE


async def test_the_rest_hook_refuses_a_message_header_a_send_would_refuse() -> None:
    # The per-message headers come from the message's metadata, which the hook takes as send does.
    # A value latin-1 cannot carry is refused permanently by the send, so by the hook too.
    dest = build_destination(
        Destination(
            name=DEST,
            type=ConnectorType.REST,
            settings=Rest(url="https://api.example.com/ingest", dynamic_headers=True).settings,
        ),
        egress=_EGRESS,
    )
    assert isinstance(dest, RestDestination)
    async with aclosing(dest):
        dest.check_send(CLEAN, metadata={"http.header.X-Trace": "ok"})
        with pytest.raises(NegativeAckError) as caught:
            dest.check_send(CLEAN, metadata={"http.header.X-Trace": CJK_LETTER})
        assert caught.value.permanent is True and CJK_LETTER not in str(caught.value)
        # A per-message header over the send-time length gate is refused permanently by the
        # send, before a byte leaves, and needs no minted credential, so by the hook too.
        with pytest.raises(NegativeAckError) as long:
            dest.check_send(CLEAN, metadata={"http.header.X-Trace": "a" * 40_000})
    assert long.value.permanent is True


class _ShadowDouble(DestinationConnector):
    """A shadow outbound whose pre-send check runs ``on_check`` and then raises ``error``."""

    def __init__(self, on_check: Callable[[], None], error: Exception) -> None:
        self.on_check = on_check
        self.error = error

    async def send(self, payload: str, *, metadata: Any = None) -> None:
        raise AssertionError("a shadow outbound called send()")

    def check_send(self, payload: str, *, metadata: Any = None) -> None:
        self.on_check()
        raise self.error


async def _shadow_runner(
    store: MessageStore, dest: DestinationConnector
) -> tuple[wiring_runner.RegistryRunner, str, Any]:
    mid = await store.enqueue_message(
        channel_id="c1", raw=CLEAN, deliveries=[(DEST, CLEAN)], now=100.0
    )
    runner = wiring_runner.RegistryRunner(Registry(), store, poll_interval=0.02, egress=_EGRESS)
    runner._destinations[DEST] = dest
    runner._retry[DEST] = RetryPolicy()
    runner._simulate[DEST] = True
    item = await store.claim_next_fifo(DEST)
    assert item is not None
    return runner, mid, item


async def test_a_reload_during_the_check_hands_the_row_back_uncharged(store: MessageStore) -> None:
    # A configuration fault from a connector a reload retired while its check ran is the reload's,
    # which may be its fix: the row goes back for the new connector, as a live send's does, rather
    # than stopping the lane the reload just repaired.
    fault = NegativeAckError("cert expired", code="expired", permanent=True, config_fault=True)
    holder: dict[str, wiring_runner.RegistryRunner] = {}

    def _reload() -> None:
        holder["runner"]._destinations[DEST] = _ShadowDouble(lambda: None, fault)

    runner, mid, item = await _shadow_runner(store, _ShadowDouble(_reload, fault))
    holder["runner"] = runner
    try:
        await runner._process_delivery_item(DEST, item)
        (row,) = await store.outbox_for(mid)
        msg = await store.get_message(mid)
        assert row["status"] == "pending" and row["attempts"] == 0 and not row["last_error"]
        assert msg is not None and msg["status"] != MessageStatus.ERROR.value
        # The lane was not stopped: a configuration fault's STOP would hold it for an operator.
        assert ("outbound", DEST) not in runner._stop_held
    finally:
        await runner.stop()


async def test_a_reload_that_ends_shadow_during_the_check_does_not_complete_the_row(
    store: MessageStore,
) -> None:
    # A reload that turns simulate off keeps the connector, so the retired check alone would mark
    # the row done with nothing sent. The row goes back un-charged, for the live lane to send.
    holder: dict[str, wiring_runner.RegistryRunner] = {}

    class _Passes(_ShadowDouble):
        def check_send(self, payload: str, *, metadata: Any = None) -> None:
            holder["runner"]._simulate[DEST] = False

    runner, mid, item = await _shadow_runner(store, _Passes(lambda: None, ValueError("unused")))
    holder["runner"] = runner
    try:
        await runner._process_delivery_item(DEST, item)
        (row,) = await store.outbox_for(mid)
        assert row["status"] == "pending" and row["attempts"] == 0 and not row["last_error"]
    finally:
        await runner.stop()


async def test_a_reload_that_ends_shadow_during_a_failed_reattach_does_not_complete_the_row(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A re-attach that fails retryably is not a refusal, so a shadow row skips the check and
    # completes. But the hydrate is an await: a reload that turned simulate off during it left the
    # lane live with the same connector, and completing the row then would lose the message. It
    # goes back un-charged instead, for the live lane to send.
    checked: list[bool] = []
    runner, mid, item = await _shadow_runner(
        store, _ShadowDouble(lambda: checked.append(True), ValueError("unused"))
    )

    async def _hydrate_while_shadow_ends(payload: str, message_id: str) -> str:
        runner._simulate[DEST] = False
        raise DeliveryError("attachment missing")

    monkeypatch.setattr(runner, "_hydrate_payload", _hydrate_while_shadow_ends)
    try:
        await runner._process_delivery_item(DEST, item)
        (row,) = await store.outbox_for(mid)
        assert not checked
        assert row["status"] == "pending" and row["attempts"] == 0 and not row["last_error"]
    finally:
        await runner.stop()


async def test_an_error_from_the_check_waits_for_the_lane_gate(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Not only a refusal is held: an error for the internal-error arm is acted on only on a node
    # that may still send. Here the lane closes while the check runs, and the row goes back.
    checked: list[bool] = []
    runner, mid, item = await _shadow_runner(
        store, _ShadowDouble(lambda: checked.append(True), ValueError("not well-formed"))
    )
    monkeypatch.setattr(runner, "_may_send", lambda name: not checked)
    try:
        await runner._process_delivery_item(DEST, item)
        (row,) = await store.outbox_for(mid)
        assert checked and row["status"] == "pending" and row["attempts"] == 0
        assert not row["last_error"]
    finally:
        await runner.stop()


async def test_the_default_hook_is_the_frame_check() -> None:
    # A connector that overrides neither hook keeps the no-op, and one that overrides only
    # check_frame is judged by it, so the MLLP and TCP shadow paths are unchanged.
    calls: list[tuple[str, bool]] = []

    class _Framing(DestinationConnector):
        async def send(self, payload: str, *, metadata: Any = None) -> None:
            raise AssertionError("not called")

        def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
            calls.append((payload, rewrite))

    _Framing().check_send("x", metadata={"k": "v"})
    assert calls == [("x", True)]
    assert wiring_runner._checks_send(_Framing())
