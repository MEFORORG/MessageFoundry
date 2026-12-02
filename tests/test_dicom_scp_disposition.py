# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1910: the C-STORE status the SCP answers and the disposition the engine records must agree.

Before this fix the SCP answered Success for any object the handler did not RAISE on, and the binary
ingress handler never raises: it records ``ERROR`` and returns ``None`` for an object over the engine's
16 MiB binary ingress ceiling. So an object between 16 MiB and the SCP's own 128 MiB default was answered
Success and recorded ERROR. The modality believed the object delivered and would not re-send it, while
the engine never processed it. That is accept-and-drop.

These tests drive a REAL runner and a REAL ``pynetdicom`` association, so the status and the disposition
are read from the same send. Each pins both halves together, never one alone."""

from __future__ import annotations

import asyncio
import logging
from io import BytesIO
from pathlib import Path

import pytest

from messagefoundry.config.settings import EgressSettings

pytest.importorskip("pydicom", reason="DICOM SCP tests need the [dicom] extra")
pytest.importorskip("pynetdicom", reason="DICOM SCP tests need the [dicom] extra")

from messagefoundry.config.models import ConnectorType, ContentType, Source  # noqa: E402
from messagefoundry.config.wiring import (  # noqa: E402
    DICOM,
    ConnectionSpec,
    InboundConnection,
    Registry,
    build_inbound_connection,
)
from messagefoundry.parsing.dicom._inflate import DEFAULT_MAX_INFLATED_BYTES  # noqa: E402
from messagefoundry.pipeline import ingress_guards, wiring_runner  # noqa: E402
from messagefoundry.pipeline.wiring_runner import RegistryRunner  # noqa: E402
from messagefoundry.store import MessageStatus, MessageStore  # noqa: E402
from messagefoundry.transports.dicom import DicomScpSource  # noqa: E402
from tests._dicom_sample import make_sr_part10  # noqa: E402

_SCP_AE = "MEFOR_SCP"
_NAME = "IB_DICOM"
_MIB = 1024 * 1024

_SUCCESS = 0x0000
_CANNOT_UNDERSTAND = 0xC000
#: BACKLOG #2103: a deterministic over-cap refusal, in the Cannot Understand class so no sender reads
#: it as transient and re-sends an object that would be refused again.
_REFUSED_OVER_CAP = 0xC010


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "dicom.db")
    yield s
    await s.close()


def _big_sr(payload_bytes: int) -> bytes:
    """A synthetic SR Part-10 object grown by one large OB element, so its size lands where a test
    needs it. The filler is zero bytes: it carries no PHI and nothing reads it."""
    from pydicom import dcmread

    ds = dcmread(BytesIO(make_sr_part10()))
    ds.EncapsulatedDocument = b"\x00" * payload_bytes  # (0042,0011) OB
    out = BytesIO()
    ds.save_as(out, enforce_file_format=True)
    return out.getvalue()


def _scu_cstore(port: int, data: bytes) -> int:
    """Associate and C-STORE ``data``; return the DIMSE status the SCP answered."""
    from pydicom import dcmread
    from pynetdicom import AE

    ds = dcmread(BytesIO(data))
    ae = AE(ae_title="MODALITY1")
    ae.add_requested_context(ds.SOPClassUID, ds.file_meta.TransferSyntaxUID)
    ae.maximum_pdu_size = 0  # unlimited on our side; the SCP's max_pdu_size still fragments
    ae.dimse_timeout = 120
    ae.network_timeout = 120
    assoc = ae.associate("127.0.0.1", port, ae_title=_SCP_AE)
    assert assoc.is_established, "the association must be accepted; the C-STORE is under test"
    try:
        status = assoc.send_c_store(ds)
        # As tests/test_dicom_scp.py's _scu_cstore: an empty Dataset is no valid response.
        assert "Status" in status, (
            "no valid C-STORE response: the association ended or timed out before one came, "
            "or the response was invalid"
        )
        return int(status.Status)
    finally:
        assoc.release()


async def _rows(store: MessageStore) -> list[dict]:
    cur = await store._db.execute("SELECT status, error FROM messages")
    return [dict(r) for r in await cur.fetchall()]


async def _send_through_runner(
    store: MessageStore, data: bytes, *, inbound: InboundConnection | None = None
) -> int:
    """Start a real runner with one DICOM inbound on an ephemeral loopback port, send ``data`` over a
    real association, and return the status. The runner binds the handler exactly as production does.
    ``inbound`` replaces the default ``dicom`` one, named ``_NAME``."""
    reg = Registry()
    reg.add_inbound(
        inbound
        or build_inbound_connection(
            _NAME,
            DICOM(ae_title=_SCP_AE, port=0, timeout_seconds=120.0),
            router="r",
            content_type=ContentType.DICOM,
        )
    )
    reg.add_router("r", lambda m: [])
    runner = RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False))
    await runner.start()
    try:
        source = runner._sources[_NAME]
        assert isinstance(source, DicomScpSource)
        return await asyncio.to_thread(_scu_cstore, source.sockport, data)
    finally:
        await asyncio.wait_for(runner.stop(), timeout=30.0)


async def test_an_object_in_the_16_to_128_mib_band_is_refused_to_the_sender(
    store: MessageStore,
) -> None:
    """The reported defect, reproduced directly: the SHIPPED defaults, one object just over 16 MiB.

    Before the fix this answered Success and recorded ERROR. Now the SCP refuses it before any commit,
    so the sender sees a failure and nothing is half-recorded. Refusal is the right side of the row's
    either/or: the engine's binary ingress ceiling is 16 MiB, so accepting the band would mean raising a
    CWE-770 bound, which is a separate decision."""
    data = _big_sr(ingress_guards.INGRESS_MAX_BYTES + _MIB)
    assert ingress_guards.INGRESS_MAX_BYTES < len(data) < 128 * _MIB  # the band the row names

    status = await _send_through_runner(store, data)

    assert status == _REFUSED_OVER_CAP
    assert await _rows(store) == [], "a refused object must not also be recorded as received"


async def test_a_handler_refusal_is_a_dimse_failure_and_keeps_its_error_row(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The core defect, isolated from the size cap: whenever the ingress handler records ERROR instead
    of committing, the sender must hear a failure. The engine ceiling is lowered under a normal SR so the
    SCP's own cap passes it and only the handler refuses it. Count-and-log still holds: the ERROR row
    exists, and it is the ONLY row."""
    monkeypatch.setattr(ingress_guards, "INGRESS_MAX_BYTES", 256)
    data = make_sr_part10()
    assert len(data) > 256

    status = await _send_through_runner(store, data)

    assert status == _CANNOT_UNDERSTAND
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.ERROR.value]
    assert "ingress exceeds max size" in (rows[0]["error"] or "")


@pytest.mark.parametrize(
    ("encoding", "kind"),
    [
        pytest.param("not-a-real-codec", "configuration", id="unusable_codec_name"),
        # The premise behind the final class: with the name fixed, the same object is still refused,
        # as the body's own fault.
        pytest.param("utf-8", "permanent", id="name_fixed"),
    ],
)
async def test_a_configuration_refusal_through_the_scp_is_final_not_a_resend(
    store: MessageStore, encoding: str, kind: str
) -> None:
    """BACKLOG #5102, the Lander's hold on engine PR 2787: on the SCP a configuration refusal arises
    only on an inbound that declares a text ``content_type``, here with a codec name that sets up no
    decode. Even once the name is fixed the object is refused, so Out of Resources would have the
    sender re-send it forever, one ERROR row per attempt. The wiring refuses such an inbound at
    build; this one is built past that check, as a graph that skipped it would be, and the SCP's
    answer is the final class, with the ERROR row kept."""
    inbound = InboundConnection(
        _NAME,
        ConnectionSpec(
            ConnectorType.DIMSE,
            {
                **DICOM(ae_title=_SCP_AE, port=0, timeout_seconds=120.0).settings,
                "encoding": encoding,
            },
        ),
        router="r",
        content_type=ContentType.TEXT,
    )

    status = await _send_through_runner(store, make_sr_part10(), inbound=inbound)

    assert status == _CANNOT_UNDERSTAND
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.ERROR.value]
    assert (rows[0]["error"] or "").startswith(f"[refusal kind: {kind}] "), rows[0]["error"]


async def test_a_committed_object_still_answers_success(store: MessageStore) -> None:
    """Positive control for both tests above: the same runner and association, an object the engine
    accepts, and the answer is Success with a non-ERROR row. Without this, a fix that answered failure
    to everything would pass them."""
    status = await _send_through_runner(store, make_sr_part10())

    assert status == _SUCCESS
    rows = await _rows(store)
    assert len(rows) == 1
    assert rows[0]["status"] != MessageStatus.ERROR.value


def _deflated_big_sr(payload_bytes: int) -> bytes:
    """:func:`_big_sr` saved as Deflated Explicit VR LE. The zero filler compresses to almost nothing,
    so the object is small on the wire and large once inflated."""
    from pydicom import dcmread
    from pydicom.uid import DeflatedExplicitVRLittleEndian

    ds = dcmread(BytesIO(_big_sr(payload_bytes)))
    ds.file_meta.TransferSyntaxUID = DeflatedExplicitVRLittleEndian
    out = BytesIO()
    ds.save_as(out, enforce_file_format=True)
    return out.getvalue()


async def test_a_small_deflated_object_that_inflates_past_the_parse_ceiling_is_refused(
    store: MessageStore,
) -> None:
    """BACKLOG #2104: the SCP bounded a deflated object's inflate by ``max_object_bytes`` (128 MiB at
    the shipped default), while the codec that parses it after commit bounds the same inflate at a
    fixed 16 MiB. An object between the two passed the SCP, was answered Success, and could then only
    be recorded ERROR. The SCP now bounds the inflate at the lesser of the two, so the sender hears a
    refusal and nothing is recorded as received."""
    data = _deflated_big_sr(DEFAULT_MAX_INFLATED_BYTES + _MIB)
    assert len(data) < _MIB, "the object must be small on the wire; only its inflate is large"

    status = await _send_through_runner(store, data)

    assert status != _SUCCESS
    assert status == _REFUSED_OVER_CAP
    assert await _rows(store) == [], "a refused object must not also be recorded as received"


async def test_the_scp_inflate_bound_reads_the_codec_ceiling_when_it_runs(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2104: the codec reads its inflate ceiling each time it parses. The SCP must read the
    same value then too, not a copy taken when its module was imported or the connection was built,
    or the two drift apart and the SCP answers Success for an object the router's parse refuses.
    Lowering the ceiling after import is that drift: a 2 MiB inflate is now over it."""
    from messagefoundry.parsing.dicom import _inflate

    monkeypatch.setattr(_inflate, "DEFAULT_MAX_INFLATED_BYTES", _MIB)
    data = _deflated_big_sr(2 * _MIB)

    status = await _send_through_runner(store, data)

    assert status == _REFUSED_OVER_CAP
    assert await _rows(store) == [], "a refused object must not also be recorded as received"


@pytest.mark.parametrize("configured", [128 * _MIB, 64 * _MIB, None, 0])
def test_the_scp_inflate_bound_never_exceeds_the_parse_ceiling(configured: int | None) -> None:
    """BACKLOG #2104: whatever ``max_object_bytes`` says, the SCP never lets a deflated object through
    whose inflate the codec would then refuse."""
    assert _scp(configured)._max_inflated_bytes == DEFAULT_MAX_INFLATED_BYTES


def test_an_inflate_bound_below_the_parse_ceiling_is_kept() -> None:
    assert _scp(_MIB)._max_inflated_bytes == _MIB


def _scp(max_object_bytes: int | None, name: str | None = None) -> DicomScpSource:
    settings: dict[str, object] = {
        "ae_title": _SCP_AE,
        "host": "127.0.0.1",
        "port": 0,
        "max_object_bytes": max_object_bytes,
    }
    return DicomScpSource(Source(type=ConnectorType.DIMSE, name=name, settings=settings))


@pytest.mark.parametrize("configured", [128 * _MIB, None, 0])
def test_the_scp_cap_never_exceeds_the_engine_ingress_ceiling(configured: int | None) -> None:
    """The shipped 128 MiB default, and an uncapped SCP, both resolve to the engine's binary ingress
    ceiling. An object above it could only ever be recorded ERROR, so the SCP must not accept one."""
    assert _scp(configured)._max_object_bytes == ingress_guards.INGRESS_MAX_BYTES


@pytest.mark.parametrize("bad", [-1, "-1"])
def test_a_negative_cap_is_refused_with_the_scps_own_text(bad: object) -> None:
    """BACKLOG #2103: the shared ``positive_cap`` refusal says "use None or 0 to disable it". On the SCP
    neither value disables the cap; both resolve to the engine's ingress ceiling. So the SCP's refusal
    must say that, and must not send an operator looking for an off switch that does not exist."""
    with pytest.raises(ValueError) as caught:
        _scp(bad)  # type: ignore[arg-type]
    message = str(caught.value)
    assert "DICOM-SCP source max_object_bytes must be above zero (value withheld" in message
    assert "disable" not in message.replace("does not disable", "")
    assert "does not disable" in message
    assert str(ingress_guards.INGRESS_MAX_BYTES) in message


def test_an_unparseable_cap_is_refused_naming_the_setting() -> None:
    with pytest.raises(
        ValueError, match="DICOM-SCP source max_object_bytes is not a valid int value"
    ):
        _scp("lots")  # type: ignore[arg-type]


def test_a_cap_below_the_ceiling_is_kept() -> None:
    assert _scp(_MIB)._max_object_bytes == _MIB


def _clamp_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if "ingress ceiling" in r.getMessage()]


@pytest.mark.parametrize(
    ("configured", "shown", "inflate"),
    [
        # BACKLOG #2104: the inflate bound never exceeds the codec's inflate ceiling either.
        (64 * _MIB, str(64 * _MIB), DEFAULT_MAX_INFLATED_BYTES),
        (
            ingress_guards.INGRESS_MAX_BYTES + 1,
            str(ingress_guards.INGRESS_MAX_BYTES + 1),
            DEFAULT_MAX_INFLATED_BYTES,
        ),
        # An explicit uncapped setting is the widest clamp of all: "no limit" becomes 16 MiB, and
        # the inflate bound falls to the codec default.
        (None, "uncapped", DEFAULT_MAX_INFLATED_BYTES),
        (0, "uncapped", DEFAULT_MAX_INFLATED_BYTES),
    ],
)
def test_a_clamped_cap_is_logged_at_build(
    configured: int | None, shown: str, inflate: int, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #1962: an operator whose cap is clamped to the ingress ceiling is told so at build,
    with the connection name, the value they set and the ceiling."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.dicom"):
        _scp(configured, name=_NAME)

    hits = _clamp_warnings(caplog)
    assert len(hits) == 1
    assert hits[0].levelno == logging.WARNING
    message = hits[0].getMessage()
    assert repr(_NAME) in message
    assert f"max_object_bytes {shown} " in message
    assert f"ceiling of {ingress_guards.INGRESS_MAX_BYTES} bytes" in message
    assert f"inflate bound is {inflate} bytes" in message


def test_a_connection_that_is_refused_logs_no_clamp_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A non-loopback SCP with no peer control is refused at construction. It never runs, so it must
    not also log a warning about its object limit."""
    settings: dict[str, object] = {
        "ae_title": _SCP_AE,
        "host": "10.0.0.5",
        "port": 0,
        "max_object_bytes": 64 * _MIB,
    }
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.transports.dicom"),
        pytest.raises(ValueError, match="no verifiable peer control"),
    ):
        DicomScpSource(Source(type=ConnectorType.DIMSE, name=_NAME, settings=settings))

    assert _clamp_warnings(caplog) == []


@pytest.mark.parametrize(
    "configured",
    [
        ingress_guards.INGRESS_MAX_BYTES,
        _MIB,
        # The shipped default is clamped too, but the factory always passes it, so it cannot be told
        # from an explicit setting. Warning on every default SCP would be noise.
        128 * _MIB,
    ],
)
def test_a_cap_that_is_not_clamped_or_is_the_default_stays_silent(
    configured: int, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.dicom"):
        _scp(configured, name=_NAME)

    assert _clamp_warnings(caplog) == []


@pytest.mark.parametrize(
    ("spec", "warns"),
    [
        (DICOM(ae_title=_SCP_AE, port=0), False),
        (DICOM(ae_title=_SCP_AE, port=0, max_object_bytes=64 * _MIB), True),
    ],
    ids=["factory-default", "explicit-64MiB"],
)
def test_the_clamp_warning_through_the_real_build_path(
    spec: ConnectionSpec, warns: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The same rule through ``DICOM()`` and the runner's own Source builder, which is where the
    default value and the connection name really come from."""
    from messagefoundry.transports.base import build_source

    ic = build_inbound_connection(
        _NAME,
        spec,
        router="r",
        content_type=ContentType.DICOM,
    )
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.dicom"):
        build_source(
            wiring_runner._source_config(ic, "127.0.0.1", {}),
            egress=EgressSettings(deny_by_default=False),
        )

    hits = _clamp_warnings(caplog)
    assert len(hits) == (1 if warns else 0)
    if warns:
        assert repr(_NAME) in hits[0].getMessage()


def test_the_receipt_contract_is_declared_by_the_transport() -> None:
    """The runner picks the handler from ``wants_receipt``, not from the connector type. The two
    sources whose answer is their own protocol status declare it; a wire-reply source does not. Were
    the SCP ever started with the standard handler, every committed object would read as refused."""
    from messagefoundry.transports.base import SourceConnector
    from messagefoundry.transports.http_listener import HttpSource
    from messagefoundry.transports.mllp import MLLPSource

    assert SourceConnector.wants_receipt is False
    assert DicomScpSource.wants_receipt is True
    assert HttpSource.wants_receipt is True
    assert MLLPSource.wants_receipt is False
