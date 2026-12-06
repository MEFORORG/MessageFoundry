# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8411: the listeners read the ingress labels under the inject's bounds.

Before the fix ``_read_ingress_fields`` read the control id, the type and the summary with no
bound, on the event loop and before the ACK. A 64 KB body whose ``\\.in512\\`` escapes expand
reached a peak near 132 MB building a summary, and a control id or type wider than SQL Server's
``NVARCHAR(256)`` and ``NVARCHAR(64)`` columns would have failed the insert there, leaving the
message no row. The refused-body ``ERROR`` row read the same unbounded values.

The message is still accepted and ACKed: these are labels, and none of them refuses a body.

Synthetic HL7 only (CLAUDE.md section 9).
"""

from __future__ import annotations

import tracemalloc
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType, ContentType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.parsing.peek import Peek
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore

_INBOUND = "IB_HL7"

#: The 64 KB expansion body the row measured: one astral character holds the summary four bytes
#: wide, and 8,000 ``\.in512\`` escapes would add about 16 million characters to it.
_EXPANDING = (
    "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r"
    f"PID|1||\U0001f600{'\\.in512\\' * 8000}^^^H^MR\r"
)

#: The inject tests' peak bound for the same read, which this read now shares.
_READ_PEAK_BOUND = 4_000_000


def _body(*, control_id: str = "MSG1", message_type: str = "ADT^A01") -> str:
    return f"MSH|^~\\&|S|F|R|RF|20260101||{message_type}|{control_id}|P|2.5.1\rPID|1||MRN1\r"


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


def _runner(store: MessageStore, kind: ConnectorType) -> tuple[RegistryRunner, InboundConnection]:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            name=_INBOUND,
            spec=ConnectionSpec(kind, {}),
            router="r",
            content_type=ContentType.HL7V2,
        )
    )
    reg.add_router("r", lambda m: [])  # no worker runs; routing is never reached
    runner = RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False))
    return runner, reg.inbound[_INBOUND]


async def _labels(store: MessageStore) -> list[tuple[object, ...]]:
    cur = await store._db.execute("SELECT status, control_id, message_type, summary FROM messages")
    return [tuple(r) for r in await cur.fetchall()]


async def _receive(rr: RegistryRunner, ic: InboundConnection, body: str) -> None:
    """Hand ``body`` to the listener ``ic`` is, and check it was accepted."""
    if ic.spec.type is ConnectorType.HTTP:
        receipt = await rr._handle_inbound_http(ic, body.encode())
        assert receipt.message_id is not None and receipt.refusal is None
    else:
        ack = await rr._handle_inbound(ic, body.encode())
        assert ack is not None and "MSA|AA|" in ack


def test_the_label_read_of_an_expanding_body_stays_within_the_bound() -> None:
    peek = Peek.parse(_EXPANDING)
    tracemalloc.start()
    try:
        fields = wiring_runner._read_ingress_fields(peek)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < _READ_PEAK_BOUND
    assert fields == ("MSG1", "ADT^A01", None)


def test_the_label_read_keeps_an_ordinary_summary() -> None:
    # Control: the bound is not a read that drops every summary.
    fields = wiring_runner._read_ingress_fields(Peek.parse(_body()))
    assert fields == ("MSG1", "ADT^A01", "MRN MRN1")


def test_a_long_later_order_line_the_summary_never_splits_keeps_it() -> None:
    # A field read splits only the first segment of an id, so a long second OBR costs nothing and
    # must not cost the row its summary.
    first_obr = "OBR|1|ORD1|ACC1"
    body = (
        "MSH|^~\\&|S|F|R|RF|20260101||ORU^R01|MSG1|P|2.5.1\r"
        f"PID|1||MRN1\r{first_obr}\rOBR|2|ORD2|ACC2|{'Z' * 17_000}\r"
    )
    fields = wiring_runner._read_ingress_fields(Peek.parse(body))
    assert fields.summary == "MRN MRN1 · Order ORD1 · Acc ACC1"


def test_a_fault_in_the_summary_measure_costs_the_summary_not_the_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    peek = Peek.parse(_body())
    real_field = Peek.field

    def field(self: Peek, path: str) -> str | None:
        if path == "ORC-2":
            raise IndexError("synthetic")
        return real_field(self, path)

    monkeypatch.setattr(Peek, "field", field)
    assert wiring_runner._read_ingress_fields(peek) == ("MSG1", "ADT^A01", None)


@pytest.mark.parametrize("kind", [ConnectorType.MLLP, ConnectorType.HTTP], ids=["mllp", "http"])
@pytest.mark.parametrize(
    ("control_id", "message_type", "expected"),
    [
        ("C" * 256, "ADT^A01", ("C" * 256, "ADT^A01")),
        ("C" * 257, "ADT^A01", (None, "ADT^A01")),
        ("MSG1", "A" * 64, ("MSG1", "A" * 64)),
        ("MSG1", "A" * 65, ("MSG1", None)),
        # SQL Server counts UTF-16 units: 129 astral characters are 258.
        ("\U0001f600" * 129, "ADT^A01", (None, "ADT^A01")),
    ],
)
async def test_a_listener_stores_no_label_too_wide_for_the_narrowest_column(
    store: MessageStore,
    kind: ConnectorType,
    control_id: str,
    message_type: str,
    expected: tuple[str | None, str | None],
) -> None:
    rr, ic = _runner(store, kind)
    await _receive(rr, ic, _body(control_id=control_id, message_type=message_type))
    [(status, stored_control, stored_type, _summary)] = await _labels(store)
    assert status == MessageStatus.RECEIVED.value
    assert (stored_control, stored_type) == expected


@pytest.mark.parametrize("kind", [ConnectorType.MLLP, ConnectorType.HTTP], ids=["mllp", "http"])
async def test_a_listener_accepts_an_expanding_body_with_no_summary(
    store: MessageStore, kind: ConnectorType
) -> None:
    rr, ic = _runner(store, kind)
    await _receive(rr, ic, _EXPANDING)
    assert await _labels(store) == [(MessageStatus.RECEIVED.value, "MSG1", "ADT^A01", None)]


async def test_a_refused_bodys_error_row_takes_the_same_bounds(store: MessageStore) -> None:
    rr, ic = _runner(store, ConnectorType.MLLP)
    body = _EXPANDING.replace("|MSG1|", f"|{'C' * 257}|")
    await rr._record_refused(ic, body.encode(), body, error="refused", peek=Peek.parse(body))
    assert await _labels(store) == [(MessageStatus.ERROR.value, None, "ADT^A01", None)]


async def test_a_refused_bodys_label_fault_stores_the_row_with_no_labels(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The row counts the refusal, so a faulting label read must cost the labels, not the row.
    def fault(peek: Peek) -> object:
        raise IndexError("synthetic")

    monkeypatch.setattr(wiring_runner, "_read_ingress_fields", fault)
    rr, ic = _runner(store, ConnectorType.MLLP)
    body = _body()
    await rr._record_refused(ic, body.encode(), body, error="refused", peek=Peek.parse(body))
    assert await _labels(store) == [(MessageStatus.ERROR.value, None, None, None)]
