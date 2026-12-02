# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The HTTP listener's in-flight body budget (BACKLOG #6978).

``max_body_bytes`` bounds one body and ``max_connections`` bounds the connections, so before this
budget the bodies one listener could hold at once were bounded only by their product: at the
defaults, 256 connections of 16 MiB each, 4 GiB of resident payload. ``max_inflight_body_bytes``
bounds the body bytes of every request being read or handed to the engine at once. Each body is
charged as its bytes arrive, so a peer that only declares a body holds nothing. A request whose
declared body does not fit what bodies already hold is refused ``503`` with ``Retry-After`` before a
body byte is read; one whose arriving bytes would take the listener over the budget is refused the
same way mid-body. A body larger than the whole budget can never fit, so it is refused ``413``.
Synthetic, PHI-free payloads only."""

from __future__ import annotations

import asyncio
import gc
import logging
import traceback
import weakref
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.wiring import Http, WiringError
from messagefoundry.transports import admission, http_listener
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.transports.receipt import IngressReceipt, receipt_handler

_CONTINUE = http_listener._CONTINUE
_RETRY_AFTER = str(http_listener.BODY_BUDGET_RETRY_AFTER_SECONDS)


class _Started:
    def __init__(self, source: HttpSource, bodies: list[bytes], events: list[tuple[Any, ...]]):
        self.source = source
        self.bodies = bodies
        self.events = events


async def _start(**settings: Any) -> _Started:
    base: dict[str, Any] = {"host": "127.0.0.1", "port": 0}
    base.update(settings)
    source = HttpSource(Source(type=ConnectorType.HTTP, name="IB_BUDGET", settings=base))
    bodies: list[bytes] = []
    events: list[tuple[Any, ...]] = []

    async def handler(raw: bytes) -> IngressReceipt:
        bodies.append(raw)
        return IngressReceipt.accepted(f"msg-{len(bodies)}")

    async def sink(kind: str, peer_host: str | None, reason: str | None) -> None:
        events.append((kind, reason))

    source.on_connection_event = sink
    await source.start(receipt_handler(handler))
    return _Started(source, bodies, events)


def _head(length: int, *extra: str) -> bytes:
    lines = ["POST /ingest HTTP/1.1", "Host: localhost", f"Content-Length: {length}", *extra]
    return "\r\n".join([*lines, "", ""]).encode("ascii")


async def _answer(reader: asyncio.StreamReader) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(-1), 5.0)
    except (ConnectionResetError, OSError):
        return b""


def _status(answer: bytes) -> int:
    return int(answer.split(b" ", 2)[1]) if answer else 0


def _headers(answer: bytes) -> dict[str, str]:
    head = answer.partition(b"\r\n\r\n")[0].decode("iso-8859-1").split("\r\n")[1:]
    return {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in head)}


async def _until(predicate: Any) -> None:
    for _ in range(300):
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not reached")


class _Peer:
    """One client connection kept open across several writes."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer

    @classmethod
    async def open(cls, port: int, data: bytes) -> _Peer:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        peer = cls(reader, writer)
        await peer.send(data)
        return peer

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def answer(self) -> bytes:
        return await _answer(self.reader)

    def close(self) -> None:
        self.writer.close()


async def _send_and_read(port: int, data: bytes) -> bytes:
    peer = await _Peer.open(port, data)
    try:
        return await peer.answer()
    finally:
        peer.close()


async def test_a_body_that_does_not_fit_what_is_held_is_refused_503_before_it_is_read() -> None:
    """One request holds 900 received bytes of a 1500-byte budget. A second request declaring
    1000 more is refused at once with ``503`` and ``Retry-After``, before the listener reads a
    byte of it. Once the first is answered its share is free again, and a third is read.

    Before the budget the second request was read like the first: the listener waited for its
    body, so it got no answer here within the read timeout."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1500)
    source, port = started.source, started.source.sockport
    peers: list[_Peer] = []
    try:
        first = await _Peer.open(port, _head(1000) + b"a" * 900)
        peers.append(first)
        await _until(lambda: source._inflight_body_bytes == 900)
        second = await _send_and_read(port, _head(1000))
        assert _status(second) == 503
        assert _headers(second)["retry-after"] == _RETRY_AFTER
        assert ("at_capacity", "max_inflight_body_bytes") in started.events
        await first.send(b"a" * 100)
        assert _status(await first.answer()) == 202
        assert source._inflight_body_bytes == 0
        assert _status(await _send_and_read(port, _head(1000) + b"b" * 1000)) == 202
    finally:
        for peer in peers:
            peer.close()
        await source.stop()
    assert started.bodies == [b"a" * 1000, b"b" * 1000]


async def test_bytes_that_would_take_the_listener_over_the_budget_are_refused_mid_body() -> None:
    """Two requests fit when declared, but their bodies together would not: the one whose bytes
    arrive over the budget is refused ``503`` and its share given back, and the other completes."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1500)
    source, port = started.source, started.source.sockport
    peers: list[_Peer] = []
    try:
        first = await _Peer.open(port, _head(1000) + b"a" * 500)
        peers.append(first)
        await _until(lambda: source._inflight_body_bytes == 500)
        second = await _Peer.open(port, _head(1000) + b"b" * 900)
        peers.append(second)
        await _until(lambda: source._inflight_body_bytes == 1400)
        await first.send(b"a" * 200)  # 1600 would be over the budget
        refused = await first.answer()
        assert _status(refused) == 503
        assert _headers(refused)["retry-after"] == _RETRY_AFTER
        await _until(lambda: source._inflight_body_bytes == 900)
        await second.send(b"b" * 100)
        assert _status(await second.answer()) == 202
    finally:
        for peer in peers:
            peer.close()
        await source.stop()
    assert started.bodies == [b"b" * 1000]


async def test_a_declared_body_never_sent_holds_no_room() -> None:
    """Bytes promised are not bytes held. Requests that declare the whole budget and send nothing
    do not keep a request that does send its body out."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source, port = started.source, started.source.sockport
    peers: list[_Peer] = []
    try:
        for _ in range(3):
            peers.append(await _Peer.open(port, _head(1000)))
        await asyncio.sleep(0.1)
        assert source._inflight_body_bytes == 0
        assert _status(await _send_and_read(port, _head(1000) + b"c" * 1000)) == 202
    finally:
        for peer in peers:
            peer.close()
        await source.stop()


async def test_a_request_whose_body_stops_short_gives_its_share_back() -> None:
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source, port = started.source, started.source.sockport
    try:
        peer = await _Peer.open(port, _head(1000) + b"a" * 10)
        await _until(lambda: source._inflight_body_bytes == 10)
        peer.writer.write_eof()  # the body stops short: refused 400, and its share released
        assert _status(await peer.answer()) == 400
        peer.close()
        await _until(lambda: source._inflight_body_bytes == 0)
        assert _status(await _send_and_read(port, _head(1000) + b"c" * 1000)) == 202
    finally:
        await source.stop()


async def test_a_refused_request_that_expects_continue_gets_no_100() -> None:
    """The room is checked before the interim answer, so a client that waits for it is told to
    retry instead of being invited to send a body the listener has no room for."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source, port = started.source, started.source.sockport
    peers: list[_Peer] = []
    try:
        peers.append(await _Peer.open(port, _head(1000) + b"a" * 999))
        await _until(lambda: source._inflight_body_bytes == 999)
        second = await _send_and_read(port, _head(10, "Expect: 100-continue"))
    finally:
        for peer in peers:
            peer.close()
        await source.stop()
    assert _status(second) == 503
    assert _CONTINUE not in second


async def test_a_budget_refusal_is_not_told_to_the_refusal_observers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The alert those observers feed names the allowlist and the connection caps as its cause,
    which a budget refusal is not; the ``at_capacity`` event names it instead."""
    seen: list[str] = []
    monkeypatch.setattr(admission, "_REFUSAL_OBSERVERS", (seen.append,))
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source, port = started.source, started.source.sockport
    peers: list[_Peer] = []
    try:
        peers.append(await _Peer.open(port, _head(1000) + b"a" * 999))
        await _until(lambda: source._inflight_body_bytes == 999)
        assert _status(await _send_and_read(port, _head(10))) == 503
    finally:
        for peer in peers:
            peer.close()
        await source.stop()
    assert seen == []


async def test_with_max_body_bytes_off_a_body_over_the_whole_budget_is_413() -> None:
    """It could never fit, so asking the sender to retry would be false. The reason names the
    budget, since ``max_body_bytes`` is off."""
    started = await _start(max_body_bytes=None, max_inflight_body_bytes=100)
    try:
        answer = await _send_and_read(started.source.sockport, _head(101))
    finally:
        await started.source.stop()
    assert _status(answer) == 413
    assert b"max_inflight_body_bytes" in answer
    assert started.bodies == []


async def test_the_budget_switched_off_bounds_nothing() -> None:
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=0)
    source, port = started.source, started.source.sockport
    assert source.max_inflight_body_bytes is None
    peers: list[_Peer] = []
    try:
        first = await _Peer.open(port, _head(1000) + b"a" * 999)
        peers.append(first)
        await asyncio.sleep(0.1)
        second = await _send_and_read(port, _head(1000) + b"b" * 1000)
        await first.send(b"a")
        first_answer = await first.answer()
    finally:
        for peer in peers:
            peer.close()
        await source.stop()
    assert (_status(first_answer), _status(second)) == (202, 202)
    assert source._inflight_body_bytes == 0


def test_the_default_budget_binds_below_what_the_connection_and_body_caps_allow() -> None:
    source = HttpSource(Source(type=ConnectorType.HTTP, settings={"port": 0}))
    assert source.max_inflight_body_bytes == http_listener.DEFAULT_MAX_INFLIGHT_BODY_BYTES
    assert source.max_connections is not None and source.max_body_bytes is not None
    assert source.max_body_bytes <= source.max_inflight_body_bytes
    assert source.max_inflight_body_bytes < source.max_connections * source.max_body_bytes


def test_a_body_cap_above_the_budget_is_refused_at_construction() -> None:
    """A body that passes ``max_body_bytes`` must be able to fit an idle budget, or it would be
    refused every time; the refusal names both settings and withholds both values."""
    settings = {"port": 0, "max_body_bytes": 2001, "max_inflight_body_bytes": 2000}
    with pytest.raises(ValueError, match="max_inflight_body_bytes.*max_body_bytes") as caught:
        HttpSource(Source(type=ConnectorType.HTTP, settings=settings))
    assert "2000" not in str(caught.value) and "2001" not in str(caught.value)


def test_the_factory_default_is_the_listener_default() -> None:
    default = http_listener.DEFAULT_MAX_INFLIGHT_BODY_BYTES
    assert Http(port=0).settings["max_inflight_body_bytes"] == default
    assert Http(port=0, max_inflight_body_bytes=None).settings["max_inflight_body_bytes"] is None


def test_the_factory_refuses_a_body_cap_above_the_budget() -> None:
    """So ``validate`` and the IDE refuse what the listener would refuse when built."""
    with pytest.raises(WiringError, match="max_inflight_body_bytes.*max_body_bytes"):
        Http(port=0, max_inflight_body_bytes=8 * 1024 * 1024)
    Http(port=0, max_inflight_body_bytes=8 * 1024 * 1024, max_body_bytes=8 * 1024 * 1024)
    Http(port=0, max_inflight_body_bytes=None)


def test_switching_the_budget_off_logs_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.http_listener"):
        HttpSource(Source(type=ConnectorType.HTTP, settings={"port": 0}))
        assert not [r for r in caplog.records if "max_inflight_body_bytes is off" in r.message]
        HttpSource(
            Source(type=ConnectorType.HTTP, settings={"port": 0, "max_inflight_body_bytes": 0})
        )
    assert [r for r in caplog.records if "max_inflight_body_bytes is off" in r.message]


async def test_a_request_that_times_out_mid_body_gives_its_share_back() -> None:
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000, receive_timeout=0.3)
    source, port = started.source, started.source.sockport
    peer = await _Peer.open(port, _head(1000) + b"a" * 400)
    try:
        await _until(lambda: source._inflight_body_bytes == 400)
        assert _status(await peer.answer()) == 408
        await _until(lambda: source._inflight_body_bytes == 0)
        assert _status(await _send_and_read(port, _head(1000) + b"c" * 1000)) == 202
    finally:
        peer.close()
        await source.stop()


async def test_a_handler_fault_gives_the_share_back() -> None:
    source = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "host": "127.0.0.1",
                "port": 0,
                "max_body_bytes": 1000,
                "max_inflight_body_bytes": 1000,
            },
        )
    )

    async def handler(raw: bytes) -> IngressReceipt:
        raise RuntimeError("synthetic handler fault")

    await source.start(receipt_handler(handler))
    try:
        answer = await _send_and_read(source.sockport, _head(1000) + b"a" * 1000)
        assert _status(answer) == 500
        assert source._inflight_body_bytes == 0
    finally:
        await source.stop()


def _read_exactly_locals(exc: BaseException) -> dict[str, Any]:
    """The locals ``_read_exactly`` still holds through ``exc``'s traceback.

    A refusal gives the request's share back as soon as it is caught, while the exception, and with
    it the frame that read the body, lives on through the refusal's event and audit writes. Whatever
    that frame still holds is resident payload the budget no longer counts."""
    for frame, _ in traceback.walk_tb(exc.__traceback__):
        if frame.f_code is http_listener._read_exactly.__code__:
            return dict(frame.f_locals)
    raise AssertionError("_read_exactly is not on the traceback")


def _resident(locals_: dict[str, Any]) -> int:
    return sum(len(v) for v in locals_.values() if isinstance(v, (bytes, bytearray)))


async def test_a_body_that_stops_short_leaves_no_bytes_behind_its_refusal() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"a" * 300)
    reader.feed_eof()
    with pytest.raises(http_listener.HttpRequestError) as caught:
        await http_listener._read_exactly(reader, 1000)
    assert _resident(_read_exactly_locals(caught.value)) == 0


async def test_a_mid_body_budget_refusal_leaves_no_bytes_behind_it() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"a" * 300)
    charged: list[int] = []

    def charge(size: int) -> None:
        if charged:
            raise http_listener.HttpRequestError(503, "max_inflight_body_bytes", kind="at_capacity")
        charged.append(size)

    async def feed_more() -> None:
        await asyncio.sleep(0.05)
        reader.feed_data(b"b" * 300)

    feeder = asyncio.create_task(feed_more())
    with pytest.raises(http_listener.HttpRequestError) as caught:
        await http_listener._read_exactly(reader, 1000, charge=charge)
    await feeder
    assert charged == [300]
    assert _resident(_read_exactly_locals(caught.value)) == 0


async def test_a_body_read_cancelled_by_the_receive_timeout_leaves_no_bytes_behind() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"a" * 300)
    caught: list[BaseException] = []

    async def read() -> bytes:
        try:
            return await http_listener._read_exactly(reader, 1000)
        except asyncio.CancelledError as exc:
            caught.append(exc)
            raise

    with pytest.raises(TimeoutError):
        await asyncio.wait_for(read(), 0.1)
    assert len(caught) == 1
    assert _resident(_read_exactly_locals(caught[0])) == 0


async def test_a_failed_body_read_leaves_no_bytes_behind() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"a" * 300)

    async def reset() -> None:
        await asyncio.sleep(0.05)
        reader.set_exception(ConnectionResetError("synthetic reset"))

    resetter = asyncio.create_task(reset())
    with pytest.raises(ConnectionResetError) as caught:
        await http_listener._read_exactly(reader, 1000)
    await resetter
    assert _resident(_read_exactly_locals(caught.value)) == 0


async def test_a_failed_body_read_gives_its_share_back_before_its_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read that fails with an ``OSError`` leaves ``_serve_one`` for ``_on_client``, which writes
    its ``peer_reset`` event before its own give-back; the share is given back first."""

    async def failing_read(reader: asyncio.StreamReader, n: int, *, charge: Any = None) -> bytes:
        charge(300)
        raise ConnectionResetError("synthetic reset")

    monkeypatch.setattr(http_listener, "_read_exactly", failing_read)
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source = started.source
    held: list[int] = []
    sink = source.on_connection_event

    async def recording_sink(kind: str, peer_host: str | None, reason: str | None) -> None:
        if kind == "peer_reset":
            held.append(source._inflight_body_bytes)
        assert sink is not None
        await sink(kind, peer_host, reason)

    source.on_connection_event = recording_sink
    try:
        await _send_and_read(source.sockport, _head(1000) + b"a" * 1000)
        await _until(lambda: bool(held))
        assert held == [0]
    finally:
        await source.stop()


class _Holder:
    """Something a handler frame holds beside the body, which a weak reference can watch."""

    def __init__(self, body: bytes) -> None:
        self.body = body


async def test_a_handler_fault_holds_no_body_through_its_event() -> None:
    """The handler-fault arm gives the share back before its event and answer writes, so the frames
    that held the body must be freed before they run. The handler raises the way aiosqlite does,
    with the error a local of the frame that raised it, a reference cycle that leaving the
    ``except`` block cannot free; the cyclic collector is off so it cannot free it either."""
    source = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "host": "127.0.0.1",
                "port": 0,
                "max_body_bytes": 1000,
                "max_inflight_body_bytes": 1000,
            },
        )
    )
    watched: list[weakref.ref[_Holder]] = []
    seen: list[tuple[int, bool]] = []

    async def handler(raw: bytes) -> IngressReceipt:
        holder = _Holder(raw)
        watched.append(weakref.ref(holder))
        err = RuntimeError("synthetic handler fault")
        raise err

    async def sink(kind: str, peer_host: str | None, reason: str | None) -> None:
        if kind == "handler_error":
            seen.append((source._inflight_body_bytes, watched[0]() is None))

    source.on_connection_event = sink
    await source.start(receipt_handler(handler))
    gc.disable()
    try:
        answer = await _send_and_read(source.sockport, _head(1000) + b"a" * 1000)
        assert _status(answer) == 500
        assert seen == [(0, True)]
    finally:
        gc.enable()
        await source.stop()


async def test_a_read_refusal_holds_no_body_through_its_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The read-refusal arms give the share back before their writes too, with the same cycle."""
    watched: list[weakref.ref[_Holder]] = []

    async def refusing_read(reader: asyncio.StreamReader, n: int, *, charge: Any = None) -> bytes:
        holder = _Holder(await reader.readexactly(300))
        charge(300)
        watched.append(weakref.ref(holder))
        err = http_listener.HttpRequestError(400, "synthetic refusal", kind="framing_error")
        raise err

    monkeypatch.setattr(http_listener, "_read_exactly", refusing_read)
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    source = started.source
    seen: list[tuple[int, bool]] = []

    async def sink(kind: str, peer_host: str | None, reason: str | None) -> None:
        if kind == "framing_error":
            seen.append((source._inflight_body_bytes, watched[0]() is None))

    source.on_connection_event = sink
    gc.disable()
    try:
        answer = await _send_and_read(source.sockport, _head(1000) + b"a" * 1000)
        assert _status(answer) == 400
        assert seen == [(0, True)]
    finally:
        gc.enable()
        await source.stop()


def test_release_frames_frees_a_cycle_through_the_cause_chain() -> None:
    watched: list[weakref.ref[_Holder]] = []

    def inner() -> None:
        holder = _Holder(b"a" * 300)
        watched.append(weakref.ref(holder))
        err = OSError("synthetic")
        raise err

    def outer() -> None:
        try:
            inner()
        except OSError as exc:
            raise RuntimeError("wrapped") from exc

    gc.disable()
    try:
        try:
            outer()
        except RuntimeError as exc:
            http_listener._release_frames(exc)
        assert watched[0]() is None
    finally:
        gc.enable()
