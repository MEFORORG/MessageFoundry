# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The HTTP listener's in-flight body budget (BACKLOG #6978).

``max_body_bytes`` bounds one body and ``max_connections`` bounds the connections, so before this
budget the bodies one listener could hold at once were bounded only by their product: at the
defaults, 256 connections of 16 MiB each, 4 GiB of resident payload from authenticated peers.
``max_inflight_body_bytes`` bounds the declared bytes of every body being read or handed to the
engine at once. A request whose declared body does not fit in what is left is refused ``503`` with
``Retry-After`` before a body byte is read, rather than buffered. A body larger than the whole
budget can never fit, so it is refused ``413``. Synthetic, PHI-free payloads only."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.wiring import Http
from messagefoundry.transports import http_listener
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.transports.receipt import IngressReceipt, receipt_handler

_CONTINUE = http_listener._CONTINUE


class _Started:
    def __init__(self, source: HttpSource, bodies: list[bytes], events: list[tuple[Any, ...]]):
        self.source = source
        self.bodies = bodies
        self.events = events


async def _start(**settings: Any) -> _Started:
    base: dict[str, Any] = {"host": "127.0.0.1", "port": 0}
    base.update(settings)
    source = HttpSource(Source(type=ConnectorType.HTTP, settings=base))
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
    for _ in range(200):
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not reached")


async def _send_and_read(port: int, head: bytes, body: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(head + body)
        await writer.drain()
        return await _answer(reader)
    finally:
        writer.close()
        try:  # noqa: SIM105
            await writer.wait_closed()
        except OSError:
            pass


async def test_a_body_that_does_not_fit_the_budget_is_refused_503_not_buffered() -> None:
    """One request holds 1000 of a 1500-byte budget while its body arrives. A second request
    declaring 1000 more is refused at once with ``503`` and ``Retry-After``, before the listener
    reads a byte of it. Once the first is answered its share is free again, and a third is read.

    Before the budget the second request was read like the first: the listener waited for its
    body, so it got no answer here within the read timeout."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1500)
    port = started.source.sockport
    first_reader, first_writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        first_writer.write(_head(1000) + b"a" * 10)  # holds its share while the rest is awaited
        await first_writer.drain()
        await _until(lambda: started.source._inflight_body_bytes == 1000)
        second = await _send_and_read(port, _head(1000), b"")
        assert _status(second) == 503
        assert _headers(second)["retry-after"] == str(http_listener.BODY_BUDGET_RETRY_AFTER_SECONDS)
        assert ("at_capacity", "max_inflight_body_bytes") in started.events
        first_writer.write(b"a" * 990)
        await first_writer.drain()
        first = await _answer(first_reader)
    finally:
        first_writer.close()
    try:
        assert _status(first) == 202
        assert started.source._inflight_body_bytes == 0
        third = await _send_and_read(port, _head(1000), b"b" * 1000)
        assert _status(third) == 202
    finally:
        await started.source.stop()
    assert started.bodies == [b"a" * 1000, b"b" * 1000]


async def test_a_request_whose_body_never_arrives_gives_its_share_back() -> None:
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    port = started.source.sockport
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(_head(1000) + b"a" * 10)
        await writer.drain()
        writer.write_eof()  # the body stops short: refused 400, and its share released
        assert _status(await _answer(reader)) == 400
        writer.close()
        await _until(lambda: started.source._inflight_body_bytes == 0)
        assert _status(await _send_and_read(port, _head(1000), b"c" * 1000)) == 202
    finally:
        await started.source.stop()


async def test_a_refused_request_that_expects_continue_gets_no_100() -> None:
    """The budget is taken before the interim answer, so a client that waits for it is told to
    retry instead of being invited to send a body the listener has no room for."""
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=1000)
    port = started.source.sockport
    first_reader, first_writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        first_writer.write(_head(1000) + b"a")
        await first_writer.drain()
        await _until(lambda: started.source._inflight_body_bytes == 1000)
        second = await _send_and_read(port, _head(10, "Expect: 100-continue"), b"")
    finally:
        first_writer.close()
        await started.source.stop()
    assert _status(second) == 503
    assert _CONTINUE not in second


async def test_with_max_body_bytes_off_a_body_over_the_whole_budget_is_413() -> None:
    """It could never fit, so asking the sender to retry would be false."""
    started = await _start(max_body_bytes=None, max_inflight_body_bytes=100)
    try:
        answer = await _send_and_read(started.source.sockport, _head(101), b"")
    finally:
        await started.source.stop()
    assert _status(answer) == 413
    assert started.bodies == []


async def test_the_budget_switched_off_bounds_nothing() -> None:
    started = await _start(max_body_bytes=1000, max_inflight_body_bytes=0)
    port = started.source.sockport
    first_reader, first_writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        first_writer.write(_head(1000) + b"a")
        await first_writer.drain()
        await asyncio.sleep(0.1)
        second = await _send_and_read(port, _head(1000), b"b" * 1000)
        first_writer.write(b"a" * 999)
        await first_writer.drain()
        first = await _answer(first_reader)
    finally:
        first_writer.close()
        await started.source.stop()
    assert (_status(first), _status(second)) == (202, 202)


def test_the_default_budget_binds_below_what_the_connection_and_body_caps_allow() -> None:
    source = HttpSource(Source(type=ConnectorType.HTTP, settings={"port": 0}))
    assert source.max_inflight_body_bytes == http_listener.DEFAULT_MAX_INFLIGHT_BODY_BYTES
    assert source.max_connections is not None and source.max_body_bytes is not None
    assert source.max_body_bytes <= source.max_inflight_body_bytes
    assert source.max_inflight_body_bytes < source.max_connections * source.max_body_bytes


def test_a_body_cap_above_the_budget_is_refused_at_construction() -> None:
    """A body that passes ``max_body_bytes`` must be able to fit an empty budget, or it would be
    refused every time; the refusal names both settings and withholds both values."""
    settings = {"port": 0, "max_body_bytes": 2001, "max_inflight_body_bytes": 2000}
    with pytest.raises(ValueError, match="max_body_bytes.*max_inflight_body_bytes") as caught:
        HttpSource(Source(type=ConnectorType.HTTP, settings=settings))
    assert "2000" not in str(caught.value) and "2001" not in str(caught.value)


def test_the_factory_carries_the_budget() -> None:
    assert Http(port=0).settings["max_inflight_body_bytes"] == 256 * 1024 * 1024
    assert Http(port=0, max_inflight_body_bytes=None).settings["max_inflight_body_bytes"] is None
