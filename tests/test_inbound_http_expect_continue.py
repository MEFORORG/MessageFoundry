# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inbound HTTP listener answers ``Expect: 100-continue`` (BACKLOG #6476).

A client that sends the expectation waits a short while for ``100 Continue`` or a final status
before it sends its body. Before this change the listener answered neither, so every such client
sat out its own wait first, and one that waits longer than ``receive_timeout`` got a ``408``.

The interim answer is sent only once the request is authorised and its declared size is within
``max_body_bytes``, immediately before the body is read. So an unauthorised or over-size request
gets its refusal and never a ``100``, and its client is never invited to send the body. The refusal
arms pinned here are at least a wrong or missing credential, a repeated credential header, a spent
failed-attempt budget and an over-size declaration. No ``100`` is sent to an HTTP/1.0 client, which
RFC 9110 section 10.1.1 forbids, nor for a request with no content or once ``stop()`` has begun.
Synthetic, PHI-free payloads only."""

from __future__ import annotations

import asyncio
from typing import Any

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.transports.receipt import IngressReceipt, receipt_handler

_KEY = "synthetic-intake-key"
_CONTINUE = b"HTTP/1.1 100 Continue\r\n\r\n"
#: Long enough for a loopback answer, short enough that a listener that never answers the
#: expectation fails the test quickly rather than at the client's own timeout.
_INTERIM_WAIT = 2.0


class _Started:
    def __init__(self, source: HttpSource, bodies: list[bytes]) -> None:
        self.source = source
        self.bodies = bodies


async def _start(**settings: Any) -> _Started:
    base: dict[str, Any] = {"host": "127.0.0.1", "port": 0}
    base.update(settings)
    source = HttpSource(Source(type=ConnectorType.HTTP, settings=base))
    bodies: list[bytes] = []

    async def handler(raw: bytes) -> IngressReceipt:
        bodies.append(raw)
        return IngressReceipt.accepted("msg-1")

    await source.start(receipt_handler(handler))
    return _Started(source, bodies)


def _head(
    body_length: int,
    *,
    expect: str | None = "100-continue",
    version: str = "HTTP/1.1",
    key: str | None = None,
    extra: tuple[str, ...] = (),
) -> bytes:
    lines = [f"POST /ingest {version}", "Host: localhost", f"Content-Length: {body_length}"]
    if expect is not None:
        lines.append(f"Expect: {expect}")
    if key is not None:
        lines.append(f"x-api-key: {key}")
    lines.extend(extra)
    return ("\r\n".join([*lines, "", ""])).encode("ascii")


async def _first_answer(reader: asyncio.StreamReader) -> bytes:
    """The first response head the listener writes, or ``b""`` when it writes none in time."""
    try:
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _INTERIM_WAIT)
    except (TimeoutError, asyncio.IncompleteReadError, ConnectionResetError):
        return b""


async def _exchange(
    port: int, head: bytes, body: bytes, *, wait_for_interim: bool = True
) -> tuple[bytes, bytes]:
    """Send ``head``; if ``wait_for_interim``, wait for the listener's first answer before the body,
    as a client honouring the expectation does. Returns that first answer and everything after."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(head)
        await writer.drain()
        first = b""
        if wait_for_interim:
            first = await _first_answer(reader)
            if first != _CONTINUE:
                # A final answer, or none: a client honouring the expectation sends no body then.
                try:
                    rest = await asyncio.wait_for(reader.read(-1), 5.0)
                except (ConnectionResetError, OSError):
                    rest = b""
                return first, rest
        writer.write(body)
        await writer.drain()
        try:
            rest = await asyncio.wait_for(reader.read(-1), 5.0)
        except (ConnectionResetError, OSError):
            rest = b""
        return first, rest
    finally:
        writer.close()
        try:  # noqa: SIM105
            await writer.wait_closed()
        except OSError:
            pass


def _status(head: bytes) -> int:
    return int(head.split(b" ", 2)[1]) if head else 0


async def test_an_authorised_request_is_answered_100_continue_before_its_body() -> None:
    started = await _start(intake_auth="api_key", intake_api_key=_KEY)
    try:
        first, rest = await _exchange(started.source.sockport, _head(2, key=_KEY), b"{}")
    finally:
        await started.source.stop()
    assert first == _CONTINUE
    assert _status(rest) == 202
    assert started.bodies == [b"{}"]


async def test_an_unauthorised_request_gets_its_refusal_and_never_a_100_continue() -> None:
    started = await _start(intake_auth="api_key", intake_api_key=_KEY)
    try:
        first, rest = await _exchange(started.source.sockport, _head(2, key="wrong"), b"{}")
    finally:
        await started.source.stop()
    assert _status(first) == 401
    assert _CONTINUE not in first + rest
    assert started.bodies == []


async def test_a_request_with_no_credential_gets_its_refusal_and_never_a_100_continue() -> None:
    started = await _start(intake_auth="bearer", intake_api_key=_KEY)
    try:
        first, rest = await _exchange(started.source.sockport, _head(2), b"{}")
    finally:
        await started.source.stop()
    assert _status(first) == 401
    assert _CONTINUE not in first + rest
    assert started.bodies == []


async def test_a_repeated_credential_header_gets_400_and_never_a_100_continue() -> None:
    started = await _start(intake_auth="api_key", intake_api_key=_KEY)
    try:
        first, rest = await _exchange(
            started.source.sockport, _head(2, key=_KEY, extra=(f"x-api-key: {_KEY}",)), b"{}"
        )
    finally:
        await started.source.stop()
    assert _status(first) == 400
    assert _CONTINUE not in first + rest
    assert started.bodies == []


async def test_a_spent_failed_attempt_budget_gets_429_and_never_a_100_continue() -> None:
    """The budget is consulted before the credential, so even the right key is refused here."""

    class _Spent:
        def check(self, peer: str) -> bool:
            return False

        def charge_failure(self, peer: str, *, charge_global: bool = True) -> None:
            pass

        def note_success(self, peer: str) -> None:
            pass

    started = await _start(intake_auth="api_key", intake_api_key=_KEY)
    started.source.intake_rate_limiter = _Spent()  # type: ignore[assignment]
    try:
        first, rest = await _exchange(started.source.sockport, _head(2, key=_KEY), b"{}")
    finally:
        await started.source.stop()
    assert _status(first) == 429
    assert _CONTINUE not in first + rest
    assert started.bodies == []


async def test_no_100_continue_is_sent_once_stop_has_begun() -> None:
    """A stop() that begins between the head and the body leaves the body read to the shutdown
    handling it would get without the expectation (BACKLOG #5715), rather than writing an
    invitation the listener is about to close on. Here the listener only reads as stopping, so the
    body sent with the head is still read and answered."""
    started = await _start()
    source = started.source
    authorize = source._authorize_head

    def _authorize_then_stop(head: Any, peer_host: str | None) -> None:
        authorize(head, peer_host)
        source._admission.stopping = True

    source._authorize_head = _authorize_then_stop  # type: ignore[method-assign]
    try:
        first, rest = await _exchange(source.sockport, _head(2), b"{}", wait_for_interim=False)
    finally:
        source._admission.stopping = False
        await source.stop()
    assert _CONTINUE not in first + rest
    assert _status(rest) == 202


async def test_an_over_size_request_gets_413_and_never_a_100_continue() -> None:
    started = await _start(max_body_bytes=4)
    try:
        first, rest = await _exchange(started.source.sockport, _head(10), b"0123456789")
    finally:
        await started.source.stop()
    assert _status(first) == 413
    assert _CONTINUE not in first + rest
    assert started.bodies == []


async def test_without_intake_auth_the_100_continue_follows_the_head() -> None:
    started = await _start()
    try:
        first, rest = await _exchange(started.source.sockport, _head(2), b"{}")
    finally:
        await started.source.stop()
    assert first == _CONTINUE
    assert _status(rest) == 202


async def test_the_expectation_token_is_case_insensitive() -> None:
    started = await _start()
    try:
        first, rest = await _exchange(
            started.source.sockport, _head(2, expect="100-Continue"), b"{}"
        )
    finally:
        await started.source.stop()
    assert first == _CONTINUE
    assert _status(rest) == 202


async def test_the_expectation_is_found_in_a_list_or_a_second_expect_line() -> None:
    """A field sent twice is one comma-separated list (RFC 9110 section 5.3), and the head parse
    keeps only the last value of each header, so the expectation is read across every line."""
    started = await _start()
    try:
        port = started.source.sockport
        listed = await _exchange(port, _head(2, expect="synthetic, 100-continue"), b"{}")
        split = await _exchange(port, _head(2, expect="100-continue\r\nExpect: synthetic"), b"{}")
    finally:
        await started.source.stop()
    for first, rest in (listed, split):
        assert first == _CONTINUE
        assert _status(rest) == 202


async def test_no_100_continue_is_sent_without_the_expectation_or_for_http_1_0() -> None:
    """RFC 9110 section 10.1.1: a server MUST NOT send ``100 Continue`` to an HTTP/1.0 client, and
    there is nothing to send it for without the expectation. The body is read as before."""
    started = await _start()
    try:
        plain = await _exchange(
            started.source.sockport, _head(2, expect=None), b"{}", wait_for_interim=False
        )
        old = await _exchange(
            started.source.sockport, _head(2, version="HTTP/1.0"), b"{}", wait_for_interim=False
        )
    finally:
        await started.source.stop()
    for _, rest in (plain, old):
        assert _status(rest) == 202
        assert _CONTINUE not in rest


async def test_no_100_continue_is_sent_for_an_empty_body() -> None:
    """A request with no content has no body to hold back, so the final answer comes directly."""
    started = await _start()
    try:
        first, rest = await _exchange(started.source.sockport, _head(0), b"")
    finally:
        await started.source.stop()
    assert _CONTINUE not in first + rest
    assert _status(first) == 202


async def test_an_unknown_expectation_is_ignored_as_before() -> None:
    """Only ``100-continue`` is answered. Any other expectation is ignored, as it was before this
    change, rather than refused ``417``: RFC 9110 lets a server do either."""
    started = await _start()
    try:
        first, rest = await _exchange(
            started.source.sockport, _head(2, expect="synthetic"), b"{}", wait_for_interim=False
        )
    finally:
        await started.source.stop()
    assert _status(rest) == 202
    assert _CONTINUE not in first + rest
