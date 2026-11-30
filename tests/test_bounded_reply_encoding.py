# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A compressed reply cannot inflate past the apiclient's or the tray probe's ceiling (BACKLOG #1577).

PR 1198 bounded both reads on ``iter_bytes``, which counts DECODED bytes: httpx undoes a
``Content-Encoding`` one network chunk at a time, so one small gzip chunk was inflated whole before
the running total saw it. Both clients now ask for ``Accept-Encoding: identity`` and leave a reply
that is still content-encoded unread, so nothing is ever decompressed. The pull count is the
evidence: before the fix the one gzip chunk was pulled and inflated; after it, none is.
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator

import httpx
import pytest

from messagefoundry.apiclient import ApiError, EngineClient
from messagefoundry.apiclient import client as client_module
from messagefoundry.tray import probe as probe_module
from messagefoundry.tray.probe import probe_health
from messagefoundry.tray.state import HealthProbe

_CEILING = 4096
#: One gzip chunk of a few kilobytes that inflates to 1 MiB, 256 times the patched ceiling.
_BOMB = gzip.compress(b" " * (1024 * 1024))
_HEALTH = {"status": "ok", "version": None, "observed_client": None}


class _CountingStream(httpx.SyncByteStream):
    """One body chunk, recording whether it was pulled and whether the stream was closed."""

    def __init__(self, chunk: bytes) -> None:
        self._chunk = chunk
        self.yielded = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        self.yielded += 1
        yield self._chunk

    def close(self) -> None:
        self.closed = True


class _Transport(httpx.BaseTransport):
    """Answers 200 with ``stream`` and ``encoding``, and keeps the request it was sent."""

    def __init__(self, stream: _CountingStream, encoding: str | None) -> None:
        self._stream = stream
        self._encoding = encoding
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        headers = {"content-type": "application/json"}
        if self._encoding is not None:
            headers["content-encoding"] = self._encoding
        return httpx.Response(200, headers=headers, stream=self._stream)


def _engine_client(transport: _Transport) -> EngineClient:
    client = EngineClient("http://127.0.0.1:8765")
    client._http.close()
    client._http = httpx.Client(base_url="http://127.0.0.1:8765", transport=transport)
    return client


@pytest.mark.parametrize("encoding", ["gzip", "GZIP", "identity, gzip"])
def test_apiclient_refuses_a_compressed_reply_unread(
    monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, encoding)
    client = _engine_client(transport)
    try:
        with pytest.raises(ApiError, match="content-encoded"):
            client.health()
    finally:
        client.close()
    assert stream.yielded == 0, "the compressed body was pulled and inflated"
    assert stream.closed, "the refusal leaked the connection"
    assert transport.requests[0].headers["accept-encoding"] == "identity"


@pytest.mark.parametrize("encoding", [None, "identity"])
def test_apiclient_still_reads_an_identity_reply(
    monkeypatch: pytest.MonkeyPatch, encoding: str | None
) -> None:
    """NEGATIVE CONTROL: a client that refused every reply would pass the test above."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(json.dumps({"status": "ok", "version": "x"}).encode())
    client = _engine_client(_Transport(stream, encoding))
    try:
        assert client.health().status == "ok"
    finally:
        client.close()
    assert stream.closed


@pytest.mark.parametrize(
    ("method", "status", "encoding", "expected"),
    [
        ("GET", 200, None, False),
        ("GET", 200, "identity", False),
        ("GET", 200, "gzip", True),
        ("GET", 200, " Identity , br", True),
        ("GET", 403, "gzip", True),
        ("GET", 204, "gzip", False),
        ("GET", 304, "gzip", False),
        ("GET", 101, "gzip", False),
        ("HEAD", 200, "gzip", False),
        ("GET", 200, "gzip; empty", False),
    ],
)
def test_the_two_encoded_body_tests_agree(
    method: str, status: int, encoding: str | None, expected: bool
) -> None:
    """``tray/probe.py`` keeps its own copy of the apiclient's test; this pins the two together,
    and pins the bodiless replies neither refuses. ``"gzip; empty"`` is gzip on Content-Length 0."""
    headers: dict[str, str] = {}
    if encoding == "gzip; empty":
        headers = {"content-encoding": "gzip", "content-length": "0"}
    elif encoding is not None:
        headers = {"content-encoding": encoding}
    reply = httpx.Response(
        status, headers=headers, request=httpx.Request(method, "http://127.0.0.1:8765/x")
    )
    assert client_module._has_encoded_body(reply) is expected
    assert probe_module._has_encoded_body(reply) is expected


def test_tray_probe_discards_a_compressed_reply_unread(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, "gzip")
    with httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c:
        assert probe_health(c) is HealthProbe.FOREIGN
    assert stream.yielded == 0, "the compressed body was pulled and inflated"
    assert stream.closed
    assert transport.requests[0].headers["accept-encoding"] == "identity"


def test_tray_probe_still_reads_an_identity_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    """NEGATIVE CONTROL for the tray: an uncompressed engine ``/health`` still reads OK."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(json.dumps(_HEALTH).encode())
    with httpx.Client(base_url="http://127.0.0.1:8765", transport=_Transport(stream, None)) as c:
        assert probe_health(c) is HealthProbe.OK
    assert stream.closed
