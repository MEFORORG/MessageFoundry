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
import logging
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


#: The bypass the #1577 review proved: ``Content-Length: 0`` beside ``Transfer-Encoding: chunked``.
#: h11 frames by Transfer-Encoding, so the chunked gzip body is read and inflated despite the zero.
_ZERO_BUT_CHUNKED = {"content-length": "0", "transfer-encoding": "chunked"}


class _Transport(httpx.BaseTransport):
    """Answers ``status`` with ``stream``, ``encoding`` and ``extra`` headers, and keeps the request
    it was sent."""

    def __init__(
        self,
        stream: _CountingStream,
        encoding: str | None,
        *,
        status: int = 200,
        extra: dict[str, str] | None = None,
    ) -> None:
        self._stream = stream
        self._encoding = encoding
        self._status = status
        self._extra = extra or {}
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        headers = {"content-type": "application/json", **self._extra}
        if self._encoding is not None:
            headers["content-encoding"] = self._encoding
        return httpx.Response(self._status, headers=headers, stream=self._stream)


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


def test_apiclient_refuses_a_compressed_chunked_reply_that_says_content_length_0(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The review's bypass: the Content-Length 0 exemption must not admit a chunked body."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(_BOMB)
    client = _engine_client(_Transport(stream, "gzip", extra=_ZERO_BUT_CHUNKED))
    try:
        with pytest.raises(ApiError, match="content-encoded"):
            client.health()
    finally:
        client.close()
    assert stream.yielded == 0, "the compressed chunked body was pulled and inflated"
    assert stream.closed


class _Sequence(httpx.BaseTransport):
    """Answers each request with the next transport in ``steps``."""

    def __init__(self, *steps: _Transport) -> None:
        self._steps = list(steps)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._steps.pop(0).handle_request(request)


@pytest.mark.parametrize("encoding", ["gzip", None])
def test_apiclient_prompts_for_mfa_on_a_403_a_proxy_compressed(
    monkeypatch: pytest.MonkeyPatch, encoding: str | None
) -> None:
    """Finding 2: an encoded MFA 403 keeps its headers, so the prompt still runs, and its body is
    still never read. ``None`` is the control: the uncompressed 403 prompts the same way."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    refused = _CountingStream(_BOMB if encoding else b'{"detail": "mfa"}')
    ok = _CountingStream(json.dumps({"status": "ok", "version": "x"}).encode())
    client = EngineClient("http://127.0.0.1:8765")
    client._http.close()
    client._http = httpx.Client(
        base_url="http://127.0.0.1:8765",
        transport=_Sequence(
            _Transport(refused, encoding, status=403, extra={"X-MFA-Required": "totp"}),
            _Transport(ok, None),
        ),
    )
    prompts: list[bool] = []

    def _prompt() -> bool:
        prompts.append(True)
        return True

    client.set_mfa_handler(_prompt)
    try:
        assert client.health().status == "ok"
    finally:
        client.close()
    assert prompts == [True]
    assert refused.yielded == (0 if encoding else 1)
    assert refused.closed


def test_apiclient_still_refuses_an_encoded_403_that_asks_for_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The elevation pass-through is narrow: a plain encoded 403 is refused as before."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(_BOMB)
    client = _engine_client(_Transport(stream, "gzip", status=403))
    try:
        with pytest.raises(ApiError, match="content-encoded"):
            client.health()
    finally:
        client.close()
    assert stream.yielded == 0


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
        ("GET", 200, "gzip; empty but chunked", True),
        ("GET", 403, "gzip; empty but chunked", True),
    ],
)
def test_the_two_encoded_body_tests_agree(
    method: str, status: int, encoding: str | None, expected: bool
) -> None:
    """``tray/probe.py`` keeps its own copy of the apiclient's test; this pins the two together,
    and pins the bodiless replies neither refuses. ``"gzip; empty"`` is gzip on Content-Length 0;
    ``"gzip; empty but chunked"`` adds ``Transfer-Encoding: chunked``, which h11 frames by, so it
    has a body after all (the #1577 review's bypass)."""
    headers: dict[str, str] = {}
    if encoding == "gzip; empty":
        headers = {"content-encoding": "gzip", "content-length": "0"}
    elif encoding == "gzip; empty but chunked":
        headers = {"content-encoding": "gzip", **_ZERO_BUT_CHUNKED}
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


def test_tray_probe_discards_a_compressed_chunked_reply_that_says_content_length_0(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The review's bypass on the tray copy, and finding 3: the discard is logged, by cause and
    path, with nothing of the reply in the record."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    # raising=False, so on a tree without the log the inflation assertion is what fails.
    monkeypatch.setattr(probe_module, "_encoded_reply_warned", False, raising=False)
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, "gzip", extra=_ZERO_BUT_CHUNKED)
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c,
    ):
        assert probe_health(c) is HealthProbe.FOREIGN
        assert probe_health(c) is HealthProbe.FOREIGN
    assert stream.yielded == 0, "the compressed chunked body was pulled and inflated"
    assert stream.closed
    records = [r for r in caplog.records if "content-encoded" in r.getMessage()]
    # One warning, then DEBUG, so a repeating poll does not rotate the log.
    assert [r.levelno for r in records] == [logging.WARNING, logging.DEBUG]
    assert "GET /health" in records[0].getMessage()
    assert "gzip" not in records[0].getMessage()


def test_tray_probe_still_reads_an_identity_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    """NEGATIVE CONTROL for the tray: an uncompressed engine ``/health`` still reads OK."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(json.dumps(_HEALTH).encode())
    with httpx.Client(base_url="http://127.0.0.1:8765", transport=_Transport(stream, None)) as c:
        assert probe_health(c) is HealthProbe.OK
    assert stream.closed
