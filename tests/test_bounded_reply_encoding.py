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
import sys
from collections.abc import Iterator

import httpx
import pytest

from messagefoundry.apiclient import ApiError, EngineClient
from messagefoundry.apiclient import client as client_module
from messagefoundry.tray import probe as probe_module
from messagefoundry.tray.probe import probe_health, probe_ui
from messagefoundry.tray.state import HealthProbe, UiProbe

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


@pytest.mark.parametrize(
    "elevation",
    [{"X-MFA-Required": "totp"}, {"X-Step-Up-Required": "1"}, {"X-Step-Up-Via": "idp"}, {}],
)
def test_apiclient_refuses_an_encoded_403_before_any_prompt(
    monkeypatch: pytest.MonkeyPatch, elevation: dict[str, str]
) -> None:
    """An encoded 403 is refused unread even when it asks for MFA or step-up, and no handler runs:
    the verify or reauth reply would cross the same proxy and be refused after the engine had spent
    the code and rotated the session. Refusing first spends nothing."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(_BOMB)
    client = _engine_client(_Transport(stream, "gzip", status=403, extra=elevation))
    prompts: list[str] = []

    def _prompt() -> bool:
        prompts.append("prompted")
        return True

    client.set_mfa_handler(_prompt)
    client.set_step_up_handler(_prompt)
    try:
        with pytest.raises(ApiError, match="content-encoded"):
            client.health()
    finally:
        client.close()
    assert prompts == []
    assert stream.yielded == 0
    assert stream.closed


def test_an_identity_mfa_403_does_prompt_through_the_same_wiring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NEGATIVE CONTROL for the test above: through the same client wiring, an uncompressed MFA
    403 reaches the handler, so "no prompt" there is the refusal and not a disconnected handler."""
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(b'{"detail": "mfa required"}')
    client = _engine_client(_Transport(stream, None, status=403, extra={"X-MFA-Required": "totp"}))
    prompts: list[str] = []

    def _decline() -> bool:
        prompts.append("prompted")
        return False

    client.set_mfa_handler(_decline)
    try:
        with pytest.raises(ApiError, match="mfa required"):
            client.health()
    finally:
        client.close()
    assert prompts == ["prompted"]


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


class _ByPath(httpx.BaseTransport):
    """Answers each path from ``replies``: ``(status, headers, body)``, which a test may change
    between ticks. A fresh stream per request, as a real server sends."""

    def __init__(self, replies: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
        self.replies = replies

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        status, headers, body = self.replies[request.url.path]
        return httpx.Response(status, headers=headers, content=body)


_GZIPPED_HEALTH = (200, {"content-type": "application/json", "content-encoding": "gzip"}, _BOMB)
_PLAIN_HEALTH = (200, {"content-type": "application/json"}, json.dumps(_HEALTH).encode())
_PLAIN_UI_303 = (303, {"location": "/ui/login", "content-length": "0"}, b"")
_GZIPPED_UI = (200, {"content-type": "text/html", "content-encoding": "gzip"}, _BOMB)


def _discard_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "messagefoundry.tray.probe"]


def _run_counts(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [line.split("unread ")[1].split(";")[0] for line in _discard_lines(caplog)]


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
        ("GET", 200, "gzip; zero spelled 00", False),
        ("GET", 200, "gzip; zero past int's digit limit", False),
        ("GET", 200, "gzip; nonzero past int's digit limit", True),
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
    elif encoding == "gzip; zero spelled 00":
        headers = {"content-encoding": "gzip", "content-length": "00"}
    elif encoding == "gzip; zero past int's digit limit":
        # int() refuses a digit string past 4300 digits with ValueError; the test must not raise.
        headers = {"content-encoding": "gzip", "content-length": "0" * 5000}
    elif encoding == "gzip; nonzero past int's digit limit":
        headers = {"content-encoding": "gzip", "content-length": "0" * 4999 + "1"}
    elif encoding is not None:
        headers = {"content-encoding": encoding}
    reply = httpx.Response(
        status, headers=headers, request=httpx.Request(method, "http://127.0.0.1:8765/x")
    )
    # Pin int()'s default digit limit, so the long-length cases tell int() from the fix even under
    # PYTHONINTMAXSTRDIGITS=0 or a test that lifted the limit.
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)
    try:
        assert client_module._has_encoded_body(reply) is expected
        assert probe_module._has_encoded_body(reply) is expected
    finally:
        sys.set_int_max_str_digits(limit)


def test_tray_probe_discards_a_compressed_reply_unread(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    monkeypatch.setattr(probe_module, "_encoded_reply_runs", {}, raising=False)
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
    """The review's bypass on the tray copy. The discard is also logged, by cause and path with
    nothing of the reply in the record, backed off so a repeating poll keeps the cause in the log."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    # raising=False, so on a tree without the log the inflation assertion is what fails.
    monkeypatch.setattr(probe_module, "_encoded_reply_runs", {}, raising=False)
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, "gzip", extra=_ZERO_BUT_CHUNKED)
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c,
    ):
        for _ in range(4):
            assert probe_health(c) is HealthProbe.FOREIGN
    assert stream.yielded == 0, "the compressed chunked body was pulled and inflated"
    assert stream.closed
    records = [r for r in caplog.records if "content-encoded" in r.getMessage()]
    # The 1st, 2nd and 4th discard, at WARNING: the 3rd is held back.
    assert [r.levelno for r in records] == [logging.WARNING] * 3
    counts = [r.getMessage().split("reply unread ")[1].split(";")[0] for r in records]
    assert counts == ["(1 in this run)", "(2 in this run)", "(4 in this run)"]
    # A reply read with no coding ends the run with one line, and the next discard warns again.
    caplog.clear()
    plain = _Transport(_CountingStream(json.dumps(_HEALTH).encode()), None)
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=plain) as c,
    ):
        assert probe_health(c) is HealthProbe.OK
        assert probe_health(c) is HealthProbe.OK
    assert _discard_lines(caplog) == [
        "tray probe GET /health: replies read without a content coding again, after 4 discarded"
    ]
    assert "/health" not in probe_module._encoded_reply_runs
    assert "GET /health" in records[0].getMessage()
    assert "gzip" not in records[0].getMessage()


def test_tray_probe_still_reads_an_identity_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    """NEGATIVE CONTROL for the tray: an uncompressed engine ``/health`` still reads OK."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    stream = _CountingStream(json.dumps(_HEALTH).encode())
    with httpx.Client(base_url="http://127.0.0.1:8765", transport=_Transport(stream, None)) as c:
        assert probe_health(c) is HealthProbe.OK
    assert stream.closed


@pytest.mark.parametrize("encoded", ["/health", "/ui"])
def test_a_plain_reply_on_one_path_does_not_end_the_other_paths_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, encoded: str
) -> None:
    """The #1577 review's U1: a proxy that gzips ``/health`` passes ``/ui``'s bodiless 303 plain,
    or one that gzips only HTML does the reverse. The poller probes both on every tick, so a run
    shared across paths ended and restarted each tick: two WARNINGs per poll, and a false recovery
    line. Each path keeps its own run, so eight ticks warn on the 1st, 2nd, 4th and 8th discard
    only, under the encoded path's name. Then a genuine recovery on that path ends its run with
    one line, and the next discard warns again from one (U3)."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    monkeypatch.setattr(probe_module, "_encoded_reply_runs", {})
    plain = {"/health": _PLAIN_HEALTH, "/ui": _PLAIN_UI_303}
    gzipped = {"/health": _GZIPPED_HEALTH, "/ui": _GZIPPED_UI}
    transport = _ByPath({**plain, encoded: gzipped[encoded]})
    health = HealthProbe.FOREIGN if encoded == "/health" else HealthProbe.OK
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c,
    ):
        for _ in range(8):
            assert probe_health(c) is health
            assert probe_ui(c) is UiProbe.ENABLED
        recoveries = [line for line in _discard_lines(caplog) if "again" in line]
        assert recoveries == [], "a plain reply on one path ended the other path's discard run"
        assert all(f"GET {encoded}:" in line for line in _discard_lines(caplog))
        assert _run_counts(caplog) == [
            "(1 in this run)",
            "(2 in this run)",
            "(4 in this run)",
            "(8 in this run)",
        ]
        caplog.clear()
        transport.replies[encoded] = plain[encoded]
        assert probe_health(c) is HealthProbe.OK
        assert probe_ui(c) is UiProbe.ENABLED
        assert _discard_lines(caplog) == [
            f"tray probe GET {encoded}: replies read without a content coding again, after 8 "
            "discarded"
        ]
        caplog.clear()
        transport.replies[encoded] = gzipped[encoded]
        probe_health(c)
        probe_ui(c)
        assert [r.levelno for r in caplog.records if r.name == "messagefoundry.tray.probe"] == [
            logging.WARNING
        ]
        assert _run_counts(caplog) == ["(1 in this run)"]


def test_a_plain_reply_too_large_to_read_does_not_end_the_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A plain reply past the ceiling is discarded unread too, so it shows nothing recovered and
    writes no recovery line; the run goes on counting from where it was."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    monkeypatch.setattr(probe_module, "_encoded_reply_runs", {})
    oversized = (200, {"content-type": "application/json"}, b" " * (_CEILING + 1))
    transport = _ByPath({"/health": _GZIPPED_HEALTH})
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c,
    ):
        probe_health(c)
        caplog.clear()
        transport.replies["/health"] = oversized
        assert probe_health(c) is HealthProbe.FOREIGN
        assert _discard_lines(caplog) == []
        transport.replies["/health"] = _GZIPPED_HEALTH
        probe_health(c)
    assert _run_counts(caplog) == ["(2 in this run)"]


def test_a_bodiless_reply_that_names_a_coding_does_not_end_the_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The #1577 review's U2: a bodiless reply that still carries a coding shows nothing about
    whether the proxy stopped encoding, so it ends no run and writes no recovery line. The run
    goes on counting: the next discard is the 3rd, which the backoff holds back."""
    monkeypatch.setattr(probe_module, "MAX_PROBE_RESPONSE_BYTES", _CEILING)
    monkeypatch.setattr(probe_module, "_encoded_reply_runs", {})
    empty_gzip = (200, {"content-encoding": "gzip", "content-length": "0"}, b"")
    transport = _ByPath({"/health": _GZIPPED_HEALTH})
    with (
        caplog.at_level(logging.DEBUG, logger="messagefoundry.tray.probe"),
        httpx.Client(base_url="http://127.0.0.1:8765", transport=transport) as c,
    ):
        probe_health(c)
        probe_health(c)
        caplog.clear()
        transport.replies["/health"] = empty_gzip
        assert probe_health(c) is HealthProbe.FOREIGN
        assert _discard_lines(caplog) == []
        transport.replies["/health"] = _GZIPPED_HEALTH
        probe_health(c)
        assert _discard_lines(caplog) == []
        probe_health(c)
    assert _run_counts(caplog) == ["(4 in this run)"]
