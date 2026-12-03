# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1577 -- the residual: a content-coded reply could amplify past the client bounds.

The apiclient's ``_buffer_bounded`` and the tray's ``_get_bounded`` stop reading at a ceiling, but
both counted DECODED bytes, because ``iter_bytes`` is where httpx undoes a ``Content-Encoding``.
httpx offers gzip and deflate by default, and decodes one network chunk at a time, so one small
compressed chunk could inflate to many times the ceiling in a single allocation before the count
saw it. That is the residual this row kept open.

Both clients now ask for ``Accept-Encoding: identity``, the engine's own rule for its Vault and
egress hops (``strict_requests``, ``bounded_read``), and refuse a reply in any other content coding
without reading its body. What they count is then what arrived. The engine sends no content coding
on its API, so a coded reply is something else answering, or a proxy ignoring the request.

Every body here is synthetic. Severity is conditional (CLAUDE.md section 0).
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator

import httpx
import pytest

from messagefoundry.apiclient import ApiError, EngineClient
from messagefoundry.tray import probe as probe_mod
from messagefoundry.tray.probe import make_probe_client, probe_health, probe_ui
from messagefoundry.tray.state import HealthProbe, UiProbe

_BASE = "http://127.0.0.1:8765"
_STOCK_HEALTH_BODY = {"status": "ok", "version": None, "observed_client": None}
#: A coded body that inflates far past any bound in these tests from one small network chunk.
_BOMB = gzip.compress(b"\0" * (4 * 1024 * 1024), mtime=0)


class _CountingStream(httpx.SyncByteStream):
    """A reply body that records how many chunks were pulled and whether it was closed."""

    def __init__(self, chunk: bytes, count: int = 1) -> None:
        self._chunk = chunk
        self._count = count
        self.yielded = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self._count):
            self.yielded += 1
            yield self._chunk

    def close(self) -> None:
        self.closed = True


# --- the apiclient -------------------------------------------------------------------------------


def _engine_client(
    stream: _CountingStream,
    headers: dict[str, str],
    seen: list[httpx.Request] | None = None,
    *,
    status: int = 200,
) -> EngineClient:
    """A loopback client whose real transport builds each request, and whose ``send`` answers it
    with ``stream`` under ``headers`` and ``status``. ``seen`` collects each request as it went
    out."""
    client = EngineClient(_BASE)

    def _send(request: httpx.Request, *args: object, **kwargs: object) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, headers=headers, stream=stream, request=request)

    client._http.send = _send  # type: ignore[method-assign]
    return client


def test_apiclient_asks_for_no_content_coding() -> None:
    seen: list[httpx.Request] = []
    stream = _CountingStream(json.dumps(_STOCK_HEALTH_BODY).encode())
    with _engine_client(stream, {"content-type": "application/json"}, seen) as client:
        client.health()
    assert [r.headers.get("accept-encoding") for r in seen] == ["identity"]


@pytest.mark.parametrize("coding", ["gzip", "deflate", "br", "zstd", "identity, gzip", "GZIP"])
def test_apiclient_refuses_a_coded_reply_without_reading_it(coding: str) -> None:
    """Refused before a byte of the body is pulled, so nothing is decoded and nothing amplifies.

    Mutation: count decoded bytes again (``iter_bytes``) and drop the coding check. Red: the reply
    parses, or the stream is pulled."""
    stream = _CountingStream(gzip.compress(json.dumps(_STOCK_HEALTH_BODY).encode(), mtime=0))
    headers = {"content-type": "application/json", "content-encoding": coding}
    with (
        _engine_client(stream, headers) as client,
        pytest.raises(ApiError, match="content coding"),
    ):
        client.health()
    assert stream.yielded == 0, "the coded body was read before it was refused"
    assert stream.closed, "the refusal leaked the connection"


def test_apiclient_refuses_a_compression_bomb_without_inflating_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The residual itself: one network chunk that would inflate to 4 MiB under a 4 KiB bound."""
    from messagefoundry.apiclient import client as client_module

    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 4096)
    stream = _CountingStream(_BOMB)
    headers = {"content-type": "application/json", "content-encoding": "gzip"}
    with (
        _engine_client(stream, headers) as client,
        pytest.raises(ApiError, match="content coding"),
    ):
        client.health()
    assert stream.yielded == 0


@pytest.mark.parametrize(
    ("status", "headers"),
    [
        (401, {}),
        (403, {"X-MFA-Required": "1"}),
        (403, {"X-Step-Up-Required": "1"}),
    ],
)
def test_a_coded_refusal_carries_no_status_and_starts_no_second_factor(
    status: int, headers: dict[str, str]
) -> None:
    """The coded reply was never read, so the refusal carries no status: no caller can read it as
    the engine's 401 or 403 (a session already ended, a sign-in refused), and neither the MFA nor
    the step-up handler runs. Its text names the cause and the remedy (Lander hold items 2 and 4).

    Mutation: give the refusal the reply's status. Red: ``exc.status`` is 401 or 403."""
    called: list[str] = []

    def _mfa() -> bool:
        called.append("mfa")
        return True

    def _step_up() -> bool:
        called.append("step-up")
        return True

    stream = _CountingStream(gzip.compress(b"{}", mtime=0))
    with _engine_client(stream, {"content-encoding": "gzip", **headers}, status=status) as client:
        client.set_mfa_handler(_mfa)
        client.set_step_up_handler(_step_up)
        with pytest.raises(ApiError) as caught:
            client.health()
    assert caught.value.status is None
    assert type(caught.value) is ApiError
    assert called == []
    assert "proxy" in str(caught.value)
    assert "Accept-Encoding: identity" in str(caught.value)
    assert stream.yielded == 0


@pytest.mark.parametrize("coding", ["identity", "", " Identity "])
def test_apiclient_still_reads_an_identity_reply(coding: str) -> None:
    """NEGATIVE CONTROL: a reply that names only ``identity``, or no coding, still parses."""
    stream = _CountingStream(json.dumps(_STOCK_HEALTH_BODY).encode())
    headers = {"content-type": "application/json", "content-encoding": coding}
    with _engine_client(stream, headers) as client:
        assert client.health().status == "ok"
    assert stream.closed


# --- the tray probe ------------------------------------------------------------------------------


class _Transport(httpx.BaseTransport):
    def __init__(self, stream: _CountingStream, status: int, headers: dict[str, str]) -> None:
        self._stream = stream
        self._status = status
        self._headers = headers
        self.seen: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return httpx.Response(self._status, headers=self._headers, stream=self._stream)


def _probe_client(transport: _Transport) -> httpx.Client:
    return httpx.Client(base_url=_BASE, transport=transport, follow_redirects=False)


def test_the_probes_ask_for_no_content_coding() -> None:
    transport = _Transport(
        _CountingStream(json.dumps(_STOCK_HEALTH_BODY).encode()),
        200,
        {"content-type": "application/json"},
    )
    with _probe_client(transport) as client:
        probe_health(client)
        probe_ui(client)
    assert [r.headers.get("accept-encoding") for r in transport.seen] == ["identity", "identity"]


def test_the_probe_client_itself_asks_for_no_content_coding() -> None:
    with make_probe_client(_BASE) as client:
        assert client.headers.get("accept-encoding") == "identity"


def test_probe_health_reads_a_coded_reply_as_foreign_without_reading_it() -> None:
    """The engine's /health is never coded, so a coded one is some other server: FOREIGN.

    Mutation: drop the coding check from ``_get_bounded``. Red: the gzip of the real body decodes
    and reads OK, and the stream is pulled."""
    stream = _CountingStream(gzip.compress(json.dumps(_STOCK_HEALTH_BODY).encode(), mtime=0))
    transport = _Transport(
        stream, 200, {"content-type": "application/json", "content-encoding": "gzip"}
    )
    with _probe_client(transport) as client:
        assert probe_health(client) is HealthProbe.FOREIGN
    assert stream.yielded == 0, "the coded body was read before it was refused"
    assert stream.closed


def test_probe_health_does_not_inflate_a_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_mod, "MAX_PROBE_RESPONSE_BYTES", 4096)
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, 200, {"content-encoding": "gzip"})
    with _probe_client(transport) as client:
        assert probe_health(client) is HealthProbe.FOREIGN
    assert stream.yielded == 0


@pytest.mark.parametrize(("status", "expected"), [(303, UiProbe.ENABLED), (404, UiProbe.DISABLED)])
def test_probe_ui_still_decides_on_the_status_of_a_coded_reply(
    status: int, expected: UiProbe
) -> None:
    """The /ui verdict is the status code's alone, so a coded body leaves it unchanged."""
    stream = _CountingStream(_BOMB)
    transport = _Transport(stream, status, {"content-encoding": "gzip"})
    with _probe_client(transport) as client:
        assert probe_ui(client) is expected
    assert stream.yielded == 0


@pytest.mark.parametrize(
    ("status", "fields", "length"),
    [
        (200, [], None),
        (200, [""], None),
        (200, ["identity"], None),
        (200, [" Identity ,"], None),
        (200, ["gzip"], None),
        (200, ["identity", "br"], None),
        (200, ["x-custom"], None),
        (200, ["gzip"], "0"),
        (204, ["gzip"], None),
        (304, ["gzip"], None),
        (101, ["gzip"], None),
    ],
)
def test_the_tray_copy_of_the_coding_check_agrees_with_the_apiclient(
    status: int, fields: list[str], length: str | None
) -> None:
    """The tray keeps its own copy of the apiclient's check (ADR 0113 keeps ``tray/`` to stdlib
    plus httpx), so the two must not drift on what counts as coded."""
    from messagefoundry.apiclient.client import _content_codings

    headers = [("content-encoding", f) for f in fields]
    if length is not None:
        headers.append(("content-length", length))
    response = httpx.Response(status, headers=headers)
    assert probe_mod._is_content_coded(response) is bool(_content_codings(response))


@pytest.mark.parametrize("status", [101, 204, 304])
def test_a_bodyless_status_that_names_a_coding_is_not_refused(status: int) -> None:
    """A 1xx, 204 or 304 has no body to inflate, and a 304 routinely carries its representation's
    coding, so neither client refuses one."""
    from messagefoundry.apiclient.client import _content_codings

    response = httpx.Response(status, headers={"content-encoding": "gzip"})
    assert _content_codings(response) == set()
    assert probe_mod._is_content_coded(response) is False


def test_a_zero_length_header_does_not_exempt_a_coded_chunked_reply() -> None:
    """``Content-Length: 0`` beside ``Transfer-Encoding: chunked`` is framed by the chunks, so a
    header-keyed exemption would let a coded body through; both clients refuse it unread.

    Mutation: exempt a reply whose ``Content-Length`` is ``0``. Red: the bomb is inflated."""
    from messagefoundry.apiclient.client import _content_codings

    headers = {
        "content-encoding": "gzip",
        "content-length": "0",
        "transfer-encoding": "chunked",
    }
    assert _content_codings(httpx.Response(200, headers=headers)) == {"gzip"}
    stream = _CountingStream(_BOMB)
    with _probe_client(_Transport(stream, 200, headers)) as client:
        assert probe_health(client) is HealthProbe.FOREIGN
    assert stream.yielded == 0


def test_the_tray_log_names_a_coded_reply_and_its_remedy_once_per_spell(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A coded /health reply reads FOREIGN, so the tray log says why and what to change (Lander hold
    item 2). Logged once per spell of coded replies, since the poller probes every few seconds.

    Mutation: drop the ``_note_coding`` call. Red: no line names the cause."""
    monkeypatch.setattr(probe_mod, "_coded_paths", set())
    coded = {"content-type": "application/json", "content-encoding": "gzip"}
    plain = {"content-type": "application/json"}
    body = json.dumps(_STOCK_HEALTH_BODY).encode()
    caplog.set_level("WARNING", logger="messagefoundry.tray.probe")

    def _poll(headers: dict[str, str]) -> HealthProbe:
        with _probe_client(_Transport(_CountingStream(body), 200, headers)) as client:
            return probe_health(client)

    def _lines() -> list[str]:
        return [r.getMessage() for r in caplog.records if r.name == "messagefoundry.tray.probe"]

    assert _poll(coded) is HealthProbe.FOREIGN
    assert _poll(coded) is HealthProbe.FOREIGN
    assert len(_lines()) == 1
    line = _lines()[0]
    assert "GET /health" in line
    assert "content coding" in line
    assert "proxy" in line
    assert "Accept-Encoding: identity" in line
    assert _poll(plain) is HealthProbe.OK
    assert len(_lines()) == 1
    assert _poll(coded) is HealthProbe.FOREIGN
    assert len(_lines()) == 2


def test_the_foreign_tooltip_and_menu_label_name_a_compressing_proxy() -> None:
    """Second hold item 2: FOREIGN is also what a coded /health reply reads as, so the tooltip
    and the menu's status row name that cause and point at tray.log, not only another program.

    Mutation: restore the other-program-only texts. Red: no proxy is named."""
    from messagefoundry.tray.menu import status_line
    from messagefoundry.tray.state import StatusSnapshot, TrayState, tooltip

    snap = StatusSnapshot(
        state=TrayState.FOREIGN,
        service_name="MessageFoundry",
        engine_url=_BASE,
        console_enabled=False,
        monitor_only=False,
    )
    for text in (tooltip(TrayState.FOREIGN), status_line(snap)):
        assert "proxy" in text, text
        assert "tray.log" in text, text


def test_the_ui_warning_does_not_speak_for_health(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Second hold item 2: a coded /ui reply changes no verdict, so its line does not say that
    /health reads as another program.

    Mutation: one text for both paths. Red: the /ui line names /health."""
    monkeypatch.setattr(probe_mod, "_coded_paths", set())
    caplog.set_level("WARNING", logger="messagefoundry.tray.probe")
    with _probe_client(_Transport(_CountingStream(b""), 303, {"content-encoding": "gzip"})) as c:
        assert probe_ui(c) is UiProbe.ENABLED
    lines = [r.getMessage() for r in caplog.records if r.name == "messagefoundry.tray.probe"]
    assert len(lines) == 1
    assert "GET /ui" in lines[0]
    assert "/health" not in lines[0], lines[0]
    assert "proxy" in lines[0]


def test_probe_health_still_reads_an_identity_reply() -> None:
    """NEGATIVE CONTROL: a reply that names ``identity`` still classifies OK."""
    stream = _CountingStream(json.dumps(_STOCK_HEALTH_BODY).encode())
    transport = _Transport(
        stream, 200, {"content-type": "application/json", "content-encoding": "identity"}
    )
    with _probe_client(transport) as client:
        assert probe_health(client) is HealthProbe.OK
