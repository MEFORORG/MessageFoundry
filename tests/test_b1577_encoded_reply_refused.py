# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1577, the residual PR 1198 named: the apiclient and the tray probe bounded the DECODED
bytes of a reply, so one small compressed chunk could inflate far past the ceiling in one step.

Both now ask for ``Accept-Encoding: identity``, refuse or discard unread a reply that can carry a
body in any other coding, and apply no coding to what they do read. The refusal's exemption for a
``Content-Length: 0`` reply holds only with no ``Transfer-Encoding``, because the HTTP parser lets
``chunked`` win and delivers the body anyway. The tray logs a discard with a backoff, per probe
path, and ends a run only on a plain reply on that path read whole.

All replies here are synthetic; no engine runs. A deploying site behind a compressing proxy, or a
process squatting the engine port, is the conditional case (CLAUDE.md section 0).
"""

from __future__ import annotations

import contextlib
import gzip
import logging
import socket
import threading
from collections.abc import Callable, Iterator

import httpx
import pytest

from messagefoundry.apiclient import client as apiclient_module
from messagefoundry.apiclient.client import ApiError, EncodedReplyRefused, EngineClient
from messagefoundry.tray import probe as tray_probe
from messagefoundry.tray.state import HealthProbe, UiProbe

#: 4 MiB of zeros, gzipped to a few KiB: far past either ceiling once inflated.
_BOMB_PLAIN_BYTES = 4 * 1024 * 1024
_BOMB = gzip.compress(b"\0" * _BOMB_PLAIN_BYTES)

#: The bypass the review proved: a zero length beside chunked framing and a coding.
_BYPASS_HEADERS = {
    "content-length": "0",
    "transfer-encoding": "chunked",
    "content-encoding": "gzip",
}


# --- the two copies of the rule agree ----------------------------------------------------------

_CASES: list[tuple[str, int, dict[str, str], bool]] = [
    ("GET", 200, {}, False),
    ("GET", 200, {"content-encoding": "identity"}, False),
    ("GET", 200, {"content-encoding": " Identity , identity"}, False),
    ("GET", 200, {"content-encoding": "gzip"}, True),
    ("GET", 200, {"content-encoding": "identity, gzip"}, True),
    ("GET", 200, {"content-encoding": "x-synthetic"}, True),
    ("GET", 403, {"content-encoding": "br", "content-length": "12"}, True),
    ("HEAD", 200, {"content-encoding": "gzip"}, False),
    ("GET", 101, {"content-encoding": "gzip"}, False),
    ("GET", 204, {"content-encoding": "gzip"}, False),
    ("GET", 304, {"content-encoding": "gzip"}, False),
    ("GET", 303, {"content-encoding": "gzip", "content-length": "0"}, False),
    ("GET", 303, {"content-encoding": "gzip", "content-length": " 000 "}, False),
    ("GET", 200, {"content-encoding": "gzip", "content-length": "0" * 5000}, False),
    ("GET", 200, {"content-encoding": "gzip", "content-length": "0" * 4999 + "1"}, True),
    ("GET", 200, {"content-encoding": "gzip", "content-length": "1"}, True),
    ("GET", 200, {"content-encoding": "gzip", "content-length": "-0"}, True),
    ("GET", 200, {"content-encoding": "gzip", "content-length": "0, 0"}, True),
    ("GET", 200, _BYPASS_HEADERS, True),
    ("GET", 200, {"content-encoding": "gzip", "transfer-encoding": "chunked"}, True),
]


@pytest.mark.parametrize(("method", "status", "headers", "expected"), _CASES)
def test_both_copies_of_the_encoded_body_rule_agree(
    method: str, status: int, headers: dict[str, str], expected: bool
) -> None:
    """The tray probe keeps its own copy rather than import the apiclient, which would load
    ``api.models`` and pydantic into it; this pins the copies together, the bypass and a
    5000-digit zero length included (no int(), which refuses a digit string past 4300 digits)."""
    parsed = httpx.Headers(headers)
    assert apiclient_module._has_encoded_body(method, status, parsed) is expected
    assert tray_probe._has_encoded_body(method, status, parsed) is expected
    assert apiclient_module._carries_coding(parsed) is tray_probe._carries_coding(parsed)


# --- a real socket: the bypass on the wire ------------------------------------------------------


def _chunked(body: bytes) -> bytes:
    return f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"


@contextlib.contextmanager
def _raw_server(reply: Callable[[bytes], bytes]) -> Iterator[tuple[str, list[bytes]]]:
    """A loopback server that answers each request with ``reply(request_head)`` and closes. It
    yields its base URL and the request heads it received."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(10)
    heads: list[bytes] = []
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                head = b""
                while b"\r\n\r\n" not in head:
                    piece = conn.recv(4096)
                    if not piece:
                        break
                    head += piece
                heads.append(head)
                with contextlib.suppress(OSError):
                    conn.sendall(reply(head))

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", heads
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=10)


def _bypass_reply(head: bytes) -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 0\r\n"
        b"transfer-encoding: chunked\r\ncontent-encoding: gzip\r\nconnection: close\r\n\r\n"
        + _chunked(_BOMB)
    )


def _asked_for_identity(head: bytes) -> bool:
    return any(
        line.lower().replace(b" ", b"") == b"accept-encoding:identity"
        for line in head.split(b"\r\n")
    )


def test_the_apiclient_refuses_the_bypass_reply_on_the_wire() -> None:
    with _raw_server(_bypass_reply) as (url, heads):
        client = EngineClient(url)
        try:
            with pytest.raises(ApiError) as caught:
                client.health()
        finally:
            client.close()
    assert "Content-Encoding other than identity" in str(caught.value), str(caught.value)
    assert caught.value.status == 200
    assert heads and _asked_for_identity(heads[0]), heads


def test_the_tray_discards_the_bypass_reply_on_the_wire(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="messagefoundry.tray.probe")
    with (
        _raw_server(_bypass_reply) as (url, heads),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        assert tray_probe.probe_health(client) is HealthProbe.FOREIGN
    assert heads and _asked_for_identity(heads[0]), heads
    assert [r.getMessage() for r in caplog.records if "discarded" in r.getMessage()], caplog.text


# --- the apiclient, through its transport seam ------------------------------------------------


#: Every EngineClient a test here built, closed after the test.
_OPENED: list[EngineClient] = []


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    yield
    while _OPENED:
        _OPENED.pop().close()


def _client_replying(
    status: int, headers: dict[str, str], body: bytes, seen: list[httpx.Request] | None = None
) -> EngineClient:
    client = EngineClient("http://127.0.0.1:8765")
    _OPENED.append(client)

    def _send(request: httpx.Request, *args: object, **kwargs: object) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(
            status, headers=headers, stream=httpx.ByteStream(body), request=request
        )

    client._http.send = _send  # type: ignore[method-assign]
    return client


def test_a_gzip_reply_past_the_ceiling_once_inflated_is_refused_unread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A few KiB on the wire, 4 MiB inflated, against a 64 KiB ceiling: refused for its coding,
    not inflated and then counted."""
    monkeypatch.setattr(apiclient_module, "MAX_RESPONSE_BYTES", 64 * 1024)
    seen: list[httpx.Request] = []
    client = _client_replying(
        200,
        {"content-encoding": "gzip", "content-length": str(len(_BOMB))},
        _BOMB,
        seen,
    )
    with pytest.raises(ApiError) as caught:
        client.health()
    assert "Content-Encoding other than identity" in str(caught.value)
    assert "response limit" not in str(caught.value), "the body was inflated and counted"
    assert seen and seen[0].headers["accept-encoding"] == "identity"


def test_the_bypass_headers_are_refused_through_the_seam() -> None:
    """A 2xx refused unread says the request may have been applied, so it is not retried as a
    plain failure; a refusal of an error status does not say so."""
    client = _client_replying(200, _BYPASS_HEADERS, _BOMB)
    with pytest.raises(EncodedReplyRefused, match="Content-Encoding other than identity") as caught:
        client.health()
    assert "may have been applied" in str(caught.value)
    assert caught.value.may_have_applied is True
    client = _client_replying(500, _BYPASS_HEADERS, _BOMB)
    with pytest.raises(EncodedReplyRefused, match="Content-Encoding other than identity") as caught:
        client.health()
    assert "may have been applied" not in str(caught.value)
    assert caught.value.may_have_applied is False


def test_a_bodiless_reply_naming_a_coding_is_read_raw_not_refused() -> None:
    """The control: a ``Content-Length: 0`` reply with no ``Transfer-Encoding`` carries no body,
    so the coding it names is not refused, and not applied either."""
    client = _client_replying(404, {"content-encoding": "gzip", "content-length": "0"}, b"", None)
    with pytest.raises(ApiError) as caught:
        client.health()
    assert caught.value.status == 404
    assert "Content-Encoding" not in str(caught.value)


def test_a_plain_reply_still_decodes() -> None:
    body = b'{"status": "ok", "version": null, "observed_client": null}'
    client = _client_replying(200, {"content-type": "application/json"}, body)
    assert client.health().status == "ok"


_CODED_OK = {"content-encoding": "gzip", "content-length": str(len(_BOMB))}


@pytest.mark.parametrize(
    ("call", "action", "remedy"),
    [
        (
            lambda c: c.confirm_mfa("123456"),
            "MFA enrolment",
            "the one-time recovery codes were NOT received; regenerate the recovery codes",
        ),
        (lambda c: c.verify_mfa("123456"), "second-factor verification", "sign in again"),
        (lambda c: c.reauth("synthetic-password"), "re-verification", "sign in again"),
        (lambda c: c.login("synthetic-user", "synthetic-password"), "sign-in", "sign in again"),
    ],
    ids=["confirm_mfa", "verify_mfa", "reauth", "login"],
)
def test_a_coded_success_to_an_elevation_says_it_may_have_completed_and_the_remedy(
    call: Callable[[EngineClient], object], action: str, remedy: str
) -> None:
    """The Manager's final brief, item 3: each of these commits on the engine before it replies.
    A coded success is still refused unread, and the refusal says plainly that the action may
    have completed, and what to do: the recovery codes for confirm_mfa, a new sign-in for all."""
    client = _client_replying(200, _CODED_OK, _BOMB)
    with pytest.raises(EncodedReplyRefused) as caught:
        call(client)
    text = str(caught.value)
    assert f"the engine may have completed the {action}" in text, text
    assert remedy in text and "sign in again" in text, text
    assert caught.value.may_have_applied is True and caught.value.status == 200


def test_a_coded_error_to_an_elevation_is_not_called_complete() -> None:
    """The control: a coded refusal status passes through as the plain coded refusal."""
    client = _client_replying(401, _CODED_OK, _BOMB)
    with pytest.raises(EncodedReplyRefused) as caught:
        client.verify_mfa("123456")
    assert "may have completed" not in str(caught.value)
    assert caught.value.may_have_applied is False


@pytest.mark.parametrize("gate", ["X-MFA-Required", "X-Step-Up-Required"])
def test_an_encoded_elevation_403_is_refused_before_any_prompt(gate: str) -> None:
    client = _client_replying(
        403,
        {gate: "1", "content-encoding": "gzip", "content-length": str(len(_BOMB))},
        _BOMB,
    )
    prompted: list[str] = []

    def _prompt() -> bool:
        prompted.append(gate)
        return False

    client.set_mfa_handler(_prompt)
    client.set_step_up_handler(_prompt)
    with pytest.raises(ApiError) as caught:
        client.health()
    assert caught.value.status == 403
    assert "Content-Encoding other than identity" in str(caught.value)
    assert prompted == [], "a prompt ran for a reply that was never read"


# --- the tray: per-path discard runs and their logging ------------------------------------------

_Reply = tuple[int, dict[str, str], bytes]

_ENCODED_HEALTH: _Reply = (
    200,
    {"content-encoding": "gzip", "content-length": str(len(_BOMB))},
    _BOMB,
)
_PLAIN_HEALTH: _Reply = (
    200,
    {"content-type": "application/json"},
    b'{"status": "ok", "version": null, "observed_client": null}',
)
_BODILESS_CODED: _Reply = (204, {"content-encoding": "gzip"}, b"")
_UI_REDIRECT: _Reply = (303, {"location": "/ui/login", "content-length": "0"}, b"")


def _tray_client(replies: dict[str, list[_Reply]]) -> httpx.Client:
    """A probe client whose transport answers each path from its own queue, in order."""

    def _handle(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("accept-encoding") == "identity"
        status, headers, body = replies[request.url.path].pop(0)
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    return httpx.Client(base_url="http://127.0.0.1:8765", transport=httpx.MockTransport(_handle))


def _lines(caplog: pytest.LogCaptureFixture, path: str, words: str) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.getMessage().startswith(f"tray probe {path}:") and words in r.getMessage()
    ]


def test_ui_redirects_between_health_discards_do_not_reset_the_run(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """U1: ``/ui``'s bodiless 303 between ``/health`` discards must not end ``/health``'s run, so
    eight ticks warn on the 1st, 2nd, 4th and 8th discard, with no recovery line."""
    caplog.set_level(logging.INFO, logger="messagefoundry.tray.probe")
    ticks = 8
    client = _tray_client({"/health": [_ENCODED_HEALTH] * ticks, "/ui": [_UI_REDIRECT] * ticks})
    with client:
        for _ in range(ticks):
            assert tray_probe.probe_health(client) is HealthProbe.FOREIGN
            assert tray_probe.probe_ui(client) is UiProbe.ENABLED
    warnings = _lines(caplog, "/health", "discarded a reply")
    assert len(warnings) == 4, warnings
    assert warnings[-1].endswith("(discarded in this run: 8)"), warnings
    assert _lines(caplog, "/health", "without a content coding again") == []
    assert _lines(caplog, "/ui", "") == [], "the /ui probe logged nothing of its own"


@pytest.mark.parametrize(
    "reply",
    [
        _ENCODED_HEALTH,
        (200, _BYPASS_HEADERS, _BOMB),
        (200, {"content-encoding": "gzip", "content-length": str(len(_BOMB))}, _BOMB),
        (503, {"content-encoding": "br", "content-length": "4"}, b"xxxx"),
        (200, {"content-encoding": "gzip"}, gzip.compress(_PLAIN_HEALTH[2])),
    ],
    ids=["gzip-200", "bypass", "gzip-200-again", "br-503", "gzipped-engine-health"],
)
def test_an_encoded_health_reply_reads_foreign_never_down_or_ok(reply: _Reply) -> None:
    """The Manager's final ruling on the #1577 rebuild: an encoded ``/health`` reads FOREIGN, even
    when it is the engine's own body behind a compressing proxy. DOWN would read WEDGED with the
    service running, enabling Stop and Restart on a healthy engine, and would hide a squatter with
    it stopped; OK would vouch for a reply nobody read. FOREIGN greys out the service actions."""
    client = _tray_client({"/health": [reply]})
    with client:
        assert tray_probe.probe_health(client) is HealthProbe.FOREIGN


class _BreakingStream(httpx.SyncByteStream):
    """A body that sends one chunk, then fails as a stalled or reset connection does."""

    def __init__(self, error: httpx.HTTPError) -> None:
        self._error = error

    def __iter__(self) -> Iterator[bytes]:
        yield _BOMB[:512]
        raise self._error


@pytest.mark.parametrize(
    "error",
    [
        httpx.ReadTimeout("synthetic stall"),
        httpx.RemoteProtocolError("synthetic reset"),
        httpx.ReadError("synthetic connection reset"),
    ],
    ids=["stall", "protocol-reset", "read-reset"],
)
def test_a_coded_health_that_breaks_mid_body_still_reads_foreign_and_logs(
    error: httpx.HTTPError, caplog: pytest.LogCaptureFixture
) -> None:
    """The Manager's follow-up brief, item 1: the headers alone decide a coded reply, so FOREIGN
    and the discard line come before the drain. A body that stalls or resets used to raise out of
    the drain and read DOWN, which shows a running service as WEDGED, with no discard logged."""
    caplog.set_level(logging.WARNING, logger="messagefoundry.tray.probe")

    def _handle(request: httpx.Request) -> httpx.Response:
        headers = {"content-encoding": "gzip", "content-length": str(len(_BOMB))}
        return httpx.Response(200, headers=headers, stream=_BreakingStream(error))

    with httpx.Client(
        base_url="http://127.0.0.1:8765", transport=httpx.MockTransport(_handle)
    ) as client:
        assert tray_probe.probe_health(client) is HealthProbe.FOREIGN
    assert len(_lines(caplog, "/health", "discarded a reply")) == 1, caplog.text


def test_a_plain_health_that_breaks_mid_body_still_reads_down() -> None:
    """The control: a plain reply is still read, so a body that breaks off is a failed probe."""

    def _handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_BreakingStream(httpx.ReadTimeout("synthetic stall")))

    with httpx.Client(
        base_url="http://127.0.0.1:8765", transport=httpx.MockTransport(_handle)
    ) as client:
        assert tray_probe.probe_health(client) is HealthProbe.DOWN


def test_the_same_engine_health_body_sent_plain_reads_ok() -> None:
    """The control: the body the gzipped case above carries reads OK when sent plain, so FOREIGN
    there comes from the coding alone."""
    client = _tray_client({"/health": [_PLAIN_HEALTH]})
    with client:
        assert tray_probe.probe_health(client) is HealthProbe.OK


def test_a_bodiless_reply_naming_a_coding_ends_no_run(caplog: pytest.LogCaptureFixture) -> None:
    """U2: a bodiless reply that still names a coding is not a recovery, so it writes no line."""
    caplog.set_level(logging.INFO, logger="messagefoundry.tray.probe")
    client = _tray_client({"/health": [_ENCODED_HEALTH, _BODILESS_CODED, _ENCODED_HEALTH]})
    with client:
        for _ in range(3):
            tray_probe.probe_health(client)
    assert _lines(caplog, "/health", "without a content coding again") == []
    # Two discards in one run: the 1st and the 2nd both emit, and the 204 counted as neither.
    assert len(_lines(caplog, "/health", "discarded a reply")) == 2
    assert _lines(caplog, "/health", "discarded a reply")[-1].endswith("run: 2)")


def test_a_discard_after_a_real_recovery_warns_again(caplog: pytest.LogCaptureFixture) -> None:
    """U3: a plain body read whole ends the run with one recovery line, and the next discard
    starts a new run that warns at once."""
    caplog.set_level(logging.INFO, logger="messagefoundry.tray.probe")
    replies = [_ENCODED_HEALTH, _ENCODED_HEALTH, _ENCODED_HEALTH, _PLAIN_HEALTH, _ENCODED_HEALTH]
    client = _tray_client({"/health": replies})
    with client:
        results = [tray_probe.probe_health(client) for _ in range(5)]
    assert results[3] is HealthProbe.OK
    recovered = _lines(caplog, "/health", "without a content coding again")
    assert recovered == [
        "tray probe /health: replies read without a content coding again, after 3 discarded"
    ]
    warnings = _lines(caplog, "/health", "discarded a reply")
    # The 1st and 2nd of the first run (the 3rd is held back), then the 1st of the next.
    assert len(warnings) == 3, warnings
    assert warnings[-1].endswith("(discarded in this run: 1)"), warnings


def test_an_oversized_plain_reply_ends_no_run(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plain body that was not read whole is not a recovery either."""
    monkeypatch.setattr(tray_probe, "MAX_PROBE_RESPONSE_BYTES", 16)
    caplog.set_level(logging.INFO, logger="messagefoundry.tray.probe")
    oversized: _Reply = (200, {}, b"x" * 64)
    client = _tray_client({"/health": [_ENCODED_HEALTH, oversized]})
    with client:
        tray_probe.probe_health(client)
        assert tray_probe.probe_health(client) is HealthProbe.FOREIGN
    assert _lines(caplog, "/health", "without a content coding again") == []


def test_the_discard_log_names_no_body_or_header_value(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="messagefoundry.tray.probe")
    marker = "x-synthetic-coding-DOE"
    reply: _Reply = (200, {"content-encoding": marker}, b"synthetic body DOE^JANE")
    client = _tray_client({"/health": [reply]})
    with client:
        tray_probe.probe_health(client)
    assert len(_lines(caplog, "/health", "discarded a reply")) == 1
    assert "DOE" not in caplog.text
