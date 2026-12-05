# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failed inbound TLS handshake the EVENT LOOP ran leaves a record (vault BACKLOG #3302).

Before #3302 the HTTP intake listener and the API recorded none on any loop, and the MLLP listener
none on uvloop. Each surface below fails a real handshake and reads the record, and each has a
control that completes one and reads none. The MLLP case runs on uvloop where it is installed
(CI's Linux legs) and, everywhere, on the stdlib loop forced onto the same accept-loop path uvloop
takes.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import socket
import ssl
import sys
import time
import weakref
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry import tls_handshake_failures
from messagefoundry.api.tls import ApiHandshakeRecord
from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.tls_handshake_failures import (
    HandshakeFailures,
    handshake_cause,
    watch_loop_handshakes,
)
from messagefoundry.transports import http_listener as http_module
from messagefoundry.transports import mllp as mllp_module
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.transports.mllp import MLLPDestination
from messagefoundry.transports.receipt import receipt_handler
from tests._log_absence import assert_capture_sees
from tests.test_mllp_tls import ADT, _ack, _cert, _close_raw, _Events, _tls_source, _until

_PLAINTEXT = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"


def _server_ctx(tmp_path: Path) -> tuple[ssl.SSLContext, str]:
    cert, key = _cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx, cert


def _pinned_client(cert: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _refuse_the_certificate(port: int) -> bool:
    """A client that does not trust the listener's certificate, so it sends an alert the SERVER
    then fails its handshake on: the wrong-certificate case the row names. Blocking, run in a
    thread: asyncio's own client drops the socket without sending the alert, which the server
    reads as a hang-up. True when the client refused, as it must.

    After the alert it reads to the server's EOF before it closes (vault BACKLOG #4329). A close
    with the server's later records unread sends a reset. On Windows a reset discards the server's
    unread bytes, the alert among them. The server then saw a hang-up, which is not counted.

    The server closes only after it has read the alert. A server may still hand the count to its
    loop after that, as the DICOM SCP does, so callers wait for the count. A server that does not
    close within 5 seconds fails this with ``TimeoutError``."""
    ctx = ssl.create_default_context()
    # The TLS socket cannot read once its handshake has failed. raw.dup() is a second handle on the
    # same TCP stream, taken before wrap_socket detaches raw, so the drain reads through it.
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw,
        raw.dup() as drain,
        ctx.wrap_socket(raw, server_hostname="127.0.0.1", do_handshake_on_connect=False) as tls,
    ):
        try:
            tls.do_handshake()
        except ssl.SSLCertVerificationError:
            deadline = time.monotonic() + 5.0
            # A reset from the server also ends the drain. shutdown() on a socket the server has
            # already reset raises ENOTCONN, a plain OSError, so it is tolerated on its own line.
            with contextlib.suppress(OSError):
                drain.shutdown(socket.SHUT_WR)
            with contextlib.suppress(ConnectionError):
                while drain.recv(4096):
                    if time.monotonic() > deadline:
                        raise TimeoutError("the server did not close after the alert") from None
            return True
        return False


async def _plaintext_peer(port: int) -> None:
    """Send plaintext to a TLS port, then wait for the listener to drop the socket."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(_PLAINTEXT)
        await writer.drain()
        with contextlib.suppress(ConnectionError, TimeoutError):
            await asyncio.wait_for(reader.read(1024), timeout=5.0)
    finally:
        await _close_raw(writer)


async def _tls_peer(port: int, ctx: ssl.SSLContext) -> bool:
    """Open a TLS connection with ``ctx``; True when the handshake completed."""
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="127.0.0.1"),
            timeout=5.0,
        )
    except (ssl.SSLError, ConnectionError):
        return False
    await _close_raw(writer)
    return True


# --- the hook and the throttle, without a socket ---------------------------------------------


def _handshake_in_memory(server: ssl.SSLObject, client: ssl.SSLObject, pipes: Any) -> None:
    """Drive both ends of a handshake over memory BIOs until both finish."""
    c_in, c_out, s_in, s_out = pipes
    done = {"client": False, "server": False}
    for _ in range(20):
        for side, obj in (("client", client), ("server", server)):
            if done[side]:
                continue
            try:
                obj.do_handshake()
                done[side] = True
            except ssl.SSLWantReadError:
                pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if all(done.values()):
            return
    pytest.fail("the in-memory handshake did not finish")


def test_the_hook_reports_a_failed_handshake_and_not_a_completed_one(tmp_path: Path) -> None:
    server_ctx, cert = _server_ctx(tmp_path)
    seen: list[str] = []
    watch_loop_handshakes(server_ctx, seen.append)

    # The control: a completed handshake raises SSLWantReadError on the way, which both loops read
    # as "call again", and reports nothing.
    pipes = (ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO())
    c_in, c_out, s_in, s_out = pipes
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    client = _pinned_client(cert).wrap_bio(c_in, c_out, server_hostname="127.0.0.1")
    _handshake_in_memory(server, client, pipes)
    assert seen == []

    # Plaintext where a ClientHello belongs fails, and is reported with a cause, not the bytes.
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in.write(_PLAINTEXT)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    with pytest.raises(ssl.SSLError):
        server.do_handshake()
    assert len(seen) == 1
    assert seen[0].startswith("SSLError")
    assert "GET" not in seen[0]


#: A TLS close_notify alert record: content type 21, TLS 1.2 record version, level warning.
_CLOSE_NOTIFY = b"\x15\x03\x03\x00\x02\x01\x00"


def _client_hello() -> bytes:
    """A real ClientHello, as the first bytes a TLS client sends."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = ctx.wrap_bio(c_in, c_out, server_hostname="127.0.0.1")
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    return c_out.read()


async def _close_notify_peer(port: int) -> None:
    """Send a ClientHello, then close_notify, then wait for the listener to drop the socket. The
    server's handshake raises ``SSLZeroReturnError``, which is counted (vault BACKLOG #3785)."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(_client_hello() + _CLOSE_NOTIFY)
        await writer.drain()
        with contextlib.suppress(ConnectionError, TimeoutError):
            while await asyncio.wait_for(reader.read(4096), timeout=5.0):
                pass
    finally:
        await _close_raw(writer)


def test_the_hook_counts_a_close_notify_after_the_client_hello(tmp_path: Path) -> None:
    """A peer that sends close_notify after its ClientHello makes the server's ``do_handshake``
    raise ``SSLZeroReturnError`` (measured 2026-10-26 on Windows; the class may differ with
    another OpenSSL, so only the count is pinned). It was counted before #3785, and still is."""
    server_ctx, cert = _server_ctx(tmp_path)
    seen: list[str] = []
    watch_loop_handshakes(server_ctx, seen.append)

    def after_hello(then: bytes) -> None:
        c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
        client = _pinned_client(cert).wrap_bio(c_in, c_out, server_hostname="127.0.0.1")
        server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
        with pytest.raises(ssl.SSLWantReadError):
            client.do_handshake()
        s_in.write(c_out.read())
        with pytest.raises(ssl.SSLWantReadError):
            server.do_handshake()
        s_in.write(then)
        with pytest.raises(ssl.SSLError):
            server.do_handshake()

    after_hello(_CLOSE_NOTIFY)
    assert len(seen) == 1
    # The same point in the handshake, a record that is no TLS record, is counted too.
    after_hello(_PLAINTEXT)
    assert len(seen) == 2


def test_a_fault_in_the_recorder_does_not_change_the_handshake_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first fault is a WARNING and later ones DEBUG, so a recorder failing on every call
    cannot turn a handshake flood into a log flood."""
    import messagefoundry.tls_handshake_failures as thf

    monkeypatch.setattr(thf, "_recorder_fault_logged", False)
    server_ctx, _cert_path = _server_ctx(tmp_path)

    def broken(_cause: str) -> None:
        raise RuntimeError("recorder fault")

    watch_loop_handshakes(server_ctx, broken)
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.tls_handshake_failures"):
        for _ in range(3):
            s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
            s_in.write(_PLAINTEXT)
            server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
            with pytest.raises(ssl.SSLError):  # the handshake's own error, not the recorder's
                server.do_handshake()
    faults = [
        r.levelno
        for r in caplog.records
        if r.getMessage() == "recording a failed TLS handshake failed: RuntimeError"
    ]
    assert faults == [logging.WARNING, logging.DEBUG, logging.DEBUG]


def test_the_cause_keeps_only_an_openssl_mnemonic() -> None:
    err = ssl.SSLError(1, "boom")
    err.reason = "WRONG_VERSION_NUMBER"
    assert handshake_cause(err) == "SSLError WRONG_VERSION_NUMBER"
    err.reason = "not a mnemonic: peer bytes"
    assert handshake_cause(err) == "SSLError"
    assert handshake_cause(ConnectionAbortedError("bound")) == "ConnectionAbortedError"


async def test_note_soon_throttles_as_note_does() -> None:
    """``note_soon`` runs inside the loop's handshake, so it cannot await. The first failure is
    still reported at once and its window starts then, so a second in the same loop turn is held
    for the trailing report rather than reported twice."""
    sent: list[tuple[str | None, str]] = []

    async def emit(peer_host: str | None, reason: str) -> None:
        sent.append((peer_host, reason))

    failures = HandshakeFailures(emit)
    failures.note_soon("10.0.0.1", "SSLError")
    failures.note_soon("10.0.0.2", "SSLError")
    failures.note_soon("10.0.0.3", "SSLError")
    await _until(lambda: bool(sent), "no report was sent")
    await asyncio.sleep(0.05)
    assert sent == [
        ("10.0.0.1", "1 failed handshake(s) since the last report; last cause SSLError")
    ]
    assert failures.count == 3
    assert failures._timer is not None  # the trailing report is armed
    failures.close()  # as a listener's stop() does, before it flushes
    await failures.flush()
    assert sent[-1] == (None, "2 failed handshake(s) since the last report; last cause SSLError")
    assert failures._timer is None
    await failures.flush()
    assert len(sent) == 2  # nothing more was held, so nothing more is sent


async def test_a_report_due_now_disarms_the_trailing_timer() -> None:
    """A failure that arrives once the window has passed, before the trailing timer has fired (an
    I/O callback runs before a due timer in one loop iteration), reports everything held. The old
    timer must not fire a second report inside the new window, and close() must reach the next."""
    sent: list[tuple[str | None, str]] = []

    async def emit(peer_host: str | None, reason: str) -> None:
        sent.append((peer_host, reason))

    # The shipped 60 s window, far longer than the test, so no step can fall outside it by being slow.
    failures = HandshakeFailures(emit)
    failures.note_soon(None, "SSLError")
    failures.note_soon(None, "SSLError")  # held: arms the trailing timer
    stale = failures._timer
    assert stale is not None
    assert failures._reported_at is not None
    # The window has passed, and the timer has not run yet.
    failures._reported_at -= tls_handshake_failures.EVENT_SECONDS + 1
    failures.note_soon(None, "SSLError")
    assert stale.cancelled()
    await _until(lambda: len(sent) == 2, "the due report was not sent")
    assert sent[1] == (None, "2 failed handshake(s) since the last report; last cause SSLError")
    failures.note_soon(None, "SSLError")  # inside the new window: a new timer
    fresh = failures._timer
    assert fresh is not None and fresh is not stale
    failures.close()
    assert fresh.cancelled() and failures._timer is None
    assert len(sent) == 2


async def test_a_closed_counter_counts_nothing_and_flushes_only_while_closed() -> None:
    """Vault BACKLOG #3785 item 5: the guard that keeps a stop() from starting new reports lives in
    the counter. A listener closes it first in stop(), and opens it again at start()."""
    sent: list[tuple[str | None, str]] = []

    async def emit(peer_host: str | None, reason: str) -> None:
        sent.append((peer_host, reason))

    failures = HandshakeFailures(emit)
    await failures.note(None, "SSLError")
    failures.note_soon(None, "SSLError")  # held: arms the trailing timer
    timer = failures._timer
    assert timer is not None and failures.count == 2
    failures.close()
    assert timer.cancelled() and failures._timer is None
    # Closed: a failure is not counted, by either path, and arms no timer.
    await failures.note(None, "SSLError")
    failures.note_soon(None, "SSLError")
    assert failures.count == 2 and failures._timer is None
    # A restart reached before the old stop() flushes: the held failure is the restart's now.
    failures.open()
    await failures.flush()
    assert len(sent) == 1
    # The control: closed again, the same flush sends what was held.
    failures.close()
    await failures.flush()
    assert sent[-1] == (None, "1 failed handshake(s) since the last report; last cause SSLError")
    # Open again, it counts.
    failures.open()
    await failures.note(None, "SSLError")
    assert failures.count == 3


async def test_a_restart_during_the_flush_wait_keeps_the_held_failure() -> None:
    """``flush`` waits for a report in flight before it sends what was held. A same-instance
    restart reached in that wait makes the held failure the restarted listener's, so the flush
    sends nothing more. The engine's runner does not restart an instance today; it builds a new
    one."""
    sent: list[str] = []
    gate = asyncio.Event()

    async def emit(_peer_host: str | None, reason: str) -> None:
        sent.append(reason)
        await gate.wait()

    failures = HandshakeFailures(emit)
    failures.note_soon(None, "SSLError A")  # due now: a report in flight, parked on the gate
    failures.note_soon(None, "SSLError B")  # held
    failures.close()
    flushing = asyncio.ensure_future(failures.flush())
    await asyncio.sleep(0)  # the flush is in its wait
    failures.open()
    gate.set()
    await flushing
    assert len(sent) == 1 and sent[0].endswith("SSLError A")
    # The control: closed again, the held failure is sent.
    failures.close()
    await failures.flush()
    assert len(sent) == 2 and sent[1].endswith("SSLError B")


async def test_a_cancelled_flush_does_not_cancel_a_report_in_flight() -> None:
    """A report in flight is already marked as sent. Cancelling the stop() that waits on it in
    ``flush`` must not cancel it too, or it is lost for good (vault BACKLOG #3785)."""
    finished: list[str] = []
    gate = asyncio.Event()

    async def emit(_peer_host: str | None, reason: str) -> None:
        await gate.wait()
        finished.append(reason)

    failures = HandshakeFailures(emit)
    failures.note_soon(None, "SSLError")  # due now: a report in flight, parked on the gate
    failures.close()
    flushing = asyncio.ensure_future(failures.flush())
    await asyncio.sleep(0)  # the flush is in its wait
    flushing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await flushing
    gate.set()
    await _until(lambda: len(finished) == 1, "the report in flight was cancelled with the flush")


async def test_a_failure_held_across_an_unflushed_stop_is_reported_after_the_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stop() that closes the counter and never flushes leaves a failure held with its timer
    disarmed. If the SAME instance starts again, open() arms the timer again, so it reports the
    failure once the window ends rather than with some later failure. The engine's runner builds a
    new instance to restart a listener, so today this covers only a same-instance restart; a
    cancelled stop's held failures on a discarded instance are not reported."""
    monkeypatch.setattr(tls_handshake_failures, "EVENT_SECONDS", 0.2)
    sent: list[str] = []
    failures = HandshakeFailures(lambda _peer, reason: sent.append(reason))
    failures.note_soon(None, "SSLError A")  # reported at once
    failures.note_soon(None, "SSLError B")  # held
    failures.close()  # the stop() that never reached flush()
    failures.open()
    await _until(lambda: len(sent) == 2, "the held failure was stranded")
    assert sent[1].endswith("SSLError B")


# --- a listener is freed by refcounting (vault BACKLOG #3785 item 1) ---------------------------


class _Owner:
    """An object whose bound method is a counter's emitter, as a listener's is."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def emit(self, _peer_host: str | None, reason: str) -> None:
        self.sent.append(reason)


def _fail_in_memory(ctx: ssl.SSLContext) -> None:
    """Fail one server handshake on ``ctx``: plaintext where a ClientHello belongs."""
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in.write(_PLAINTEXT)
    server = ctx.wrap_bio(s_in, s_out, server_side=True)
    with pytest.raises(ssl.SSLError):  # the handshake's own error, whatever the hook does
        server.do_handshake()


def _freed_by_refcount(make: Callable[[], object]) -> bool:
    """Build an object, drop the last outside reference with the cyclic collector off, and say
    whether it is gone. Only refcounting can have freed it then."""
    obj = make()
    ref = weakref.ref(obj)
    gc.disable()
    try:
        del obj
        return ref() is None
    finally:
        gc.enable()


def test_no_listener_is_kept_alive_by_its_hook_or_its_counter(tmp_path: Path) -> None:
    """Before #3785 each listener sat in two cycles: its context's hooked class held a bound method
    of it, and so did its own counter. Only the cyclic collector freed one. Now the hook holds the
    counter and the counter holds its listener weakly, so dropping a listener frees it at once."""

    def mllp() -> object:
        source, _cert_path = _tls_source(tmp_path / "mllp")
        # What start() does where the loop runs the handshake.
        assert source._ssl is not None
        source._tls_failures.watch(source._ssl)
        return source

    def http() -> object:
        source, _cert_path = _http_tls_source(tmp_path / "http")
        # A hooked context, as start() left one where the loop ran the handshake before BACKLOG
        # #2479. start() no longer hooks it on any loop; the hook's references are what is tested.
        assert source._ssl is not None
        source._tls_failures.watch(source._ssl)
        return source

    for sub in ("mllp", "http", "api"):
        (tmp_path / sub).mkdir()
    ctx, _cert_path = _server_ctx(tmp_path / "api")
    assert _freed_by_refcount(mllp)
    assert _freed_by_refcount(http)
    assert _freed_by_refcount(lambda: ApiHandshakeRecord(ctx))
    # The control: the same probe on an object that IS in a cycle reports it alive.
    assert not _freed_by_refcount(_cyclic)


def _cyclic() -> object:
    owner = _Owner()
    owner.me = owner  # type: ignore[attr-defined]
    return owner


async def test_a_counter_whose_listener_is_gone_reports_nothing_and_never_raises(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    ctx, _cert_path = _server_ctx(tmp_path)
    owner = _Owner()
    failures = HandshakeFailures(owner.emit)
    failures.watch(ctx)
    _fail_in_memory(ctx)
    assert len(owner.sent) == 1  # the control: alive, it is reported
    gone = weakref.ref(owner)
    del owner
    assert gone() is None, "the counter kept its listener alive"
    failures._reported_at = None  # so the next failure is due at once, not held for the window
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.tls_handshake_failures"):
        _fail_in_memory(ctx)
        assert_capture_sees(caplog, "messagefoundry.tls_handshake_failures", logging.DEBUG)
    assert failures.count == 2  # counted, then the report went nowhere
    assert not [r for r in caplog.records if "recording a failed" in r.getMessage()]


async def test_a_plain_function_emitter_is_held_as_it_is() -> None:
    """``weakref.WeakMethod`` refuses a plain function, and one owns no object, so it is held
    strongly: an emitter with no other reference still runs. The API's is one."""
    sent: list[str] = []
    failures = HandshakeFailures(lambda _peer, reason: sent.append(reason))
    gc.collect()
    failures.note_soon(None, "SSLError")
    assert len(sent) == 1


# --- the HTTP intake listener -----------------------------------------------------------------


def _http_tls_source(tmp_path: Path, **extra: object) -> tuple[HttpSource, str]:
    """A TLS HTTP listener, and the cert a client pins to reach it."""
    cert, key = _cert(tmp_path)
    source = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "host": "127.0.0.1",
                "port": 0,
                "tls": True,
                "tls_cert_file": cert,
                "tls_key_file": key,
                **extra,
            },
        )
    )
    return source, cert


async def _no_reply(_raw: bytes) -> str | None:
    return None


@pytest.mark.parametrize("runner", ["listener", "loop"])
async def test_the_http_listener_records_a_failed_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runner: str
) -> None:
    """The listener counts a failure with its peer on every loop since BACKLOG #2479: it runs
    the handshake itself on the stdlib loop, and hands an admitted socket to
    ``connect_accepted_socket`` through its own accept loop on every other. ``loop`` forces the
    path uvloop takes, where before the accept loop the context's hook counted it, with no peer."""
    if runner == "loop":
        monkeypatch.setattr(http_module, "_upgrades_tls_itself", lambda _loop: False)
    source, cert = _http_tls_source(tmp_path)
    events = _Events()
    source.on_connection_event = events
    await source.start(receipt_handler(_no_reply))
    try:
        assert source._upgrade_tls is (runner == "listener")
        # The control: a completed handshake is no failure.
        assert await _tls_peer(source.sockport, _pinned_client(cert))
        await asyncio.sleep(0.1)
        assert "tls_handshake_failed" not in events.kinds()
        assert source.tls_handshake_failures == 0

        await _plaintext_peer(source.sockport)
        await _until(lambda: "tls_handshake_failed" in events.kinds(), "no failure event")
        failed = [e for e in events.seen if e[0] == "tls_handshake_failed"]
        assert len(failed) == 1
        (_kind, peer, reason) = failed[0]
        # The listener admitted the socket before its handshake on both paths, so knows its peer.
        assert peer == "127.0.0.1"
        assert reason is not None and reason.startswith("1 failed handshake(s)")
        assert "GET" not in reason  # a cause, never the peer's bytes
        assert source.tls_handshake_failures == 1

        # A client that refuses the listener's certificate fails the SERVER's handshake too. Inside
        # the window it is held, and stop() reports it.
        assert await asyncio.to_thread(_refuse_the_certificate, source.sockport)
        await _until(lambda: source.tls_handshake_failures == 2, "the second failure not counted")
        assert len([k for k in events.kinds() if k == "tls_handshake_failed"]) == 1
    finally:
        await asyncio.wait_for(source.stop(), timeout=10.0)
    failed = [e for e in events.seen if e[0] == "tls_handshake_failed"]
    assert len(failed) == 2
    assert failed[1][2] is not None and failed[1][2].startswith("1 failed handshake(s)")


async def test_the_http_listener_window_shortens_through_the_shared_seam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3785 item 4: HTTP had no window seam, because its counter took the window
    as a default bound at import. Patched in one place, every listener's window is read from it.
    Run on the accept-loop path; it was written for the context hook, which the HTTP listener no
    longer arms on any loop (BACKLOG #2479)."""
    monkeypatch.setattr(tls_handshake_failures, "EVENT_SECONDS", 0.3)
    monkeypatch.setattr(http_module, "_upgrades_tls_itself", lambda _loop: False)
    source, _cert_path = _http_tls_source(tmp_path)
    events = _Events()
    source.on_connection_event = events
    await source.start(receipt_handler(_no_reply))
    try:
        await _plaintext_peer(source.sockport)
        await _plaintext_peer(source.sockport)
        await _until(lambda: source.tls_handshake_failures == 2, "the failures were not counted")
        # The trailing event arrives at the end of the shortened window, before stop().
        await _until(
            lambda: events.kinds().count("tls_handshake_failed") == 2,
            "the trailing event did not arrive at the shortened window's end",
        )
    finally:
        await asyncio.wait_for(source.stop(), timeout=10.0)


# --- the MLLP listener on a loop it does not upgrade TLS on itself ----------------------------
#
# There the listener runs its own accept loop and hands each admitted socket to
# ``connect_accepted_socket`` (BACKLOG #1606), so it counts a failure itself, with the peer, rather
# than through the context's hook.


async def _mllp_accept_loop_scenario(tmp_path: Path) -> None:
    source, cert = _tls_source(tmp_path)
    events = _Events()
    source.on_connection_event = events
    await source.start(_ack)
    try:
        assert source._upgrade_tls is False
        # The control: a real TLS sender gets a message through and no failure is recorded.
        dest = MLLPDestination(
            Destination(
                name="out",
                type=ConnectorType.MLLP,
                settings={
                    "host": "127.0.0.1",
                    "port": source.sockport,
                    "timeout_seconds": 5,
                    "tls": True,
                    "tls_ca_file": cert,
                    "tls_check_hostname": True,
                },
            )
        )
        try:
            await dest.send(ADT)
        finally:
            await dest.aclose()
        assert "tls_handshake_failed" not in events.kinds()
        assert source.tls_handshake_failures == 0

        await _plaintext_peer(source.sockport)
        await _until(lambda: "tls_handshake_failed" in events.kinds(), "no failure event")
        assert source.tls_handshake_failures == 1
        (_kind, peer, reason) = next(e for e in events.seen if e[0] == "tls_handshake_failed")
        assert peer == "127.0.0.1"  # counted by the listener, which knows the peer
        assert reason is not None and reason.startswith("1 failed handshake(s)")
        assert "MSH" not in reason and "GET" not in reason
        assert source._ssl is not None
        assert source._ssl.sslobject_class is ssl.SSLObject  # the context is not hooked as well
    finally:
        await asyncio.wait_for(source.stop(), timeout=10.0)


async def test_mllp_records_a_failed_accept_loop_handshake_on_the_stdlib_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The path uvloop takes, forced on the stdlib loop so it runs on every platform."""
    monkeypatch.setattr(mllp_module, "_upgrades_tls_itself", lambda _loop: False)
    await _mllp_accept_loop_scenario(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="uvloop does not run on Windows")
def test_mllp_records_a_failed_handshake_on_uvloop(tmp_path: Path) -> None:
    """Vault BACKLOG #2613 item 3: the real loop, not a stand-in. It skips where uvloop is not
    installed."""
    uvloop = pytest.importorskip("uvloop")
    asyncio.run(_mllp_accept_loop_scenario(tmp_path), loop_factory=uvloop.new_event_loop)


async def test_mllp_running_its_own_handshake_counts_a_close_notify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_start_tls` leaves out only a reset and a broken pipe (`HUNG_UP`), so a close_notify after
    the ClientHello is counted, as it was before #3785."""
    monkeypatch.setattr(mllp_module, "_upgrades_tls_itself", lambda _loop: True)
    source, _cert_path = _tls_source(tmp_path)
    events = _Events()
    source.on_connection_event = events
    await source.start(_ack)
    try:
        await _close_notify_peer(source.sockport)
        await _until(lambda: source.tls_handshake_failures == 1, "the close_notify not counted")
        (_kind, _peer, reason) = events.seen[0]
        # Not the bound, whose cause on MLLP is ConnectionAbortedError.
        assert reason is not None and "ConnectionAbortedError" not in reason
    finally:
        await asyncio.wait_for(source.stop(), timeout=10.0)


async def test_a_listener_running_its_own_handshake_does_not_count_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On the stdlib loop the MLLP listener upgrades each socket itself and counts a failure in
    `_start_tls`, with the peer. ``loop.start_tls`` builds its TLS object from the same context, so
    a context an earlier start() hooked would count that failure a second time. start() unhooks it
    on that path."""
    monkeypatch.setattr(mllp_module, "_upgrades_tls_itself", lambda _loop: True)
    source, _cert_path = _tls_source(tmp_path)
    assert source._ssl is not None
    source._tls_failures.watch(source._ssl)  # as a loop-run start() left it
    events = _Events()
    source.on_connection_event = events
    await source.start(_ack)
    try:
        assert source._ssl.sslobject_class is ssl.SSLObject
        await _plaintext_peer(source.sockport)
        await _until(lambda: source.tls_handshake_failures >= 1, "the failure was not counted")
        await asyncio.sleep(0.1)
        assert source.tls_handshake_failures == 1
        (_kind, peer, _reason) = events.seen[0]
        assert peer == "127.0.0.1"  # counted by `_start_tls`, which knows the peer
    finally:
        await asyncio.wait_for(source.stop(), timeout=10.0)


async def test_a_restarted_listener_counts_again(tmp_path: Path) -> None:
    """stop() closes the counter, so the next start() must open it again or count nothing."""

    async def restart_then_fail(source: Any, handler: Any) -> None:
        source.on_connection_event = _Events()
        await source.start(receipt_handler(handler))
        await asyncio.wait_for(source.stop(), timeout=10.0)
        await source.start(receipt_handler(handler))
        try:
            await _plaintext_peer(source.sockport)
            await _until(lambda: source.tls_handshake_failures == 1, "not counted again")
        finally:
            await asyncio.wait_for(source.stop(), timeout=10.0)

    for sub in ("mllp", "http"):
        (tmp_path / sub).mkdir()
    await restart_then_fail(_tls_source(tmp_path / "mllp")[0], _ack)
    await restart_then_fail(_http_tls_source(tmp_path / "http")[0], _no_reply)


# --- the API ------------------------------------------------------------------------------------


def _api_records(caplog_records: list[logging.LogRecord]) -> list[str]:
    return [
        r.getMessage()
        for r in caplog_records
        if r.name == "messagefoundry.api.tls"
        and r.levelno == logging.WARNING
        and r.getMessage().startswith("TLS handshake failed on the API listener")
    ]


class _Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.mark.usefixtures("bounded_warn_only_retention", "verified_log_forwarding")
def test_serve_records_a_failed_api_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The context serve hands uvicorn, served the way uvicorn serves it (``loop.create_server``
    with ``ssl=``). The first failure is a WARNING at once; a second inside the window is held and
    logged when uvicorn returns."""
    import messagefoundry.api.tls as api_tls
    from messagefoundry.__main__ import main
    from messagefoundry.api_tls_source import GENERATED_CERT_NAME
    from messagefoundry.store.crypto import generate_key
    from tests.test_api_tls import _SYNTHETIC_LOOPBACK_TOML, SAMPLES_CONFIG

    collect = _Collect()
    tls_log = logging.getLogger("messagefoundry.api.tls")
    during: dict[str, Any] = {}
    records: list[ApiHandshakeRecord] = []

    class _Seen(ApiHandshakeRecord):
        def __init__(self, ctx: ssl.SSLContext, **kwargs: Any) -> None:
            super().__init__(ctx, **kwargs)
            records.append(self)

    monkeypatch.setattr(api_tls, "ApiHandshakeRecord", _Seen)

    async def scenario(ctx: ssl.SSLContext) -> None:
        loop = asyncio.get_running_loop()
        server = await loop.create_server(asyncio.Protocol, "127.0.0.1", 0, ssl=ctx)
        port = server.sockets[0].getsockname()[1]
        try:
            pinned = _pinned_client(str(tmp_path / GENERATED_CERT_NAME))
            during["control_ok"] = await _tls_peer(port, pinned)
            await asyncio.sleep(0.1)
            during["after_control"] = _api_records(collect.records)
            await _plaintext_peer(port)
            await _until(lambda: bool(_api_records(collect.records)), "no WARNING line")
            during["after_failure"] = _api_records(collect.records)
            assert await asyncio.to_thread(_refuse_the_certificate, port)
            await _until(lambda: records[0].failures.count == 2, "the refusal was not counted")
            during["held"] = _api_records(collect.records)
        finally:
            server.close()
            await server.wait_closed()

    level_before = tls_log.level

    def fake_run(*_args: Any, **kwargs: Any) -> None:
        tls_log.addHandler(collect)
        tls_log.setLevel(logging.WARNING)
        asyncio.run(scenario(kwargs["ssl_context_factory"](None, None)))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", fake_run)
    (tmp_path / "messagefoundry.toml").write_text(_SYNTHETIC_LOOPBACK_TOML, encoding="utf-8")
    try:
        assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
        after_close = _api_records(collect.records)
    finally:
        tls_log.removeHandler(collect)
        tls_log.setLevel(level_before)

    assert during["control_ok"] is True
    # Serve served its own minted pair here, so it flags the placeholder (BACKLOG #8726).
    assert records[0]._emit.keywords["placeholder"] is True
    assert during["after_control"] == []  # the control: a completed handshake logs nothing
    assert len(during["after_failure"]) == 1
    line = during["after_failure"][0]
    assert line.startswith("TLS handshake failed on the API listener: 1 failed handshake(s)")
    assert "GET" not in line
    assert during["held"] == during["after_failure"]  # the second is held inside the window
    assert len(after_close) == 2  # and logged once uvicorn returned
    assert after_close[1].startswith("TLS handshake failed on the API listener: 1 failed")


def test_the_api_record_logs_nothing_at_close_when_nothing_is_held(tmp_path: Path) -> None:
    ctx, _cert_path = _server_ctx(tmp_path)
    record = ApiHandshakeRecord(ctx)
    collect = _Collect()
    tls_log = logging.getLogger("messagefoundry.api.tls")
    tls_log.addHandler(collect)
    try:
        record.close()
    finally:
        tls_log.removeHandler(collect)
    assert _api_records(collect.records) == []


# --- BACKLOG #8725, #8726: the API line names the remedy for a known cause -----------------------


def _api_line_after_a_refused_handshake(
    tmp_path: Path,
    *,
    min_version: str,
    client_max: ssl.TLSVersion,
    group: str | None = None,
    **kw: Any,
) -> list[str]:
    """Serve the engine's minted pair through ``ApiHandshakeRecord``, fail one real in-memory
    handshake against it, and return the API's WARNING lines. The pair is the engine's own mint
    and the client is the native API client's pinned context, as in ``test_minted_cert_p384``."""
    from messagefoundry.api import tls as api_tls
    from messagefoundry.apiclient.client import _build_verify_context
    from tests.test_minted_cert_p384 import _handshake, _mint_through_the_engine

    serving = _mint_through_the_engine(tmp_path, min_version)
    assert serving.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    record = ApiHandshakeRecord(server, **kw)
    client = _build_verify_context(serving.tls_cert_file, None, None)
    client.maximum_version = client_max
    if group is not None:
        client.set_ecdh_curve(group)
    collect = _Collect()
    tls_log = logging.getLogger("messagefoundry.api.tls")
    level_before = tls_log.level
    tls_log.addHandler(collect)
    tls_log.setLevel(logging.WARNING)
    try:
        with pytest.raises(ssl.SSLError):
            _handshake(client, server)
        record.close()
    finally:
        tls_log.removeHandler(collect)
        tls_log.setLevel(level_before)
    return _api_records(collect.records)


def test_a_tls_1_2_client_refused_at_the_1_3_floor_is_told_the_1_2_remedy(tmp_path: Path) -> None:
    """BACKLOG #8725: the default 1.3 floor refuses a client capped at TLS 1.2 with
    UNSUPPORTED_PROTOCOL, and the WARNING names the setting that admits it."""
    lines = _api_line_after_a_refused_handshake(
        tmp_path, min_version="1.3", client_max=ssl.TLSVersion.TLSv1_2, placeholder=True
    )
    assert len(lines) == 1, lines
    assert "UNSUPPORTED_PROTOCOL" in lines[0], lines
    assert '[api].tls_min_version = "1.2"' in lines[0], lines
    assert "SECURITY-LOOSENING.md" in lines[0], lines
    # Served the placeholder, as serve does for the minted pair, and still only the floor remedy.
    assert "placeholder" not in lines[0], lines


def test_a_tls_1_2_client_without_secp384r1_is_told_the_placeholder_curve(tmp_path: Path) -> None:
    """BACKLOG #8726: with the minted P-384 placeholder served, a TLS 1.2 client offering only
    secp256r1 fails with NO_SHARED_CIPHER, and the WARNING names the curve and both remedies.
    The control: the same failure with ``placeholder`` off names no remedy."""
    lines = _api_line_after_a_refused_handshake(
        tmp_path / "minted",
        min_version="1.2",
        client_max=ssl.TLSVersion.TLSv1_2,
        group="prime256v1",
        placeholder=True,
    )
    assert len(lines) == 1, lines
    assert "NO_SHARED_CIPHER" in lines[0], lines
    for named in ("P-384", "placeholder", "[api].tls_cert_file", "secp384r1"):
        assert named in lines[0], (named, lines)
    assert "tls_min_version" not in lines[0], lines
    control = _api_line_after_a_refused_handshake(
        tmp_path / "not-flagged",
        min_version="1.2",
        client_max=ssl.TLSVersion.TLSv1_2,
        group="prime256v1",
    )
    assert len(control) == 1 and "NO_SHARED_CIPHER" in control[0], control
    assert "placeholder" not in control[0], control


def test_the_api_remedy_reads_only_the_last_cause() -> None:
    """The remedy rules, without a handshake: UNSUPPORTED_PROTOCOL names the 1.2 floor only at a
    1.3 floor; the peer's protocol-version alert names none, since at a 1.3 floor the peer offered
    1.3; NO_SHARED_CIPHER names the placeholder only while it is served at a 1.2 floor; any other
    cause names none."""
    from messagefoundry.api.tls import api_handshake_remedy

    def remedy(cause: str, *, floor_tls13: bool = True, placeholder: bool = True) -> str | None:
        # The reason comes from a real counter, so a change to its report format reds this test.
        reasons: list[str] = []
        HandshakeFailures(lambda _peer, reason: reasons.append(reason)).note_soon(None, cause)
        (reason,) = reasons
        return api_handshake_remedy(reason, floor_tls13=floor_tls13, placeholder=placeholder)

    assert '"1.2"' in (remedy("SSLError UNSUPPORTED_PROTOCOL") or "")
    assert remedy("SSLError TLSV1_ALERT_PROTOCOL_VERSION") is None
    assert remedy("SSLError UNSUPPORTED_PROTOCOL", floor_tls13=False) is None
    assert "P-384" in (remedy("SSLError NO_SHARED_CIPHER", floor_tls13=False) or "")
    assert remedy("SSLError NO_SHARED_CIPHER") is None  # a 1.3 floor
    assert remedy("SSLError NO_SHARED_CIPHER", floor_tls13=False, placeholder=False) is None
    assert remedy("SSLError TLSV1_ALERT_UNKNOWN_CA") is None
    assert remedy("SSLError") is None
