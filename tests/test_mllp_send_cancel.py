# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A cancelled connect-per-send delivery closes its socket without blocking the cancel (BACKLOG #6980).

``_send_once`` and ``_send_once_no_ack`` closed the per-send socket in a ``finally`` with an awaited
``_close_bounded``, cancelled or not. That close waits up to ``_CLIENT_SHUTDOWN_GRACE`` for
``wait_closed``, which does not return promptly where the transport still holds unsent bytes for a
peer that stopped reading, or where a TLS peer never answers ``close_notify``. So a cancel (an engine
stop, a reload swap) could wait the whole grace per in-flight delivery.

These arms pin the connect-per-send paths: the cancel returns promptly, and the socket is closed, not
left open. A control pins the other side: an ordinary close that runs out its grace is not aborted.

**What is real and what is injected.** The peer is a real loopback ``asyncio.start_server`` and the
send is a real ``MLLPDestination.send``. The waits are injected on the dialled writer, because a
kernel's buffers decide whether a real deaf peer blocks ``drain`` (Windows loopback took a 64 MiB
payload whole against a peer that never read): ``drain`` blocks as against a peer that stopped
reading, ``wait_closed`` never returns, and ``transport.close`` leaves the socket open, as against a
peer that never takes the flush. ``transport.abort`` stays real. Every payload is synthetic HL7.
"""

from __future__ import annotations

import asyncio
import time
from asyncio.trsock import TransportSocket
from collections.abc import Callable

import pytest

from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.transports import mllp
from messagefoundry.transports.mllp import _CLIENT_SHUTDOWN_GRACE, MLLPDestination

#: How long the cancel may take. Well under the grace the unfixed path waited, and loose enough that a
#: loaded runner does not fail it.
_CANCEL_BUDGET_SECONDS = 2.0

_MSG = (
    "MSH|^~\\&|SNDAPP|SNDFAC|RCVAPP|RCVFAC|20260101||ADT^A01|M1|P|2.5.1\rPID|1||100||SMITH^ROBERT\r"
)


class _Peer:
    """Accepts connections, reads nothing and answers nothing."""

    def __init__(self) -> None:
        self._server: asyncio.Server | None = None
        self._writers: list[asyncio.StreamWriter] = []

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_client, "127.0.0.1", 0)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def _on_client(self, _reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Hold a reference: a StreamWriter collected as garbage closes its connection.
        self._writers.append(writer)

    async def stop(self) -> None:
        assert self._server is not None
        self._server.close()
        # Every accepted connection, including one not yet handed to _on_client.
        self._server.abort_clients()
        self._writers.clear()
        await asyncio.wait_for(self._server.wait_closed(), 2.0)


def _dest(port: int, **overrides: object) -> MLLPDestination:
    settings: dict[str, object] = {
        "host": "127.0.0.1",
        "port": port,
        "timeout_seconds": 60,  # far past the test: only the cancel may end the send
        "connect_timeout": 5,
    }
    settings.update(overrides)
    return MLLPDestination(Destination(name="out", type=ConnectorType.MLLP, settings=settings))


async def _forever() -> None:
    await asyncio.Event().wait()


class _Stuck:
    """Injects the deaf-peer waits on every writer ``dest`` dials, and records what happened."""

    def __init__(self, dest: MLLPDestination, *, drain: bool) -> None:
        self.writers: list[asyncio.StreamWriter] = []
        self.drain_blocked = asyncio.Event()
        self.close_waited = False
        self._block_drain = drain
        real_dial = dest._dial

        async def spy_dial() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            reader, writer = await real_dial()
            self.inject(writer)
            return reader, writer

        dest._dial = spy_dial  # type: ignore[method-assign]

    def inject(self, writer: asyncio.StreamWriter) -> None:
        async def stuck_drain() -> None:
            self.drain_blocked.set()
            await _forever()

        async def stuck_wait_closed() -> None:
            self.close_waited = True
            await _forever()

        def held_close() -> None:
            pass  # a close the deaf peer never lets finish: the socket stays open

        if self._block_drain:
            writer.drain = stuck_drain  # type: ignore[method-assign]
        writer.wait_closed = stuck_wait_closed  # type: ignore[method-assign]
        writer.transport.close = held_close  # type: ignore[method-assign]
        self.writers.append(writer)

    def socket(self) -> TransportSocket:
        sock = self.writers[0].transport.get_extra_info("socket")
        assert isinstance(sock, TransportSocket)
        return sock


async def _socket_closed(sock: TransportSocket) -> bool:
    # The transport closes the socket from a call_soon callback; give it a few turns of the loop.
    for _ in range(50):
        if sock.fileno() == -1:
            return True
        await asyncio.sleep(0.01)
    return False


async def _until(predicate: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + 10
    while not predicate():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        await asyncio.sleep(0.01)


@pytest.mark.parametrize(
    ("no_ack", "phase"),
    [(False, "drain"), (False, "ack_read"), (True, "drain")],
    ids=["ack-drain", "ack-ack_read", "no_ack-drain"],
)
async def test_a_cancelled_connect_per_send_does_not_wait_out_the_close(
    no_ack: bool, phase: str
) -> None:
    """The cancel returns promptly, the socket is closed rather than left behind, and the
    waiting-for-reply marker is cleared."""
    assert _CANCEL_BUDGET_SECONDS < _CLIENT_SHUTDOWN_GRACE, "the budget no longer tells them apart"
    peer = _Peer()
    await peer.start()
    dest = _dest(peer.port, no_ack=no_ack)
    assert not dest.persistent, "this arm is about the connect-per-send paths"
    stuck = _Stuck(dest, drain=phase == "drain")
    task = asyncio.create_task(dest.send(_MSG))
    try:
        if phase == "drain":
            await asyncio.wait_for(stuck.drain_blocked.wait(), 10)
        else:
            # The peer answers nothing, so the send sits in the ACK read.
            await _until(lambda: dest._waiting_since is not None, "the ACK read")
        sock = stuck.socket()
        assert sock.fileno() != -1, "the socket must be open while the send is in flight"
        started = time.monotonic()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        elapsed = time.monotonic() - started
    finally:
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        await dest.aclose()
        await peer.stop()
    assert elapsed < _CANCEL_BUDGET_SECONDS, (
        f"the cancel took {elapsed:.2f} s; the close was awaited inside the cancellation"
    )
    assert not stuck.close_waited, "the cancelled send awaited wait_closed"
    # The injected close never closes, so only an abort can pass this: a plain close() would leave
    # the socket open behind a deaf peer.
    assert await _socket_closed(sock), "the cancelled send left its socket open"
    assert dest._waiting_since is None


@pytest.mark.parametrize("no_ack", [False, True], ids=["ack", "no_ack"])
async def test_control_an_uncancelled_failure_still_takes_the_bounded_close(no_ack: bool) -> None:
    """THE CONTROL: only an abandoned send skips the awaited close. A send that fails on its own
    (here a drain timeout) still takes ``_close_bounded``, so the #55 bound on an ordinary failure
    is unchanged."""
    peer = _Peer()
    await peer.start()
    dest = _dest(peer.port, no_ack=no_ack, timeout_seconds=0.2)
    calls: list[asyncio.StreamWriter] = []

    async def spy_close(writer: asyncio.StreamWriter) -> None:
        calls.append(writer)
        writer.transport.abort()

    real_dial = dest._dial

    async def spy_dial() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await real_dial()
        writer.drain = _forever  # type: ignore[method-assign]
        return reader, writer

    dest._dial = spy_dial  # type: ignore[method-assign]
    dest._close_bounded = spy_close  # type: ignore[method-assign]
    try:
        with pytest.raises(Exception, match="timed out"):
            await dest.send(_MSG)
    finally:
        await dest.aclose()
        await peer.stop()
    assert len(calls) == 1, "an ordinary failure must still close through _close_bounded"


async def _dialled_writer(port: int) -> asyncio.StreamWriter:
    _reader, writer = await asyncio.open_connection("127.0.0.1", port)
    return writer


async def test_control_a_bounded_close_that_runs_out_its_grace_does_not_abort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE CONTROL on the other side: the abort is for an abandoned send only. An ordinary close
    that runs out its grace leaves the transport to finish its flush, because those bytes may be
    the tail of a no-ack frame the send reports as delivered; aborting would truncate it silently."""
    monkeypatch.setattr(mllp, "_CLIENT_SHUTDOWN_GRACE", 0.1)
    peer = _Peer()
    await peer.start()
    writer = await _dialled_writer(peer.port)
    try:
        stuck = _Stuck(_dest(peer.port), drain=False)
        stuck.inject(writer)
        sock = stuck.socket()
        await MLLPDestination._close_bounded(writer)
        assert stuck.close_waited
        assert not await _socket_closed(sock), "the bounded close aborted a flush in progress"
    finally:
        writer.transport.abort()
        await peer.stop()
