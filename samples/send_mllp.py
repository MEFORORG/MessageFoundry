# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Send an HL7 file to a running MLLP listener and print the ACK it returns.

A tiny manual-testing helper for a running engine. With the sample channel
(``adt_mllp_to_file.py``) the engine listens on port 2575, so:

    python samples/send_mllp.py samples/messages/adt_a01.hl7
    python samples/send_mllp.py samples/messages/adt_a01.hl7 --host 127.0.0.1 --port 2575

It reuses the engine's own (tested) MLLP framing, so it frames the message correctly
(``0x0B … 0x1C 0x0D``) and decodes the framed ACK before printing it.

It frames with ``frame_checked``, so it refuses a file by the rule the engine's own MLLP delivery
refuses a payload by (ADR 0205 rule 1, stated once at ``FrameCodec.find_frame_byte``), before it
connects. That includes a file saved with its own MLLP framing around it: strip that first. The
reason goes to stderr and the exit status is 3. The position it names is a 0-based byte offset in
the message as it would be sent, not in the file as saved: line endings are collapsed to CR first,
and a byte that is not valid UTF-8 becomes U+FFFD, three bytes.

It sends the whole file as ONE frame. A listener takes one message per frame and answers ``AR``
(MSA-3 ``more than one MSH in body``) to a frame holding several (ADR 0206), so
``samples/messages/adt_batch.hl7``, five messages with no envelope, is refused here. Drop a batch
file in a ``File(...)`` inbox instead, which splits it into one message each.

The ACK is the peer's text, printed to a terminal, so CR becomes a newline and the rest prints by
:func:`messagefoundry.terminal_text.escape_for_terminal` (ASVS 1.1.2): an ordinary ACK,
``MSH|^~\\&|`` included, prints unchanged, and a control character, a bidirectional override or
any other character past ASCII prints as a visible escape. That module states the rule. The reply
is read under the engine's frame cap.
A finite ``--timeout`` bounds the connect, and then one overall
deadline of the same length covers the send draining, the reply and the close, so a peer that never
ends its frame, trickles it, or stops reading cannot hold the helper. The whole transfer counts
against that deadline, so a large file on a slow link may need a larger ``--timeout``. While the system
resolver holds a host name lookup, the process may still outlast ``--timeout``, until the resolver
gives up.

At least these failures end as one line on stderr naming their kind, never the reply's content,
and exit status 1: an unreadable file, a refused or failed connection, a passed deadline, a peer
that closes before its reply, and a reply over the cap. Except for an unreadable file or a refused
connection, each of these kinds can also happen after the peer got the whole message, so check
with the peer before you send it again. If the helper reports a failed or unfinished close after
reading a framed reply, that adds one line on stderr and does not change the exit status. These
one-line reports are the helper's own: at least on Windows, if the peer resets the connection,
asyncio may also log a traceback on stderr, even when the helper adds no line. After a send, exit
status 0 means that a framed reply arrived, not that the peer accepted the message. Check MSA-1,
because ``AE`` and ``AR`` also exit 0.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from messagefoundry.mllpcodec import (
    DEFAULT_MAX_FRAME_BYTES,
    FramePayloadError,
    MLLPDecoder,
    MLLPFrameError,
    frame_checked,
)
from messagefoundry.parsing import normalize
from messagefoundry.terminal_text import escape_for_terminal

#: The exit status for a refused file. Not 2, which argparse uses for a usage error.
_REFUSED = 3
#: The exit status for any other failure (see the module docstring). Never 0, because
#: scripts/ci/windows_smoke_mllp.ps1 reads a non-zero exit as a failed send.
_FAILED = 1


class PeerClosedError(RuntimeError):
    """The peer closed the connection before a whole framed reply arrived."""


def _printable(ack: bytes) -> str:
    """The ACK as text that is safe to print to any terminal: see the module docstring."""
    return escape_for_terminal(ack.decode("utf-8", errors="replace").replace("\r", "\n"))


def _tcp_port(text: str) -> int:
    """``--port`` as an int a TCP connect accepts, or a usage error."""
    port = int(text)
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError(f"port must be 1 to 65535, not {port}")
    return port


def _fail(reason: str, status: int = _FAILED) -> int:
    """Print ``reason`` as one ASCII line on stderr and return ``status``."""
    print(f"send_mllp: {escape_for_terminal(reason, single_line=True)}", file=sys.stderr)
    return status


async def _send(host: str, port: int, wire: bytes, timeout: float) -> tuple[bytes, str | None]:
    """Send one already-framed message; return the body of the first framed reply, and what
    went wrong closing the connection after it, if anything.

    Connecting is bounded by ``timeout``. Then one deadline, ``timeout`` after the connection
    opens, covers the write draining, the whole reply and the close, not one per step, so a peer
    that stops reading, trickles its reply or never lets the close finish cannot hold the helper."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    deadline = asyncio.get_running_loop().time() + timeout
    try:
        async with asyncio.timeout_at(deadline):
            ack = await _exchange(reader, writer, wire)
    except asyncio.CancelledError:
        # Cancelled from outside, such as by Ctrl+C: drop the connection rather than wait on it.
        writer.transport.abort()
        raise
    except Exception:
        # The exchange failed, and main reports the error that ended it in its one line. A close
        # failure after that would be a second report of one failed send, so it is not added.
        await _close(writer, deadline)
        raise
    return ack, await _close(writer, deadline)


async def _exchange(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, wire: bytes
) -> bytes:
    """Write ``wire``, wait for it to drain, and return the body of the first framed reply."""
    writer.write(wire)
    await writer.drain()
    decoder = MLLPDecoder(max_frame_bytes=DEFAULT_MAX_FRAME_BYTES)
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            raise PeerClosedError("peer closed before sending an ACK")
        for message in decoder.feed(chunk):
            return message


async def _close(writer: asyncio.StreamWriter, deadline: float) -> str | None:
    """Close ``writer`` by ``deadline``, aborting a close that cannot flush by then; return what
    went wrong, or ``None`` for a clean close."""
    writer.close()
    try:
        async with asyncio.timeout_at(deadline):
            await writer.wait_closed()
    except OSError as exc:
        if isinstance(exc, TimeoutError) and exc.errno is None:
            # A close that cannot flush, for a peer that stopped reading: drop it, not wait.
            writer.transport.abort()
            return "the close did not finish by the deadline, so the connection was dropped"
        return f"the close failed: {exc}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="path to an HL7 v2 message file")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=_tcp_port, default=2575)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    try:
        raw = Path(args.file).read_bytes()
    except OSError as exc:
        return _fail(f"cannot read the file: {exc}")
    payload = normalize(raw)
    # Framed BEFORE dialling, so a refused file never opens a connection. normalize() decodes with
    # errors="replace", so re-encoding as UTF-8 cannot fail and FrameEncodeError cannot arise here.
    try:
        wire = frame_checked(payload)
    except FramePayloadError as exc:
        return _fail(str(exc), _REFUSED)
    # Each failure is one line naming its kind. None quotes the reply: the cap is named by size, and
    # an OSError's text is the operating system's, not the peer's.
    try:
        ack, close_fault = asyncio.run(_send(args.host, args.port, wire, args.timeout))
    except MLLPFrameError as exc:
        return _fail(f"reply refused: {exc}")
    except PeerClosedError as exc:
        return _fail(str(exc))
    except TimeoutError as exc:  # before OSError, which it subclasses
        if exc.errno is None:  # this helper's own deadline, not the operating system's
            return _fail(f"timed out waiting on the peer (--timeout {args.timeout:g} s)")
        return _fail(f"connection failed: {exc}")
    except (OSError, UnicodeError) as exc:  # UnicodeError: a host name IDNA cannot encode
        return _fail(f"connection failed: {exc}")
    print("--- ACK ---")
    print(_printable(ack))
    if close_fault is not None:  # a framed reply arrived, so the exit status stays 0
        _fail(f"a framed reply arrived, then {close_fault}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
