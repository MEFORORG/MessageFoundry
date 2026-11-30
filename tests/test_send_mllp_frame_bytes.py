# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``samples/send_mllp.py`` refuses a file holding an MLLP frame byte, before it dials (ASVS 1.1.2).

The operator docs tell a deployer to run this sender against a file they name. It framed with the
leaf's bare ``frame``, so a file holding ``0x1C``, CR, ``0x0B`` and a second MSH would have gone
out as two frames. It now frames with ``frame_checked``, the rule the engine's own MLLP delivery refuses by
(ADR 0205 rule 1), and frames BEFORE opening the connection.

"Nothing is sent" is read off a real loopback listener, not off a patched API, so a dial by any
route is seen; the clean case is the instrument's positive control, the same listener seeing the
one connection and exactly one frame. Each hostile case also shows that the bare ``frame`` of the
same payload is not one frame whose body is free of frame bytes, which is all the guard claims: the
input is the shape the rule refuses, not a clean message refused by mistake. Synthetic data only.

The ACK the script prints is the peer's text, so the last tests show it printed as printable ASCII:
a control character, ESC among them, and every non-ASCII code point as a visible escape rather than
passed to the terminal, an ordinary ACK unchanged, and the reply read under the frame cap and one
overall deadline.

The last tests show that deadline also covering the send draining and the close, for a peer that
stops reading, and at least these failures ending as one line on stderr and exit status 1, not a
traceback and not 0: an unreadable file, a refused connection, a passed deadline, a peer that
closes early and a host name that cannot be encoded (BACKLOG #7169). Each test whose peer stalls bounds the sender itself, so a regression
fails rather than hanging the suite.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import socket
import sys
import threading
import time
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from types import ModuleType

import pytest

from messagefoundry.mllpcodec import CR, EB, SB, MLLPDecoder, build_ack, frame
from messagefoundry.parsing import normalize

_REPO = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO / "samples" / "send_mllp.py"

_MSH = "MSH|^~\\&|SEND|FAC|RECV|FAC|20260101000000||ADT^A01^ADT_A01|{cid}|P|2.5.1\r"
_CLEAN = _MSH.format(cid="CTRL1") + "EVN|A01|20260101000000\r"

#: The start byte, the end byte alone, the end byte before the trailer CR, and the executed shape:
#: end byte, CR, start byte, then a second MSH segment.
_HOSTILE = {
    "start_byte": _MSH.format(cid="A\x0bB"),
    "end_byte": _MSH.format(cid="A\x1cB"),
    "end_then_cr": _MSH.format(cid="A\x1c\rB"),
    "second_frame": _CLEAN + "\x1c\r\x0b" + _MSH.format(cid="CTRL2"),
    # A file saved with its own framing. The engine's ingress would tolerate the edge bytes, but its
    # delivery refuses any frame byte, and this sender applies the delivery rule (see its docstring).
    "already_framed": "\x0b" + _CLEAN + "\x1c\r",
}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_send_mllp_under_test", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _is_one_clean_mllp_frame(wire: bytes) -> bool:
    if len(wire) < 3 or wire[0] != SB or wire[-2:] != bytes([EB, CR]):
        return False
    body = wire[1:-2]
    if SB in body or EB in body:
        return False
    return list(MLLPDecoder().feed(wire)) == [body]


@pytest.fixture
def listener() -> Iterator[socket.socket]:
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(5)
    try:
        yield server
    finally:
        server.close()


def _port(server: socket.socket) -> str:
    return str(server.getsockname()[1])


@pytest.mark.parametrize("case", sorted(_HOSTILE))
def test_a_file_holding_a_frame_byte_is_refused_before_any_dial(
    case: str, listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = _HOSTILE[case].encode("utf-8")
    assert not _is_one_clean_mllp_frame(frame(normalize(raw)))  # the shape the rule refuses
    path = tmp_path / "hostile.hl7"
    path.write_bytes(raw)

    status = _load().main([str(path), "--port", _port(listener), "--timeout", "1"])

    assert status == 3
    listener.setblocking(False)
    with pytest.raises(BlockingIOError):  # no connection is waiting: the script never dialled
        listener.accept()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "frame" in captured.err and "not sent" in captured.err
    assert "SEND" not in captured.err  # the byte and its position, never the content


def test_a_clean_file_still_goes_as_exactly_one_frame(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    received = bytearray()
    accepted: list[int] = []
    errors: list[BaseException] = []

    def serve() -> None:
        try:
            conn, _ = listener.accept()
            accepted.append(1)
            with conn:
                conn.settimeout(5)
                while not received.endswith(bytes([EB, CR])):
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    received.extend(chunk)
                conn.sendall(frame(build_ack(_CLEAN, timestamp="1")))
        except OSError as exc:  # surfaced below, not lost to the threading excepthook
            errors.append(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    status = _load().main([str(path), "--port", _port(listener), "--timeout", "5"])
    thread.join(5)

    assert not thread.is_alive() and errors == []
    assert status == 0
    assert accepted == [1]
    assert _is_one_clean_mllp_frame(bytes(received))
    assert list(MLLPDecoder().feed(bytes(received))) == [_CLEAN.encode("utf-8")]
    captured = capsys.readouterr()
    assert "--- ACK ---" in captured.out and "MSA|AA|CTRL1" in captured.out
    assert captured.err == ""


def test_the_script_frames_only_through_the_checked_framer() -> None:
    # A static pin beside the behavioural tests, since the harness guard walks harness/ only. It
    # refuses any `.frame` attribute (`MLLP_CODEC.frame`, `mllpcodec.frame`) and any name `frame`
    # however imported, and requires that `frame_checked` is called. Hand-built frame bytes are out
    # of its sight; the behavioural tests above cover the effect.
    tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
    frame_attrs = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "frame"
    ]
    frame_names = [
        node.lineno
        for node in ast.walk(tree)
        if (isinstance(node, ast.Name) and node.id == "frame")
        or (isinstance(node, ast.alias) and node.name == "frame")
    ]
    checked_calls = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frame_checked"
    ]
    assert len(checked_calls) == 1, checked_calls
    assert frame_attrs == [] and frame_names == [], (frame_attrs, frame_names)


def test_the_check_runs_on_the_message_as_sent_after_crlf_is_collapsed(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # In the file the end byte sits at offset 4; after CRLF -> CR it is at 3, which is what is named.
    path = tmp_path / "crlf.hl7"
    path.write_bytes(b"AB\r\n\x1c" + _CLEAN.encode("utf-8"))
    assert path.read_bytes().index(b"\x1c") == 4  # the file offset differs from the named one

    status = _load().main([str(path), "--port", _port(listener), "--timeout", "1"])

    assert status == 3
    assert "0x1C at byte 3;" in capsys.readouterr().err


def test_the_printed_ack_shows_control_characters_as_escapes(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A peer's ACK holding ESC sequences (a cursor move, a window retitle), DEL and a C1 CSI: each
    # is printed as a visible escape, while CR still becomes a newline and tab stays a tab.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    ack = (
        "MSH|^~\\&|RECV|FAC|SEND|FAC|1||ACK|1|P|2.5.1\r"
        "MSA|AA|CTRL1|\x1b[2J\x1b]0;owned\x07\x7f\u009b1m\tend\r"
    )

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            received = b""
            while not received.endswith(bytes([EB, CR])):
                chunk = conn.recv(4096)
                if not chunk:
                    return
                received += chunk
            conn.sendall(frame(ack))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    status = _load().main([str(path), "--port", _port(listener), "--timeout", "5"])
    thread.join(5)

    assert status == 0
    out = capsys.readouterr().out
    assert out.startswith("--- ACK ---\nMSH|")
    assert "MSA|AA|CTRL1|\\x1b[2J\\x1b]0;owned\\x07\\x7f\\u009b1m\tend\n" in out
    assert not any(ch < " " and ch not in "\n\t" or "\x7f" <= ch < "\xa0" for ch in out)


def test_printable_output_is_ascii_and_cannot_be_forged() -> None:
    printable = _load()._printable
    # Control: an ordinary ACK prints unchanged, MSH-2's backslash and an HL7 escape included.
    assert printable(b"MSH|^~\\&|A\rMSA|AA|X\\F\\Y\tZ\r") == "MSH|^~\\&|A\nMSA|AA|X\\F\\Y\tZ\n"
    # A backslash that would start an escape is doubled, so text spelling one cannot pass for an
    # escaped control byte, and a backslash before an escaped byte stays distinguishable too.
    assert printable(b"\x1b" + b"\\x1b") == "\\x1b\\\\x1b"
    assert printable(b"\\\x1b") == "\\\\\\x1b"
    # A run of backslashes is doubled whole only before text that reads as an escape.
    assert printable(b"\\\\x1b") == "\\\\\\\\x1b"
    assert printable(b"\\\\") == "\\\\"
    # A bidirectional override, a non-ASCII letter and a byte that is not UTF-8 are escaped too,
    # so what the operator reads is in byte order and a cp1252 console can always encode it.
    shown = printable("A\u202eB\u00e9".encode() + b"\xff" + "\U0001f600".encode())
    assert shown == "A\\u202eB\\u00e9\\ufffd\\U0001f600"
    assert shown.encode("ascii").decode("cp1252") == shown


def test_an_ack_over_the_frame_cap_is_refused_not_buffered(
    listener: socket.socket,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A peer that never ends its frame is cut off at the cap, as the harness Send tab does.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            received = b""
            while not received.endswith(bytes([EB, CR])):
                chunk = conn.recv(4096)
                if not chunk:
                    return
                received += chunk
            conn.sendall(bytes([SB]) + b"MSH|" + b"x" * 200)  # never sends the end byte
            conn.recv(1)  # hold the connection open until the script closes it

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    module = _load()
    monkeypatch.setattr(module, "DEFAULT_MAX_FRAME_BYTES", 64)
    status = module.main([str(path), "--port", _port(listener), "--timeout", "5"])
    thread.join(5)

    assert status == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("send_mllp: reply refused: frame exceeded 64 bytes")
    assert "MSH" not in captured.err


#: The --timeout the test passes.
_TIMEOUT = 1.0
#: The sender must give up within this. A hosted Windows runner once took 4.44 s against an older
#: 4 s bound. It stays below the script's own 10 s default, so a sender that drops --timeout fails.
_GAVE_UP_WITHIN = 8 * _TIMEOUT
#: How long the peer trickles before it hangs up. A wait reset per read is still waiting then, so
#: it sees a close instead of a TimeoutError.
_TRICKLE_SECONDS = 2 * _GAVE_UP_WITHIN


def test_a_trickled_ack_hits_one_overall_deadline(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Each byte arrives inside --timeout, so only a deadline for the whole reply ends the wait.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    done = threading.Event()

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            received = b""
            while not received.endswith(bytes([EB, CR])):
                chunk = conn.recv(4096)
                if not chunk:
                    return
                received += chunk
            stop_at = time.monotonic() + _TRICKLE_SECONDS
            try:
                conn.sendall(bytes([SB]))
                while not done.wait(0.2):
                    if time.monotonic() >= stop_at:
                        return
                    conn.sendall(b"x")
            except OSError:
                return

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    module = _load()  # outside the timed window: loading the script is not the deadline
    argv = [str(path), "--port", _port(listener), "--timeout", str(_TIMEOUT)]
    started = time.monotonic()
    try:
        status = _main_within(module, argv, _GAVE_UP_WITHIN)
    finally:
        done.set()
    elapsed = time.monotonic() - started
    # The deadline follows --timeout from both sides. The 0.1 s allows for timer granularity.
    assert _TIMEOUT - 0.1 <= elapsed < _GAVE_UP_WITHIN, elapsed
    thread.join(5)
    assert status == 1
    _assert_one_line_naming(capsys, "timed out")


def _assert_one_line_naming(capsys: pytest.CaptureFixture[str], kind: str) -> str:
    """A failure is one line on stderr naming its kind, with nothing on stdout and no traceback.

    Returns that line."""
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith("send_mllp: ") and err.endswith("\n"), err
    assert err.count("\n") == 1, err
    assert kind in err, err
    assert "Traceback" not in err
    return err


def _main_within(module: ModuleType, argv: list[str], bound: float) -> int:
    """``module.main(argv)`` on a daemon thread, failing the test if it has not returned by ``bound``.

    The bound is the test's own, so a sender that hangs fails here instead of hanging the suite. It
    is a thread join rather than an ``asyncio.timeout`` around the script's coroutine because the
    hang under test includes the ``finally`` of that coroutine: once a timeout's one cancellation
    is spent on ``drain``, an unbounded ``wait_closed`` there would wait on regardless."""
    statuses: list[int] = []
    raised: list[BaseException] = []

    def run() -> None:
        try:
            statuses.append(module.main(argv))
        except BaseException as exc:  # surfaced below, not lost to the threading excepthook
            raised.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(bound)
    assert not thread.is_alive(), f"the sender was still waiting after {bound} s"
    assert raised == [], raised
    return statuses[0]


#: Filler bytes past what a loopback connection buffers for a peer that never reads, so the write
#: cannot drain. Plain text, no frame byte, so the file is one the frame rule accepts.
_LARGE_FILLER = 8 * 1024 * 1024


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="measured only on Linux; a Windows loopback takes the whole write, so nothing stalls",
)
def test_a_peer_that_never_reads_cannot_hold_the_send_or_the_close(
    listener: socket.socket,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The peer accepts and then reads nothing, so the write never drains and the close cannot
    # flush. Both waits must end by --timeout's deadline, and the failure is one line, exit 1.
    path = tmp_path / "large.hl7"
    path.write_bytes(_CLEAN.encode("utf-8") + b"NTE|1||" + b"x" * _LARGE_FILLER + b"\r")
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    release = threading.Event()
    real_drain = asyncio.StreamWriter.drain
    drained: list[bool] = []

    async def drain(self: asyncio.StreamWriter) -> None:
        await real_drain(self)
        drained.append(True)

    monkeypatch.setattr(asyncio.StreamWriter, "drain", drain)

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            release.wait(2 * _GAVE_UP_WITHIN)  # hold the connection open, unread

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    module = _load()
    argv = [str(path), "--port", _port(listener), "--timeout", str(_TIMEOUT)]
    started = time.monotonic()
    try:
        status = _main_within(module, argv, _GAVE_UP_WITHIN)
    finally:
        release.set()
    elapsed = time.monotonic() - started
    thread.join(5)

    assert drained == []  # the control: the write never drained, so the stall was real
    assert _TIMEOUT - 0.1 <= elapsed < _GAVE_UP_WITHIN, elapsed
    assert status == 1
    _assert_one_line_naming(capsys, "timed out")


def _stall(monkeypatch: pytest.MonkeyPatch, *, drain: bool) -> dict[str, float]:
    """Make ``StreamWriter.wait_closed``, and with ``drain`` also ``StreamWriter.drain``, never end.

    That is what a peer whose receive window stays shut does to a large write, and to the close
    that must flush it. A real peer shows it on Linux, as the test above does there, but a Windows
    loopback accepts even a large write whole, so this shows both waits on every platform. The
    connection is still the real one to the test's loopback listener. Returns each stalled wait's
    name and the ``time.monotonic()`` the sender entered it at, in order, so a test can show the
    stall was reached and when."""
    entered: dict[str, float] = {}

    def forever(name: str) -> Callable[[asyncio.StreamWriter], Coroutine[None, None, None]]:
        async def wait(self: asyncio.StreamWriter) -> None:
            entered[name] = time.monotonic()
            await asyncio.Event().wait()

        return wait

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", forever("wait_closed"))
    if drain:
        monkeypatch.setattr(asyncio.StreamWriter, "drain", forever("drain"))
    return entered


#: The ACK the loopback peers answer a clean frame with.
_ACK = frame(build_ack(_CLEAN, timestamp="1"))


def _serve_once(
    listener: socket.socket, reply: bytes, release: threading.Event | None = None
) -> None:
    """Read one frame, send ``reply``, then hold the connection until ``release`` when given."""
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        received = b""
        while not received.endswith(bytes([EB, CR])):
            chunk = conn.recv(4096)
            if not chunk:
                return
            received += chunk
        conn.sendall(reply)
        if release is not None:
            release.wait(2 * _GAVE_UP_WITHIN)


def test_a_drain_that_never_completes_ends_at_the_deadline(
    listener: socket.socket,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The drain and the close both stall. The drain ran before the reply deadline started and the
    # close had no deadline, so either alone would hold the sender.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    release = threading.Event()
    thread = threading.Thread(target=_serve_once, args=(listener, _ACK, release), daemon=True)
    thread.start()
    module = _load()
    entered = _stall(monkeypatch, drain=True)
    timeout = 2 * _TIMEOUT  # room to tell one deadline from one per step, below
    argv = [str(path), "--port", _port(listener), "--timeout", str(timeout)]
    started = time.monotonic()
    try:
        status = _main_within(module, argv, _GAVE_UP_WITHIN)
    finally:
        release.set()
    finished = time.monotonic()
    thread.join(5)

    assert list(entered) == ["drain", "wait_closed"]
    assert timeout - 0.1 <= finished - started < _GAVE_UP_WITHIN, finished - started
    # ONE deadline: the drain spent it, so the close gets what is left, about nothing. A close given
    # a fresh --timeout of its own would hold the sender about `timeout` more.
    assert finished - entered["wait_closed"] < timeout / 2, finished - entered["wait_closed"]
    assert status == 1
    _assert_one_line_naming(capsys, "timed out")


def test_a_close_that_never_completes_does_not_hold_a_received_ack(
    listener: socket.socket,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The ACK arrives, then the close never finishes: the sender drops the connection at the
    # deadline, still reports the ACK it holds and exits 0, and says on stderr why it waited.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    release = threading.Event()
    thread = threading.Thread(target=_serve_once, args=(listener, _ACK, release), daemon=True)
    thread.start()
    module = _load()
    entered = _stall(monkeypatch, drain=False)
    argv = [str(path), "--port", _port(listener), "--timeout", str(_TIMEOUT)]
    try:
        status = _main_within(module, argv, _GAVE_UP_WITHIN)
    finally:
        release.set()
    thread.join(5)

    assert list(entered) == ["wait_closed"]
    assert status == 0
    captured = capsys.readouterr()
    assert "--- ACK ---" in captured.out and "MSA|AA|CTRL1" in captured.out
    assert captured.err == (
        "send_mllp: a framed reply arrived, then the close did not finish by the deadline, so "
        "the connection was dropped\n"
    )


def test_a_port_outside_the_tcp_range_is_a_usage_error(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))

    with pytest.raises(SystemExit) as exited:
        _load().main([str(path), "--port", "70000"])

    assert exited.value.code == 2  # argparse's usage error, not a traceback
    assert "port must be 1 to 65535" in capsys.readouterr().err


def test_a_host_name_that_cannot_be_encoded_exits_non_zero_with_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A label past 63 characters fails IDNA encoding, a UnicodeError rather than an OSError.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    host = "a" * 64 + ".invalid"

    status = _main_within(_load(), [str(path), "--host", host, "--timeout", "5"], 30)

    assert status == 1
    _assert_one_line_naming(capsys, "connection failed")


def test_a_refused_connection_exits_non_zero_with_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # scripts/ci/windows_smoke_mllp.ps1 fails its step on this exit, so it must stay non-zero.
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))
    # Bound and never listening for the whole test, so no other listener can take the port and
    # every connect to it is refused.
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        argv = [str(path), "--port", _port(closed), "--timeout", "10"]
        status = _main_within(_load(), argv, 30)

    assert status == 1
    _assert_one_line_naming(capsys, "connection failed")


def test_a_missing_file_exits_non_zero_with_one_line_and_never_dials(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "absent.hl7"

    status = _load().main([str(missing), "--port", _port(listener), "--timeout", "1"])

    assert status == 1
    listener.setblocking(False)
    with pytest.raises(BlockingIOError):  # no connection is waiting: the script never dialled
        listener.accept()
    _assert_one_line_naming(capsys, "cannot read")


def test_a_peer_that_closes_before_an_ack_exits_non_zero_with_one_line(
    listener: socket.socket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "clean.hl7"
    path.write_bytes(_CLEAN.encode("utf-8"))

    partial = bytes([SB]) + b"MSH|PARTIAL"  # part of a reply, then the close
    thread = threading.Thread(target=_serve_once, args=(listener, partial), daemon=True)
    thread.start()
    status = _main_within(_load(), [str(path), "--port", _port(listener), "--timeout", "5"], 30)
    thread.join(5)

    assert status == 1
    err = _assert_one_line_naming(capsys, "closed")
    assert "PARTIAL" not in err  # the reply's content is never quoted
