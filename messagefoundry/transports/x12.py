# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Raw-TCP ASC X12 EDI transport — source + destination (ADR 0012).

X12-over-TCP has **no transport sentinel**: the *frame is the interchange* (``ISA…IEA<terminator>``),
and the segment terminator is **discovered from each ISA header** (possibly a two-byte ``CR``+``LF``),
so the shared single-byte :class:`~messagefoundry.transports.framing.FrameDecoder` cannot frame it.
This connector therefore swaps that codec for the ISA/IEA assembler
(:class:`~messagefoundry.parsing.x12.interchange.X12FrameReader`, pure parsing layer) but reuses
:class:`~messagefoundry.transports.tcp.TcpSource`'s socket-plumbing *shape* (DoS guards, cooperative
stop). For partners who *do* wrap each interchange in a fixed sentinel (STX/ETX, VT/FS), the existing
``Tcp(framing=...)`` connector already applies — use this one when the interchange itself is the frame.

The payload is relayed **opaquely**: each received interchange's raw bytes are handed to the pipeline
handler and routed as a :class:`~messagefoundry.parsing.message.RawMessage` (pair it with
``content_type="x12"`` on the inbound, ADR 0004); a Router/Handler parses it on demand via the pure
:mod:`messagefoundry.parsing.x12` codec. There is **no X12 acknowledgment** (TA1/997/999 are deferred).
Delivery is at-least-once, so the receiving system must be **idempotent**.

**A Handler does not reply down the inbound socket, and must not try.** The reply this connector
writes back is whatever the *pipeline* handler it was given returns (:data:`InboundHandler`,
``bytes -> str | None``), and the engine's is ``None`` for every non-HL7 content type — routing runs
after the ingress commit, not inside this call. A Handler reaches a partner by returning
``Send("X12-OUT_...", payload)`` to an **outbound** connection; returning the payload BARE is an
authoring error and raises rather than delivering (BACKLOG #1687). For a synchronous 270/271 use the
capturing *outbound* (``capture_response``/``reingress_to``, ADR 0016) documented below.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections.abc import Callable, Iterator, Mapping

from messagefoundry.config.models import (
    ConnectorType,
    Destination,
    Source,
    flag_from_settings,
    refuse_listener_tls,
)
from messagefoundry.config.tls_policy import RevocationHopGuard, skips_validity_period
from messagefoundry.parsing.x12.delimiters import (
    DEFAULT_MAX_INTERCHANGE_BYTES,
    ELEMENT_SEP_OFFSETS,
    ISA_SEGMENT_LEN,
    find_isa_start,
)
from messagefoundry.parsing.x12.errors import X12FrameError, X12PeekError
from messagefoundry.parsing.x12.interchange import X12FrameReader
from messagefoundry.parsing.x12.message import X12Message
from messagefoundry.parsing.x12.peek import X12Peek
from messagefoundry.proactor_accept import guard_accepts
from messagefoundry.redaction import safe_exc
from messagefoundry.transports.admission import FrameClock, ListenerAdmission
from messagefoundry.transports.base import (
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    HandlerFaultUnrecovered,
    InboundHandler,
    NegativeAckError,
    SourceConnector,
    closed_connector_error,
    encode_wire_body,
    float_setting,
    owes_hl7_reply,
    port_setting,
    positive_cap,
    probe_tcp_reachable,
    recover_handler_fault,
    register_destination,
    register_source,
    tls13_peer_refusal,
    wait_for_intake,
)
from messagefoundry.transports.framing import (
    ReplyReplacements,
    declared_encoding,
    encode_reply_reporting,
)
from messagefoundry.transports.mllp import (
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_CONNECTIONS_PER_HOST,
    DEFAULT_MAX_FRAME_SECONDS,
    DEFAULT_RECEIVE_TIMEOUT,
    InsecureHopGuard,
    _MessagePacer,
    _mllp_ssl_context,
    _pacing_settings,
    _peer_host,
    raw_cleartext_guard,
)

__all__ = ["X12Source", "X12Destination"]

logger = logging.getLogger(__name__)

# Established clients get this long to finish an in-flight commit on stop()/reload before cancellation
# (mirrors MLLPSource/TcpSource; bounds shutdown).
_CLIENT_SHUTDOWN_GRACE = 5.0

# Seconds one reply gets to drain to the sender before the connection is dropped. Same value, and the
# same reasoning, as TcpSource's `_REPLY_DRAIN_GRACE` — see transports/tcp.py for why this is the
# shutdown grace rather than a new per-connection knob, and why reusing `receive_timeout` would
# reopen the hole through a supported setting.
_REPLY_DRAIN_GRACE = _CLIENT_SHUTDOWN_GRACE

# An interchange control number (ISA13, IEA02, TA101) is X12 data type N0, min/max 9/9.
_CONTROL_NUMBER_WIDTH = 9

# How many TA1 segments of one reply are searched for the one naming the interchange sent. Each lookup
# rescans the reply, so the cap keeps a reply packed with TA1s from stalling the event loop.
_MAX_TA1_SCANNED = 32
_ISA13_START, _ISA13_END = 90, 99  # ISA13's fixed span within the ISA


def _control_number(value: str | None) -> str | None:
    """``value`` as a nine-digit interchange control number, or ``None`` when it is not one.

    Leading/trailing spaces are dropped and a shorter all-digit value is zero-padded to nine, so a
    partner that writes ``1`` for ``000000001`` still correlates. Anything else (a letter, a sign, more
    than nine digits, a non-ASCII digit) is refused rather than coerced, because the result is compared
    for equality to decide whether a TA1 is the acknowledgement of the interchange just sent."""
    if value is None:
        return None
    stripped = value.strip(" ")
    if not (
        0 < len(stripped) <= _CONTROL_NUMBER_WIDTH and stripped.isascii() and stripped.isdigit()
    ):
        return None
    return stripped.zfill(_CONTROL_NUMBER_WIDTH)


def _sent_isa13(payload: str) -> str | None:
    """ISA13 of the interchange this destination sent, space-trimmed (``""`` when blank), or ``None``
    when the payload has no ISA whose layout reads. Read at its fixed offset, through the pure codec
    (:class:`X12Peek`) where the codec accepts the ISA.

    The codec also refuses an ISA whose delimiters clash, or whose element data holds the element
    separator or segment terminator (BACKLOG #5536). ISA13 still sits at its fixed offset in such an
    ISA, and a sender upstream may have put the delimiter there, so it is read at that offset here:
    falling back to ``None`` would switch correlation off, and a TA1 naming another interchange would
    then be acted on."""
    try:
        return X12Peek.parse(payload, max_bytes=None).control_number or ""
    except X12PeekError:
        pass  # logged below, once the fallback has read the header
    try:
        isa = find_isa_start(payload)
    except X12PeekError:
        return None
    header = payload[isa : isa + ISA_SEGMENT_LEN]
    # The layout reads only when the element separator sits at every position the ISA fixes.
    if len(header) < ISA_SEGMENT_LEN or any(
        header[o] != header[3] for o in ELEMENT_SEP_OFFSETS[1:]
    ):
        return None
    # The refusal's text is not logged: it names a delimiter, and the header is partner data.
    logger.warning(
        "X12 sent interchange has an ISA the codec refuses; ISA13 read at its fixed offset for "
        "TA1 correlation"
    )
    return header[_ISA13_START:_ISA13_END].strip()


def _names_sent_interchange(ta101: str | None, sent_isa13: str) -> bool:
    """Whether a TA1-01 names the interchange whose ISA13 is ``sent_isa13``. Compared as nine-digit
    control numbers when the sent ISA13 is one; when it is not (an authoring error upstream), only an
    exact echo matches, so a partner that names our malformed ISA13 back still correlates."""
    sent = _control_number(sent_isa13)
    if sent is not None:
        return _control_number(ta101) == sent
    echo = sent_isa13.strip(" ")
    return bool(echo) and ta101 is not None and ta101.strip(" ") == echo


def _loggable_control(value: str | None) -> str:
    """A partner-written control number fit for a log line or an error message: the normalized nine
    digits, or a shape description. Never the raw value (log injection)."""
    return _control_number(value) or "not a nine-digit control number"


def _loggable_sent(sent_isa13: str) -> str:
    """The engine's own ISA13 for a log line: the nine digits, or ``repr`` of the at most nine fixed-width
    characters it was read from (``repr`` escapes any control character)."""
    return _control_number(sent_isa13) or repr(sent_isa13)


# --- destination -------------------------------------------------------------


class X12Destination(DestinationConnector):
    """Send a complete X12 interchange to a raw-TCP receiver, **verbatim** (no synthetic framing — the
    interchange is its own frame). Opens a fresh connection per delivery. Any connect/IO/timeout raises
    :class:`DeliveryError`, so the pipeline retries.

    *Fire-and-forget* (default): with ``expect_reply`` it reads one returned interchange and treats it
    as confirmation — **not** parsed. *Synchronous request/response* (``capture_response``/``reingress_to``,
    ADR 0016): it blocks for the returned interchange on the same socket, classifies a **TA1** interchange
    acknowledgement (``_check_ta1``: TA1*A → accepted; TA1*R → permanent reject → dead-letter; TA1*E →
    accepted-with-warning, *not* retried) when its TA1-01 names the interchange sent, and
    **returns** the reply as a :class:`DeliveryResponse` for the delivery worker to capture (ADR 0013). A business response (271/277/278) returned *instead of* a TA1
    is itself the confirmation. ``ta1_required`` makes a no-reply a retry. At-least-once: a lost reply
    re-delivers, so the receiver must be idempotent."""

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # Refuse a missing/blank host rather than invent one, for the reason spelled out on
        # TcpDestination.__init__ (a defaulted peer would dial this machine and can land in the
        # engine's own listener). The str() this replaces was the worse half of the same defect: it
        # turned a None host into the literal hostname "None" instead of failing.
        host = s.get("host")
        if not isinstance(host, str) or not host:
            raise ValueError("X12 destination requires a 'host' setting (the downstream peer)")
        self.host: str = host
        self.port: int = port_setting(s["port"], transport="X12 destination")
        self.encoding: str = str(s.get("encoding", "utf-8"))
        self.timeout: float = float_setting(
            s.get("timeout_seconds", 30.0), knob="timeout_seconds", transport="X12 destination"
        )
        self.connect_timeout: float = float_setting(
            s.get("connect_timeout", 10.0), knob="connect_timeout", transport="X12 destination"
        )
        self.expect_reply: bool = bool(s.get("expect_reply", False))
        # ADR 0016: capture the returned interchange (the 271/TA1) as a reply; ta1_required makes a
        # no-reply a retry. capture_response is forced True by reingress_to at wiring time (ADR 0013).
        self.capture_response: bool = flag_from_settings(s, "capture_response")
        self.ta1_required: bool = bool(s.get("ta1_required", False))
        self.max_interchange_bytes: int | None = positive_cap(
            s.get("max_interchange_bytes", DEFAULT_MAX_INTERCHANGE_BYTES),
            int,
            knob="max_interchange_bytes",
            transport="X12 destination",
        )
        # ADR 0067 §9 (BACKLOG #97): persistent outbound connection — opt-in reuse of ONE lazily-
        # established TCP connection across deliveries (default False = connect-per-send, byte-identical).
        # Same knobs/semantics as MLLP (ADR 0067), over TLS when tls is on. Key absent → off; the
        # two freshness knobs follow the receive_timeout convention (None/0 in any spelling = disabled).
        self.persistent: bool = flag_from_settings(s, "persistent")
        self.idle_timeout_seconds: float | None = positive_cap(
            s.get("idle_timeout_seconds", 60.0),
            float,
            knob="idle_timeout_seconds",
            transport="X12 destination",
        )
        self.max_connection_age_seconds: float | None = positive_cap(
            s.get("max_connection_age_seconds"),
            float,
            knob="max_connection_age_seconds",
            transport="X12 destination",
        )
        # Cached connection + freshness stamps (monotonic clock); cached only after a fully-successful
        # transaction (including a TA1 — a complete request/response on a healthy transport).
        self._conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        self._last_used = 0.0
        self._established_at = 0.0
        # Fail-loud serial-send guard (no lock — a lock would mask the invariant violation).
        self._sending = False
        self._closed = False
        # The connect-per-send socket in flight, so aclose() can close it under the send as it closes
        # the persistent one (BACKLOG #5718). None between sends and on the persistent path.
        self._inflight: asyncio.StreamWriter | None = None
        #: Reconnects observed (stale-detect, post-error discard, desync guard) — log-only.
        self.reconnects: int = 0
        # BACKLOG #311: MLLP's client TLS, built once here so a bad cert/CA fails at build. With tls
        # off the hop is cleartext and the #200 (ADR 0092) guard refuses it off-loopback unless it is
        # attested or declares `cleartext_accepted` (ADR 0153: no data label relaxes this). With tls
        # on and verifying it owes the revocation guard instead (ADR 0173), as MLLP's does.
        self._ssl: ssl.SSLContext | None = _mllp_ssl_context(
            config.settings,
            server=False,
            trust_anchor_policy=config.trust_anchor_policy,
            name=config.name,
            destination_family="X12 destination",
        )
        self._hop_guard: InsecureHopGuard | None = (
            raw_cleartext_guard(
                config,
                host=self.host,
                port=self.port,
                transport="X12",
                description="cleartext X12-over-TCP egress",
            )
            if self._ssl is None
            else None
        )
        # A context that skips validity-period checks (tls_allow_expired) earns no CRL credit, so
        # the guard is told with expiry_relaxed, as MLLPDestination tells its own.
        self._revocation_guard: RevocationHopGuard | None = (
            RevocationHopGuard.capture(
                host=self.host,
                cell="X12 outbound",
                description="verified X12-over-TLS egress"
                + ("" if skips_validity_period(self._ssl) else " (no revocation check)"),
                attested=config.tls_revocation_attested,
                attested_reason=config.tls_revocation_attested_reason,
                connection=config.name,
                context=self._ssl,
                expiry_relaxed=skips_validity_period(self._ssl),
            )
            if self._ssl is not None and self._ssl.verify_mode is not ssl.CERT_NONE
            else None
        )
        if self._revocation_guard is not None:
            self._revocation_guard.enforce_construction()

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | None:  # metadata (#68): unused — no per-message header knob here
        # ADR 0067 §2.5 (via §9): the delivery worker is the lane's single serial sender — ASSERT it
        # rather than trust it; a concurrent send() on one instance would interleave two interchanges.
        if self._sending:
            raise RuntimeError(
                "X12Destination.send() called concurrently on one instance — the delivery worker "
                "must be the lane's single serial sender (per-lane FIFO invariant, ADR 0067)"
            )
        # A send that reaches a connector aclose() already closed (a reload swapped it out) retries on
        # the replacement. Checked before the hop guard, so a stale guard on a replaced connector never
        # stops a lane its replacement would deliver on (BACKLOG #5718).
        if self._closed:
            raise self._closed_error()
        self._sending = True
        try:
            # Zero-I/O byte-crossing backstop (#200) before the first byte (defense in depth against a
            # reload routing PHI around the construction gate). A refusal is a lane-stopping
            # configuration fault, never an internal error (BACKLOG #5718). None on a TLS hop.
            if self._hop_guard is not None:
                self._hop_guard.assert_delivery(connector="X12")
            if not self.persistent:
                return await self._send_once(payload)
            return await self._send_persistent(payload)
        finally:
            self._sending = False

    def _closed_error(self, *, written: bool = False) -> DeliveryError:
        return closed_connector_error("X12", self.host, self.port, written=written)

    async def _dial(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """One connection attempt — a charged :class:`DeliveryError` on failure. Exactly one dial per
        send in every mode (no internal connect-retry loop; ADR 0067 §9)."""
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(
                    self.host,
                    self.port,
                    ssl=self._ssl,
                    # SNI, and the hostname check when verifying, against the configured peer. A
                    # reconnect handshakes in full with the same context (ADR 0067 section 2.7).
                    server_hostname=self.host if self._ssl else None,
                ),
                self.connect_timeout,
            )
        except (TimeoutError, OSError) as exc:  # ssl.SSLError is an OSError
            # As TcpDestination._dial: a certificate fault names the handshake, and the type keeps a
            # textless timeout from reading blank.
            stage = "TLS handshake" if isinstance(exc, ssl.SSLError) else "connect"
            raise DeliveryError(
                f"X12 {stage} to {self.host}:{self.port} failed: {type(exc).__name__}: {exc}"
            ) from exc

    async def _refuse_on_tls13_verdict(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """As :meth:`TcpDestination._refuse_on_tls13_verdict`: raise when a TLS 1.3 peer refuses
        the client's side of the handshake after the write, where no reply would show it
        (BACKLOG #311)."""
        refusal = await tls13_peer_refusal(reader, writer, self.timeout)
        if refusal is not None:
            raise DeliveryError(
                f"X12 TLS handshake to {self.host}:{self.port} refused by the peer after the "
                f"write; the peer took nothing: {type(refusal).__name__}: {refusal}"
            ) from refusal

    async def _send_once(self, payload: str) -> DeliveryResponse | None:
        """Connect-per-send (``persistent=false``) — the pre-#97 wire behavior, with the close now
        bounded (#55) and the fail-loud serial-``send()`` assert in :meth:`send`. Reads the returned
        interchange when capturing it, when a TA1 is contractually required, or for the legacy
        ``expect_reply`` confirmation; fire-and-forget (none set) writes the same bytes. Since BACKLOG
        #5718 a reload's ``aclose()`` closes this socket too: a send it cuts after the write fails
        as a retryable, indeterminate delivery, and the retry on the replacement may deliver the
        interchange twice, as on the persistent path."""
        need_reply = self.expect_reply or self.capture_response or self.ta1_required
        reader, writer = await self._dial()
        if self._closed:
            # aclose() ran during the dial, so it could not see this socket (BACKLOG #5718).
            await self._close_bounded(writer)
            raise self._closed_error()
        self._inflight = writer
        try:
            # verbatim — the interchange is the frame. encode_wire_body, not a bare .encode(): a
            # UnicodeEncodeError is a ValueError, so the `except (TimeoutError, OSError)` below would
            # miss it and the escaping exception names the offending character of the interchange.
            writer.write(encode_wire_body(payload, self.encoding, transport="X12"))
            await asyncio.wait_for(writer.drain(), self.timeout)
            if need_reply:
                interchange = await asyncio.wait_for(self._read_reply(reader), self.timeout)
                # _check_ta1 returns the captured reply, raises on a TA1 reject/error, and returns None
                # for a non-capturing accept (a ta1_required-only outbound still fails fast on a reject).
                if self.capture_response or self.ta1_required:
                    response = self._check_ta1(interchange, payload=payload)
                    if self.capture_response:
                        return response
            else:
                await self._refuse_on_tls13_verdict(reader, writer)
        except TimeoutError as exc:
            if self._closed:
                raise self._closed_error(written=True) from exc
            raise DeliveryError("X12 timed out") from exc
        except OSError as exc:
            if self._closed:
                raise self._closed_error(written=True) from exc
            raise DeliveryError(f"X12 I/O error: {exc}") from exc
        finally:
            self._inflight = None
            await self._close_bounded(writer)
        return None

    async def _send_persistent(self, payload: str) -> DeliveryResponse | None:
        """One delivery over the cached connection (ADR 0067 §9): reuse-time liveness →
        reconnect-before-first-byte (uncharged) → write/drain → (need_reply) read + classify → re-cache
        on a fully-successful transaction unless the peer left extra bytes (desync guard). A TA1 (or a
        business 271/277/278) reply is a **complete transaction on a healthy transport**, so the
        connection stays cached and a TA1*R :class:`NegativeAckError` does NOT discard it (mirrors
        MLLP's NAK-keeps-connection, AC-10)."""
        need_reply = self.expect_reply or self.capture_response or self.ta1_required
        conn = self._conn
        if conn is not None:
            reason = self._stale_reason(*conn)
            if reason is not None:
                self._conn = None
                self.reconnects += 1
                logger.info(
                    "X12 %s:%d persistent connection not reused (%s); reconnecting",
                    self.host,
                    self.port,
                    reason,
                )
                await self._close_bounded(conn[1])
                conn = None
        fresh = conn is None
        if conn is None:
            # aclose() may run during the stale socket's close above or during the dial below, and it
            # cannot see a socket that is not cached yet. Without these checks the send would cache
            # the new socket and deliver on the replaced connector (BACKLOG #5718).
            if self._closed:
                raise self._closed_error()
            conn = await self._dial()
            if self._closed:
                await self._close_bounded(conn[1])
                raise self._closed_error()
            self._established_at = time.monotonic()
        reader, writer = conn
        # Keep the in-flight connection visible so a concurrent aclose() (the reload race) closes it
        # under us — this send then fails loud and is retried.
        self._conn = conn
        interchange: bytes | None = None
        leftover = False
        try:
            try:
                writer.write(encode_wire_body(payload, self.encoding, transport="X12"))
                await asyncio.wait_for(writer.drain(), self.timeout)
            except (TimeoutError, OSError) as exc:
                raise DeliveryError(
                    "X12 send failed in the drain phase (payload written — delivery "
                    f"indeterminate): {exc}"
                ) from exc
            if fresh and not need_reply:
                # A reused connection's handshake was judged on its first send.
                await self._refuse_on_tls13_verdict(reader, writer)
            if need_reply:
                try:
                    interchange, leftover = await asyncio.wait_for(
                        self._read_reply_reuse(reader), self.timeout
                    )
                except TimeoutError as exc:
                    raise DeliveryError(
                        "X12 timed out reading the reply (delivery indeterminate)"
                    ) from exc
                except OSError as exc:
                    raise DeliveryError(
                        f"X12 I/O error reading the reply (delivery indeterminate): {exc}"
                    ) from exc
        except DeliveryError:
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "X12 %s:%d persistent connection discarded after delivery failure",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)
            raise
        except BaseException:
            self._conn = None
            self.reconnects += 1
            writer.close()
            raise
        # Reuse decision BEFORE _check_ta1 so a TA1*R NegativeAckError (a complete transaction on a
        # healthy transport) cannot discard a good connection (mirrors MLLP's _send_persistent).
        if leftover:
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "X12 %s:%d peer sent extra bytes after its interchange; closing instead of reusing "
                "(desync guard)",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)
        elif self._closed:
            self._conn = None
            await self._close_bounded(writer)
        else:
            self._last_used = time.monotonic()
        if need_reply and interchange is not None and (self.capture_response or self.ta1_required):
            response: DeliveryResponse | None = None
            try:
                response = self._check_ta1(interchange, payload=payload)
            except NegativeAckError:
                raise  # a complete transaction on a healthy transport — connection fate decided above
            except DeliveryError:
                # An unparseable interchange (non-capturing), or a TA1 acknowledging some OTHER
                # interchange, means the transaction was NOT fully successful — discard the cached
                # connection rather than trust a peer talking garbage or a stream that may be out of
                # step (a stale TA1 left on the socket would otherwise answer the next send too).
                await self._discard_after_bad_reply(conn, writer)
                raise
            if response is not None and response.outcome == "unparseable":
                # capture turned the unparseable reply into a captured outcome — same wire garbage.
                await self._discard_after_bad_reply(conn, writer)
            if self.capture_response:
                return response
        return None

    async def _discard_after_bad_reply(
        self,
        conn: tuple[asyncio.StreamReader, asyncio.StreamWriter],
        writer: asyncio.StreamWriter,
    ) -> None:
        """Discard the cached connection after a reply that cannot be trusted as this send's: a
        read-but-unparseable interchange (both the raising non-capturing path and the captured
        ``outcome='unparseable'`` path), or a TA1 naming another interchange. Mirrors MLLP's
        ``_discard_unparseable``; fixed reason in the log (a parse error can embed a reply fragment)."""
        if self._conn is conn:
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "X12 %s:%d persistent connection discarded after delivery failure: unusable reply",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)

    async def test_connection(self) -> None:
        # Reachability only: open + close a connection (no interchange sent) so a test never delivers.
        # Over the delivery's own TLS context, so a tls=true hop is tested as it delivers (#1178).
        await probe_tcp_reachable(
            self.host,
            self.port,
            self.connect_timeout,
            "X12",
            ssl_context=self._ssl,
            await_tls13_verdict=True,
        )

    async def _read_reply(self, reader: asyncio.StreamReader) -> bytes:
        """Read one returned interchange. A peer-close / frame-size breach is a **read failure** — the
        partner's disposition is UNKNOWN — so it raises :class:`DeliveryError` and **retries** (it is
        never a captured ``no_reply``), mirroring MLLP ``_read_ack`` (ADR 0013/0016 read/parse split)."""
        decoder = X12FrameReader(max_interchange_bytes=self.max_interchange_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                if self._closed:
                    # aclose() closed the socket under the read, which then reads as the PEER
                    # closing, so name the engine's own close and spare the partner the blame. The
                    # read follows a completed write, so delivery is indeterminate. Decided here,
                    # at the end of stream, so a fault in a reply the partner sent, such as one
                    # over the size cap, keeps its own error even when the failing read drained
                    # the stream to the close's end (BACKLOG #5718). A partner close that a reload
                    # races can still read as the engine's; both retry.
                    raise self._closed_error(written=True)
                raise DeliveryError("X12 peer closed before returning an interchange")
            try:
                for interchange in decoder.feed(chunk):
                    return interchange
            except X12FrameError as exc:
                raise DeliveryError(f"reply exceeded max interchange size: {exc}") from exc

    def _check_ta1(self, interchange: bytes, *, payload: str) -> DeliveryResponse | None:
        """Classify a fully-read returned interchange (ADR 0016 Q2), modelled on MLLP ``_check_ack``.

        Only a **TA1** (interchange acknowledgement) is a transport-level retry gate; a 999/997 functional
        ack or a 271/277/278 application response is **content** that rides re-ingress. Uses only the
        existing ``parsing/x12`` codec (separators discovered from the ISA, never hardcoded — CLAUDE.md §8),
        except that the sent payload's ISA13 is read at its fixed offset when the codec refuses that
        ISA (:func:`_sent_isa13`); the socket read and retry decision stay in the transport, so
        ``parsing/x12`` gains nothing.

        ``payload`` is the interchange just written; a TA1 is acted on only when it names that
        interchange. The matching rule is stated in the X12 section of ``docs/CONNECTIONS.md``. A TA1
        naming another interchange raises a retryable :class:`DeliveryError` in both modes rather than
        a captured outcome, because the disposition of the interchange just sent is unknown: that is
        the read-failure arm of the ADR 0013/0016 read/parse split, not the captured ``unparseable``
        arm, which is a reply known to answer this send."""
        text = interchange.decode(self.encoding, errors="replace")
        unparseable: str | None = None
        try:
            msg = X12Message.parse(interchange)
        except X12PeekError as exc:
            # Scrubbed, because a bad reply can embed a fragment (#120), and acted on below, outside
            # this handler, so a raise chains no parse error as cause or context (BACKLOG #5365).
            unparseable = f"unparseable X12 reply: {safe_exc(exc)}"
        if unparseable is not None:
            # A reply interchange WAS received but won't parse. Capturing → outcome='unparseable' (a reply
            # arrived; we just can't read it — NOT "no reply"). Non-capturing → a retryable DeliveryError.
            if self.capture_response:
                return DeliveryResponse(body=text, outcome="unparseable", detail=unparseable)
            raise DeliveryError(unparseable)
        functional = [sid for sid in msg.segment_ids() if sid != "ISA"]
        if functional and functional[0] == "TA1":
            sent_isa13 = _sent_isa13(payload)
            occurrence = 1
            if sent_isa13 is None:
                logger.warning(
                    "X12 %s:%d sent interchange has no readable ISA; TA1 correlation skipped",
                    self.host,
                    self.port,
                )
            else:
                scanned = min(msg.count_segments("TA1"), _MAX_TA1_SCANNED)
                match = next(
                    (
                        n
                        for n in range(1, scanned + 1)
                        if _names_sent_interchange(msg.get("TA1-01", occurrence=n), sent_isa13)
                    ),
                    None,
                )
                if match is None:
                    received = _loggable_control(msg.get("TA1-01"))
                    sent = _loggable_sent(sent_isa13)
                    # Control numbers only, never the reply (CLAUDE.md §9); TA1-01 is partner data.
                    logger.warning(
                        "X12 %s:%d returned no TA1 naming the interchange sent (first TA1-01=%s, "
                        "sent ISA-13=%s); not acted on, delivery retried",
                        self.host,
                        self.port,
                        received,
                        sent,
                    )
                    raise DeliveryError(
                        f"X12 TA1 does not name the interchange sent (first TA1-01={received}, "
                        f"sent ISA-13={sent}); delivery indeterminate"
                    )
                occurrence = match
            # Stripped as well as upper-cased: the element is the partner's text, and a padded "R " or
            # "E " must reach its own arm rather than fall through to the accepted default below.
            ta104 = (msg.get("TA1-04", occurrence=occurrence) or "").strip().upper()
            # The acknowledged interchange's control number — not PHI. Once matched it is our own ISA13.
            control = (
                _loggable_sent(sent_isa13)
                if sent_isa13 is not None
                else _loggable_control(msg.get("TA1-01"))
            )
            if ta104 == "R":
                # Interchange rejected: the partner will never accept it → permanent dead-letter (AR).
                raise NegativeAckError(
                    f"X12 TA1 interchange rejected (TA1-04=R, TA1-01={control})",
                    code="AR",
                    permanent=True,
                )
            if ta104 == "E":
                # Resolved (ADR 0016): accepted-with-warning — the interchange WAS accepted, so do NOT
                # retry (re-sending an accepted interchange is unsafe for a state-changing 278N). Logged
                # for operators (code + control id only, never the body); a structured AlertSink for
                # delivered-with-warning is a follow-up.
                logger.warning(
                    "X12 TA1 accepted-with-errors (TA1-04=E, TA1-01=%s) — delivered, not retried",
                    control,
                )
                if self.capture_response:
                    return DeliveryResponse(
                        body=text, outcome="accepted", detail="TA1*E accepted-with-errors"
                    )
                return None
            # Every value that reaches here is accepted: A, an empty TA1-04, and any other value. An
            # empty or out-of-set code stays accepted rather than retried: the partner answered this
            # interchange, and a retry would re-send one it may have accepted, which ADR 0016 rules
            # unsafe for a state-changing 278N. TA1-04 is a closed code set (A, E, R), but the element
            # is the partner's text, so the warning and the captured detail are fixed phrases that
            # carry none of it: the store's scrub does not catch every identifier (BACKLOG #2984).
            if ta104 == "A":
                detail = "TA1*A"
            elif not ta104:
                detail = "TA1 with no TA1-04 code"
            else:
                detail = "TA1 with a TA1-04 outside A, E and R"
            if ta104 != "A":
                logger.warning(
                    "X12 %s:%d returned a %s (TA1-01=%s); recorded as delivered, not retried",
                    self.host,
                    self.port,
                    detail,
                    control,
                )
            if self.capture_response:
                return DeliveryResponse(body=text, outcome="accepted", detail=detail)
            return None
        # No TA1: a business response (271/277/278) returned instead — it IS the confirmation.
        if self.capture_response:
            return DeliveryResponse(body=text, outcome="accepted", detail="business response")
        return None

    async def _read_reply_reuse(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """Read one returned interchange plus a ``leftover`` flag — ``True`` when the peer packed a
        second interchange (or an opened partial one) past the reply (a desync that would corrupt the
        next transaction, so the caller closes instead of reusing). ADR 0067 §9 / §2.2."""
        decoder = X12FrameReader(max_interchange_bytes=self.max_interchange_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                raise DeliveryError("X12 peer closed before returning an interchange")
            try:
                interchanges = list(decoder.feed(chunk))
            except X12FrameError as exc:
                raise DeliveryError(f"reply exceeded max interchange size: {exc}") from exc
            if interchanges:
                # A non-empty decoder buffer after the first interchange = bytes of a further one.
                return interchanges[0], len(interchanges) > 1 or bool(decoder._buf)

    def _stale_reason(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> str | None:
        """Why the cached connection must not be reused, or ``None`` when it looks live — cheap, no I/O
        round-trip (ADR 0067 §2.3; the same checks as MLLP's, which hold over TLS too)."""
        if writer.is_closing():
            return "socket is closing/closed"
        if getattr(reader, "_buffer", b""):
            return "unsolicited bytes received while idle"
        if reader.at_eof():
            return "peer closed while idle (EOF)"
        now = time.monotonic()
        if self.idle_timeout_seconds is not None:
            idle = now - self._last_used
            if idle > self.idle_timeout_seconds:
                return f"idle {idle:.1f}s > idle_timeout_seconds={self.idle_timeout_seconds:g}"
        if self.max_connection_age_seconds is not None:
            age = now - self._established_at
            if age > self.max_connection_age_seconds:
                return f"age {age:.1f}s > max_connection_age_seconds={self.max_connection_age_seconds:g}"
        return None

    @staticmethod
    async def _close_bounded(writer: asyncio.StreamWriter) -> None:
        """Bounded close (#55): an unbounded Proactor ``wait_closed()`` can wedge the delivery worker
        forever on a pending overlapped op. Abandoning after the grace is safe (the socket is closed)."""
        writer.close()
        try:  # noqa: SIM105
            await asyncio.wait_for(writer.wait_closed(), _CLIENT_SHUTDOWN_GRACE)
        except (TimeoutError, OSError):
            pass

    async def aclose(self) -> None:
        """Close the cached persistent connection and any connect-per-send socket in flight (engine
        stop / reload swap — the runner calls this for every replaced/removed connector). Idempotent;
        bounded; safe concurrently with an in-flight send: closing the socket under it makes that send
        fail loud, charged and then retried, on either path since BACKLOG #5718."""
        self._closed = True
        conn = self._conn
        self._conn = None
        if conn is not None:
            await self._close_bounded(conn[1])
        inflight = self._inflight
        if inflight is not None:
            await self._close_bounded(inflight)


# --- source ------------------------------------------------------------------


class X12Source(SourceConnector):
    """Listen for inbound raw-TCP connections, reassemble each ``ISA…IEA`` interchange, and hand its
    **raw bytes** to the pipeline handler. No HL7/X12 ACK: if that *pipeline* handler
    (:data:`~messagefoundry.transports.base.InboundHandler`) returns a non-``None`` reply it is written
    back on the same connection, encoded by :func:`~messagefoundry.transports.framing.encode_reply_reporting`
    (BACKLOG #5958); the engine's returns ``None`` for every non-HL7 content type,
    so an X12 intake is fire-and-forget in practice. A config **Handler**'s return never reaches here —
    see this module's docstring."""

    def __init__(self, config: Source) -> None:
        s = config.settings
        refuse_listener_tls(s, transport="X12")  # BACKLOG #311: only the destination takes TLS
        # The bind interface is injected from [inbound].bind_host (authors never set a host on an
        # inbound); fall back to loopback for a missing/None value — never bind all interfaces by
        # accident, since raw TCP has no transport auth. See docs/CONNECTIONS.md.
        self.host: str = str(s.get("host") or "127.0.0.1")
        self.port: int = port_setting(s["port"], transport="X12 source")
        self.encoding: str = declared_encoding(s.get("encoding"))
        # Read only to tell whether a handler fault owes the sender a reply (BACKLOG #5022): the
        # runner, not this listener, builds the reply.
        self.ack_mode = config.ack_mode
        # Caps below: key absent → secure default; None/0 in any spelling (including the string "0"
        # an uncast env() yields) → disabled; a negative or NaN → refused at build (BACKLOG #1872).
        self.max_connections: int | None = positive_cap(
            s.get("max_connections", DEFAULT_MAX_CONNECTIONS),
            int,
            knob="max_connections",
            transport="X12 source",
        )
        self.receive_timeout: float | None = positive_cap(
            s.get("receive_timeout", DEFAULT_RECEIVE_TIMEOUT),
            float,
            knob="receive_timeout",
            transport="X12 source",
        )
        self.max_interchange_bytes: int | None = positive_cap(
            s.get("max_interchange_bytes", DEFAULT_MAX_INTERCHANGE_BYTES),
            int,
            knob="max_interchange_bytes",
            transport="X12 source",
        )
        # vault BACKLOG #2606: the MLLP listener's per-host cap and frame deadline, at its defaults.
        # The frame here is the interchange, ISA to IEA. See transports/admission.py.
        self.max_connections_per_host: int | None = positive_cap(
            s.get("max_connections_per_host", DEFAULT_MAX_CONNECTIONS_PER_HOST),
            int,
            knob="max_connections_per_host",
            transport="X12 source",
        )
        self.max_frame_seconds: float | None = positive_cap(
            s.get("max_frame_seconds", DEFAULT_MAX_FRAME_SECONDS),
            float,
            knob="max_frame_seconds",
            transport="X12 source",
        )
        # Message-rate pacing (BACKLOG #1114), read through the shared helper so this connector
        # cannot drift from MLLP on what "unset" means. Absent -> OFF, unlike the caps above. One
        # token per INTERCHANGE, which is what this connector's frame is. The port changed
        # REACHABILITY, never the default -- a stock X12 inbound still has no rate bound.
        self.max_messages_per_second, self.message_burst = _pacing_settings(
            s, transport="X12 source"
        )
        # Names this connection in a pacing report (BACKLOG #290) and in the reply-encoding warnings
        # (BACKLOG #5958).
        self._pacing_name = config.name or ""
        self._reply_replacements = ReplyReplacements()  # BACKLOG #5799
        # Per-connection peer-IP allowlist (Tier 4 operability): refuse a non-listed peer at accept.
        # Absent/empty = no restriction. Mirrors TcpSource/MLLPSource.
        sa = s.get("source_ip_allowlist")
        self.source_ip_allowlist: list[str] | None = [str(x) for x in sa] if sa else None
        self._server: asyncio.Server | None = None
        self._handler: InboundHandler | None = None
        self._admission = ListenerAdmission(
            transport="X12",
            max_connections=self.max_connections,
            max_connections_per_host=self.max_connections_per_host,
            source_ip_allowlist=self.source_ip_allowlist,
            name=config.name or "",
        )
        # Live client writers + handler tasks so stop()/reload can actively close connections (H-2).
        self._clients: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task[None]] = set()

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        # leader_gate is ignored: a listen source runs on every node (each binds its own endpoint), so
        # there is no shared-resource double-read to gate. Accepted only so the runner's call is uniform.
        self._handler = handler
        self._admission.stopping = False  # a restart of this same instance serves again
        guard_accepts()  # see messagefoundry.proactor_accept
        self._server = await asyncio.start_server(self._on_client, self.host, self.port)

    @property
    def sockport(self) -> int:
        """The actual bound port (useful when configured with port 0 in tests)."""
        assert self._server is not None
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def stop(self) -> None:
        # A connection reaching _on_client from here is refused unread.
        self._admission.stopping = True
        if self._server is not None:
            self._server.close()
        # Close established clients BEFORE awaiting the server (server.wait_closed() hangs on
        # py3.12.1+ waiting for in-flight handlers). A message mid-handler still finishes its commit
        # (the body is durably stored before any reply, so at-least-once holds). Mirrors TcpSource.
        try:
            for writer in list(self._clients):
                writer.close()
            pending = [task for task in self._client_tasks if not task.done()]
            if pending:
                _done, still_running = await asyncio.wait(pending, timeout=_CLIENT_SHUTDOWN_GRACE)
                for task in still_running:
                    task.cancel()
                if still_running:
                    await asyncio.gather(*still_running, return_exceptions=True)
            self._clients.clear()
            self._client_tasks.clear()
        finally:
            # Even when this stop() is cancelled: a task cancelled past its grace never released.
            self._admission.reset()
        # Bound wait_closed() so a Windows ProactorEventLoop overlapped-op wedge can't hang teardown on
        # the suite's shared session loop (#55, mirrors MLLPSource/TcpSource.stop()). The listener is
        # closed and every client task is resolved, so a wait_closed() past the grace is an OS wedge,
        # not in-flight work — abandoning it is safe (the socket is closed).
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except TimeoutError:
                logger.warning("X12 server.wait_closed() exceeded shutdown grace; abandoning")
            self._server = None

    async def _emit_event(
        self, kind: str, *, peer_host: str | None = None, reason: str | None = None
    ) -> None:
        """Fire one connection event (Corepoint-style log, #46) to the injected sink, fail-soft — a
        capture/store hiccup must never raise into the per-client loop. No-op when the sink is unset."""
        sink = self.on_connection_event
        if sink is None:
            return
        try:
            await sink(kind, peer_host, reason)
        except Exception as exc:
            logger.warning("X12 connection-event emit failed: %s", safe_exc(exc))

    async def _drain_reply(self, writer: asyncio.StreamWriter) -> None:
        """Flush one already-written reply to the sender under :data:`_REPLY_DRAIN_GRACE`.

        Re-raises rather than handling the timeout, for the reason spelled out on
        :meth:`TcpSource._drain_reply`. The delta here is the logging: the outer arm's redacted
        ``peer_reset`` says a peer went away but not which bound fired, and only here is the peer
        still in hand to name.
        """
        try:
            await asyncio.wait_for(writer.drain(), _REPLY_DRAIN_GRACE)
        except TimeoutError:
            logger.warning(
                "X12 reply to %s not drained within %.1fs; dropping the connection",
                writer.get_extra_info("peername"),
                _REPLY_DRAIN_GRACE,
            )
            raise

    def _report_unhandled(
        self,
        frames: Iterator[bytes],
        decoder: X12FrameReader | None,
        peer: object,
        *,
        listener_cut: bool,
    ) -> None:
        """Count, and log, the complete interchanges of the last read that a close leaves unhandled
        (BACKLOG #5971).

        A sender may pipeline several interchanges into one read. When the connection closes part
        way through them (at least a handler fault, a reply that will not encode, an unexpected
        error, a stop or a reset), the rest were taken off the socket but never handed to the
        pipeline, so nothing records them. Draining the
        decoder's generator only reassembles bytes already in memory; it does no I/O and hands
        nothing on. The count is the record: no frame content is logged. A sender waiting for a
        reply resends on the close; one that waits for none never does (``hold_and_retry``), so for
        it the loss of a complete interchange, an over-cap one included, is final and is logged at
        ERROR. A remainder that is only a partial interchange is logged at WARNING where the
        listener cut it off (``listener_cut``: a stop, inside its grace or past it, or a fault on
        the listener's side), and at DEBUG otherwise: EOF, an idle or frame-deadline close, a
        reset, or a reply the peer did not drain in time, which arrives as a reset. There nothing
        complete was lost, so line noise or connection churn cannot flood the log.
        """
        left = 0
        over_cap = False
        try:
            for _ in frames:
                left += 1
        except X12FrameError:
            # The decoder discards its whole buffer at an over-cap interchange, so anything behind
            # it in the read is gone uncounted.
            over_cap = True
        except Exception as exc:  # noqa: BLE001 -- this runs in a finally, maybe on a cancel
            # Nothing raised here may replace the exception the close is already handling.
            logger.warning(
                "X12 count of unhandled interchanges from %s cut short: %s", peer, safe_exc(exc)
            )
        # An interchange still arriving is lost with the connection too, and is named, not counted.
        partial = not over_cap and decoder is not None and decoder.in_frame
        if not left and not over_cap and not partial:
            return
        resends = owes_hl7_reply(self.ack_mode, self.content_type)
        # ERROR only for complete interchanges a non-resending sender has lost. A partial-only
        # remainder on a close the peer made (EOF, idle, frame deadline, reset) or from line noise
        # such as a stray "ISA" lost nothing complete, and a line per close at WARNING could be
        # flooded by connection churn, so it stays at DEBUG.
        if left or over_cap:
            level = logging.WARNING if resends else logging.ERROR
        elif listener_cut:
            level = logging.WARNING
        else:
            level = logging.DEBUG
        logger.log(
            level,
            "X12 connection from %s closed with %d complete interchange(s) from its last read not "
            "handed to the pipeline%s; none of it is recorded, %s",
            peer,
            left,
            ", then an over-cap interchange that discarded the rest of the read"
            if over_cap
            else (", and a partial interchange still arriving" if partial else ""),
            "but nothing complete was lost"
            if level == logging.DEBUG
            else "and the sender resends what it sent unanswered"
            if resends
            else "and this inbound's sender does not resend, so they are lost",
        )

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert self._handler is not None
        task = asyncio.current_task()
        self._clients.add(writer)
        if task is not None:
            self._client_tasks.add(task)
        peer_host = _peer_host(writer)
        established = False  # paired with a single `closed` event on a clean/idle end
        failed = False  # an error close is covered by its specific failure kind — don't double-emit
        close_reason = "eof"
        try:
            # vault BACKLOG #2606: stop, allowlist, global cap and per-host cap, decided in one place
            # for every socket listener (transports/admission.py). Refused unread: nothing taken.
            refusal = self._admission.check(writer, peer_host)
            if refusal is not None:
                if refusal.kind is not None:
                    await self._emit_event(refusal.kind, peer_host=peer_host, reason=refusal.reason)
                return  # closed in the outer finally
            epoch = self._admission.admit(peer_host)
            # The interchanges of the read in hand; whatever a close leaves in it is counted below.
            frames: Iterator[bytes] = iter(())
            decoder: X12FrameReader | None = None
            cancelled = reset = False  # who ended the connection, for the remainder's log level
            try:
                # Inside the try whose finally releases the slot, so a cancellation delivered at
                # this await cannot leak a per-host count.
                established = True
                await self._emit_event("established", peer_host=peer_host)
                decoder = X12FrameReader(max_interchange_bytes=self.max_interchange_bytes)
                peer = writer.get_extra_info("peername")  # fixed for the connection
                pacer = _MessagePacer.for_rate(
                    self.max_messages_per_second, self.message_burst, name=self._pacing_name
                )
                clock = FrameClock(
                    transport="X12",
                    max_frame_seconds=self.max_frame_seconds,
                    receive_timeout=self.receive_timeout,
                )
                while True:
                    # ASVS 2.4.1 / 15.2.2 — the wait is BEFORE the read, never around the handler.
                    # The engine's own waits (pacing, an intake pause) do not spend the frame budget.
                    withheld_from = time.monotonic()
                    if pacer is not None:
                        await pacer.pace()
                    # BACKLOG #290 slice 2: the engine-wide intake pause, BEFORE the read. Every
                    # interchange already read was handled above, so nothing waits here un-committed.
                    # A peer that closed with nothing left unread also ends the wait.
                    if not await wait_for_intake(
                        self.intake_gate, stopped=lambda: writer.is_closing() or reader.at_eof()
                    ):
                        break  # stopping or closed while paused: close as on EOF, nothing was read
                    clock.withhold(withheld_from)
                    chunk, bound = await clock.read(reader, writer)
                    if bound is not None:
                        close_reason = bound  # past the idle bound or the frame deadline
                        break
                    if not chunk:
                        break
                    try:
                        decoded = 0
                        frames = decoder.feed(chunk)
                        for interchange in frames:
                            decoded += 1
                            fault: str | None = None
                            try:
                                reply = await self._handler(interchange)
                            except Exception as exc:  # noqa: BLE001 -- see recover_handler_fault
                                # BACKLOG #5022: the reader framed this interchange cleanly, so this
                                # is a handler fault, not a framing fault. Only the scrubbed text
                                # leaves this clause; recover_handler_fault says why.
                                fault = safe_exc(exc)
                            if fault is not None:
                                # Set until recovered, so a cancel inside it is no clean close.
                                failed = True
                                try:
                                    reply = await recover_handler_fault(
                                        self._handler,
                                        interchange,
                                        fault,
                                        owes_reply=owes_hl7_reply(self.ack_mode, self.content_type),
                                        transport="X12",
                                        peer=peer,
                                        log=logger,
                                        stopped=lambda: self._admission.stopping,
                                        report=lambda reason: self._emit_event(
                                            "handler_error", peer_host=peer_host, reason=reason
                                        ),
                                        record_loss=self.record_lost_frame,
                                    )
                                except HandlerFaultUnrecovered:
                                    break  # handler_error is recorded; close
                                failed = False
                            if reply is not None:
                                # BACKLOG #5958: encoded as the MLLP and TCP listeners encode theirs,
                                # since this write follows the commit.
                                # BACKLOG #5971: the reply is the engine's, so a charset that cannot
                                # hold it is the engine's fault. The shared policy replaces what it
                                # can (BACKLOG #5799); what it still refuses is `handler_error`,
                                # never `framing_error`. The interchange is already recorded. The
                                # event is sent outside the except clause, so nothing chains the
                                # encode error, whose `object` is the whole reply.
                                reply_fault: str | None = None
                                wire, replaced = b"", False
                                try:
                                    wire, replaced = encode_reply_reporting(
                                        reply, self.encoding, connection=self._pacing_name
                                    )
                                except (LookupError, UnicodeError) as exc:
                                    reply_fault = safe_exc(exc)
                                if reply_fault is not None:
                                    # A sender owed a reply waits on it, so close and let it
                                    # resend. One owed none waits on nothing: closing would only
                                    # drop the interchanges behind this one, so skip the reply and
                                    # carry on. The shipped runner returns no reply where none is
                                    # owed, so only a pipeline handler that replies anyway gets here.
                                    owed = owes_hl7_reply(self.ack_mode, self.content_type)
                                    logger.error(
                                        "X12 reply to %s could not be encoded: %s; the interchange "
                                        "is recorded, %s",
                                        peer,
                                        reply_fault,
                                        "closing the connection"
                                        if owed
                                        else "no reply is owed, so none is sent",
                                    )
                                    failed = owed
                                    await self._emit_event(
                                        "handler_error", peer_host=peer_host, reason=reply_fault
                                    )
                                    if owed:
                                        break
                                    continue
                                writer.write(wire)  # unframed: the interchange is the frame
                                if replaced and (note := self._reply_replacements.note()):
                                    # BACKLOG #5799, throttled as the MLLP listener throttles it.
                                    await self._emit_event(
                                        "reply_replaced", peer_host=peer_host, reason=note
                                    )
                                await self._drain_reply(writer)
                        if failed:
                            break
                        # Charge AFTER the interchanges in this chunk are fully handled.
                        if pacer is not None:
                            pacer.settle(decoded)
                    except X12FrameError as exc:
                        logger.warning(
                            "X12 interchange from %s over cap; closing connection: %s", peer, exc
                        )
                        failed = True
                        # TcpSource's kind name, reused deliberately: an X12 interchange IS this
                        # listener's frame, and a second name for one condition would split the
                        # documented vocabulary, the console filter and the operator's query.
                        await self._emit_event(
                            "frame_oversize", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break  # drop the connection rather than buffer without bound
                    except OSError:
                        raise  # peer reset / write failure → handled by the outer OSError catch (quiet)
                    except Exception as exc:
                        # Last-resort (ASVS 16.5.4): an unexpected codec error must not let the
                        # per-connection task die silently or leak detail. Log redacted; drop the
                        # conn. A handler fault and a reply that will not encode are caught above
                        # and are `handler_error`.
                        logger.error(
                            "X12 connection from %s failed unexpectedly: %s", peer, safe_exc(exc)
                        )
                        failed = True
                        await self._emit_event(
                            "framing_error", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break
                    # Reached on the success path alone: every arm above breaks or raises.
                    # A newline after the IEA segment terminator that arrives in a read of its own
                    # ends that interchange and starts no clock (vault BACKLOG #2938).
                    clock.after_read(
                        in_frame=decoder.in_frame,
                        decoded=decoded,
                        trailer_only=decoder.trailer_only,
                    )
            except OSError as exc:
                failed = reset = True  # peer reset; nothing to do but drop the connection
                await self._emit_event("peer_reset", peer_host=peer_host, reason=safe_exc(exc))
            except asyncio.CancelledError:
                cancelled = True  # a stop past its grace
                raise
            finally:
                try:
                    self._report_unhandled(
                        frames,
                        decoder,
                        writer.get_extra_info("peername"),
                        # A stop inside its grace closes the writer, so the read sees EOF and
                        # neither `cancelled` nor `failed` is set; `stopping` names that cut.
                        listener_cut=cancelled
                        or self._admission.stopping
                        or (failed and not reset),
                    )
                finally:
                    self._admission.release(peer_host, epoch)
        finally:
            self._clients.discard(writer)
            if task is not None:
                self._client_tasks.discard(task)
            writer.close()
            try:  # noqa: SIM105
                # Bound the close (see stop()): an unbounded Proactor writer.wait_closed() would never
                # let the per-client task finish, so stop()'s grace never sees it done (#55).
                await asyncio.wait_for(writer.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except (TimeoutError, OSError):
                pass
            if established and not failed:
                await self._emit_event("closed", peer_host=peer_host, reason=close_reason)


register_destination(ConnectorType.X12, X12Destination)
register_source(ConnectorType.X12, X12Source)
