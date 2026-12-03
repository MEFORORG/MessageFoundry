# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Raw-TCP transport with **configurable delimiter framing** — source + destination.

Built to relay **X12 (and other non-HL7) feeds over custom-framed TCP** opaquely: the payload
is carried as bytes and never parsed (no ISA/GS/ST inspection, no 997/TA1 acks — those are a
documented follow-up). A delivery still refuses, at least, a payload holding its codec's frame
bytes (ADR 0205) and an ``MSH``-led payload holding a second ``MSH`` (ADR 0209). Whether a
received body is routed as a structured HL7
:class:`~messagefoundry.parsing.message.Message` or a
:class:`~messagefoundry.parsing.message.RawMessage` is decided by the **inbound's
``content_type``** (set ``x12`` for these feeds), not by this connector (ADR 0004).

Framing is the shared :mod:`messagefoundry.transports.framing` codec, configured per connection
by a preset name (``stx_etx`` / ``vt_fs`` / ``mllp``) or explicit ``start``/``end``/``trailer``
delimiter byte ints. The 8 X12-over-TCP feeds we target split STX/ETX (``0x02``/``0x03``) and
VT/FS (the same bytes MLLP uses). The listener mirrors :class:`~messagefoundry.transports.mllp.MLLPSource`'s
DoS guards (``max_connections`` / ``receive_timeout`` / ``max_frame_bytes``) and cooperative stop.

**No HL7 ACK.** The source hands each deframed payload to the pipeline handler; if the handler
returns a non-``None`` reply it is framed and sent back on the same connection (so a Handler
*could* emit a framed reply), otherwise nothing is sent (fire-and-forget). The destination frames
and sends; with ``expect_reply`` it reads one framed reply (bounded by timeout + max-frame) and
treats any received frame as confirmation — it does **not** parse or validate the reply.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections.abc import Callable, Mapping

from messagefoundry.config.models import (
    ConnectorType,
    Destination,
    Source,
    flag_from_settings,
    refuse_listener_tls,
)
from messagefoundry.config.tls_policy import RevocationHopGuard, skips_validity_period
from messagefoundry.proactor_accept import guard_accepts
from messagefoundry.redaction import safe_exc
from messagefoundry.transports.admission import FrameClock, ListenerAdmission
from messagefoundry.transports.base import (
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    HandlerFaultUnrecovered,
    InboundHandler,
    SourceConnector,
    count_setting,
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
    FrameCodec,
    FrameError,
    ReplyReplacements,
    check_frame_bytes,
    codec_for,
    declared_encoding,
    frame_for_delivery,
    frame_reply_reporting,
)
from messagefoundry.transports.intake import IntakeAuth, IntakeContext, deliver
from messagefoundry.transports.mllp import (
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_CONNECTIONS_PER_HOST,
    DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_FRAME_SECONDS,
    DEFAULT_RECEIVE_TIMEOUT,
    InsecureHopGuard,
    _MessagePacer,
    _mllp_ssl_context,
    _pacing_settings,
    _peer_host,
    raw_cleartext_guard,
)

__all__ = ["TcpSource", "TcpDestination"]

logger = logging.getLogger(__name__)

# Established clients are closed and their handlers given this long to finish an in-flight commit on
# stop()/reload before the connection tasks are cancelled (mirrors MLLPSource; bounds shutdown).
_CLIENT_SHUTDOWN_GRACE = 5.0

# Seconds one reply gets to drain to the sender before the connection is dropped.
# `receive_timeout` bounds the READ and nothing bounded the WRITE, so a peer that stops consuming —
# its receive window full, the connection still open — would pin the client task and the
# `max_connections` slot it holds for as long as it liked: the slow-READER half of the slow-loris the
# read bound exists to stop. Deliberately the shutdown grace rather than a new per-connection knob.
# A reply is engine-generated and receipt-sized (`InboundHandler` returns a `str`, never a
# partner-sized body), so there is nothing to size an operator budget against; and reusing
# `receive_timeout` would be worse than useless, since its documented `None`/`0` = "no timeout"
# (see `__init__`) would restore the unbounded drain through a supported setting.
# The gap was an asymmetry worth naming, because it is the wrong way round: every bounded drain in
# this file and in x12.py sat in a `DestinationConnector`, every unbounded one in a `SourceConnector`.
# The engine bounded what it INITIATES and not what it RESPONDS TO — yet the responding side is the
# one a hostile peer controls. An outbound drain stalls because a partner the operator CHOSE is slow;
# an inbound one stalls because a client nobody vetted stopped reading. So the inbound reply was the
# outlier rather than the convention, and it was the half that needed the bound most.
# Named apart from the grace it equals because the two answer different questions — how long one reply
# may take to leave, versus how long teardown waits for in-flight handlers — and a test that bounds
# one must not silently shrink the other.
_REPLY_DRAIN_GRACE = _CLIENT_SHUTDOWN_GRACE


def _codec_from_settings(settings: dict[str, object]) -> FrameCodec:
    """Resolve the connection's :class:`FrameCodec` from its settings (preset OR explicit bytes).

    Validates at construction so a bad preset/byte fails when the connector is built (caught in
    dry-run / ``messagefoundry check``), not deep in a read loop."""
    framing = settings.get("framing")
    try:
        return codec_for(
            None if framing is None else str(framing),
            start=_opt_byte(settings, "start"),
            end=_opt_byte(settings, "end"),
            trailer=_opt_byte(settings, "trailer"),
        )
    except ValueError as exc:
        raise ValueError(f"TCP framing misconfigured: {exc}") from exc


def _opt_byte(settings: dict[str, object], knob: str) -> int | None:
    """Read an optional delimiter setting (``None`` passes through) by the rule in
    :func:`~messagefoundry.transports.base.count_setting`, so a mistyped delimiter fails loud at
    construction with the value withheld. The range is checked here too, because the codec's own
    range refusal quotes the number, and this one may have come from the environment."""
    value = settings.get(knob)
    if value is None:
        return None
    byte = count_setting(value, knob=knob, transport="TCP")
    if not 0 <= byte <= 255:
        raise ValueError(f"TCP {knob} must be a byte value in 0..255 (value withheld)")
    return byte


# --- destination -------------------------------------------------------------


class TcpDestination(DestinationConnector):
    """Send a payload to a raw-TCP receiver with the configured framing, relayed opaquely.

    Opens a fresh connection per delivery (simple, robust to flaky peers; pooling can come later).
    Any connect/IO/timeout raises :class:`DeliveryError`, so the pipeline retries. With
    ``expect_reply`` it waits for one framed reply and treats receiving any frame as confirmation —
    it does **not** parse the reply (no ACK/NAK semantics; X12 acks are deferred).

    Note (at-least-once): a payload sent whose reply (when expected) is lost is re-delivered on
    retry — the receiver may see a **duplicate**, so the outbound receiver must be idempotent.
    """

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # Refuse a missing/blank host rather than invent one. Defaulting to loopback would name a peer
        # the operator never chose: on first deployment the delivery would dial THIS machine, and where
        # the same engine runs a listener on that port it would SUCCEED into its own intake instead of
        # failing, so the fault would surface as a misdelivered feed rather than a connection error.
        # Raising at construction fails at `check`/dry-run/start (build_check_registry builds every
        # deployed outbound), matching EmailDestination/DirectDestination/DicomScuDestination.
        # build_outbound_connection already refuses an ABSENT host on both authoring surfaces, but it
        # tests `is None`, so a blank or non-string one still arrives here; this is the layer that owns
        # the peer address, so it is the layer that must not fabricate one.
        host = s.get("host")
        if not isinstance(host, str) or not host:
            raise ValueError("TCP destination requires a 'host' setting (the downstream peer)")
        self.host: str = host
        self.port: int = port_setting(s["port"], transport="TCP destination")
        self.codec = _codec_from_settings(s)
        self.timeout: float = float_setting(
            s.get("timeout_seconds", 30.0), knob="timeout_seconds", transport="TCP destination"
        )
        self.connect_timeout: float = float_setting(
            s.get("connect_timeout", 10.0), knob="connect_timeout", transport="TCP destination"
        )
        self.encoding: str = s.get("encoding", "utf-8")
        self.expect_reply: bool = bool(s.get("expect_reply", False))
        self.max_frame_bytes: int | None = positive_cap(
            s.get("max_frame_bytes", DEFAULT_MAX_FRAME_BYTES),
            int,
            knob="max_frame_bytes",
            transport="TCP destination",
        )
        # ADR 0013: capture the framed reply. Requires expect_reply=True (enforced at wiring). A missing
        # reply is already a retryable DeliveryError (peer-close in _read_reply) and stays one — enabling
        # capture does NOT change delivery semantics, it only returns the frame that was already read.
        self.capture_response: bool = flag_from_settings(s, "capture_response")
        # ADR 0067 §9 (BACKLOG #97): persistent outbound connection — opt-in reuse of ONE lazily-
        # established TCP connection across deliveries (default False = connect-per-send, byte-identical).
        # Same knobs/semantics as MLLP (ADR 0067), over TLS when tls is on. Key absent → off; the two
        # freshness knobs follow the receive_timeout convention (None/0 in any spelling = disabled).
        self.persistent: bool = flag_from_settings(s, "persistent")
        self.idle_timeout_seconds: float | None = positive_cap(
            s.get("idle_timeout_seconds", 60.0),
            float,
            knob="idle_timeout_seconds",
            transport="TCP destination",
        )
        self.max_connection_age_seconds: float | None = positive_cap(
            s.get("max_connection_age_seconds"),
            float,
            knob="max_connection_age_seconds",
            transport="TCP destination",
        )
        # Cached connection + freshness stamps (monotonic clock — a wall-clock jump must not expire a
        # healthy socket); cached only after a fully-successful transaction, discarded on any failure.
        self._conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        self._last_used = 0.0
        self._established_at = 0.0
        # Fail-loud serial-send guard (no lock — a lock would mask the invariant violation).
        self._sending = False
        self._closed = False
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
            destination_family="TCP destination",
        )
        self._hop_guard: InsecureHopGuard | None = (
            raw_cleartext_guard(
                config,
                host=self.host,
                port=self.port,
                transport="TCP",
                description="cleartext raw-TCP egress",
            )
            if self._ssl is None
            else None
        )
        # A context that skips validity-period checks (tls_allow_expired) earns no CRL credit, so
        # the guard is told with expiry_relaxed, as MLLPDestination tells its own.
        self._revocation_guard: RevocationHopGuard | None = (
            RevocationHopGuard.capture(
                host=self.host,
                cell="TCP outbound",
                description="verified TCP-over-TLS egress"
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

    def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
        """ADR 0205 rule 1 and ADR 0209 on ``payload`` without sending it, as
        :meth:`MLLPDestination.check_frame` does, for a shadow outbound where :meth:`send` does not
        run. TCP has no delimiter rewrite, so ``rewrite`` changes nothing."""
        check_frame_bytes(self.codec, payload, self.encoding, transport="TCP")

    async def test_connection(self) -> None:
        # Reachability only: open + close a connection (no frame sent) so a test never delivers.
        # Over the delivery's own TLS context, so a tls=true hop is tested as it delivers (#1178).
        await probe_tcp_reachable(
            self.host,
            self.port,
            self.connect_timeout,
            "TCP",
            ssl_context=self._ssl,
            await_tls13_verdict=True,
        )

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | None:  # metadata (#68): unused — no per-message header knob here
        # ADR 0067 §2.5 (via §9): the delivery worker is the lane's single serial sender — ASSERT it
        # rather than trust it; a concurrent send() on one instance would interleave two frames.
        if self._sending:
            raise RuntimeError(
                "TcpDestination.send() called concurrently on one instance — the delivery worker "
                "must be the lane's single serial sender (per-lane FIFO invariant, ADR 0067)"
            )
        self._sending = True
        try:
            # Zero-I/O byte-crossing backstop (#200) before the first byte (defense in depth against a
            # reload routing PHI around the construction gate). None on a TLS hop.
            if self._hop_guard is not None:
                self._hop_guard.assert_send()
            # ADR 0205 rule 1: frame once, before any dial; both paths below only write bytes.
            wire = frame_for_delivery(self.codec, payload, self.encoding, transport="TCP")
            if not self.persistent:
                return await self._send_once(wire)
            return await self._send_persistent(wire)
        finally:
            self._sending = False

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
            # A certificate fault names the handshake, as probe_tcp_reachable does, so it does not
            # read as an unreachable partner; the type keeps a textless timeout from reading blank.
            stage = "TLS handshake" if isinstance(exc, ssl.SSLError) else "connect"
            raise DeliveryError(
                f"TCP {stage} to {self.host}:{self.port} failed: {type(exc).__name__}: {exc}"
            ) from exc

    async def _refuse_on_tls13_verdict(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Raise when a TLS 1.3 peer refuses the client's side of the handshake after the write
        (BACKLOG #311). With no reply to read, the refusal would otherwise pass as a delivery the
        peer never took. A no-op with TLS off or below 1.3 (:func:`tls13_peer_refusal`)."""
        refusal = await tls13_peer_refusal(reader, writer, self.timeout)
        if refusal is not None:
            raise DeliveryError(
                f"TCP TLS handshake to {self.host}:{self.port} refused by the peer after the "
                f"write; the peer took nothing: {type(refusal).__name__}: {refusal}"
            ) from refusal

    async def _send_once(self, wire: bytes) -> DeliveryResponse | None:
        """Connect-per-send (``persistent=false``) — byte-identical wire behavior to the pre-#97 code,
        with the close now bounded (the #55 Proactor-wedge pattern; the legacy path awaited
        ``wait_closed()`` unbounded) and the fail-loud serial-``send()`` assert in :meth:`send`."""
        reader, writer = await self._dial()
        reply: bytes | None = None
        try:
            writer.write(wire)
            await asyncio.wait_for(writer.drain(), self.timeout)
            if self.expect_reply:
                reply = await asyncio.wait_for(self._read_reply(reader), self.timeout)
            else:
                await self._refuse_on_tls13_verdict(reader, writer)
        except TimeoutError as exc:
            raise DeliveryError("TCP timed out") from exc
        except OSError as exc:
            raise DeliveryError(f"TCP I/O error: {exc}") from exc
        finally:
            await self._close_bounded(writer)
        if self.capture_response and reply is not None:
            return DeliveryResponse(
                body=reply.decode(self.encoding, errors="replace"), outcome="accepted"
            )
        return None

    async def _send_persistent(self, wire: bytes) -> DeliveryResponse | None:
        """One delivery over the cached connection (ADR 0067 §9): reuse-time liveness →
        reconnect-before-first-byte (uncharged) → write/drain → (``expect_reply``) read reply → re-cache
        on a fully-successful transaction unless the peer left extra bytes behind (desync guard)."""
        if self._closed:
            raise DeliveryError(
                f"TCP destination {self.host}:{self.port} is closed (stop/reload); "
                "delivery retries on the replacement connector"
            )
        conn = self._conn
        if conn is not None:
            reason = self._stale_reason(*conn)
            if reason is not None:
                # Reconnect-before-first-byte: zero payload bytes touched this socket during THIS send,
                # so a fresh dial cannot duplicate — uncharged. Exactly one dial follows.
                self._conn = None
                self.reconnects += 1
                logger.info(
                    "TCP %s:%d persistent connection not reused (%s); reconnecting",
                    self.host,
                    self.port,
                    reason,
                )
                await self._close_bounded(conn[1])
                conn = None
        fresh = conn is None
        if conn is None:
            conn = await self._dial()
            self._established_at = time.monotonic()
        reader, writer = conn
        # Keep the in-flight connection visible so a concurrent aclose() (the reload race) closes it
        # under us — this send then fails loud and is retried.
        self._conn = conn
        reply: bytes | None = None
        leftover = False
        try:
            try:
                writer.write(wire)
                await asyncio.wait_for(writer.drain(), self.timeout)
            except (TimeoutError, OSError) as exc:
                raise DeliveryError(
                    "TCP send failed in the drain phase (payload written — delivery "
                    f"indeterminate): {exc}"
                ) from exc
            if fresh and not self.expect_reply:
                # A reused connection's handshake was judged on its first send.
                await self._refuse_on_tls13_verdict(reader, writer)
            if self.expect_reply:
                try:
                    reply, leftover = await asyncio.wait_for(
                        self._read_reply_reuse(reader), self.timeout
                    )
                except TimeoutError as exc:
                    raise DeliveryError(
                        "TCP timed out reading the reply (delivery indeterminate)"
                    ) from exc
                except OSError as exc:
                    raise DeliveryError(
                        f"TCP I/O error reading the reply (delivery indeterminate): {exc}"
                    ) from exc
        except DeliveryError:
            # ANY failed transaction discards the connection — a socket in an unknown framing state must
            # never bleed a late/partial reply into the next send. Charged; the next send re-dials.
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "TCP %s:%d persistent connection discarded after delivery failure",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)
            raise
        except BaseException:
            # Cancellation mid-transaction is still a failed transaction — discard synchronously.
            self._conn = None
            self.reconnects += 1
            writer.close()
            raise
        if leftover:
            # Desync guard (ADR 0067 §2.2): the peer packed extra bytes past its reply — reusing would
            # corrupt the next transaction's framing. Conservative: costs a reconnect.
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "TCP %s:%d peer sent extra bytes after its reply; closing instead of reusing "
                "(desync guard)",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)
        elif self._closed:
            # aclose() raced this send after the reply was read — don't cache past the connector's death.
            self._conn = None
            await self._close_bounded(writer)
        else:
            self._last_used = time.monotonic()
        if self.capture_response and reply is not None:
            return DeliveryResponse(
                body=reply.decode(self.encoding, errors="replace"), outcome="accepted"
            )
        return None

    async def _read_reply(self, reader: asyncio.StreamReader) -> bytes:
        """Read one framed reply; any frame counts as confirmation (the bytes are not inspected)."""
        decoder = self.codec.decoder(max_frame_bytes=self.max_frame_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                raise DeliveryError("TCP peer closed before sending a reply")
            try:
                for message in decoder.feed(chunk):
                    return message
            except FrameError as exc:
                raise DeliveryError(f"reply exceeded max frame size: {exc}") from exc

    async def _read_reply_reuse(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """Read one framed reply plus a ``leftover`` flag — ``True`` when the peer packed a second
        complete frame or an opened partial one past the reply (a desync that would corrupt the next
        transaction, so the caller closes instead of reusing). ADR 0067 §9 / §2.2."""
        decoder = self.codec.decoder(max_frame_bytes=self.max_frame_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                raise DeliveryError("TCP peer closed before sending a reply")
            try:
                messages = list(decoder.feed(chunk))
            except FrameError as exc:
                raise DeliveryError(f"reply exceeded max frame size: {exc}") from exc
            if messages:
                return messages[0], len(messages) > 1 or decoder.in_frame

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
        """Close the cached persistent connection (engine stop / reload swap — the runner calls this for
        every replaced/removed connector). Idempotent; bounded; safe concurrently with an in-flight send
        (closing the socket under it makes that send fail loud → charged → retried)."""
        self._closed = True
        conn = self._conn
        self._conn = None
        if conn is not None:
            await self._close_bounded(conn[1])


# --- source ------------------------------------------------------------------


class TcpSource(SourceConnector):
    """Listen for inbound raw-TCP connections, deframe each message with the configured codec, and
    hand its **raw bytes** to the pipeline handler. No HL7 ACK: if that *pipeline* handler
    (:data:`~messagefoundry.transports.base.InboundHandler`) returns a non-``None`` reply, frame and
    send it on the same connection. The engine's returns ``None`` for every non-HL7 content type, so a
    raw-TCP intake is fire-and-forget in practice, and a config **Handler**'s return never reaches
    here — it goes to an outbound (see :class:`~messagefoundry.config.wiring.Tcp`)."""

    def __init__(self, config: Source) -> None:
        s = config.settings
        refuse_listener_tls(s, transport="TCP")  # BACKLOG #311: only the destination takes TLS
        # The bind interface is injected from the service's [inbound].bind_host (authors never set a
        # host on an inbound). Fall back to loopback for a missing/None value — never bind all
        # interfaces (0.0.0.0) by accident, since raw TCP has no transport auth. See docs/CONNECTIONS.md.
        self.host: str = s.get("host") or "127.0.0.1"
        self.port: int = port_setting(s["port"], transport="TCP source")
        self.codec = _codec_from_settings(s)
        # The rule ingress_guards.ingress_encoding reads too, so the reply is encoded in the charset
        # the runner decoded the body with. Config load refuses an env() inbound encoding, which the
        # runner's decode would not resolve, and a non-str or unusable name (BACKLOG #2431); the str()
        # rule is the backstop that hands one that got past it to encode_reply's fallback, rather than
        # raising a TypeError that leaves the reply unsent.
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
            transport="TCP source",
        )
        self.receive_timeout: float | None = positive_cap(
            s.get("receive_timeout", DEFAULT_RECEIVE_TIMEOUT),
            float,
            knob="receive_timeout",
            transport="TCP source",
        )
        self.max_frame_bytes: int | None = positive_cap(
            s.get("max_frame_bytes", DEFAULT_MAX_FRAME_BYTES),
            int,
            knob="max_frame_bytes",
            transport="TCP source",
        )
        # vault BACKLOG #2606: the MLLP listener's per-host cap and frame deadline, at its defaults.
        # See transports/admission.py for what each bounds and when to switch the per-host cap off.
        self.max_connections_per_host: int | None = positive_cap(
            s.get("max_connections_per_host", DEFAULT_MAX_CONNECTIONS_PER_HOST),
            int,
            knob="max_connections_per_host",
            transport="TCP source",
        )
        self.max_frame_seconds: float | None = positive_cap(
            s.get("max_frame_seconds", DEFAULT_MAX_FRAME_SECONDS),
            float,
            knob="max_frame_seconds",
            transport="TCP source",
        )
        # Message-rate pacing (BACKLOG #1114), read through the shared helper so this connector
        # cannot drift from MLLP on what "unset" means. Absent -> OFF, unlike the caps above. The
        # port changed REACHABILITY (raw TCP had no rate control in any configuration), never the
        # default -- a stock raw-TCP inbound still has no rate bound.
        self.max_messages_per_second, self.message_burst = _pacing_settings(
            s, transport="TCP source"
        )
        # Carried only so a pacing report can name this connection (BACKLOG #290).
        self._pacing_name = config.name or ""
        self._reply_replacements = ReplyReplacements()  # BACKLOG #5799
        # Per-connection peer-IP allowlist (Tier 4 operability): refuse a non-listed peer at accept.
        # Absent/empty = no restriction. Mirrors MLLPSource.
        sa = s.get("source_ip_allowlist")
        self.source_ip_allowlist: list[str] | None = [str(x) for x in sa] if sa else None
        self._server: asyncio.Server | None = None
        self._handler: InboundHandler | None = None
        self._admission = ListenerAdmission(
            transport="TCP",
            max_connections=self.max_connections,
            max_connections_per_host=self.max_connections_per_host,
            source_ip_allowlist=self.source_ip_allowlist,
            name=config.name or "",
        )
        # Live client writers + handler tasks so stop()/reload can actively close established
        # connections and bound the wait (mirrors MLLPSource, review H-2).
        self._clients: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task[None]] = set()

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        # leader_gate is ignored: a listen source runs on every node (each binds its own endpoint),
        # so there is no shared-resource double-read to gate. Accepted only so the runner's call is
        # uniform across all sources (mirrors MLLPSource).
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
        # py3.12.1+ waiting for in-flight handlers of a peer holding its connection open). A message
        # mid-handler still finishes its commit (the body is durably stored before any reply, so
        # at-least-once holds). Then await the connection tasks with a bounded grace (review H-2).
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
        # the suite's shared session loop (#55, mirrors MLLPSource.stop()). The listener is closed and
        # every client task is resolved, so a wait_closed() past the grace is an OS wedge, not in-flight
        # work — abandoning it is safe (the socket is closed) and bounds an otherwise infinite teardown.
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except TimeoutError:
                logger.warning("TCP server.wait_closed() exceeded shutdown grace; abandoning")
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
            logger.warning("TCP connection-event emit failed: %s", safe_exc(exc))

    async def _drain_reply(self, writer: asyncio.StreamWriter) -> None:
        """Flush one already-written reply to the sender under :data:`_REPLY_DRAIN_GRACE`.

        Re-raises the ``TimeoutError`` rather than handling it here. That is deliberate: a
        ``TimeoutError`` IS an ``OSError``, so a peer that stopped reading is released down the
        **same** path a real reset already takes — ``_on_client``'s outer ``OSError`` arm frees the
        ``max_connections`` slot, emits ``peer_reset`` and closes the socket. A second release path
        beside that one is how a slot leaks. Only the warning is added here, where the peer is still
        in hand and the outer arm's redacted ``peer_reset`` alone would not say which bound fired.
        """
        try:
            await asyncio.wait_for(writer.drain(), _REPLY_DRAIN_GRACE)
        except TimeoutError:
            logger.warning(
                "TCP reply to %s not drained within %.1fs; dropping the connection",
                writer.get_extra_info("peername"),
                _REPLY_DRAIN_GRACE,
            )
            raise

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert self._handler is not None
        # Register before anything else so stop() can always find + close this connection (H-2).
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
            try:
                # Inside the try whose finally releases the slot, so a cancellation delivered at
                # this await cannot leak a per-host count.
                established = True
                await self._emit_event("established", peer_host=peer_host)
                decoder = self.codec.decoder(max_frame_bytes=self.max_frame_bytes)
                pacer = _MessagePacer.for_rate(
                    self.max_messages_per_second, self.message_burst, name=self._pacing_name
                )
                clock = FrameClock(
                    transport="TCP",
                    max_frame_seconds=self.max_frame_seconds,
                    receive_timeout=self.receive_timeout,
                )
                peer = writer.get_extra_info("peername")  # fixed for the connection
                # Vault BACKLOG #2607: how this connection was admitted, read once. Raw TCP has
                # no TLS (ADR 0153 decision 4), so the auth mode and allowlist result are all it records.
                intake = IntakeContext(
                    transport="tcp",
                    auth_mode=IntakeAuth.NONE,
                    # Admitted here, so the address passed source_ip_allowlist when one is set.
                    address_listed=True if self.source_ip_allowlist is not None else None,
                )
                handler = self._handler
                while True:
                    # ASVS 2.4.1 / 15.2.2 — the wait is BEFORE the read, never around the handler.
                    # The engine's own waits (pacing, an intake pause) do not spend the frame budget.
                    withheld_from = time.monotonic()
                    if pacer is not None:
                        await pacer.pace()
                    # BACKLOG #290 slice 2: the engine-wide intake pause, BEFORE the read. Every
                    # frame already read was handled above, so nothing waits here un-committed. A
                    # peer that closed with nothing left unread also ends the wait, freeing its slot.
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
                        for message in decoder.feed(chunk):
                            decoded += 1
                            fault: str | None = None
                            try:
                                reply = await deliver(handler, message, intake)
                            except Exception as exc:  # noqa: BLE001 -- see recover_handler_fault
                                # BACKLOG #5022: the decoder read this frame cleanly, so this is a
                                # handler fault, not a framing fault. Only the scrubbed text leaves
                                # this clause; recover_handler_fault says why.
                                fault = safe_exc(exc)
                            if fault is not None:
                                # Set until recovered, so a cancel inside it is no clean close.
                                failed = True
                                try:
                                    reply = await recover_handler_fault(
                                        lambda raw: deliver(handler, raw, intake),
                                        message,
                                        fault,
                                        owes_reply=owes_hl7_reply(self.ack_mode, self.content_type),
                                        transport="TCP",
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
                                wire, replaced = frame_reply_reporting(
                                    self.codec,
                                    reply,
                                    self.encoding,
                                    connection=self._pacing_name,
                                )
                                writer.write(wire)
                                if replaced and (note := self._reply_replacements.note()):
                                    # BACKLOG #5799, throttled as the MLLP listener throttles it.
                                    await self._emit_event(
                                        "reply_replaced", peer_host=peer_host, reason=note
                                    )
                                await self._drain_reply(writer)
                        if failed:
                            break
                        # Charge AFTER the messages in this chunk are fully handled.
                        if pacer is not None:
                            pacer.settle(decoded)
                    except FrameError as exc:
                        logger.warning(
                            "TCP frame from %s over cap; closing connection: %s", peer, exc
                        )
                        failed = True
                        await self._emit_event(
                            "frame_oversize", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break  # drop the connection rather than buffer without bound
                    except OSError:
                        raise  # peer reset / write failure → handled by the outer OSError catch (quiet)
                    except Exception as exc:
                        # Last-resort (ASVS 16.5.4): an unexpected codec or reply-framing error must
                        # not let the per-connection task die silently or leak detail. Log redacted;
                        # drop the conn. A handler fault is caught above and is `handler_error`.
                        logger.error(
                            "TCP connection from %s failed unexpectedly: %s", peer, safe_exc(exc)
                        )
                        failed = True
                        await self._emit_event(
                            "framing_error", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break
                    # Reached on the success path alone: every arm above breaks or raises.
                    clock.after_read(
                        in_frame=decoder.in_frame,
                        decoded=decoded,
                        trailer_only=decoder.trailer_only,
                    )
            except OSError as exc:
                failed = True  # peer reset; nothing to do but drop the connection
                await self._emit_event("peer_reset", peer_host=peer_host, reason=safe_exc(exc))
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


register_destination(ConnectorType.TCP, TcpDestination)
register_source(ConnectorType.TCP, TcpSource)
