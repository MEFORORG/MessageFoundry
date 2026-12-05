# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""MLLP (Minimal Lower Layer Protocol) transport + HL7 ACK building.

MLLP wraps each message in a *block*::

    <0x0B> message-bytes <0x1C><0x0D>
     SB                   EB    CR

The single most common place toy engines break is framing: forgetting the trailing CR,
treating the SB/EB bytes as message content, or assuming one message per TCP read. A
real peer may split a message across reads or pack several into one. :class:`MLLPDecoder`
is a stateful, byte-accurate reassembler that handles both.

ACKs are built from the inbound MSH (echoing its encoding characters, swapping
sender/receiver, copying the original control id into MSA-2). ``ack_mode`` selects the
MSA-1 code family: ``original`` → AA/AE/AR, ``enhanced`` → CA/CE/CR.

The framing and ACK builder are defined in the client-importable leaf
:mod:`messagefoundry.mllpcodec` (BACKLOG #1697) and re-exported here; this module adds the
connectors, their TLS and their resource caps.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import re
import socket
import ssl
import time
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from messagefoundry.auth.trust_anchors import inbound_ca_cadata, refuse_an_unread_ca_pin
from messagefoundry.config.models import (
    ConnectorType,
    Destination,
    Source,
    bool_setting,
    flag_from_settings,
)
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    weakened_tls_escape_permitted_here,
)
from messagefoundry.config.tls_policy import (
    HOP_ATTESTATION_LEVER,
    HopDisposition,
    HopPosture,
    InsecureHopRefused,
    RevocationHopGuard,
    TrustAnchorPolicy,
    apply_connection_tls_ciphers,
    build_verifying_client_context,
    cleartext_acceptance_audit_sink,
    current_hop_posture,
    enforce_insecure_hop,
    harden_cipher_suites,
    harden_crl_check,
    harden_kex_groups,
    harden_verify_flags,
    hop_name_prefix,
    insecure_hop_disposition,
    is_loopback_hop_host,
    log_attested_crossing,
    relax_verify_expiry,
    resolve_trust_anchor,
    skips_validity_period,
    warn_hostname_check_off,
)
from messagefoundry.credential import (
    OTHERNAMES_INTACT_KEY,
    VERIFIED_ISSUER_KEY,
    client_cert_principal_under_issuer,
)
from messagefoundry.keywrap import load_connection_cert_chain
from messagefoundry.mllpcodec import (
    _CODES,
    CR,
    DEFAULT_MAX_FRAME_BYTES,
    EB,
    SB,
    AckMode,
    MLLPDecoder,
    MLLPFrameError,
    build_ack,
    frame,
)
from messagefoundry.parsing._builtin_hl7 import DelimiterRewriteRefused
from messagefoundry.parsing.message import emit_raw_separators, reencode_with_separators
from messagefoundry.parsing.peek import (
    PEEK_READ_FAULTS,
    HL7PeekError,
    Peek,
    normalize,
    starts_with_msh,
)
from messagefoundry.proactor_accept import guard_accepts
from messagefoundry.redaction import clamp_untrusted, safe_exc
from messagefoundry.tls_handshake_failures import (
    HUNG_UP,
    HandshakeFailures,
    handshake_cause,
)
from messagefoundry.transports.admission import FrameClock, ListenerAdmission, PeerInfo, RefusalLog
from messagefoundry.transports.base import (
    INTAKE_AUDIT_ACTIONS,
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    HandlerFaultUnrecovered,
    InboundHandler,
    NegativeAckError,
    SourceConnector,
    closed_connector_error,
    float_setting,
    hold_and_retry,
    insecure_hop_refused,
    intake_open,
    owes_hl7_reply,
    port_setting,
    positive_cap,
    probe_tcp_reachable,
    register_destination,
    register_source,
    wait_for_intake,
)
from messagefoundry.transports.base import cap_setting as _cap_setting
from messagefoundry.transports.framing import (
    MLLP_CODEC,
    ReplyReplacements,
    check_frame_bytes,
    declared_encoding,
    frame_for_delivery,
    frame_reply_reporting,
)
from messagefoundry.transports.intake import IntakeAuth, IntakeContext, deliver

__all__ = [
    "SB",
    "EB",
    "CR",
    "DEFAULT_MAX_FRAME_BYTES",
    "DEFAULT_MAX_FRAME_SECONDS",
    "DEFAULT_MAX_CONNECTIONS",
    "DEFAULT_MAX_CONNECTIONS_PER_HOST",
    "DEFAULT_MAX_INFLIGHT_FRAMES",
    "DEFAULT_RECEIVE_TIMEOUT",
    "frame",
    "MLLPDecoder",
    "MLLPFrameError",
    "build_ack",
    "EncodingCharacters",
    "parse_encoding_characters",
    "reencode_delimiters",
    "check_mllp_frame",
    "MLLPDestination",
    "MLLPSource",
    "InsecureHopGuard",
]

logger = logging.getLogger(__name__)

# SB/EB/CR, DEFAULT_MAX_FRAME_BYTES, frame(), MLLPDecoder, MLLPFrameError and build_ack() live in the
# client-importable leaf `messagefoundry.mllpcodec` (BACKLOG #1697) and are re-exported here, so
# engine callers and tests that import them from this module keep working.

# Resource caps (DoS guards). All are overridable per connection via MLLP() settings; see
# docs/CONNECTIONS.md. None/0 in settings, in any spelling, disables the cap explicitly. The frame
# cap, DEFAULT_MAX_FRAME_BYTES, is defined in `messagefoundry.mllpcodec` beside the decoder.
DEFAULT_MAX_CONNECTIONS = 256  # bound concurrent inbound clients (connection-flood guard)
DEFAULT_RECEIVE_TIMEOUT = 60.0  # seconds — close inbound sockets idle this long (slowloris guard)

#: Seconds one frame may take to complete, counted from the first byte of any kind after the last
#: completed frame (BACKLOG #1725; the start point is vault BACKLOG #2847).
#:
#: :data:`DEFAULT_RECEIVE_TIMEOUT` bounds SILENCE between reads and resets on every byte received, so
#: a peer trickling one byte at a time INSIDE A FRAME is never idle: it would hold its slot — and up
#: to ``max_frame_bytes`` of decoder buffer — for as long as it liked, without ever completing a
#: message. This bounds the frame itself, so the two answer different questions and **both apply**.
#: They are deliberately kept apart: dropping the per-read timeout would lose the idle-socket bound,
#: which is a separate property and still wanted (a peer that opens a socket and says nothing at all
#: never opens a frame, so no frame deadline would ever fire on it).
#:
#: **The clock starts on ANY byte, not only a START byte (vault BACKLOG #2847).** Inter-frame noise
#: is discarded by the decoder without opening a frame, yet it resets the idle bound like any byte.
#: A clock that waited for a start byte therefore never reached a peer trickling noise, which held
#: its slot while neither idle nor in a frame. So any bytes must now lead to a completed frame
#: within this many seconds; a completed frame stops the clock, and a quiet socket after it is left
#: to ``receive_timeout``. This is the unit the raw-TCP and X12 listeners use, on the same
#: :class:`~messagefoundry.transports.admission.FrameClock` (vault BACKLOG #2606). A bound on
#: connected time without a completed message was the other option, and it was not taken.
#:
#: Up to two CR or LF bytes directly after the end byte, such as the CR trailer, belong to the frame
#: they end, so they start nothing even in a read of their own. Any other byte between frames does start
#: the clock, keep-alive bytes included: a sender that keeps a quiet socket open with them must send a frame within this many
#: seconds of the first one, even where ``receive_timeout`` is longer or off. Time the engine
#: withholds (pacing, an intake pause) is not counted.
#:
#: 60 s matches the idle bound, so the shipped posture reads as "a frame gets about as long to arrive
#: as a quiet socket gets to stay open". ``None``/``0`` disables it, like every cap here.
#:
#: **It does not derive from** :data:`DEFAULT_MAX_FRAME_BYTES`, **and the pair is only satisfiable
#: above a certain link speed.** Delivering the 16 MiB the byte cap permits inside 60 s needs roughly
#: 2.2 Mbps sustained on that one socket. A connection carrying large embedded documents — a base64
#: PDF spliced into OBX-5.5, ADR 0105 — over a slower WAN link will hit the deadline mid-document on
#: every message. **Raise this key whenever you raise** ``max_frame_bytes``: the two are one bound on
#: a frame expressed in two units, and setting only the byte half is how a feed that was working
#: starts being dropped. Nothing warns about the combination at start today; wiring that check is
#: left unbuilt rather than guessed at, since the honest threshold is a link speed the engine cannot
#: see.
DEFAULT_MAX_FRAME_SECONDS = 60.0

#: Concurrent inbound clients allowed from ONE peer address (BACKLOG #1725).
#:
#: :data:`DEFAULT_MAX_CONNECTIONS` counts sockets, not hosts, so one peer can take every slot a
#: listener has; ``source_ip_allowlist`` ships off, so on a default listener there is no other
#: peer-scoped term at all. 32 is an eighth of the global cap, and that ratio is the point of the
#: number — a per-host cap set near the global one bounds nothing, while at an eighth it takes at
#: least eight distinct source addresses to fill a default listener. It is still far above what a
#: real partner needs: MLLP is request/response over one socket per sending channel, so a partner
#: holding thirty-two simultaneous connections into one listener port is already unusual.
#:
#: **What it does NOT bound, stated because the cap is easy to over-read.** It keys on the source
#: address, so an attacker holding eight addresses — an IPv6 /64 hands out far more — gets a fresh
#: budget per address and is bounded by :data:`DEFAULT_MAX_CONNECTIONS` alone. This raises the floor
#: on the single-address case the row measured; it does not make a listener safe against a
#: distributed peer, and nothing here should be read as claiming it does.
#:
#: This is a CONNECTION cap, not a rate cap, which is why it does not simply contradict
#: :class:`_MessagePacer`'s "never scoped per PEER". That rule is about a per-IP MESSAGE budget,
#: where NAT makes two feeds behind one egress address throttle each other. A slot cap refuses
#: pre-ingress at accept, exactly like the ``max_connections`` refusal, so nothing was received to
#: drop and the peer reconnects as soon as one of its own connections ends.
#:
#: **The NAT objection does still land on one topology, and it ships ON, so say so plainly.** Behind
#: a source-NAT load balancer or proxy that does not preserve the client address, EVERY partner
#: arrives as one peer and this becomes the effective listener capacity — 32 rather than 256, while
#: the operator is reading ``max_connections`` in their config. That is a real way to lose a go-live.
#: Two things make it survivable rather than a trap: the refusal names itself (a
#: ``max_connections_per_host`` reason on the ``at_capacity`` event, and one warning per episode), so
#: the diagnosis is the log line rather than an investigation; and ``None``/``0`` turns it off, which
#: is the documented setting for exactly that topology. A proxied listener has a single upstream
#: address it trusts, so it is the deployment with the least to gain from a per-host term anyway.
DEFAULT_MAX_CONNECTIONS_PER_HOST = 32

#: Complete frames ONE listener hands to its inbound handler at the same time (BACKLOG #1725, act 3).
#:
#: The handler is the pre-ACK path: decode, parse, validate and the ingress commit. The row measured
#: about 64 MiB traced per 16 MiB message on it, so the aggregate handling peak was
#: :data:`DEFAULT_MAX_CONNECTIONS` times that per-frame cost: 10 to 16 GiB across 256 frames in
#: flight at once. That is on top of the RAW peak of 256 times ``max_frame_bytes`` (4 GiB), which
#: this does not change. This makes the handling peak a setting of its own: at 32 it is about 2 GiB
#: at the default frame cap, on the row's own multiplier, which is the row's measurement and not
#: one taken here.
#:
#: 32 is an eighth of :data:`DEFAULT_MAX_CONNECTIONS`, the ratio :data:`DEFAULT_MAX_CONNECTIONS_PER_HOST`
#: uses. Handling one ordinary message takes milliseconds, so 32 at once is far above what a
#: listener's partners produce together, and a real feed does not wait here.
#:
#: **What it does NOT bound.** A frame waiting for a slot still holds the bytes it arrived in, so
#: the RAW buffer peak stays up to ``max_connections`` times ``max_frame_bytes``. What waiting saves
#: is the handling multiplier on top of it. The bound is per LISTENER, so a site with many inbound
#: listeners has one budget per listener, not one for the engine.
#:
#: A frame over the bound waits for a slot, in ``asyncio.Semaphore`` order, and is never refused,
#: dropped or NAK'd. **Once a frame is decoded it is always handled**, exactly as with the bound off:
#: the wait sits between reading a frame and committing it, and giving a frame up there would lose
#: it on an inbound that sends no replies, whose sender never resends. So stop() treats a waiting
#: frame as it treats one in the handler: it waits for it inside the shutdown grace, and cancels it
#: past that, as it cancels a slow handler. ``None``/``0`` disables it, like every cap here.
#:
#: **Per listener, below the store's group-commit batch.** With ``[store].group_commit_window_ms``
#: above zero (it ships at 0), a batch flushes early at ``group_commit_max_batch`` rows (64). One
#: listener alone can then never fill a batch, so its commits wait out the window. Raise this with
#: that window if one listener carries most of the traffic.
DEFAULT_MAX_INFLIGHT_FRAMES = 32

#: Message-rate pacing ships OFF, and that is a DELIBERATE DEVIATION from this module's
#: "key absent -> secure default" convention, ruled 2026-08-11 (ASVS 2.4.1 / 15.2.2). A rate limit
#: on a clinical interface is only safe at a number derived from a real feed profile, and this
#: project has no site data to derive one from — shipping a guessed default would throttle real
#: traffic, which is a worse failure than the unbounded intake it would be guarding. So the
#: mechanism exists and an operator opts in with their own number. The cell stays `partial` on the
#: shipped default and the record says why; that is the honest outcome, not a disappointing one.
DEFAULT_MAX_MESSAGES_PER_SECOND: float | None = None

#: Seconds between operator-facing pacing reports on ONE pacer (BACKLOG #290). Pacing is silent by
#: construction — it never drops, NAKs or errors — so without a report an operator cannot tell a
#: paced interface from a slow one. A pacer in deficit is consulted on every read, so the report is
#: throttled to this window; see :meth:`_MessagePacer._note_paced`.
_PACING_REPORT_SECONDS = 60.0
# On stop()/reload, established clients are closed and their handlers given this long to finish an
# in-flight commit before the connection tasks are cancelled — bounds shutdown so a peer holding a
# connection open can't hang it (review H-2).
_CLIENT_SHUTDOWN_GRACE = 5.0

# Seconds one ACK gets to drain to the sender before the connection is dropped (BACKLOG #1617).
# `receive_timeout` bounds the READ and nothing bounded the WRITE, so a peer that stops consuming —
# its receive window full, the connection still open — would pin the client task and the
# `max_connections` slot it holds for as long as it liked: the slow-READER half of the slow-loris the
# read bound exists to stop. Deliberately the shutdown grace rather than a new per-connection knob.
# An MLLP ACK is engine-generated and receipt-sized (`InboundHandler` returns a `str`, never a
# partner-sized body), so there is nothing to size an operator budget against; and reusing
# `receive_timeout` would be worse than useless, since its documented `None`/`0` = "no timeout" would
# restore the unbounded drain through a supported setting. The HTTP listener bounds its
# `202`-on-receipt write by this same constant for the same reason (`http_listener._drain_budget`).
# Named apart from the grace it equals because the two answer different questions — how long one ACK
# may take to leave, versus how long teardown waits for in-flight handlers — and a test that bounds
# one must not silently shrink the other.
_ACK_DRAIN_GRACE = _CLIENT_SHUTDOWN_GRACE

# Seconds a TLS listener waits for a new connection to finish its handshake (BACKLOG #1606).
# asyncio's own default of 60 s was the only bound on it before, so a peer that opened sockets and
# never sent a ClientHello could hold each one that long. A handshake is a few round trips of
# engine-fixed work, so 10 s is generous even across a slow WAN hop.
# A constant rather than a per-connection setting, for the reason `_ACK_DRAIN_GRACE` gives: there is
# no feed-shaped traffic to size it against, and a setting would carry the `None`/`0` = "off" spelling
# every cap here accepts, which would restore the unbounded window through a supported value.
# **This bounds how LONG an unhandshaken socket lives; the caps bound how MANY.** The listener
# admits each socket in plain TCP before its handshake: on the stdlib loop it upgrades an admitted
# socket itself (see `_on_tls_accept`), and on any other loop, uvloop included, it runs its own
# accept loop and hands an admitted socket to the loop's TLS layer (see `_AcceptingServer`). So
# `source_ip_allowlist`, `max_connections` and `max_connections_per_host` all act BEFORE the
# handshake, and a socket in its handshake holds a real slot. When the bound fires, the handshake is
# aborted, the slot is given back, and the line is logged at DEBUG only, so a flood of silent
# sockets cannot fill the log.
_TLS_HANDSHAKE_TIMEOUT = 10.0

# Seconds a closed TLS connection waits for the peer's close_notify before the socket is dropped
# (BACKLOG #1606). asyncio's default is 30 s, and it runs AFTER the handler has freed the connection's
# `max_connections` slot, so a peer that never answered held each socket that long uncounted. Equal
# to the shutdown grace, and named apart from it for the reason `_ACK_DRAIN_GRACE` gives: shortening
# teardown in a test must not silently shorten this too. On the stdlib loop stop() does not wait
# for it, and on any other loop it can; see stop().
_TLS_SHUTDOWN_TIMEOUT = _CLIENT_SHUTDOWN_GRACE

#: Characters of a negative acknowledgment's MSA-3 that reach the :class:`NegativeAckError` message
#: (BACKLOG #1576). MSA-3 is *Text Message* — a human-readable reason for the rejection — and the
#: consumers of it are a log line, a dead-letter row's ``last_error`` and an alert, each of which
#: redacts and then truncates to :data:`~messagefoundry.redaction._DEFAULT_LIMIT` (200) anyway. Five
#: times that is room for a peer to name the offending segment and then some. At least MSA-1, MSA-2
#: and the sent MSH-10 share the bound through :func:`_bounded_ack_field`; MSA-3 is the field it was
#: sized for.
#:
#: **The bound belongs here rather than only downstream because the length is the PEER's to choose.**
#: ``receive_max_bytes`` caps the ACK frame, not this field inside it, so MSA-3 arrives sized to the
#: frame cap — 16 MiB by default — and redaction is a linear event-loop scan that would be charged all
#: of it. Bounding at the read keeps the peer's string out of the exception text, the store write and
#: the log, not merely out of the scan.
_MAX_NAK_DETAIL_CHARS = 1024

#: MSA-3 of the NAK an MLLP listener sends when its inbound handler faults (BACKLOG #1619). Fixed and
#: value-free: it names no exception, because the fault's text can carry message content.
_HANDLER_FAILURE_NAK_TEXT = "message not accepted: internal error, retry later"

#: How much of a faulted frame is read to find the MSH segment its NAK echoes (BACKLOG #1619). A
#: header longer than this is not echoed; the NAK then carries the header defaults.
_NAK_HEADER_SCAN_BYTES = 64 * 1024


def _bounded_ack_field(value: str | None) -> str:
    """A field another party sizes, bounded for the exception message it is about to be written into
    (BACKLOG #1576, #1847, #5991).

    One helper for the fields that reach a raise -- at least MSA-1, MSA-2 and MSA-3, and the sent
    MSH-10 beside MSA-2, which a Handler may copy from an inbound sender's header -- so they cannot
    drift: adding the bound to MSA-3 and leaving MSA-2 beside it is the shape #1576 arrived in, MSA-1
    was the one left after that (#1847), and the sent MSH-10 the one after that (#5991).
    ``clamp_untrusted`` and not a slice -- cutting at an arbitrary offset strands a fragment under the
    redactor's thresholds and walks the identifier into the log downstream."""
    return clamp_untrusted(value or "", window=_MAX_NAK_DETAIL_CHARS)


#: What ends a connect-per-send delivery without being a delivery failure: a cancellation (an engine
#: stop, a reload swap) or an interpreter exit. Such a send closes its socket at once rather than await
#: the bounded close (BACKLOG #6980). ``GeneratorExit`` is left out: a coroutine closed at loop
#: teardown usually finds the loop closed, where ``abort`` itself raises.
_ABANDONED: tuple[type[BaseException], ...] = (
    asyncio.CancelledError,
    KeyboardInterrupt,
    SystemExit,
)


#: The prefix of the retryable DeliveryError a well-formed ACK naming another message's control id
#: raises (BACKLOG #82, #5681). The persistent lane keys its discard reason on it. A plain
#: DeliveryError rather than a subclass, so the error class operators and alert rules see is
#: unchanged.
_ACK_MISMATCH = "ACK control-id mismatch"


#: A segment break in a payload not yet normalized (``normalize`` maps both to ``\r``).
_LINE_BREAK = re.compile(r"[\r\n]")


def _outgoing_control_id(payload: str) -> str | None:
    """MSH-10 of an outgoing payload, read from its MSH segment alone (BACKLOG #4905).

    MSH-10 lives in the header, so parsing the whole body to read it was both waste and a hole: a
    body over a :meth:`Peek.parse` cap (16 MiB, 10,000 segments, the escape budget) raised
    ``HL7PeekError`` although its MSH-10 was readable, and correlation switched off. The slice runs
    up to the first line break after the leading ``MSH``, keeping anything before it, so the parser
    sees the same header the whole-body parse would have, and nothing past the header is copied.

    ``None`` for a payload that does not lead with ``MSH``: it is not HL7 and has no MSH-10, which
    the whole-body parse refused too. Raises ``HL7PeekError`` only where an MSH-led header cannot be
    read, so a caller may treat every such raise as a delivery check switched off."""
    if not starts_with_msh(payload):
        return None
    # Leading whitespace holds no "MSH", so the first one is the header's own.
    brk = _LINE_BREAK.search(payload, payload.find("MSH") + 3)
    if brk is not None:
        payload = payload[: brk.start()]
    return Peek.parse(payload).control_id


# --- posture-keyed cleartext-hop refusal (#200, ADR 0092) --------------------------------------
#
# The raw-TCP / DIMSE / plain-FTP outbound transports carry PHI over a hop with NO TLS (mllp/dicom/tcp/x12
# when tls is off) or no TLS option at all (anonymous-ftp). Off-loopback that is cleartext PHI on the
# wire, and it was UNGUARDED before #200. `InsecureHopGuard` consumes the ONE pure authority
# (`config.tls_policy.insecure_hop_disposition`) so every raw transport decides identically — refuse a
# production-PHI cleartext hop, warn on a non-production PHI hop, allow a loopback / synthetic /
# per-connection-attested hop. It lives here (the raw-TCP hub tcp.py/x12.py already import from) and is
# imported by dicom.py/remotefile.py too, so the gradient is applied in exactly one place, never re-forked.


#: The cause and remedy an :class:`InsecureHopGuard` refusal carries when no hop posture was stamped
#: for the build (BACKLOG #4527). Not every guarded cell has a TLS setting, so none is named; the
#: acceptance lever is named for an outbound only, since an inbound cannot declare it.
_UNSTAMPED_HOP_REFUSAL = (
    "no hop posture was stamped for this build, so the hop is judged as at "
    "[security].enforcement = enforce. Pass the instance's posture to the engine (hop_posture= on "
    "Engine or RegistryRunner, posture= on build_check_registry, ai_settings= on "
    "create_managed_app), or build the connector directly inside tls_policy.active_hop_posture "
    "with it. Otherwise, on an outbound whose hop is cleartext, declare cleartext_accepted=true with "
    "a cleartext_reason; or, where the hop is secure by means the engine cannot see, declare "
    f"{HOP_ATTESTATION_LEVER} on the connection"
)


@dataclass(frozen=True, slots=True)
class InsecureHopGuard:
    """A captured cleartext-hop refusal decision for one outbound connector (#200, ADR 0092).

    Built once at connector construction via :meth:`capture`, which snapshots the active hop posture
    (:func:`~messagefoundry.config.tls_policy.current_hop_posture`). :meth:`enforce_construction` is the
    ENFORCED gate. It fires wherever the derived posture is stamped, and refuses an enforcing cleartext
    hop there: inside ``build_check`` (``messagefoundry check`` / dry-run / reload), and in the runner's
    live builds when ``serve`` starts the graph, which stamp the same posture (there a refusal fails
    that connection alone, ADR 0031). ``serve`` runs no ``build_check`` pre-flight of its own; the live
    build is the check (vault BACKLOG #3514). :meth:`assert_send` is the zero-I/O send-time backstop at
    the byte crossing. **Both fail closed when the posture is unstamped** (``None``, such as a direct
    test build or an embedding that stamps none): the hop is judged as at ``[security].enforcement =
    enforce``, so an off-box cleartext hop with no attestation or acceptance is refused, and the
    refusal names the missing posture and the remedy (BACKLOG #4527)."""

    host: str
    port: int
    cell: str
    description: str
    attested: bool
    attested_reason: str | None
    posture: HopPosture | None
    # ADR 0153 decision 2: the operator's declaration that THIS hop is cleartext, is not secure, and
    # that is accepted. Distinct from `attested` above, which claims the opposite (the hop IS secure by
    # means the engine cannot see) — never fuse the two, the audit trail exists to tell them apart.
    cleartext_accepted: bool = False
    cleartext_reason: str | None = None
    # The DECLARING connection's name. It is what makes the acceptance audit record actionable: `cell`
    # is a static family label, so with two outbounds to the same host an auditor could otherwise not
    # tell which declaration produced the crossing.
    connection: str | None = None

    @classmethod
    def capture(
        cls,
        *,
        host: str,
        port: int,
        cell: str,
        description: str,
        attested: bool,
        attested_reason: str | None,
        cleartext_accepted: bool = False,
        cleartext_reason: str | None = None,
        connection: str | None,
    ) -> InsecureHopGuard:
        """Snapshot the decision inputs + the active hop posture for a cleartext outbound hop. ``cell`` is
        a short PHI-free label of the crossing; ``description`` explains the hop (scheme only — never a
        credential or a body)."""
        return cls(
            host=host,
            port=port,
            cell=cell,
            description=description,
            attested=attested,
            attested_reason=attested_reason,
            cleartext_accepted=cleartext_accepted,
            cleartext_reason=cleartext_reason,
            connection=connection,
            posture=current_hop_posture(),
        )

    def _posture(self) -> HopPosture:
        """The captured posture, or the fail-closed enforcing one when none was stamped (BACKLOG
        #4527), as the HTTP family's guard and this module's inbound CA check already do. Not every
        posture-keyed cell here does: the RevocationHopGuard MLLPDestination builds does nothing
        with no posture."""
        return HopPosture.fail_closed(enforcing=None) if self.posture is None else self.posture

    def _refusal_detail(self) -> str:
        """:meth:`_detail`, plus the cause and the remedy where the refusal comes from a missing
        posture rather than from this instance's own enforcement level (BACKLOG #4527)."""
        if self.posture is not None:
            return self._detail()
        return f"{self._detail()}; {_UNSTAMPED_HOP_REFUSAL}"

    def _disposition(self, posture: HopPosture) -> HopDisposition:
        return insecure_hop_disposition(
            enforcing=posture.enforcing,
            is_loopback_hop=is_loopback_hop_host(self.host),
            hop_attested=self.attested,
            # ADR 0153: the data label is gone, and with it the blunt global MEFOR_ALLOW_INSECURE_TLS
            # escape — a cleartext hop is now crossed only on-box, on an attestation, on a per-connection
            # acceptance, or under a non-enforcing dial.
            cleartext_accepted=self.cleartext_accepted,
        )

    def _detail(self) -> str:
        return f"{self.description} to {self.host}:{self.port} (no verified TLS on the hop)"

    def enforce_construction(self) -> None:
        """The ENFORCED construction gate: raise
        :class:`~messagefoundry.config.tls_policy.InsecureHopRefused` on an unattested, unaccepted
        enforcing cleartext hop, loud-log (+ audit the attestation / the acceptance) on a warned hop,
        allow the rest. An unstamped posture (``None``) is judged as enforcing; see the class
        docstring."""
        posture = self._posture()
        disposition = self._disposition(posture)
        # Audit an attestation that SUPPRESSED a would-be enforcing refusal (ADR 0092 decision 3): the
        # disposition is ALLOW only because `tls_hop_attested` fired before the REFUSE arm. The
        # `posture.is_phi` conjunct this branch used to carry went with ADR 0153 — the authority no
        # longer reads the label, so gating the audit on it would silence the record for exactly the
        # hops that newly depend on the attestation.
        if (
            disposition is HopDisposition.ALLOW
            and self.attested
            and posture.enforcing
            and not is_loopback_hop_host(self.host)
        ):
            log_attested_crossing(
                logger,
                crossing="insecure hop crossed",
                connection=self.connection,
                detail=f"{self.cell}: {self._detail()}",
                reason=self.attested_reason,
                declaration="tls_hop_attested",
            )
        enforce_insecure_hop(
            disposition,
            message=self._refusal_detail()
            if disposition is HopDisposition.REFUSE
            else self._detail(),
            cell=self.cell,
            connection=self.connection,
            # ADR 0153 decision 2: an ACCEPTED cleartext hop is recorded at EVERY construction, not just
            # warned — an accepted risk that stops being visible has stopped being accepted. Only wired
            # when the acceptance is what produced the WARN, so a merely non-enforcing instance does not
            # manufacture acceptance records for hops nobody declared.
            audit_sink=(
                cleartext_acceptance_audit_sink(self.cleartext_reason, connection=self.connection)
                if disposition is HopDisposition.WARN and self.cleartext_accepted
                else None
            ),
        )

    def assert_send(self) -> None:
        """Zero-I/O send-time backstop: re-assert the captured decision at the byte crossing (defense in
        depth against a reload / per-message routing PHI around the construction-only gate). Raises
        :class:`~messagefoundry.config.tls_policy.InsecureHopRefused` on REFUSE; silent otherwise (the
        construction gate already logged any WARN, so re-warning per message would flood the log). An
        unstamped posture (``None``) is judged as enforcing, as at construction."""
        if self._disposition(self._posture()) is HopDisposition.REFUSE:
            raise InsecureHopRefused(
                f"{hop_name_prefix(self.connection)}{self.cell}: {self._refusal_detail()}"
            )

    def assert_delivery(self, *, connector: str) -> None:
        """:meth:`assert_send` for a delivery, with the refusal classified (BACKLOG #5719, #5718).

        The raw :class:`~messagefoundry.config.tls_policy.InsecureHopRefused` is a ``ValueError``,
        which the delivery worker would file as an internal error and, under the default policy,
        dead-letter row by row. It is raised instead as the lane-stopping configuration fault
        :func:`~messagefoundry.transports.base.insecure_hop_refused` builds, as the HTTP family's
        ``assert_delivery_url`` raises it."""
        try:
            self.assert_send()
        except InsecureHopRefused as exc:
            raise insecure_hop_refused(exc, connector=connector) from exc


def _set_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
    """Disable Nagle's algorithm on the underlying TCP socket.

    MLLP is a small-frame request-response protocol (write one framed message, drain, block on the
    ACK). With Nagle on, a small write that has no unacked data outstanding is held until the peer's
    delayed-ACK timer fires, so the request-response round-trip eats a ~tens-of-ms stall per exchange
    — crippling on the ADR 0067 persistent path where every delivery is one tiny frame each way. This
    also covers the underlying TCP socket under TLS (the option lives on the raw socket). Best-effort:
    a missing socket or an OS that rejects the option is harmless (framing correctness is unaffected).
    """
    sock = writer.get_extra_info("socket")
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


# --- per-outbound encoding-character override (Corepoint -override parity) ----

#: The five MSH delimiter characters, in MSH order: MSH-1 (field separator) then the four MSH-2
#: characters (component, repetition, escape, subcomponent). A target set for an outbound re-encode.
EncodingCharacters = tuple[str, str, str, str, str]

#: The number of characters an ``encoding_characters`` override must carry (MSH-1 + 4 MSH-2 chars).
_ENCODING_CHARS_LEN = 5


def parse_encoding_characters(value: str) -> EncodingCharacters:
    """Validate an ``encoding_characters`` override and split it into its five MSH delimiters.

    ``value`` is the MSH-1 field separator followed by the four MSH-2 characters
    (component, repetition, escape, subcomponent) — e.g. the HL7 default ``"|^~\\&"``. Fails **loud**
    (``ValueError``) on a bad value rather than silently shipping a malformed header: it must be exactly
    five characters and all five must be distinct (HL7 forbids reusing a delimiter for two roles — a
    collision would make the message ambiguous to the receiver). Called once at connector build so a bad
    config is caught at dry-run / ``check`` time, not per delivery."""
    if not isinstance(value, str) or len(value) != _ENCODING_CHARS_LEN:
        raise ValueError(
            f"encoding_characters must be exactly {_ENCODING_CHARS_LEN} characters "
            "(MSH-1 field separator + the 4 MSH-2 chars: component, repetition, escape, subcomponent), "
            f"got {value!r}"
        )
    if len(set(value)) != _ENCODING_CHARS_LEN:
        raise ValueError(
            f"encoding_characters {value!r} reuses a delimiter — all five (field, component, "
            "repetition, escape, subcomponent) must be distinct"
        )
    # Index explicitly rather than unpack the str (mypy disallows str-unpacking) — the five characters
    # are MSH-1 then the four MSH-2 chars, in order.
    return value[0], value[1], value[2], value[3], value[4]


def reencode_delimiters(payload: str, target: EncodingCharacters) -> str:
    """Re-serialize ``payload`` (an HL7 v2 message) with the ``target`` MSH delimiters.

    The message is parsed with its **own** current delimiters (read from its MSH-1/MSH-2, never assumed
    to be ``|^~\\&``), then re-joined with the target field/component/repetition/subcomponent separators
    and a rewritten MSH-1/MSH-2 — so a downstream re-parse sees the same logical fields under the new
    delimiters. This is the "parse → set new MSH-1/MSH-2 → re-encode" contract, done by re-joining the
    parse tree rather than by string-slicing the raw bytes.

    **Every leaf reads the same under the target set as it did under the source set** (ADR 0206 rule
    4). A target delimiter that sits literally in a leaf is escaped with the target escape character.
    A separator escape (``\\F\\``, ``\\S\\``, ``\\R\\``, ``\\T\\``, ``\\E\\``) names a delimiter of
    the set it is read under, so it is decoded against the source set and re-escaped against the
    target set; other escapes (``\\H\\``, ``\\Xhh\\`` and the rest) keep their text under the target escape
    character. Crucially we do **not** round-trip leaves through a general ``unescape``/``escape``
    pair (python-hl7's corrupted code points above U+007F — accented/CJK names — and would silently
    mangle PHI; the same quirk :class:`~messagefoundry.parsing.message.Message` avoids): a character
    above U+007F is never touched. When the target set equals the source set, leaves are
    byte-identical.

    Raises :class:`ValueError` if ``payload`` is not parseable HL7 (no MSH / malformed header), so the
    caller can fail the delivery loud instead of framing a corrupted message, and
    :class:`~messagefoundry.parsing._builtin_hl7.DelimiterRewriteRefused` (a ``ValueError``) for a
    value the target delimiters cannot carry as data."""
    field_sep, comp, rep, esc, sub = target
    try:
        return reencode_with_separators(payload, (field_sep, comp, rep, sub, esc))
    except DelimiterRewriteRefused:
        raise  # its own fixed text says why; it is not a parse failure
    except (IndexError, ValueError) as exc:
        # ValueError covers HL7ParseError (no leading MSH/FHS/BHS, or a header too truncated to read
        # MSH-1/MSH-2: "MSH", "MSH\rPID|1", "MSH|\rPID|1"; BACKLOG #1601) and a header whose own
        # separators repeat. IndexError is defensive. A non-HL7 body simply cannot be
        # delimiter-rewritten — surface it, don't corrupt. safe_exc names the type.
        raise ValueError(
            f"cannot re-encode delimiters: payload is not parseable HL7 ({safe_exc(exc)})"
        ) from exc


# --- destination -------------------------------------------------------------


def _tls_label(family: str, name: str) -> str:
    """A TLS refusal's label: the family, with the connection's name when the caller passed one, as
    the runner does, so an operator with several such connections knows which one to fix. A direct
    build with no name keeps the bare family label (vault BACKLOG #3514)."""
    return f"{family} {name!r}" if name else family


def _mllp_ssl_context(
    s: Mapping[str, Any],
    *,
    server: bool,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
    name: str = "",
    listener_family: str = "MLLP listener",
    destination_family: str = "MLLP destination",
    on_client_ca: Callable[[str], None] | None = None,
) -> ssl.SSLContext | None:
    """Build the per-connection MLLP ``SSLContext`` (WP-13b, ADR 0002), or ``None`` when ``tls`` is off.

    Built once in the connector ``__init__`` (a bad cert/key fails at build, like LDAPS). TLS 1.2+ floor.
    **Inbound** (``server=True``): present ``tls_cert_file``/``tls_key_file`` as the server identity;
    ``tls_ca_file`` opts into mTLS (require + verify a client cert). **Outbound** (``server=False``):
    verify the peer's cert against ``tls_ca_file`` (or the system trust store) with hostname checking,
    and optionally present ``tls_cert_file`` for mTLS. ``tls_verify=False`` (outbound) is MITM-able and
    refused unless ``weakened_tls_escape_permitted_here()``: ``MEFOR_ALLOW_INSECURE_TLS`` set on an
    instance at ``[security].enforcement = warn``. (The store's weakened TLS is no longer like this:
    it refuses at every posture, vault BACKLOG #3533 item 2.) A hop it lets through logs a loud
    warning.

    ``trust_anchor_policy`` (#190, ADR 0093, OUTBOUND verify path only) supplies the instance ``[tls]``
    internal-CA fallback: when the connection names no ``tls_ca_file`` of its own, an internal hop
    verifies against the org internal CA per the resolved anchor (``system``/``augment``/``pinned``).
    ``None`` (a direct test build) keeps the historical ``create_default_context(cafile=…)`` trust
    store. It only chooses WHICH roots verify the peer — it never touches the ``tls_verify=false``
    refusal below — so the internal CA can never bypass verification.

    ``tls_key_password`` decrypts a passphrase-encrypted private key (``env()``-sourced, mirroring the
    API listener's ``MEFOR_API_TLS_KEY_PASSWORD``); ``None`` (the default) loads an unencrypted key
    exactly as before.

    ``name`` is the connection's, for the inbound CA's messages and audit label (BACKLOG #1142),
    and for the TLS refusal labels below (vault BACKLOG #3514), as the DICOM destination's suite
    refusal does. Not every refusal names it yet: at least a certificate or key load failure here,
    the DICOM listener's labels and the DICOM destination's pin refusal do not.
    ``listener_family`` names the listener in those labels: the inbound HTTP listener builds its
    context here too, and passes its own. ``destination_family`` names the outbound the same way:
    the raw-TCP and X12 destinations build their client context here too (BACKLOG #311).

    ``on_client_ca`` (inbound mTLS only) is called once with the exact ``cadata`` text the context
    loaded as its client trust store. The inbound HTTP listener passes it to index which loaded CA
    issued each client certificate (vault BACKLOG #2287), and so does the MLLP listener when it sets
    ``tls_client_subjects`` (BACKLOG #4907). Handing over the loaded bytes, rather than the path, is
    the point: a second read of ``tls_ca_file`` could see a swapped file. ``None``, the default,
    changes nothing."""
    # Read strictly, before the pin check, whose inbound arm reads tls by truthiness and whose
    # outbound arm reads "" as off, so a non-bool is refused as itself rather than as an unread pin:
    # bool("false") is True (vault BACKLOG #3234). The destination's tls_allow_expired is read here
    # too, so it is refused with tls off.
    tls = flag_from_settings(s, "tls")
    allow_expired = False if server else flag_from_settings(s, "tls_allow_expired")
    refuse_an_unread_ca_pin(
        s,
        inbound=server,
        connector=_tls_label(listener_family if server else destination_family, name),
    )
    if not tls:
        return None
    cert, key, ca = s.get("tls_cert_file"), s.get("tls_key_file"), s.get("tls_ca_file")
    # Passphrase for an encrypted private key (both directions). None => unencrypted key, the prior behavior.
    # load_connection_cert_chain checks the key's wrap first (BACKLOG #1352, #1171): a weak wrap, or an
    # encrypted key with NO passphrase, is refused at build time (surfaced by dry-run / `check`) and never
    # reaches OpenSSL's blocking TTY prompt -- there is no TTY under a service account / in a container.
    # It still passes the empty-bytes callback for a missing passphrase, as the backstop.
    key_password = s.get("tls_key_password")
    if server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not cert:
            raise ValueError(
                f"{_tls_label(listener_family, name)}: tls=true requires tls_cert_file "
                "(the server identity)"
            )
        load_connection_cert_chain(ctx, cert, key, key_password)
        if ca:  # opt-in mTLS: require + verify a client cert against this trust anchor
            # BACKLOG #1142, slice 3: the CA's pin, ACL, path and PEM checks, then load the bytes
            # they read. cafile= would open the file again, and a file swapped between the two
            # reads would admit a forged client certificate. Outside the construction gate (no
            # posture stamped) the check enforces, as every posture-keyed cell here fails closed.
            posture = current_hop_posture()
            cadata = inbound_ca_cadata(name, s, enforcing=posture is None or posture.enforcing)
            ctx.load_verify_locations(cadata=cadata)
            ctx.verify_mode = ssl.CERT_REQUIRED
            if on_client_ca is not None:
                on_client_ca(cadata)
            # Opt-in revocation (#1005). AFTER the CA load, because the CRL goes into the same
            # trust store. Only meaningful under mTLS -- with no client cert required there is
            # nothing to revoke. Covers the inbound HTTP listener too: it calls this builder
            # (http_listener.py), so one wiring serves two listeners. The whole client chain is
            # checked, as on the API listener, so a revoked intermediate CA refuses the clients
            # under it, and a loaded client CA with no CRL of its own refuses here (vault BACKLOG
            # #5511; harden_crl_check says why).
            if crl := s.get("tls_crl_file"):
                harden_crl_check(
                    ctx, str(crl), setting=f"inbound connection '{name}' tls_crl_file", chain=True
                )
        harden_kex_groups(ctx)  # pin approved key-exchange groups where supported (ASVS 11.6.2)
        # Narrow first, assert last, both spelled here -- do NOT fold them into one call; see
        # apply_connection_tls_ciphers. Unset (the default) narrows to the approved AEAD suites
        # (BACKLOG #300, the ADR 0188 amendment); set, to the operator's validated string.
        listener = _tls_label(listener_family, name)
        apply_connection_tls_ciphers(ctx, s, connector=listener)  # opt-in per-hop suite list
        harden_cipher_suites(ctx, connector=listener)  # assert forward secrecy (ASVS 12.1.2)
        harden_verify_flags(ctx)  # strict RFC 5280 validation of any mTLS client cert (ASVS 12.1.4)
        return ctx
    # Outbound (client): verify the server cert unless explicitly — and loudly — disabled. #200 (ADR
    # 0092 decision 2): the escape is CLAMPED to non production-PHI (weakened_tls_escape_permitted_here),
    # so tls_verify=false can no longer be silenced by MEFOR_ALLOW_INSECURE_TLS on a prod-PHI instance —
    # matching the plaintext-MLLP InsecureHopGuard. Off the construction gate (unstamped) the escape is
    # refused since vault BACKLOG #2354; it used to be honoured there unclamped.
    verify = bool_setting(s, "tls_verify", default=True)
    if not verify and not weakened_tls_escape_permitted_here():
        raise ValueError(
            f"{_tls_label(destination_family, name)}: tls_verify=false disables server-certificate "
            "verification (MITM risk). Use a trusted CA (tls_ca_file), or set "
            f"{INSECURE_TLS_ESCAPE_ENV}=1 on an instance at "
            "[security].enforcement = warn to allow it on a trusted-network bind (the escape has no "
            "effect while enforcing, the default, or with no posture)."
        )
    # #190 (ADR 0093): resolve the trust anchor — the connection's own tls_ca_file wins verbatim, else an
    # internal hop may anchor on the [tls] internal CA. Only the VERIFY path uses the policy; the
    # tls_verify=false branch below stays CERT_NONE, reached only through the clamped escape above,
    # and takes the empty policy. Every arm loads through the anchor for the named refusal (vault #2370).
    anchor = resolve_trust_anchor(
        connection_ca_file=str(ca) if ca else None,
        host=str(s.get("host", "127.0.0.1")),
        policy=trust_anchor_policy
        if verify and trust_anchor_policy is not None
        else TrustAnchorPolicy(),
        connection=name or None,
    )
    ctx = build_verifying_client_context(anchor)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if verify:
        ctx.check_hostname = bool_setting(s, "tls_check_hostname", default=True)
        if not ctx.check_hostname:  # ASVS 12.3.2: a recorded loosening, never a silent one
            warn_hostname_check_off(
                connector=destination_family, name=name, host=str(s.get("host", "127.0.0.1"))
            )
    else:
        logger.warning(
            "%s TLS certificate verification is DISABLED (tls_verify=false, permitted by %s "
            "at [security].enforcement = warn).",
            destination_family,
            INSECURE_TLS_ESCAPE_ENV,
        )
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if cert:  # optional client identity for mTLS
        load_connection_cert_chain(ctx, cert, key, key_password)
    harden_kex_groups(ctx)  # pin approved key-exchange groups where supported (ASVS 11.6.2)
    # See the listener above: narrow first (ADR 0188), assert second, both visible here. The pair runs
    # on the tls_verify=false path too -- a hop that skips certificate verification still negotiates a
    # suite, and an operator who narrowed this connection meant that hop as much as any other.
    destination = _tls_label(destination_family, name)
    apply_connection_tls_ciphers(ctx, s, connector=destination)  # opt-in per-hop suite list
    harden_cipher_suites(ctx, connector=destination)  # assert forward secrecy (ASVS 12.1.2)
    if verify:  # skip the tls_verify=false / CERT_NONE path — nothing to validate (ASVS 12.1.4)
        harden_verify_flags(ctx)  # strict RFC 5280 validation of the server cert
        # #129 (ADR 0094): granular expiry-only relaxation — honour a partner cert whose notAfter has
        # passed while STILL validating the chain's signatures and key usage, and the hostname
        # unless tls_check_hostname=false (relax_verify_expiry's WARNING says which). At least the
        # intermediates' and the trust anchor's validity periods, and a CRL's own window, go
        # unchecked too (vault BACKLOG #5089). Opt-in per connection (default False = byte-
        # identical); applied on the verify path only, so it composes with (never bypasses) the
        # tls_verify=false refusal above and the #200 cleartext/verify-off hop refusals.
        if allow_expired:
            relax_verify_expiry(ctx, host=str(s.get("host", "127.0.0.1")))
    return ctx


def _rewrite_for_wire(
    payload: str, encoding_characters: EncodingCharacters | None, hl7_raw_separators: bool
) -> str:
    """``payload`` after an MLLP destination's delimiter rewrites, as its send frames it. The one
    definition for :meth:`MLLPDestination._rewrite_for_wire` and :func:`check_mllp_frame`, so a
    preview refuses what a live send refuses."""
    if encoding_characters is not None:
        # Re-encode the body with this destination's delimiters before framing. A non-HL7/
        # garbled payload can't be rewritten, nor can a value the target delimiters cannot
        # carry as data (ADR 0206 rule 4). Either is a property of the payload, so a retry
        # re-derives the same failure: it is permanent, and the worker dead-letters the row
        # at once (ADR 0204) rather than hold the lane for the retry budget. The message
        # reached neither the wire nor the peer.
        try:
            payload = reencode_delimiters(payload, encoding_characters)
        except ValueError as exc:
            raise NegativeAckError(
                f"MLLP encoding-character override failed: {exc}",
                code="reencode",
                permanent=True,
            ) from exc
    if hl7_raw_separators:
        # BACKLOG #107: re-serialize emitting the reserved structural separators as raw bytes
        # (composes after any delimiter rewrite above). A non-HL7 / unparseable payload can't be
        # rewritten; like the override above that is a property of the payload, so it is a
        # permanent failure (ADR 0204, ADR 0206) and the message reached neither wire nor peer.
        try:
            payload = emit_raw_separators(payload)
        except (ValueError, IndexError) as exc:
            # ValueError includes HL7PeekError (no leading MSH, or an over-budget escape
            # expansion). IndexError: the same truncated-header shapes that
            # reencode_delimiters maps to ValueError above (BACKLOG #1601).
            raise NegativeAckError(
                f"MLLP hl7_raw_separators emit failed (payload not parseable HL7): {safe_exc(exc)}",
                code="reencode",
                permanent=True,
            ) from exc
    return payload


def check_mllp_frame(settings: Mapping[str, Any], payload: str, *, rewrite: bool = True) -> None:
    """:meth:`MLLPDestination.check_frame` for an outbound no connector was built for, read from
    its resolved ``settings``: the dry run, which ``messagefoundry check`` and the Test Bench
    preview through, builds none (vault BACKLOG #2824). It reads the settings the destination's
    constructor reads for the check, ``encoding``, ``encoding_characters`` and
    ``hl7_raw_separators`` (as ``_dest_config`` types the last), and raises the same permanent
    :class:`NegativeAckError`. A malformed ``encoding_characters`` raises the ``ValueError`` the
    constructor would."""
    chars = settings.get("encoding_characters")
    encoding_characters = parse_encoding_characters(chars) if chars is not None else None
    raw_separators = bool(settings.get("hl7_raw_separators", False))
    body = _rewrite_for_wire(payload, encoding_characters, raw_separators) if rewrite else payload
    check_frame_bytes(MLLP_CODEC, body, settings.get("encoding", "utf-8"), transport="MLLP")


def raw_cleartext_guard(
    config: Destination, *, host: str, port: int, transport: str, description: str
) -> InsecureHopGuard:
    """The cleartext guard of a raw-TCP or X12 destination with ``tls`` off (BACKLOG #311), its
    construction gate run: it refuses the hop off-loopback unless the connection is attested or
    declares ``cleartext_accepted``, as :class:`MLLPDestination`'s does. ``transport`` names the
    guard's cell, such as ``"TCP"``. With ``tls`` on the destination builds its context with
    :func:`_mllp_ssl_context` and captures the revocation guard in its own ``__init__``, where
    ``tests/test_revocation_guard_census.py`` reads it."""
    cleartext = InsecureHopGuard.capture(
        host=host,
        port=port,
        cell=f"{transport} outbound",
        description=description,
        attested=config.tls_hop_attested,
        attested_reason=config.tls_hop_attested_reason,
        # ADR 0153: TRANSITIONAL since BACKLOG #311 gave this connector tls=true, as on MLLP.
        cleartext_accepted=config.cleartext_accepted,
        cleartext_reason=config.cleartext_reason,
        connection=config.name,
    )
    cleartext.enforce_construction()
    return cleartext


class MLLPDestination(DestinationConnector):
    """Send a payload to an MLLP receiver and require a positive ACK.

    Connect-per-message is the shipped default this release (``persistent=false`` — today's proven
    posture, BACKLOG #82.1 "stays off by default"): each delivery dials a fresh connection, sends its
    frame, reads one ACK, and closes (two intentional hardening deltas — see :meth:`_send_once`).

    ``persistent=true`` is the documented **opt-in** (ADR 0067): one lazily-established TCP connection
    is **reused across deliveries** — the delivery worker is the lane's single serial sender, so a
    single cached connection (not a pool) removes the per-message TCP/TLS handshake and its
    ``TIME_WAIT`` (the fix for the bench-measured ephemeral-port exhaustion at 1,500-lane rates).
    Before reusing, a cheap no-I/O liveness check (``is_closing``/buffered unsolicited bytes/
    ``at_eof``/idle/age) closes a stale socket and dials fresh **before any payload byte is
    written** — the one sanctioned internal reconnect, never charged to the message. The default flips
    to ``persistent=true`` in a subsequent release once the ADR 0067 §8 trigger is met.
    A negative ACK (MSA-1 not in the accept family) or any I/O/timeout raises
    :class:`DeliveryError`, so the pipeline retries.

    Note (at-least-once): if the payload is sent but the ACK is lost (peer closes / times
    out after receiving), the retry re-delivers — the receiver may see a duplicate. This is
    the documented at-least-once trade-off; outbound receivers must be idempotent. Enabling
    connection reuse (``persistent=true``) makes that window *more frequent*, not new (a write onto
    a dead cached connection can "succeed" into the TCP buffer and only fail at drain/ACK-read) —
    the reuse-time check and ``idle_timeout_seconds`` bound it, and there is **no internal resend
    loop** in either mode.
    """

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # Refuse a missing/blank host rather than invent one, for the reason spelled out in full on
        # TcpDestination.__init__: a defaulted peer would dial THIS machine, and where the same engine
        # runs a listener on that port the delivery would succeed into its own intake rather than
        # failing. `_mllp_ssl_context` below carries its own `s.get("host", "127.0.0.1")` defaults;
        # this refusal runs first, so those become unreachable through the destination path.
        host = s.get("host")
        if not isinstance(host, str) or not host:
            raise ValueError("MLLP destination requires a 'host' setting (the downstream peer)")
        self.host: str = host
        self.port: int = port_setting(s["port"], transport="MLLP destination")
        self.timeout: float = float_setting(
            s.get("timeout_seconds", 30.0), knob="timeout_seconds", transport="MLLP destination"
        )
        self.connect_timeout: float = float_setting(
            s.get("connect_timeout", 10.0), knob="connect_timeout", transport="MLLP destination"
        )
        self.encoding: str = s.get("encoding", "utf-8")
        # Per-outbound frame cap. This bounds ONLY the ACK-read decoder (the reply we read back); the
        # OUTGOING frame written by send() is deliberately UNCAPPED (frame() never truncates), so a
        # re-attached very-large document (#149, ADR 0105 Phase 1b — a base64 PDF spliced back into
        # OBX-5.5 for an inline MDM) or a Handler-built large MDM streams inline to a receiver that does
        # not cap the frame (Epic). Raise/lower it per outbound only to bound a partner's ACK size; a
        # None/0 disables the ACK cap entirely (`max_frame_bytes=0`).
        self.max_frame_bytes: int | None = positive_cap(
            s.get("max_frame_bytes", DEFAULT_MAX_FRAME_BYTES),
            int,
            knob="max_frame_bytes",
            transport="MLLP destination",
        )
        # ADR 0067: persistent outbound connection. Shipped OPT-IN this release (default OFF): the
        # adjudicated default is connect-per-message (today's proven posture, BACKLOG #82.1 "stays off
        # by default"); persistent=true is the documented opt-in that removes the per-message
        # TIME_WAIT port pressure, with the default flip planned once the §8 trigger is met. Key absent
        # → off; the two freshness knobs follow the receive_timeout convention: None/0 in any
        # spelling = disabled, a negative = refused.
        self.persistent: bool = flag_from_settings(s, "persistent")
        self.idle_timeout_seconds: float | None = positive_cap(
            s.get("idle_timeout_seconds", 60.0),
            float,
            knob="idle_timeout_seconds",
            transport="MLLP destination",
        )
        self.max_connection_age_seconds: float | None = positive_cap(
            s.get("max_connection_age_seconds"),
            float,
            knob="max_connection_age_seconds",
            transport="MLLP destination",
        )
        # BACKLOG #117 (ADR 0124): fire-and-forward. When True, send() writes + drains and finalizes
        # the delivery on the successful TCP write — it reads NO ACK and validates NO MSA-1
        # (at-most-once-confirmation; there is no NAK-/timeout-driven retry). Default False = today's
        # ACK-waiting behavior, byte-identical. Composes with persistent (the no-ack persistent path
        # is SIMPLER — no reply frame to read, no desync guard). Mutually exclusive with
        # capture_response/reingress_to (nothing to capture) and MLLP-only — both rejected at wiring.
        self.no_ack: bool = flag_from_settings(s, "no_ack")
        # The cached connection + freshness stamps (monotonic clock — a wall-clock jump must not
        # expire a healthy socket). Cached only after a FULLY successful transaction (including a
        # NAK — a complete request/response on a healthy transport); any transport failure discards
        # it so a socket in an unknown framing state can never bleed a late ACK into the next send.
        self._conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        self._last_used = 0.0
        self._established_at = 0.0
        # Fail-loud invariant guard (no lock — a lock would silently mask the violation): the
        # delivery worker is the lane's single serial sender, so concurrent send() is a pipeline bug.
        self._sending = False
        self._closed = False
        #: Reconnects observed (stale-detect, post-error discard, desync guard) — log-only in v1.
        self.reconnects: int = 0
        # #136 (ADR 0065 amendment): the cosmetic "Waiting for Reply" side-band marker + its pre-display
        # delay. `_waiting_since` (monotonic) is stamped around the ACK read and cleared when it resolves;
        # `waiting_for_reply(now)` reports True only once `waiting_display_delay` has elapsed. DISPLAY ONLY
        # — no delivery-path effect, and stamped ONLY around an ACK read that actually happens (so a
        # future no-ack mode, #117, never sets it). The delay is independent of `timeout_seconds`/pacing.
        self.waiting_display_delay: float = config.waiting_display_delay
        self._waiting_since: float | None = None
        # Per-outbound delimiter override (Corepoint -override parity): None = ship the payload as-is
        # (byte-identical, the default). A set value is validated NOW (at build) so a malformed override
        # fails at dry-run / `check`, not per delivery; it is applied in send() before framing.
        chars = s.get("encoding_characters")
        self.encoding_characters: EncodingCharacters | None = (
            parse_encoding_characters(chars) if chars is not None else None
        )
        # BACKLOG #107: per-outbound escape-hatch — emit reserved HL7 structural separators as RAW bytes
        # instead of \F\ \S\ \R\ \T\ escapes for a partner that cannot decode escapes. Read from the typed
        # Destination field (assembled by _dest_config from the outbound's hl7_raw_separators setting).
        # False (default) = ship the payload as-is (byte-identical); applied in send() before framing.
        self.hl7_raw_separators: bool = config.hl7_raw_separators
        # ADR 0013: when True, send() returns a DeliveryResponse carrying the application ACK (the
        # MSA/ERR the partner returned) for the delivery worker to capture. Default False → returns None,
        # byte-identical. A *read* failure (peer-close, frame-size) is never captured — it stays a
        # retryable DeliveryError; only a read-but-unparseable ACK becomes outcome='unparseable'.
        self.capture_response: bool = flag_from_settings(s, "capture_response")
        # BACKLOG #82: when True, a positive ACK (MSA-1 AA/CA) is accepted only if its MSA-2 echoes the
        # sent message's MSH-10 — a mismatched control id is a correlation failure (retryable). A reject
        # (AR/CR) naming a different, non-empty MSA-2 is one too (BACKLOG #5681). Default
        # False → no correlation, byte-identical (the sent control id is never threaded to _check_ack).
        # The sent MSH-10 is read defensively in send() (a non-HL7 / unreadable payload → skip, deliver
        # as before); MSA-2 is read separator-aware via Peek, never hardcoded delimiters.
        self.verify_ack_control_id: bool = flag_from_settings(s, "verify_ack_control_id")
        # WP-13b: per-connection outbound TLS (verify the peer). Built once here so a bad cert/CA fails
        # at build (dry-run/check), not per delivery. None when tls is off → plaintext, byte-identical.
        # #190 (ADR 0093): thread the instance [tls] internal-CA trust-anchor policy so an internal hop
        # that names no tls_ca_file of its own can verify against the org internal CA.
        self._ssl: ssl.SSLContext | None = _mllp_ssl_context(
            s, server=False, trust_anchor_policy=config.trust_anchor_policy, name=config.name
        )
        # #200 (ADR 0092): a plaintext MLLP egress (tls off) is a cleartext PHI hop — guard it on the
        # posture gradient (a production-PHI hop off-loopback is refused at the enforced construction
        # gate). None when TLS is on: a verified hop needs no cleartext guard, and the verify-off case is
        # already refused separately in _mllp_ssl_context. tls_hop_attested opts a legitimately-secure
        # hop (proxy-terminated / trusted segment) back in per-connection.
        self._hop_guard: InsecureHopGuard | None = (
            InsecureHopGuard.capture(
                host=self.host,
                port=self.port,
                cell="MLLP outbound",
                description="cleartext MLLP egress",
                attested=config.tls_hop_attested,
                attested_reason=config.tls_hop_attested_reason,
                # ADR 0153: `cleartext_accepted` crosses this hop with a loud, audited WARN. TRANSITIONAL
                # here — MLLP() supports tls=true, so the declaration should end when the peer does.
                cleartext_accepted=config.cleartext_accepted,
                cleartext_reason=config.cleartext_reason,
                connection=config.name,
            )
            if self._ssl is None
            else None
        )
        if self._hop_guard is not None:
            self._hop_guard.enforce_construction()
        # #201 (ADR 0078 amendment): a VERIFYING MLLP-over-TLS egress validates the peer cert but does no
        # OCSP/CRL revocation (stdlib ssl has none). Guard the VERIFY path only — the tls_verify=false /
        # CERT_NONE case is already refused by _mllp_ssl_context / #200, and the plaintext case by the
        # cleartext _hop_guard above — so the two gates never double-refuse one hop. A production-PHI hop
        # off-loopback is refused at the enforced construction gate unless tls_revocation_attested / the
        # blanket env opts in; loopback / synthetic / non-prod / attested stay byte-identical.
        #
        # A context that skips validity-period checks (tls_allow_expired) earns no CRL credit, so
        # the guard is told with expiry_relaxed, which drops that credit and names the relaxed
        # remedy: see skips_validity_period (owner ruling 2026-10-05; vault BACKLOG #2978 and #5089,
        # ADR 0173 §13).
        self._revocation_guard: RevocationHopGuard | None = (
            RevocationHopGuard.capture(
                host=self.host,
                cell="MLLP outbound",
                # The relaxed record says itself what the hop lacks, and a CRL there still refuses
                # a leaf it lists, so "(no revocation check)" would lead it with less than is true.
                description="verified MLLP-over-TLS egress"
                + ("" if skips_validity_period(self._ssl) else " (no revocation check)"),
                attested=config.tls_revocation_attested,
                attested_reason=config.tls_revocation_attested_reason,
                connection=config.name,
                # BACKLOG #299: the context this hop will actually hand to wrap_socket. A CRL that
                # reached it (via [tls].crl_file through the resolved anchor) sets
                # VERIFY_CRL_CHECK_LEAF, and the guard reads that flag rather than the setting --
                # so a sibling hop the same CRL never reached keeps its refusal.
                context=self._ssl,
                expiry_relaxed=skips_validity_period(self._ssl),
            )
            if self._ssl is not None and self._ssl.verify_mode is not ssl.CERT_NONE
            else None
        )
        if self._revocation_guard is not None:
            self._revocation_guard.enforce_construction()

    @staticmethod
    def _describe_error(exc: BaseException) -> str:
        """Render a transport exception with its OS-level detail. ``str(exc)`` alone is empty or
        bland exactly where it matters most (``asyncio.TimeoutError`` is ``''``; a proactor
        ``OSError`` may carry only ``winerror``) — the WS-C bench dead-lettered ~18.6k deliveries
        whose ``last_error`` ended at "failed:" while the actual cause (ephemeral-port exhaustion,
        WinError 10055-class) was invisible. Always name the type; append errno/winerror/strerror
        when they aren't already in the text, so a dead-letter is diagnosable from its own message."""
        text = str(exc)
        extras: list[str] = []
        for attr in ("winerror", "errno"):
            val = getattr(exc, attr, None)
            if val is not None and str(val) not in text:
                extras.append(f"{attr}={val}")
        strerror = getattr(exc, "strerror", None)
        if strerror and str(strerror) not in text:
            extras.append(str(strerror))
        if text:
            extras.append(text)
        name = type(exc).__name__
        return f"{name}: {' '.join(extras)}" if extras else name

    def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
        """ADR 0205 rule 1 and ADR 0209 on ``payload`` without sending it: raise the permanent
        :class:`NegativeAckError` :meth:`send` would. With ``rewrite`` it checks the payload as
        :meth:`send` frames it, after the same delimiter rewrites, which drop a frame byte at either
        end; a payload those rewrites refuse raises their permanent ``reencode`` refusal, as
        :meth:`send` does (ADR 0204, ADR 0206). Without it, the payload as given, which is how a
        batch member sits inside its envelope."""
        body = self._rewrite_for_wire(payload) if rewrite else payload
        check_frame_bytes(MLLP_CODEC, body, self.encoding, transport="MLLP")

    def _rewrite_for_wire(self, payload: str) -> str:
        """``payload`` after this destination's delimiter rewrites, as :meth:`send` frames it. A
        payload the rewrites refuse is a permanent :class:`NegativeAckError` with code
        ``reencode``; :meth:`send` and :meth:`check_frame` share this, so a shadow outbound refuses
        what a live send refuses."""
        return _rewrite_for_wire(payload, self.encoding_characters, self.hl7_raw_separators)

    def waiting_for_reply(self, now: float) -> bool:
        """#136 (ADR 0065 amendment): whether this outbound is currently AWAITING an MLLP ACK and at
        least ``waiting_display_delay`` has elapsed since the send began. DISPLAY ONLY — read off the
        event loop by the API's connections view via ``RegistryRunner.outbound_waiting_for_reply``.
        ``now`` is a monotonic clock (the same clock ``_waiting_since`` was stamped with). False whenever
        no ACK read is in flight (including a future no-ack mode that never stamps the marker)."""
        since = self._waiting_since
        return since is not None and (now - since) >= self.waiting_display_delay

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | None:  # metadata (#68): unused — no per-message header knob here
        # ADR 0067 §2.5: the worker-per-lane structure already serializes send(); ASSERT it rather
        # than trust it. A re-entrant/concurrent send() on one instance would interleave two frames
        # on one socket — a pipeline-invariant bug that must fail loud (it lands in the delivery
        # worker's internal-error path), not be silently serialized by a lock.
        if self._sending:
            raise RuntimeError(
                "MLLPDestination.send() called concurrently on one instance — the delivery worker "
                "must be the lane's single serial sender (per-lane FIFO invariant, ADR 0067)"
            )
        # A send that reaches a connector aclose() already closed (a reload swapped it out) retries on
        # the replacement. Checked before the hop guard, whose refusal now stops the lane, so a stale
        # guard on a replaced connector never stops a lane its replacement would deliver on (#5719).
        if self._closed:
            raise closed_connector_error("MLLP", self.host, self.port)
        self._sending = True
        try:
            if self._hop_guard is not None:
                # Zero-I/O byte-crossing backstop (#200): assert the cleartext hop is still permitted
                # before any payload byte leaves the box (defense in depth against a reload routing PHI
                # around the construction-only gate). A refusal is a lane-stopping configuration
                # fault, never an internal error (BACKLOG #5719).
                self._hop_guard.assert_delivery(connector="MLLP")
            payload = self._rewrite_for_wire(payload)
            # ADR 0205 rule 1: frame once, before any dial; the four paths below only write bytes.
            wire = frame_for_delivery(MLLP_CODEC, payload, self.encoding, transport="MLLP")
            if self.no_ack:
                # BACKLOG #117 (ADR 0124): fire-and-forward — write + drain, no ACK read, deliver on
                # the successful TCP write. Composes with persistent (reuse the cached connection).
                # Deliberately BEFORE the #82 peek below: with no ACK to read there is no MSA-2 to
                # correlate, so the outgoing-MSH-10 read would be pure waste (the two knobs are also
                # rejected together at wiring — see build_outbound_connection).
                if not self.persistent:
                    return await self._send_once_no_ack(wire)
                return await self._send_persistent_no_ack(wire)
            # BACKLOG #82: read the OUTGOING control id (MSH-10) once, off the final on-wire payload
            # (after any delimiter/raw-separator rewrite), so _check_ack can correlate it to the reply's
            # MSA-2. Off → None → no correlation (byte-identical). Defensive: a non-HL7 payload has no
            # MSH-10 to correlate, so we skip (deliver as before) rather than fail.
            sent_control_id: str | None = None
            if self.verify_ack_control_id:
                try:
                    sent_control_id = _outgoing_control_id(payload)
                except HL7PeekError as exc:
                    # BACKLOG #4905: only the header is parsed, so a whole-message cap (size,
                    # segments, escape budget) can no longer reach here, and a payload that is not
                    # HL7 returns None quietly. What does reach here is a header that leads with MSH
                    # and still cannot be read; that switches off a delivery check, so say so, by
                    # type name only.
                    logger.warning(
                        "MLLP send to %s:%s: MSH-10 read refused (%s); ACK correlation skipped",
                        self.host,
                        self.port,
                        type(exc).__name__,
                    )
                    sent_control_id = None
                except PEEK_READ_FAULTS as exc:
                    # A faulting MSH-10 read is unreadable too (BACKLOG #1594), so correlation is
                    # skipped; say so, because this silently switches off a delivery check.
                    logger.warning(
                        "MLLP send to %s:%s: MSH-10 read raised %s; ACK correlation skipped",
                        self.host,
                        self.port,
                        type(exc).__name__,
                    )
                    sent_control_id = None
            if not self.persistent:
                return await self._send_once(wire, sent_control_id)
            return await self._send_persistent(wire, sent_control_id)
        finally:
            self._sending = False

    async def _dial(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """One connection attempt (TCP + optional TLS handshake through the prebuilt context). A
        failure is a **charged** :class:`DeliveryError` carrying ``_describe_error`` detail — there is
        exactly one dial per send in every mode, never an internal connect-retry loop."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.host,
                    self.port,
                    ssl=self._ssl,
                    # SNI + (when verifying) hostname check against the configured peer host. The
                    # context is built once at __init__ and reused, so every reconnect performs a
                    # full handshake with the same CA/hostname/mTLS posture (ADR 0067 §2.7).
                    server_hostname=self.host if self._ssl else None,
                ),
                self.connect_timeout,
            )
        except (TimeoutError, OSError) as exc:
            raise DeliveryError(
                f"MLLP connect to {self.host}:{self.port} failed: {self._describe_error(exc)}"
            ) from exc
        # Kill Nagle/delayed-ACK on the request-response round-trip (see _set_tcp_nodelay). Set here on
        # every dial so both the connect-per-send (_send_once) and persistent (_send_persistent, ADR
        # 0067) paths — and every reconnect — get it.
        _set_tcp_nodelay(writer)
        return reader, writer

    async def _send_once(
        self, wire: bytes, sent_control_id: str | None = None
    ) -> DeliveryResponse | None:
        """The historical connect-per-send path (``persistent=false``) — one connection per delivery,
        closed in a finally, error text unchanged. Two deliberate deltas from the pre-ADR-0067 code,
        both hardening (ADR 0067 §2.1/AC-2): the close is *bounded* (the #55 Proactor-wedge pattern —
        legacy awaited ``wait_closed()`` forever) and the fail-loud serial-``send()`` assert in
        :meth:`send` applies to both modes. An abandoned send (a cancel) aborts the socket instead of
        awaiting the close (BACKLOG #6980, :meth:`_abort_abandoned`)."""
        reader, writer = await self._dial()
        abandoned = False
        try:
            writer.write(wire)
            await asyncio.wait_for(writer.drain(), self.timeout)
            # #136: stamp the side-band "waiting for reply" marker around the ACK read only (cleared in
            # the finally). Purely observational — the read itself is unchanged.
            self._waiting_since = time.monotonic()
            try:
                ack_bytes = await asyncio.wait_for(self._read_ack(reader), self.timeout)
            finally:
                self._waiting_since = None
        except TimeoutError as exc:
            raise DeliveryError("MLLP timed out waiting for ACK") from exc
        except OSError as exc:
            raise DeliveryError(f"MLLP I/O error: {self._describe_error(exc)}") from exc
        except _ABANDONED:
            abandoned = True
            self._abort_abandoned(writer)
            raise
        finally:
            if not abandoned:
                await self._close_bounded(writer)
        return self._check_ack(ack_bytes, sent_control_id)

    async def _send_once_no_ack(self, wire: bytes) -> DeliveryResponse | None:
        """Connect-per-send fire-and-forward (``no_ack`` + ``persistent=false``, BACKLOG #117 / ADR
        0124): dial → write → drain → bounded close, with **no ACK read** and no MSA-1 validation. The
        delivery is confirmed on the successful TCP write (at-most-once-confirmation). A connect/drain
        failure is still a charged :class:`DeliveryError` (at-least-once for the write; the retry may
        duplicate — receivers stay idempotent). Returns ``None`` — there is no ACK to capture
        (``capture_response`` is rejected at wiring for a no-ack outbound)."""
        _reader, writer = await self._dial()
        abandoned = False
        try:
            writer.write(wire)
            await asyncio.wait_for(writer.drain(), self.timeout)
        except TimeoutError as exc:
            raise DeliveryError("MLLP timed out draining the write (no-ack)") from exc
        except OSError as exc:
            raise DeliveryError(f"MLLP I/O error (no-ack): {self._describe_error(exc)}") from exc
        except _ABANDONED:
            abandoned = True
            self._abort_abandoned(writer)
            raise
        finally:
            if not abandoned:
                await self._close_bounded(writer)
        return None

    async def _send_persistent(
        self, wire: bytes, sent_control_id: str | None = None
    ) -> DeliveryResponse | None:
        """One delivery over the cached connection (ADR 0067): reuse-time liveness check →
        reconnect-before-first-byte (uncharged) → write/drain/ACK-read (any failure after ``write()``
        is charged, names its phase, and discards the connection) → re-cache on a fully-successful
        transaction (including a NAK) unless the peer left extra bytes behind (desync guard)."""
        conn = self._conn
        if conn is not None:
            reason = self._stale_reason(*conn)
            if reason is not None:
                # Reconnect-before-first-byte: zero payload bytes ever touched this socket during
                # THIS send, so a fresh dial provably cannot duplicate — not charged to the message
                # (no attempts consumed, no lane-health flip). Exactly one dial follows; if it fails,
                # _dial raises the normal charged DeliveryError.
                self._conn = None
                self.reconnects += 1
                logger.info(
                    "MLLP %s:%d persistent connection not reused (%s); reconnecting",
                    self.host,
                    self.port,
                    reason,
                )
                await self._close_bounded(conn[1])
                conn = None
        if conn is None:
            # aclose() (engine stop / reload swap) may run during the stale socket's close above or
            # during the dial below, and it cannot see a socket that is not cached yet. Never cache
            # a socket the lifecycle can no longer close: fail loud, and the retry lands on the
            # replacement connector. send() checks first, before the hop guard.
            if self._closed:
                raise closed_connector_error("MLLP", self.host, self.port)
            conn = await self._dial()
            if self._closed:
                await self._close_bounded(conn[1])
                raise closed_connector_error("MLLP", self.host, self.port)
            self._established_at = time.monotonic()
        reader, writer = conn
        # Keep the in-flight connection visible in the cache slot so a concurrent aclose() (the
        # documented reload race) closes it under us — this send then fails loud and is retried.
        self._conn = conn
        try:
            try:
                writer.write(wire)
                await asyncio.wait_for(writer.drain(), self.timeout)
            except (TimeoutError, OSError) as exc:
                # Payload bytes were (at least partially) written: the peer may have processed the
                # message even though we saw no ACK — the documented at-least-once duplicate window.
                # Name the phase so an operator can distinguish it from a pre-write failure.
                raise DeliveryError(
                    "MLLP send failed in the drain phase (payload written — delivery "
                    f"indeterminate): {self._describe_error(exc)}"
                ) from exc
            # #136: stamp the side-band "waiting for reply" marker around the ACK read only (cleared in
            # the finally). Purely observational — the read itself is unchanged.
            self._waiting_since = time.monotonic()
            try:
                ack_bytes, leftover = await asyncio.wait_for(
                    self._read_ack_reuse(reader), self.timeout
                )
            except TimeoutError as exc:
                raise DeliveryError(
                    "MLLP timed out waiting for ACK (ACK-read phase — delivery indeterminate)"
                ) from exc
            except OSError as exc:
                raise DeliveryError(
                    "MLLP I/O error in the ACK-read phase (delivery indeterminate): "
                    f"{self._describe_error(exc)}"
                ) from exc
            finally:
                self._waiting_since = None
        except DeliveryError as exc:
            # ANY failed transaction discards the connection — a socket in an unknown framing state
            # must never bleed a late/partial ACK into the next send. Charged; the next send re-dials.
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "MLLP %s:%d persistent connection discarded after delivery failure: %s",
                self.host,
                self.port,
                exc,  # transport/OS metadata only (_describe_error) — never payload bytes
            )
            await self._close_bounded(writer)
            raise
        except BaseException:
            # Cancellation (or any non-DeliveryError escape) mid-transaction is still a failed
            # transaction — the same "ANY failed transaction discards" invariant, or the peer's ACK
            # for the abandoned send would later be read as the NEXT send's reply. Synchronous
            # transport close only: never await inside cancellation (no wait_closed here).
            self._conn = None
            self.reconnects += 1
            writer.close()
            raise
        # Transaction complete: one ACK frame read and parsed below — including a NAK, which is a
        # complete request/response on a healthy transport, so the connection stays cached (AC-10).
        # The reuse decision happens BEFORE _check_ack so a NegativeAckError can't discard it.
        if leftover:
            # Desync guard (ADR 0067 §2.2): the peer packed extra bytes after its ACK frame —
            # reusing would corrupt the next transaction's framing. Conservative: costs a reconnect.
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "MLLP %s:%d peer sent extra bytes after its ACK; closing instead of reusing "
                "(desync guard)",
                self.host,
                self.port,
            )
            await self._close_bounded(writer)
        elif self._closed:
            # aclose() raced this send after the ACK was read — don't cache a socket past the
            # connector's death (the delivery itself succeeded).
            self._conn = None
            await self._close_bounded(writer)
        else:
            self._last_used = time.monotonic()
        try:
            response = self._check_ack(ack_bytes, sent_control_id)
        except NegativeAckError:
            raise  # complete transaction on a healthy transport — the connection stays cached
        except DeliveryError as exc:
            # An unparseable ACK (non-capturing) means the transaction was NOT fully successful
            # ("one ACK read *and parsed*", ADR 0067 §2.2) — discard like any other DeliveryError
            # rather than trust a peer that talks garbage to keep its framing aligned. A parseable
            # ACK for ANOTHER message (BACKLOG #82, #5681) is discarded too, since the socket is out
            # of step with the sends, under its own reason rather than "unparseable ACK".
            mismatch = str(exc).startswith(_ACK_MISMATCH)
            await self._discard_unparseable(
                conn, writer, reason=_ACK_MISMATCH if mismatch else "unparseable ACK"
            )
            raise
        if response is not None and response.outcome == "unparseable":
            # capture_response turns the unparseable ACK into a captured outcome instead of a raise
            # (ADR 0013), but the wire behavior is identical garbage — the §2.2 cache condition
            # ("one ACK read *and parsed*") fails the same way in both modes.
            await self._discard_unparseable(conn, writer)
        return response

    async def _send_persistent_no_ack(self, wire: bytes) -> DeliveryResponse | None:
        """One fire-and-forward delivery over the cached connection (``no_ack`` + ``persistent=true``,
        BACKLOG #117 / ADR 0124). Simpler than :meth:`_send_persistent`: **no ACK frame is read** and
        **no desync/leftover guard runs** — no reply is expected, so any bytes a misbehaving peer
        sends are caught as "unsolicited bytes" by the reuse-time :meth:`_stale_reason` veto (a
        reconnect, never a mis-parse). Reuse-time liveness → reconnect-before-first-byte (uncharged) →
        write/drain → re-cache on drain success; any failure after ``write()`` discards the connection
        (charged; the next send re-dials)."""
        conn = self._conn
        if conn is not None:
            reason = self._stale_reason(*conn)
            if reason is not None:
                # Reconnect-before-first-byte: zero payload bytes touched this socket during THIS send,
                # so a fresh dial provably cannot duplicate — not charged (no attempts consumed). Exactly
                # one dial follows; if it fails, _dial raises the normal charged DeliveryError.
                self._conn = None
                self.reconnects += 1
                logger.info(
                    "MLLP %s:%d persistent connection not reused (%s); reconnecting",
                    self.host,
                    self.port,
                    reason,
                )
                await self._close_bounded(conn[1])
                conn = None
        if conn is None:
            # aclose() (engine stop / reload swap) may run during the stale socket's close above or
            # during the dial below, and it cannot see a socket that is not cached yet. Never cache
            # a socket the lifecycle can no longer close: fail loud, and the retry lands on the
            # replacement connector. send() checks first, before the hop guard.
            if self._closed:
                raise closed_connector_error("MLLP", self.host, self.port)
            conn = await self._dial()
            if self._closed:
                await self._close_bounded(conn[1])
                raise closed_connector_error("MLLP", self.host, self.port)
            self._established_at = time.monotonic()
        _reader, writer = conn
        # Keep the in-flight connection visible so a concurrent aclose() (the documented reload race)
        # closes it under us — this send then fails loud and is retried.
        self._conn = conn
        try:
            writer.write(wire)
            await asyncio.wait_for(writer.drain(), self.timeout)
        except (TimeoutError, OSError) as exc:
            # Payload bytes were (at least partially) written: the peer may have processed the message
            # even though there is no ACK to confirm it — the documented at-least-once duplicate window.
            # ANY failed transaction discards the connection (a socket in an unknown state must never be
            # reused); charged, the next send re-dials.
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "MLLP %s:%d persistent connection discarded after no-ack delivery failure: %s",
                self.host,
                self.port,
                self._describe_error(exc),  # transport/OS metadata only — never payload bytes
            )
            await self._close_bounded(writer)
            raise DeliveryError(
                "MLLP no-ack send failed in the drain phase (payload written — delivery "
                f"indeterminate): {self._describe_error(exc)}"
            ) from exc
        except BaseException:
            # Cancellation (or any non-DeliveryError escape) mid-transaction is still a failed
            # transaction — discard synchronously (never await inside cancellation).
            self._conn = None
            self.reconnects += 1
            writer.close()
            raise
        # Write drained: the transaction is complete (no ACK expected). Re-cache unless aclose() raced.
        if self._closed:
            # aclose() raced this send after the write drained — don't cache past the connector's death
            # (the delivery itself succeeded on the write).
            self._conn = None
            await self._close_bounded(writer)
        else:
            self._last_used = time.monotonic()
        return None

    async def _discard_unparseable(
        self,
        conn: tuple[asyncio.StreamReader, asyncio.StreamWriter],
        writer: asyncio.StreamWriter,
        *,
        reason: str = "unparseable ACK",
    ) -> None:
        """Discard the cached connection after a read-but-unparseable ACK (both the raising
        non-capturing path and the captured ``outcome='unparseable'`` path), or after a parseable
        ACK naming another message's control id. ``reason`` is a fixed engine string, never the
        error's text: the parse error's text can embed a reply fragment (#120)."""
        if self._conn is conn:
            self._conn = None
            self.reconnects += 1
            logger.warning(
                "MLLP %s:%d persistent connection discarded after delivery failure: %s",
                self.host,
                self.port,
                reason,
            )
            await self._close_bounded(writer)

    def _stale_reason(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> str | None:
        """Why the cached connection must not be reused, or ``None`` when it looks live. Cheap —
        no I/O round-trip. ``at_eof`` is sound for MLLP: a peer sends nothing unsolicited between
        transactions, so a readable EOF while idle means the peer closed (the expected idle-close)."""
        if writer.is_closing():
            return "socket is closing/closed"
        # Desync guard, reuse-time half (ADR 0067 §2.2): a late/duplicate frame the peer sent AFTER
        # the ACK read completed (a separate segment, or while the connection sat idle) lands in the
        # StreamReader buffer, where the in-transaction ``leftover`` flag can never see it — and it
        # also masks a subsequent FIN from ``at_eof()`` (``_eof and not _buffer``). Reusing would
        # parse that stale frame as the NEXT send's ACK, misattributing dispositions. asyncio has no
        # public buffered-data probe (a raw-socket MSG_PEEK is wrong under TLS), so peek the private
        # buffer, guarded: attribute absent ⇒ falsy ⇒ no reuse veto, same as before this check.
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
        """Close with a bounded ``wait_closed`` — the #55 pattern the inbound side uses: on the
        Windows Proactor an unbounded ``wait_closed()`` can never return on a pending overlapped op,
        which would wedge the delivery worker/aclose forever.

        Giving up after the grace does not mean the socket is closed: ``close`` keeps it open while
        the transport still holds unsent bytes. It is left to finish that flush rather than aborted,
        because the bytes may be the tail of a no-ack frame the send reports as delivered (BACKLOG
        #6980). An abandoned send does not come here; see :meth:`_abort_abandoned`."""
        writer.close()
        try:  # noqa: SIM105
            await asyncio.wait_for(writer.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
        except (TimeoutError, OSError):
            pass

    @staticmethod
    def _abort_abandoned(writer: asyncio.StreamWriter) -> None:
        """Close a connect-per-send socket whose send was abandoned (an :data:`_ABANDONED`
        exception), without awaiting (BACKLOG #6980).

        The awaited :meth:`_close_bounded` can take its whole grace: ``wait_closed`` waits while the
        transport still holds unsent bytes for a peer that stopped reading, or for a TLS peer's
        ``close_notify``. Awaiting that inside a cancellation stalls the cancel (an engine stop, a
        reload swap) by the grace per in-flight delivery. ``abort`` closes the socket at once and
        drops the unsent bytes; the delivery is abandoned and retried. A peer still reading may then
        receive part of a frame with no end block, which MLLP framing discards. A plain ``close``
        would leave the socket open for as long as a deaf peer holds the flush."""
        writer.transport.abort()

    async def aclose(self) -> None:
        """Close the cached persistent connection (engine stop / reload swap — the runner calls this
        for every replaced/removed connector). Idempotent; bounded; safe concurrently with an
        in-flight send: closing the socket under it makes that send fail loud → charged → retried,
        exactly the documented reload race semantics."""
        self._closed = True
        conn = self._conn
        self._conn = None
        if conn is not None:
            await self._close_bounded(conn[1])

    async def test_connection(self) -> None:
        # Reachability only: open + close a connection (no frame, no ACK) so a test never delivers.
        # Always a fresh probe socket — never the cached persistent connection (a probe must not
        # disturb, consume from, or be confused with live delivery traffic).
        #
        # #1178: the probe carries the SAME prebuilt context the delivery dial uses, so a tls=true
        # hop is tested over TLS instead of over a plaintext socket the operator never configured.
        # Without it the engine fell back to an unencrypted protocol on a hop its own configuration
        # says is encrypted (ASVS 12.3.1), and — the half an operator feels — a broken certificate,
        # CA or hostname passed a green connection test and then failed every delivery. The DICOM
        # SCU already works this way, associating its C-ECHO through the same tls_args as a C-STORE,
        # and so do the TCP and X12 destinations since they speak TLS (BACKLOG #311).
        await probe_tcp_reachable(
            self.host, self.port, self.connect_timeout, "MLLP", ssl_context=self._ssl
        )

    async def _read_ack(self, reader: asyncio.StreamReader) -> bytes:
        decoder = MLLPDecoder(max_frame_bytes=self.max_frame_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                raise DeliveryError("MLLP peer closed before sending an ACK")
            try:
                for message in decoder.feed(chunk):
                    return message
            except MLLPFrameError as exc:
                raise DeliveryError(f"ACK exceeded max frame size: {exc}") from exc

    async def _read_ack_reuse(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """Read one ACK frame for the persistent path: the frame plus a ``leftover`` flag — ``True``
        when the peer packed more than the one expected reply into the same read (a second complete
        frame, or an opened partial one) past the ACK. Inter-frame noise (the CR trailer, stray
        keep-alive bytes) is discarded by the decoder as always and does NOT count as leftover; a
        further frame would desync the next transaction, so the caller closes instead of reusing."""
        decoder = MLLPDecoder(max_frame_bytes=self.max_frame_bytes)
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                raise DeliveryError("MLLP peer closed before sending an ACK")
            try:
                messages = list(decoder.feed(chunk))
            except MLLPFrameError as exc:
                raise DeliveryError(f"ACK exceeded max frame size: {exc}") from exc
            if messages:
                return messages[0], len(messages) > 1 or decoder.in_frame

    def _check_ack(
        self, ack_bytes: bytes, sent_control_id: str | None = None
    ) -> DeliveryResponse | None:
        # ``sent_control_id`` (BACKLOG #82) is the outgoing MSH-10 threaded by send() when
        # verify_ack_control_id is on; None (the default, and whenever the flag is off or our own MSH-10
        # was unreadable) → no correlation, byte-identical to the pre-#82 behaviour.
        unparseable: str | None = None
        try:
            ack = Peek.parse(ack_bytes)
        except HL7PeekError as exc:
            unparseable = safe_exc(exc)  # scrub: a bad ACK can embed a reply fragment (#120)
        if unparseable is not None:
            # A reply frame WAS received (the read above succeeded) but its MSA won't parse. For a
            # capturing outbound this is a captured outcome='unparseable' — a reply arrived; we just
            # can't read it — NOT "no reply". For a non-capturing outbound it is a transport-level
            # problem retried like any I/O failure (plain DeliveryError), raised outside the handler
            # so the parse error stays off its chain (BACKLOG #2085).
            if self.capture_response:
                return DeliveryResponse(
                    body=ack_bytes.decode(self.encoding, errors="replace"),
                    outcome="unparseable",
                    detail=f"unparseable ACK: {unparseable}",
                )
            raise DeliveryError(f"unparseable ACK: {unparseable}")
        msa1 = ack.field("MSA-1")
        # BACKLOG #82: correlate the reply to the send. A positive ACK whose MSA-2 does not echo the
        # sent MSH-10 is NOT a valid accept for THIS message (a stale/mis-framed reply, or a peer that
        # answered a different send) -- raise a retryable DeliveryError so the pipeline retries per the
        # at-least-once path (on the persistent lane this also discards the cached connection via
        # _discard_unparseable, correct since a mis-correlated reply implies socket desync). Control ids
        # only in the exception text -- never a full payload, never a raised log level. Read
        # separator-aware via Peek. Note: the `if sent_control_id` guard means an unreadable OWN MSH-10
        # skips correlation (nothing to correlate), per the design decision.
        #
        # BACKLOG #5681: a reject (AR/CR) is correlated too, because it is final -- a stray reject for
        # ANOTHER message would otherwise permanently dead-letter this one and leave the desynchronized
        # persistent socket cached. A MATCHING reject stays final, and AE/CE stays a retried
        # NegativeAckError whatever its MSA-2, both unchanged. A reject with an EMPTY MSA-2 names no
        # other message, so it stays final too: a receiver that cannot parse a body, the engine's own
        # MLLP listener included, answers AR with no MSA-2, and retrying that would never clear.
        if sent_control_id and msa1 in ("AA", "CA", "AR", "CR"):
            ack_control_id = ack.field("MSA-2")
            positive = msa1 in ("AA", "CA")
            if ack_control_id != sent_control_id and (positive or ack_control_id):
                # BACKLOG #1576, same defect as MSA-3 below: MSA-2 is peer-chosen and frame-cap
                # sized too, and it is interpolated into this raise. Clamped HERE and not at the
                # read above, because the comparison must see the field the peer actually sent --
                # bounding first would silently correlate a long control id against its own prefix.
                # The sent MSH-10 takes the same bound, for the reason _bounded_ack_field gives
                # (BACKLOG #5991).
                raise DeliveryError(
                    f"{_ACK_MISMATCH}: "
                    f"MSA-1={msa1} "
                    f"MSA-2={_bounded_ack_field(ack_control_id)!r} "
                    f"!= sent MSH-10={_bounded_ack_field(sent_control_id)!r}"
                )
        if msa1 in ("AA", "CA"):
            if self.capture_response:
                # Unbounded on purpose: this branch runs only when msa1 is exactly AA or CA, so the
                # peer cannot size it here (BACKLOG #1847 bounds the one that can, below).
                return DeliveryResponse(
                    body=ack_bytes.decode(self.encoding, errors="replace"),
                    outcome="accepted",
                    detail=f"MSA-1={msa1}",
                )
            return None
        # BACKLOG #1576: the peer sizes MSA-3, and it reached the frame cap unbounded. Every consumer
        # downstream redacts this text, and redaction is a linear scan on the event loop, so an
        # unbounded field here is an unbounded stall there — measured, 0.29 s to 0.78 s per negative
        # acknowledgment at a 16 MiB cap depending on shape. Bound it at READ time, where it is still a
        # field and not yet an exception message half the engine will re-render: the 16 MiB string is
        # never copied into the raise, the dead-letter row, or the alert.
        #
        # _MAX_NAK_DETAIL_CHARS, not the redaction module's own window, because this is not a
        # traceback: MSA-3 is a human-readable reason and a peer that answers with a megabyte is
        # echoing our payload back at us, not explaining anything. Clamped rather than sliced --
        # slicing at an arbitrary offset strands a fragment under the redactor's thresholds and walks
        # the identifier straight into the log, which is the whole defect #1576 was filed on.
        detail = _bounded_ack_field(ack.field("MSA-3"))
        # A negative ACK is a *partner rejection*, not a transport failure: the message reached the
        # peer, which said no. It is NOT captured — it routes through the existing NegativeAckError
        # failure policy (dead-letter on a permanent reject / retry on a transient error), unchanged by
        # capture. AR/CR (reject) is permanent (fail-fast); AE/CE (error) and any unrecognized negative
        # code are treated as transient (retry), the conservative choice when the intent is unclear.
        code, permanent = ("AR", True) if msa1 in ("AR", "CR") else ("AE", False)
        # BACKLOG #1847, the sibling of MSA-2 and MSA-3 above: every code that is not AA/CA lands
        # here, so the peer sizes MSA-1 in this message too. Bounded for the TEXT only, after the
        # comparisons: they must see the code the peer actually sent, or a clamp that rewrote it could
        # move a reply from one branch to another. str() keeps an absent MSA-1 rendering as "None",
        # as it did before, where the helper alone would print it as an empty field.
        raise NegativeAckError(
            f"negative ACK (MSA-1={_bounded_ack_field(str(msa1))}): {detail}".rstrip(": "),
            code=code,
            permanent=permanent,
        )


# --- source ------------------------------------------------------------------


#: What ``MLLPSource._intake`` re-raises from the certificate subject read rather than log and
#: drop: a cancellation, which stop() relies on, and an interpreter exit (vault BACKLOG #2607).
_RERAISED_FROM_INTAKE: tuple[type[BaseException], ...] = (
    asyncio.CancelledError,
    KeyboardInterrupt,
    SystemExit,
    GeneratorExit,
)


def _peer_host(writer: PeerInfo) -> str | None:
    """The peer IP from the socket for a connection-event row (#46) — socket metadata, never payload.
    ``None`` for a UNIX/unresolved peer."""
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and peer and isinstance(peer[0], str):
        return peer[0]
    return None


#: The loop classes whose TLS upgrade `_upgrades_tls_itself` rests on a reading of: the stdlib's
#: own, matched exactly (vault BACKLOG #4552).
_STDLIB_LOOPS: frozenset[type] = frozenset(
    cls
    for cls in (asyncio.SelectorEventLoop, getattr(asyncio, "ProactorEventLoop", None))
    if cls is not None
)


def _upgrades_tls_itself(loop: asyncio.AbstractEventLoop) -> bool:
    """Whether the MLLP TLS listener on ``loop`` accepts plain TCP and upgrades each socket itself
    with ``StreamWriter.start_tls``, so its caps and allowlist run before the handshake (BACKLOG
    #1606). True only for the stdlib's own loop classes, ``SelectorEventLoop`` and
    ``ProactorEventLoop``. The HTTP listener imports this predicate and the accept loop below, so
    the same holds there (BACKLOG #2479).

    The upgrade is safe only where pausing reading inside ``connection_made`` is known to keep the
    ClientHello out of the plaintext reader. On the stdlib loops it is, read in their source: the
    selector transport arms its reader only if not paused, and the Proactor issues no receive while
    paused. A subclass, even of ``asyncio.BaseEventLoop``, could replace the transports that reading
    rests on, so it is matched exactly and a subclass is treated as an unknown loop (vault BACKLOG
    #4552), which the accept loop below still admits before the handshake. A wrong guess here would
    stall every TLS connection. A source reading of uvloop's 0.22.1
    and 0.23.0 sdists found the upgrade unsafe there, and
    ``test_a_plaintext_upgrade_loses_the_client_hello_on_uvloop`` pins the result. Both versions
    agree on at least these three points:

    * ``UVBaseTransport._call_connection_made`` (``handles/basetransport.pyx``) calls
      ``protocol.connection_made`` and then ``self._start_reading()`` with no check for a pause, so
      reading always starts once ``connection_made`` returns.
    * ``UVStream.pause_reading`` (``handles/stream.pyx``) returns at once while the stream is not
      yet reading, so a pause inside ``connection_made`` does nothing.
    * ``Loop.start_tls`` (``loop.pyx``) pauses, swaps in its ``SSLProtocol`` and resumes, but has no
      counterpart to gh-142352: bytes already in the ``StreamReader`` stay there, and the TLS layer
      never sees them.

    A TLS client speaks first, so its ClientHello is normally read into the plaintext
    ``StreamReader`` before the client task first runs, and ``StreamWriter.start_tls`` would then
    wait on it until :data:`_TLS_HANDSHAKE_TIMEOUT` aborts the handshake: nearly every connection
    would fail. Before enabling the upgrade on a later uvloop, re-read at least those three, and how
    the loop orders ``connection_made``, the task's first step and the first read (``_on_idle``).

    uvicorn runs the engine on uvloop wherever uvloop is installed, and the engine installs it
    through its own ``uvloop`` dependency in ``pyproject.toml``. That dependency's environment
    marker is the one statement of where. The docs link to ``pyproject.toml`` for it, and the code
    here points at this docstring; neither should restate it. On any loop
    this returns False for, the MLLP listener runs its own accept loop instead (`_AcceptingServer`):
    it admits each socket in plain TCP, then hands it to ``loop.connect_accepted_socket(...,
    ssl=...)`` before anything has read it, so its caps and allowlist still run before the
    handshake.
    """
    return type(loop) in _STDLIB_LOOPS


def _lost_its_transport(writer: asyncio.StreamWriter) -> bool:
    """Whether ``StreamWriter.start_tls`` left ``writer`` with no transport (BACKLOG #1606).
    Typeshed declares the attribute non-optional, which is exactly the invariant CPython breaks
    here; see ``MLLPSource._start_tls``."""
    transport: asyncio.BaseTransport | None = writer.transport
    return transport is None


#: Seconds `_AcceptingServer` waits before accepting again after an accept failed, for example for
#: want of a descriptor. asyncio's own server waits the same (``ACCEPT_RETRY_DELAY``), so a resource
#: shortage costs one log line a second rather than a busy loop.
_ACCEPT_RETRY_DELAY = 1.0


#: The accept failures that mean a resource ran short, after which `_AcceptingServer` waits
#: `_ACCEPT_RETRY_DELAY` before accepting again; the same set asyncio's own server pauses on.
_ACCEPT_SHORTAGE = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})

#: The errnos with which ``accept()`` reports that the listening socket itself is unusable, closed
#: or not listening, so every later accept would fail the same way.
_ACCEPT_FATAL_ERRNOS = frozenset({errno.EBADF, errno.EINVAL, errno.ENOTSOCK})

#: The same three faults as Windows reports them: WSAEBADF, WSAEINVAL and WSAENOTSOCK. They are
#: read from ``winerror``, because CPython maps every Windows error code it has no errno for to
#: EINVAL, so a peer reset during AcceptEx (ERROR_NETNAME_DELETED, 64) arrives as EINVAL too.
_ACCEPT_FATAL_WINERRORS = frozenset({10009, 10022, 10038})

#: How many failed accepts in a row `_AcceptingServer` skips at once before the next one makes it
#: wait `_ACCEPT_RETRY_DELAY` and log a WARNING, so a lasting fault it does not know cannot hold a
#: core. A peer's own dropped connection (`_peer_dropped`) is not counted, so a peer resetting its
#: sockets cannot make the listener wait.
_ACCEPT_SKIP_RUN = 100

#: The Windows codes for a connection the peer dropped before or during AcceptEx:
#: ERROR_NETNAME_DELETED and ERROR_CONNECTION_ABORTED. CPython maps both to EINVAL.
_PEER_DROPPED_WINERRORS = frozenset({64, 1236})


def _peer_dropped(exc: OSError) -> bool:
    """Whether a failed accept is the peer's dropped connection, which asyncio's selector server
    skips too: at least ``ConnectionAbortedError`` and ``ConnectionResetError``, and their Windows
    codes."""
    if isinstance(exc, ConnectionError):
        return True
    return getattr(exc, "winerror", None) in _PEER_DROPPED_WINERRORS


def _accept_fault_is_fatal(exc: OSError, sock: socket.socket) -> bool:
    """Whether a failed accept on ``sock`` means the listening socket is gone, so its accept loop
    stops, rather than a fault of the one connection it was accepting."""
    if sock.fileno() == -1:
        return True
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _ACCEPT_FATAL_WINERRORS
    return exc.errno in _ACCEPT_FATAL_ERRNOS


#: What binding an address reports where its family is not enabled on the host, for example ``::1``
#: with IPv6 disabled. ``asyncio.start_server`` skips such an address; so does `_bind_tcp`.
_FAMILY_NOT_ENABLED = frozenset({errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT})


async def _bind_tcp(host: str, port: int, *, transport: str = "MLLP") -> list[socket.socket]:
    """Listening sockets for ``host``:``port``, bound as ``asyncio.start_server`` binds them: one per
    address ``host`` resolves to, with ``socket.create_server``'s options (``SO_REUSEADDR`` on
    POSIX, an IPv6 socket IPv6-only) and a backlog of 100. As there, an address whose family the
    host has not enabled is skipped rather than failing the whole start (bpo-30945). ``transport``
    names the listener in a log line and an error, since the HTTP listener binds through this too
    (BACKLOG #2479)."""
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
    )
    sockets: list[socket.socket] = []
    skipped: OSError | None = None
    try:
        for family, _kind, _proto, _canonname, address in dict.fromkeys(infos):
            try:
                sockets.append(socket.create_server(address, family=family, backlog=100))
            except OSError as exc:
                if exc.errno not in _FAMILY_NOT_ENABLED:
                    raise
                logger.debug(
                    "%s listener skipped %r, its family is not enabled: %s",
                    transport,
                    address,
                    safe_exc(exc),
                )
                skipped = exc
        if not sockets:
            # The last skip keeps its errno, so a bind host no interface holds still reads as a
            # bind failure (EADDRNOTAVAIL) to the runner, as it does from asyncio.start_server.
            raise skipped or OSError(
                f"{transport} listener: {host!r} resolved to no address to bind"
            )
    except BaseException:
        for sock in sockets:
            sock.close()
        raise
    for sock in sockets:
        sock.setblocking(False)
    return sockets


class _HandshakeProtocol(asyncio.StreamReaderProtocol):
    """A stream protocol that records whether the TLS layer ever connected it, which it does only
    once the handshake completes. A transport that comes back closed is ambiguous without this: a
    handshake ended by a clean close, or one that completed and was closed after it, whose reader
    may already hold a whole frame."""

    connected = False
    # The TLS transport, once connected, so the HTTP listener can abort a handshake that completed
    # before its cancelled task stepped (BACKLOG #2479).
    tls_transport: asyncio.Transport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.connected = True
        self.tls_transport = cast(asyncio.Transport, transport)
        super().connection_made(transport)


class _AcceptedPeer:
    """What admission reads of an accepted socket that no transport owns yet: its peer address.
    Read once, at construction, which raises ``OSError`` if the peer is already gone."""

    __slots__ = ("_peername",)

    def __init__(self, sock: socket.socket) -> None:
        self._peername: Any = sock.getpeername()

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._peername if name == "peername" else default


def _closer(sock: socket.socket, name: str, transport: str) -> Callable[[asyncio.Task[None]], None]:
    """A done callback for an accept loop: close its listening socket ``sock`` whatever the task's
    outcome, and log a fault that ended it, since nothing else would record that it stopped."""

    def close(done: asyncio.Task[None]) -> None:
        sock.close()
        if not done.cancelled() and (exc := done.exception()) is not None:
            logger.error(
                "%s listener %s: accept loop failed and stopped: %s",
                transport,
                name,
                safe_exc(exc),
            )

    return close


async def _accept_one(
    loop: asyncio.AbstractEventLoop, sock: socket.socket
) -> tuple[socket.socket, Any]:
    """``loop.sock_accept(sock)``, except that a cancellation never drops a socket the accept
    already took (BACKLOG #2479).

    Awaited directly, a cancellation that lands after the loop's accept completed, but before the
    awaiting task stepped, is thrown into ``sock_accept`` and its result is lost: CPython 3.14's
    selector ``sock_accept`` does not handle it. So the accept runs in its own task, shielded from
    the cancellation. On one, a single loop turn lets a completed accept's task step, and a socket
    it took is closed; an accept still pending is cancelled, and the loop's accept then takes no
    socket. The cancellation is then raised as before."""
    accept = asyncio.ensure_future(loop.sock_accept(sock))
    try:
        return await asyncio.shield(accept)
    except asyncio.CancelledError:
        try:
            await asyncio.sleep(0)
        finally:
            if not accept.done():
                accept.cancel()
            elif not accept.cancelled() and accept.exception() is None:
                accept.result()[0].close()
        raise


class _AcceptingServer:
    """The accept loop a TLS listener runs itself where the loop's TLS upgrade is not known to be
    safe (BACKLOG #1606; see `_upgrades_tls_itself`), standing in for ``asyncio.Server``.

    Each accepted socket goes to ``on_socket`` before anything has read it, so the listener decides
    it in plain TCP and only an admitted socket reaches the loop's TLS layer. A TLS client speaks
    first, but its ClientHello waits in the kernel until that layer reads it. It offers no
    ``close_clients()``: the listener tracks the sockets it accepted itself (`MLLPSource.stop`).
    The HTTP intake listener runs it too (BACKLOG #2479); ``transport`` names the listener in its
    log lines.
    """

    def __init__(
        self,
        sockets: list[socket.socket],
        on_socket: Callable[[socket.socket], None],
        *,
        name: str,
        transport: str = "MLLP",
    ) -> None:
        self.sockets = sockets
        self._name = name
        self._transport = transport
        loop = asyncio.get_running_loop()
        self._accepting: list[asyncio.Task[None]] = []
        for sock in sockets:
            task = loop.create_task(self._accept(sock, on_socket))
            # Closed once its accept loop is done, so never under an accept still pending, and
            # closed even if the task is cancelled before its first step.
            task.add_done_callback(_closer(sock, name, transport))
            self._accepting.append(task)

    async def _accept(
        self, sock: socket.socket, on_socket: Callable[[socket.socket], None]
    ) -> None:
        loop = asyncio.get_running_loop()
        skipped = 0  # failed accepts in a row since the last success or wait
        while True:
            try:
                conn, _address = await _accept_one(loop, sock)
            except OSError as exc:
                if _accept_fault_is_fatal(exc, sock):
                    raise  # the listening socket is gone; `_closer` closes and logs it
                if not _peer_dropped(exc):
                    skipped += 1
                if exc.errno not in _ACCEPT_SHORTAGE and skipped <= _ACCEPT_SKIP_RUN:
                    # This connection's own failure, the peer gone before the accept among them:
                    # skip it and keep accepting. A turn is yielded first, or a run of such failures
                    # could spin: `_accept_one` suspends only while its task is pending, and under
                    # an eager task factory a selector loop's failed accept completes without
                    # suspending. asyncio's own servers are no model here: the selector one tries
                    # at most backlog + 1 accepts per wakeup and hands any failure but a dropped
                    # connection or a shortage to the loop's exception handler, and the Proactor
                    # one closes its listening socket on any failed accept.
                    logger.debug(
                        "%s listener %s skipped a failed accept: %s",
                        self._transport,
                        self._name,
                        safe_exc(exc),
                    )
                    await asyncio.sleep(0)
                    continue
                skipped = 0
                logger.warning(
                    "%s listener %s accept failed, retrying in %gs: %s",
                    self._transport,
                    self._name,
                    _ACCEPT_RETRY_DELAY,
                    safe_exc(exc),
                )
                await asyncio.sleep(_ACCEPT_RETRY_DELAY)
                continue
            skipped = 0
            try:
                on_socket(conn)
            except Exception as exc:  # noqa: BLE001 - one connection's fault must not end the listener
                conn.close()
                logger.error(
                    "%s listener %s could not take an accepted connection: %s",
                    self._transport,
                    self._name,
                    safe_exc(exc),
                )
            # One turn per accept keeps a flood of queued connections from starving the loop, the
            # admission tasks above included, even where an accept completes without suspending,
            # as under an eager task factory (see the skip arm above).
            await asyncio.sleep(0)

    def close(self) -> None:
        """Stop accepting. Each listening socket closes once its accept loop has finished."""
        for task in self._accepting:
            task.cancel()

    async def wait_closed(self) -> None:
        await asyncio.gather(*self._accepting, return_exceptions=True)


class _MessagePacer:
    """Message-rate pacing for the inbound data plane (ASVS 2.4.1, and the availability
    bound of 15.2.2 — one control, because building them apart yields two halves that interact).

    Charges one token per DECODED message and answers ONE question: how long to wait before
    consuming more from the socket.

    Built for MLLP and shared verbatim by the raw-TCP, X12 and HTTP intakes (BACKLOG #1114), which
    import it from here rather than growing a second implementation that could drift.

    **It never drops, never NAKs and never refuses, and that is the whole design.** The count-and-log
    invariant forbids accept-and-drop, so a limiter that discards is not available. NAKing would mean
    refusing clinical messages the engine is able to process. Closing the connection moves the loss
    outside our boundary, where we cannot count it. Pacing the READ is the only option that satisfies
    the invariant *by construction*: the excess is never framed, so it never becomes a received
    message that the invariant would then oblige us to account for. Back-pressure is applied by TCP
    itself once we stop consuming.

    **Why a bounded delay rather than a hard stop.** Refusing to read at all holds the connection open
    and keeps consuming a ``max_connections`` slot, so a flood of paced peers could exhaust the slot
    budget and *become* the denial of service this exists to prevent. A delay bounded by the deficit
    paces the peer without pinning capacity.

    **Never scoped per PEER, on any intake.** These peers are unauthenticated and identified only by
    address, so a per-IP budget collapses under NAT or a shared integration host — it would throttle
    unrelated feeds that happen to share an egress address. A budget is honest about what it bounds
    or it is not worth having; a peer opening more connections is bounded by ``max_connections``.

    **Beyond that, the consumer picks its scope by which pair of methods it calls.** A STREAM intake
    reads many messages down one connection, so it holds a pacer per connection and drives it with
    :meth:`pace` / :meth:`settle`. A listener whose connections carry a single message each has no
    next read on the same connection to settle against, so it holds ONE pacer for the whole listener
    and drives it with :meth:`deficit` / :meth:`charge`. There is no flag and no branch in here.
    """

    __slots__ = (
        "_capacity",
        "_last",
        "_name",
        "_paced_count",
        "_paced_seconds",
        "_pending_wait",
        "_rate",
        "_report_at",
        "_tokens",
    )

    def __init__(self, rate: float, burst: float, *, now: float, name: str = "") -> None:
        self._rate = rate
        self._capacity = max(burst, 1.0)
        self._tokens = self._capacity
        self._last = now
        #: Debt owed before the next read, in seconds. PRIVATE, and settled only through pace() —
        #: a consult-then-clear a caller performs by hand is an invariant restated once per loop.
        self._pending_wait = 0.0
        #: The declaring inbound's name, carried only so a pacing report can NAME the connection an
        #: operator has to go and look at (the :attr:`Source.name` precedent). "" when unwired.
        self._name = name
        #: Applied-delay tally since the last report, reset by each report.
        self._paced_count = 0
        self._paced_seconds = 0.0
        #: Next monotonic stamp a report may be emitted at. Starts at ``now`` so the FIRST time
        #: pacing engages is reported immediately — that transition is the event an operator most
        #: needs, and holding it back for a window would hide it behind the throttle.
        self._report_at = now

    def charge(self, messages: int, *, now: float) -> float:
        """Charge ``messages`` and return the seconds to wait before reading again (0.0 if none).

        The returned delay is exactly the time for the bucket to return to non-negative, so it is
        bounded by ``messages / rate`` and cannot grow without limit.
        """
        self._tokens = min(self._capacity, self._tokens + (now - self._last) * self._rate)
        self._last = now
        self._tokens -= messages
        return 0.0 if self._tokens >= 0 else -self._tokens / self._rate

    async def pace(self) -> None:
        """Wait off whatever is owed BEFORE the next read, then clear the debt — the stream pair.

        ASVS 2.4.1 / 15.2.2. The wait belongs before the read and never around the handler: stopping
        consumption lets TCP back-pressure the sender, so the excess is never framed and never
        becomes a received message. Delaying anything AFTER decode would pace a message the
        count-and-log invariant has already obliged us to account for — the same control with none
        of the property.
        """
        if (wait := self._pending_wait) > 0.0:
            self._pending_wait = 0.0
            self._note_paced(wait)
            await asyncio.sleep(wait)

    def settle(self, messages: int) -> None:
        """Charge ``messages`` and hold the debt for the next :meth:`pace` — the stream pair.

        Called once a chunk's messages are fully handled, so the debt is paid before the NEXT read
        and never by withholding a reply the sender is already owed.
        """
        if messages:
            self._pending_wait = self.charge(messages, now=time.monotonic())

    def deficit(self, *, now: float) -> float:
        """Seconds still owed before the next read, charging NOTHING — the listener-scoped read.

        A stream intake caches its debt at charge time; a listener-wide bucket shared by concurrent
        connections has to recompute it at read time instead. Delegates to :meth:`charge` rather
        than re-deriving the arithmetic, so the two can never disagree.
        """
        owed = self.charge(0, now=now)
        if owed > 0.0:
            self._note_paced(owed, now=now)
        return owed

    def _note_paced(self, seconds: float, *, now: float | None = None) -> None:
        """Tally one APPLIED read delay and report it to the operator, throttled.

        Called from the two places a wait is actually acted on — :meth:`pace` for the stream pair and
        :meth:`deficit` for the listener pair — never from :meth:`charge`, which both of those route
        through and which ``deficit`` consults on every read. Counting in ``charge`` would tally the
        same outstanding debt once per consult and report a number that is not a count of anything.

        **Why pacing needs a voice at all.** The control is otherwise entirely invisible: it never
        drops, NAKs, refuses or errors, so a paced interface looks to the operator exactly like a
        slow one, and nothing is written anywhere. The 2026-08-11 ruling ships
        :data:`DEFAULT_MAX_MESSAGES_PER_SECOND` OFF *because* a safe number can only come from a
        site's own feed profile — and a site cannot tune a number it has no way to watch engage.
        Reporting is the half that makes the opt-in posture usable; it changes no default and paces
        nothing differently.

        Throttled to one line per :data:`_PACING_REPORT_SECONDS` because a pacer that is in deficit
        is consulted on every read, and an unthrottled line would restate one fact thousands of
        times. WARNING rather than INFO: a clinical interface being held back is an operator-facing
        condition, not routine chatter.

        **Metadata only.** The connection name, a count, a duration and the configured rate — never a
        frame, a peer address, or a byte of the body being paced (PHI.md; CLAUDE.md section 9).
        """
        self._paced_count += 1
        self._paced_seconds += seconds
        stamp = time.monotonic() if now is None else now
        if stamp < self._report_at:
            return
        logger.warning(
            "inbound message pacing engaged on %s: %d read delay(s) totalling %.3fs "
            "(max_messages_per_second=%g). The sender is being held back, not refused — no message "
            "is dropped. Raise the rate if this feed is legitimate.",
            self._name or "<unnamed inbound>",
            self._paced_count,
            self._paced_seconds,
            self._rate,
        )
        self._paced_count = 0
        self._paced_seconds = 0.0
        self._report_at = stamp + _PACING_REPORT_SECONDS

    @classmethod
    def for_rate(cls, rate: float | None, burst: float, *, name: str = "") -> _MessagePacer | None:
        """Build a pacer, or ``None`` when no rate is configured — the shipped default.

        The single place the off-default is honoured, so the four intakes that pace cannot drift
        apart on what "unset" means. See :data:`DEFAULT_MAX_MESSAGES_PER_SECOND` for why off.
        """
        return cls(rate, burst, now=time.monotonic(), name=name) if rate else None


def _pacing_settings(
    settings: Mapping[str, Any], *, transport: str = "MLLP source"
) -> tuple[float | None, float]:
    """Read ``(max_messages_per_second, message_burst)`` from one connection's settings.

    Shared by every intake that paces, so a rename, a default change or a coercion fix lands once
    instead of in four places that must agree. Absent rate -> OFF, deliberately against this
    module's "key absent -> secure default" convention; see :data:`DEFAULT_MAX_MESSAGES_PER_SECOND`.
    Burst defaults to one second's worth, so a peer that sends in bursts is not paced until it
    exceeds the SUSTAINED rate; it is meaningless when pacing is off. Both read ``"0"`` as their
    ``0`` and refuse a negative or NaN at build (BACKLOG #1872). ``transport`` only names the
    connector in that refusal; the MLLP listener takes the default so its call site is unchanged.
    """
    rate = positive_cap(
        settings.get("max_messages_per_second", DEFAULT_MAX_MESSAGES_PER_SECOND),
        float,
        knob="max_messages_per_second",
        transport=transport,
    )
    burst = positive_cap(
        settings.get("message_burst"), float, knob="message_burst", transport=transport
    )
    return rate, float(burst or rate or 0.0)


# --- the expected-sender allowlist (BACKLOG #4907) -------------------------------------------------

#: The connection-event reasons for a ``tls_client_subjects`` refusal: the inbound HTTP listener's
#: own reasons for the same two kinds, fixed strings, never anything from the certificate.
_SENDER_DENIED = "client certificate subject is not permitted"
_SENDER_RATE_LIMITED = "too many failed authentication attempts"


def _client_subjects_by_issuer(subjects: Any) -> dict[str, dict[str, str]] | None:
    """``tls_client_subjects`` as the matcher reads it, or ``None`` when the allowlist is off.

    Issuer DN -> each qualified name mapped to itself, the shape
    :func:`~messagefoundry.credential.client_cert_principal_under_issuer` reads, so this listener
    and the inbound HTTP listener's ``intake_client_subjects`` share one matcher. The ``MLLP()``
    factory has already checked the shape. This refuses anything that is not a non-empty table of
    non-empty lists, so a ``Source`` built some other way fails at construction rather than
    refusing every sender with no cause in the log. The message quotes no value."""
    if subjects is None:
        return None
    if (
        not isinstance(subjects, Mapping)
        or not subjects
        or any(not isinstance(names, list | tuple) or not names for names in subjects.values())
    ):
        raise ValueError(
            "MLLP tls_client_subjects must be a non-empty table keyed by the issuing CA's DN, each "
            "naming a non-empty list of qualified subjects such as 'SAN:DNS:partner.example' "
            "(BACKLOG #4907)"
        )
    return {str(issuer): {str(n): str(n) for n in names} for issuer, names in subjects.items()}


def _sender_issuer_lookup(
    name: str, cadata: str, subjects: Mapping[str, object]
) -> Callable[[bytes], str]:
    """Index the client CAs this listener loaded, and warn about an issuer key that cannot match.

    Returns the lookup from a leaf's DER to the subject of the loaded CA whose key signed it, or
    ``""``. A key naming no loaded CA, or two loaded CAs with one subject and different keys, would
    refuse every sender under it with nothing in the log, so each is warned about here, as the
    inbound HTTP listener does for ``intake_client_subjects``, as is a loaded certificate that is no
    CA with a loaded CA's subject (:meth:`~messagefoundry.pki.IssuerIndex.namesake_warnings`).
    Raises ``ValueError``, refusing the start, when :class:`~messagefoundry.pki.IssuerIndex`
    refuses the file; what it compares with the TLS library is stated there."""
    # Lazy: pki pulls in cryptography, which a listener without the allowlist never needs.
    from messagefoundry.pki import IssuerIndex

    index = IssuerIndex(cadata, label=f"{_tls_label('MLLP listener', name)}: tls_ca_file")
    for issuer in index.unmatched_keys(subjects):
        logger.warning(
            "MLLP listener %s: tls_client_subjects issuer %r names no CA certificate loaded from "
            "tls_ca_file, or names several with one subject and different keys; no sender "
            "certificate is admitted under it",
            name,
            issuer,
        )
    for warning in index.namesake_warnings():
        logger.warning("MLLP listener %s: tls_ca_file %s", name, warning)
    return index.issuer_of


class MLLPSource(SourceConnector):
    """Listen for inbound MLLP connections, hand each message to the pipeline handler,
    and frame whatever the handler returns back to the sender as the ACK.

    **The inbound resource caps are separate on purpose: each bounds a unit the others do not, so a
    peer can sit inside all of them but one.** ``max_connections`` counts sockets on this listener
    and ``max_connections_per_host`` counts sockets from one peer address; ``receive_timeout`` bounds
    SILENCE between reads and ``max_frame_seconds`` bounds one frame's life; ``max_frame_bytes``
    bounds that frame's size; ``max_inflight_frames`` bounds how many complete frames are in the
    handler at once. Each takes ``None``/``0`` to disable it.

    The caps BACKLOG #1725 added are documented once, on :data:`DEFAULT_MAX_CONNECTIONS_PER_HOST`,
    :data:`DEFAULT_MAX_FRAME_SECONDS` and :data:`DEFAULT_MAX_INFLIGHT_FRAMES` above — what each
    bounds, why the default is the number it is, and what it does NOT cover. Read those rather than a
    summary here; this docstring deliberately does not restate them, and does not count the caps
    either, because a closed count is a claim that goes stale the next time a cap is added.
    """

    def __init__(self, config: Source) -> None:
        s = config.settings
        # The bind interface is injected from the service's [inbound].bind_host (authors never set a
        # host on an inbound). Fall back to loopback for a missing/None value — never bind all
        # interfaces (0.0.0.0) by accident, since MLLP has no transport auth. See docs/CONNECTIONS.md.
        self.host: str = s.get("host") or "127.0.0.1"
        self.port: int = port_setting(s["port"], transport="MLLP")
        # The rule ingress_guards.ingress_encoding reads too, so the reply is encoded in the charset
        # the runner decoded the body with. Config load refuses an env() inbound encoding, which the
        # runner's decode would not resolve, and a non-str or unusable name (BACKLOG #2431); the str()
        # rule is the backstop that hands one that got past it to encode_reply's fallback, rather than
        # raising a TypeError that leaves the reply unsent.
        self.encoding: str = declared_encoding(s.get("encoding"))
        # The inbound's ack mode, read only to NAK a frame the handler faulted on (BACKLOG #1619).
        # The runner builds every other ACK itself.
        self.ack_mode: AckMode = config.ack_mode
        # Every cap on THIS listener: key absent -> secure default; None/0 -> disabled, in whichever
        # spelling arrives. `_cap_setting` is what makes that last clause true -- see it for why
        # deciding "off" before the conversion read a string `"0"` as a live cap of zero. It lives in
        # transports/base.py (BACKLOG #1872). Most caps go through `positive_cap` on top of it, which
        # refuses a negative or a NaN, as the raw-TCP, X12 and HTTP listeners do.
        # `max_connections_per_host` and `max_frame_seconds` keep guards of their own below, each
        # with its own message. An int cap is held to the count rule in `count_setting` on either
        # path (BACKLOG #3431).
        self.max_connections: int | None = positive_cap(
            s.get("max_connections", DEFAULT_MAX_CONNECTIONS),
            int,
            knob="max_connections",
            transport="MLLP",
        )
        self.max_connections_per_host: int | None = _cap_setting(
            s.get("max_connections_per_host", DEFAULT_MAX_CONNECTIONS_PER_HOST),
            int,
            knob="max_connections_per_host",
            transport="MLLP",
        )
        if self.max_connections_per_host is not None and self.max_connections_per_host < 1:
            # Only a NEGATIVE value reaches here: `_cap_setting` passes one through on purpose, and
            # it would be a cap that refuses every peer, including one holding zero connections,
            # since `0 >= -1`. Nothing is admitted, so `_release` never runs and
            # `_host_capacity_warned` grows one attacker-chosen key per address with nothing to clear
            # it: the unbounded table this control is not allowed to contain. Refuse at build, where
            # dry-run and `check` surface it, rather than at the first connection.
            raise ValueError(
                "MLLP max_connections_per_host must be at least 1 (value withheld; use None or 0 to "
                "disable the per-host cap)"
            )
        self.receive_timeout: float | None = positive_cap(
            s.get("receive_timeout", DEFAULT_RECEIVE_TIMEOUT),
            float,
            knob="receive_timeout",
            transport="MLLP",
        )
        self.max_frame_bytes: int | None = positive_cap(
            s.get("max_frame_bytes", DEFAULT_MAX_FRAME_BYTES),
            int,
            knob="max_frame_bytes",
            transport="MLLP",
        )
        self.max_frame_seconds: float | None = _cap_setting(
            s.get("max_frame_seconds", DEFAULT_MAX_FRAME_SECONDS),
            float,
            knob="max_frame_seconds",
            transport="MLLP",
        )
        if self.max_frame_seconds is not None and self.max_frame_seconds < 0:
            # Negative reaches here, and would expire every frame the instant one opened — a
            # listener that drops every sender, configured from a value the author meant as "off".
            # `_cap_setting` has already refused a NaN (BACKLOG #3432).
            raise ValueError(
                "MLLP max_frame_seconds must be a number of seconds, zero or more (value withheld; "
                "use None or 0 to disable the frame deadline)"
            )
        # BACKLOG #1725 act 3. Read through `positive_cap`, which also names the key when the value
        # is not a number; a negative one would let no frame be handled at all.
        self.max_inflight_frames: int | None = positive_cap(
            s.get("max_inflight_frames", DEFAULT_MAX_INFLIGHT_FRAMES),
            int,
            knob="max_inflight_frames",
            transport="MLLP",
        )
        # Message-rate pacing. Absent -> OFF, unlike the caps above; see _pacing_settings and
        # DEFAULT_MAX_MESSAGES_PER_SECOND for why that deviation is deliberate and ruled.
        self.max_messages_per_second, self.message_burst = _pacing_settings(s)
        # Carried only so a pacing report can name this connection (BACKLOG #290).
        self._pacing_name = config.name or ""
        self._reply_replacements = ReplyReplacements()  # BACKLOG #5799
        # Per-connection peer-IP allowlist (Tier 4 operability): when set, a connecting peer whose IP
        # is not listed is refused before anything reads its socket -- with TLS on, that is before
        # the handshake, on every loop (BACKLOG #1606; see _TLS_HANDSHAKE_TIMEOUT). Absent/empty = no
        # restriction.
        sa = s.get("source_ip_allowlist")
        self.source_ip_allowlist: list[str] | None = [str(x) for x in sa] if sa else None
        # WP-13b: per-connection inbound TLS (present a server cert; opt-in mTLS via tls_ca_file). Built
        # once here so a bad cert/key fails at build. None when tls is off → plaintext, byte-identical.
        # BACKLOG #4907: with tls_client_subjects set, the builder hands back the client trust store's
        # exact text, so the issuer index reads the bytes the context loaded, never a second read.
        self._client_subjects = _client_subjects_by_issuer(s.get("tls_client_subjects"))
        loaded_client_ca: list[str] = []
        self._ssl: ssl.SSLContext | None = _mllp_ssl_context(
            s,
            server=True,
            name=config.name or "",
            on_client_ca=loaded_client_ca.append if self._client_subjects else None,
        )
        #: The loaded CA that signed a sender's leaf, by its DER; ``None`` while the allowlist is off.
        self._issuer_of: Callable[[bytes], str] | None = None
        if self._client_subjects is not None:
            if not loaded_client_ca:
                # No client CA means no client certificate is requested, so every sender would be
                # refused with no start-time error to say why. The factory refuses this too.
                raise ValueError(
                    "MLLP tls_client_subjects needs tls=true and tls_ca_file: without a client CA "
                    "no sender certificate is requested, so no sender could be listed"
                )
            self._issuer_of = _sender_issuer_lookup(
                config.name or "", loaded_client_ca[0], self._client_subjects
            )
            # The certificate is checked once, after the handshake. A TLS 1.2 renegotiation could
            # present a different certificate after that check, so this listener refuses one. TLS
            # 1.3 has no renegotiation, and a listener without the allowlist is left as it was.
            assert self._ssl is not None  # a client CA was loaded, so a context was built
            self._ssl.options |= ssl.OP_NO_RENEGOTIATION
        #: Throttles the refused-sender WARNING as the admission throttles its refusals, so a sender
        #: that reconnects in a loop cannot write a line per connection (BACKLOG #4907).
        self._unlisted_log = RefusalLog()
        #: The same throttle for the spent-budget line, kept apart so neither line hides the other
        #: for an address inside one window.
        self._budget_log = RefusalLog()
        self._server: asyncio.Server | _AcceptingServer | None = None
        self._handler: InboundHandler | None = None
        #: The pre-read admission shared with the raw-TCP, X12 and HTTP listeners (vault BACKLOG
        #: #2606): the stop flag, the allowlist, both connection caps, the live counts per peer
        #: address and the throttled refusal log. A peer whose address the socket cannot report
        #: (`_peer_host` -> None) is never counted and never refused by the per-host cap.
        self._admission = ListenerAdmission(
            transport="MLLP",
            max_connections=self.max_connections,
            max_connections_per_host=self.max_connections_per_host,
            source_ip_allowlist=self.source_ip_allowlist,
            name=config.name or "",
        )
        # Live client writers + their handler tasks, so stop()/reload can actively close established
        # connections (a peer may hold one open for weeks) and bound the wait — server.wait_closed()
        # alone hangs on a still-connected sender on py3.12.1+ and is a no-op quiesce on 3.11 (H-2).
        self._clients: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task[None]] = set()
        # The `_handshake_accepted` tasks still inside the loop's TLS handshake, which stop() cancels
        # so their sockets close at once rather than at the handshake bound (BACKLOG #1606).
        self._handshakes: set[asyncio.Task[None]] = set()
        # True while this listener runs TLS handshakes itself with `start_tls`, after its own checks
        # (BACKLOG #1606); set at start() from the running loop, see `_upgrades_tls_itself`. False
        # with TLS on means `_AcceptingServer` instead.
        self._upgrade_tls = False
        # Failed TLS handshakes and their throttled `tls_handshake_failed` events (vault BACKLOG
        # #2613), on every loop since #3302, counted with the peer: by `_start_tls` on the stdlib
        # loop, and by `_handshake_accepted` under `_AcceptingServer` (BACKLOG #1606). This
        # listener never hooks the context (`HandshakeFailures.watch`).
        self._tls_failures = HandshakeFailures(self._emit_tls_failure)
        # The in-flight frame slots, `max_inflight_frames` of them; None when the bound is off.
        # Built at start() rather than here, so a slot a straggler from the previous run never
        # gave back cannot shrink the restarted listener's budget. Each holder releases the
        # semaphore object it acquired, never whatever this attribute names by then.
        self._inflight: asyncio.Semaphore | None = None

    @property
    def _stopping(self) -> bool:
        """True from the start of stop() until the next start() (BACKLOG #1606). `_on_client` refuses
        a connection that arrives while it is set, and a TLS connection whose handshake finishes
        while it is set, so a stopped listener never reads one. Held by the shared admission
        (vault BACKLOG #2606), which the other socket listeners read it from too."""
        return self._admission.stopping

    @_stopping.setter
    def _stopping(self, value: bool) -> None:
        self._admission.stopping = value

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        # leader_gate is ignored: a listen source runs on every node (each binds its own endpoint;
        # a load balancer / per-node ports distribute inbound connections), so there is no
        # shared-resource double-read to gate. Accepted only so the runner's call is uniform.
        self._handler = handler
        self._stopping = False  # a restart of this same instance serves again (see `_stopping`)
        guard_accepts()  # see messagefoundry.proactor_accept
        self._tls_failures.open()
        self._inflight = (
            asyncio.Semaphore(self.max_inflight_frames) if self.max_inflight_frames else None
        )
        # A TLS listener accepts PLAIN TCP and admits each socket before its handshake (BACKLOG
        # #1606), so the allowlist and both connection caps run before the handshake rather than
        # after it. On the stdlib loop it upgrades an admitted socket itself; `_upgrades_tls_itself`
        # says why other loops get `_AcceptingServer` instead.
        self._upgrade_tls = self._ssl is not None and _upgrades_tls_itself(
            asyncio.get_running_loop()
        )
        if self._ssl is not None:  # this listener counts its own failures; a hooked context would
            self._tls_failures.unwatch(self._ssl)  # count each one twice
        if self._ssl is None or self._upgrade_tls:
            self._server = await asyncio.start_server(
                self._on_tls_accept if self._upgrade_tls else self._on_client, self.host, self.port
            )
            return
        self._server = _AcceptingServer(
            await _bind_tcp(self.host, self.port), self._on_tls_socket, name=self._pacing_name
        )

    def _on_tls_socket(self, sock: socket.socket) -> None:
        """Take a socket `_AcceptingServer` accepted, in its own task (BACKLOG #1606). The socket
        stays in ``unwrapped`` while this listener still owns it, so the done callback can close it
        if the task ends first, even cancelled before its first step."""
        unwrapped = [sock]
        task = asyncio.get_running_loop().create_task(self._handshake_accepted(sock, unwrapped))
        self._client_tasks.add(task)
        task.add_done_callback(lambda done: self._accepted_task_done(done, unwrapped))

    def _accepted_task_done(self, task: asyncio.Task[None], unwrapped: list[socket.socket]) -> None:
        """`_client_task_done` for a `_handshake_accepted` task: drop it, close a socket the TLS
        layer never took, and log a fault the task did not handle itself."""
        self._client_tasks.discard(task)
        for sock in unwrapped:
            sock.close()
        if not task.cancelled() and (exc := task.exception()) is not None:
            logger.error("MLLP client connection task failed: %s", safe_exc(exc))

    async def _handshake_accepted(
        self, sock: socket.socket, unwrapped: list[socket.socket]
    ) -> None:
        """Admit a socket `_AcceptingServer` accepted, then run its TLS handshake through the loop,
        and hand a completed one to `_on_client` (BACKLOG #1606).

        Nothing has read the socket yet, so a refused one never starts a handshake. An admitted one
        holds its slot through the handshake and gives it back however the handshake ends; once it
        completes, `_on_client` takes the slot over. Both TLS bounds go to
        ``connect_accepted_socket``, which closes the socket on any failure once its transport holds
        it, a cancellation by stop() included. A handshake failure is logged and counted as
        `_start_tls` does it, with the peer. A failure before the transport holds the socket is no
        handshake failure and is not counted: the task's done callback closes the socket, and an
        ``OSError`` is logged here at DEBUG, any other exception there at ERROR.

        A connection closed CLEANLY during the handshake completes the wait with a result rather
        than an error, as `_start_tls` describes, so the transport comes back closed and never
        connected to the reader. That is a handshake that did not complete, and it is not counted.
        One that completed and was then closed is connected, so a frame it delivered is still read.
        """
        assert self._ssl is not None
        try:
            peer = _AcceptedPeer(sock)
        except OSError as exc:
            # Gone before anything read it; the done callback closes it.
            logger.debug("MLLP connection gone before admission: %s", safe_exc(exc))
            return
        peer_host = _peer_host(peer)
        refusal = self._admission.check(peer, peer_host)
        if refusal is not None:
            sock.close()
            if refusal.kind is not None:
                await self._emit_event(refusal.kind, peer_host=peer_host, reason=refusal.reason)
            return
        epoch = self._admission.admit(peer_host)
        handed_over = False
        try:
            loop = asyncio.get_running_loop()
            reader = asyncio.StreamReader()
            protocol = _HandshakeProtocol(reader)
            task = asyncio.current_task()
            assert task is not None  # always: `_on_tls_socket` runs this as a task
            self._handshakes.add(task)
            # Scheduled before the call, so it runs only once the call suspends. On the stdlib loops
            # (CPython 3.14 ``base_events._create_connection_transport``, read) and on uvloop (its
            # ``Loop.connect_accepted_socket``, recalled, not re-read), the first suspension is the
            # wait on the handshake, by when the TLS layer's transport holds the socket and closes
            # it however the call ends. A failure raised before it, such as the transport refusing the socket,
            # leaves the socket in ``unwrapped``, still this listener's, and no handshake ran. On a
            # loop not read, this rests on that loop keeping the same order.
            disown = loop.call_soon(unwrapped.clear)
            try:
                transport, _ = await loop.connect_accepted_socket(
                    lambda: protocol,
                    sock,
                    ssl=self._ssl,
                    ssl_handshake_timeout=_TLS_HANDSHAKE_TIMEOUT,
                    ssl_shutdown_timeout=_TLS_SHUTDOWN_TIMEOUT,
                )
                unwrapped.clear()  # the transport owns the socket now
            except OSError as exc:
                # Out of `_handshakes` before the report below awaits, so a stop() that cancels the
                # tasks still in their handshake cannot cancel a report already in flight.
                self._handshakes.discard(task)
                if unwrapped:
                    # Not a handshake failure, so not counted; the done callback closes the socket.
                    # DEBUG, as `_start_tls` logs a failure a peer may cause, such as a socket
                    # option refused on a socket the peer already reset.
                    logger.debug(
                        "MLLP connection from %s could not be handed to TLS: %s",
                        peer.get_extra_info("peername"),
                        safe_exc(exc),
                    )
                    return
                logger.debug(
                    "TLS handshake on MLLP from %s did not complete: %s",
                    peer.get_extra_info("peername"),
                    safe_exc(exc),
                )
                if not isinstance(exc, HUNG_UP):  # as in `_start_tls`
                    await self._tls_failures.note(peer_host, handshake_cause(exc))
                return
            finally:
                self._handshakes.discard(task)
                disown.cancel()
            if not protocol.connected:
                logger.debug(
                    "TLS connection on MLLP from %s closed during its handshake",
                    peer.get_extra_info("peername"),
                )
                return
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            handed_over = True
            await self._on_client(reader, writer, slot=(peer_host, epoch))
        finally:
            if not handed_over:
                self._admission.release(peer_host, epoch)

    def _on_tls_accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Take a new TLS-listener socket in plain TCP, then hand it to `_on_client` (BACKLOG #1606).

        Deliberately NOT a coroutine. The stdlib loop calls this inside the transport's
        ``connection_made``, before the first read is armed, and pausing reading here keeps every
        byte the peer sends, its ClientHello included, in the kernel until ``start_tls`` resumes
        reading under the TLS protocol. A coroutine callback first runs a loop turn later, and on a
        loop that has already read by then the ClientHello would land in the plaintext reader where
        the TLS layer never sees it. CPython 3.14's ``start_tls`` also moves such bytes across
        (gh-142352), so on the stdlib loop there are two guards.

        The task and writer are registered here too, so stop() finds a socket from its first moment,
        whether or not the loop's server offers ``close_clients()``.
        """
        # A stream's transport reads as well as writes; typeshed types the attribute write-only.
        cast(asyncio.Transport, writer.transport).pause_reading()
        self._clients.add(writer)
        task = asyncio.get_running_loop().create_task(self._on_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(lambda done: self._client_task_done(done, writer))

    def _client_task_done(self, task: asyncio.Task[None], writer: asyncio.StreamWriter) -> None:
        """Drop a finished TLS client task, close its socket if the task was cancelled or failed,
        and log a fault the task did not handle itself.

        asyncio does all three for a coroutine accept callback; `_on_tls_accept` is not one. The
        close matters for a task cancelled before its first step, whose own ``finally`` never ran,
        which would otherwise leave a paused socket open until it is collected."""
        self._client_tasks.discard(task)
        if task.cancelled():
            writer.close()
            return
        exc = task.exception()
        if exc is not None:
            logger.error("MLLP client connection task failed: %s", safe_exc(exc))
            writer.close()

    async def _start_tls(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
        """Run the TLS handshake on an admitted socket; ``False`` when it did not complete.

        Bounded both ends (BACKLOG #1606): the handshake by :data:`_TLS_HANDSHAKE_TIMEOUT`, and the
        close_notify exchange after a later ``writer.close()`` by :data:`_TLS_SHUTDOWN_TIMEOUT`,
        which otherwise holds the socket for asyncio's default of 30 s after its slot is freed. Read
        here rather than at import, so a test can shorten them.

        A failure is logged at DEBUG only, as asyncio itself did for a failed server handshake: a
        peer can fail handshakes as fast as it can connect, so a line per failure would let it fill
        the log. ``ssl.SSLError`` and the timeout's ``ConnectionAbortedError`` are both ``OSError``.

        **A connection closed CLEANLY during the handshake leaves the writer with no transport.**
        The TLS protocol's ``connection_lost(None)`` wakes the handshake waiter with a RESULT rather
        than an error, and clears the app transport first, so CPython's ``loop.start_tls`` returns
        ``None``. ``StreamWriter.start_tls`` stores that, then raises ``AttributeError`` from its
        own ``_replace_transport(None)``. stop() closing a socket still in its handshake is exactly
        this case. Left alone, every later ``close()``, and the writer's ``__del__``, raise too. So
        the raw transport, already closed, is put back and the socket is treated as a handshake
        that did not complete. An ``AttributeError`` with the transport still in place is a
        different fault and is re-raised.

        **After a successful upgrade the READER is pointed at the TLS transport too.**
        ``StreamWriter.start_tls`` swaps the writer's and the protocol's transport but leaves the
        reader on the raw socket, so the reader's flow control would pause the raw socket under
        the TLS layer. If that pause were in force at a close, the peer's close_notify could not be
        read and every such close would wait out :data:`_TLS_SHUTDOWN_TIMEOUT`. Pausing the TLS
        transport instead only stops delivery to the reader, which is what a loop-level TLS
        listener's reader does.
        """
        assert self._ssl is not None
        raw = writer.transport
        try:
            await writer.start_tls(
                self._ssl,
                ssl_handshake_timeout=_TLS_HANDSHAKE_TIMEOUT,
                ssl_shutdown_timeout=_TLS_SHUTDOWN_TIMEOUT,
            )
        except OSError as exc:
            logger.debug(
                "TLS handshake on MLLP from %s did not complete: %s",
                writer.get_extra_info("peername"),
                safe_exc(exc),
            )
            # Not counted: a peer that closed or reset the socket (`HUNG_UP`), nor stop()
            # aborting a handshake, which `HandshakeFailures.close` covers. A TLS error and the
            # handshake bound count.
            if not isinstance(exc, HUNG_UP):
                await self._tls_failures.note(_peer_host(writer), handshake_cause(exc))
            return False
        except AttributeError:
            if not _lost_its_transport(writer):
                raise
        if _lost_its_transport(writer):
            writer._transport = raw  # type: ignore[attr-defined]  # see the docstring
            logger.debug(
                "TLS connection on MLLP from %s closed during its handshake",
                raw.get_extra_info("peername"),
            )
            # Not counted, for the reason the OSError arm above gives: stop() closing a socket lands
            # here, and so does a peer that hangs up cleanly.
            return False
        reader._transport = writer.transport  # type: ignore[attr-defined]  # see the docstring
        return True

    @property
    def tls_handshake_failures(self) -> int:
        """Failed TLS handshakes this listener has seen since it was built, outside its stop()s
        (vault BACKLOG #2613)."""
        return self._tls_failures.count

    async def _emit_tls_failure(self, peer_host: str | None, reason: str) -> None:
        await self._emit_event("tls_handshake_failed", peer_host=peer_host, reason=reason)

    def _sender_listed(self, writer: asyncio.StreamWriter) -> bool:
        """Whether this connection's verified certificate is on ``tls_client_subjects`` (BACKLOG
        #4907), or ``True`` while the allowlist is off.

        Read after the handshake, so the chain is already verified against ``tls_ca_file``; what
        is left is the binding the CA does not give: ``tls_ca_file`` alone admits any certificate
        that CA ever signed. A listed name counts only under the loaded CA whose key signed the
        leaf, through the matcher the inbound HTTP listener and the operator API share, so a
        second CA in ``tls_ca_file`` cannot issue a listed name (the flaw BACKLOG #2287 closed on
        the HTTP listener). Deny by default: anything that cannot be established is unlisted."""
        if self._client_subjects is None:
            return True
        ssl_object = writer.get_extra_info("ssl_object")
        try:
            peercert = ssl_object.getpeercert() if ssl_object is not None else None
        except (ssl.SSLError, ValueError):
            # ValueError is ssl's "handshake not done": nothing verified. SSLError is a verified
            # certificate ssl cannot render, such as one with a long Registered ID OID (BACKLOG
            # #6627 item 2). Either way it is refused through the charged, audited refusal, never
            # left to escape into the per-connection handler, which neither charges nor audits.
            return False
        if not peercert:
            return False
        # Lazy, as _sender_issuer_lookup's: pki pulls in cryptography.
        from messagefoundry.pki import peer_othernames_intact

        verified = {
            **peercert,
            VERIFIED_ISSUER_KEY: self._verified_issuer(ssl_object),
            OTHERNAMES_INTACT_KEY: peer_othernames_intact(ssl_object),
        }
        return client_cert_principal_under_issuer(verified, self._client_subjects) is not None

    def _verified_issuer(self, ssl_object: Any) -> str:
        """The subject of the loaded CA that directly signed the sender's leaf, or ``""``.

        Read from the leaf's DER and the index alone. Never from ``getpeercert()["issuer"]``, which
        the issuing CA writes and OpenSSL matches to a CA loosely, folding case and whitespace; and
        never from ``get_verified_chain()``, which is empty on a resumed session. ``""`` matches no
        issuer, so a sender whose issuer cannot be established is refused."""
        issuer_of = self._issuer_of
        if issuer_of is None:
            return ""
        try:
            leaf_der = ssl_object.getpeercert(binary_form=True)
            return issuer_of(leaf_der) if leaf_der else ""
        except Exception as exc:
            # Deliberately broad, as the HTTP listener's twin is: anything that stops the issuer
            # being established must REFUSE the sender, never escape into the per-connection
            # last-resort handler. Scrubbed, with no traceback, since a subject can name a person.
            logger.warning(
                "MLLP listener %s: could not establish a sender certificate's issuer; refusing: %s",
                self._pacing_name,
                safe_exc(exc),
            )
            return ""

    async def _admit_sender(
        self, writer: asyncio.StreamWriter, peer_host: str | None
    ) -> tuple[InboundHandler, bool] | None:
        """The handler for this connection's frames and whether its sender is refused, or ``None``
        to close the connection unread (BACKLOG #4907). The allowlist off, the inbound handler.

        A sender outside ``tls_client_subjects`` gets the runner's ``refuse_unlisted_sender``,
        which records each frame its first read completes as ``ERROR`` before answering ``AR``, so
        none is accepted and dropped. With no refusal wired (a source built outside the runner)
        nothing could record its messages, so none is read.

        The injected failed-attempt budget follows ADR 0154 D6. The address's own arm is consulted
        read-only BEFORE the certificate is compared, so an address that has spent it is closed
        unread, whatever certificate it now presents. The global arm is consulted only once the
        compare has refused, and a listed sender is never refused. That leaves no way for refusals
        from other addresses to close a listed sender unread, which matters because MLLP has no
        setting that turns the global arm off. What each arm bounds is refusals: the address's arm
        those from one address, the global arm those from every address, and with each refusal its
        ``ERROR`` rows, its audit row and its event. Neither bounds the closes on a spent budget:
        each one still writes an audit row and an event, and only its log line is throttled, so a
        peer that keeps reconnecting on a spent budget drives one audit write per completed
        handshake. A refused sender is charged one failed attempt. A listed one is not noted as
        authenticated, nor is one on the HTTP ``mtls_subject`` arm, which reads its arms the same
        way (BACKLOG #6627 item 3): the note would gate nothing for the listed sender and would only
        exempt an unlisted certificate from the same address from the global arm. Each refusal writes the connection event and the audit row the HTTP listener
        writes for the same decision. The log line, the event and the audit row name the peer
        address only, never the certificate: a subject can name a person."""
        assert self._handler is not None
        if self._client_subjects is None:
            return self._handler, False
        peer = peer_host or "unknown"
        limiter = self.intake_rate_limiter
        if limiter is not None and not limiter.check_peer(peer):
            await self._refuse_spent_budget(peer, peer_host, which="its failed-attempt budget")
            return None
        if self._sender_listed(writer):
            return self._handler, False
        if limiter is not None and not limiter.check(peer):
            await self._refuse_spent_budget(
                peer,
                peer_host,
                which="the listener's global failed-attempt budget, as an unlisted sender",
            )
            return None
        if limiter is not None:
            limiter.charge_failure(peer)
        handle = self.refuse_unlisted_sender
        if count := self._unlisted_log.note(peer):
            logger.warning(
                "MLLP listener %s: the verified certificate of the sender at %s is not on "
                "tls_client_subjects under its issuing CA, or its names could not be read; %s "
                "(%d refused so far)",
                self._pacing_name,
                peer,
                "messages completed by its first read are recorded as ERROR, then the "
                "connection closes"
                if handle is not None
                else "nothing can record its messages here, so none is read and the "
                "connection closes",
                count,
            )
        await self._emit_event("auth_subject_denied", peer_host=peer_host, reason=_SENDER_DENIED)
        await self._audit_sender_refusal("auth_subject_denied", peer_host)
        return None if handle is None else (handle, True)

    async def _refuse_spent_budget(self, peer: str, peer_host: str | None, *, which: str) -> None:
        """Log, emit and audit a ``tls_client_subjects`` sender closed unread on a spent
        failed-attempt budget, its own address's or, for an unlisted sender, the global one.
        ``which`` names the arm in the log line, so a close on the global arm does not read as
        the address's own failures."""
        if count := self._budget_log.note(peer):
            logger.warning(
                "MLLP listener %s: the sender at %s has spent %s for tls_client_subjects; "
                "closing the connection unread (%d refused so far)",
                self._pacing_name,
                peer,
                which,
                count,
            )
        await self._emit_event(
            "auth_rate_limited", peer_host=peer_host, reason=_SENDER_RATE_LIMITED
        )
        await self._audit_sender_refusal("auth_rate_limited", peer_host)

    async def _audit_sender_refusal(self, kind: str, peer_host: str | None) -> None:
        """Write the tamper-evident ``audit_log`` row for a ``tls_client_subjects`` refusal, under
        the action the HTTP listener writes for the same ``kind`` (BACKLOG #4907).

        The detail names the setting and nothing from the certificate. Fail-soft, as HTTP's is: an
        audit fault must not drop the connection, so it is logged, scrubbed, and the refusal goes
        on. No sink (a source built outside the runner) writes nothing."""
        sink = self.on_intake_audit
        if sink is None:
            return
        try:
            await sink(INTAKE_AUDIT_ACTIONS[kind], peer_host, "mode=tls_client_subjects")
        except Exception as exc:  # fail-soft; an audit bug cannot drop an MLLP client
            logger.warning("MLLP intake audit emit failed: %s", safe_exc(exc))

    def _intake(self, writer: asyncio.StreamWriter) -> IntakeContext:
        """The intake context of an admitted connection (vault BACKLOG #2607): how its sender was
        admitted, with no IP address (owner ruling 2026-11-22). A client certificate is required
        only where ``tls_ca_file`` set ``CERT_REQUIRED``, so only then is its subject
        read; with ``tls_client_subjects`` on, reaching here means it was listed."""
        subject: str | None = None
        if self._ssl is None:
            mode = IntakeAuth.NONE
        elif self._ssl.verify_mode is not ssl.CERT_REQUIRED:
            mode = IntakeAuth.TLS
        else:
            mode = IntakeAuth.MTLS if self._client_subjects is None else IntakeAuth.MTLS_SUBJECTS
            try:
                # Lazy, as _sender_listed's: pki pulls in cryptography.
                from messagefoundry.pki import peer_subject

                subject = peer_subject(writer.get_extra_info("ssl_object"))
            except BaseException as exc:  # noqa: BLE001 -- the record is optional; the sender is not
                # peer_subject already turns an unreadable certificate into None, so what lands
                # here is a defect, a pyo3 PanicException (a BaseException) among them. It is
                # logged, and the sender is still served, as it was before this record existed.
                # A cancellation or an interpreter exit is not a defect of the read, so
                # :data:`_RERAISED_FROM_INTAKE` is re-raised before anything is logged. The log line names
                # the type and frames, never the message, which could quote the certificate, and
                # a subject can name a person.
                if isinstance(exc, _RERAISED_FROM_INTAKE):
                    raise
                frames = "; ".join(
                    f"{frame.filename}:{frame.lineno} in {frame.name}"
                    for frame in traceback.extract_tb(exc.__traceback__)
                )
                logger.error(
                    "MLLP listener %s: reading the sender certificate's subject for the intake "
                    "context failed with %s at %s; the connection's messages are stored without "
                    "a subject",
                    self._pacing_name,
                    type(exc).__name__,
                    frames,
                )
                subject = None
        return IntakeContext(
            transport="mllp",
            auth_mode=mode,
            cert_subject=subject,
            # Reaching here means the address passed source_ip_allowlist, when one is set.
            address_listed=True if self.source_ip_allowlist is not None else None,
        )

    async def _handle_bounded(
        self, message: bytes, handler: InboundHandler, intake: IntakeContext | None = None
    ) -> str | None:
        """Run the inbound handler inside one of this listener's in-flight slots, if the bound is on
        (BACKLOG #1725 act 3).

        The wait is a plain ``acquire()``: first come, first served, never refused, and cancellable,
        which is how stop() ends it past its shutdown grace, as it ends a slow handler. A frame
        that is waiting is never given up otherwise, for the reason on
        :data:`DEFAULT_MAX_INFLIGHT_FRAMES`. The slot is released as soon as the handler returns or
        raises, before the ACK is written, so a slow reader of ACKs cannot hold one: the bound is
        on the HANDLING path only. The semaphore released is the one acquired, even if a restart
        has replaced ``_inflight`` meanwhile.

        ``handler`` is the inbound handler, or for a refused sender the runner's
        ``refuse_unlisted_sender``, which records the frame as ``ERROR`` and returns the ``AR``
        reply, if any (BACKLOG #4907). That takes a slot too, as it writes to the store.

        ``intake`` is the connection's intake context, which :func:`deliver` hands to a handler
        that takes one (vault BACKLOG #2607).
        """
        async with self._slot():
            return await deliver(handler, message, intake)

    def _slot(self) -> contextlib.AbstractAsyncContextManager[object]:
        """One of this listener's in-flight slots, or a context that waits for nothing when the
        bound is off. :meth:`_handle_bounded` and a held frame's retries both take theirs here."""
        return self._inflight if self._inflight is not None else contextlib.nullcontext()

    @property
    def sockport(self) -> int:
        """The actual bound port (useful when configured with port 0 in tests)."""
        assert self._server is not None
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def stop(self) -> None:
        # First, so a connection that reaches `_on_client` from here on is refused there unread,
        # and no handshake failure from here on is counted.
        self._stopping = True
        self._tls_failures.close()
        # Stop accepting NEW connections (this alone does not close established ones).
        if self._server is not None:
            self._server.close()
        # Close established client connections BEFORE awaiting the server — otherwise
        # server.wait_closed() hangs on py3.12.1+ waiting for in-flight handlers of a peer that
        # holds its connection open. Closing the writer makes each read loop return EOF; a message
        # mid-handler still finishes its commit (the body is durably stored before any ACK, so
        # at-least-once holds — only a not-yet-sent ACK is lost, which the sender retries). Then
        # await the connection tasks with a bounded grace and cancel any stragglers (review H-2).
        try:
            for writer in list(self._clients):
                writer.close()
            # A socket still in its TLS handshake is the listener's own from its accept on (BACKLOG
            # #1606). Where it upgrades TLS itself it is in `_clients` (`_on_tls_accept`), so the
            # loop above closes it and its handshake fails rather than completing mid-stop. Under
            # `_AcceptingServer` its task is in `_handshakes`, and cancelling that task makes
            # `connect_accepted_socket` close the socket.
            for task in list(self._handshakes):
                task.cancel()
            #
            # Then close every transport the SERVER tracks, a wider set than `_clients`: a plain-TCP
            # socket accepted in the same turn stop() began, before `_on_client` first ran. That
            # comes BEFORE the task wait below. For an established TLS client on the stdlib loop
            # this closes the raw socket under the writer just closed; its close_notify is already
            # queued, and close() sends what is queued before it closes, so stop() does not wait
            # out `_TLS_SHUTDOWN_TIMEOUT`. A handler mid-commit is untouched, as with
            # writer.close(). It awaits nothing, so it cannot wedge on the Proactor (#55).
            #
            # ONLY WHERE THE SERVER HAS IT. uvloop's Server (0.22.1) has no close_clients(), and
            # uvicorn runs the engine on uvloop wherever it is installed (see
            # `_upgrades_tls_itself`). Called unguarded, it raised AttributeError here, so a
            # reload's first stop() failed, left that listener unbound, and the reload restarted
            # nothing. `_AcceptingServer` has none either. What is lost without it, and what holds:
            # * the same-turn plain-TCP socket above. The one-turn yield below lets it reach
            #   `_on_client`, which refuses it unread on `_stopping`.
            # * stop() can wait, inside the grace below, for an established TLS peer's close_notify,
            #   up to `_TLS_SHUTDOWN_TIMEOUT`: `_on_client`'s finally waits for the close exchange.
            # * uvloop's wait_closed() returns once the listening socket is closed, so the wait this
            #   block exists to cut short does not happen there.
            close_clients = getattr(self._server, "close_clients", None)
            if close_clients is not None:
                close_clients()
            # One loop turn, so a client task created but not yet started (its handshake completed
            # in the same turn stop() began) runs now and meets `_stopping`, rather than first
            # running after stop() has returned. That narrows the window to asyncio's own
            # scheduling; it does not claim to close every interleaving.
            await asyncio.sleep(0)
            pending = [task for task in self._client_tasks if not task.done()]
            if pending:
                _done, still_running = await asyncio.wait(pending, timeout=_CLIENT_SHUTDOWN_GRACE)
                for task in still_running:
                    task.cancel()
                if still_running:
                    await asyncio.gather(*still_running, return_exceptions=True)
            self._clients.clear()
            self._client_tasks.clear()
            self._handshakes.clear()
            # Vault BACKLOG #2613: report the handshake failures a trailing event still held.
            # `_emit_event` is fail-soft, so this cannot fail stop(). `flush` says why it does
            # nothing once a restart has begun.
            await self._tls_failures.flush()
        finally:
            # Clear the per-host tables with them, in a `finally` so a stop() cancelled or failing
            # anywhere above still clears them (vault BACKLOG #2847), as the raw-TCP, X12 and HTTP
            # listeners already did. A client task the runner ABANDONS when a stop() overruns
            # (wiring_runner's demotion path leaves the drain running and reuses this same instance
            # at the next promotion) may not run its `finally` before the restart, so a count it
            # holds would survive into the restarted listener, and `release`'s own docstring names
            # what that costs: a per-host count left behind by a missed release locks that peer
            # out. A straggler that releases AFTER the restart has re-admitted its host carries the
            # epoch of the run that admitted it, and `reset` advances the epoch, so that release
            # leaves the restarted listener's per-host count alone rather than undercounting it
            # (vault BACKLOG #2939). `active` still drops on it: that socket was open until then,
            # and the global cap that predates this row reads it. What the epoch leaves open while
            # a straggler is still live is stated once, in `ListenerAdmission.release`.
            self._admission.reset()
        # Now that no client handlers are in flight, this should complete promptly — but on the Windows
        # ProactorEventLoop a still-pending overlapped accept/read can make wait_closed() never return,
        # which (on the suite's single shared session loop) wedges every subsequent test with no output
        # until the CI job cap cancels it (#55, same class as the #17 Windows teardown hang). Bound it:
        # the listener is already .close()'d and every client task is done/cancelled, so a wait_closed()
        # that hasn't returned within the grace is the OS-level overlapped-op wedge, not work in flight —
        # abandoning it is safe (the socket is closed) and converts an infinite teardown into a bounded one.
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except TimeoutError:
                logger.warning("MLLP server.wait_closed() exceeded shutdown grace; abandoning")
            self._server = None

    async def _note_reply_replaced(self, peer_host: str | None) -> None:
        """Count one replaced reply, and send the throttled ``reply_replaced`` event if one is due."""
        reason = self._reply_replacements.note()
        if reason is not None:
            await self._emit_event("reply_replaced", peer_host=peer_host, reason=reason)

    async def _emit_event(
        self, kind: str, *, peer_host: str | None = None, reason: str | None = None
    ) -> None:
        """Fire one connection event (Corepoint-style log, #46) to the injected sink, **fail-soft**: a
        capture/store hiccup must NEVER raise into the per-client loop or block accept (pure observer).
        No-op when the sink is unset (capture off → byte-identical)."""
        sink = self.on_connection_event
        if sink is None:
            return
        try:
            await sink(kind, peer_host, reason)
        except Exception as exc:  # swallow + log; a capture bug can't drop an MLLP client
            logger.warning("MLLP connection-event emit failed: %s", safe_exc(exc))

    async def _drain_ack(self, writer: asyncio.StreamWriter) -> None:
        """Flush one already-written ACK to the sender under :data:`_ACK_DRAIN_GRACE` (BACKLOG #1617).

        Re-raises the ``TimeoutError`` rather than handling it here. That is deliberate: a
        ``TimeoutError`` IS an ``OSError``, so a peer that stopped reading is released down the
        **same** path a real reset already takes — ``_on_client``'s outer ``OSError`` arm frees the
        ``max_connections`` slot, emits ``peer_reset`` and closes the socket. A second release path
        beside that one is how a slot leaks. Only the warning is added here, where the peer is still
        in hand and the outer arm's redacted ``peer_reset`` alone would not say which bound fired.
        """
        try:
            await asyncio.wait_for(writer.drain(), _ACK_DRAIN_GRACE)
        except TimeoutError:
            logger.warning(
                "MLLP-level ACK to %s not drained within %.1fs; dropping the connection",
                writer.get_extra_info("peername"),
                _ACK_DRAIN_GRACE,
            )
            raise

    def _owes_handler_failure_reply(self) -> bool:
        """Whether this inbound answers each frame in HL7, so a handler fault owes the sender a NAK.

        Mirrors the runner, which replies only on an HL7 inbound with acknowledgements on.
        ``content_type`` is injected by the runner; ``None`` (a direct build, as in tests) reads as
        HL7, the MLLP default.
        """
        return owes_hl7_reply(self.ack_mode, self.content_type)

    def _handler_failure_nak(self, message: bytes) -> tuple[bytes, bool] | None:
        """The framed ``AE`` NAK (``CE`` in enhanced mode) for a frame the inbound handler faulted
        on, and whether characters its charset cannot hold were replaced in it, or ``None`` if none
        can be framed. Call it only when a reply is owed.

        **Why AE.** It is this engine's code for "not accepted, and not because of what the message
        says". The runner answers ``AR`` for every refusal it treats as final and ``AE`` only for a
        temporary one, at least a strict-validation timeout that fired before any worker thread
        began the validate and a streaming-detach budget held by concurrent detaches
        (BACKLOG #5078, owner ruling of 2026-11-03, decision log d20261104T032854299-7235a9,
        stamped in UTC), or for a configuration fault an operator must fix, such as an unusable
        inbound codec name, which does not clear on its own (BACKLOG #5102). The strict outcomes
        are tabled in ``docs/HL7-VALIDATION.md``, *Tier 2*; the detach classes are
        ``_detach_refusal_kind`` in ``pipeline/wiring_runner.py``. A handler fault is the engine's
        own and says nothing about the body, so it takes the temporary code. The engine's own MLLP
        destination reads the same split: it retries ``AE`` and dead-letters ``AR`` at once. An
        ``AR`` here would dead-letter an engine-to-engine hop on a store blip.

        Built defensively, because the fault may have come from reading this very message. Only a
        bounded prefix up to the first segment break is decoded and parsed, so a large frame costs
        nothing extra on the event loop. A header that cannot be read, or a ``build_ack`` that
        faults on it, falls back to the header defaults. The text is fixed and names no exception,
        so nothing from the message or the fault reaches the sender.
        """
        header: Peek | str = ""
        try:
            prefix = message[:_NAK_HEADER_SCAN_BYTES].lstrip()
            breaks = [i for i in (prefix.find(b"\r"), prefix.find(b"\n")) if i >= 0]
            first_segment = prefix[: min(breaks, default=len(prefix))]
            header = Peek.parse(normalize(first_segment, encoding=self.encoding))
        except Exception as exc:  # noqa: BLE001 -- an unreadable header: the NAK uses the defaults
            logger.warning("MLLP-level NAK cannot echo the message header: %s", safe_exc(exc))
        for inbound in (header, ""):
            try:
                nak = build_ack(
                    inbound, code="AE", text=_HANDLER_FAILURE_NAK_TEXT, ack_mode=self.ack_mode
                )
                return frame_reply_reporting(
                    MLLP_CODEC, nak, self.encoding, connection=self._pacing_name
                )
            except Exception as exc:  # noqa: BLE001 -- fall back to the defaults, then give up
                logger.warning(
                    "MLLP-level NAK for a handler fault could not be built: %s", safe_exc(exc)
                )
        return None

    async def _answer_handler_failure(
        self,
        message: bytes,
        exc: Exception,
        peer: object,
        peer_host: str | None,
    ) -> tuple[bool, bytes | None]:
        """Log and record a handler fault that is not held. Returns whether a reply is owed, and
        the framed NAK.

        BACKLOG #1619. The runner lets a store exception at the ingress commit propagate, so a
        store outage used to reach the listener's last-resort catch. That catch dropped the
        connection with no reply and recorded ``framing_error``, so the sender saw a reset and the
        event log blamed framing.

        Now the event is ``handler_error``. A sender that expects replies gets a NAK, and then the
        connection closes, as before. Closing keeps two things the old drop gave for free. Frames
        the sender pipelined behind this one go unanswered, so it resends them after this one and
        order holds. And a sender pinned to a node whose store is down reconnects, which lets a
        load balancer move it.

        A sender that expects no reply never resends, so ``_on_client`` holds its frame with
        :func:`~messagefoundry.transports.base.hold_and_retry` instead and does not call this
        (BACKLOG #5022). The one no-reply case that does come here is a refused sender (BACKLOG
        #4907), whose connection closes after this read either way: a hold would keep a refused
        peer's socket open for a whole store outage, so its frame gets this one attempt, and the
        refusal's ``ERROR`` row is lost, as docs/CONNECTIONS.md states for that case.

        Nothing is ACKed here, so the ACK-after-commit rule holds. A fault that came after a
        commit does mean the resend commits another copy, which at-least-once delivery allows.
        """
        reason = safe_exc(exc)
        owed = self._owes_handler_failure_reply()
        framed = self._handler_failure_nak(message) if owed else None
        nak = None if framed is None else framed[0]
        if nak is not None:
            outcome = f"answering MSA-1 {_CODES[self.ack_mode]['AE']}, then closing the connection"
        elif owed:
            outcome = "no reply could be framed; closing the connection"
        else:
            # BACKLOG #4907: only a refused sender reaches here with no reply owed.
            outcome = (
                "this inbound sends no reply; the sender is refused, so closing the connection"
            )
        logger.error(
            "MLLP message from %s failed unexpectedly in the inbound handler: %s (%s)",
            peer,
            reason,
            outcome,
        )
        await self._emit_event("handler_error", peer_host=peer_host, reason=reason)
        if framed is not None and framed[1]:
            await self._note_reply_replaced(peer_host)
        return owed, nak

    async def _on_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        slot: tuple[str | None, int] | None = None,
    ) -> None:
        """Serve one connection. ``slot`` is the peer host and epoch of a slot
        `_handshake_accepted` already took for it, which this call then owns and releases."""
        assert self._handler is not None
        if self._stopping:
            # Reached after stop() began, so nothing will wait for this task: refuse the connection
            # before it is registered, admitted or read (see `_stopping`). The close is not awaited.
            # A socket this listener upgrades itself is still plain TCP here; one
            # `_handshake_accepted` hands over is in TLS, and its close is bounded by
            # `_TLS_SHUTDOWN_TIMEOUT`. No message was read, so the sender retries against the
            # restarted listener.
            logger.debug("MLLP connection refused: the listener is stopping")
            if slot is not None:
                self._admission.release(*slot)
            self._clients.discard(writer)  # `_on_tls_accept` may have registered it
            writer.close()
            return
        # Register before anything else so stop() can always find + close this connection — no race
        # with a client that connects just as we're stopping (review H-2). A `_handshake_accepted`
        # task is already registered, and `_accepted_task_done` drops it when it ends: dropped here
        # instead, it would leave `_client_tasks` while the finally below still awaits the close,
        # so stop() would not wait for it (BACKLOG #2479).
        task = asyncio.current_task() if slot is None else None
        self._clients.add(writer)
        if task is not None:
            self._client_tasks.add(task)
        # Kill Nagle/delayed-ACK so our framed ACK reply is not held back on the request-response
        # round-trip with the sender (see _set_tcp_nodelay). Applies to the accepted client socket.
        _set_tcp_nodelay(writer)
        peer_host = _peer_host(writer)
        established = False  # paired with a single `closed` event on a clean/idle end
        failed = False  # an error close is covered by its specific failure kind — don't double-emit
        close_reason = "eof"
        # True from the start of a TLS handshake until it succeeds (BACKLOG #1606). The handshake
        # runs under the TLS protocol, which does not pass a close during it back to the stream
        # protocol, so `wait_closed()` below would wait out its whole bound on a socket that is
        # already closed.
        handshaking = False
        try:
            # The allowlist, the global cap and the per-host cap (BACKLOG #1725), decided by the
            # admission shared with the other socket listeners (vault BACKLOG #2606). A per-host
            # refusal is the SAME `at_capacity` kind with a `max_connections_per_host` reason. A
            # refused connection takes no slot, so nothing is released.
            if slot is not None:
                peer_host, epoch = slot  # decided before the handshake, as the slot was taken
            else:
                refusal = self._admission.check(writer, peer_host)
                if refusal is not None:
                    if refusal.kind is not None:
                        await self._emit_event(
                            refusal.kind, peer_host=peer_host, reason=refusal.reason
                        )
                    return  # refused (closed in the outer finally)
                epoch = self._admission.admit(peer_host)
            # The `established` emit sits INSIDE the try whose finally releases the slot. It is
            # fail-soft against `Exception` but not against `CancelledError`, and stop() cancels
            # straggling client tasks — so a cancellation delivered here used to escape past
            # `_release`. That leaked an `_active` count before; with a per-host table it would leak
            # an entry nothing ever decrements, locking that address out until restart. The TLS
            # handshake sits inside it for the same reason (BACKLOG #1606): the slot is held while
            # the handshake runs, and given back however the handshake ends.
            try:
                if self._upgrade_tls:
                    handshaking = True
                    if not await self._start_tls(reader, writer):
                        return  # never a session: no `established`, so no `closed` either
                    handshaking = False
                    if self._stopping:
                        return  # the handshake finished after stop() began: refuse it unread
                # BACKLOG #4907: the expected-sender allowlist. See the method.
                admitted = await self._admit_sender(writer, peer_host)
                if admitted is None:
                    return  # closed unread: the sender keeps whatever it had not had read
                handle, unlisted = admitted
                # Vault BACKLOG #2607: who sent this connection's messages, read once. A refused
                # sender's frames go to the refusal, which records no intake context.
                intake = None if unlisted else self._intake(writer)
                if not unlisted:
                    established = True
                    await self._emit_event("established", peer_host=peer_host)
                decoder = MLLPDecoder(max_frame_bytes=self.max_frame_bytes)
                pacer = _MessagePacer.for_rate(
                    self.max_messages_per_second, self.message_burst, name=self._pacing_name
                )
                # The frame deadline (BACKLOG #1725), on the clock the raw-TCP and X12 listeners
                # share (vault BACKLOG #2606). It runs from the first byte of ANY kind after the
                # last completed frame (vault BACKLOG #2847); DEFAULT_MAX_FRAME_SECONDS says why.
                clock = FrameClock(
                    transport="MLLP",
                    max_frame_seconds=self.max_frame_seconds,
                    receive_timeout=self.receive_timeout,
                )
                while True:
                    # ASVS 2.4.1 / 15.2.2 — the wait is BEFORE the read, never around the handler.
                    # The engine's own waits (pacing, an intake pause) do not spend the frame budget:
                    # `_MessagePacer` promises it "never drops, never NAKs and never refuses", and a
                    # pace that spent it could close a connection holding a partial frame.
                    withheld_from = time.monotonic()
                    if pacer is not None:
                        await pacer.pace()
                    # BACKLOG #290: the engine-wide intake pause, BEFORE the read for the
                    # same reason as the pacer. Every frame already read was handled and ACKed
                    # above, so nothing waits here un-committed; the peer's unread bytes stay its
                    # own. The sync `intake_open` check keeps an open gate free of a coroutine and
                    # a closure on every read of this hot path.
                    if not intake_open(self.intake_gate) and not await wait_for_intake(
                        self.intake_gate,
                        stopped=lambda: self._stopping or writer.is_closing() or reader.at_eof(),
                    ):
                        break  # stopping while paused: close as on EOF, nothing was read
                    clock.withhold(withheld_from)
                    chunk, bound = await clock.read(reader, writer)
                    if bound is not None:
                        close_reason = bound  # past the idle bound or the frame deadline
                        break
                    if not chunk:
                        break
                    try:
                        decoded = 0
                        handler_dropped = False
                        for message in decoder.feed(chunk):
                            decoded += 1
                            fault: str | None = None
                            try:
                                # BACKLOG #1725 act 3: bounded per listener; see the method.
                                reply = await self._handle_bounded(message, handle, intake)
                            except Exception as exc:  # noqa: BLE001 -- see _answer_handler_failure
                                # BACKLOG #1619: the handler faulted on a frame the decoder read
                                # cleanly, which is not a framing fault. A store outage at the
                                # ingress commit is one reachable case.
                                if unlisted or self._owes_handler_failure_reply():
                                    owed, nak = await self._answer_handler_failure(
                                        message,
                                        exc,
                                        writer.get_extra_info("peername"),
                                        peer_host,
                                    )
                                    if not owed:
                                        # A refused sender is not held: it closes after this read.
                                        continue
                                    if nak is not None:
                                        writer.write(nak)
                                        await self._drain_ack(writer)
                                    handler_dropped = True
                                    break
                                # BACKLOG #5022: no reply is owed, so the sender never resends
                                # and this frame is its only copy. Only the scrubbed text leaves
                                # this clause; recover_handler_fault in transports/base.py says why.
                                fault = safe_exc(exc)
                            if fault is not None:
                                # Set until recovered, so a cancel inside the hold is no clean close.
                                failed = True
                                try:
                                    # Each retry takes an in-flight slot, as _handle_bounded does,
                                    # and gives it back before the next pause. The hold waits for
                                    # it itself, so a cancel during that wait is no cut-off attempt.
                                    reply = await hold_and_retry(
                                        lambda raw: deliver(handle, raw, intake),
                                        message,
                                        fault,
                                        transport="MLLP",
                                        peer=writer.get_extra_info("peername"),
                                        log=logger,
                                        stopped=lambda: self._stopping,
                                        report=lambda reason: self._emit_event(
                                            "handler_error", peer_host=peer_host, reason=reason
                                        ),
                                        record_loss=self.record_lost_frame,
                                        slot=self._slot,
                                    )
                                except HandlerFaultUnrecovered:
                                    handler_dropped = True  # handler_error is recorded; close
                                    break
                                failed = False
                            if reply is not None:
                                # ADR 0205: a reply never carries a second frame boundary.
                                wire, replaced = frame_reply_reporting(
                                    MLLP_CODEC,
                                    reply,
                                    self.encoding,
                                    connection=self._pacing_name,
                                )
                                writer.write(wire)
                                if replaced:
                                    # BACKLOG #5799: a reply whose characters the charset forced
                                    # a replacement of, throttled per listener. A frame byte
                                    # turned into a space is not one, and writes only its warning.
                                    await self._note_reply_replaced(peer_host)
                                await self._drain_ack(writer)
                        if unlisted and decoded:
                            # BACKLOG #4907: every frame this read completed was recorded above,
                            # then the connection closes. The certificate cannot change within
                            # the session, so every later frame would be refused too. Closing
                            # bounds what a refused sender has recorded per connection to the
                            # frames of the first read that completes one, which can include a
                            # frame begun in earlier reads (up to max_frame_bytes), and leaves
                            # anything it has not yet had read with the sender.
                            handler_dropped = True
                        if handler_dropped:
                            failed = True  # handler_error or the sender refusal says why
                            break
                        # Charge AFTER the messages in this chunk are fully handled and ACKed.
                        if pacer is not None:
                            pacer.settle(decoded)
                    except MLLPFrameError as exc:
                        peer = writer.get_extra_info("peername")
                        logger.warning(
                            "MLLP frame from %s over cap; closing connection: %s", peer, exc
                        )
                        failed = True
                        await self._emit_event(
                            "frame_oversize", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break  # drop the connection rather than buffer without bound
                    except OSError:
                        raise  # peer reset / write failure → handled by the outer OSError catch (quiet)
                    except Exception as exc:
                        # Last-resort (ASVS 16.5.4): an unexpected codec error must not let the
                        # per-connection task die silently or leak detail. Log redacted; drop the conn.
                        # A HANDLER fault no longer lands here: the inner arm above answers it
                        # (BACKLOG #1619). What still does includes a reply the listener's
                        # encoding cannot carry and cannot replace characters in (BACKLOG #5799).
                        peer = writer.get_extra_info("peername")
                        logger.error(
                            "MLLP connection from %s failed unexpectedly: %s", peer, safe_exc(exc)
                        )
                        failed = True
                        await self._emit_event(
                            "framing_error", peer_host=peer_host, reason=safe_exc(exc)
                        )
                        break
                    # Reached on the success path alone: every arm above breaks or raises.
                    # `FrameClock.after_read` says why `decoded` makes the clock per frame, and why
                    # bytes outside a frame start it too (vault BACKLOG #2847).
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
                # Bound the close (see stop()): an unbounded writer.wait_closed() on the Windows
                # Proactor can never complete on a pending overlapped op, and the per-client task then
                # never finishes — so stop()'s `asyncio.wait(pending, ...)` grace never sees it done and
                # the whole shutdown wedges. Bounding it here makes the task always terminate (#55).
                # Skipped for a socket whose TLS handshake never finished: see `handshaking`.
                if not handshaking:
                    await asyncio.wait_for(writer.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except (TimeoutError, OSError):
                pass
            # Pair every `established` with one `closed` (clean EOF / idle). Emitted last (after the
            # socket is closed) so a cancel during shutdown can't skip the writer cleanup.
            if established and not failed:
                await self._emit_event("closed", peer_host=peer_host, reason=close_reason)


register_destination(ConnectorType.MLLP, MLLPDestination)
register_source(ConnectorType.MLLP, MLLPSource)
