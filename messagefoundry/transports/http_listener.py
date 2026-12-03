# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Inbound HTTP/1.1 listen source — a connector-owned SOAP/REST web-service receiver (ADR 0023).

A partner ``POST``s a body (JSON / XML / text / HL7-over-HTTP) and the listener decodes it, hands it
to the pipeline's receipt handler (:mod:`~messagefoundry.transports.receipt`) much as
:class:`~messagefoundry.transports.mllp.MLLPSource` hands a de-framed MLLP message, and returns a
**``202 Accepted`` respond-with-receipt** the instant the raw body is durably committed to the
ingress stage — mirroring MLLP's AA-on-receipt (ACK-on-receipt, ADR 0001). A post-ingress
routing/transform/delivery failure happens *after* the ``202`` and is **not** reflected in the HTTP
status — it surfaces only as the message's ``ERROR``/dead-letter disposition + the AlertSink, exactly
as a post-ACK MLLP failure does. A body the pipeline handler refuses at ingress (recorded ``ERROR``,
no ingress row) is never answered ``202``: a temporary refusal is answered ``503`` with
``Retry-After``, an over-size one ``413``, a permanent one ``422``, and a configuration one ``503``
with no ``Retry-After``, each naming the ``ERROR`` row as ``refused_message_id`` (ADR 0154
amendments 2026-09-26, 2026-10-30 and 2026-11-04). A configuration refusal is one the inbound's own
configuration caused, at least an unusable codec name: it clears only once an operator fixes the
configuration (BACKLOG #2431, #5102).

**Why this lives in ``transports/`` and not ``api/``.** The one-way dependency rule (CLAUDE.md §2/§4)
forbids ``transports/`` from importing ``api/``. The engine's FastAPI app stays the admin/RBAC surface;
message intake is a registry connector that owns its own bound ``asyncio`` socket. So this is a
**stdlib-only** HTTP/1.1 request reader over ``asyncio.start_server``, or, for TLS on a loop that
is not a stdlib loop class, over the MLLP listener's own accept loop (BACKLOG #2479) — **no new
web-framework dependency** (FastAPI/uvicorn are an ``api/`` concern).

It is a faithful ``MLLPSource`` sibling: it inherits the per-connection IP allowlist, per-connection
inbound TLS, the runner's exposed-gate (``check_http_tls_exposure``), ADR 0031 fault isolation, and the
ADR 0021 ``connection_event`` log (**on by default** — ``[diagnostics].connection_events`` is ``True``
and the per-connection flag inherits it; see ``docs/PHI.md`` §7). The DoS guards have HTTP analogs: ``max_connections``
(connection-flood), ``receive_timeout`` (slow-loris — bounds the time to read the request line +
headers + body), and ``max_body_bytes`` (the ``MLLPDecoder`` frame cap's HTTP twin — a
``Content-Length`` / read ceiling).

**Two response modes.** The default is the cheap, correct ``202``-respond-with-receipt path (ADR 0023
D3). An inbound naming ``reply_from`` instead **blocks** the HTTP turn until the named outbound's reply
has been captured *and committed*, then returns it as the body (ADR 0154 increment B, via the ADR 0013
capture seam) — see :func:`~messagefoundry.config.wiring.Http` for the settings and their check-time
refusals. ``GET``/``HEAD`` are answered with a static, non-PHI health response **without** an ingress
row; any other method is ``405``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
import traceback
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any, ClassVar, assert_never, cast

from messagefoundry.config.listener_proxies import (
    IPV6_KEY_PREFIX,
    TrustedProxies,
    read_trusted_proxies,
)
from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.credential import (
    OTHERNAMES_INTACT_KEY,
    VERIFIED_ISSUER_KEY,
    client_cert_principal_under_issuer,
    constant_time_match_any,
)
from messagefoundry.netaddr import (
    IPV4_COMPATIBLE,
    IPV4_MAPPED_BASE,
    NAT64_LOCAL_USE,
    NAT64_WELL_KNOWN,
    host_address,
    not_a_host_address,
)
from messagefoundry.proactor_accept import guard_accepts
from messagefoundry.redaction import safe_exc
from messagefoundry.tls_handshake_failures import HUNG_UP, HandshakeFailures, handshake_cause
from messagefoundry.transports.admission import ListenerAdmission
from messagefoundry.transports.base import (
    INTAKE_AUDIT_ACTIONS,
    InboundHandler,
    InboundReply,
    ReplyOutcome,
    SourceConnector,
    port_setting,
    positive_cap,
    positive_seconds,
    register_source,
    wait_for_intake,
)
from messagefoundry.transports.mllp import (
    _TLS_HANDSHAKE_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_RECEIVE_TIMEOUT,
    _AcceptedPeer,
    _AcceptingServer,
    _bind_tcp,
    _HandshakeProtocol,
    _lost_its_transport,
    _MessagePacer,
    _mllp_ssl_context,
    _pacing_settings,
    _peer_host,
    _set_tcp_nodelay,
)

# The MLLP listener's own predicate, re-exported so a test can force either path on this module
# alone (BACKLOG #2479): this listener runs the same accept loop where it returns False.
from messagefoundry.transports.mllp import _upgrades_tls_itself as _upgrades_tls_itself
from messagefoundry.transports.receipt import ReceiptHandler, RefusalKind, require_receipt

if TYPE_CHECKING:
    from messagefoundry.pki import IssuerIndex

__all__ = [
    "DEFAULT_BIND_HOST",
    "DEFAULT_MAX_BODY_BYTES",
    "BODY_BUDGET_RETRY_AFTER_SECONDS",
    "DEFAULT_MAX_HANDSHAKES_PER_HOST",
    "DEFAULT_MAX_HEADER_BYTES",
    "DEFAULT_MAX_INFLIGHT_BODY_BYTES",
    "HttpRequest",
    "HttpRequestError",
    "HttpSource",
    "reply_seconds",
]

logger = logging.getLogger(__name__)

#: The address a listener with a missing or blank ``host`` binds. The runner's peer-control gate
#: (``check_http_intake_auth``) reads it for a missing or blank host too.
DEFAULT_BIND_HOST = "127.0.0.1"

# Resource caps (DoS guards), HTTP analogs of the MLLP frame/connection/idle caps. All overridable per
# connection via Http() settings; None/0 (in any spelling) disables a cap explicitly where noted.
DEFAULT_MAX_BODY_BYTES = (
    16 * 1024 * 1024
)  # 16 MiB — matches the MLLP frame cap + the engine ceiling
DEFAULT_MAX_HEADER_BYTES = (
    64 * 1024
)  # cap the request line + headers (a header-flood / slow-loris guard)
#: The most sockets one peer address may hold a ``max_connections`` slot with while still in
#: their TLS handshake (vault BACKLOG #4888). A TLS socket holds one from its admission, before its
#: handshake, on every event loop (BACKLOG #2479). 32 is an eighth of
#: :data:`DEFAULT_MAX_CONNECTIONS`, the ratio the other listeners' per-host cap ships at, so at the
#: default ``max_connections`` a stalling address could hold at most an eighth of the listener. The
#: budget does not scale with ``max_connections``: at 32 slots or fewer, ``max_connections`` refuses
#: first and one stalling address could hold every slot. ``docs/DEPLOYMENT.md``, *Per-address
#: listener caps behind the VIP*, holds the rationale and the L4 load-balancer counter-case.
DEFAULT_MAX_HANDSHAKES_PER_HOST = 32
#: The most body bytes the whole listener holds at once, across every request whose body is being
#: read or handed to the engine (BACKLOG #6978). ``max_body_bytes`` bounds one body and
#: ``max_connections`` the connections, so without this the bodies in flight were bounded only by
#: their product, 4 GiB at the defaults. 256 MiB is sixteen bodies at the default
#: ``max_body_bytes``: room for a burst of large ones, a sixteenth of that product.
DEFAULT_MAX_INFLIGHT_BODY_BYTES = 256 * 1024 * 1024
#: The most body bytes one read takes while the budget is charged, so a share grows with the bytes
#: actually received rather than with what a peer declared.
_BODY_CHUNK_BYTES = 64 * 1024
#: The intake_auth modes this listener enforces: ``_authorize_head`` checks the two key modes and
#: ``_authorize_peer_cert`` the certificate one. Any other value is refused when the source is built
#: (BACKLOG #6979). Written here rather than read from the config layer, so a mode added there and
#: not enforced here is refused rather than served unauthenticated; a test pins the two equal.
_INTAKE_AUTH_MODES = ("none", "api_key", "bearer", "mtls_subject")
#: Added to the unknown-mode refusal when the value is a ``str`` subclass, such as an enum member,
#: which is refused for its type alone; it names the remedy without naming the value.
_PLAIN_STR_HINT = ", as a plain str: pass the string itself, such as an enum member's .value"
#: The ``Retry-After`` seconds on the ``503`` refusing a body the in-flight budget has no room for.
#: The budget frees as soon as the bodies ahead of it are committed, so a short wait is enough.
BODY_BUDGET_RETRY_AFTER_SECONDS = 5
_HEADER_CAP_OFF_HINT = (
    "this cap cannot be switched off; leave it unset or None for the 64 KiB default"
)

# On stop()/reload, established clients are closed and their handlers given this long to finish an
# in-flight commit before the connection tasks are cancelled (mirrors MLLPSource; bounds shutdown).
_CLIENT_SHUTDOWN_GRACE = 5.0


class HttpRequestError(Exception):
    """A request could not be parsed / exceeded a cap **before** an ingress row was written.

    Carries the HTTP ``status`` to return synchronously (the HTTP twin of MLLP's synchronous AR/AE
    NAK) and a connection-event ``kind`` (ADR 0021 §7, metadata-only) for the pre-ingress failure.
    """

    def __init__(
        self, status: int, reason: str, *, kind: str, headers: Mapping[str, str] | None = None
    ) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.kind = kind
        #: The client address a listed proxy forwarded, which the failed-attempt budget keyed this
        #: refusal on, or ``None`` where it keyed on the socket peer (BACKLOG #5525). Set by
        #: ``HttpSource._authorize_head``, and read only to record it beside the socket peer.
        self.forwarded_for: str | None = None
        #: Extra response headers this refusal owes the peer — ``WWW-Authenticate`` on a ``401``,
        #: ``Retry-After`` on a ``429`` (ADR 0154 D6). Additive so the intake-auth refusals ride the
        #: shipped ``HttpRequestError`` arm in ``_serve_one`` rather than growing a parallel one.
        self.headers = dict(headers) if headers else None


class HttpRequest:
    """One parsed inbound HTTP request — method/path/headers + the body bytes.

    Treated as **untrusted data** (CLAUDE.md §8): the method/path/headers are surfaced as routing
    metadata (ADR 0004 §4), never executed; the body is handed verbatim to the pipeline handler.
    """

    __slots__ = (
        "method",
        "target",
        "headers",
        "body",
        "repeated",
        "forwarded_header",
        "expects_continue",
    )

    def __init__(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes,
        repeated: frozenset[str],
        forwarded_header: str = "",
        expects_continue: bool = False,
    ) -> None:
        self.method = method
        self.target = target
        self.headers = headers
        self.body = body
        #: Names of the headers that appeared more than once, lower-cased with ``_`` read as ``-``
        #: (so ``x_api_key`` and ``x-api-key`` count as one name, as a folding front end reads them).
        #: ``headers`` keeps only the LAST value of each, so a caller that reads a security-relevant
        #: header checks here first (BACKLOG #2051).
        self.repeated = repeated
        #: Every ``X-Forwarded-For`` line joined with ``,`` in the order received, as uvicorn joins
        #: them. ``headers`` keeps only the last line, and the walk in
        #: ``HttpSource._forwarded_client`` must cross line boundaries (BACKLOG #5525).
        self.forwarded_header = forwarded_header
        #: Whether the client holds its body back for a ``100 Continue`` (BACKLOG #6476): a
        #: single ``Expect: 100-continue`` on a version above HTTP/1.0. See :func:`_expects_continue`.
        self.expects_continue = expects_continue


def _status_line(status: int) -> str:
    reason = {
        100: "Continue",
        200: "OK",
        202: "Accepted",
        204: "No Content",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        405: "Method Not Allowed",
        408: "Request Timeout",
        411: "Length Required",
        413: "Payload Too Large",
        422: "Unprocessable Content",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }.get(status, "")
    # The fallback is the empty reason-phrase, not "OK". RFC 9110 §15 makes the phrase advisory and
    # allows it to be empty (the SP before it is still required), so an unmapped code goes out as
    # `HTTP/1.1 599 ` — uninformative but true. Defaulting to "OK" is what serialised the
    # at-capacity refusal as `HTTP/1.1 503 OK`: a response whose line claimed success while its code
    # reported failure. Completing the table fixes the code we emit today; the honest fallback fixes
    # whichever one we forget to add next.
    return f"HTTP/1.1 {status} {reason}"


#: A header field-name: RFC 9110 ``token`` — one or more ``tchar``. Notably excludes ``:`` and space.
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: A header field-value: printable US-ASCII, no leading or trailing space, and **no control
#: characters at all** — which is what excludes CR and LF, the header-injection primitive.
_HEADER_VALUE_RE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?")

#: ``Content-Length = 1*DIGIT`` (RFC 9112 section 6.2), used INSTEAD of ``int()`` on the intake
#: path. ``int()`` accepts a leading sign and PEP 515 underscores, so ``1_0`` framed ten bytes and
#: ``+3`` framed three -- both measured against the shipped parser (BACKLOG #1125).
_CONTENT_LENGTH_RE = re.compile(r"[0-9]+")

#: The two headers that frame a request body. A name that becomes one of these once ``_`` is read
#: as ``-`` is refused (BACKLOG #1913): ``Transfer_Encoding`` is a valid token, so it slipped past
#: both framing guards here, while a front end that folds underscores into hyphens reads it as real.
_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})

#: The health-probe methods: answered with a static 200 and no ingress row (ADR 0023 D2).
_HEALTH_PROBE_METHODS = frozenset({"GET", "HEAD"})

#: Methods this listener ingests a body for. Each must declare a ``Content-Length``; with none the
#: request is refused 411 in the head parse rather than read to EOF (BACKLOG #1125). Every OTHER
#: method, the health probes included, may declare only ``Content-Length: 0``: it declares no body
#: and desyncs nothing, and it is the shape a health checker actually sends. A non-zero length is
#: refused, because those are the declared bytes this listener would never read.
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


def _expects_continue(version: str, expect: str | None, lines: int) -> bool:
    """Whether a request asks for ``100 Continue`` before its body: one ``Expect`` line, on a
    version above HTTP/1.0, whose whole value is ``100-continue`` in any case (RFC 9110 section
    10.1.1).

    Anything else is not answered, and its body is read as before BACKLOG #6476: an HTTP/1.0
    request, which a server MUST NOT send a 1xx to (section 15.2); any other expectation,
    rather than a ``417``, which section 10.1.1 allows but does not require; and, deliberately, an
    ``Expect`` sent on two lines or holding a list. A front end may read only the first line, or
    not parse the list, and then not anticipate an interim answer this listener would send, which
    is the shape the duplicate ``Host`` and credential refusals exist to prevent (BACKLOG #1972,
    #2051). Ignoring such a request costs its client only the wait it has without this answer."""
    return (
        version != "HTTP/1.0"
        and lines == 1
        and expect is not None
        and expect.lower() == "100-continue"
    )


#: The ``error`` text of every answer to a body the receipt handler refused AFTER recording it with
#: status ERROR. ``RegistryRunner._handle_inbound_http`` holds the guards that do this. The receipt
#: path and the sync-reply path both answer it, so a caller is never told a refused body was accepted
#: (owner ruling 2026-09-26, the ADR 0154 amendment of that date, BACKLOG #1960).
_NOT_ACCEPTED = "message was not accepted"

#: The ``Retry-After`` seconds on the ``503`` answering a TEMPORARY ingress refusal, as ADR 0154's
#: 2026-10-30 amendment states it (BACKLOG #2105). The ``503`` with ``Retry-After`` is the owner
#: ruling of 2026-09-30. The sync path's shutting-down ``503`` in ``_reply_to_wire`` is a different
#: answer and sets its own.
TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS = 5


def _refusal_status(kind: RefusalKind) -> tuple[int, dict[str, str] | None]:
    """The status a refusal of ``kind`` is answered with, and its extra headers (ADR 0154
    amendments 2026-10-30 and 2026-11-04). Only a temporary refusal invites a re-send soon, with
    ``Retry-After``; a configuration refusal is the same ``503`` without it, since it clears only
    when an operator acts (BACKLOG #5102). An over-size body answers the same ``413`` as one over
    ``max_body_bytes``. One ``match`` with ``assert_never`` decides both, so mypy refuses a new kind
    left unmapped rather than a ``KeyError`` answering ``500`` after the ``ERROR`` row was written,
    and no kind gets its header from a second test."""
    match kind:
        case RefusalKind.TEMPORARY:
            return 503, {"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)}
        case RefusalKind.CONFIGURATION:
            return 503, None
        case RefusalKind.OVERSIZE:
            return 413, None
        case RefusalKind.PERMANENT:
            return 422, None
        case _:
            assert_never(kind)


#: A ``Content-Length`` with more significant digits than this is refused. It is far past any body
#: cap, and ``int()`` raises past 4300 digits (CPython's ``sys.int_info.default_max_str_digits``),
#: counting leading zeros, which escaped as a 500. So the head parse strips the zeros, checks this
#: cap, and stores the normalised digits; no ``int()`` ever sees the raw wire text.
_MAX_CONTENT_LENGTH_DIGITS = 18

#: A request-target: visible US-ASCII only (RFC 9112 section 3.2, RFC 3986). No space, HTAB, VT,
#: FF or other control character, which some recipients treat as request-line separators.
_REQUEST_TARGET_RE = re.compile(r"[\x21-\x7e]+")

#: A control character in a header field-value (RFC 9110 section 5.5 allows VCHAR, obs-text, SP and
#: HTAB). CR and LF are already refused with the head; this catches the rest, NUL included.
_FIELD_VALUE_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

#: ``HTTP-version = "HTTP/" DIGIT "." DIGIT`` (RFC 9112 section 2.3), and the major version must be 1.
#: A ``startswith("HTTP/")`` test accepted ``HTTP/1.1x``; a fronting proxy that parses the version
#: strictly and an origin that does not is one of the shapes a desync is built from. HTTP/0.9 has no
#: header block and HTTP/2 is not a text protocol, so neither is parsed with HTTP/1.1 framing.
_HTTP_VERSION_RE = re.compile(r"HTTP/1\.[0-9]")


def _validated_header(name: str, value: str) -> str:
    """One serialized ``Name: value`` line, or raise if either side could break the header block.

    **Rejects rather than sanitises** (ADR 0154 D5 / AC-9). The existing
    ``_strip_header_control_chars`` helper cannot serve here: it contains no regex and it *removes*
    offending characters, which would silently reshape a partner's ``Content-Type`` into something
    they never sent instead of failing the turn.

    Uses ``re.fullmatch`` deliberately, never a ``$``-anchored ``re.match``: in Python ``$`` also
    matches immediately before a trailing newline, so ``match(r"...$", "text/plain\\r\\n...")`` would
    accept the very injection this exists to stop.

    The offending **value is never placed in the exception** — it is partner-controlled and, on the
    capture path, potentially PHI. The header name is enough to diagnose the configuration.
    """
    if not _HEADER_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid HTTP header name: {name!r}")
    if not _HEADER_VALUE_RE.fullmatch(value):
        raise ValueError(
            f"invalid HTTP header value for {name!r} (control characters or whitespace)"
        )
    return f"{name}: {value}"


#: The browser-safety baseline every response from this listener carries (ASVS 3.4.3 / 3.4.4 / 3.4.6).
#:
#: **This is a deliberate SECOND copy of ``api/header_floor.BASELINE_SECURITY_HEADERS`` and the
#: floor's CSP beside it (``FLOOR_CSP``: frame-ancestors and base-uri), and the duplication is forced by the dependency rule this
#: module's own docstring states: ``transports/`` must not import ``api/``** (and ``header_floor``
#: imports Starlette, which has no business in a connector). A copy that can drift silently is the
#: failure ``header_floor`` exists to end, so it does not drift silently here either:
#: ``tests/test_inbound_http_source.py`` imports both and asserts they are equal, which is the single
#: place a divergence reds. Do not "fix" this by importing across the boundary.
#:
#: ``Strict-Transport-Security`` is deliberately ABSENT. It would have to be gated on THIS
#: connection's own TLS context (``Http(tls_certfile=...)``) rather than on the API's, and on the same
#: RFC 6797 notability tests the API applies -- that is a separate piece of work, named rather than
#: half-built, because a wrongly-gated HSTS is worse than none.
_BASELINE_RESPONSE_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    # base-uri beside frame-ancestors, as the API floor sends it (ASVS 3.4.3, BACKLOG #2341). One
    # field, decided by NAME: no caller of build_response supplies a CSP today (handlers cannot set
    # response headers here), and one that did would own the whole policy, as the test pins.
    ("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'"),
)

#: The interim answer to ``Expect: 100-continue`` (RFC 9110 section 15.2.1, BACKLOG #6476). Built
#: here rather than by :func:`build_response`, which writes final answers with ``Content-Length``
#: and ``Connection: close``; a 1xx carries neither. It still carries the baseline above, as the
#: harness sink's interim answer does, so every response this listener writes has it.
_CONTINUE = "\r\n".join(
    [
        _status_line(100),
        *(_validated_header(name, value) for name, value in _BASELINE_RESPONSE_HEADERS),
        "",
        "",
    ]
).encode("ascii")


def build_response(
    status: int,
    body: str = "",
    *,
    content_type: str = "application/json",
    extra_headers: Mapping[str, str] | None = None,
) -> bytes:
    """Serialize a minimal HTTP/1.1 response. ``Connection: close`` — the first slice is
    one-request-per-connection (no keep-alive), which sidesteps a pipelining/half-close attack surface
    and matches the fire-and-forget webhook shape. No PHI is ever placed in a response body here.

    ``extra_headers`` carries the auth challenges intake authentication owes a peer —
    ``WWW-Authenticate`` on a ``401``, ``Retry-After`` on a ``429``.

    **Every response also carries :data:`_BASELINE_RESPONSE_HEADERS`** (ASVS 3.4.4 / 3.4.6). This
    function is the chokepoint every final answer feeds, so the baseline is a property of the
    serializer rather than a list of remembered call sites. The one other response, the interim
    :data:`_CONTINUE`, is built beside the baseline from the same tuple. It matters most on the ADR 0154 sync-reply
    path below, which echoes a DOWNSTREAM PARTNER'S ``Content-Type`` verbatim beside partner-supplied
    bytes: without ``nosniff`` and a framing decision that response can serve a partner-derived
    ``text/html`` document over this listener's own TLS. ``extra_headers`` still wins on a name
    collision.

    **Every header name and value, including ``content_type``, is validated here rather than at the
    call site.** This function joins the header block with ``\\r\\n``, so it *is* the chokepoint: a
    value carrying CR or LF is a header-injection primitive, and validating in the callers would mean
    each future consumer has to remember. Today every caller passes a literal, so this guards against
    a future one — notably the captured-reply path, which echoes a partner's ``Content-Type``.

    **A ``204`` carries no entity headers.** RFC 9110 §15.3.5 forbids a body on a ``204``, and
    ``Content-Length: 0`` beside it is at best noise and at worst a parser tripwire — some clients
    treat an entity header on a bodyless status as a framing error. That matters here rather than
    academically: ``reply_on_empty="204"`` is the default answer for a partner reply that is
    deliberately empty, so this is ordinary traffic, not an edge case."""
    payload = body.encode("utf-8")
    headers = [_status_line(status)]
    if status != 204:
        headers.append(_validated_header("Content-Type", content_type))
        headers.append(f"Content-Length: {len(payload)}")
    supplied = {name.casefold() for name in (extra_headers or {})}
    # setdefault semantics, not an unconditional write: a caller that has made its own decision about
    # one of these names keeps it, and no name is ever emitted twice. Placed BEFORE extra_headers so
    # the reading order matches the precedence.
    headers.extend(
        _validated_header(name, value)
        for name, value in _BASELINE_RESPONSE_HEADERS
        if name.casefold() not in supplied
    )
    headers.extend(_validated_header(name, value) for name, value in (extra_headers or {}).items())
    headers.extend(("Connection: close", "", ""))
    return "\r\n".join(headers).encode("ascii") + payload


async def _read_head(
    reader: asyncio.StreamReader,
    *,
    max_header_bytes: int,
) -> HttpRequest:
    """Read + parse the request line and headers only, applying the header cap.

    Returns an :class:`HttpRequest` whose ``body`` is still empty; the caller decides when — and
    whether — to read it, via :func:`_read_body`.

    **The split is a security boundary, not tidying** (ADR 0154 D6). It is what lets intake
    authentication examine a request's credentials *before* its body is buffered. Authenticating
    after a combined read would let an anonymous peer command up to
    ``max_connections × max_body_bytes`` of resident heap before a single credential byte was
    examined. The connection cap cannot shed that load either,
    because it is consulted earlier still, in ``_on_client``. Keep any new pre-body refusal here.

    Raises :class:`HttpRequestError` (carrying the status + connection-event kind) on an unbounded
    header read, a malformed request line, ambiguous framing, or a missing or repeated ``Host``,
    so the caller can answer synchronously **before** any ingress row is written."""
    # Request line + headers, bounded by max_header_bytes (so a peer can't stream headers forever).
    # Each refusal is raised OUTSIDE its handler: IncompleteReadError.partial holds every header byte
    # read so far, credentials included, and a raise inside the handler would chain it (#2085).
    head = b""
    refused: HttpRequestError | None = None
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        refused = HttpRequestError(400, "incomplete request head", kind="framing_error")
    except asyncio.LimitOverrunError:
        # StreamReader's own buffer limit tripped before the terminator — treat as an oversize head.
        refused = HttpRequestError(413, "request head exceeds cap", kind="frame_oversize")
    if refused is not None:
        raise refused
    if len(head) > max_header_bytes:
        raise HttpRequestError(413, "request head exceeds cap", kind="frame_oversize")

    # HTTP/1.1 header octets are latin-1 (RFC 7230), which maps every byte, so this cannot fail.
    text = head.decode("iso-8859-1")

    # A BARE LF IS REFUSED BEFORE THE HEAD IS SPLIT, and this one is not pedantry (BACKLOG #1125).
    # RFC 9112 section 2.2 makes CRLF the only line terminator. Splitting on "\r\n" alone leaves a
    # bare LF INSIDE a line, which measurably fused two headers into one: `Host: t\nContent-Length: 3`
    # parsed to a single `host` field and the Content-Length VANISHED from the dict, so both framing
    # guards below inspected a request whose framing header they could no longer see. A bare LF in
    # the request line was worse -- the header dict came out EMPTY while the body was still read.
    # A fronting proxy that accepts bare LF as a terminator and an origin that does not is the
    # textbook desync pair, so this is refused rather than normalised.
    #
    # A BARE CR is the same primitive from the other side. RFC 9112 section 2.2 lets a recipient
    # treat it as a line break, so `Host: h\rContent-Length: 3` is a Host header here and a
    # Content-Length to a proxy that splits on CR. That shape measurably reached the POST path with
    # the Content-Length hidden inside the Host value.
    bare = text.replace("\r\n", "")
    if "\n" in bare:
        raise HttpRequestError(400, "bare LF in request head", kind="framing_error")
    if "\r" in bare:
        raise HttpRequestError(400, "bare CR in request head", kind="framing_error")

    try:
        lines = text.split("\r\n")
        request_line = lines[0]
        method, target, version = request_line.split(" ", 2)
    except ValueError as exc:
        raise HttpRequestError(400, "malformed request line", kind="framing_error") from exc
    # `method = token` (RFC 9110 section 9.1). Checked here because the method now selects the
    # framing rule below, so a method this parser and a proxy disagree on is a framing decision.
    if (
        not _HEADER_NAME_RE.fullmatch(method)
        or not _REQUEST_TARGET_RE.fullmatch(target)
        or not _HTTP_VERSION_RE.fullmatch(version)
    ):
        raise HttpRequestError(400, "malformed request line", kind="framing_error")

    headers: dict[str, str] = {}
    header_counts: dict[str, int] = {}
    # Counted with `_` folded into `-`, because some front ends fold the two (BACKLOG #1913), so a
    # repeat hidden behind an underscore spelling is still a repeat (BACKLOG #2051).
    folded_counts: dict[str, int] = {}
    forwarded_lines: list[str] = []
    for line in lines[1:]:
        if not line:
            continue
        # A LINE THAT STARTS WITH SPACE OR TAB IS AN obs-fold CONTINUATION (RFC 9112 section 5.2),
        # and a server must refuse it or unfold it. Before this check `.strip()` read
        # ` Content-Length: 3` as a real framing header, while a proxy that unfolds reads it as
        # more of the previous header's value. Refused, like every other shape the two could split on.
        if line[0] in " \t":
            raise HttpRequestError(400, "obsolete line folding in header", kind="framing_error")
        name, sep, value = line.partition(":")
        if not sep:
            raise HttpRequestError(400, "malformed header line", kind="framing_error")
        # WHITESPACE BEFORE THE COLON IS A MUST-REJECT (RFC 9112 section 5.1), not something to
        # strip. `.strip()` normalised `Content-Length : 3` into a valid framing header, which is
        # precisely the shape a strict proxy drops and a lenient origin honours.
        if name != name.rstrip():
            raise HttpRequestError(400, "whitespace before header colon", kind="framing_error")
        # `field-name = token`. Anything else is a name a proxy may read differently.
        if not _HEADER_NAME_RE.fullmatch(name):
            raise HttpRequestError(400, "malformed header line", kind="framing_error")
        # Only OWS (SP and HTAB) is trimmed. `str.strip()` also removed VT, FF, NBSP and NEL, so
        # `Content-Length: 3\x0b` framed three bytes here while a strict proxy refused the header.
        if _FIELD_VALUE_CTL_RE.search(value):
            raise HttpRequestError(400, "control character in header value", kind="framing_error")
        key = name.lower()
        folded = key.replace("_", "-")
        if folded != key and folded in _FRAMING_HEADERS:
            raise HttpRequestError(400, "underscore in a framing header name", kind="framing_error")
        header_counts[key] = header_counts.get(key, 0) + 1
        folded_counts[folded] = folded_counts.get(folded, 0) + 1
        headers[key] = value.strip(" \t")
        if key == _FORWARDED_FOR:
            forwarded_lines.append(headers[key])

    # Reject AMBIGUOUS framing before any Content-Length is trusted — the HTTP request-smuggling
    # defense (RFC 7230 §3.3.3). A duplicate Content-Length / Transfer-Encoding, or the two present
    # together, is exactly how a request is desynced past a fronting proxy (a dict collapses the
    # duplicate silently, so it must be caught here). A conformant client sends neither. Checked for
    # every method, before the GET/HEAD no-body short-circuit — smuggled framing on a GET still counts.
    if header_counts.get("content-length", 0) > 1 or header_counts.get("transfer-encoding", 0) > 1:
        raise HttpRequestError(400, "duplicate framing header", kind="framing_error")
    if "content-length" in headers and "transfer-encoding" in headers:
        raise HttpRequestError(
            400, "ambiguous framing: Content-Length with Transfer-Encoding", kind="framing_error"
        )

    # The method is NOT case-folded: it is a case-sensitive token (RFC 9110 section 9.1), and it
    # picks the framing rule below. Folding `post` to POST would apply a rule a proxy does not.

    # FRAMING IS DECIDED HERE, FOR EVERY METHOD, BEFORE ANY METHOD DISPATCH (BACKLOG #1125, ASVS
    # 4.2.1). RFC 9112 makes framing a property of the MESSAGE, not of the method, and the earlier
    # arrangement -- a GET/HEAD short-circuit in `_read_body` that ran BEFORE the framing refusal --
    # accepted a GET carrying `Transfer-Encoding: chunked` or a `Content-Length` with an empty body
    # and its declared bytes left unread on the socket.
    #
    # **Refuse, never consume.** Measured before this change: a GET declaring 16 MiB and sending
    # none was answered 200 in 0.002s, while the POST path held the socket for the full 3s
    # `receive_timeout`. Making a bodyless method READ its declared body would hand an
    # unauthenticated peer a slow-loris hold on the cheapest path; refusing answers faster than
    # either.
    #
    # `Transfer-Encoding` is refused by PRESENCE, not by matching `chunked`. This listener decodes
    # no transfer coding, and an exact-equality test measurably missed `gzip, chunked`, `chunked,`
    # and `identity`, all of which reached the POST path and were ingested as clinical payload.
    # This is a deliberate departure from RFC 9112, not conformance: section 7 makes parsing
    # chunked a MUST, and section 6.1 says an unknown coding SHOULD get 501. Every coding gets the
    # same 400 here, so one framing refusal covers them all (BACKLOG #1125, #1913).
    if "transfer-encoding" in headers:
        raise HttpRequestError(
            400, "transfer-encoding is not supported; use Content-Length", kind="framing_error"
        )

    cl_raw = headers.get("content-length")
    if cl_raw is not None:
        # `1*DIGIT` per RFC 9112, NOT `int()`. `int()` accepts a leading plus and PEP 515
        # underscores, so `Content-Length: 1_0` framed TEN bytes and `+3` framed three -- measured.
        if not _CONTENT_LENGTH_RE.fullmatch(cl_raw):
            raise HttpRequestError(400, "invalid Content-Length", kind="framing_error")
        digits = cl_raw.lstrip("0") or "0"
        if len(digits) > _MAX_CONTENT_LENGTH_DIGITS:
            raise HttpRequestError(400, "invalid Content-Length", kind="framing_error")
        headers["content-length"] = digits
        # CARVE-OUT, and it is the one shape the tree actually exercises: `Content-Length: 0` on a
        # method this listener reads no body for declares no body, so it desyncs nothing and a
        # health checker that sends it stays green. A NON-ZERO length there is refused -- those are
        # the declared bytes that would be left on the wire, or buffered only to answer 405.
        if method not in _BODY_METHODS and digits != "0":
            raise HttpRequestError(400, "request must not declare a body", kind="framing_error")
    elif method in _BODY_METHODS:
        # A BODY METHOD WITH NO FRAMING IS REFUSED, NOT READ TO EOF. RFC 9112 section 6.3 says such
        # a request has a ZERO-length body, so a proxy forwards the head and treats any bytes after
        # it as the next request, while the old read-to-EOF path ingested those same bytes as this
        # request's clinical payload. 411 Length Required is the RFC 9110 status for a server that
        # refuses a request with no Content-Length.
        raise HttpRequestError(411, "Content-Length is required", kind="framing_error")

    # HOST MUST APPEAR EXACTLY ONCE ON HTTP/1.1, AND NEVER TWICE ON ANY VERSION (RFC 9112 section
    # 3.2, BACKLOG #1972). A server MUST answer 400 to either shape. This listener reads no Host
    # value, so the refusal is RFC conformance first. It also helps a fronting proxy that does read
    # Host. The dict above keeps only the last of two Host lines, while such a proxy may act on the
    # first. This check runs after the framing refusals, so a smuggling probe keeps its own reason.
    # HTTP/1.0 predates the field, so a 1.0 request with no Host still parses. Every other 1.x minor
    # is read as 1.1 (RFC 9110 section 2.5). An EMPTY value counts as present, because RFC 9112 has
    # a client send it when the target URI has no authority. The value's syntax is NOT checked here,
    # and the refusal reason never carries the value.
    host_count = header_counts.get("host", 0)
    if host_count > 1:
        raise HttpRequestError(400, "duplicate Host header", kind="framing_error")
    if host_count == 0 and version != "HTTP/1.0":
        raise HttpRequestError(400, "missing Host header", kind="framing_error")

    repeated = frozenset(name for name, count in folded_counts.items() if count > 1)
    return HttpRequest(
        method,
        target,
        headers,
        b"",
        repeated,
        ",".join(forwarded_lines),
        expects_continue=_expects_continue(
            version, headers.get("expect"), header_counts.get("expect", 0)
        ),
    )


async def _read_body(
    reader: asyncio.StreamReader,
    head: HttpRequest,
    *,
    max_body_bytes: int | None,
    before_read: Callable[[int], Awaitable[None]] | None = None,
    charge: Callable[[int], None] | None = None,
) -> bytes:
    """Read the body belonging to an already-parsed ``head``, applying the body cap.

    Split out of :func:`_read_request` so authentication can run between the two halves (see
    :func:`_read_head`).

    ``before_read`` is awaited with the declared length once a non-empty one has passed the cap,
    before the first body byte is read. ``HttpSource._serve_one`` checks there that the length fits
    the listener's in-flight budget (BACKLOG #6978), then sends ``100 Continue``, having authorised
    the head first (BACKLOG #6476); either may refuse by raising. It is not called for an empty body
    or for a method that reads none. ``charge``, when given, is called with the size of each chunk
    as it is read, and may refuse by raising; see :func:`_read_exactly`.

    **This function no longer decides framing, and the ordering warning that used to live here is
    gone because the thing it warned about was done deliberately** (BACKLOG #1125, ASVS 4.2.1). It
    said the GET/HEAD short-circuit running before the chunked refusal was load-bearing, and that
    hoisting the refusal "would read as hardening and would in fact be a silent behaviour change".
    The change was not silent: it went to adversarial review, and the authoring commit was read
    (``f2ef0ea92``, the ADR 0154 intake-auth increment) and names no ruling and no incident -- it
    was change-control caution to stop that refactor altering behaviour by accident, and it worked.

    Framing is now settled in :func:`_read_head` for EVERY method before dispatch, so by the time
    this runs a ``Transfer-Encoding`` has already been refused and a ``Content-Length`` is already
    known to be at most 18 normalised digits, to be present on a body method, and to be absent or
    zero on every other method. What remains here is the read itself."""
    # Only body methods read one. Any other method reaching this point has already been proven to
    # declare no body, so this discards nothing that was ever on the wire.
    if head.method not in _BODY_METHODS:
        return b""

    cl_raw = head.headers.get("content-length")
    if cl_raw is None:
        # The head parse refuses this; kept so a head built any other way can never fall through
        # to an empty body committed as a message.
        raise HttpRequestError(411, "Content-Length is required", kind="framing_error")
    content_length = int(cl_raw)  # at most 18 digits, normalised by the head parse
    if max_body_bytes is not None and content_length > max_body_bytes:
        # Refuse on the DECLARED size before reading a single body byte (don't buffer to find out).
        raise HttpRequestError(413, "body exceeds cap", kind="frame_oversize")
    if before_read is not None and content_length:
        await before_read(content_length)
    return await _read_exactly(reader, content_length, charge=charge)


async def _read_request(
    reader: asyncio.StreamReader,
    *,
    max_header_bytes: int,
    max_body_bytes: int | None,
) -> HttpRequest:
    """Read + parse one whole HTTP/1.1 request — :func:`_read_head`, then :func:`_read_body`.

    Retained as the composing wrapper after the ADR 0154 D6 split rather than replaced by it. It is
    the shape the shipped 202-only path and its tests already use, and it keeps "read the whole
    request" expressible in one call for any caller with no credential to check between the halves."""
    head = await _read_head(reader, max_header_bytes=max_header_bytes)
    head.body = await _read_body(reader, head, max_body_bytes=max_body_bytes)
    return head


async def _read_exactly(
    reader: asyncio.StreamReader, n: int, *, charge: Callable[[int], None] | None = None
) -> bytes:
    """Read exactly ``n`` declared Content-Length body bytes, or refuse.

    A peer that closes before sending all of it has broken its own declared framing — the same
    class of defect :func:`_read_head` already refuses via :class:`HttpRequestError`, just on the
    body side. Silently returning the short ``exc.partial`` bytes would let a truncated body flow
    on to become an ingress row and a 202, understating what the sender actually declared.

    The body is read in chunks of at most :data:`_BODY_CHUNK_BYTES` into one growing buffer, and
    ``charge``, when given, is called with each chunk's size as it arrives, before it is kept
    (BACKLOG #6978). So a share of the in-flight budget is bytes received, never bytes promised: a
    peer that declares a large body and sends none of it holds nothing. One buffer rather than a
    list of chunks, so a peer sending tiny segments costs no per-segment object the charge misses.

    However the read ends, this frame lets go of the bytes it read before it is left.
    ``HttpSource._serve_one`` gives the request's share back as soon as the read raises, and the
    exception's traceback can keep this frame alive through the writes that follow; a buffer still
    held there would be resident payload the budget no longer counts. ``_serve_one`` also clears
    the raising frames (:func:`_release_frames`); this is the half that does not rely on it. Bytes
    the stream has buffered but this function has not yet read are not charged: docs/CONNECTIONS.md,
    the ``max_inflight_body_bytes`` row, states how far they can reach."""
    if n == 0:
        return b""
    body = bytearray()
    try:
        while len(body) < n:
            chunk = await reader.read(min(n - len(body), _BODY_CHUNK_BYTES))
            if not chunk:
                raise HttpRequestError(400, "incomplete request body", kind="framing_error")
            if charge is not None:
                charge(len(chunk))
            body += chunk
        return bytes(body)
    finally:
        # The return value is built before this runs, so a completed read loses nothing.
        body.clear()
        chunk = b""


def _release_frames(exc: BaseException) -> None:
    """Clear the locals of the finished frames that raised ``exc`` and the errors it chains.

    BACKLOG #6978: a request's share of the in-flight budget is given back as soon as its read or
    its handler raises, and the writes that follow can be slow. The raising frames may still hold
    the body: as plain locals, which leaving the ``except`` block frees, or in a reference cycle,
    which only the cyclic collector frees. At least aiosqlite makes one, keeping the failed future,
    and so the error, as a local of the frame that raised it. Clearing the locals frees the body
    either way. The walk follows ``__cause__`` and ``__context__``, skips a frame still executing,
    and does not open exception groups. ``messagefoundry.apiclient.client._release_raising_frames``
    is the same walk for the client side, with a stop the listener does not need."""
    seen: set[int] = set()
    pending: list[BaseException | None] = [exc]
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if current.__traceback__ is not None:
            traceback.clear_frames(current.__traceback__)
        pending.extend((current.__cause__, current.__context__))


def _header_cap(value: Any) -> int:
    """Read ``max_header_bytes``, the one cap on this listener that cannot be switched off.

    Unset, ``None`` and ``""`` (an env var that is set but empty) take the 64 KiB default. Anything
    else must be a positive number of bytes, and zero is refused in every spelling (BACKLOG #1872).
    Before that, a TOML ``0`` silently became the default while a string ``"0"`` became a cap of zero
    that refused every request, because no request has a head of zero bytes: one number, two outcomes,
    one of them a total outage. Both now refuse loudly, because an operator who writes 0 means "no cap",
    and this listener does not offer one; silently substituting 64 KiB would hide that. This is the
    ``max_decompressed_members`` rule on the File source, read the same way."""
    if value is None or value == "":
        return DEFAULT_MAX_HEADER_BYTES
    cap = positive_cap(
        value,
        int,
        knob="max_header_bytes",
        transport="HTTP source",
        off_hint=_HEADER_CAP_OFF_HINT,
    )
    if cap is None:  # zero, in some spelling
        raise ValueError(
            "HTTP source max_header_bytes must be above zero "
            f"(value withheld; {_HEADER_CAP_OFF_HINT})"
        )
    return cap


def reply_seconds(s: Mapping[str, Any], key: str) -> float:
    """Read ``reply_timeout`` or ``reply_write_timeout``: seconds above zero, or 30 when unset.

    Unset, ``None`` and ``""`` take the 30-second default. Anything else is read by
    :func:`~messagefoundry.transports.base.positive_seconds`, so it must be above zero, as
    ``docs/CONNECTIONS.md`` says, because each bounds a blocked HTTP turn (BACKLOG #3432). The
    ``float(s.get(key) or 30.0)`` this replaces read ``True`` as one second, took a NaN, and let
    ``"0"`` through as a zero budget while a numeric ``0`` became the default. The runner reads
    ``reply_timeout`` for its reply resolver through this function too, from the unresolved spec
    settings; that agrees with this connector while the ``Http`` factory refuses a non-literal."""
    value = s.get(key)
    if value is None or value == "":
        return 30.0
    return positive_seconds(value, knob=key, transport="HTTP source")


#: The header a reverse proxy appends the client's address to. Only this exact spelling is read, as
#: uvicorn reads it: ``X_Forwarded_For`` is a different header to a proxy that does not fold ``_``.
_FORWARDED_FOR = "x-forwarded-for"
#: A port after an ``X-Forwarded-For`` hop, which some proxies write (``a.b.c.d:port``, ``[v6]:port``).
_HOP_PORT_RE = re.compile(r"[0-9]{1,5}")
#: The most listed hops the walk reads before it gives up and keys on the socket peer. A real proxy
#: chain is a handful of hops; the bound keeps a padded header from costing the event loop more.
_MAX_FORWARDED_HOPS = 32
#: Where no client holds an address (:func:`_is_phantom`): the IETF-reserved ``::/8``, outside the
#: parts of it that are assigned, which are the IPv4-compatible ``::/96``, the IPv4-mapped
#: ``::ffff:0:0/96`` (read as IPv4 before this is asked), NAT64's well-known ``/96`` and its
#: local-use ``/48``; and, inside an embedding, IPv4 that is no host's, by the rule
#: ``netaddr.not_a_host_address`` applies (at least "this network", multicast and the
#: reserved class E block).
_IETF_RESERVED = ipaddress.IPv6Network("::/8")

_HopAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _hop_readings(text: str) -> tuple[_HopAddress, ...]:
    """One ``X-Forwarded-For`` hop as the address or addresses it may name; empty when none.

    Reads a bare address, ``a.b.c.d:port``, ``[v6]`` and ``[v6]:port``. Anything else, ``unknown``
    and an empty hop included, is empty and never becomes a budget key. A bare IPv6 hop is
    ambiguous when its last group is decimal digits and dropping that group still leaves an
    address: ``2001:db8::1:1234`` is an address, and also ``2001:db8::1`` with a port. Such a hop
    yields both, the whole address first, as uvicorn reads it. The caller keys the budget on every
    reading but a phantom one (:func:`_client_readings`), so a client cannot escape its own budget
    by choosing an interface identifier that makes its hop ambiguous: one of the two readings is
    its real address, and that one is always charged. The bracketed form says where the address
    ends and yields one. Each address is read by :func:`~messagefoundry.netaddr.host_address`."""
    host = text.strip(" \t")
    bracketed = host.startswith("[")
    if bracketed:
        inner, closed, rest = host[1:].partition("]")
        if not closed or (rest and not (rest[:1] == ":" and _HOP_PORT_RE.fullmatch(rest[1:]))):
            return ()
        host = inner
    elif host.count(":") == 1:
        host, _, port = host.partition(":")
        if not _HOP_PORT_RE.fullmatch(port):
            return ()
    address = host_address(host)
    if address is None and not bracketed and host.count(":") > 1:
        # One group too many to be an address, such as a full eight-group address and a port:
        # unambiguous, so read as that address alone rather than fall back to the socket peer.
        head, _, last = host.rpartition(":")
        if _HOP_PORT_RE.fullmatch(last):
            return () if (only := host_address(head)) is None else (only,)
    if address is None:
        return ()
    if not bracketed and host.count(":") > 1:
        # Checked only once the hop parsed, so the second parse runs for a bare IPv6 hop alone.
        head, _, last = host.partition("%")[0].rpartition(":")
        if _HOP_PORT_RE.fullmatch(last):
            other = host_address(head)
            if other is not None:
                return (address, other)
    return (address,)


def _budget_key(address: _HopAddress) -> str:
    """The failed-attempt budget key for ``address``: an IPv4 address as written, an IPv6 address
    as its ``/64``, so rotating addresses inside one ``/64`` mints no budget (BACKLOG #5525).

    An address in an IPv4-embedding prefix does not key on its ``/64``. Where the IPv4 client sits
    at a fixed place (:func:`_embedded_client`), it keys as that IPv4 address, so a client holds
    one budget whichever way it arrives: under NAT64's well-known ``64:ff9b::/96``, whose ``/64``
    holds unrelated clients, under Teredo, whose other bits a client may vary, and under 6to4,
    whose one IPv4 holder holds 65,536 ``/64`` networks. In the rest, NAT64's local-use
    ``64:ff9b:1::/48``, whose embedding depends on the operator's prefix length, and ``::/96``,
    the address keys on itself."""
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    embedded = _embedded_client(address)
    if embedded is not None:
        return str(embedded)
    # The other three embedding prefixes all carry a fixed-place client, answered above.
    if address in NAT64_LOCAL_USE or address in IPV4_COMPATIBLE:
        return str(address)
    return str(ipaddress.IPv6Network((address, IPV6_KEY_PREFIX), strict=False))


def _low_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)


def _embedded_client(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 client ``address`` carries at a fixed place, or ``None``: the low 32 bits under
    NAT64's well-known ``64:ff9b::/96``, Teredo's client field, or 6to4's ``2002:V4ADDR::/48``."""
    if address in NAT64_WELL_KNOWN:
        return _low_ipv4(address)
    teredo = address.teredo
    if teredo is not None:
        return teredo[1]
    return address.sixtofour


def _is_client_ipv4(address: ipaddress.IPv4Address) -> bool:
    # One rule with the [api] entry reader's, so a change to it reaches both.
    return not not_a_host_address(str(address))


def _is_phantom(address: _HopAddress) -> bool:
    """Whether no client can hold ``address``: an embedding whose IPv4 client, or Teredo server,
    is in space no host sends from, an IPv4-compatible address other than ``::1`` whose IPv4 is,
    or an address in the unassigned rest of ``::/8``, NAT64's well-known ``/48`` outside its
    ``/96`` included (see :data:`_IETF_RESERVED`)."""
    if isinstance(address, ipaddress.IPv4Address):
        return False
    teredo = address.teredo
    if teredo is not None:
        return not (_is_client_ipv4(teredo[0]) and _is_client_ipv4(teredo[1]))
    embedded = _embedded_client(address)
    if embedded is not None:
        return not _is_client_ipv4(embedded)
    if address in IPV4_COMPATIBLE:
        return not address.is_loopback and not _is_client_ipv4(_low_ipv4(address))
    return address in _IETF_RESERVED and address not in NAT64_LOCAL_USE


def _network_64(address: _HopAddress) -> int:
    """The ``/64`` an address sits in, as an integer; an IPv4 address as its mapped form."""
    value = int(address)
    if isinstance(address, ipaddress.IPv4Address):
        value |= IPV4_MAPPED_BASE
    return value >> (128 - IPV6_KEY_PREFIX)


def _client_readings(readings: tuple[_HopAddress, ...]) -> tuple[_HopAddress, ...]:
    """The readings of the client's hop the budget is keyed on: every reading, except that of an
    ambiguous hop's two, one that no client can hold (:func:`_is_phantom`) is dropped where the
    other is one a client can hold and both share a ``/64`` (BACKLOG #5525).

    Each reading is otherwise checked and charged, so a client cannot leave its own budget. A
    misreading such as ``64:ff9b::c000``, from the NAT64 hop ``64:ff9b::c000:221`` without its
    last group, would fold to the IPv4 key ``0.0.192.0``, which every NAT64 client whose
    IPv4 starts ``192.0`` and whose hop ends in decimal digits misreads to too, so one of them could spend
    that key's budget and so refuse the rest. A real address is never dropped, since no client
    holds a phantom one; and the kept reading sits in the same ``/64`` as the dropped one, so a
    host that could send from the dropped address keys no budget it could not reach by sending
    from the kept one."""
    if len(readings) != 2:
        return readings
    kept = tuple(reading for reading in readings if not _is_phantom(reading))
    if len(kept) == 1 and _network_64(readings[0]) == _network_64(readings[1]):
        return kept
    return readings


def _peer_budget_key(peer_host: str | None, address: _HopAddress | None = None) -> str:
    """The budget key for a socket peer, read as a forwarded client is read: normalised by
    :func:`~messagefoundry.netaddr.host_address` and keyed by :func:`_budget_key`, so one host never holds two budgets
    under two spellings. A peer that is not an address keys as it was given, or ``unknown``.
    ``address`` is the peer already parsed, where the caller has it."""
    if address is None:
        address = host_address(peer_host)
    if address is None:
        return peer_host or "unknown"
    return _budget_key(address)


def _with_forwarded(text: str, exc: HttpRequestError) -> str:
    """``text`` with the forwarded client address the refusal keyed on, where it had one, so an
    audit detail and an event reason record it the same way beside the socket peer (BACKLOG #5525)."""
    if exc.forwarded_for is None:
        return text
    return f"{text}; forwarded_for={exc.forwarded_for}"


def _subjects_by_issuer(subjects: Any) -> dict[str, dict[str, str]]:
    """``intake_client_subjects`` as the matcher reads it: issuer DN -> each name mapped to itself.

    The ``Http`` factory has already validated the shape (vault BACKLOG #2287). This refuses a value
    that is not a table at all, such as the retired flat list, so a ``Source`` built some other way
    fails at construction rather than denying every peer with nothing in the log."""
    if not subjects:
        return {}
    if not isinstance(subjects, Mapping) or any(
        not isinstance(names, list | tuple) for names in subjects.values()
    ):
        raise ValueError(
            "HTTP source intake_client_subjects must be a table keyed by the issuing CA's DN, each "
            "naming a list of subjects, not a flat list (vault BACKLOG #2287)"
        )
    return {str(issuer): {str(n): str(n) for n in names} for issuer, names in subjects.items()}


def _client_issuer_index(
    name: str, cadata: str | None, subjects: Mapping[str, object]
) -> IssuerIndex | None:
    """Index the client CAs this listener loaded, and warn about an issuer key that cannot match.

    ``cadata`` is the text the SSL context loaded, or ``None`` when it loaded none. A key
    naming no loaded CA, or naming two loaded CAs with one subject and different keys, would deny
    every certificate under it with nothing in the log, so each one is warned about here, as the API
    does for ``[api].tls_client_cert_identities``, as is a loaded certificate that is no CA with a
    loaded CA's subject (:meth:`~messagefoundry.pki.IssuerIndex.namesake_warnings`). Raises
    ``ValueError``, refusing the start, when :class:`~messagefoundry.pki.IssuerIndex` refuses the
    file; what it compares with the TLS library is stated there."""
    if cadata is None:
        return None
    # Lazy: pki pulls in cryptography, which a listener without mtls_subject never needs.
    from messagefoundry.pki import IssuerIndex

    index = IssuerIndex(cadata, label=f"HTTP listener {name!r}: tls_ca_file")
    for issuer in index.unmatched_keys(subjects):
        # pki's own reason names the API's file, so this line states both causes in this
        # listener's terms rather than quote it.
        logger.warning(
            "HTTP source %s: intake_client_subjects issuer %r names no CA certificate loaded from "
            "tls_ca_file, or names several with one subject and different keys; no client "
            "certificate is admitted under it",
            name,
            issuer,
        )
    for warning in index.namesake_warnings():
        logger.warning("HTTP source %s: tls_ca_file %s", name, warning)
    return index


class HttpSource(SourceConnector):
    """Listen for inbound HTTP/1.1 requests, commit each POSTed body to the ingress stage via the
    pipeline handler, and return a ``202`` respond-with-receipt once it is durably committed (ADR 0023).

    A faithful :class:`~messagefoundry.transports.mllp.MLLPSource` sibling: same bind/stop lifecycle,
    per-connection IP allowlist, inbound TLS, and on-by-default ``connection_event`` plumbing."""

    #: The 202 carries the committed message id, so the runner starts this source with the receipt handler.
    wants_receipt: ClassVar[bool] = True

    def __init__(self, config: Source) -> None:
        s = config.settings
        # The bind interface is injected from the service's [inbound].bind_host (authors never set a
        # host on an inbound). Fall back to loopback for a missing/None value — never bind all
        # interfaces (0.0.0.0) by accident. The runner's exposed-gate refuses a non-loopback bind
        # without TLS (check_http_tls_exposure). See docs/CONNECTIONS.md.
        self.host: str = s.get("host") or DEFAULT_BIND_HOST
        self.port: int = port_setting(s["port"], transport="HTTP source")
        #: How this source names itself in a log line.
        self._log_name: str = config.name or f"{self.host}:{self.port}"
        intake_auth = s.get("intake_auth", "none")
        if type(intake_auth) is not str or intake_auth not in _INTAKE_AUTH_MODES:
            # BACKLOG #6979, as the Http() factory refuses it, for a Source built any other way:
            # every check below reads a mode it does not know as no authentication, so a typo
            # would check no credential. Only an absent key reads as "none"; an explicit None,
            # an empty value, a False or a 0 is refused, as the factory refuses it. Only a plain
            # str passes: a str subclass, such as a (str, Enum) member equal to "api_key", is
            # equal to a mode yet str() may render it as another string, so the value checked
            # here is exactly the value stored and enforced below, with no str() between them.
            # The value is withheld, as the factory withholds it.
            subclass = isinstance(intake_auth, str) and type(intake_auth) is not str
            hint = _PLAIN_STR_HINT if subclass else ""
            raise ValueError(
                f"HTTP source {self._log_name}: intake_auth must be one of "
                f"{'/'.join(_INTAKE_AUTH_MODES)}{hint} (value withheld)"
            )
        if intake_auth == "mtls_subject" and s.get("intake_auth_health") == "allow":
            # BACKLOG #6979, as the Http() factory refuses it, for a Source built any other way, and
            # before the TLS build below can log or refuse first. `_authorize_peer_cert` runs at
            # accept, before the request method is read, so no probe could be exempted.
            raise ValueError(
                f"HTTP source {self._log_name}: intake_auth_health='allow' cannot apply under "
                "intake_auth='mtls_subject', because the client certificate is checked before the "
                "request method is read; remove intake_auth_health"
            )
        # Caps below: key absent → secure default; None/0 in any spelling (including the string "0"
        # an uncast env() yields) → disabled where allowed; a negative or NaN → refused at build
        # (BACKLOG #1872).
        self.max_connections: int | None = positive_cap(
            s.get("max_connections", DEFAULT_MAX_CONNECTIONS),
            int,
            knob="max_connections",
            transport="HTTP source",
        )
        self.receive_timeout: float | None = positive_cap(
            s.get("receive_timeout", DEFAULT_RECEIVE_TIMEOUT),
            float,
            knob="receive_timeout",
            transport="HTTP source",
        )
        self.max_body_bytes: int | None = positive_cap(
            s.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES),
            int,
            knob="max_body_bytes",
            transport="HTTP source",
        )
        self.max_header_bytes: int = _header_cap(s.get("max_header_bytes"))
        # BACKLOG #6978: the listener-wide bound on body bytes in flight; None/0 switches it off.
        self.max_inflight_body_bytes: int | None = positive_cap(
            s.get("max_inflight_body_bytes", DEFAULT_MAX_INFLIGHT_BODY_BYTES),
            int,
            knob="max_inflight_body_bytes",
            transport="HTTP source",
        )
        if (
            self.max_inflight_body_bytes is not None
            and self.max_body_bytes is not None
            and self.max_body_bytes > self.max_inflight_body_bytes
        ):
            # A body max_body_bytes admits could then never fit even an idle listener's budget,
            # and every such request would be told to retry a refusal that never clears.
            raise ValueError(
                "HTTP source max_inflight_body_bytes must be at least max_body_bytes "
                "(values withheld)"
            )
        #: Body bytes received by the requests now holding a share of the budget, and each one's
        #: share by its writer, so whichever path ends the request gives back exactly what it took.
        self._inflight_body_bytes = 0
        self._body_shares: dict[asyncio.StreamWriter, int] = {}
        # Message-rate pacing (BACKLOG #1114), read through the shared helper so this connector
        # cannot drift from MLLP on what "unset" means. Absent -> OFF, unlike the caps above. The
        # port changed REACHABILITY, never the default -- a stock HTTP inbound still has no bound.
        self.max_messages_per_second, self.message_burst = _pacing_settings(
            s, transport="HTTP source"
        )
        #: ONE bucket for the whole listener, not one per connection. This connector answers exactly
        #: one request per connection (build_response hardcodes Connection: close), so a
        #: per-connection bucket would be charged once and thrown away — a rate knob that paced
        #: nothing. The listener scope is what makes the control real here, and it is also a TIGHTER
        #: bound than MLLP's: N concurrent MLLP peers may sustain N times the rate between them,
        #: N concurrent HTTP partners share one budget. Driven with deficit()/charge() rather than
        #: pace()/settle() for the same reason — there is no next read on this connection to settle
        #: against. Distinct from the injected `intake_rate_limiter`, which REFUSES failed auth
        #: attempts with a 429; this one only ever waits.
        self._pacer = _MessagePacer.for_rate(
            self.max_messages_per_second, self.message_burst, name=config.name or ""
        )
        # Per-connection peer-IP allowlist (Tier 4): refuse a non-listed peer at accept (fail-closed).
        # Absent/empty = no restriction. Mirrors MLLPSource.
        sa = s.get("source_ip_allowlist")
        self.source_ip_allowlist: list[str] | None = [str(x) for x in sa] if sa else None
        # Per-connection inbound TLS (present a server cert; opt-in mTLS via tls_ca_file), built once at
        # construction so a bad cert/key fails at build. None when tls is off → plaintext, byte-identical.
        # The client trust store's exact text, handed back by the builder so the issuer index below
        # reads the bytes the context loaded and never re-reads tls_ca_file (vault BACKLOG #2287).
        loaded_client_ca: list[str] = []
        self._ssl: ssl.SSLContext | None = _mllp_ssl_context(
            s,
            server=True,
            name=config.name or "",
            listener_family="HTTP listener",
            on_client_ca=loaded_client_ca.append,
        )
        # Failed TLS handshakes and their throttled `tls_handshake_failed` events (vault BACKLOG
        # #3302), counted with the peer on every loop, as the MLLP listener's are: by `_start_tls`
        # on the stdlib loop, and by `_handshake_accepted` under `_AcceptingServer` (BACKLOG
        # #2479). This listener never hooks the context (`HandshakeFailures.watch`).
        self._tls_failures = HandshakeFailures(self._emit_tls_failure)
        # True while this listener runs TLS handshakes itself with `start_tls`, after admission
        # (BACKLOG #2479); set at start() from the running loop, see `_upgrades_tls_itself`. False
        # with TLS on means `_AcceptingServer` instead.
        self._upgrade_tls = False
        # The `_handshake_accepted` tasks still inside the loop's TLS handshake, which stop() cancels
        # so their sockets close at once rather than at the handshake bound (BACKLOG #2479).
        self._handshakes: set[asyncio.Task[None]] = set()
        # Intake authentication (ADR 0154 D6) — a PEER control: it authorises SUBMITTING a message on
        # this inbound, mints no identity and opens no session. Defaults to "none", which makes every
        # path below a no-op and every shipped configuration byte-identical. The env() refs are already
        # resolved to strings by the time a Source reaches here (_source_config → resolve_env_settings).
        self.intake_auth: str = intake_auth
        self._intake_keys: tuple[str | None, str | None] = (
            s.get("intake_api_key"),
            s.get("intake_api_key_next"),
        )
        self.intake_api_key_header: str = str(s.get("intake_api_key_header") or "x-api-key").lower()
        #: The one header this listener reads a credential from, or ``None`` when it reads none:
        #: ``mtls_subject`` reads the peer certificate, and ``none`` reads nothing. Both the read and
        #: the repeat check (BACKLOG #2051) go through this one name, so they cannot disagree.
        self._credential_header: str | None = {
            "api_key": self.intake_api_key_header,
            "bearer": "authorization",
        }.get(self.intake_auth)
        #: The same name with ``_`` read as ``-``, the form ``HttpRequest.repeated`` is keyed by.
        self._credential_header_folded: str | None = (
            self._credential_header.replace("_", "-") if self._credential_header else None
        )
        #: Issuer DN -> qualified subject names, each name mapped to itself (vault BACKLOG #2287).
        #: Matched through ``client_cert_principal_under_issuer``, the API's own matcher, so a subject
        #: counts only under the loaded CA that signed the leaf, with that helper's deny-by-default and
        #: qualified CN/SAN namespacing, rather than a second matcher that could disagree with it.
        self._intake_subjects: dict[str, dict[str, str]] = _subjects_by_issuer(
            s.get("intake_client_subjects")
        )
        if self.intake_auth == "mtls_subject" and self._ssl is not None:
            # The subject is checked once, at accept. A TLS 1.2 renegotiation could present a
            # different certificate after that check, so this listener refuses one, as the MLLP
            # allowlist does (BACKLOG #6627 item 3). TLS 1.3 has no renegotiation.
            self._ssl.options |= ssl.OP_NO_RENEGOTIATION
        self.intake_auth_health: str = str(s.get("intake_auth_health") or "require")
        #: The reverse proxies whose ``X-Forwarded-For`` the failed-attempt budget may key on, under
        #: ``api_key`` and ``bearer`` only (BACKLOG #5525). Empty, the default, keys on the socket
        #: peer, read by :func:`_peer_budget_key`. At least the allowlist, the connection caps and
        #: the audit and event peer column stay on the socket peer; a refusal adds the forwarded
        #: address beside it.
        self._trusted_proxies: TrustedProxies = read_trusted_proxies(s.get("trusted_proxies"))
        # Synchronous captured-downstream reply (ADR 0154 D4). reply_from's presence is the mode
        # switch; absent, every path below is byte-identical to the shipped 202 slice (AC-8).
        self.reply_from: str | None = s.get("reply_from") or None
        self.reply_timeout: float = reply_seconds(s, "reply_timeout")
        self.reply_on_timeout: str = str(s.get("reply_on_timeout") or "504")
        self.reply_content_type: str = str(s.get("reply_content_type") or "passthrough")
        self.reply_on_empty: str = str(s.get("reply_on_empty") or "204")
        self.reply_write_timeout: float = reply_seconds(s, "reply_write_timeout")
        self._server: asyncio.Server | _AcceptingServer | None = None
        #: The runner's receipt handler (``wants_receipt``), never the generic InboundHandler.
        self._handler: ReceiptHandler | None = None
        # vault BACKLOG #2606: the per-host cap SHIPS OFF here, unlike on the MLLP, raw-TCP and X12
        # listeners. This connector answers one request per connection, so behind a reverse proxy
        # every partner arrives from one address and a per-host cap would be the listener's whole
        # capacity. An operator who sees real client addresses can set one.
        self.max_connections_per_host: int | None = positive_cap(
            s.get("max_connections_per_host"),
            int,
            knob="max_connections_per_host",
            transport="HTTP source",
        )
        # vault BACKLOG #4888: the per-host bound that DOES ship on, for the handshake phase only.
        self.max_handshakes_per_host: int | None = positive_cap(
            s.get("max_handshakes_per_host", DEFAULT_MAX_HANDSHAKES_PER_HOST),
            int,
            knob="max_handshakes_per_host",
            transport="HTTP source",
        )
        self._admission = ListenerAdmission(
            transport="HTTP",
            max_connections=self.max_connections,
            max_connections_per_host=self.max_connections_per_host,
            source_ip_allowlist=self.source_ip_allowlist,
            name=config.name or "",
            max_handshakes_per_host=self.max_handshakes_per_host,
        )
        # Live client writers + handler tasks so stop()/reload can actively close established
        # connections and bound the wait (mirrors MLLPSource, review H-2 / #55).
        self._clients: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task[None]] = set()
        #: The writers of connections whose request is fully read, so stop() leaves each to close
        #: once its answer is written rather than discard that answer (BACKLOG #5715).
        self._answering: set[asyncio.StreamWriter] = set()
        #: Which loaded client CA signed a peer's leaf. Only ``mtls_subject`` reads it, so no other
        #: mode pays for parsing the trust store. ``None`` there means no client CA was loaded, and
        #: then no certificate names an issuer, so every one is denied. Built after every check
        #: in this constructor that can refuse it, because it may warn (BACKLOG #2749's rule).
        self._issuer_index: IssuerIndex | None = (
            _client_issuer_index(
                self._log_name,
                loaded_client_ca[0] if loaded_client_ca else None,
                self._intake_subjects,
            )
            if self.intake_auth == "mtls_subject"
            else None
        )
        ranges = sum(1 for network in self._trusted_proxies.networks if network.num_addresses > 1)
        if ranges:
            # The [api] list's ranges are named as a loosening at serve; this list's are warned
            # about here, counted and never quoted (BACKLOG #5525).
            logger.warning(
                "HTTP source %s: trusted_proxies holds %d range(s); every host inside one is "
                "trusted as a proxy and may choose its own failed-attempt budget key",
                self._log_name,
                ranges,
            )
        if self.max_inflight_body_bytes is None:
            # As for max_body_bytes below (BACKLOG #2749): allowed, documented, never silent.
            logger.warning(
                "HTTP source %s: max_inflight_body_bytes is off, so the request bodies held at once "
                "are bounded only by max_connections and max_body_bytes; set a positive value to "
                "bound them",
                self._log_name,
            )
        if self.max_body_bytes is None:
            # Turning the body cap off is documented, so it is allowed, but never silent (BACKLOG
            # #2749, as FileSource does for its caps). Logged after every check in this constructor,
            # so a source it refuses has not logged it. The line names the setting, never its value.
            logger.warning(
                "HTTP source %s: max_body_bytes is off, so a request body of any declared size is "
                "read whole, up to max_inflight_body_bytes where that is on; set a positive value "
                "to bound it",
                self._log_name,
            )

    async def start(
        self,
        handler: ReceiptHandler | InboundHandler,
        *,
        leader_gate: Callable[[], bool] | None = None,
    ) -> None:
        # leader_gate is ignored: a listen source runs on every node (each binds its own endpoint), so
        # there is no shared-resource double-read to gate. Accepted only so the runner's call is uniform.
        # wants_receipt makes the runner pass its receipt handler here (BACKLOG #2105). The parameter
        # keeps the base class's InboundHandler beside it only so the override stays substitutable;
        # require_receipt refuses any other handler here, before a single message is accepted.
        self._handler = require_receipt(handler, source="HTTP source")
        self._admission.stopping = False  # a restart of this same instance serves again
        guard_accepts()  # see messagefoundry.proactor_accept
        self._tls_failures.open()
        # BACKLOG #2479, the shape BACKLOG #1606 fixed on MLLP. A TLS listener accepts PLAIN TCP
        # and admits each socket before its handshake, so the allowlist, both connection caps and
        # the handshake budget run before any TLS byte, and a socket in its handshake holds a slot.
        # On the stdlib loop it upgrades an admitted socket itself; `_upgrades_tls_itself` says why
        # other loops, uvloop among them, get `_AcceptingServer` instead. Both bound the handshake
        # at `_TLS_HANDSHAKE_TIMEOUT`, read at each handshake so a test can shorten it. The close
        # exchange keeps asyncio's default on both paths, unlike MLLP's: a `reply_from` answer can
        # be partner-sized, and its tail may still be queued when the close starts (see
        # `_drain_budget`).
        self._upgrade_tls = self._ssl is not None and _upgrades_tls_itself(
            asyncio.get_running_loop()
        )
        if self._ssl is None:
            self._server = await asyncio.start_server(self._on_client, self.host, self.port)
            return
        # This listener counts its own failures on both paths and never hooks its context. Unhooked
        # anyway, as MLLPSource.start does, so a context something else hooked cannot count each
        # failure a second time, with no peer.
        self._tls_failures.unwatch(self._ssl)
        if self._upgrade_tls:
            self._server = await asyncio.start_server(self._on_tls_accept, self.host, self.port)
            return
        self._server = _AcceptingServer(
            await _bind_tcp(self.host, self.port, transport="HTTP"),
            self._on_tls_socket,
            name=self._log_name,
            transport="HTTP",
        )

    def _on_tls_socket(self, sock: socket.socket) -> None:
        """Take a socket `_AcceptingServer` accepted, in its own task (BACKLOG #2479), as
        ``MLLPSource._on_tls_socket`` does. The socket stays in ``unwrapped`` while this listener
        still owns it, so the done callback can close it if the task ends first, even cancelled
        before its first step."""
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
            logger.error("HTTP client connection task failed: %s", safe_exc(exc))

    async def _handshake_accepted(
        self, sock: socket.socket, unwrapped: list[socket.socket]
    ) -> None:
        """Admit a socket `_AcceptingServer` accepted, then run its TLS handshake through the loop,
        and hand a completed one to `_on_client` (BACKLOG #2479).

        ``MLLPSource._handshake_accepted`` states each step's reasoning once: who owns the socket
        when, the DEBUG-only failure line, a failure before the transport holds the socket, and a
        clean close during the handshake. Three differences. An admitted socket counts against
        ``max_handshakes_per_host`` until its handshake ends, however it ends (vault BACKLOG
        #4888). And no ``ssl_shutdown_timeout`` is passed, so the TLS close exchange keeps
        asyncio's default, as on this listener's other path; start() says why. And a cancellation
        by stop() is followed by an abort of the TLS transport."""
        assert self._ssl is not None
        try:
            peer = _AcceptedPeer(sock)
        except OSError as exc:
            # Gone before anything read it; the done callback closes it.
            logger.debug("HTTP connection gone before admission: %s", safe_exc(exc))
            return
        peer_host = _peer_host(peer)
        refusal = self._admission.check(peer, peer_host, handshake=True)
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
            # See `MLLPSource._handshake_accepted`: this runs only once the call below first
            # suspends, by when the TLS layer's transport holds the socket.
            disown = loop.call_soon(unwrapped.clear)
            try:
                with self._admission.handshake(peer_host, epoch):
                    transport, _ = await loop.connect_accepted_socket(
                        lambda: protocol,
                        sock,
                        ssl=self._ssl,
                        ssl_handshake_timeout=_TLS_HANDSHAKE_TIMEOUT,
                    )
                unwrapped.clear()  # the transport owns the socket now
            except OSError as exc:
                # Out of `_handshakes` before the report below awaits, so a stop() that cancels the
                # tasks still in their handshake cannot cancel a report already in flight.
                self._handshakes.discard(task)
                if unwrapped:
                    # Not a handshake failure, so not counted; the done callback closes the socket.
                    logger.debug(
                        "HTTP connection from %s could not be handed to TLS: %s",
                        peer.get_extra_info("peername"),
                        safe_exc(exc),
                    )
                    return
                logger.debug(
                    "TLS handshake on HTTP from %s did not complete: %s",
                    peer.get_extra_info("peername"),
                    safe_exc(exc),
                )
                if not isinstance(exc, HUNG_UP):  # as in `_start_tls`
                    await self._tls_failures.note(peer_host, handshake_cause(exc))
                return
            except asyncio.CancelledError:
                # stop() cancels a task still in `_handshakes`. Where the handshake completed
                # before the task stepped, in either order against stop(), the cancellation makes
                # `connect_accepted_socket` close the TLS transport with a close exchange, which a
                # silent peer can hold open for asyncio's 30 s default after stop() returns. That
                # close is followed at once by an abort.
                if protocol.tls_transport is not None:
                    protocol.tls_transport.abort()
                raise
            finally:
                self._handshakes.discard(task)
                disown.cancel()
            if not protocol.connected:
                logger.debug(
                    "TLS connection on HTTP from %s closed during its handshake",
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
        """Take a new TLS-listener socket in plain TCP, then hand it to `_on_client` (BACKLOG #2479).

        Deliberately NOT a coroutine, so reading is paused before the loop arms its first read and
        the ClientHello stays in the kernel until ``start_tls``. ``MLLPSource._on_tls_accept``
        states the reasoning once. The task and writer are registered here, so stop() closes a
        socket still in its handshake."""
        # A stream's transport reads as well as writes; typeshed types the attribute write-only.
        cast(asyncio.Transport, writer.transport).pause_reading()
        self._clients.add(writer)
        task = asyncio.get_running_loop().create_task(self._on_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(lambda done: self._client_task_done(done, writer))

    def _client_task_done(self, task: asyncio.Task[None], writer: asyncio.StreamWriter) -> None:
        """Drop a finished TLS client task, and close its socket if the task was cancelled or
        failed: asyncio does that for a coroutine accept callback, and `_on_tls_accept` is not one.
        A task cancelled before its first step never ran its own ``finally``, so its writer is
        dropped from ``_clients`` here too."""
        self._client_tasks.discard(task)
        if task.cancelled():
            self._clients.discard(writer)
            writer.close()
            return
        exc = task.exception()
        if exc is not None:
            logger.error("HTTP client connection task failed: %s", safe_exc(exc))
            self._clients.discard(writer)
            writer.close()

    async def _start_tls(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer_host: str | None
    ) -> bool:
        """Run the TLS handshake on an admitted socket; ``False`` when it did not complete.

        The same upgrade as ``MLLPSource._start_tls``, whose docstring states each guard once: the
        handshake bound, the DEBUG-only failure line, the writer a clean close leaves with no
        transport, and the reader moved onto the TLS transport. The close-exchange bound is left
        at asyncio's default; start() says why. A hang-up is not counted as a failure; a TLS error
        and the handshake bound are."""
        assert self._ssl is not None
        raw = writer.transport
        try:
            await writer.start_tls(self._ssl, ssl_handshake_timeout=_TLS_HANDSHAKE_TIMEOUT)
        except OSError as exc:
            logger.debug(
                "TLS handshake on HTTP from %s did not complete: %s",
                writer.get_extra_info("peername"),
                safe_exc(exc),
            )
            if not isinstance(exc, HUNG_UP):
                await self._tls_failures.note(peer_host, handshake_cause(exc))
            return False
        except AttributeError:
            if not _lost_its_transport(writer):
                raise
        if _lost_its_transport(writer):
            writer._transport = raw  # type: ignore[attr-defined]  # see MLLPSource._start_tls
            logger.debug(
                "TLS connection on HTTP from %s closed during its handshake",
                raw.get_extra_info("peername"),
            )
            return False
        reader._transport = writer.transport  # type: ignore[attr-defined]  # see MLLPSource._start_tls
        return True

    @property
    def sockport(self) -> int:
        """The actual bound port (useful when configured with port 0 in tests)."""
        assert self._server is not None
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def stop(self) -> None:
        # Stop accepting NEW connections (this alone does not close established ones). A connection
        # reaching _on_client from here is refused unread, and no handshake failure is counted.
        self._admission.stopping = True
        self._tls_failures.close()
        if self._server is not None:
            self._server.close()
        # ADR 0154 D5 — the PRE-CLOSE drain phase, and its position is the whole point (AC-10).
        #
        # Waking blocked waiters must happen BEFORE the writers below are closed. Revision 1 of the
        # ADR promised both the 503 and the existing close-first ordering; those are mutually
        # exclusive. A 503 written after close() lands on a dead transport, and post-close asyncio
        # typically DISCARDS the write with no exception at all — so _write_safely's
        # `except (TimeoutError, OSError)` never even sees it and the demoted caller gets a bare
        # connection reset instead of the answer the HA argument depends on.
        #
        # Each woken turn resolves `shutting_down` and writes its own 503 + Retry-After through its
        # still-open writer on the way out, inside the same bounded grace the teardown already has.
        # No-op when nothing is armed, so a listener with no reply_from is byte-identical.
        #
        # Close established clients BEFORE awaiting the server (server.wait_closed() hangs on py3.12.1+
        # waiting for in-flight handlers of a peer holding its connection open). A request mid-handler
        # still finishes its commit and writes its answer (the body is durably stored before the 202,
        # so at-least-once holds). Then await the connection tasks with a bounded grace and cancel any
        # stragglers (review H-2); a cancelled task closes its own writer.
        try:
            if self.reply_drain is not None:
                self.reply_drain("shutting_down")
            # Waking is not enough on its own (BACKLOG #5715): a woken turn runs only once this
            # coroutine yields, and closing its writer here first would discard its 503. So a
            # connection whose request is fully read keeps its writer: its own `_on_client` closes
            # it once the answer is written, and the grace below bounds that as it bounds the rest.
            # A connection still reading its request is closed now, as before.
            #
            # A socket still in its TLS handshake is this listener's own from its accept on
            # (BACKLOG #2479). Where it upgrades TLS itself it is in `_clients` (`_on_tls_accept`),
            # so this loop closes it and its handshake fails rather than completing mid-stop. Under
            # `_AcceptingServer` its task is in `_handshakes`, and cancelling that task makes
            # `connect_accepted_socket` close the socket; `_handshake_accepted` aborts one whose
            # handshake had already completed.
            for writer in list(self._clients):
                if writer not in self._answering:
                    writer.close()
            for handshake in list(self._handshakes):
                handshake.cancel()
            pending = [task for task in self._client_tasks if not task.done()]
            if pending:
                _done, still_running = await asyncio.wait(pending, timeout=_CLIENT_SHUTDOWN_GRACE)
                for task in still_running:
                    task.cancel()
                if still_running:
                    await asyncio.gather(*still_running, return_exceptions=True)
            self._clients.clear()
            self._answering.clear()
            self._client_tasks.clear()
            self._handshakes.clear()
            # Report the handshake failures a trailing event still held (vault BACKLOG #3302).
            # `flush` says why it does nothing once a restart has begun.
            await self._tls_failures.flush()
        finally:
            # Even when this stop() is cancelled: a task cancelled past its grace never released.
            self._admission.reset()
        # Bound wait_closed() so a Windows ProactorEventLoop overlapped-op wedge can't hang teardown on
        # the suite's shared session loop (#55, mirrors MLLPSource.stop()). The listener is closed and
        # every client task is resolved, so a wait_closed() past the grace is an OS wedge — abandoning it
        # is safe (the socket is closed) and bounds an otherwise infinite teardown.
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
            except TimeoutError:
                logger.warning("HTTP server.wait_closed() exceeded shutdown grace; abandoning")
            self._server = None

    @property
    def tls_handshake_failures(self) -> int:
        """Failed TLS handshakes this listener has seen since it was built, outside its stop()s
        (vault BACKLOG #3302)."""
        return self._tls_failures.count

    async def _emit_tls_failure(self, peer_host: str | None, reason: str) -> None:
        await self._emit_event("tls_handshake_failed", peer_host=peer_host, reason=reason)

    async def _emit_event(
        self, kind: str, *, peer_host: str | None = None, reason: str | None = None
    ) -> None:
        """Fire one connection event (Corepoint-style log, #46) to the injected sink, **fail-soft**: a
        capture/store hiccup must NEVER raise into the per-client loop. No-op when the sink is unset."""
        sink = self.on_connection_event
        if sink is None:
            return
        try:
            await sink(kind, peer_host, reason)
        except Exception as exc:  # swallow + log; a capture bug can't drop an HTTP client
            logger.warning("HTTP connection-event emit failed: %s", safe_exc(exc))

    def _budget_refusal(self) -> HttpRequestError:
        """The ``503`` for a body the in-flight budget has no room for (BACKLOG #6978). Not told to
        the admission refusal observers: the alert they feed names the allowlist and the connection
        caps as its cause, which this refusal is not."""
        return HttpRequestError(
            503,
            "max_inflight_body_bytes",
            kind="at_capacity",
            headers={"Retry-After": str(BODY_BUDGET_RETRY_AFTER_SECONDS)},
        )

    def _check_body_room(self, length: int) -> None:
        """Refuse a body the in-flight budget has no room for, before a byte of it is read.

        Run after authentication and the ``max_body_bytes`` check. It reserves nothing: the bytes
        held are those bodies already received, so a peer that only declares a body holds no room.
        A body larger than the whole budget could never fit, so it is ``413``, naming this
        setting; one that does not fit what bodies now hold is ``503`` with ``Retry-After``,
        since the budget frees as those bodies reach the engine."""
        budget = self.max_inflight_body_bytes
        if budget is None:
            return
        if length > budget:
            raise HttpRequestError(
                413, "body exceeds max_inflight_body_bytes", kind="frame_oversize"
            )
        if self._inflight_body_bytes + length > budget:
            raise self._budget_refusal()

    def _charge_body(self, writer: asyncio.StreamWriter, size: int) -> None:
        """Charge ``size`` received body bytes to ``writer``'s share, or refuse the request where
        they would take the listener over its budget. Synchronous between the check and the add, so
        two requests on the loop cannot both take the last room."""
        budget = self.max_inflight_body_bytes
        if budget is not None and self._inflight_body_bytes + size > budget:
            raise self._budget_refusal()
        self._inflight_body_bytes += size
        self._body_shares[writer] = self._body_shares.get(writer, 0) + size

    def _give_body_share(self, writer: asyncio.StreamWriter) -> None:
        """Give back whatever share ``writer``'s request holds; a no-op when it holds none."""
        self._inflight_body_bytes -= self._body_shares.pop(writer, 0)

    # ---- intake authentication (ADR 0154 D6) ---------------------------------------------------
    #
    # Every refusal below is PRE-INGRESS: it happens before the pipeline handler runs, so nothing is
    # committed and count-and-log is intact — there is no accepted message to account for. That is
    # only true because the budget is consulted read-only and charged on failure; a limiter that
    # charged per attempt would refuse authenticated traffic here, and THAT would be silent loss.

    def _rate_limit_refusal(
        self, peers: tuple[str, ...], *, global_arm: bool = True
    ) -> HttpRequestError | None:
        """The ``429`` if any of ``peers`` has spent its failed-attempt budget, else ``None``.

        Consulted **read-only** and **before** any credential comparison: the point of the budget is
        to bound guessing, and a successful authentication must never consume it. ``peers`` holds
        one key, or two for an ambiguous forwarded hop (BACKLOG #5525). ``global_arm=False`` reads
        each address's own arm only, for the ``mtls_subject`` read ahead of the certificate.
        """
        limiter = self.intake_rate_limiter
        if limiter is None or all(
            limiter.check(peer) if global_arm else limiter.check_peer(peer) for peer in peers
        ):
            return None
        return HttpRequestError(
            429,
            "too many failed authentication attempts",
            kind="auth_rate_limited",
            headers={"Retry-After": "60"},
        )

    def _charged(self, peers: tuple[str, ...], refusal: HttpRequestError) -> HttpRequestError:
        """Charge one FAILED attempt against each of ``peers`` and hand the refusal straight back.

        Takes an already-built refusal rather than its parts so every ``kind=`` stays a literal at a
        visible ``HttpRequestError(...)`` call site. CI derives the whole ``connection_event``
        vocabulary by AST-walking for exactly that shape, so a kind hidden behind a helper's parameter
        would escape the check that it is declared in ``CONNECTION_EVENT_KINDS`` and ``docs/PHI.md``
        §7. An undeclared kind is then refused by the store at write time, and the event is lost.

        The global window is charged once, for the first key only: two keys are two readings of one
        failed request, so a second global charge would let an ambiguous hop spend the shared
        budget twice as fast as any other client (BACKLOG #5525).
        """
        if self.intake_rate_limiter is not None:
            for index, peer in enumerate(peers):
                self.intake_rate_limiter.charge_failure(peer, charge_global=index == 0)
        return refusal

    def _note_intake_success(self, peers: tuple[str, ...]) -> None:
        if self.intake_rate_limiter is not None:
            for peer in peers:
                self.intake_rate_limiter.note_success(peer)

    def _authorize_peer_cert(
        self, writer: asyncio.StreamWriter, peer_host: str | None
    ) -> HttpRequestError | None:
        """``mtls_subject`` authentication, run at accept — **before a single byte is read**.

        The certificate is already verified against ``tls_ca_file`` by the TLS handshake, so all that
        is left is the subject binding the CA does not give us: ``tls_ca_file`` alone means "any
        certificate this CA ever signed".

        The subject is looked up only under the loaded CA whose key signed the leaf (vault BACKLOG
        #2287). With several CAs in ``tls_ca_file``, any of them can issue a listed subject, and
        without the issuer every one of those certificates was admitted as that partner.

        Worth noting as an architectural asymmetry: ADR 0083's blocker on the admin API was that stock
        uvicorn does not surface the peer certificate to the ASGI scope. ``HttpSource`` owns its own
        socket, so mTLS-as-identity is strictly *easier* here than there.
        """
        if self.intake_auth != "mtls_subject":
            return None
        peer = (_peer_budget_key(peer_host),)
        # The address's own arm only, read-only, before the certificate. The global arm is read
        # once the certificate has been refused, so refusals from other addresses can never refuse
        # a listed partner (BACKLOG #6627 item 3), as the MLLP allowlist reads them.
        limited = self._rate_limit_refusal(peer, global_arm=False)
        if limited is not None:
            return limited
        ssl_object = writer.get_extra_info("ssl_object")
        unreadable = False
        try:
            peercert = ssl_object.getpeercert() if ssl_object is not None else None
        except (ssl.SSLError, UnicodeError):
            # A verified certificate ssl cannot render (a long Registered ID OID raises SSLError, a
            # SAN with bytes that do not decode raises UnicodeDecodeError, which is caught here
            # before the ValueError below): denied through the charged, audited 403, never left
            # to escape into the per-connection handler, which neither charges nor audits, nor
            # read as "no certificate" (BACKLOG #6627 item 2). DEBUG
            # and no traceback: the audit row and the event already record the refusal, a peer can
            # repeat it on every connection, and the text can carry a name from the certificate.
            logger.debug(
                "HTTP source %s: could not read a verified client certificate; denying",
                self._log_name,
            )
            peercert, unreadable = None, True
        except ValueError:
            # ssl's "handshake not done": nothing verified, so no certificate was presented.
            peercert = None
        # No certificate is listed on any refusal below, so the global arm applies from here.
        if not peercert and not unreadable:
            # No verified chain presented at all — an AUTHENTICATION failure.
            limited = self._rate_limit_refusal(peer)
            if limited is not None:
                return limited
            return self._charged(
                peer,
                HttpRequestError(401, "intake authentication required", kind="intake_auth_failed"),
            )
        if peercert:
            # Lazy, as _client_issuer_index's: pki pulls in cryptography.
            from messagefoundry.pki import peer_othernames_intact

            verified = {
                **peercert,
                VERIFIED_ISSUER_KEY: self._verified_issuer(ssl_object),
                OTHERNAMES_INTACT_KEY: peer_othernames_intact(ssl_object),
            }
            if client_cert_principal_under_issuer(verified, self._intake_subjects) is not None:
                # Not noted as authenticated, as the MLLP allowlist does not note its listed
                # senders: a listed certificate never reads the global arm, so the note would only
                # exempt an unlisted certificate from the same address from it (BACKLOG #6627 item 3).
                return None
        # A chain a trusted CA signed, carrying a subject nobody allow-listed under THAT CA, or one
        # that could not be read — an AUTHORIZATION failure, and deliberately distinct from the 401
        # above (deny-by-default). The global arm is read only now (BACKLOG #6627 item 3).
        limited = self._rate_limit_refusal(peer)
        if limited is not None:
            return limited
        return self._charged(
            peer,
            HttpRequestError(
                403,
                "client certificate subject is not permitted",
                kind="auth_subject_denied",
            ),
        )

    def _verified_issuer(self, ssl_object: Any) -> str:
        """The subject of the loaded CA that directly signed the peer's leaf, or ``""``.

        Read from the leaf's DER and the index alone. Never from ``getpeercert()["issuer"]``, which
        the issuing CA writes and OpenSSL matches to a CA loosely, folding case and whitespace; and
        never from ``get_verified_chain()``, which is empty on a resumed session. ``""`` matches no
        issuer, so anything that cannot be established is denied."""
        index = self._issuer_index
        if index is None:
            return ""
        try:
            leaf_der = ssl_object.getpeercert(binary_form=True)
            return index.issuer_of(leaf_der) if leaf_der else ""
        except Exception:
            # Deliberately broad, as the API shim's twin is: anything that stops the issuer being
            # established must DENY (a charged, audited 403), never escape into the generic
            # per-connection handler, which neither charges the attempt nor audits it.
            logger.warning(
                "HTTP source %s: could not establish a client certificate's issuer; denying",
                self._log_name,
                exc_info=True,
            )
            return ""

    def _presented_credential(self, head: HttpRequest) -> str | None:
        """The credential this request presents, or ``None``. Header names are already lower-cased."""
        if self._credential_header is None:
            return None
        value = head.headers.get(self._credential_header)
        if self.intake_auth == "api_key":
            return value
        if self.intake_auth == "bearer":
            scheme, _, token = (value or "").partition(" ")
            # OWS only, matching the header-value trim in the head parse; str.strip() would also
            # remove NBSP and NEL, so a bearer token and an API key would be trimmed differently.
            return token.strip(" \t") if scheme.lower() == "bearer" else None
        return None

    def _authorize_head(self, head: HttpRequest, peer_host: str | None) -> None:
        """Header-mode authentication, run **between the head and body reads** (the D6 split).

        Raises :class:`HttpRequestError`, so the refusal rides the shipped arm in ``_serve_one`` and
        is answered synchronously with nothing committed.
        """
        if self.intake_auth not in ("api_key", "bearer"):
            return
        if head.method in _HEALTH_PROBE_METHODS and self.intake_auth_health == "allow":
            return  # explicit opt-out for a load-balancer probe that cannot carry the credential
        peer = host_address(peer_host)
        forwarded = self._forwarded_client(head, peer)
        keys = (
            tuple(dict.fromkeys(_budget_key(reading) for reading in forwarded))
            if forwarded
            else (_peer_budget_key(peer_host, peer),)
        )
        try:
            self._authorize_credential(head, keys)
        except HttpRequestError as exc:
            # Recorded beside the socket peer, never instead of it, and as the address itself: the
            # key may be its /64, which says less about who sent the request. An ambiguous hop is
            # recorded as its whole-address reading, uvicorn's, unless that one was dropped.
            exc.forwarded_for = str(forwarded[0]) if forwarded else None
            raise

    def _forwarded_client(
        self, head: HttpRequest, peer: _HopAddress | None
    ) -> tuple[_HopAddress, ...]:
        """The client address a listed proxy forwarded, as :func:`_hop_readings` reads its hop, or
        empty to key on the socket peer.

        uvicorn's walk (BACKLOG #5525): the header counts only when the socket peer is a listed
        proxy; the hops are read right to left, a listed hop is skipped, and the first unlisted one
        is the client. That hop is the address the nearest listed proxy itself saw, so a client
        cannot choose it; everything left of it is the client's own text and is never read.
        uvicorn takes the left-most hop when every hop is listed, and this walk does not: it falls
        back to the socket peer then, as it does for a missing header or a hop that is not an
        address, so no budget is ever keyed on text a client wrote. An ambiguous hop is a listed
        hop only where every reading is listed, with one exception: where its port-stripped
        reading is a phantom :func:`_client_readings` drops, its whole-address reading alone
        decides, so a listed inner proxy whose bare hop misreads to a phantom is skipped as its
        plain hop is (BACKLOG #5525). The reverse is never so: a hop whose whole-address reading
        is the phantom stays the client however its port-stripped reading is listed, since the
        whole-address reading is the one a client may have chosen to make the other land on a
        listed proxy. Otherwise no reading a client can steer onto a listed address moves the walk
        past it. The readings returned are the ones the budget is keyed on."""
        if not self._trusted_proxies or not head.forwarded_header:
            return ()
        if peer is None or not self._is_trusted_proxy(peer):
            return ()
        # Read hop by hop from the right with rfind, so each hop is scanned once and nothing left of
        # the client is touched, and stop after _MAX_FORWARDED_HOPS: a host inside a listed range
        # may pad the header with listed hops up to max_header_bytes, on the event loop.
        header = head.forwarded_header
        end = len(header)
        for _ in range(_MAX_FORWARDED_HOPS):
            start = header.rfind(",", 0, end)
            read = _hop_readings(header[start + 1 : end])
            readings = _client_readings(read)
            if not readings:
                return ()
            # Only the whole-address reading may stand for the hop alone; the guard above.
            listed = readings[0] == read[0] and all(map(self._is_trusted_proxy, readings))
            if not listed:
                return readings
            if start < 0:
                return ()
            end = start
        return ()

    def _is_trusted_proxy(self, address: _HopAddress) -> bool:
        return address in self._trusted_proxies

    def _authorize_credential(self, head: HttpRequest, peer: tuple[str, ...]) -> None:
        """The budget check and the credential comparison, keyed on each key in ``peer``."""
        limited = self._rate_limit_refusal(peer)
        if limited is not None:
            raise limited
        # A CREDENTIAL HEADER MUST APPEAR AT MOST ONCE (BACKLOG #2051). The head parse keeps the LAST
        # of two same-named lines, while a front end that authenticates the FIRST would have checked
        # a different credential from the one this listener accepts. Refused 400, as a repeated Host
        # is (BACKLOG #1972), and before any comparison. IDENTICAL values are refused too, because a
        # proxy may still split, merge or rewrite them. It sits AFTER the limiter and is charged and
        # audited as a failed attempt: the 400 tells a peer the header name was right, which the
        # 401 below does not, so that answer is held to the same budget as a guess. The reason
        # names neither the header nor its value. Under bearer it carries the RFC 6750 section 3.1
        # `invalid_request` challenge, the error code that RFC gives a repeated parameter.
        if self._credential_header_folded in head.repeated:
            raise self._charged(
                peer,
                HttpRequestError(
                    400,
                    "duplicate credential header",
                    kind="intake_auth_failed",
                    headers=(
                        {"WWW-Authenticate": 'Bearer error="invalid_request"'}
                        if self.intake_auth == "bearer"
                        else None
                    ),
                ),
            )
        if constant_time_match_any(self._presented_credential(head), self._intake_keys):
            self._note_intake_success(peer)
            return
        # Missing and wrong take the SAME path — one status, one body, no oracle telling an attacker
        # whether the header name was right.
        raise self._charged(
            peer,
            HttpRequestError(
                401,
                "intake authentication required",
                kind="intake_auth_failed",
                headers={"WWW-Authenticate": "Bearer"} if self.intake_auth == "bearer" else None,
            ),
        )

    async def _audit_intake_refusal(self, exc: HttpRequestError, peer_host: str | None) -> None:
        """Channels 1 and 2 of the three D6 audit channels (channel 3 is the ``connection_event``).

        **No credential material crosses this boundary** — not the value, not a prefix, not its
        length. The peer address and the mode are what an operator needs; the credential is what an
        attacker would need.
        """
        action = INTAKE_AUDIT_ACTIONS.get(exc.kind)
        if action is None:
            return
        # The reason is a fixed string at every call site, never request data, so it is safe to log.
        # It is what tells a repeated credential header apart from a wrong key (BACKLOG #2051). The
        # forwarded address is request data, but only ever an address `_hop_readings` parsed and
        # re-rendered, never the header's own text (BACKLOG #5525).
        logger.warning(
            "HTTP intake authentication refused: peer=%s forwarded_for=%s mode=%s outcome=%s "
            "reason=%s",
            peer_host or "unknown",
            exc.forwarded_for or "-",
            self.intake_auth,
            exc.kind,
            exc.reason,
        )
        sink = self.on_intake_audit
        if sink is None:
            return
        detail = _with_forwarded(f"mode={self.intake_auth}", exc)
        try:
            # The tamper-evident arm: connection_event is operator-disableable diagnostics, audit_log
            # is a hash chain they cannot silently switch off. Its client column stays the socket
            # peer; the forwarded address rides in the detail beside it.
            await sink(action, peer_host, detail)
        except Exception as sink_exc:  # fail-soft; an audit bug cannot drop an HTTP client
            logger.warning("HTTP intake audit emit failed: %s", safe_exc(sink_exc))

    async def _on_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        slot: tuple[str | None, int] | None = None,
    ) -> None:
        """Serve one connection. ``slot`` is the peer host and epoch of a slot
        `_handshake_accepted` already took for it, after its handshake, which this call then owns
        and releases."""
        assert self._handler is not None
        if slot is not None and self._admission.stopping:
            # The handshake `_handshake_accepted` ran finished after stop() began, so nothing will
            # wait for this connection: refuse it unread and unregistered, as
            # `MLLPSource._on_client` does. Nothing was read or written, so no close exchange is
            # owed: the transport is aborted rather than closed, so a peer that never answers
            # close_notify cannot keep the socket open for asyncio's 30 s shutdown default after
            # stop() has returned.
            self._admission.release(*slot)
            writer.transport.abort()
            return
        # A slot `_handshake_accepted` took is this call's from its first line, so the finally below
        # releases it however the call ends (BACKLOG #2479). Otherwise `epoch` is set by the admit,
        # and the finally releases exactly what it took.
        epoch: int | None = None
        if slot is not None:
            peer_host, epoch = slot
        else:
            peer_host = _peer_host(writer)
        # Register before anything else so stop() can always find this connection (H-2): it closes
        # one still reading and waits on the task of one answering, which closes its own writer.
        # Dropped only as the last step of the finally below, after the close and the `closed`
        # event, so a stop() that begins while this call is still closing waits for it.
        task = asyncio.current_task()
        self._clients.add(writer)
        if task is not None:
            self._client_tasks.add(task)
        established = False
        failed = False
        # True from the start of a TLS handshake this listener runs until it succeeds; see
        # `MLLPSource._on_client` for why `wait_closed()` is skipped then (BACKLOG #1606).
        handshaking = False
        # False while a socket this listener upgrades is still plain TCP. Nothing is written to it
        # then: a TLS client cannot read a plaintext answer (BACKLOG #2479).
        answerable = not self._upgrade_tls
        try:
            # Kill Nagle on the accepted socket, as MLLPSource does. One request per connection
            # (build_response hardcodes Connection: close), so the 202 receipt is a single small
            # write with no unacked data outstanding — precisely the shape Nagle holds until the
            # peer's delayed-ACK timer fires. Best-effort and framing-neutral; see
            # _set_tcp_nodelay. Inside the try, so a fault here still releases a slot already held.
            _set_tcp_nodelay(writer)
            if slot is not None:
                refusal = None  # admitted before its handshake, by `_handshake_accepted`
            else:
                # vault BACKLOG #2606: stop, allowlist, global cap and per-host cap, decided in one
                # place for every socket listener (transports/admission.py). Refused before a
                # request byte, and, where this listener upgrades TLS itself, before any TLS byte
                # (BACKLOG #2479).
                refusal = self._admission.check(writer, peer_host, handshake=self._upgrade_tls)
            if refusal is not None:
                if refusal.kind is None:
                    return  # the listener is stopping: close unread, with no answer
                await self._emit_event(refusal.kind, peer_host=peer_host, reason=refusal.reason)
                # A socket still awaiting its upgrade gets no answer (see `answerable`), and a
                # handshake run only to refuse would be the work the pre-handshake refusal saves.
                if answerable:
                    status, body = (
                        (403, '{"error":"forbidden"}')
                        if refusal.kind == "peer_not_allowlisted"
                        else (503, '{"error":"at capacity"}')
                    )
                    await self._write_safely(writer, build_response(status, body))
                return  # refused (closed in the outer finally); no slot was taken
            if self._upgrade_tls:
                # The handshake runs inside an admitted slot (BACKLOG #2479), so a socket that never
                # sends a ClientHello is counted against both caps until the handshake bound ends
                # it, and the finally below gives the slot back however the handshake ends.
                # It also counts against the handshake budget until the handshake ends, however
                # it ends (vault BACKLOG #4888).
                epoch = self._admission.admit(peer_host)
                handshaking = True
                with self._admission.handshake(peer_host, epoch):
                    upgraded = await self._start_tls(reader, writer, peer_host)
                if not upgraded:
                    return  # never a session: no `established`, so no `closed` either
                handshaking = False
                answerable = True
                if self._admission.stopping:
                    # The handshake finished after stop() began: refuse it unread, aborted rather
                    # than closed, as the `slot` branch above says.
                    writer.transport.abort()
                    return
            # mTLS intake auth needs no request bytes at all, so it refuses here, before any read.
            # It needs the verified certificate, so it follows the handshake, inside the slot
            # admitted before it. Without TLS no slot is taken yet, and the refusal takes none.
            cert_refusal = self._authorize_peer_cert(writer, peer_host)
            if cert_refusal is not None:
                await self._emit_event(
                    cert_refusal.kind, peer_host=peer_host, reason=cert_refusal.reason
                )
                await self._audit_intake_refusal(cert_refusal, peer_host)
                await self._write_safely(
                    writer,
                    build_response(
                        cert_refusal.status,
                        json.dumps({"error": cert_refusal.reason}),
                        extra_headers=cert_refusal.headers,
                    ),
                )
                return  # pre-ingress refusal — nothing accepted, so nothing to count
            if epoch is None:
                epoch = self._admission.admit(peer_host)
            established = True
            await self._emit_event("established", peer_host=peer_host)
            failed = await self._serve_one(reader, writer, peer_host=peer_host)
        except OSError as exc:
            failed = True  # peer reset / write failure; nothing to do but drop the connection
            await self._emit_event("peer_reset", peer_host=peer_host, reason=safe_exc(exc))
        except Exception as exc:
            # Last-resort (ASVS 16.5.4): an unexpected error must not let the per-connection task die
            # silently or leak detail. Log redacted; try a 500; drop the connection.
            failed = True
            logger.error("HTTP connection failed unexpectedly: %s", safe_exc(exc))
            await self._emit_event("framing_error", peer_host=peer_host, reason=safe_exc(exc))
            if answerable:
                await self._write_safely(writer, build_response(500, '{"error":"internal error"}'))
        finally:
            try:
                if epoch is not None:
                    self._admission.release(peer_host, epoch)
                self._clients.discard(writer)
                self._answering.discard(writer)
                # A request that ended before its body reached the engine gives its share back here.
                self._give_body_share(writer)
                writer.close()
                try:  # noqa: SIM105
                    # Bound the close (see stop()): an unbounded Proactor writer.wait_closed() would
                    # never let the per-client task finish, so stop()'s grace never sees it done
                    # (#55). Skipped for a socket whose TLS handshake never finished: see
                    # `handshaking`.
                    if not handshaking:
                        await asyncio.wait_for(writer.wait_closed(), timeout=_CLIENT_SHUTDOWN_GRACE)
                except (TimeoutError, OSError):
                    pass
                if established and not failed:
                    await self._emit_event("closed", peer_host=peer_host, reason="eof")
            finally:
                if task is not None:
                    self._client_tasks.discard(task)

    async def _serve_one(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, peer_host: str | None
    ) -> bool:
        """Read + answer exactly one request. Returns True if a failure emitted its own kind (so the
        outer ``closed`` event is suppressed): a pre-ingress failure, or an inbound-handler fault,
        which may come after the ingress commit (BACKLOG #5680). Reading the whole request is
        bounded by ``receive_timeout`` (the slow-loris guard)."""
        assert self._handler is not None

        async def _read_authenticated() -> HttpRequest:
            """Head, then authentication, then body — the ADR 0154 D6 ordering.

            Header-mode auth sits between the two reads so an unauthenticated peer cannot make us
            buffer a body first: the credential is examined while the request is still just a head.
            """
            head = await _read_head(reader, max_header_bytes=self.max_header_bytes)
            self._authorize_head(head, peer_host)

            async def _ready(length: int) -> None:
                # BACKLOG #6978: refuse a body the listener's in-flight budget has no room for
                # before a byte is read. Before the interim answer, so a client told to retry is
                # never also invited to send.
                self._check_body_room(length)
                if not head.expects_continue:
                    return
                # BACKLOG #6476: the interim answer is sent only here, after header-mode auth above
                # and the max_body_bytes check in _read_body, so a refused client is never invited
                # to send its body. Not once stop() has begun or the writer is closing: the body
                # read then fails or finds a buffered body as it would without the expectation, so
                # the #5715 handling below still sees it. This first write, a status line and the
                # baseline headers, stays far below the transport's write-buffer high-water mark,
                # so drain does not wait on it and this adds no stall a peer could hold. A drain
                # timeout here would reach the receive_timeout arm below, as idle_timeout and a
                # 408, not peer_reset.
                if self._admission.stopping or writer.is_closing():
                    return
                await self._respond(writer, _CONTINUE, budget=_CLIENT_SHUTDOWN_GRACE)

            head.body = await _read_body(
                reader,
                head,
                max_body_bytes=self.max_body_bytes,
                before_read=_ready,
                charge=(
                    None
                    if self.max_inflight_body_bytes is None
                    else lambda size: self._charge_body(writer, size)
                ),
            )
            return head

        # ASVS 2.4.1 / 15.2.2. The wait happens BEFORE any request byte is read, so the excess is
        # never parsed and never becomes a received message the count-and-log invariant would then
        # oblige us to account for. Nothing is dropped, refused or answered differently — the partner
        # is back-pressured by TCP while we decline to consume, and its request is served in full
        # once the debt clears. It sits OUTSIDE the receive_timeout budget below on purpose: a paced
        # partner must not be handed a 408 for a delay the engine itself imposed.
        if self._pacer is not None and (wait := self._pacer.deficit(now=time.monotonic())) > 0.0:
            await asyncio.sleep(wait)
        # BACKLOG #290 slice 2: the engine-wide intake pause, in the same place and for the same
        # reasons as the pacer wait above: before any request byte is read, outside receive_timeout.
        # A 503 answered unread was tried and dropped: closing a socket with the request still
        # unread resets it, and in this change's first Windows test run the peer lost the 503 to
        # that reset. Withholding the read loses nothing; the partner's own timeout and retry apply.
        # It withholds the GET/HEAD health probe too, since no byte says which method it is: a
        # paused listener reads as unresponsive to a probe, which is what it is for intake.
        if not await wait_for_intake(
            self.intake_gate, stopped=lambda: writer.is_closing() or reader.at_eof()
        ):
            return False  # stopping while paused: nothing was read, so there is nothing to answer

        try:
            try:
                # The whole head -> auth -> body sequence stays inside ONE receive_timeout budget;
                # the refusal RESPONSE is written below, outside it, so a 401 write cannot be cut
                # off by the slow-loris clock.
                if self.receive_timeout:
                    request = await asyncio.wait_for(_read_authenticated(), self.receive_timeout)
                else:
                    request = await _read_authenticated()
            except BaseException as exc:
                # BACKLOG #6978: however the read ends early, no body reached the engine, so its
                # share is given back here, before any event, audit or answer write, the arms below
                # and `_on_client`'s included. The frames that read it are cleared first, so nothing
                # the exception reaches still holds bytes the budget no longer counts.
                _release_frames(exc)
                self._give_body_share(writer)
                raise
        except TimeoutError:
            # Slow-loris: the request didn't fully arrive within receive_timeout. Pre-ingress refuse.
            await self._emit_event("idle_timeout", peer_host=peer_host)
            await self._write_safely(writer, build_response(408, '{"error":"request timeout"}'))
            return True
        except HttpRequestError as exc:
            # Oversize / malformed / unsupported / unauthenticated — a synchronous 4xx + the ADR 0021
            # §7 pre-ingress connection_event (metadata only — never a body or field value). An
            # intake-auth refusal additionally writes its tamper-evident audit row here; it is a no-op
            # for every other kind. Marked answering, as a request read in full is below, so a stop()
            # during the event or audit write leaves the refusal its writer.
            self._answering.add(writer)
            reason = _with_forwarded(exc.reason, exc)
            await self._emit_event(exc.kind, peer_host=peer_host, reason=reason)
            await self._audit_intake_refusal(exc, peer_host)
            await self._write_safely(
                writer,
                build_response(
                    exc.status, json.dumps({"error": exc.reason}), extra_headers=exc.headers
                ),
            )
            return True
        # A stop() that ran while the last bytes sat in the reader's buffer closed this writer as
        # still reading, so no answer could reach the peer: hand nothing on, and the sender resends
        # a body that was never recorded or answered, as it would after a close one read earlier.
        # Only a STOPPING listener takes this path. A writer can also be closing because the peer
        # closed it, a TLS close_notify or a reset right after a complete request; that request was
        # read in full while the listener serves, so it is committed below as before, and only its
        # answer is lost (count-and-log, BACKLOG #5715). The connection's `closed` event reads as an
        # ordinary close, so the WARNING is what records a declined body; a health probe or a 405
        # would never have been committed, so it logs nothing.
        if self._admission.stopping and writer.is_closing():
            if request.method in _BODY_METHODS:
                logger.warning(
                    "HTTP source %s: a request read in full as stop() closed its connection was "
                    "not committed or answered; the sender would resend it (peer=%s)",
                    self._log_name,
                    peer_host or "unknown",
                )
            return False
        # Read in full, so stop() leaves this writer open for the answer (BACKLOG #5715). Dropped in
        # `_on_client`'s finally, beside `_clients`. Nothing awaits between the check above and here.
        self._answering.add(writer)

        # Health probe: GET/HEAD answer a static, non-PHI 200 WITHOUT an ingress row (ADR 0023 D2).
        if request.method in _HEALTH_PROBE_METHODS:
            body = "" if request.method == "HEAD" else '{"status":"ok"}'
            await self._respond(writer, build_response(200, body))
            return False
        if request.method not in _BODY_METHODS:
            await self._write_safely(writer, build_response(405, '{"error":"method not allowed"}'))
            return False

        # ACK-on-receipt: hand the body to the pipeline handler, which commits it to the ingress stage
        # and returns the engine message_id. The 202 is the receipt-and-persistence signal (NOT a final
        # disposition) — a post-ingress routing/transform/delivery failure does NOT change this status
        # (it becomes the message's ERROR/dead-letter + AlertSink). count-and-log holds: the body is
        # persisted before the response is written — as a RECEIVED ingress row, or as an ERROR row when
        # the handler refuses it.
        fault: tuple[str, bool] | None = None
        try:
            try:
                receipt = await self._handler(request.body)
            except BaseException as exc:
                # BACKLOG #6978: the handler's frames may still hold the body, a cancellation's
                # included, through the writes that follow; clear them before the share is given.
                _release_frames(exc)
                raise
            finally:
                # BACKLOG #6978: the body is the engine's now, committed or refused, so its share
                # of the in-flight budget is free, and this turn stops holding the bytes. A
                # reply_from turn may wait reply_timeout more, and holds nothing while it does.
                request.body = b""
                self._give_body_share(writer)
        except Exception as exc:
            # Only what the answer needs is kept, and the writes below run after this block has
            # let go of the exception (BACKLOG #6978).
            fault = (safe_exc(exc), isinstance(exc, OSError))
        if fault is not None:
            # BACKLOG #5680, the HTTP twin of the MLLP listener's #1619 arm: a fault inside the
            # inbound handler, such as a failed ingress commit, is an engine-side failure. Left to
            # `_on_client`, an OSError (TimeoutError included) read as `peer_reset` with no log line
            # and no answer, and anything else as `framing_error`. Which status the fault gets is
            # stated once, in docs/CONNECTIONS.md Table B's HTTP listener row. The fault may come
            # after the ingress commit, so a re-send can commit a second copy, which at-least-once
            # allows. Charged to the pacer like any body read, so a sender that re-sends at once is
            # still paced. Returns True: the failure emitted its own kind, so the outer `closed` is
            # suppressed.
            reason, temporary = fault
            if self._pacer is not None:
                self._pacer.charge(1, now=time.monotonic())
            logger.error(
                "HTTP source %s: a request failed in the inbound handler: %s (peer=%s)",
                self._log_name,
                reason,
                peer_host or "unknown",
            )
            await self._emit_event("handler_error", peer_host=peer_host, reason=reason)
            if temporary:
                status, headers = _refusal_status(RefusalKind.TEMPORARY)
                answer = build_response(
                    status, '{"error":"temporarily unavailable"}', extra_headers=headers
                )
            else:
                answer = build_response(500, '{"error":"internal error"}')
            await self._write_safely(writer, answer)
            return True
        # Charge one token AFTER the handler has recorded the body, so the debt is settled by the NEXT
        # request's pre-read wait and never by withholding this partner's answer. A GET/HEAD health
        # probe and a pre-ingress refusal charge nothing — they return above — which keeps a peer
        # that sends no message from spending the budget of one that does. A body the handler refuses
        # IS charged: it was read and recorded, which is the work the budget paces.
        if self._pacer is not None:
            self._pacer.charge(1, now=time.monotonic())

        message_id = receipt.message_id
        if receipt.refusal is not None:
            # The handler refused the body AFTER recording it with status ERROR, so that row is the
            # count-and-log record and only the answer changes here. A 202 would tell the caller its
            # body was accepted when it was not, and a reply_from caller would wait for a reply to a
            # message that never entered the pipeline. One branch answers both modes, so they cannot
            # drift (owner ruling 2026-09-26, BACKLOG #1960). The status says whether to re-send: the
            # owner ruling of 2026-09-30 answers a temporary refusal 503 with Retry-After and keeps a
            # permanent one at 422. Which refusals are temporary, the one 413 for over-size and the
            # ERROR row's id in the body are Manager decision d20261030T155119571-255c98 (BACKLOG #2105);
            # a strict-validation timeout that never began (BACKLOG #5078) joined the temporary class
            # later. A configuration refusal, at least the unusable codec name (BACKLOG #2431), is the
            # same 503 with no Retry-After, because it clears only when an operator acts (Manager
            # decision d20261104T003342588-cbb49e, BACKLOG #5102). Returns False:
            # this is a post-record refusal with no connection-event kind of its own, so the outer
            # ``closed`` still fires. The drain gets the receipt-sized budget in both modes: this is a
            # fixed few dozen bytes, never the partner-sized body reply_write_timeout exists for.
            status, headers = _refusal_status(receipt.refusal)
            # ``refused_message_id``, never ``message_id``: where this listener's own answer carries
            # ``message_id``, it names a committed message, so a refusal must not read as one. A
            # proxied reply_from 200 or 502 carries the partner's own bytes, which may hold its own.
            refused = json.dumps({"error": _NOT_ACCEPTED, "refused_message_id": message_id})
            await self._respond(
                writer,
                build_response(status, refused, extra_headers=headers),
                budget=_CLIENT_SHUTDOWN_GRACE,
            )
            return False

        if self.reply_from and self.sync_reply is not None:
            await self._respond_with_sync_reply(writer, message_id)
            return False

        accepted = {"status": "accepted", "message_id": message_id}
        await self._respond(writer, build_response(202, json.dumps(accepted)))
        return False

    async def _respond_with_sync_reply(self, writer: asyncio.StreamWriter, message_id: str) -> None:
        """Block on the captured downstream reply and answer with it (ADR 0154 D5).

        Reached only when ``reply_from`` is set **and** the runner injected a resolver, so an inbound
        without it never takes this path — that is what makes AC-8's "unchanged" true rather than
        aspirational. Reached only with a committed ``message_id``: a body the handler refused is
        answered ``503``, ``413`` or ``422`` by the caller before this is chosen.

        **The HTTP status is never a second disposition channel.** Whatever is returned here, the
        message stays committed and keeps flowing; its disposition is decided by the finalizer alone.
        A ``504`` does not cancel a delivery, and a ``200`` does not complete one.
        """
        resolver = self.sync_reply
        assert resolver is not None  # guarded by the caller, as _handler is above
        # A turn whose commit finished after stop() began would arm a drained rendezvous and answer
        # `degraded`, a 504 by default, which D5 forbids on a demotion: it answers `shutting_down`.
        if self._admission.stopping:
            reply = InboundReply(ReplyOutcome.SHUTTING_DOWN)
        else:
            reply = await resolver(message_id)
        status, body, extra = self._reply_to_wire(reply, message_id)
        # No reply-derived bytes reach the log — only the outcome enum, the destination and timings.
        logger.debug(
            "sync reply %s: outcome=%s dest=%s seq=%s waited_ms=%s",
            message_id,
            reply.outcome.value,
            reply.destination,
            reply.response_seq,
            reply.waited_ms,
        )
        content_type = reply.content_type or "application/json"
        try:
            await self._respond(
                writer,
                build_response(status, body, content_type=content_type, extra_headers=extra),
            )
        except ValueError:
            # A partner Content-Type that fails the header guard must not take the turn down with
            # it: the body is still good, so fall back to our own type rather than 500 the caller.
            await self._respond(writer, build_response(status, body, extra_headers=extra))

    def _reply_to_wire(
        self, reply: InboundReply, message_id: str
    ) -> tuple[int, str, dict[str, str] | None]:
        """Map one resolved outcome onto ``(status, body, extra_headers)`` — ADR 0154 D5's table.

        Every row of that table maps to exactly one outcome and every outcome to exactly one row.
        Refusal and timeout bodies are **fixed, non-PHI JSON**; only ``reply`` and ``rejected`` carry
        partner bytes, and those are exactly the two the caller asked to be proxied.
        """
        outcome = reply.outcome
        if outcome is ReplyOutcome.REPLY:
            return 200, reply.body or "", None
        if outcome is ReplyOutcome.REJECTED:
            # The partner's own negative answer is the most useful thing we can return.
            return 502, reply.body or "", None
        if outcome is ReplyOutcome.EMPTY:
            return (204, "", None) if self.reply_on_empty == "204" else (200, "", None)
        if outcome is ReplyOutcome.TIMEOUT:
            payload = json.dumps({"status": "timeout", "message_id": message_id})
            return (504 if self.reply_on_timeout == "504" else 202), payload, None
        if outcome is ReplyOutcome.NO_ROUTE:
            # Answered IMMEDIATELY with the timeout status rather than after the full budget: the
            # message is already terminal, so waiting would burn the caller's patience for nothing.
            payload = json.dumps({"status": "no_route", "message_id": message_id})
            return (504 if self.reply_on_timeout == "504" else 202), payload, None
        if outcome is ReplyOutcome.SHUTTING_DOWN:
            payload = json.dumps({"status": "shutting_down", "message_id": message_id})
            # Never a 504 on a demotion: the new leader is about to deliver this message, so claiming
            # the partner timed out would be a lie about a message that is still in flight.
            return 503, payload, {"Retry-After": "5"}
        if outcome is ReplyOutcome.PURGED:
            payload = json.dumps({"status": "reply_purged", "message_id": message_id})
            return 502, payload, None
        if outcome is ReplyOutcome.DEGRADED:
            payload = json.dumps({"status": "degraded", "message_id": message_id})
            return (504 if self.reply_on_timeout == "504" else 202), payload, None
        payload = json.dumps({"status": "delivery_failed", "message_id": message_id})
        return 502, payload, None

    async def _respond(
        self, writer: asyncio.StreamWriter, data: bytes, *, budget: float | None = None
    ) -> None:
        """Write the success-path response, bounding the drain.

        ``budget`` overrides :meth:`_drain_budget` for a response whose size does not depend on the
        mode, such as the fixed-size answer to a refused body.

        The drain was unbounded: a peer that stops reading held the connection — and its
        ``max_connections`` slot, since the admitted slot spans all of ``_serve_one`` — for as long as it
        liked, with no clock on it (``receive_timeout`` bounds the *read*, not the write). The refuse
        path already bounds its drain the same way in ``_write_safely``; only the success path did not.

        A timeout on a final answer raises, and is handled by ``_on_client``'s existing ``OSError``
        arm (``TimeoutError`` subclasses ``OSError``), which emits ``peer_reset`` and drops the
        connection. Deliberately not a new ``connection_event`` kind: the vocabulary is asserted in CI
        against ``docs/PHI.md`` §7 and ``CONNECTION_EVENT_KINDS`` as an exact set, so minting one is a
        three-file change, and "the peer stopped reading" is what ``peer_reset`` already means to an
        operator. The interim ``100 Continue`` is the exception (BACKLOG #6476): it is written inside
        ``_serve_one``'s ``receive_timeout`` read, so a timeout on it reaches that read's
        ``TimeoutError`` arm instead, which emits ``idle_timeout`` and answers ``408``.

        The message is unaffected either way — it was recorded before this write (ACK-on-receipt),
        so a lost answer costs the sender a retry, never a message. For a ``202`` that record is the
        committed ingress row; for the answer to a refused body it is the ``ERROR`` row. Before the
        interim ``100 Continue`` nothing is recorded, since the body is not yet read, so a lost ``100``
        likewise costs the sender a retry and never a message.
        """
        writer.write(data)
        await asyncio.wait_for(writer.drain(), self._drain_budget() if budget is None else budget)

    def _drain_budget(self) -> float:
        """Seconds allowed to drain a response to the caller.

        ``_CLIENT_SHUTDOWN_GRACE`` for the shipped ``202`` path, which writes a few dozen bytes and
        was bounded by that constant in increment A. A ``reply_from`` inbound instead uses its own
        ``reply_write_timeout``, because it now carries a **partner-sized** body to a possibly slow
        reader and a receipt-sized budget would truncate a legitimate large reply.

        The two are not interchangeable in the other direction either: ``reply_write_timeout``
        defaults to 30 s against a 5 s shutdown grace, so ``stop()`` clamps this to its own
        sub-budget rather than letting one drain outlive the entire teardown by 6x.
        """
        if self.reply_from:
            # reply_seconds guarantees seconds above zero, so no falsy fallback is needed.
            return self.reply_write_timeout
        return _CLIENT_SHUTDOWN_GRACE

    async def _write_safely(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        """Best-effort error/refuse response — never raise out of the refuse/close path (the socket may
        already be gone). Drains (bounded) so the 4xx actually reaches the peer before the connection is
        closed in the caller's finally, but a drain failure on an already-reset socket is swallowed."""
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), _CLIENT_SHUTDOWN_GRACE)
        except (TimeoutError, OSError):
            pass


register_source(ConnectorType.HTTP, HttpSource)
