# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Synchronous API client for the console.

A small typed wrapper over the localhost REST API. It is deliberately **synchronous** —
Qt has its own event loop and localhost calls are sub-millisecond, so blocking briefly on
the GUI thread is simpler and safe enough for Phase 1 (a short timeout guards against a
hung/dead server). It returns the API's pydantic models so callers get typed, validated
data rather than raw dicts.

Kept free of any Qt import so it can be unit-tested on its own against a real server.
"""

from __future__ import annotations

import logging
import ssl
import sys
import threading
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Literal, TypeVar
from urllib.parse import quote

import httpx
from pydantic import (
    BaseModel,
    Field,
    RootModel,
    ValidationError,
    ValidatorFunctionWrapHandler,
    field_validator,
)

from messagefoundry.api.auth_models import (
    STEP_UP_VIA_HEADER,
    STEP_UP_VIA_IDP,
    AdGroupMap,
    AdGroupMapEntry,
    AuditList,
    ChannelScope,
    CurrentUser,
    CustomRoleInfo,
    LoginResponse,
    MfaDisableResponse,
    MfaEnrollResponse,
    MfaResetResponse,
    MfaStatusResponse,
    ProvidersInfo,
    RoleInfo,
    SessionInfo,
    SessionList,
    SimpleMessage,
    UserCreatedResponse,
    UserListEntry,
)
from messagefoundry.api.models import (
    AlertInstanceInfo,
    AlertInstanceList,
    AlertsConfig,
    ApprovalList,
    ApprovalResolveResult,
    BodySurface,
    ChannelInfo,
    ClusterNodeList,
    ClusterStatus,
    ClusterStepdownResult,
    ConfigProvenance,
    ConnectionEventList,
    ConnectionRow,
    DeadLetterList,
    DeadLetterReplayResult,
    Health,
    IntegrityResult,
    MessageBody,
    MessageDetail,
    MessageList,
    MessageSearchResults,
    PendingApprovalResponse,
    PurgeResult,
    ReloadResult,
    ReplayResult,
    StatsResetResult,
    StatsResponse,
    SystemStatus,
)
from messagefoundry.keywrap import KeyWrapRefused, load_checked_cert_chain
from messagefoundry.redaction import json_loads_or_refusal
from messagefoundry.tls_sigalgs import NarrowerRefused, narrow_signature_algorithms

__all__ = [
    "EngineClient",
    "ApiError",
    "EncodedReplyRefused",
    "IdpStepUpRequired",
    "MfaConfirmed",
    "StepUpRequired",
]

_log = logging.getLogger(__name__)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
#: How much of a failed revoke's error text reaches the log (see EngineClient._end_replaced_session).
_REVOKE_LOG_CHARS = 300

# ASVS 1.2.2 (BACKLOG #1107), the protocol half: the ONLY URL schemes this client will speak. A
# positive allow-list, not a deny-list -- see _assert_safe_transport for why the shape matters.
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

# ASVS 4.2.5, the client half. Deliberately DUPLICATED from transports/rest.py's
# MAX_OUTBOUND_URL_LEN / MAX_OUTBOUND_HEADER_VALUE_LEN rather than imported: ADR 0088 makes this
# package Qt-free AND engine-free, so a GUI or harness process can depend on it without dragging in
# transports/. Importing the constants would reintroduce exactly that coupling. The values are pinned
# equal by test_apiclient_length_bounds_match_the_transport_constants, which imports both sides in a
# TEST process (where the coupling is harmless) and fails if either drifts.
MAX_REQUEST_URL_LEN = 8192
MAX_REQUEST_HEADER_VALUE_LEN = 8192
#: The Authorization scheme prefix this client sends its session token under.
_BEARER_PREFIX = "Bearer "

# ASVS 15.2.2 (BACKLOG #1577), the RESPONSE half: the ceiling on a reply body this client will
# buffer. The bound is enforced ON THE STREAM (see _buffer_bounded), so a reply past it costs one
# chunk of headroom rather than whatever the responder chose to send.
#
# WHY 128 MiB AND NOT THE ENGINE'S OWN 16 MiB. The engine's one-message ceiling is 16 MiB
# (parsing.peek.DEFAULT_MAX_MESSAGE_BYTES), and the obvious move is to reuse it the way
# transports/bounded_read.py does. It is wrong here. ``GET /messages/{id}/raw`` answers with a
# MessageBody whose ``raw`` field carries the WHOLE message body JSON-escaped, and worst-case
# ``\uXXXX`` escaping costs 6 bytes per source byte -- so a 16 MiB message the engine legitimately
# accepted can come back as roughly 96 MiB of JSON. A flat 16 MiB client ceiling would refuse that
# reply: the client would break on a message the engine was configured to take. 128 MiB clears the
# 6x worst case with room for the envelope around ``raw``, and it is still a bound -- what it
# replaces is an unbounded read. BOTH halves are the property to preserve: it must never refuse a
# reply describing a message the engine accepted, and it must never be removed.
#
# Pinned against that arithmetic by ``test_apiclient_response_bound_clears_the_worst_case_escape``.
# DUPLICATED rather than imported, for the ADR 0088 reason the request bounds above give: this
# package stays engine-free, so it must not import transports/ or parsing/ to share a number.
MAX_RESPONSE_BYTES = 128 * 1024 * 1024

# Reply headers that describe the ON-THE-WIRE framing of a body we have already read. They must not
# ride onto the in-memory replacement response: it holds the body as read, never in a content
# coding (a reply whose body could be in one is refused, BACKLOG #1577, and the only kept reply
# that names a coding is a bodiless one), so a Content-Encoding there would have httpx try to
# decode it, and Content-Length or Transfer-Encoding would describe framing it no longer has.
# Every other header carries through -- Content-Type, and the X-MFA-Required /
# X-Step-Up-Required / X-Step-Up-Action / X-Step-Up-Via headers _request reads.
_FRAMING_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})

#: The ``Accept-Encoding`` this client sends on every request (BACKLOG #1577): the body as the
#: engine wrote it, never compressed, so a reply's size on the wire is its size in memory.
_ACCEPT_IDENTITY = "identity"

#: The statuses whose reply carries no body whatever its headers say (RFC 9110 section 6.4.1).
_BODILESS_STATUSES = frozenset({204, 304})

#: The remedy a refused coded success reply to a session-rotating call gives (BACKLOG #1577).
_SIGNED_OUT_REMEDY = (
    "this client did not receive the new session token, so it is signed out; sign in again"
)


def _carries_coding(headers: httpx.Headers) -> bool:
    """Whether ``headers`` name a ``Content-Encoding`` other than ``identity``.

    A COPY lives in ``tray/probe.py``. ADR 0113 lets the tray import this package, but the probe
    takes no import of it, since that would load ``api.models`` and pydantic into a module that
    otherwise needs only httpx; ``tests/test_b1577_encoded_reply_refused.py`` pins the two copies
    to the same answers."""
    coding = headers.get("content-encoding")
    if coding is None:
        return False
    return any(token.strip().lower() not in ("", "identity") for token in coding.split(","))


def _has_encoded_body(method: str, status: int, headers: httpx.Headers) -> bool:
    """Whether a reply to ``method`` with ``status`` and ``headers`` can carry a body in a content
    coding, which this client refuses unread rather than inflate (BACKLOG #1577).

    A reply that can carry no body is not refused for a coding it names: one to ``HEAD``, a
    ``1xx``, ``204`` or ``304``, and one framed by ``Content-Length: 0`` with no
    ``Transfer-Encoding``. ``Transfer-Encoding`` has to be absent for that last one because the
    HTTP parser lets it win over ``Content-Length``: a ``Content-Length: 0`` beside ``chunked``
    still delivers a chunked body. The zero is read without ``int()``, which refuses a digit
    string past 4300 digits. A COPY lives in ``tray/probe.py``, pinned as :func:`_carries_coding`
    says."""
    if not _carries_coding(headers):
        return False
    if method.upper() == "HEAD" or status < 200 or status in _BODILESS_STATUSES:
        return False
    if "transfer-encoding" not in headers:
        length = headers.get("content-length")
        if length is not None:
            digits = length.strip()
            if digits.isascii() and digits.isdigit() and not digits.strip("0"):
                return False
    return True


# ASVS 2.3.5 (BACKLOG #1113): the status the engine answers when dual-control holds a gated
# operation for a second approver instead of running it. Pinned against the engine's own route
# handlers by test_apiclient_approval_hold.py, which reads the code back rather than trusting 202.
_HTTP_PENDING_APPROVAL = 202

#: The engine's default request deadline, ``api.request_timeout.DEFAULT_REQUEST_TIMEOUT_SECONDS``,
#: duplicated rather than imported (ADR 0088). ``tests/test_apiclient_sign_in_timeout.py`` pins it
#: to the engine's value.
_ENGINE_REQUEST_DEADLINE_SECONDS = 120.0

#: A read that OUTLASTS the engine's request deadline, never equals it. At that deadline the engine
#: sends its own 503, which still has a network hop to cross, so a client that gives up first
#: reports an unreachable engine for work that may still be running; the 30 s margin is that hop's
#: allowance. ``cluster_stepdown`` and :data:`SIGN_IN_TIMEOUT_SECONDS` read their wait from it, so
#: their lengths cannot drift apart (vault BACKLOG #2950); how each applies it differs, since
#: ``cluster_stepdown`` raises every phase and the sign-in only the read. At least
#: ``integrity_check`` also waits past the deadline, on its own longer value.
_PAST_ENGINE_DEADLINE_SECONDS = _ENGINE_REQUEST_DEADLINE_SECONDS + 30.0

#: How long the reply to a request that can wait in the engine's per-account queue may take, in
#: seconds (vault BACKLOG #2950): the sign-in, and the elevations that rotate the token, which
#: queue on that account too: ``reauth``, ``verify_mfa`` and ``confirm_mfa`` (each rotation runs
#: under the account's re-proof lock, and ``verify_mfa`` also under its credential lock), and
#: ``change_password``, whose current-password proof runs under the re-proof lock. Matches
#: the IDE's ``SIGN_IN_TIMEOUT_MS`` (``ide/src/signInSession.ts``). The lock itself takes no
#: timeout (``keyed_lock.hold_keyed_lock``), but the engine's default request deadline,
#: ``api.request_timeout.DEFAULT_REQUEST_TIMEOUT_SECONDS``, cancels a handler still waiting on it
#: and answers 503. This value is :data:`_PAST_ENGINE_DEADLINE_SECONDS`, the read
#: ``cluster_stepdown`` also takes, so a reply or 503 the engine sends at its default deadline
#: arrives inside this read. It narrows the lost outcome; it does not close it. At least these
#: still leave the client unsure whether the engine finished: a 503 from a deadline that cancelled
#: the handler after the sign-in or change had committed; shielded work that delays the 503 past
#: this read; a terminating proxy with a shorter read timeout; a deadline raised past this value or
#: disabled; and a reply the transport drops. The order is pinned by
#: ``tests/test_apiclient_sign_in_timeout.py``. It is a floor on the read phase only
#: (:meth:`EngineClient._sign_in_timeout`); every other request keeps the client's timeout.
SIGN_IN_TIMEOUT_SECONDS = _PAST_ENGINE_DEADLINE_SECONDS


@dataclass(frozen=True, slots=True)
class MfaConfirmed:
    """What :meth:`EngineClient.confirm_mfa` hands back: the one-time recovery codes, and the offer
    to end the caller's other sessions after the factor change (BACKLOG #1147, #3393).

    ``other_sessions`` is how many sessions :meth:`EngineClient.revoke_other_sessions` would end,
    or None when the engine could not count them or sent a count this client cannot read. The
    rotated session token is not here: the
    client has already adopted it, unless ``token_adopted`` is False.

    ``token_adopted`` is False when the reply carried codes but no rotated token this client can
    send: missing, null, or not sendable (BACKLOG #5344). The codes are still good and are
    returned, because the engine committed them before replying and will not show them again.
    The held token was left in place and may already be dead, since the engine rotated the
    session, so the caller should save the codes first and then sign in again."""

    recovery_codes: tuple[str, ...]
    other_sessions: int | None
    token_adopted: bool


class ApiError(RuntimeError):
    """An API call failed (transport error, a non-2xx response, or an undecodable 2xx body)."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class EncodedReplyRefused(ApiError):
    """The engine's reply was in a ``Content-Encoding`` other than ``identity``, and this client
    refused it unread rather than inflate it (BACKLOG #1577).

    ``may_have_applied`` is True when its status was a success: the engine, or whatever answered
    for it, says the request was carried out, so a caller must not retry it as a plain failure. A
    replay or a create retried then would run twice. A subclass of :class:`ApiError`, so a caller
    that catches only that still sees the refusal."""

    def __init__(self, message: str, *, status: int, may_have_applied: bool) -> None:
        super().__init__(message, status=status)
        self.may_have_applied = may_have_applied


class IdpStepUpRequired(ApiError):
    """The engine wants a step-up that only the identity provider can give (BACKLOG #2158).

    Raised on a 403 carrying ``X-Step-Up-Via: idp``, which the engine sends for a session minted by
    the federated (``oidc``) sign-in. ``POST /me/reauth`` refuses such a session, so this client
    raises instead of prompting for a password. Its step-up runs in the web console, through the
    IdP: repeating the action there sends the browser to ``/ui/reauth`` with that action named
    (a bare ``/ui/reauth`` names none and returns to ``/ui``; vault BACKLOG #3145). This client
    cannot perform it: that leg needs a browser and
    re-keys the session it steps up. A subclass of :class:`ApiError`, so a caller that catches only
    that still sees the refusal."""


class StepUpRequired(ApiError):
    """The engine refused the call with 403 + ``X-Step-Up-Required``, and no registered step-up
    handler answered it: there was none, as on a :meth:`EngineClient.for_polling` client, or it
    declined, or the retry after it was refused again (BACKLOG #5945).

    It lets a caller tell a step-up refusal from a role or scope refusal, which shares the status.
    The caller can re-prove the password on its own GUI thread and retry. ``action`` is the
    refusal's ``X-Step-Up-Action``: the action a per-action gate (ADR 0077) binds its proof to, or
    None for a session-window gate. A re-proof for a per-action gate must pass it to
    :meth:`EngineClient.reauth` as ``purpose``, or it mints no grant for that action and the retry
    is refused again. A subclass of :class:`ApiError`, so a caller that catches only that still
    sees the refusal. A refusal that carries ``X-Step-Up-Via: idp`` raises
    :class:`IdpStepUpRequired` instead."""

    def __init__(
        self, message: str, *, status: int | None = None, action: str | None = None
    ) -> None:
        super().__init__(message, status=status)
        self.action = action


def _buffer_bounded(streaming: httpx.Response, *, limit: int) -> httpx.Response:
    """Drain ``streaming`` into memory under ``limit`` bytes and return an in-memory replacement.

    ``streaming`` MUST come from ``send(..., stream=True)``: this is where the reply body stops being
    read until EOF (ASVS 15.2.2, BACKLOG #1577). Chunks are accumulated and the read stops the moment
    the running total passes ``limit``, so the peak allocation is the ceiling plus one chunk rather
    than whatever the responder decided to send. Nothing is silently truncated -- a body at or under
    the bound comes back whole, and a body past it raises :class:`ApiError`.

    **Nothing is inflated, so the bound counts the bytes as sent.** Every request asks for
    ``Accept-Encoding: identity``, a reply that can carry a body in any other coding is refused
    with :class:`ApiError` before any of it is read (:func:`_has_encoded_body`). Every other reply
    is read with no content coding applied: one that names none through ``iter_bytes``, whose
    decoder is then the identity one, and one exempt from the refusal because it can carry no body
    through ``iter_raw``, so the coding it names is never applied. So one small compressed chunk
    can no longer inflate past the bound in one step, and what is counted is what lands in memory.

    **Why a replacement object rather than the original.** httpx has no public way to hand a
    streaming response a body you read yourself, and reaching into ``_content`` would pin this client
    to a private attribute. Constructing a new :class:`httpx.Response` is public API and leaves every
    caller's ``.json()`` / ``.text`` / ``.status_code`` / ``.headers`` / ``.reason_phrase`` working
    unchanged. See :data:`_FRAMING_HEADERS` for the three headers that must not carry over.

    The ``finally`` is load-bearing: it releases the connection back to the pool on EVERY path --
    body under the bound, body over it, read error mid-stream. Leaking it instead would exhaust the
    pool under the console's repeating background poll, which fails as a hang rather than as an error.
    """
    try:
        if _has_encoded_body(streaming.request.method, streaming.status_code, streaming.headers):
            # The coding's own name is the sender's text, so it is not quoted. A success status
            # means the request may have been carried out, which the caller must not read as a
            # failure to retry blindly: a replay or a create would then run twice.
            applied = 200 <= streaming.status_code < 300
            note = "; the status says it succeeded, so the request may have been applied"
            raise EncodedReplyRefused(
                "engine reply is in a Content-Encoding other than identity, which this client did "
                f"not ask for and does not inflate; refusing it unread{note if applied else ''}",
                status=streaming.status_code,
                may_have_applied=applied,
            )
        # A reply that names no coding reads through iter_bytes, whose decoder is then the identity
        # one; a bodiless reply that names a coding reads raw, so that coding is never applied.
        coded = _carries_coding(streaming.headers)
        chunks: list[bytes] = []
        total = 0
        for chunk in streaming.iter_raw() if coded else streaming.iter_bytes():
            total += len(chunk)
            if total > limit:
                raise ApiError(
                    f"engine reply is over the {limit}-byte response limit; "
                    "refusing to buffer the rest",
                    status=streaming.status_code,
                )
            chunks.append(chunk)
    finally:
        streaming.close()
    headers = [
        (name, value)
        for name, value in streaming.headers.multi_items()
        if name.lower() not in _FRAMING_HEADERS
    ]
    # Carry only the two extensions that are still true of a buffered copy. `network_stream` is
    # deliberately dropped: the socket it names is back in the pool, and handing callers a live
    # reference to it through a detached response is how a use-after-release starts.
    extensions = {
        key: value
        for key, value in streaming.extensions.items()
        if key in ("http_version", "reason_phrase")
    }
    return httpx.Response(
        streaming.status_code,
        headers=headers,
        content=b"".join(chunks),
        request=streaming.request,
        extensions=extensions,
    )


_Model = TypeVar("_Model", bound=BaseModel)


def _decode(response: httpx.Response, model: type[_Model]) -> _Model:  # noqa: UP047
    """Validate a 2xx JSON body into ``model``, mapping schema/JSON errors to :class:`ApiError`.

    Preserves the client's contract that every call raises only ``ApiError``: a malformed or
    schema-mismatched success body (e.g. an engine version skew) would otherwise raise pydantic's
    ``ValidationError`` straight out of a Qt slot into the event loop (H2/L2).

    The :class:`ApiError` is raised after the handler, so it chains neither the decode error (whose
    ``.doc`` is the whole response body) nor pydantic's error (which holds each input) -- BACKLOG
    #2085. The message is :func:`_invalid_reply`'s, which never quotes a value."""
    body, refused = json_loads_or_refusal(response.content)
    if refused is not None:
        raise ApiError(f"invalid response from engine: {refused}")
    try:
        return model.model_validate(body)
    except ValidationError as exc:
        invalid = _invalid_reply(exc)
    raise ApiError(f"invalid response from engine: {invalid}")


def _decode_list(response: httpx.Response, model: type[_Model]) -> list[_Model]:  # noqa: UP047
    """List form of :func:`_decode` (the body must be a JSON array of ``model`` objects)."""
    body, refused = json_loads_or_refusal(response.content)
    if refused is not None:
        raise ApiError(f"invalid response from engine: {refused}")
    try:
        return [model.model_validate(item) for item in body]
    except (ValidationError, TypeError) as exc:
        invalid = _invalid_reply(exc)
    raise ApiError(f"invalid response from engine: {invalid}")


class _RotatedToken(BaseModel):
    """The one field every elevation reply must carry: the re-keyed session token (BACKLOG #5344).

    Local rather than the engine's ``ElevatedResponse`` so that one token rule serves all three
    elevation routes, whose replies differ in their other fields. ``confirm_mfa`` checks its token
    against this model on its own, apart from the recovery codes it reads with
    :class:`_MfaConfirmCodes`.

    The token must be one this client can send: RFC 6750 token68 characters only, so no space,
    CR/LF or non-ASCII character that would break the header build, and short enough that
    ``Bearer <token>`` fits :data:`MAX_REQUEST_HEADER_VALUE_LEN`. A token outside that is refused
    here, rather than adopted and then failing every later request."""

    token: str = Field(
        min_length=1,
        max_length=MAX_REQUEST_HEADER_VALUE_LEN - len(_BEARER_PREFIX),
        pattern=r"^[A-Za-z0-9._~+/-]+=*$",
    )


class _MfaConfirmCodes(BaseModel):
    """The ``POST /me/mfa/confirm`` reply's codes and count, without its token (BACKLOG #5344).

    Local rather than the engine's ``MfaConfirmResponse``, whose ``token`` is a required str, so
    that a reply with a missing or unusable token still yields the one-time recovery codes.
    :meth:`EngineClient.confirm_mfa` reads the token through :class:`_RotatedToken` instead."""

    recovery_codes: list[str]
    other_sessions: int | None = None

    @field_validator("other_sessions", mode="wrap")
    @classmethod
    def _unknown_when_unreadable(
        cls, value: object, handler: ValidatorFunctionWrapHandler
    ) -> object:
        """An unreadable count is "unknown" (None): it is advisory, and failing the decode on it
        would lose the one-time codes beside it."""
        try:
            return handler(value)
        except ValidationError:
            return None


class _UserListRow(RootModel[UserListEntry]):
    """One ``GET /users`` row, either shape (BACKLOG #5520), so :func:`_decode_list` reads it."""


def _invalid_reply(exc: Exception) -> str:
    """A value-free account of a reply that failed to decode (BACKLOG #2085).

    ``str(ValidationError)`` quotes each failing input (``input_value=...``), which can be a stored
    message body, so a validation failure names only its field locations and pydantic's own fixed
    message. A ``TypeError`` here names only a type (a reply that is not a list)."""
    if isinstance(exc, ValidationError):
        failures = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}"
            for err in exc.errors(include_input=False, include_url=False)
        )
        return f"{exc.error_count()} validation error(s) for {exc.title}: {failures}"
    return str(exc)


def _decode_approvable(  # noqa: UP047
    response: httpx.Response, model: type[_Model]
) -> _Model | PendingApprovalResponse:
    """Decode a 2xx body from a route that dual-control may hold (ASVS 2.3.5, BACKLOG #1113).

    A held operation is **not** an error and **not** a completed one. The engine answers
    :data:`_HTTP_PENDING_APPROVAL` with a :class:`PendingApprovalResponse` instead of executing
    inline, and its route signatures say so (``response_model=X | PendingApprovalResponse`` on
    ``/connections/{name}/purge``, ``/dead-letters/replay`` and ``/config/reload``). This decoder is
    the client half of that contract, so the three gated methods answer a hold identically.

    The status code is the discriminator, not the body shape. It is what the engine actually
    varies, and a pydantic union over two models whose fields are disjoint-but-all-optional-looking
    would guess. ``_decode`` still does the validating, so a malformed body of either shape stays an
    :class:`ApiError` rather than a bare ``ValidationError`` escaping into a caller's event loop.
    """
    if response.status_code == _HTTP_PENDING_APPROVAL:
        return _decode(response, PendingApprovalResponse)
    return _decode(response, model)


def _seg(value: str | int) -> str:
    """Percent-encode ``value`` for use as ONE URL path segment (ASVS 1.2.2, BACKLOG #1107).

    ``safe=""`` is the whole point: ``quote``'s default is ``safe="/"``, which leaves untouched the
    one character a path segment turns on. Without this, an identifier carrying ``..``, ``?`` or
    ``#`` does not merely look wrong on the wire -- httpx RESOLVES it, so
    ``start_connection("../../users/admin")`` leaves ``/connections/`` and retargets the request at
    ``/users/admin/start``, and a ``#`` truncates the path at the fragment, dropping the verb. Those
    three are held HERE, on the client, before the request is built.

    **``/`` IS DIFFERENT, and this docstring used to bundle it with the other three (BACKLOG
    #1107).** The ``%2F`` emitted here survives onto the wire, but the SERVER undoes it: ASGI defines
    ``scope["path"]`` as the DECODED path and Starlette routes on it, so a slash is a separator again
    before any route is matched. Measured on a real uvicorn server rather than TestClient. The engine
    API has 14 route pairs shaped ``/x/{id}`` against ``/x/{id}/verb`` (``/users/{user_id}`` against
    its six sub-routes, ``/messages/{message_id}`` against its six, ``/uploads/{file_id}`` against
    its two), so an id carrying ``/verb`` reaches the sibling handler on a matching method. What
    keeps that from mattering today is that every id interpolated here is engine-minted and read back
    from a lookup -- which is provenance, not encoding. Do not cite this function as containment for
    ``/``; ``tests/test_apiclient.py`` pins what it does hold.

    Applied at every interpolation site rather than only the ones carrying free text. Most of the
    identifiers here are engine-minted hex ids, but four sites carry a CONNECTION NAME. The config
    loader now refuses a name that fails the API's rule (BACKLOG #1107), but resting URL correctness
    on a data-grammar invariant that no URL-building line asserts is the trap that item names, so
    the encode stays unconditional.

    Ints are coerced because ``quote`` raises ``TypeError`` on a non-str and two alert routes take
    an ``int`` id. Encoding is idempotent for the identifiers actually in use (engine ids and
    connection names contain no ``%``), and no caller pre-encodes, so nothing double-encodes.
    """
    return quote(str(value), safe="")


def _assert_safe_transport(base_url: str, *, allow_insecure: bool) -> bool:
    """Refuse an unsafe base URL, then refuse plaintext ``http`` to a non-loopback host.

    A base URL is refused in at least these cases: httpx cannot parse it or IDNA-decode its host,
    its scheme is not ``http`` or ``https``, it has no host, it carries userinfo, or it is
    plaintext ``http`` to a non-loopback host without ``allow_insecure``. Each refusal is an
    :class:`ApiError` that chains nothing.

    Returns ``True`` when the caller has opted into a **cleartext non-loopback hop** -- the one
    permitted-but-unencrypted shape. :class:`EngineClient` stores that and refuses to put a
    credential on such a hop; see :meth:`EngineClient._refuse_credential_on_cleartext`.

    The URL is parsed first; the checks that follow run in this order, and the order is
    load-bearing.

    **Scheme allow-list (ASVS 1.2.2, BACKLOG #1107).** Only ``http`` and ``https`` are permitted.
    This has to run before the host checks because they are keyed on the HOST, and a URL like
    ``javascript:``, ``data:``, ``file:`` or an OS protocol handler (``ms-msdt:``) has no host at
    all, so the former empty-host early return waved it through. That made the check before
    BACKLOG #1107 a host-keyed deny-list for plaintext http rather than a protocol allow-list,
    and the two schemes the ASVS verb names by name were exactly the two that passed. A positive
    allow-list is the shape that fixes it: a deny-list of known-bad schemes
    cannot cover the OS protocol handlers a given Windows install happens to register.

    A base URL with no scheme at all fails here too (``httpx.URL("127.0.0.1:8765")`` yields scheme
    ``""``), which is a deliberate change: such a URL could never have reached an engine, and
    failing at construction beats failing later with an opaque transport error.

    **A host is required (BACKLOG #5343).** An empty or unparsable host is not loopback. The
    former check waved an empty host through as if it were, yet httpx still dials such a URL: for
    ``http:////engine.example:8765`` or ``http://:8765`` it connects to the empty host, which the
    resolver may map to a non-loopback address of this machine (measured on httpx 0.28.1), with the
    credential in cleartext. No URL without a host can name an engine, so it is refused for both
    schemes.

    **No userinfo (BACKLOG #5343).** httpx turns a ``user:password@`` in the base URL into a Basic
    ``Authorization`` header on every request, over whatever hop the URL names, and the error text
    that quotes the base URL would carry the password. The client's credential is the bearer
    token, so a base URL carrying userinfo is refused rather than sent.

    **One parser decides (BACKLOG #5343).** The URL is parsed with ``httpx.URL``, the parser the
    transport dials with, not ``urllib.parse``. Two parsers that disagree on a URL are how a check
    passes one host while the request goes to another; a URL httpx cannot parse raises
    :class:`ApiError` here rather than ``httpx.InvalidURL`` later. So does a host whose IDNA
    decode fails, which httpx would otherwise raise as ``idna.IDNAError`` on every request.

    **Plaintext http to a remote host (CONSOLE-3, ASVS 12.3.3, BACKLOG #1179).** A remote
    ``http://`` URL would put the bearer token and PHI on the wire in cleartext, so a remote engine
    must be reached over the engine's built-in TLS (``https://``, WP-13a). Loopback http and any
    https are fine; a non-loopback http URL requires an explicit ``allow_insecure`` opt-in, loudly
    warned -- and that opt-in is now **clamped to unauthenticated reads**.

    **Why clamped rather than deleted, measured 2026-09-05 against a real TLS listener.**
    [ADR 0172](../../docs/adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
    makes the engine mint a certificate and serve TLS when the operator configures none, so a stock
    engine no longer answers ``http`` at all: with the escape on, the client constructs and then the
    first request dies at the TLS layer with an opaque ``ReadError``. The one engine that genuinely
    speaks plaintext is an operator-declared ``tls_terminated_upstream`` engine with no operator
    certificate, which ADR 0172 excludes on purpose. Since BACKLOG #4636 ``serve`` accepts that
    engine only bound to loopback, so a non-loopback ``http`` URL reaches it in no shipped topology:
    the escape buys a working remote hop only to something ``serve`` does not start, such as a
    forwarder on the engine's machine or an engine started outside ``serve``. Deleting the parameter
    outright would still leave the two-box bench rig (``harness/load/shardcert.py``) with no posture
    at all, while the credential clamp removes the harm the refusal text names without removing the
    expression. Every caller that threads ``allow_insecure=True`` today polls tokenless, so the clamp
    costs them nothing.
    """
    try:
        parsed = httpx.URL(base_url)
        # httpx builds every request through ``host``, which IDNA-decodes: a malformed ``xn--``
        # label raises idna.IDNAError (a UnicodeError) there, so it is read here, at construction.
        _ = parsed.host
        url: httpx.URL | None = parsed
    except (httpx.InvalidURL, UnicodeError):  # a bad port, a control character, a lone surrogate
        url = None
    if url is None:  # raised outside the handler, so it chains no error quoting the URL
        raise ApiError("refusing a base URL that does not parse as a URL.")
    scheme = url.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        found = f"scheme {scheme!r}" if scheme else "no scheme"
        raise ApiError(
            f"refusing a base URL with {found}: this client permits only the "
            f"{' and '.join(sorted(_ALLOWED_URL_SCHEMES))} schemes."
        )
    # raw_host, not host: it is what the transport dials, undecoded.
    host = url.raw_host.decode("ascii").lower()
    if not host:
        raise ApiError(
            "refusing a base URL with no host: name the engine host, for example "
            "https://engine.example:8765 or http://127.0.0.1:8765."
        )
    if url.userinfo:
        raise ApiError(
            "refusing a base URL that carries a user name or password: this client authenticates "
            "with its session token, never with credentials in the URL."
        )
    if scheme == "https":
        return False
    if host in _LOOPBACK_HOSTS:
        return False
    if allow_insecure:
        _log.warning(
            "plaintext http to non-loopback host %r (allow_insecure): unauthenticated reads only -- "
            "this client refuses to send a credential over it, and a stock engine serves TLS and "
            "will not answer http at all",
            host,
        )
        return True
    raise ApiError(
        f"refusing to use plaintext http to non-loopback host {host!r}: the bearer token and PHI "
        "would cross the network in cleartext. Use an https URL -- the engine serves TLS on its "
        "shipped default (ADR 0172), so a stock engine will not answer http whatever this client "
        "permits. The allow_insecure escape carries no credential, and serve starts no engine that "
        "answers plaintext http off loopback: an engine declared tls_terminated_upstream with no "
        "certificate must bind loopback (BACKLOG #4636)."
    )


#: The TLS 1.2 suites this client offers, in preference order (BACKLOG #300).
#:
#: A COPY of ``messagefoundry.config.tls_policy.APPROVED_TLS12_SUITES``, and a copy on purpose: a
#: client must not import ``config/`` (CLAUDE.md section 4), so it cannot read the engine's tuple.
#: ``tests/test_tls_default_suites.py`` pins the two equal, order included, so they cannot drift.
#: The engine's API listener offers exactly these by default, so pinning them here refuses nothing a
#: stock engine speaks; it stops the client offering the six CBC-SHA2 suites the interpreter enables,
#: and since owner ruling R4 of 2026-09-26 (BACKLOG #2042) the three AES-128-GCM suites.
_APPROVED_TLS12_SUITES = (
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES256-GCM-SHA384",
)

#: The TLS 1.3 suites this client offers where the interpreter can say so (ruling R4). A COPY of
#: ``messagefoundry.config.tls_policy.APPROVED_TLS13_SUITES``, pinned to it by the same test file.
_APPROVED_TLS13_SUITES = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)


def _narrow_tls13(ctx: ssl.SSLContext) -> bool:
    """This client's copy of ``tls_policy.narrow_tls13_suites``, whose docstring states when it acts,
    why its no-op on CPython 3.14 is a recorded gap, and why it targets a ``truststore`` wrapper's
    inner ``_ctx``. This client's default branch builds exactly such a wrapper. A copy, because
    ``apiclient/`` may not import ``config/``. Returns whether it narrowed."""
    target = getattr(ctx, "_ctx", ctx)
    if not hasattr(target, "set_ciphersuites"):
        return False
    target.set_ciphersuites(":".join(_APPROVED_TLS13_SUITES))
    return True


def _build_verify_context(
    cacert: str | None,
    client_cert: str | None,
    client_key: str | None,
) -> ssl.SSLContext:
    """Build the TLS verification context the console uses to reach an ``https`` engine (CONSOLE-3).

    Trust model designed to keep a *remote* console low-burden:

    * **No ``cacert`` (default)** — verify the engine cert against the **operating-system trust store**
      (``truststore``). On a domain-joined PC an enterprise/AD-CS-issued cert is then trusted with no
      per-machine configuration, and public-CA certs still verify (the OS store ships the public roots).
      This replaces httpx's certifi-only default, which trusted neither an internal CA nor a self-signed
      cert and offered no override.
    * **``cacert`` set** — pin trust to exactly that PEM (a CA bundle *or* a self-signed engine cert).
      The escape hatch for a self-signed / non-domain deployment: the OS verifier won't treat a
      ``load_verify_locations`` cert as a trust anchor (verified on Windows), so we build a stdlib
      context whose only anchors are the supplied file.

    **The TLS 1.2 suites are pinned** to :data:`_APPROVED_TLS12_SUITES` on either branch (BACKLOG
    #300), so this client offers the AEAD suites the engine listener defaults to and nothing wider.
    The TLS 1.3 suites are pinned too, where the interpreter allows it (:func:`_narrow_tls13`).
    So are the SHA-224 signature schemes, through the engine's one copy of that narrowing
    (:func:`messagefoundry.tls_sigalgs.narrow_signature_algorithms`, BACKLOG #3414).

    An opt-in **client** certificate (mTLS, ASVS 12.3.5) is loaded onto whichever context is built — this
    is also what replaces httpx 0.28's deprecated ``cert=`` keyword. Plaintext ``http`` never reaches
    this context (the ``_assert_safe_transport`` gate runs first and httpx ignores TLS settings for http).
    """
    if cacert is not None:
        ctx: ssl.SSLContext = ssl.create_default_context(cafile=cacert)
    else:
        # Function-local, so only a client that trusts the OS store loads truststore. It was once an
        # extra, and a module-top import broke installs without it. It is now a base dependency in
        # pyproject.toml, so the local import no longer guards against it being absent.
        import truststore

        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Both branches, so the suite list does not depend on which trust model was picked. The
    # security level is written back in front of the names, as the engine's
    # narrow_to_approved_suites does, so it is stated rather than left to the OpenSSL build.
    ctx.set_ciphers(f"@SECLEVEL={ctx.security_level}:" + ":".join(_APPROVED_TLS12_SUITES))
    _narrow_tls13(ctx)
    try:
        narrow_signature_algorithms(ctx)
    except NarrowerRefused as exc:
        # The ApiError every caller handles, and not an OSError: the handlers around this call
        # would report one as bad TLS material, and the fault is the interpreter's OpenSSL build.
        raise ApiError(
            f"this Python/OpenSSL build refused the client's TLS signature scheme list: {exc}"
        ) from exc
    if client_cert is not None:
        # keyfile=None is valid: the private key may be bundled in the client cert PEM. This client
        # takes no key passphrase, so an encrypted key is refused before OpenSSL could prompt at a
        # terminal, and a weak wrap is refused as at every loader (BACKLOG #1352, #1171).
        load_checked_cert_chain(
            ctx,
            client_cert,
            client_key,
            None,
            cert_setting="tls_client_cert",
            key_setting="tls_client_key",
            unlock_setting=None,
        )
    return ctx


def _read_pin(cacert: str) -> bytes | None:
    """The pinned file's bytes now, or ``None`` when it cannot be read. Quiet, for a caller that
    will try again on its next request."""
    try:
        return Path(cacert).read_bytes()
    except OSError:
        return None


def _release_raising_frames(exc: BaseException, *, stop: BaseException | None) -> None:
    """Clear the local variables of the finished frames that raised ``exc`` and the errors it chains.

    A library can raise through ``err = SomeError(...); raise err``, which leaves the raising frame
    holding the error whose traceback holds that frame: a cycle only the cyclic collector frees.
    At least truststore does this when the OS trust store refuses a certificate on Windows and on
    macOS (on Linux OpenSSL refuses in C, and no such frame exists). Every frame in that traceback
    links by ``f_back`` to this client's callers, so the cycle also keeps whatever they hold -- a
    harness widget, say -- and the collector later destroys it on whichever thread triggers it
    (``tests/_qt_cycles.py`` has why that crashes). Clearing the locals breaks the cycle and keeps
    the tracebacks printable. It runs on every transport error, not only a certificate refusal, so
    those tracebacks lose their locals on purpose: which frames hold such a cycle is the library's
    business, not this client's. The walk follows ``__cause__`` and ``__context__`` and stops at
    ``stop``, the error the CALLER was already handling when the request began, so it does not
    clear the caller's own frames. It does not open exception groups."""
    seen: set[int] = set()
    pending: list[BaseException | None] = [exc]
    while pending:
        current = pending.pop()
        if current is None or current is stop or id(current) in seen:
            continue
        seen.add(id(current))
        if current.__traceback__ is not None:
            traceback.clear_frames(current.__traceback__)  # skips a frame still executing
        pending.extend((current.__cause__, current.__context__))


def _is_cert_verification_failure(exc: BaseException) -> bool:
    """True when ``exc`` is a CONNECT failure caused by failing to verify the peer's certificate.

    httpx raises its own ``ConnectError`` over httpcore's, over the stdlib
    ``SSLCertVerificationError`` (measured on httpx 0.28.1 / httpcore 1.0.9), so the chain is walked
    through both ``__cause__`` and ``__context__``. A refused connection, a timeout or a reset reads
    as False, and so does a chain that loops back on itself.

    Only a ``ConnectError`` qualifies. That is what makes the caller's retry safe: the connection
    never opened, so no byte of the request was written. Any later error is refused even if a
    verification failure is somewhere in its chain.
    """
    if not isinstance(exc, httpx.ConnectError):
        return False
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


class _TokenCell:
    """The bearer token, in a cell SHARED by a client and every :meth:`EngineClient.for_polling`
    clone it makes.

    A clone used to copy the token by value. That was sound only while a session's token never
    changed after sign-in, which stopped being true with session rotation on re-authentication
    (ASVS 7.2.4): a poll client cloned BEFORE a re-auth or an MFA verify would hold the retired
    token and every background read on it would start failing, while the main-thread client
    carried on fine. Sharing the cell means one rotation reaches every clone.

    This does not widen who may WRITE the token: the clones still have no step-up/MFA handlers and
    never call an entry point that sets one. The primary remains the only writer.

    ``issued_here`` records where ``value`` came from. It is True only when the engine handed the
    token to THIS client, by a sign-in or a rotation, and False for a token adopted from outside
    (:meth:`EngineClient.set_token`). :meth:`EngineClient.login` names the token it replaces to the
    engine as superseded only when it is True, because a token from outside may be in use by
    another process.
    """

    __slots__ = ("issued_here", "value")

    def __init__(self, value: str | None = None) -> None:
        self.value = value
        self.issued_here = False


class EngineClient:
    """Blocking client for the MessageFoundry localhost API.

    Use as a context manager (or call :meth:`close`) to release the connection pool.

    **The default ``base_url`` is https, because the engine serves TLS by default** (ADR 0172). A
    stock engine presents a self-signed pair it minted beside its store database, and no trust store
    holds that certificate. So a client for a stock engine also passes ``cacert=`` naming that file
    (``api-generated-cert.pem``; ``messagefoundry cert inventory --service-config <toml>`` prints
    its path). Without it the first request fails certificate verification. That failure is
    deliberate: this client never turns verification off.

    The engine renews that certificate early, at startup, into the same file. A pinned client
    follows the renewal on the first request that fails verification against it, without being
    rebuilt; see :meth:`_follow_renewed_pin`.
    """

    def __init__(
        self,
        base_url: str = "https://127.0.0.1:8765",
        *,
        timeout: float = 5.0,
        allow_insecure: bool = False,
        cacert: str | None = None,
        tls_client_cert: str | None = None,
        tls_client_key: str | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._allow_insecure = allow_insecure
        # Retained so for_polling() can build its background client with the SAME TLS posture (a CA
        # pin / client cert that the main client trusted must not silently drop on the poll client).
        self._cacert = cacert
        self._tls_client_cert = tls_client_cert
        self._tls_client_key = tls_client_key
        #: True only on a permitted-but-cleartext non-loopback hop (`allow_insecure`). Gates every
        #: credential this client could emit -- see _refuse_credential_on_cleartext.
        self._cleartext_hop = _assert_safe_transport(self.base_url, allow_insecure=allow_insecure)
        # How the engine's server cert is trusted (OS store by default; `cacert` to pin a self-signed /
        # internal-CA PEM) plus an optional client cert for mutual TLS (ASVS 12.3.5) when the engine
        # requires one (api.tls_client_ca_file → CERT_REQUIRED). See _build_verify_context.
        # Built ONLY for an https engine: httpx ignores `verify` for http (the gate above already ran),
        # and building the default context imports `truststore` (a base dependency), so an http client
        # such as the load harness never loads it just to construct a client.
        verify: ssl.SSLContext | bool = True
        #: The pinned file's bytes the current transport was built from, or None when unknown (the
        #: file changed during the build). Only a pinned https client records them; see
        #: _follow_renewed_pin.
        self._pin_pem: bytes | None = None
        #: The last changed pin bytes that would not load, so a file that stays broken logs once.
        self._pin_refused: bytes | None = None
        #: The TLS material a rebuild reloads, as ABSOLUTE paths fixed now: (pin, client cert, client
        #: key). A relative path re-read later would resolve against whatever the working directory
        #: is then, and could pin a different file. None when there is no pin to follow.
        self._pin_paths: tuple[str, str | None, str | None] | None = None
        #: Serialises a rebuild between threads sharing a poll client. Held across the file reads
        #: and the context build, so only a rebuild waits on it.
        self._rebuild_lock = threading.Lock()
        #: Guards the swap of `_http`, the retired list, the in-use counts and `_closed`. Held only
        #: for those, so a close() never waits behind a slow read of the pin file.
        self._state_lock = threading.Lock()
        self._closed = False
        #: Transports replaced by a renewal that a request still holds. Another thread may be
        #: mid-request on one, and closing it under that thread raises a bare RuntimeError, so each
        #: stays open until its last request lets go (BACKLOG #2091); see _release_transport.
        self._retired_http: list[httpx.Client] = []
        #: How many requests hold each transport right now, from the read of `_http` to the end of
        #: the buffered reply. A transport absent here is held by none.
        self._in_use: dict[httpx.Client, int] = {}
        if httpx.URL(self.base_url).scheme == "https":
            before = _read_pin(cacert) if cacert is not None else None
            try:
                verify = _build_verify_context(cacert, tls_client_cert, tls_client_key)
            except (OSError, KeyWrapRefused) as exc:  # ssl.SSLError is an OSError
                # A missing or non-PEM path is operator input, so it surfaces as the ApiError every
                # caller already handles rather than as a traceback out of a GUI slot or a CLI run.
                raise ApiError(f"cannot load TLS material for {self.base_url}: {exc}") from exc
            if cacert is not None:
                self._pin_paths = (
                    str(Path(cacert).absolute()),
                    None if tls_client_cert is None else str(Path(tls_client_cert).absolute()),
                    None if tls_client_key is None else str(Path(tls_client_key).absolute()),
                )
                # Read on both sides of the build, so the recorded bytes are the ones the context
                # holds. A rewrite in between leaves them unknown, and the next verification
                # failure then follows whatever loadable file is there.
                if before is not None and _read_pin(cacert) == before:
                    self._pin_pem = before
        self._http = self._open_transport(verify)
        self._token_cell = _TokenCell()
        self._user: CurrentUser | None = None
        #: Invoked when the engine demands step-up re-verification (403 + X-Step-Up-Required); the GUI
        #: prompts, calls reauth(), and returns True iff re-verified — then the request is retried.
        self._step_up_handler: Callable[[], bool] | None = None
        #: The action a per-action step-up 403 named in ``X-Step-Up-Action`` (ADR 0077), stashed just
        #: before the handler runs. None for a plain session-window step-up (no header) — then
        #: :meth:`reauth` posts no ``purpose`` unless its caller passes one.
        self._pending_step_up_action: str | None = None
        #: Invoked when the engine demands a second factor (403 + X-MFA-Required, WP-14); the GUI
        #: prompts for a TOTP / recovery code, calls verify_mfa(), and returns True iff verified.
        self._mfa_handler: Callable[[], bool] | None = None

    @property
    def _token(self) -> str | None:
        """The bearer token, read through the shared cell (see :class:`_TokenCell`).

        Kept as an attribute-shaped property so every existing read and write is unchanged; only
        WHERE the value lives moved.

        Writing it marks the token as NOT issued to this client (see :class:`_TokenCell`), so a
        write that forgets provenance errs toward revoking nothing. A token the engine just issued
        goes through :meth:`_hold_issued` instead."""
        return self._token_cell.value

    @_token.setter
    def _token(self, token: str | None) -> None:
        self._token_cell.issued_here = False
        self._token_cell.value = token

    def _hold_issued(self, token: str) -> None:
        """Hold ``token`` as one the engine issued to this client, by a sign-in or a rotation."""
        self._token_cell.value = token
        self._token_cell.issued_here = True

    def __enter__(self) -> EngineClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        # Under the state lock, so a rebuild racing close() cannot retire or open a transport after
        # the list was taken; _follow_renewed_pin refuses to swap once _closed is set.
        with self._state_lock:
            self._closed = True
            transports = [*self._retired_http, self._http]
            self._retired_http = []
        for transport in transports:
            transport.close()

    def _open_transport(self, verify: ssl.SSLContext | bool) -> httpx.Client:
        # BACKLOG #2318: never through a proxy the environment names. httpx would otherwise read
        # HTTPS_PROXY, ALL_PROXY and the Windows system proxy, and run an https proxy's TLS leg on
        # httpcore's own context rather than `verify`, the same reason tray/probe.py sets it
        # (BACKLOG #300). `verify` is always passed explicitly, so this changes no trust anchor.
        return httpx.Client(
            base_url=self.base_url, timeout=self._timeout, verify=verify, trust_env=False
        )

    def _acquire_transport(self) -> httpx.Client:
        """Read `_http` for one request attempt, and count the attempt as holding it.

        The read and the count happen under one lock, so a renewal on another thread can never
        close a transport between a request reading it and counting itself in."""
        with self._state_lock:
            transport = self._http
            self._in_use[transport] = self._in_use.get(transport, 0) + 1
            return transport

    def _release_transport(self, transport: httpx.Client) -> None:
        """End one attempt's hold on ``transport``, and close it if it was replaced and is now idle.

        A replaced transport used to stay open until :meth:`close`, one per renewal, so a
        long-lived client leaked one per engine restart (BACKLOG #2091). The current transport is
        never closed here, and neither is one :meth:`close` already took."""
        with self._state_lock:
            held = self._in_use[transport] - 1
            if held:
                self._in_use[transport] = held
                return
            del self._in_use[transport]
            if transport not in self._retired_http:
                return
            self._retired_http.remove(transport)
        transport.close()

    def _follow_renewed_pin(self, failed: httpx.Client) -> bool:
        """After a certificate-verification failure on ``failed``, trust a renewed pinned file.

        True means the caller should retry the request once, on :attr:`_http`.

        The engine renews its self-signed API certificate early, at startup (BACKLOG #1276), and
        writes it to the file ``cacert`` names. A context reads that file once, when it is built,
        so without this a long-lived client (the harness monitor, a CLI session, every
        :meth:`for_polling` clone) fails each request against the restarted engine until it is
        rebuilt by hand.

        **The trigger is the verification failure itself, not a read of the file per request.**
        The tray reads its pin every tick because its probes fold every transport error into one
        DOWN reading and cannot tell a failed handshake from a refused connection. This client can:
        httpx carries the stdlib ``SSLCertVerificationError`` in the exception chain. So a request
        that verifies costs nothing extra, and the file is read only on the one event a renewal
        produces. A retry is safe for any method, because verification fails inside the handshake,
        before a byte of the request is written.

        **The pin is never dropped or widened.** Only changed bytes that LOAD replace the
        transport, and the new one pins the same file alone. A missing, unreadable, empty or
        half-written file keeps the current context and the caller gets the ordinary
        ``ApiError``; the next failing request looks again. Unchanged bytes mean the engine
        presented a certificate the pin does not hold, so nothing is rebuilt and the request
        fails as it always did. Nothing here reaches for the OS trust store or turns
        verification off.

        A thread that failed on a transport another thread has already replaced retries on the
        replacement without reloading.

        The replaced transport closes once no request holds it: here, when none does, or else when
        the last one lets go (:meth:`_release_transport`).
        """
        if self._pin_paths is None:
            return False
        pin, client_cert, client_key = self._pin_paths
        with self._rebuild_lock:
            with self._state_lock:
                if self._closed:
                    return False
                if self._http is not failed:
                    return True  # another thread already followed the renewal
            # Only a rebuild changes `_http`, and rebuilds are serialised, so it is still `failed`.
            current = _read_pin(pin)
            if current is None or current == self._pin_pem:
                return False
            try:
                context = _build_verify_context(pin, client_cert, client_key)
            except (OSError, KeyWrapRefused) as exc:  # SSLError is an OSError: empty, half-written
                # The reason names which file failed: the pin, or an mTLS client cert or key that
                # a rebuild reloads too.
                self._refuse_pin(current, f"the TLS material does not load ({exc})")
                return False
            except ApiError as exc:
                # The builder's one ApiError: this build refused the signature scheme list (BACKLOG
                # #3414). Kept like a refused file, so the caller gets the ordinary verification
                # error and the reason is logged once, not raised over it on every request.
                self._refuse_pin(
                    current, f"this Python/OpenSSL build cannot build a context for it ({exc})"
                )
                return False
            if _read_pin(pin) != current:
                # Rewritten during the load: which bytes the context holds is unknown.
                self._refuse_pin(current, "the file changed again while it loaded")
                return False
            with self._state_lock:
                if self._closed:
                    return False
                replaced = self._http
                self._http = self._open_transport(context)
                # A request that holds the replaced transport closes it when it lets go. The
                # caller retrying on the new one is usually such a request.
                idle = replaced not in self._in_use
                if not idle:
                    self._retired_http.append(replaced)
            if idle:
                replaced.close()
            self._pin_pem = current
            self._pin_refused = None
        _log.info("engine certificate %s has changed; now trusting the renewed certificate", pin)
        return True

    def _refuse_pin(self, current: bytes, why: str) -> None:
        """Keep the current pin, and say so once per distinct refused bytes."""
        if current != self._pin_refused:
            self._pin_refused = current
            pin = self._pin_paths[0] if self._pin_paths is not None else self._cacert
            _log.info("engine certificate %s changed but %s; keeping the current pin", pin, why)

    def for_polling(self) -> EngineClient:
        """A second client dedicated to **background (off-thread) reads** — the nav health poll, the
        Engine Status refresh, and the per-page auto-refresh.

        It shares this client's bearer token — by REFERENCE, through the cell described in
        :class:`_TokenCell` — but has its **own** ``httpx.Client`` connection pool and **no
        step-up/MFA handlers**, so background reader threads never contend on the main-thread
        client's pool or its mutable auth state. That separation is what makes the console
        concurrency-safe: once its step-up/MFA handlers are registered, the handler-bearing,
        token-mutating primary client stays **main-thread only** (it serves the modal step-up/MFA
        flows and user actions), while this read-only client is the only one shared across worker
        threads. The one exception is the harness sign-in dialog, which runs ``providers()`` and
        ``login()`` on a worker thread (BACKLOG #5946) before any handler is registered, while
        nothing else uses the client. Sharing *this* client is safe because it
        never WRITES the token, its 403→prompt retry branches are inert (no handlers), and
        ``httpx.Client`` is itself thread-safe for concurrent requests.

        **The token is shared, not snapshotted, and that is the point.** This method previously
        copied it and justified the copy with "a mid-session credential change relaunches the
        console, so the snapshot can't drift". Session rotation on re-authentication (ASVS 7.2.4)
        retired that premise: a re-auth, an MFA verify, or a passkey ceremony now re-keys the session
        WITHOUT relaunching anything, so a copy taken before one would be a dead token in every
        background reader. Reading through the cell means the rotation reaches them.

        A read racing a rotation can still see either the old or the new token — the cell is a shared
        reference, not a lock. That is a plain retry (one background read 401s and the next succeeds),
        not the permanent breakage a stale copy would cause.

        A read racing a SIGN-IN fails the same way. :meth:`login` has the engine end the token it
        replaces inside the sign-in request, so every request a clone sends on that token before
        the reply arrives raises :class:`ApiError` with status 401. Nothing here retries it; a read
        sent after the reply carries the new token.
        """
        # The absolute paths fixed at construction, when there are any: a relative path resolved
        # now could name a different file than this client pins, after a change of directory.
        cacert, client_cert, client_key = self._pin_paths or (
            self._cacert,
            self._tls_client_cert,
            self._tls_client_key,
        )
        poll = EngineClient(
            self.base_url,
            timeout=self._timeout,
            allow_insecure=self._allow_insecure,
            cacert=cacert,
            tls_client_cert=client_cert,
            tls_client_key=client_key,
        )
        poll._token_cell = self._token_cell  # shared by reference — see the docstring
        poll._user = self._user
        return poll

    # --- requests ------------------------------------------------------------

    def _refuse_credential_on_cleartext(self, what: str) -> None:
        """Refuse to put ``what`` on a permitted-but-cleartext non-loopback hop (BACKLOG #1179).

        The ``allow_insecure`` escape exists for an engine that genuinely serves plaintext http.
        It is **not** a licence to send the credential the refusal text says it is protecting: a
        bearer token, a password, or a second factor crossing that hop is exactly the harm ASVS
        12.3.3 and CONSOLE-3 name. Unauthenticated reads (``/health``, ``/stats``) stay allowed --
        that is what the bench pollers use it for, and they pass no token.

        Raised at the credential's ENTRY point rather than at the header build, so the failure names
        the call the operator made. ``_request`` re-checks because ``for_polling`` copies ``_token``
        directly, so the invariant must hold structurally and not by the entry points alone.
        """
        if not self._cleartext_hop:
            return
        host = httpx.URL(self.base_url).raw_host.decode("ascii")  # refused at construction if empty
        raise ApiError(
            f"refusing to send {what} over plaintext http to non-loopback host {host!r}: "
            "allow_insecure permits unauthenticated reads on a declared-plaintext engine, never a "
            "credential. Use an https URL."
        )

    def _get(self, path: str, **params: object) -> httpx.Response:
        return self._request("GET", path, params={k: v for k, v in params.items() if v is not None})

    def _request(
        self,
        method: str,
        path: str,
        *,
        _allow_step_up: bool = True,
        _allow_mfa: bool = True,
        _follow_pin: bool = True,
        _bearer: str | None = None,
        **kw: object,
    ) -> httpx.Response:
        # ``_bearer`` sends a token OTHER than the held one, for the one call that must: ending the
        # session a set_token replaced (:meth:`_end_replaced_session`). It rides through
        # here rather than a side request so it keeps every bound below, the cleartext refusal, and
        # the renewed-certificate follow. It disarms the MFA and step-up retries: their handlers elevate
        # the HELD session, not the one sent here. The certificate retry stays armed and carries
        # ``_bearer`` through, so a revoke after a renewal still ends the REPLACED token rather than
        # falling back to the held one.
        if _bearer is not None:
            _allow_step_up = _allow_mfa = False
        bearer = self._token if _bearer is None else _bearer
        if bearer is not None:
            self._refuse_credential_on_cleartext("a bearer token")
        headers = {"Authorization": f"{_BEARER_PREFIX}{bearer}"} if bearer else None
        # One read of the transport for this attempt, counted as held until the reply is buffered.
        # A renewal on another thread may replace `_http`: _follow_renewed_pin needs to know which
        # transport THIS attempt failed on, and the replaced one must stay open until this attempt
        # lets go of it (BACKLOG #2091). The certificate retry runs after the release, as its own
        # attempt with its own hold, so the replaced transport can close while the retry runs.
        # The caller's own in-flight error, if any: the frame release below stops there. Read
        # before the transport hold, so nothing runs between the hold and its `finally`.
        outer = sys.exception()
        transport = self._acquire_transport()
        try:
            # ASVS 4.2.5: bound the request line and the bearer this client emits. The limits are
            # DUPLICATED from transports/rest.py rather than imported: ADR 0088 makes this package
            # engine-free (a GUI/harness process must not pull transports/ in), so the import that
            # would share them is exactly the coupling this package exists to avoid. Kept in step by
            # ``test_apiclient_length_bounds_match_the_transport_constants``.
            #
            # The request is BUILT first so the bound measures the URL httpx will actually put on
            # the wire — base_url joined to the path AND the ``params=`` query appended (BACKLOG
            # #1047). Measuring ``base_url + path`` missed the query entirely, so every ``_get``
            # filter (a search needle, a control id) was unmeasured; ``build_request`` is httpx's
            # own resolution step, so this asks the same question the transport will answer.
            # ``send`` then dispatches the already-built request, which is exactly what
            # ``request()`` does internally — the auth and follow-redirects client defaults are
            # unchanged.
            request = transport.build_request(method, path, headers=headers, **kw)  # type: ignore[arg-type]
            # BACKLOG #1577: ask for the body as written. `_buffer_bounded` refuses any other coding
            # unread, so a server that compresses anyway gets a refusal rather than an inflate.
            request.headers["Accept-Encoding"] = _ACCEPT_IDENTITY
            resolved_url = str(request.url)
            if len(resolved_url) > MAX_REQUEST_URL_LEN:
                raise ApiError(
                    f"request URL is {len(resolved_url)} chars, over the {MAX_REQUEST_URL_LEN}-char limit"
                )
            if headers is not None and len(headers["Authorization"]) > MAX_REQUEST_HEADER_VALUE_LEN:
                # Never echo the value: it is a live session bearer.
                raise ApiError(
                    f"the session Authorization header is {len(headers['Authorization'])} chars, over "
                    f"the {MAX_REQUEST_HEADER_VALUE_LEN}-char limit"
                )
            # ASVS 15.2.2 (BACKLOG #1577): `stream=True` plus `_buffer_bounded` is what stops the
            # reply body being read to EOF. The bounded read happens HERE, immediately, so the three
            # exits below -- the MFA retry, the step-up retry, and the >= 400 raise through
            # `_error_detail` (which reads the body itself) -- all act on an already-buffered,
            # already-closed response. Collapsing them to one release point is deliberate: a
            # per-exit close is three chances to leak a pooled connection, and the symptom of
            # leaking one is the console's background poll hanging on an exhausted pool, not a test
            # failure.
            #
            # Both calls sit under ONE `except httpx.HTTPError`, because streaming moves where a
            # transport failure lands: a socket that dies mid-body now fails inside
            # `_buffer_bounded` rather than at `send`, and both have to read as "could not reach
            # engine" rather than escaping as a raw httpx error out of a Qt slot. The over-the-bound
            # refusal is an `ApiError` and so passes through this handler untouched;
            # `_buffer_bounded` releases the connection on its own `finally` either way.
            #
            # A certificate-verification failure against a pinned engine gets ONE retry when the
            # pinned file has been renewed (BACKLOG #1276); see _follow_renewed_pin for why that is
            # the trigger and why the retry cannot deliver a request twice.
            response: httpx.Response | None = None
            try:
                response = _buffer_bounded(
                    transport.send(request, stream=True), limit=MAX_RESPONSE_BYTES
                )
            except httpx.HTTPError as exc:
                _release_raising_frames(exc, stop=outer)
                if not (
                    _follow_pin
                    and _is_cert_verification_failure(exc)
                    and self._follow_renewed_pin(transport)
                ):
                    raise ApiError(f"could not reach engine at {self.base_url}: {exc}") from exc
        finally:
            self._release_transport(transport)
        if response is None:  # the pinned certificate was renewed: retry once, on the new transport
            return self._request(
                method,
                path,
                _allow_step_up=_allow_step_up,
                _allow_mfa=_allow_mfa,
                _follow_pin=False,
                _bearer=_bearer,
                **kw,
            )
        # Second factor (WP-14, ASVS 6.3.3): the engine refuses a sensitive op with 403 +
        # X-MFA-Required when this session hasn't satisfied MFA. Prompt for a code (the handler calls
        # verify_mfa()) and retry once — transparently, like step-up. Checked first because the engine
        # gates MFA before step-up.
        #
        # BACKLOG #1577: a 403 in a content coding never reaches this branch or the step-up ones
        # below. `_buffer_bounded` refused it as an ApiError with status 403, before any prompt, so
        # the caller sees a refusal it can report rather than a prompt for a reply it never read.
        # That does not cover a plain 403 whose prompt then succeeds while the reply to its
        # verify_mfa() or reauth() comes back encoded: that reply is refused too, its rotated token is
        # never adopted, and since the engine has already rotated the session, the client is left
        # holding a dead token and must sign in again.
        if (
            _allow_mfa
            and response.status_code == 403
            and response.headers.get("X-MFA-Required")
            and self._mfa_handler is not None
            and self._mfa_handler()
        ):
            # A new attempt after a prompt, so it may follow a renewal again.
            return self._request(
                method,
                path,
                _allow_step_up=_allow_step_up,
                _allow_mfa=False,
                _follow_pin=True,
                # Always None here, since a ``_bearer`` call disarms this retry. Keep it: strict
                # mypy refuses to let ``**kw: object`` fill the typed ``_bearer`` parameter.
                _bearer=_bearer,
                **kw,
            )
        # BACKLOG #2158: an ``oidc`` session steps up at the IdP, in a browser. POST /me/reauth
        # refuses it, so the password prompt below would only earn a second 403. Vault BACKLOG
        # #3145 item 6 asked to run the registered handler first; declined, because that handler
        # can only re-prove a password, which is the second 403.
        if (
            response.status_code == 403
            and response.headers.get(STEP_UP_VIA_HEADER) == STEP_UP_VIA_IDP
        ):
            raise IdpStepUpRequired(_error_detail(response), status=response.status_code)
        # Step-up re-verification (ASVS 7.5.3): the engine refuses a sensitive op with 403 +
        # X-Step-Up-Required when this session hasn't re-proved its credential recently. Prompt the
        # user (the handler re-authenticates via reauth()) and retry once, so the action goes through
        # transparently instead of surfacing a raw 403.
        # ADR 0077: a per-action step-up names the action in X-Step-Up-Action; a plain
        # session-window step-up omits it. An empty header names no action, since as a purpose it
        # would win over none and be refused.
        step_up_action = (
            response.headers.get("X-Step-Up-Action") or None
            if response.status_code == 403
            else None
        )
        if (
            _allow_step_up
            and response.status_code == 403
            and response.headers.get("X-Step-Up-Required")
            and self._step_up_handler is not None
        ):
            # Stash the action BEFORE the handler runs. None (a session-window step-up) → reauth()
            # posts no purpose unless its caller passes one.
            self._pending_step_up_action = step_up_action
            proved = False
            try:
                proved = self._step_up_handler()
            finally:
                if not proved:
                    # Declined: drop the stash, or a later reauth() made for another reason would
                    # post this action as its purpose and mint a grant nobody proved for.
                    self._pending_step_up_action = None
            if proved:
                return self._request(
                    method,
                    path,
                    _allow_step_up=False,
                    _allow_mfa=_allow_mfa,
                    _follow_pin=True,
                    _bearer=_bearer,  # always None here; kept for mypy, as in the MFA retry above
                    **kw,
                )
        if response.status_code == 403 and response.headers.get("X-Step-Up-Required"):
            raise StepUpRequired(
                _error_detail(response), status=response.status_code, action=step_up_action
            )
        if response.status_code >= 400:
            raise ApiError(_error_detail(response), status=response.status_code)
        return response

    def _sign_in_timeout(self) -> httpx.Timeout:
        """This client's timeout with only the READ phase raised to at least
        :data:`SIGN_IN_TIMEOUT_SECONDS` (vault BACKLOG #2950). The engine's per-account queue is
        waited out after the request is sent, so connect, write and pool keep the client's own
        bound. That bound covers only an engine that cannot be reached: a refused or unrouted
        connect is reported as fast as before. An engine that accepts the connection and then goes
        silent holds the caller for the whole read, a caller on a GUI thread included. A client
        built with a longer timeout keeps it for the read as well, since a shorter read would make
        the lost reply more likely for exactly the caller that asked to wait (vault BACKLOG #3751
        item 4)."""
        return httpx.Timeout(self._timeout, read=max(self._timeout, SIGN_IN_TIMEOUT_SECONDS))

    def _adopt_rotated(self, response: httpx.Response) -> None:
        """Adopt the re-keyed session token an elevation route hands back (ASVS 7.2.4).

        The engine rotates the session on every successful elevation, so the token this client
        authenticated the call with is already dead when the response arrives. Not adopting the new
        one signs the client out at the exact moment it succeeded -- and the retry that follows a
        step-up would then fail on a token the ceremony itself retired.

        Writing through the shared cell (see :class:`_TokenCell`) is what carries the rotation to the
        background poll clients too.

        A rotated token counts as issued to this client even when the one it replaced came from
        :meth:`set_token`: the rotation already ended that one for every holder, so only this client
        holds the new one.

        A 2xx reply that does not decode to an object whose ``token`` this client can send raises
        the value-free :class:`ApiError` of :func:`_decode`, with ``status`` None, and the current
        token is left in place rather than cleared (BACKLOG #5344). A sendable token is non-empty,
        RFC 6750 token68 characters only, and short enough that ``Bearer <token>`` fits
        :data:`MAX_REQUEST_HEADER_VALUE_LEN`; :class:`_RotatedToken` holds these limits.
        Returning normally would report the elevation as a success. What happened to the session
        is not known: the engine may have rotated it, so the held token may already be dead, or an
        intermediary may have answered without reaching the engine, so it may still be live.
        """
        self._hold_issued(_decode(response, _RotatedToken).token)

    def _elevating_request(
        self, action: str, remedy: str, method: str, path: str, **kw: object
    ) -> httpx.Response:
        """:meth:`_request` for a call whose success the engine commits before it replies: a
        sign-in, an elevation that rotates the session, or an MFA confirmation (BACKLOG #1577).

        A success reply in a content coding is refused unread, as every coded reply is; the body
        is never read. Here that refusal would hide that ``action`` may already have completed on
        the engine, and that this client then holds a dead token or lost what the reply carried.
        So it is raised again saying so, with ``remedy``, still as :class:`EncodedReplyRefused`
        with ``may_have_applied`` True. Any other refusal passes through unchanged."""
        refused: EncodedReplyRefused | None = None
        try:
            return self._request(method, path, **kw)  # type: ignore[arg-type]
        except EncodedReplyRefused as exc:
            if not exc.may_have_applied:
                raise
            refused = exc
        status = refused.status
        del refused
        raise EncodedReplyRefused(
            f"the engine may have completed the {action}, but its reply was in a Content-Encoding "
            f"other than identity, which this client refuses unread: {remedy}",
            status=status if status is not None else 200,
            may_have_applied=True,
        )

    def set_step_up_handler(self, handler: Callable[[], bool] | None) -> None:
        """Register the callback invoked when the engine demands step-up re-verification (403 +
        ``X-Step-Up-Required``). It must prompt the user, call :meth:`reauth`, and return ``True`` iff
        re-verified — the original request is then retried once. It is not called for a refusal that
        carries ``X-Step-Up-Via: idp``, which raises :class:`IdpStepUpRequired` instead. Runs on the calling thread (the
        console's sensitive actions run on the Qt main thread, so a modal dialog is safe)."""
        self._step_up_handler = handler

    def reauth(self, password: str, *, purpose: str | None = None) -> None:
        """Step-up re-verification (ASVS 7.5.3): re-prove the current credential to refresh this
        session's step-up window. Raises :class:`ApiError` (status 403) on a wrong password. Does not
        itself trigger the step-up handler (``/me/reauth`` is not a step-up-gated route).

        A ``purpose`` that is not None is posted as the purpose, whatever is stashed. With
        ``purpose`` None, whatever action is stashed rides along instead, so the engine mints a
        grant BOUND to it; with neither, it posts ``{"password": …}`` alone, as for a
        session-window step-up. The stash is one slot: the per-action refusal
        (``X-Step-Up-Action``, ADR 0077) that called the step-up handler fills it, but a second
        refusal on this client while that handler runs overwrites it, and that refusal's own
        decline or reauth then empties it. Once past the cleartext refusal, every call empties the
        stash before it posts, so it binds one reauth at most, and a re-proof the engine refuses
        uses it up too.

        At least two callers pass ``purpose``: one that proves BEFORE the call it is about to
        make, so the refusal and the retry never happen (vault BACKLOG #2625: a timed reload must
        not carry a step-up inside its timer), and one answering a refusal this client did not
        stash, such as a worker read through a handler-less polling client, which passes the
        refused call's :attr:`StepUpRequired.action` and then repeats that call itself (BACKLOG
        #5945). For a session-window refusal that action is None, so such a call falls back to
        whatever this client has stashed, and posts no purpose only when nothing is.

        Raises :class:`ApiError` with ``status`` None when the 2xx reply carries no usable token
        (BACKLOG #5344). The engine may have rotated the session anyway, so the held token may
        already be dead; see :meth:`_adopt_rotated`."""
        self._refuse_credential_on_cleartext("a password")
        action = purpose if purpose is not None else self._pending_step_up_action
        self._pending_step_up_action = None  # single-use: one reauth per named action
        body: dict[str, str] = {"password": password}
        if action is not None:
            body["purpose"] = action
        # Vault BACKLOG #2950: it rotates the token and queues behind the account's re-proof lock,
        # so it gets the sign-in's timeout (see SIGN_IN_TIMEOUT_SECONDS).
        self._adopt_rotated(
            self._elevating_request(
                "re-verification",
                _SIGNED_OUT_REMEDY,
                "POST",
                "/me/reauth",
                json=body,
                _allow_step_up=False,
                timeout=self._sign_in_timeout(),
            )
        )

    def set_mfa_handler(self, handler: Callable[[], bool] | None) -> None:
        """Register the callback invoked when the engine demands a second factor (403 +
        ``X-MFA-Required``, WP-14). It must prompt for a TOTP / recovery code, call :meth:`verify_mfa`,
        and return ``True`` iff verified — the original request is then retried once."""
        self._mfa_handler = handler

    # --- MFA (WP-14, ASVS 6.3.3) ---------------------------------------------

    def mfa_status(self) -> MfaStatusResponse:
        """The signed-in user's MFA posture (enabled, enrolled-at, recovery codes left, required)."""
        return _decode(self._get("/me/mfa"), MfaStatusResponse)

    def enroll_mfa(self) -> MfaEnrollResponse:
        """Begin TOTP enrollment: stage a secret and return it + the ``otpauth://`` URI. Step-up gated,
        so the step-up handler may prompt for the password before this returns."""
        return _decode(self._request("POST", "/me/mfa/enroll"), MfaEnrollResponse)

    def confirm_mfa(self, code: str, *, enrolment_code: str | None = None) -> MfaConfirmed:
        """Confirm enrollment with a live TOTP code; activates MFA and returns the one-time recovery
        codes (shown **once**), with the count of other sessions the caller may now want to end.
        Raises :class:`ApiError` (400) on a wrong code, and (403, with no ``X-Step-Up-Required``
        header) when the directory could not confirm a directory account
        (BACKLOG #3061) or that account is under a second-step lock (BACKLOG #3810 finding 4); the
        code was then never checked, and the ``detail`` says which.

        Confirming an enrolment elevates the session, so it also re-keys it (ASVS 7.2.4) and the new
        token is adopted here — the caller gets the codes and the count, never the token.

        The token and the codes are read independently (BACKLOG #5344). A token is adopted first
        through :meth:`_adopt_rotated`, whatever the rest of the reply holds, since the engine has
        already rotated the session. A reply whose codes do not decode then raises
        :class:`ApiError`; an ``other_sessions`` count this client cannot read is None, "unknown",
        rather than a reason to drop the codes. A reply whose codes decode but whose token is
        missing, null or not sendable does NOT raise: the codes are returned with
        ``token_adopted`` False, the held token is left in place and may be dead, and a value-free
        warning is logged. Raising there would lose codes the engine has already committed and
        will not show again; see :class:`MfaConfirmed`.

        ``enrolment_code`` is the single-use issued enrolment code (ADR 0207), which a
        directory account's first factor needs on a session its identity provider did not stamp.
        It is sent only when given.

        Refused before anything is sent on a cleartext non-loopback hop, like :meth:`verify_mfa`:
        the body carries a second factor, and any ``enrolment_code``, whether or not a token is
        held."""
        self._refuse_credential_on_cleartext("a second factor")
        body: dict[str, str] = {"code": code}
        if enrolment_code is not None:
            body["enrolment_code"] = enrolment_code
        # Vault BACKLOG #2950: the rotation queues behind the account's re-proof lock, and a lost
        # reply here also loses the one-time recovery codes, so it gets the sign-in's timeout.
        response = self._elevating_request(
            "MFA enrolment",
            "the one-time recovery codes were NOT received; regenerate the recovery codes, and "
            "sign in again, since this client did not receive the new session token either",
            "POST",
            "/me/mfa/confirm",
            json=body,
            timeout=self._sign_in_timeout(),
        )
        # The token and the codes are read independently. The engine has rotated the session and
        # committed the codes before it replies, so neither half's failure may take the other down.
        try:
            self._adopt_rotated(response)
            adopted = True
        except ApiError:  # nothing is raised from here, so nothing chains a value
            adopted = False
        confirmed = _decode(response, _MfaConfirmCodes)
        if not adopted:  # logged only once the codes have decoded, so it never contradicts a raise
            _log.warning(
                "MFA enrolment confirmed, but the reply carries no session token this client can "
                "send; the token is not adopted."
            )
        return MfaConfirmed(
            recovery_codes=tuple(confirmed.recovery_codes),
            other_sessions=confirmed.other_sessions,
            token_adopted=adopted,
        )

    def verify_mfa(self, code: str) -> None:
        """Satisfy the current session's second factor with a TOTP or single-use recovery code. Raises
        :class:`ApiError` (401) on a wrong code, and (403) on a directory account the directory could
        not confirm, whose code was not checked (BACKLOG #2023). Raises :class:`IdpStepUpRequired`
        for an ``oidc`` session that already met its factor, whose code was not checked either
        (BACKLOG #2142). Does not itself trigger the MFA handler.

        Raises :class:`ApiError` with ``status`` None when the 2xx reply carries no usable token
        (BACKLOG #5344). The engine may have rotated the session anyway, so the held token may
        already be dead; see :meth:`_adopt_rotated`."""
        self._refuse_credential_on_cleartext("a second factor")
        # Vault BACKLOG #2950: it rotates the token and queues behind the account's credential
        # lock, so it gets the sign-in's timeout (see SIGN_IN_TIMEOUT_SECONDS).
        self._adopt_rotated(
            self._elevating_request(
                "second-factor verification",
                _SIGNED_OUT_REMEDY,
                "POST",
                "/auth/mfa-verify",
                json={"code": code},
                _allow_mfa=False,
                timeout=self._sign_in_timeout(),
            )
        )

    def disable_mfa(self) -> MfaDisableResponse:
        """Turn off the signed-in user's TOTP MFA (step-up gated). ``other_sessions`` on the reply
        is how many sessions :meth:`revoke_other_sessions` would end, 0 when TOTP was never on and
        None when the engine could not count them (BACKLOG #1147, #3393)."""
        return _decode(self._request("DELETE", "/me/mfa"), MfaDisableResponse)

    def reset_user_mfa(self, user_id: str) -> MfaResetResponse:
        """Admin: clear a user's MFA enrollment and revoke their sessions (step-up gated). On a local
        account the engine also issues a generated credential, returned ONCE in ``temp_password``
        (ADR 0197 Amendment A); convey it out-of-band, since the old password no longer works."""
        return _decode(self._request("POST", f"/users/{_seg(user_id)}/reset-mfa"), MfaResetResponse)

    # --- endpoints -----------------------------------------------------------

    def health(self) -> Health:
        return _decode(self._get("/health"), Health)

    def list_channels(self) -> list[ChannelInfo]:
        """Inbound connections (id = connection name) — used by the Log Search filter."""
        return _decode_list(self._get("/channels"), ChannelInfo)

    def connections(self, *, reveal: str | None = None) -> list[ConnectionRow]:
        """The per-endpoint connections dashboard. It needs only ``monitoring:read``, but it is not
        PHI-free: each ``error`` is null without ``messages:view_summary`` and a fixed mask with it,
        and ``reveal`` names ONE connection whose error comes back whole, an audited PHI read
        (BACKLOG #2443)."""
        return _decode_list(self._get("/connections", reveal=reveal), ConnectionRow)

    # --- code-first connection operations ------------------------------------

    def start_connection(self, name: str) -> None:
        self._request("POST", f"/connections/{_seg(name)}/start")

    def stop_connection(self, name: str) -> None:
        self._request("POST", f"/connections/{_seg(name)}/stop")

    def restart_connection(self, name: str) -> None:
        self._request("POST", f"/connections/{_seg(name)}/restart")

    def purge_connection(
        self, name: str, scope: str = "all"
    ) -> PurgeResult | PendingApprovalResponse:
        """Soft-cancel queued deliveries to an outbound connection.

        Returns a :class:`PurgeResult` when the purge ran, or a :class:`PendingApprovalResponse`
        when dual-control held it for a second approver (ASVS 2.3.5). Narrow with
        ``isinstance(result, PendingApprovalResponse)``. The two models share no field, so mypy
        refuses ``result.cancelled`` until the hold is handled."""
        return _decode_approvable(
            self._request("POST", f"/connections/{_seg(name)}/purge", params={"scope": scope}),
            PurgeResult,
        )

    def reset_stats(
        self,
        *,
        all_connections: bool = False,
        targets: Sequence[tuple[str, str, str | None]] = (),
    ) -> StatsResetResult:
        """Reset the connections-dashboard counters for ``targets`` (each ``(role, channel_id,
        destination)``), or for every connection when ``all_connections`` is set."""
        body = {
            "all": all_connections,
            "targets": [
                {"role": role, "channel_id": channel_id, "destination": destination}
                for (role, channel_id, destination) in targets
            ],
        }
        return _decode(self._request("POST", "/statistics/reset", json=body), StatsResetResult)

    def list_messages(
        self,
        *,
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> MessageList:
        """List messages (newest first). PHI-summary access auditing is **server-enforced** and needs
        no opt-in here: the engine audits every response that returns non-redacted summaries."""
        response = self._get(
            "/messages",
            channel_id=channel_id,
            status=status,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            offset=offset,
        )
        return _decode(response, MessageList)

    def search_messages(
        self,
        *,
        content: str | None = None,
        field_path: str | None = None,
        field_value: str | None = None,
        target: str = "both",
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        scan_limit: int | None = None,
    ) -> MessageSearchResults:
        """Content search (ADR 0046 #51): match by an HL7 field path or a raw/summary substring. The
        engine scans-and-decrypts off the event loop, bounded by ``scan_limit`` + ``limit`` (the result
        reports ``truncated`` when the scan ceiling was hit). Requires a stepped-up session server-side.

        Sent as a POST with the criteria in the BODY (BACKLOG #1184, ASVS 14.2.1). ``content`` and
        ``field_value`` are whatever an operator typed to find a patient, so they are PHI-shaped, and a
        query string is copied verbatim into the engine's access log and any proxy log on the way —
        neither of which the log redactor can reach. The engine's GET no longer accepts them at all.
        Nothing is created here; POST is the carrier, not the semantics."""
        return _decode(
            self._request(
                "POST",
                "/messages/search",
                json={
                    "content": content,
                    "field_path": field_path,
                    "field_value": field_value,
                    "target": target,
                    "channel_id": channel_id,
                    "status": status,
                    "message_type": message_type,
                    "control_id": control_id,
                    "limit": limit,
                    "scan_limit": scan_limit,
                },
            ),
            MessageSearchResults,
        )

    def get_message(
        self, message_id: str, *, reveal_summary: bool = False, reveal_errors: bool = False
    ) -> MessageDetail:
        """Open one message: metadata, deliveries and events, and NOT its body (BACKLOG #2345). The
        body is :meth:`get_message_body`, a separate audited act.

        ``summary`` and ``metadata`` come back display-masked, as on the list, unless
        ``reveal_summary`` is set. Set it only on an operator act aimed at the summary (BACKLOG
        #2346, ASVS 14.2.6); the engine records the choice in the ``message_view`` audit row.
        ``reveal_errors`` does the same for the error text: ``error``, each delivery's
        ``last_error`` and each event's ``detail`` come back as a fixed mask unless it is set
        (BACKLOG #2436)."""
        # None drops a parameter, so a plain open sends the same URL it always did.
        return _decode(
            self._get(
                f"/messages/{_seg(message_id)}",
                reveal_summary="true" if reveal_summary else None,
                reveal_errors="true" if reveal_errors else None,
            ),
            MessageDetail,
        )

    def get_message_body(
        self, message_id: str, *, surface: BodySurface = "apiclient"
    ) -> MessageBody:
        """Fetch one message's raw body. The engine writes a ``message_body_view`` audit row naming
        ``surface``, which says which client asked. Pass the caller's own surface (the harness
        passes ``harness``); the default names this library."""
        return _decode(self._get(f"/messages/{_seg(message_id)}/raw", surface=surface), MessageBody)

    def replay(self, message_id: str) -> ReplayResult:
        return _decode(self._request("POST", f"/messages/{_seg(message_id)}/replay"), ReplayResult)

    # --- dead letters --------------------------------------------------------

    def list_dead_letters(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> DeadLetterList:
        """Dead-lettered deliveries (newest first), optionally scoped to an inbound/outbound.

        As with :meth:`list_messages`, PHI-summary access auditing is server-enforced, not opt-in."""
        response = self._get(
            "/dead-letters",
            channel_id=channel_id,
            destination_name=destination_name,
            limit=limit,
            offset=offset,
        )
        return _decode(response, DeadLetterList)

    def list_connection_events(
        self,
        *,
        connection: str | None = None,
        kind: str | None = None,
        limit: int = 200,
        offset: int = 0,
        before_id: int | None = None,
        reveal: int | None = None,
    ) -> ConnectionEventList:
        """The Corepoint-style connection/transport event log (#46), newest first. It needs only
        ``monitoring:read``, but it is not PHI-free: ``reason`` is scrubbed free text that
        ``docs/PHI.md`` section 2 gives a protection level. So ``reason`` is null without
        ``messages:view_summary`` and a fixed mask with it, and ``reveal`` names ONE event whose
        reason comes back whole, an audited PHI read (BACKLOG #2443). ``offset`` pages it against
        the result's ``total``; pass the result's ``before_id`` back with the next offset so the
        pages read one snapshot (BACKLOG #2438)."""
        response = self._get(
            "/events",
            connection=connection,
            kind=kind,
            limit=limit,
            offset=offset,
            before_id=before_id,
            reveal=reveal,
        )
        return _decode(response, ConnectionEventList)

    def replay_dead_letters(
        self, *, channel_id: str | None = None, destination_name: str | None = None
    ) -> DeadLetterReplayResult | PendingApprovalResponse:
        """Re-queue dead-lettered deliveries (``None`` scope = all; a channel-scoped user must
        name their channel — an unscoped replay-all is denied server-side).

        Returns a :class:`DeadLetterReplayResult` when the replay ran, or a
        :class:`PendingApprovalResponse` when dual-control held it for a second approver (ASVS
        2.3.5). Narrow with ``isinstance(result, PendingApprovalResponse)``. The two models share no
        field, so mypy refuses ``result.requeued`` until the hold is handled."""
        return _decode_approvable(
            self._request(
                "POST",
                "/dead-letters/replay",
                json={"channel_id": channel_id, "destination_name": destination_name},
            ),
            DeadLetterReplayResult,
        )

    # --- config --------------------------------------------------------------

    def reload_config(
        self, config_dir: str | None = None
    ) -> ReloadResult | PendingApprovalResponse:
        """Apply code-first config atomically (``None`` = the server's startup --config dir).

        Returns a :class:`ReloadResult` when the graph was swapped, or a
        :class:`PendingApprovalResponse` when dual-control held the reload for a second approver
        (ASVS 2.3.5). Narrow with ``isinstance(result, PendingApprovalResponse)``. The two models
        share no field, so mypy refuses ``result.inbound`` until the hold is handled. A held reload
        has changed nothing yet; the captured ``config_dir`` is replayed on release."""
        return _decode_approvable(
            self._request("POST", "/config/reload", json={"config_dir": config_dir}),
            ReloadResult,
        )

    # --- dual-control approvals (ASVS 2.3.5) ---------------------------------

    def list_approvals(self) -> ApprovalList:
        """The open approval queue: ``pending`` requests awaiting a second approver, then
        ``interrupted`` releases awaiting a resolve (BACKLOG #1562). Branch on each row's
        ``status``. Gated by ``approvals:approve``."""
        return _decode(self._get("/approvals"), ApprovalList)

    def resolve_interrupted_approval(
        self, approval_id: str, outcome: Literal["effects_applied", "effects_not_applied"]
    ) -> ApprovalResolveResult:
        """Record what an ``interrupted`` release did (BACKLOG #1562 part B). The engine never
        re-runs the operation, whichever ``outcome`` is sent.

        ``approvals:approve`` behind a fresh step-up, so the step-up/MFA handlers may prompt before
        this returns; call it on the primary client, not a :meth:`for_polling` clone. Refusals are an
        :class:`ApiError` carrying the engine's ``status``: ``403`` for the original requester, a
        missing permission or a stale step-up, ``404`` for an unknown id, ``409`` for a row that is
        not ``interrupted`` (including one another operator resolved first), and ``503`` when the
        audit log refused the record, in which case the row is left ``interrupted``."""
        return _decode(
            self._request(
                "POST", f"/approvals/{_seg(approval_id)}/resolve", json={"outcome": outcome}
            ),
            ApprovalResolveResult,
        )

    def stats(self) -> StatsResponse:
        return _decode(self._get("/stats"), StatsResponse)

    def alerts_rules(self) -> AlertsConfig:
        """Read-only view of the loaded ``[alerts]`` transports + rule set (ADR 0014, BACKLOG #22b).
        No secrets/recipients are returned. Gated by ``monitoring:read`` like :meth:`stats`."""
        return _decode(self._get("/alerts/rules"), AlertsConfig)

    def active_alerts(self, *, reveal: int | None = None) -> AlertInstanceList:
        """The open + acknowledged operator-alert instances (ADR 0044, #56), newest first. Gated by
        ``monitoring:diagnose``. Not PHI-free: each ``reason`` is null without
        ``messages:view_summary`` and a fixed mask with it, and ``reveal`` names ONE alert whose
        reason comes back whole, an audited PHI read (BACKLOG #2443)."""
        return _decode(self._get("/alerts/active", reveal=reveal), AlertInstanceList)

    def ack_alert(self, alert_id: int) -> AlertInstanceInfo:
        """Acknowledge an open alert instance (ADR 0044). Gated by ``monitoring:diagnose``."""
        return _decode(self._request("POST", f"/alerts/{_seg(alert_id)}/ack"), AlertInstanceInfo)

    def resolve_alert(self, alert_id: int) -> AlertInstanceInfo:
        """Resolve an open/acknowledged alert instance (ADR 0044). Gated by ``monitoring:diagnose``."""
        return _decode(
            self._request("POST", f"/alerts/{_seg(alert_id)}/resolve"), AlertInstanceInfo
        )

    def status(self) -> SystemStatus:
        return _decode(self._get("/status"), SystemStatus)

    def config_provenance(self) -> ConfigProvenance:
        """Provenance of the loaded config graph — running commit + on-disk DRIFT flag (ADR 0041 D1).
        Non-secret (a content hash + a commit sha); gated by ``monitoring:read`` like :meth:`status`."""
        return _decode(self._get("/config/provenance"), ConfigProvenance)

    def cluster_status(self) -> ClusterStatus:
        """This node's active-passive role / leadership (cheap in-memory read; MONITORING_READ)."""
        return _decode(self._get("/cluster/status"), ClusterStatus)

    def cluster_nodes(self) -> ClusterNodeList:
        """Cluster membership + the derived live leader + lease state (MONITORING_READ)."""
        return _decode(self._get("/cluster/nodes"), ClusterNodeList)

    def cluster_stepdown(self, *, force: bool = False) -> ClusterStepdownResult:
        """Planned failover (ADR 0056): the engine this client is connected to releases its leadership
        lease so a standby promotes. It steps down THAT node and no other, so resolve the leader with
        :meth:`cluster_nodes` and connect to it first. A self-fenced node no longer leads but still
        owns its lease row, and a stepdown there releases it: :meth:`cluster_status` reports that
        node's ``owns_lease_row`` as true (BACKLOG #1988).

        ``cluster:control`` behind step-up + MFA, so the step-up/MFA handlers may prompt before this
        returns. Call it on the primary client, never on a :meth:`for_polling` clone, which carries
        neither handler. Every refusal is an :class:`ApiError` whose ``status`` is the engine's, and
        the statuses call for different next steps, so branch on ``status``:

        * ``400`` — not clustered; there is no lease to release.
        * ``403`` — missing ``cluster:control``, or step-up / MFA not satisfied.
        * ``409`` — this node neither leads nor owns a lease row. After a ``503`` reading
          ``release-unconfirmed``, or on a self-fenced node whose lease a standby already took, it can
          instead be the failover having worked, so read :meth:`cluster_nodes` before acting on it.
        * ``412`` — no other promotable node has a fresh heartbeat, so nothing could take over and
          nothing changed. NOT a wrong-node answer: do not go looking for another leader. Start a
          promotable node, or pass ``force=True`` to drain this one anyway.
        * ``503`` — a store read or the leadership lock did not answer. The engine's message says
          which; one of them means this node already stood down, and retrying promptly delays it.

        ``force`` waives the ``412`` and nothing else. The proof that the failover happened is the
        lease owner moving in :meth:`cluster_nodes`, not this call's return.

        The call can block far past this client's 5s default, because the engine may hold it for its
        fence timeout while it waits for the leadership lock."""
        # The client must OUTLIVE the engine's request deadline; _PAST_ENGINE_DEADLINE_SECONDS says
        # why. ``test_cluster_stepdown_posts_force_in_the_body_and_decodes_the_result`` pins the
        # margin.
        return _decode(
            self._request(
                "POST",
                "/cluster/stepdown",
                json={"force": force},
                timeout=httpx.Timeout(_PAST_ENGINE_DEADLINE_SECONDS),
            ),
            ClusterStepdownResult,
        )

    def integrity_check(self) -> IntegrityResult:
        # The DB integrity scan (PRAGMA quick_check) is exactly the call that runs long on a large
        # store — the blanket short timeout would spuriously report it as "could not reach engine".
        # Give this one request a generous timeout (review M-27).
        return _decode(
            self._request("POST", "/status/integrity-check", timeout=httpx.Timeout(300.0)),
            IntegrityResult,
        )

    # --- authentication ------------------------------------------------------

    @property
    def token(self) -> str | None:
        return self._token

    @property
    def current_user(self) -> CurrentUser | None:
        return self._user

    def can(self, permission: str) -> bool:
        """True if the signed-in user holds ``permission`` (False when not signed in)."""
        return self._user is not None and permission in self._user.permissions

    def set_token(self, token: str) -> None:
        """Adopt an existing token (e.g. from the OS keyring) and refresh the cached user.

        The adopted token counts as NOT issued to this client, so a later :meth:`login` leaves it
        live (see :class:`_TokenCell`).

        The token it replaces is ended when the engine issued that one to this client, the same
        test :meth:`login` applies (BACKLOG #2091). This client is dropping it, and nothing else can
        reach it, so leaving it live would only strand it. A token adopted from outside is dropped
        and left live, because another process may be using it. Adopting the token already held
        changes nothing, including where it came from.

        Nothing is signed in here, so there is no sign-in request to carry ``supersedes``. The
        replaced token is ended with its own ``POST /auth/logout`` (:meth:`_end_replaced_session`).

        The revoke runs after ``/auth/me`` answers, whether or not it succeeds: the held token
        was replaced before that call, so a refused new token strands the old one just the same.

        The revoke blocks the calling thread, bounded by the client timeout, which httpx applies
        per phase rather than in total. No caller in this repository reaches it today, because
        each one adopts a token on a fresh client that holds none."""
        self._refuse_credential_on_cleartext("a bearer token")
        prior = self._token
        issued = self._token_cell.issued_here
        replaced = prior if prior and issued and prior != token else None
        if prior != token:
            self._token = token
        try:
            self._user = self.me()
        finally:
            if replaced is not None:
                self._end_replaced_session(replaced)

    def clear_auth(self) -> None:
        self._token = None
        self._user = None

    def providers(self) -> ProvidersInfo:
        """Which login methods the engine offers (callable before authenticating)."""
        return _decode(self._get("/auth/providers"), ProvidersInfo)

    def login(
        self,
        username: str,
        password: str,
        *,
        provider: str = "local",
        totp_code: str | None = None,
    ) -> LoginResponse:
        """Sign in, adopt the new session token, and end the session it replaces (ASVS 7.2.4).

        ``totp_code`` is the optional authenticator code of the COMBINED sign-in (ADR 0197, BACKLOG
        #1131). Sent only when given, so an engine that predates the field sees today's body. On a
        local account with TOTP enrolled it signs in past a sign-in lock someone else set, and
        answers with ``mfa_required`` False.

        ``POST /auth/login`` returns a token and, left alone, revokes nothing: a bearer is not
        ambient, so the engine cannot know this client is about to drop one. The client therefore
        NAMES the token it is replacing, in the body's ``supersedes`` field, and the engine ends
        that one session as part of the sign-in (BACKLOG #2096, #2281). Without that, the replaced
        session would stay valid on first deployment, unreachable from here, until it idled out or
        expired.

        It names that token only when the engine issued it to this client, by an earlier ``login``
        or a rotation. A token adopted with :meth:`set_token` came from outside, such as a keyring
        or a ``--token`` flag, and another process may be using it. Naming it would sign that
        process out, so it is dropped here and left live. This is where the client parts from the
        IDE, which names any cached token. The rule protects only the adopting side: a token this
        client issued and then handed to another client is still ended on its next ``login``.

        The engine ends the named token only once it has accepted the new credential, so a refused
        sign-in signs nobody out. It ends it when the answer is ``mfa_required`` or
        ``must_change_password`` too: this client drops the old token for the new one either way,
        so leaving the old one live would only strand it. A token the engine no longer knows, or
        has already revoked, ends nothing and the sign-in still succeeds.

        **The engine ends it BEFORE its per-user session cap counts, and that is why it rides in
        the sign-in.** This method used to sign in first and then end the old token with its own
        ``POST /auth/logout``. For a user already at the cap, the sign-in then pushed out their
        oldest OTHER session to make room for a session that was about to be replaced anyway.

        **The cost is the order on this side.** The old token now dies inside the request, before
        the new one is in the shared cell. Two things follow.

        * A :meth:`for_polling` clone that sends a request on the old token in that span gets a
          401, as in a rotation race (see :meth:`for_polling`).
        * **A lost reply leaves this client signed out.** If the engine mints the new session and
          ends the old one, and the reply then fails to arrive, times out or will not decode, this
          client still holds the old token, which is dead, and never learns the new one.
          ``login`` raises :class:`ApiError` and every later call on the held token is refused
          with a 401 until the caller signs in again. A timeout is the likely way in: a sign-in
          waiting in the engine's per-account queue can outlast the client, while the engine goes
          on to finish it. This request therefore waits at least :data:`SIGN_IN_TIMEOUT_SECONDS`
          for its reply rather than the client's 5 s default (vault BACKLOG #2950; that constant
          says why a lost reply is rarer and still possible). Before, the old token stayed live in
          that case. The new session nobody holds stays valid until it idles out or expires, as it
          did before. This is the accepted price of ending the
          old session ahead of the cap. It is not harmless.

        No second request follows the sign-in, so ``login`` returns when the reply does."""
        self._refuse_credential_on_cleartext("a password")
        body = {"username": username, "password": password, "provider": provider}
        if totp_code and totp_code.strip():
            body["totp_code"] = totp_code.strip()
        prior = self._token
        if prior and self._token_cell.issued_here:
            body["supersedes"] = prior
        result = _decode(
            self._elevating_request(
                "sign-in",
                _SIGNED_OUT_REMEDY,
                "POST",
                "/auth/login",
                json=body,
                timeout=self._sign_in_timeout(),
            ),
            LoginResponse,
        )
        self._hold_issued(result.token)
        self._user = result.user
        # A step-up purpose stashed for the old session must not bind the new one's next reauth().
        self._pending_step_up_action = None
        return result

    def _end_replaced_session(self, prior: str) -> None:
        """Revoke ``prior`` with ``POST /auth/logout``, presenting it as the bearer.

        Only that one token is ended, never the user's other sessions: a bearer caller may run
        several at once, one per tool. Only :meth:`set_token` calls this, and only for a token
        the engine issued to this client, so a token shared with another process through
        :meth:`set_token` is never ended here. (:meth:`login` ends the token it replaces inside
        the sign-in request instead.) The call installs no MFA or step-up retry, so it
        can never prompt the user; ``/auth/logout`` is exempt from both gates anyway.

        A failure is logged and swallowed, because the adoption it follows has already
        replaced the token. A 401 is the common case (usually the old token had already expired or
        been revoked), so it logs at INFO. The engine refuses with 401 for other reasons too, so the line says the
        engine refused rather than that the session had ended. Anything else may leave a live
        session behind, so it logs a WARNING with the error, which tells a certificate failure from
        a timeout from a local refusal.

        That error text can carry an engine-supplied detail, so three things happen to it first. The
        token is scrubbed out, because a bearer must never reach a log. It is cut to
        ``_REVOKE_LOG_CHARS``, because the detail falls back to a whole response body. And it is
        logged with ``%r``, so a CR or LF in it cannot forge a log line.

        The catch is wider than :class:`ApiError` on purpose. ``_request`` maps transport failures
        to it, but a stream error, a client closed on another thread, or a header that will not
        encode arrive as ``RuntimeError`` or ``ValueError``. By then the new token is adopted, so
        letting one escape would report a failed adoption for a client that holds the token."""
        try:
            self._request("POST", "/auth/logout", _bearer=prior)
        except (RuntimeError, ValueError, httpx.HTTPError) as exc:
            if isinstance(exc, ApiError) and exc.status == 401:
                _log.info(
                    "%s refused to end the session this client replaced (401); it has most likely "
                    "already ended",
                    self.base_url,
                )
            else:
                _log.warning(
                    "could not end the session this client replaced at %s, so it may stay valid "
                    "until it expires: %r",
                    self.base_url,
                    str(exc).replace(prior, "[token]")[:_REVOKE_LOG_CHARS],
                )

    def me(self) -> CurrentUser:
        return _decode(self._get("/auth/me"), CurrentUser)

    def logout(self) -> None:
        try:
            self._request("POST", "/auth/logout")
        finally:
            self.clear_auth()

    def change_password(self, current_password: str, new_password: str) -> None:
        """Change the signed-in user's password, then drop this client's token: the engine ends
        every session of the account on a change, so the caller signs in again.

        **A lost reply leaves the outcome unknown.** The current-password proof queues behind the
        account's re-proof lock, so this request waits at least the sign-in's read (vault BACKLOG
        #2950, :data:`SIGN_IN_TIMEOUT_SECONDS`). A reply that is still lost leaves the engine free
        to finish the change and end the session while this raises :class:`ApiError` before the token is dropped. The
        held token is then refused with a 401, and the new password, not the old one, is the one
        that signs in. This method does not clear the token on that error, because the change may
        not have landed, and clearing would then strand a live session nobody holds.

        Refused before anything is sent on a cleartext non-loopback hop, like :meth:`login`: the
        body carries two passwords whether or not a token is held."""
        self._refuse_credential_on_cleartext("a password")
        self._request(
            "POST",
            "/me/password",
            json={"current_password": current_password, "new_password": new_password},
            timeout=self._sign_in_timeout(),
        )
        self.clear_auth()  # the server revokes sessions on change; sign in again

    # --- sessions (WP-10) ----------------------------------------------------

    def list_sessions(self) -> list[SessionInfo]:
        """The signed-in user's active sessions; the entry with ``current=True`` is this one."""
        return _decode(self._get("/me/sessions"), SessionList).sessions

    def revoke_session(self, session_id: str) -> None:
        """Revoke one of the user's own sessions by its ``id`` (the session's ``token_hash``)."""
        self._request("DELETE", f"/me/sessions/{_seg(session_id)}")

    def revoke_other_sessions(self) -> str:
        """Revoke the user's other sessions ("sign out everywhere else"); returns the summary.

        The server keeps this session only when its revoke re-stamps it, and otherwise ends it too;
        docs/SECURITY.md, *Limits of the session sweep*, says when."""
        return _decode(self._request("DELETE", "/me/sessions"), SimpleMessage).detail

    def revoke_user_sessions(self, user_id: str) -> str:
        """Admin force-sign-out: revoke all of ``user_id``'s sessions; returns the summary."""
        return _decode(
            self._request("DELETE", f"/users/{_seg(user_id)}/sessions"), SimpleMessage
        ).detail

    # --- user administration -------------------------------------------------

    def list_roles(self) -> list[RoleInfo]:
        return _decode_list(self._get("/roles"), RoleInfo)

    # --- custom RBAC roles (ADR 0045): thin admin hooks ----------------------

    def list_custom_roles(self) -> list[CustomRoleInfo]:
        return _decode_list(self._get("/roles/custom"), CustomRoleInfo)

    def create_custom_role(
        self, display_name: str, permissions: list[str], *, description: str | None = None
    ) -> CustomRoleInfo:
        """Define a custom role = a SUBSET of the existing Permission catalog (ADR 0045)."""
        body = {
            "display_name": display_name,
            "description": description,
            "permissions": permissions,
        }
        return _decode(self._request("POST", "/roles/custom", json=body), CustomRoleInfo)

    def update_custom_role(
        self,
        role_id: str,
        display_name: str,
        permissions: list[str],
        *,
        description: str | None = None,
    ) -> CustomRoleInfo:
        body = {
            "display_name": display_name,
            "description": description,
            "permissions": permissions,
        }
        return _decode(
            self._request("PUT", f"/roles/custom/{_seg(role_id)}", json=body), CustomRoleInfo
        )

    def delete_custom_role(self, role_id: str) -> str:
        return _decode(
            self._request("DELETE", f"/roles/custom/{_seg(role_id)}"), SimpleMessage
        ).detail

    def list_users(self) -> list[UserListEntry]:
        """Every account. One whose record fails its integrity seal is an
        :class:`IntegrityFailedUser`, its id alone (BACKLOG #5520)."""
        return [row.root for row in _decode_list(self._get("/users"), _UserListRow)]

    def create_user(
        self,
        username: str,
        *,
        email: str,
        display_name: str | None = None,
        roles: list[str] | None = None,
    ) -> UserCreatedResponse:
        """``email`` is required: it becomes the account's notification address (BACKLOG #2018).

        There is no password argument (ADR 0197 Amendment A): the engine generates the credential
        and returns it ONCE, in ``temp_password``, for the caller to convey out-of-band."""
        body = {
            "username": username,
            "display_name": display_name,
            "email": email,
            "roles": roles or [],
        }
        return _decode(self._request("POST", "/users", json=body), UserCreatedResponse)

    def set_user_roles(self, user_id: str, roles: list[str]) -> None:
        self._request("PUT", f"/users/{_seg(user_id)}/roles", json={"roles": roles})

    def get_channel_scope(self, user_id: str) -> list[str] | None:
        """A user's per-channel RBAC scope: the granted connections, ``["*"]`` for every channel, or
        ``None`` when no scope is stored — which denies (BACKLOG #1152)."""
        return _decode(self._get(f"/users/{_seg(user_id)}/channel-scope"), ChannelScope).channels

    def set_channel_scope(
        self,
        user_id: str,
        channels: list[str] | None,
        *,
        expected_source: Literal["ad", "manual"] | None = None,
    ) -> None:
        """Set a user's per-channel RBAC scope. ``["*"]`` grants every channel; ``None`` clears the
        scope and therefore DENIES every channel — it is not the wide value it used to be.

        ``expected_source`` is who the caller believes last wrote the scope (BACKLOG #2098). Saving
        over a directory scope makes it manual and needs ``"ad"``; a mismatch answers 409. Left
        ``None`` it is not sent, so the body is the one older engines accept."""
        body: dict[str, object] = {"channels": channels}
        if expected_source is not None:
            body["expected_source"] = expected_source
        self._request("PUT", f"/users/{_seg(user_id)}/channel-scope", json=body)

    def delete_user(self, user_id: str) -> None:
        self._request("DELETE", f"/users/{_seg(user_id)}")

    def audit(self, *, limit: int = 100, offset: int = 0, as_of: float | None = None) -> AuditList:
        """One page of the audit trail; ``total`` on the result places it, and its ``as_of``
        passed back with the next offset keeps the pages on one snapshot (BACKLOG #2438)."""
        return _decode(self._get("/audit", limit=limit, offset=offset, as_of=as_of), AuditList)

    def ad_group_map(self) -> AdGroupMap:
        return _decode(self._get("/ad-group-map"), AdGroupMap)

    def set_ad_group_map(self, entries: list[tuple[str, str]]) -> None:
        payload = {
            "entries": [AdGroupMapEntry(ad_group=g, role=r).model_dump() for g, r in entries]
        }
        self._request("PUT", "/ad-group-map", json=payload)


def _error_detail(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail")
    except Exception:
        detail = None
    return f"{response.status_code}: {detail or response.text or response.reason_phrase}"
