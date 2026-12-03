# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""FHIR REST transport: a destination that delivers a FHIR resource to a FHIR server (ADR 0022 §2).

``FhirDestination`` is a sibling :class:`~messagefoundry.transports.base.DestinationConnector` that
**reuses** the hardened HTTP plumbing in :mod:`messagefoundry.transports.rest` — exactly as
:mod:`messagefoundry.transports.soap` does — rather than wrapping ``RestDestination``: the no-redirect,
http(s)-only, TLS-verifying opener (a 3xx can't divert a PHI-bearing request; ASVS 15.3.2), the
cleartext-credential refusal, the outbound length limits, and the optional detached-JWS signer. The
fail-closed ``[egress].allowed_http`` host gate is enforced by ``build_destination`` (it folds FHIR into the
REST/SOAP arm — see transports.egress ``_allowlist_for``/``check_egress_allowed``).

**FHIR-specific layer (on top of REST):**
- Media type ``application/fhir+json`` on both ``Content-Type`` and ``Accept`` (JSON-only MVP; FHIR-XML
  is deferred — ADR 0022 Options #5).
- Interaction → method + path off the FHIR service **base** ``url`` (e.g. ``https://host/fhir``): a
  ``create`` is ``POST {base}/{ResourceType}``, and a ``transaction``/``batch`` is ``POST {base}`` with a
  ``Bundle`` body. Amended 2026-10-10 (vault BACKLOG #2804): the server still applies that Bundle, but
  the engine first screens every entry. The connection must list ``allowed_entry_methods`` (no
  default) and may list ``allowed_entry_types``; an entry whose method, URL form or type falls
  outside them, or a Bundle that is malformed, repeats a JSON key or names another ``type``, is
  refused whole and dead-lettered. The engine's own one-entry update wrap is not screened.
  An ``update`` is a ``PUT {ResourceType}/{id}`` carried as the one entry of a ``transaction``
  ``Bundle`` POSTed to ``{base}``, so the message-derived id is in the body and never in the request
  URL (vault BACKLOG #1965, ASVS 14.2.1, owner ruling R3). A connection
  may opt back into the plain ``PUT {base}/{ResourceType}/{id}`` with ``update_url_form="path"``, for
  a server with no ``transaction`` interaction; that is a listed loosening (vault BACKLOG #2550). The
  ResourceType/id are read from the outgoing body with the cheap :class:`FhirPeek` (no typed parse).
- The three opt-in conditional knobs (idempotency/concurrency levers, off by default): ``if-none-exist``
  (conditional create — ``If-None-Exist`` header), ``conditional-update`` (search-based ``PUT
  {base}/{ResourceType}?<query>``), and ``if-match`` (a version-aware update: the same one-entry
  ``transaction`` as ``update``, with the ETag derived from the resource's ``meta.versionId`` in the
  entry's ``request.ifMatch``).
- ``OperationOutcome`` classification refines the HTTP-status retry model: 2xx → delivered (a returned
  OperationOutcome is captured, never an error); 5xx → transient retry; a 4xx whose OperationOutcome
  carries a FHIR *transient* IssueType code (lock-error/throttled/timeout/incomplete) → transient retry;
  any other 4xx / refused 3xx → permanent dead-letter. **The HTTP status wins when in doubt; a 5xx
  stays transient.**

**PHI:** an ``OperationOutcome``/error body may carry PHI, so it is **never** echoed into a log/error —
only the HTTP status and a redacted URL are. **Idempotency:** delivery is at-least-once, so a retry
re-sends; the FHIR server operation must be idempotent (the conditional knobs are the native lever).
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import functools
import http.client
import itertools
import json
import logging
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from array import array
from collections.abc import Callable, Mapping
from typing import Any, Literal, NamedTuple, overload

from messagefoundry.config.models import (
    ConnectorType,
    Destination,
    _check_cleartext_acceptance,
    _check_revocation_attestation,
    bool_setting,
    check_attested_and_accepted,
    flag_from_settings,
    hop_attestation_from_settings,
)
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import (
    InsecureHopRefused,
    TrustAnchor,
    TrustAnchorPolicy,
    hop_name_prefix,
    refuse_chain_check_on_os_roots,
)
from messagefoundry.connection_names import fhir_lookup_record_name
from messagefoundry.controlchars import has_control_char
from messagefoundry.fhirsearch import FhirSearchParams, resolve_search_pairs
from messagefoundry.parsing.fhir import FhirPeek, FhirPeekError
from messagefoundry.redaction import (
    RepeatedKeyError,
    json_loads_or_refusal,
    refuse_repeated_keys,
)
from messagefoundry.transports.base import (
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    NegativeAckError,
    ReplyBodyDropped,
    encode_wire_body,
    register_destination,
    request_timeout_seconds,
)
from messagefoundry.transports.bounded_read import (
    EgressReplyError,
    drain_bounded,
    hop_identity,
    read_2xx_reply_text,
    read_bounded_text,
    refused_error_body_phrase,
)

# Reuse REST's hardened HTTP plumbing — same transports/ package, same no-redirect + TLS posture
# (NOT a wrapper around RestDestination; ADR 0022 §2, exactly as soap.py does).
from messagefoundry.transports.rest import (
    _RETRYABLE_4XX,
    AUTH_CHALLENGE_REFUSED,
    MAX_OUTBOUND_HEADER_VALUE_LEN,
    MAX_OUTBOUND_URL_LEN,
    HttpAuthError,
    InsecureHopGuard,
    ProxyConfig,
    _expiry_relaxed_opener,
    _insecure_opener,
    _is_shared_no_redirect_opener,
    _latin1_refusal_position,
    _no_redirect_opener,
    _query_credentials_sent,
    _redact_url,
    _refuse_unsendable_static_auth,
    _shared_no_redirect_opener,
    assert_probe_hop,
    auth_challenge_refused,
    capture_response_headers,
    cleartext_acceptance_from_settings,
    dynamic_header_rule,
    egress_route_from_settings,
    enforce_outbound_length_limits,
    enforce_send_time_length_limits,
    enforce_signature_header_limits,
    find_outbound_length_violation,
    hop_reaches_a_proxy,
    http_credentials_sent,
    http_family_trust_anchor,
    mint_bearer,
    normalize_header_allowlist,
    outbound_headers_from_metadata,
    refuse_cleartext_credentials,
    refuse_cleartext_egress,
    refuse_held_dynamic_headers,
    refuse_unrevoked_verified_hop,
    refuse_unsendable_static_request,
    refuse_url_credentials,
    refuse_verify_off,
    revocation_attestation_from_settings,
    unsendable_request_target,
    url_scheme,
)
from messagefoundry.transports.signing import MessageSigner, signer_from_destination
from messagefoundry.urlscreen import setting_must_be

__all__ = ["FhirDestination", "FhirLookupExecutor"]

logger = logging.getLogger(__name__)

_INTERACTIONS = ("create", "update", "transaction", "batch")
_CONDITIONALS = ("if-none-exist", "conditional-update", "if-match")
#: The interactions whose body is the Handler's own Bundle, screened entry by entry before the post
#: (vault BACKLOG #2804).
_BUNDLE_INTERACTIONS = ("transaction", "batch")
#: How an update reaches the server. ``transaction`` (the default) keeps the resource id out of the
#: request URL (vault BACKLOG #1965); ``path`` is the plain RESTful PUT, a listed loosening (#2550).
_UPDATE_URL_FORMS = ("transaction", "path")

#: The SMART v2 permission letters each declared shape can actually spend, keyed the way
#: :meth:`FhirDestination._resolve_request` dispatches — ``conditional`` FIRST, then ``interaction``.
#: That order is the whole point: ``conditional-update`` and ``if-match`` both issue an update even
#: when ``interaction`` is the default ``"create"``, so keying on ``interaction`` alone would compute
#: ``c`` for a connection that only ever updates. Kept HERE, beside the dispatch it mirrors, so a change
#: to the method table is visibly a change to the letter table (#1159). An update's one-entry
#: ``transaction`` (vault BACKLOG #1965) still spends ``u``: a server authorizes entry by entry.
_CONDITIONAL_SCOPE_LETTERS = {
    # search-based PUT: the server searches on the client's behalf, then updates
    "conditional-update": frozenset("us"),
    # POST with If-None-Exist: the server searches on the client's behalf, then creates
    "if-none-exist": frozenset("cs"),
    # version-aware update: the ETag comes from the outgoing body's meta.versionId, so no search
    "if-match": frozenset("u"),
}
_INTERACTION_SCOPE_LETTERS = {"create": frozenset("c"), "update": frozenset("u")}


def scope_letters_for_shape(interaction: str, conditional: str | None) -> frozenset[str] | None:
    """The SMART v2 permission letters an outbound FHIR connection's DECLARED shape can spend, or
    ``None`` when the shape does not determine them (#1159, ASVS 10.2.3).

    ``None`` for ``transaction``/``batch`` — the Bundle carries arbitrary methods over arbitrary
    types, so no letter set is determinate — and for any interaction word this table does not know.
    Since vault BACKLOG #2804 such a connection lists the entry methods it may send, and the screen
    refuses the rest; this table does not read that list yet.
    Quiet is the safe failure for the advisory that reads this: whoever adds an interaction to
    :data:`_INTERACTIONS` or a knob to :data:`_CONDITIONALS` must extend these tables, or a new shape
    silently stops being graded.

    It reads ``conditional`` first because :meth:`FhirDestination._resolve_request` does. Construction
    refuses ``conditional`` only against ``transaction``/``batch``, so ``interaction="create"`` (the
    default) with ``conditional="conditional-update"`` is a legal, shipped shape that issues PUT.

    The RESOURCE half of a scope is deliberately absent: ``_resolve_request`` reads the resourceType
    from the OUTGOING MESSAGE BODY, so it varies per message and is not derivable at config time.

    Pure — two declared values in, a letter set out."""
    if interaction in _BUNDLE_INTERACTIONS:
        return None
    if conditional:
        return _CONDITIONAL_SCOPE_LETTERS.get(conditional)
    return _INTERACTION_SCOPE_LETTERS.get(interaction)


# FHIR transient IssueType group (children of `transient`): a retry may succeed.
# https://www.hl7.org/fhir/valueset-issue-type.html
_TRANSIENT_ISSUE_CODES = frozenset(
    {"transient", "lock-error", "throttled", "timeout", "incomplete"}
)

# FHIR path-segment grammars (https://hl7.org/fhir/datatypes.html#id). A resourceType is a token of
# ASCII letters; an id is 1-64 of [A-Za-z0-9.-] (note: '_' is NOT in the FHIR id grammar). These gate
# the message-derived path segments so a crafted resource can't smuggle '/', '..', '?', '#', or '@'
# into the request path and redirect a PHI-bearing write to a different resource/operation on the same
# allow-listed host (the [egress].allowed_http gate pins the host, not the path).
# `\Z`, never `$`: Python's `$` also matches immediately BEFORE a final newline, so `^[A-Za-z]+$`
# accepted "Patient\n" and the gate did not enforce the grammar it advertises. Anchoring the pattern
# fixes every caller at once -- `match` vs `fullmatch` is a property of the CALL, and there are at
# least three call sites (`_validate_path_token`, two in `_resolve_read_url`), so a per-call fix
# leaves the next one to re-introduce it.
_FHIR_TYPE_RE = re.compile(r"^[A-Za-z]+\Z")
_FHIR_ID_RE = re.compile(r"^[A-Za-z0-9.\-]{1,64}\Z")
# An id that goes into a URL PATH: the id grammar, minus an id of only dots ('.', '..', '...').
# `_FHIR_ID_RE` admits all three, and percent-encoding leaves '.' as it is, so each would be sent as
# the last path segment. '.' and '..' are RFC 3986 dot segments (section 5.2.4). The engine does not
# remove them: it sends the path as built, and the [egress].allowed_http check compares the base
# URL's host and port when the connection is built, so it never sees a per-call path. A proxy or
# server that removes dot segments after the engine would read 'Patient/..' as the base and
# 'Patient/.' as the type, on the same allow-listed host (vault BACKLOG #1589).
# tests/test_fhir_read_dot_only_id.py pins the engine half of that; what a given proxy or server
# does was not measured. '...' is no dot segment: it is refused only because an id of dots alone is
# never a real resource id. Used by at least the update id (`_require_id`) and the `fhir_lookup`
# read id (`_resolve_read_url`). `_FHIR_ID_RE` stays the plain grammar for an id-typed value that is
# not a path segment, such as meta.versionId inside an ETag.
_FHIR_PATH_ID_RE = re.compile(r"^(?!\.+\Z)[A-Za-z0-9.\-]{1,64}\Z")

#: The verbs a Bundle entry may carry, spelled exactly as FHIR spells them
#: (https://hl7.org/fhir/R4B/valueset-http-verb.html).
_ENTRY_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH")


class _EntryScreen(NamedTuple):
    """The allow-lists a ``transaction``/``batch`` connection screens each Bundle entry against.
    ``types`` is None when the connection does not narrow the resource types."""

    methods: frozenset[str]
    types: frozenset[str] | None


#: Stands for an entry list whose items are not known when the ``FHIR()`` factory runs: an ``env()``
#: with no default, which resolves only when the connection is built. It counts as set, and its items
#: are checked by :class:`FhirDestination`, which sees the resolved list.
DEFERRED_ENTRY_LIST: Any = object()


def _allow_list(
    value: object, setting: str, valid: Callable[[str], bool], want: str
) -> frozenset[str]:
    """One operator-written allow-list, checked at construction: a non-empty list of valid strings.
    A bad item is named by its index, never quoted: the list can come from an ``env()``, and an
    environment value is withheld from errors (BACKLOG #1183)."""
    if value is DEFERRED_ENTRY_LIST:
        return frozenset()
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError(f"FHIR destination {setting} must be a list, got {type(value).__name__}")
    if not value:
        raise ValueError(f"FHIR destination {setting} must not be empty")
    for index, item in enumerate(value):
        if not isinstance(item, str) or not valid(item):
            raise ValueError(
                f"FHIR destination {setting} items must each be {want}; item {index} is not "
                "(value withheld)"
            )
    return frozenset(value)


def takes_update(interaction: object, conditional: object) -> bool:
    """Whether a connection's writes are updates by id, so ``update_url_form="path"`` applies.

    Conditional first, as :class:`FhirDestination` dispatches: ``if-match`` is an update whatever the
    interaction says. Pure. The ``FHIR()`` factory and ``path_form_fhir_updates`` call it too, so the
    three apply one rule for which writes are updates (vault BACKLOG #2571). It is not every rule
    the build applies: a conditional beside ``transaction`` or ``batch`` is refused separately."""
    cond = str(conditional) if conditional else None
    return cond == "if-match" or (cond is None and str(interaction) == "update")


def entry_screen_settings(interaction: str, methods: object, types: object) -> _EntryScreen | None:
    """Check the Bundle entry allow-lists a connection declares, and return its screen, or ``None``
    for an interaction that sends no Bundle of the Handler's (vault BACKLOG #2804).

    On ``transaction`` and ``batch``, ``allowed_entry_methods`` is REQUIRED, with no default: the
    Handler hands over the whole Bundle, often one forwarded from an inbound sender, and each entry
    names its own method and URL. Deny-by-default, like the ``[egress]`` lists. ``allowed_entry_types``
    is optional, and unset means any type. On any other interaction both are refused rather than
    ignored, as ``update_url_form`` is. Raises ``ValueError``, as the other construction checks do.

    Pure. The ``FHIR()`` factory calls it too, so the loaded graph never holds a connection that
    would not build. The factory passes :data:`DEFERRED_ENTRY_LIST` for an ``env()`` it cannot read
    yet, and ignores what this returns."""
    if interaction not in _BUNDLE_INTERACTIONS:
        for setting, value in (("allowed_entry_methods", methods), ("allowed_entry_types", types)):
            if value is not None:
                raise ValueError(
                    f"FHIR destination {setting} applies only to interaction='transaction' or "
                    "'batch'"
                )
        return None
    if methods is None:
        raise ValueError(
            f"FHIR destination interaction={interaction!r} requires an 'allowed_entry_methods' "
            f"setting: the Bundle entry methods it may send, from {_ENTRY_METHODS} (no default; "
            "vault BACKLOG #2804)"
        )
    return _EntryScreen(
        _allow_list(
            methods,
            "allowed_entry_methods",
            _ENTRY_METHODS.__contains__,
            f"one of {_ENTRY_METHODS}",
        ),
        None
        if types is None
        else _allow_list(
            types,
            "allowed_entry_types",
            lambda t: _FHIR_TYPE_RE.match(t) is not None,
            "a FHIR resource type of ASCII letters",
        ),
    )


#: A percent-encoded control character (%00-%1F, %7F). A server decodes it back into one.
_ENCODED_CONTROL_RE = re.compile(r"%(?:[01][0-9A-Fa-f]|7[Ff])")


def _entry_query_ok(query: str) -> bool:
    """Whether a Bundle entry's query has the shape of a search: one or more ``name=value`` pairs
    joined by ``&``, each name and value non-empty. That refuses ``Type?``, ``Type?&`` and a bare
    ``Type?name``, which a lenient server can read as no criteria at all, so a conditional DELETE
    would match every resource of the type. A query with criteria the server ignores can still
    pass: the shape is checked, not the meaning. Also refused: whitespace, ``#``, a backslash, a
    control character, and a percent-encoded control character. Other percent-encoding stays,
    since a search value such as a system URL needs it."""
    if (
        has_control_char(query)
        or _ENCODED_CONTROL_RE.search(query)
        or any(c in query for c in "#\\")
        or any(c.isspace() for c in query)
    ):
        return False
    pairs = [part.partition("=") for part in query.split("&")]
    return all(name and eq and value for name, eq, value in pairs)


def _entry_url_type(method: str, url: str) -> str | None:
    """The resource type an entry's ``request.url`` names, when it fits the form ``method`` allows,
    else None. A POST takes ``Type``; every other verb takes ``Type/id`` or ``Type?query``. The
    type and id use the same grammars as the other write paths, so neither can carry a
    ``$operation``, percent-encoding, ``_search``, ``_history``, an absolute URL or an extra
    segment. The query is checked for shape only (see :func:`_entry_query_ok`); what its
    parameters mean is the server's to read."""
    if method == "POST":
        return url if _FHIR_TYPE_RE.match(url) else None
    head, has_query, query = url.partition("?")
    if has_query:
        if not _entry_query_ok(query):
            return None
        return head if _FHIR_TYPE_RE.match(head) else None
    head, has_id, rid = url.partition("/")
    if has_id and _FHIR_TYPE_RE.match(head) and _FHIR_PATH_ID_RE.match(rid):
        return head
    return None


def _entry_refusal(entry: object, screen: _EntryScreen) -> str | None:
    """Why one Bundle entry is refused, or None when it passes. A positive grammar: an entry must
    show it is allowed, and a malformed one is refused, never skipped. PHI-safe: the text names a
    method only when it is one of :data:`_ENTRY_METHODS`, and never the URL, its query or a type."""
    if not isinstance(entry, dict):
        return "is not a JSON object"
    request = entry.get("request")
    if not isinstance(request, dict):
        return "has no request object"
    method, url = request.get("method"), request.get("url")
    if not isinstance(method, str) or not isinstance(url, str):
        return "has a request.method or request.url that is not a string"
    if method not in _ENTRY_METHODS:
        return "has a request.method that is not a FHIR verb in upper case"
    if method not in screen.methods:
        return f"({method}) uses a method allowed_entry_methods does not list"
    url_type = _entry_url_type(method, url)
    if url_type is None:
        form = "'Type'" if method == "POST" else "'Type/id' or 'Type?query'"
        return f"({method}) has a request.url that is not of the form {form}"
    if screen.types is not None and url_type not in screen.types:
        return f"({method}) names a resource type allowed_entry_types does not list"
    if method in ("POST", "PUT") and "resource" in entry:
        resource = entry["resource"]
        if not isinstance(resource, dict) or resource.get("resourceType") != url_type:
            return f"({method}) carries a resource whose resourceType is not the request.url type"
    return None


def _screen_bundle(payload: str, interaction: str, screen: _EntryScreen) -> None:
    """Refuse a ``transaction``/``batch`` body the connection's allow-lists do not cover (vault
    BACKLOG #2804). Raises a permanent ``NegativeAckError``, so the message is dead-lettered and
    nothing is sent: a retry would re-send the same Bundle.

    The body is parsed here for the check only. The bytes sent are the payload as given, never a
    re-serialization, which would rewrite a FHIR decimal's precision (see :func:`_as_transaction`).

    PHI-safe: a refusal names the entry index, the method and the rule, never a URL or a query,
    which can carry identifiers. The parse error is not chained either, since it holds the body."""
    reason = _bundle_refusal(payload, interaction, screen)
    if reason is not None:
        raise NegativeAckError(
            f"outgoing FHIR {interaction} Bundle refused: {reason}",
            code="bundle-entry-refused",
            permanent=True,
        )


#: The ``code`` of the permanent refusal for a wrapped update's 2xx reply that repeats a JSON key.
_REPLY_REPEATS_A_KEY_CODE = "reply-repeats-a-key"


class _ThirdReading(ValueError):
    """An occurrence of a repeated key reads a third way: it is a node equal to neither the key's
    first nor its last occurrence, or it reads two ways itself. Carries no key or value."""


class _TooManyNodes(ValueError):
    """Judging a reply would take more than :data:`_NODE_BUDGET` interning steps. Carries no key or
    value."""


#: A backstop on the work one judgment of a repeated-key reply does: the most interning steps
#: (:meth:`_NodeIds._intern`) it takes, across both readings, before it fails closed. A step is one
#: string, number, ``true``, ``false``, ``null``, object or list, or one object key, repeats
#: included. Only the occurrences of repeated keys (with everything below them) and the values the
#: two readings are compared on are interned, so the rest of a reply costs nothing here, however
#: large. Without the backstop, a reply at the 16 MiB read cap whose repeated occurrences held
#: most of it would intern millions of values (vault BACKLOG #3796).
_NODE_BUDGET = 250_000


class _NodeIds:
    """Canonical ids for JSON values, so two values compare by what they are as JSON (vault BACKLOG
    #3796). Python equality would not do: ``1 == True``, ``1 == 1.0``, ``0.0 == -0.0``, and a NaN is
    unequal even to itself. Here the type is part of the id, a float is keyed by the exact bits of
    the double ``json`` parsed it to (so ``1.0`` and ``1.00`` are one value), and every NaN token is
    one value. An object's id ignores key order.

    Ids are interned bottom-up, each container once, by walking with a stack rather than by
    recursion, so nothing recurses at any depth ``json`` parses (vault BACKLOG #3796 records a
    compare, reverted in engine PR 2356, that recursed and was exponential). A value is interned
    only when :meth:`node` is asked for it. Every interning key hashes through a ``str`` or
    ``bytes`` value, whose hash Python seeds per process, except six whose hash is fixed:
    ``true``, ``false``, ``null``, and the empty string, object and list. So while
    ``PYTHONHASHSEED`` is unset or random a reply cannot be built offline to make the keys
    collide. An object's pairs are sorted, so the expected work for a value is at most its size
    times the log of its widest object. At most :data:`_NODE_BUDGET` interning steps run, else
    :class:`_TooManyNodes`.

    Each container interned is held (``_memo``) for as long as this lives, so the ``id()`` it is
    looked up by cannot be reused by another object meanwhile. Whether a value reads two ways (some
    object at or below it repeats a key whose first and last occurrences are different nodes) is
    recorded per container in ``_memo``, not per id: two containers with one id can differ in it,
    since an object's id is that of its keep-first reading. :class:`_KeepFirstKey` marks each
    object whose own repeat reads two ways (:meth:`mark_two_ways`, also held); :meth:`node` carries
    the flag up through the lists and objects above it."""

    __slots__ = ("_interned", "_memo", "_table", "_two_ways")

    def __init__(self) -> None:
        self._table: dict[object, int] = {}
        self._memo: dict[int, tuple[object, int, bool]] = {}
        self._two_ways: dict[int, object] = {}
        self._interned = 0

    def _intern(self, key: object) -> int:
        self._interned += 1
        if self._interned > _NODE_BUDGET:
            raise _TooManyNodes
        return self._table.setdefault(key, len(self._table))

    def leaf(self, value: object) -> int:
        """The id of a string, number, ``true``, ``false`` or ``null``."""
        # The type tag keeps bool, int, float, str and null apart; float.hex keeps -0.0 apart from
        # 0.0 and gives every NaN one spelling. An int is keyed by its text, because an int's own
        # hash is not seeded: a reply could fill the table with ints that collide.
        if type(value) is float:
            return self._intern((float, value.hex()))
        if type(value) is int:
            return self._intern((int, str(value)))
        return self._intern((type(value), value))

    def mark_two_ways(self, obj: dict[str, Any]) -> None:
        """Mark an object that repeats a key whose first and last occurrences differ."""
        self._two_ways[id(obj)] = obj

    def node(self, value: object) -> tuple[int, bool]:
        """``value``'s id, and whether it reads two ways. An object is keyed by the ids of its keys
        and the values it keeps, sorted and packed into ``bytes``; a list by its items' ids in
        order, packed the same way, for the reason the class gives."""
        if not isinstance(value, (dict, list)):
            return self.leaf(value), False
        memo = self._memo
        hit = memo.get(id(value))
        if hit is None:
            # Every container not yet seen, parents before children, so the reverse puts each
            # container after everything below it.
            order: list[Any] = []
            stack: list[Any] = [value]
            while stack:
                container = stack.pop()
                order.append(container)
                items = container.values() if isinstance(container, dict) else container
                # A plain loop, for the reason :meth:`_KeepFirstKey.__call__` gives.
                for child in items:
                    if isinstance(child, (dict, list)) and id(child) not in memo:
                        stack.append(child)
                        # Containers only, against the steps left: the leaves of a container
                        # already collected are still iterated, and their interning trips the
                        # budget later.
                        if len(order) + len(stack) > _NODE_BUDGET - self._interned:
                            raise _TooManyNodes
            for container in reversed(order):
                items = container.values() if isinstance(container, dict) else container
                two_ways = id(container) in self._two_ways
                ids: list[int] = []
                for item in items:
                    if isinstance(item, (dict, list)):
                        _, item_id, item_two_ways = memo[id(item)]
                        two_ways = two_ways or item_two_ways
                    else:
                        item_id = self.leaf(item)
                    ids.append(item_id)
                if isinstance(container, dict):
                    kept = [(self.leaf(key), n) for key, n in zip(container, ids, strict=True)]
                    kept.sort()
                    intern_key: object = (
                        dict,
                        array("Q", itertools.chain.from_iterable(kept)).tobytes(),
                    )
                else:
                    intern_key = (list, array("Q", ids).tobytes())
                memo[id(container)] = (container, self._intern(intern_key), two_ways)
            hit = memo[id(value)]
        return hit[1], hit[2]


class _KeepFirstKey:
    """An ``object_pairs_hook`` that keeps the FIRST of two equal keys, where ``json`` keeps the
    last: the reading a server that keeps the first would make. One instance serves one parse. An
    object with no repeated key costs only its own dict; an object that repeats a key has every
    occurrence of that key interned (:class:`_NodeIds`), with everything below it, and nothing else.

    Raises :class:`_ThirdReading` when an occurrence of a repeated key reads two ways itself, at
    any depth below it, or when a key occurs three or more times and some occurrence is a node
    equal to neither its first nor its last occurrence, since comparing the first and last readings
    would never see either. ADR 0095 Amendment B.1 (the 2026-10-17 entry) states the rule."""

    __slots__ = ("ids",)

    def __init__(self) -> None:
        self.ids = _NodeIds()

    def __call__(self, pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        # Plain loops, not generator expressions: this runs at the innermost object, the deepest
        # point on the stack, and a generator consumed by a C call re-enters the eval loop there,
        # which lowers the depth this parse takes (measured 2026-10-30, vault BACKLOG #3796).
        first: dict[str, Any] = {}
        for key, value in pairs:
            first.setdefault(key, value)
        if len(first) == len(pairs):
            return first
        occurrences: dict[str, list[Any]] = {}
        for key, value in pairs:
            occurrences.setdefault(key, []).append(value)
        node = self.ids.node
        two_ways = False
        for values in occurrences.values():
            if len(values) == 1:
                continue
            seen: list[int] = []
            for value in values:
                node_id, value_two_ways = node(value)
                if value_two_ways:
                    raise _ThirdReading
                seen.append(node_id)
            first_node, last_node = seen[0], seen[-1]
            for node_id in seen:
                if node_id != first_node and node_id != last_node:
                    raise _ThirdReading
            two_ways = two_ways or first_node != last_node
        if two_ways:
            self.ids.mark_two_ways(first)
        return first


def _entry_response(obj: dict[str, Any]) -> dict[str, Any] | None:
    """The first entry's ``response`` of a ``Bundle`` reply, or None. The one walk both
    :func:`_unwrap_transaction_reply` and :func:`_reply_reading` take, so they cannot drift."""
    entries = obj.get("entry") if obj.get("resourceType") == "Bundle" else None
    first = entries[0] if isinstance(entries, list) and entries else None
    response = first.get("response") if isinstance(first, dict) else None
    return response if isinstance(response, dict) else None


def _entry_status(response: dict[str, Any]) -> int | None:
    """The entry ``response.status`` as an HTTP code, or None when it does not read as one."""
    status = response.get("status")
    m = _ENTRY_STATUS_RE.match(str(status)) if isinstance(status, (str, int, float)) else None
    return None if m is None else int(m.group(1))


def _entry_verdict(obj: dict[str, Any]) -> DeliveryError | str:
    """What :func:`_unwrap_transaction_reply` decides from a parsed reply: the classified failure
    it raises, or the capture outcome of a delivery. An entry status that does not read as an HTTP
    code is a delivery (the caller logs it)."""
    response = _entry_response(obj)
    if response is None:
        return _capture_outcome_of(obj)
    outcome = _as_operation_outcome(response.get("outcome"))
    status = _entry_status(response)
    if status is not None:
        failure = _classify_status(status, outcome, where="transaction entry status")
        if failure is not None:
            return failure
    return _capture_outcome_of(outcome) if outcome is not None else "accepted"


def _reply_reading(obj: dict[str, Any], ids: _NodeIds) -> tuple[object, ...]:
    """The judgment :func:`_unwrap_transaction_reply` reaches on a parsed reply, plus the values a
    delivery takes from it, each as its canonical id in ``ids`` (:class:`_NodeIds`), so ``1`` and
    ``true`` differ there. Two readings that give equal tuples are judged identically; the rule is
    stated once, in ADR 0095 Amendment B.1 (the 2026-10-17 entry)."""
    verdict = _entry_verdict(obj)
    judged: tuple[object, ...] = (
        (
            type(verdict).__name__,
            getattr(verdict, "code", None),
            getattr(verdict, "permanent", None),
        )
        if isinstance(verdict, DeliveryError)
        else ("delivered", verdict)
    )
    response = _entry_response(obj)
    consumed = (
        () if response is None else tuple(response.get(f) for f in _ENTRY_RESPONSE_HEADERS.values())
    )

    def node_id(value: object) -> int:
        return ids.node(value)[0]

    return (
        node_id(obj.get("resourceType")),
        response is not None,
        tuple(map(node_id, judged)),
        tuple(map(node_id, consumed)),
    )


def _both_readings(text: str) -> dict[str, Any] | str | None:
    """The plain reading of ``text`` when it and the keep-first reading agree, ``None`` when the
    plain read is not a JSON object, else a content-free reason: a parse hint, ``disagree``, or the
    class name of :class:`_TooManyNodes` or ``MemoryError``.

    A helper so that both trees and the id tables go when it returns, before
    :func:`_agreed_reading` logs or raises: a refusal raised here would hold this frame on its
    traceback, and a log line written in the handler would allocate with all of them still held.

    A ``MemoryError`` in the plain read escapes, as it did before vault BACKLOG #3796: that read
    judges nothing, so running out of memory there is not this reply's to refuse."""
    # The plain read first: a body that is not a JSON object stops here, after one more parse.
    last, hint = json_loads_or_refusal(text)
    if hint is not None or not isinstance(last, dict):
        return None
    try:
        keep_first = _KeepFirstKey()
        first, hint = json_loads_or_refusal(text, object_pairs_hook=keep_first)
        if hint is not None:
            return hint
        # One id table for both readings, so their ids compare.
        ids = keep_first.ids
        return last if _reply_reading(first, ids) == _reply_reading(last, ids) else "disagree"
    except (_TooManyNodes, MemoryError) as exc:
        return type(exc).__name__


def _agreed_reading(body: str) -> dict[str, Any] | None:
    """A reply :class:`FhirPeek` refused, read once keeping the first and once keeping the last
    value of each repeated key (vault BACKLOG #2812). Returns the reading when both are JSON objects
    and :func:`_reply_reading` gives them equal tuples of canonical ids, or ``None`` when the plain
    read is not a JSON object, which is judged ``unparseable`` as before. Otherwise raises the
    permanent ``reply-repeats-a-key`` refusal, which names neither a key nor a value: also for a
    body only the plain read can parse, and for an occurrence of a repeated key that reads a third
    way (:class:`_KeepFirstKey` refuses that in the same pass, vault BACKLOG #3796). So does a
    reply whose judgment would take more than :data:`_NODE_BUDGET` interning steps, or that the
    process runs out of memory judging in the keep-first parse or the compare. ADR 0095 Amendment B.1 (the 2026-10-17 entry) states
    the rule and its costs."""
    reading = _both_readings(body.lstrip(_BOM))
    if reading is None or isinstance(reading, dict):
        return reading
    if reading in (_TooManyNodes.__name__, MemoryError.__name__):
        logger.warning(
            "a FHIR 2xx reply that repeats a JSON key is too large to judge (%s)", reading
        )
    raise NegativeAckError(
        f"{_REPLY_REPEATS_A_KEY_CODE}, not sent again. A 2xx reply body repeats a JSON key "
        "and is needed here. Check the partner before a replay (FHIR destination)",
        code=_REPLY_REPEATS_A_KEY_CODE,
        permanent=True,
    )


def _bundle_refusal(payload: str, interaction: str, screen: _EntryScreen) -> str | None:
    """Why :func:`_screen_bundle` refuses ``payload``, or None when every entry passes."""
    # A repeated key is refused, so the screen and the server can never read two different
    # entries out of one body.
    parsed, hint = json_loads_or_refusal(
        payload.lstrip(_BOM), object_pairs_hook=refuse_repeated_keys
    )
    if hint == RepeatedKeyError.__name__:
        return "a JSON object in it repeats a key"
    if hint is not None:
        return f"it is not parseable JSON ({hint})"
    if not isinstance(parsed, dict) or parsed.get("resourceType") != "Bundle":
        return "its resourceType is not Bundle"
    if parsed.get("type") != interaction:
        return f"its Bundle.type is not {interaction!r}, the connection's interaction"
    entries = parsed.get("entry")
    if not isinstance(entries, list):
        return "its Bundle.entry is missing or not a list"
    for index, entry in enumerate(entries):
        rule = _entry_refusal(entry, screen)
        if rule is not None:
            return f"entry {index} {rule}"
    return None


def _operation_outcome(body: str) -> dict[str, Any] | None:
    """Parse ``body`` as a FHIR ``OperationOutcome`` JSON resource, or None if it is not one."""
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):  # a deeply nested body must classify, not escape
        return None
    return _as_operation_outcome(obj)


def _as_operation_outcome(obj: Any) -> dict[str, Any] | None:
    """``obj`` when it is a parsed FHIR ``OperationOutcome``, else None."""
    if isinstance(obj, dict) and obj.get("resourceType") == "OperationOutcome":
        return obj
    return None


def _issue_field(outcome: dict[str, Any], field: str) -> list[str]:
    """The ``issue[].<field>`` string values of an OperationOutcome (severity/code), tolerant of shape."""
    issues = outcome.get("issue")
    if not isinstance(issues, list):
        return []
    return [
        issue[field]
        for issue in issues
        if isinstance(issue, dict) and isinstance(issue.get(field), str)
    ]


def _classify_fhir(status: int, body: str) -> DeliveryError | None:
    """``None`` if delivered (2xx), else the classified failure. Refines the HTTP-status base with the
    ``OperationOutcome`` issue codes, but the HTTP status wins when in doubt (a 5xx stays transient).
    PHI-safe: only the status is named, never the OperationOutcome body."""
    # Only a non-2xx, non-5xx status reads the outcome, so only that case pays for the parse.
    reads_outcome = not (200 <= status < 300 or 500 <= status < 600)
    return _classify_status(status, _operation_outcome(body) if reads_outcome else None)


def _classify_status(
    status: int, outcome: dict[str, Any] | None, where: str = "HTTP"
) -> DeliveryError | None:
    """:func:`_classify_fhir` over an ``OperationOutcome`` that is already parsed, or ``None``.
    A transaction-response entry carries its outcome parsed, so it is classified here directly;
    ``where`` names the layer the status came from, so an entry status is not read as the HTTP one."""
    if 200 <= status < 300:
        return None
    if 500 <= status < 600:
        return DeliveryError(f"FHIR server returned {where} {status}")  # 5xx always transient
    transient_issue = outcome is not None and any(
        code in _TRANSIENT_ISSUE_CODES for code in _issue_field(outcome, "code")
    )
    if status in _RETRYABLE_4XX or transient_issue:
        return DeliveryError(f"FHIR server returned {where} {status} (transient)")
    return NegativeAckError(
        f"FHIR server rejected with {where} {status}", code=str(status), permanent=True
    )


def _capture_outcome(body: str) -> str:
    """Classify a 2xx reply body into the RESPONSE_OUTCOMES vocabulary (ADR 0022 §2.4): an error
    ``OperationOutcome`` → ``rejected``; any other parseable FHIR resource (assigned resource / success
    OperationOutcome) → ``accepted``; a received-but-unparseable body → ``unparseable``."""
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):  # a too-deep reply is unparseable, not an internal error
        return "unparseable"
    return _capture_outcome_of(obj)


def _capture_outcome_of(obj: Any) -> str:
    """:func:`_capture_outcome` over a reply that is already parsed."""
    if not isinstance(obj, dict) or not isinstance(obj.get("resourceType"), str):
        return "unparseable"
    if obj["resourceType"] == "OperationOutcome":
        severities = _issue_field(obj, "severity")
        return "rejected" if any(s in ("fatal", "error") for s in severities) else "accepted"
    return "accepted"


def _reject_control_chars(value: str, field: str) -> str:
    """Reject a value (read from the outgoing body) that carries a C0/DEL control char before it flows
    into a URL path or HTTP header. A CR/LF/NUL in a crafted resource id / meta.versionId would let a
    malicious resource split the request line or inject a header — urllib rejects it with a bare
    ``ValueError`` that would otherwise escape ``send()`` as an 'internal error'. Surface it as a
    permanent ``NegativeAckError`` (a retry re-sends the same body) with a PHI-safe message (the field
    name only, never the value)."""
    if has_control_char(value):
        raise NegativeAckError(
            f"FHIR {field} contains an illegal control character",
            code="bad-request-value",
            permanent=True,
        )
    return value


def _reject_config_control_chars(value: str, setting: str, where: str = "destination") -> str:
    """Reject an OPERATOR-CONFIGURED value carrying a C0/DEL control char, at CONSTRUCTION time.

    Deliberately distinct from ``_reject_control_chars``, which screens MESSAGE-derived values on the
    send path and raises a permanent ``NegativeAckError``. The distinction is the disposition: a bad
    *message* dead-letters one message, whereas a bad *setting* is wrong for every message the
    connection will ever send -- so it must fail the connection at load rather than dead-letter an
    unbounded stream of messages that were never at fault. Raises ``ValueError`` to match the other
    construction-time setting checks. PHI-safe: names the setting, never the value.

    ``where`` carries the construction site because there are TWO in this module -- the destination
    and the read executor -- and #1241's subject is precisely the asymmetry of screening one and not
    its sibling.
    """
    if has_control_char(value):
        raise ValueError(f"FHIR {where} {setting!r} contains an illegal control character")
    return value


def _refuse_unsendable_static_headers(
    s: Mapping[str, Any], *, setting: str, connection: str | None
) -> None:
    """Refuse at construction at least these static settings ``_build_headers`` would drop or
    send other than as configured (BACKLOG #8299 item 8): a ``headers`` that is not a ``dict``, the
    one table type ``_build_headers`` and the static-credential census read, and the credential
    rules of :func:`~messagefoundry.transports.rest._refuse_unsendable_static_auth`. A static
    ``Authorization`` entry in ``headers`` beside ``bearer_token`` or Basic is not refused here.
    Names settings, never a value."""
    extra = s.get("headers")
    if extra is not None and not isinstance(extra, dict):
        raise ValueError(
            f"{hop_name_prefix(connection)}{setting} 'headers' must be a table of header names "
            "to values"
        )
    _refuse_unsendable_static_auth(s, connection=connection, transport=setting)


def _refuse_unsendable_conditional_query(query: str, conditional: str | None, base: str) -> None:
    """Refuse at CONSTRUCTION a ``conditional_query`` its sink could never send (BACKLOG #5911).

    The value is the same for every message, so a value the wire refuses would otherwise dead-letter
    the whole lane one message at a time, each as a permanent per-message refusal. Each form is
    judged by its own sink. ``conditional-update`` puts the query unencoded in the request line,
    which http.client sends as ASCII and refuses with any space in it, so whitespace and non-ASCII
    are refused. So is a ``#``: urllib splits it off client-side as a fragment, so the server
    would run a shorter search than the one configured. A backslash stays, since FHIR's search
    escapes use it. ``if-none-exist`` puts it in the ``If-None-Exist`` header, which http.client
    encodes as Latin-1 and where a space is legal, so non-Latin-1 is refused there. So is a ``#``
    (BACKLOG #5350): the header carries a query string, and a server that reads it as a URL's query
    stops at the ``#``, so it would match on a shorter search than the one configured. Control
    characters were already refused by :func:`_reject_config_control_chars`.

    The URL length is checked as a LOWER bound: the shortest resourceType is one letter, so a query
    that overflows here overflows on every message. A long resourceType that overflows only with a
    shorter query stays the per-message refusal ``_post`` raises. PHI-safe: names the setting and
    lengths, never the value, which an env() binding can fill with anything.
    """
    setting = "FHIR destination 'conditional_query'"
    if conditional == "conditional-update":
        # The request-line rule the static base url is judged by (BACKLOG #5911).
        if unsendable_request_target(query):
            raise ValueError(
                f"{setting} must be ASCII with no space, control character, DEL or '#' for "
                "conditional='conditional-update' (it is sent unencoded in the request URL); "
                "percent-encode the search parameters"
            )
        shortest = len(base) + len("/X?") + len(query)
        if shortest > MAX_OUTBOUND_URL_LEN:
            raise ValueError(
                f"{setting} makes a request URL of at least {shortest} chars, over the "
                f"{MAX_OUTBOUND_URL_LEN}-char limit"
            )
    elif conditional == "if-none-exist":
        # Raised outside any except block, so no __context__ carries the value (see the helper).
        if _latin1_refusal_position(query) is not None:
            raise ValueError(
                f"{setting} is not encodable as Latin-1 for conditional='if-none-exist' (it is "
                "sent as the If-None-Exist header value); percent-encode the search parameters"
            )
        if "#" in query:
            raise ValueError(
                f"{setting} must hold no '#' for conditional='if-none-exist' (a server reading the "
                "If-None-Exist value as a query would stop at it); percent-encode it as %23"
            )
        if len(query) > MAX_OUTBOUND_HEADER_VALUE_LEN:
            raise ValueError(
                f"{setting} is {len(query)} chars, over the {MAX_OUTBOUND_HEADER_VALUE_LEN}-char "
                "If-None-Exist header limit"
            )


def _validate_path_token(value: str, pattern: re.Pattern[str], field: str) -> str:
    """Reject a message-derived path segment that doesn't match its FHIR grammar before it flows into
    the request URL. ``_reject_control_chars`` blocks CRLF/NUL but NOT path metacharacters ('/', '..',
    '?', '#', '@'); a crafted resource id/resourceType could otherwise redirect a PHI-bearing PUT/POST
    to a different resource or ``$operation`` on the same allow-listed host (CWE-918). Surfaced as a
    permanent ``NegativeAckError`` (a retry re-sends the same body) with a PHI-safe message naming only
    the field, mirroring ``_reject_control_chars``."""
    if not pattern.match(value):
        raise NegativeAckError(
            f"FHIR {field} is not a valid FHIR token/id",
            code="bad-request-value",
            permanent=True,
        )
    return value


class _FhirRequest(NamedTuple):
    """What :meth:`FhirDestination._resolve_request` derives from one outgoing body.

    With ``transaction`` False, ``url`` is the absolute request URL. With it True (an update),
    ``method`` and ``url`` describe the ENTRY instead: ``PUT`` and a relative ``{type}/{id}``, which
    :func:`_as_transaction` wraps into a Bundle POSTed to the base (vault BACKLOG #1965)."""

    method: str
    url: str
    headers: dict[str, str]
    transaction: bool = False


#: The FHIR conditional request headers and their ``Bundle.entry.request`` fields
#: (https://hl7.org/fhir/R4B/bundle-definitions.html#Bundle.entry.request). On a wrapped update each
#: one goes to the entry, which the server judges as it judged the PUT; on the outer POST it would
#: qualify the Bundle instead.
_ENTRY_CONDITIONAL_FIELDS = {
    "if-match": "ifMatch",
    "if-none-match": "ifNoneMatch",
    "if-modified-since": "ifModifiedSince",
    "if-none-exist": "ifNoneExist",
}

#: The reply headers a single PUT would have carried, and the ``Bundle.entry.response`` fields a
#: transaction-response carries them in instead. The values keep the entry's own formats: a
#: ``lastModified`` is a FHIR instant, not an HTTP-date, and a ``location`` is usually relative.
_ENTRY_RESPONSE_HEADERS = {"ETag": "etag", "Location": "location", "Last-Modified": "lastModified"}

#: ``Bundle.entry.response.status`` starts with a 3-digit HTTP code. ``[0-9]``, never ``\d``: ``\d``
#: also matches non-ASCII digits that ``int`` refuses.
_ENTRY_STATUS_RE = re.compile(r"\s*([1-5][0-9]{2})(?![0-9])")

_BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"


def _as_transaction(
    base: str, entry: _FhirRequest, headers: Mapping[str, str], payload: str
) -> tuple[dict[str, str], str]:
    """Wrap one resource as the single entry of a ``transaction`` Bundle (vault BACKLOG #1965).

    Returns the headers left for the outer POST and the Bundle text. Each conditional header in
    ``headers`` moves into the entry's ``request``, the later one winning, so pass them in rising
    precedence. The connector's own (``entry.headers``) is applied last and always wins, whatever
    the letter case of a competing name.

    ``fullUrl`` is written because the definition of ``Bundle.entry.fullUrl`` says it SHALL have a
    value except on a POST (https://hl7.org/fhir/R4B/bundle-definitions.html#Bundle.entry.fullUrl).
    It repeats the id, in the body only.

    The resource text is spliced in VERBATIM rather than re-serialized. A JSON round-trip would
    rewrite a FHIR ``decimal`` such as ``1.50`` to ``1.5``, and FHIR requires a decimal's precision
    to be preserved (https://hl7.org/fhir/R4B/datatypes.html#decimal). ``payload`` has already
    passed :class:`FhirPeek`, so it is exactly one JSON object; only the BOM ``FhirPeek`` tolerates
    is removed, because a BOM inside a JSON document is not valid JSON."""
    request = {"method": entry.method, "url": entry.url}
    outer: dict[str, str] = {}
    for source in (headers, entry.headers):
        for name, value in source.items():
            field = _ENTRY_CONDITIONAL_FIELDS.get(name.lower())
            if field is not None:
                request[field] = value
            elif source is headers:
                outer[name] = value
    bundle = "".join(
        (
            '{"resourceType":"Bundle","type":"transaction","entry":[{"fullUrl":',
            json.dumps(f"{base}/{entry.url}"),
            ',"resource":',
            payload.lstrip(_BOM),
            ',"request":',
            json.dumps(request, separators=(",", ":")),
            "}]}",
        )
    )
    return outer, bundle


def _unwrap_transaction_reply(
    body: str, headers: dict[str, str], allowlist: frozenset[str]
) -> tuple[dict[str, str], str]:
    """Read a 2xx reply to a wrapped update. Returns the captured headers and the capture outcome.

    A reply that is not a transaction-response with an entry is judged as any 2xx was before: it
    is delivered, and its outcome is that of the whole body.

    Raises the classified failure when the entry's ``response.status`` failed. A conformant server
    fails a whole transaction with an error HTTP status, which ``_post`` already classifies; this
    covers a server that answers 2xx while the entry itself failed, which would otherwise record a
    rejected update as delivered. The status is an HTTP code by specification
    (https://hl7.org/fhir/R4B/bundle-definitions.html#Bundle.entry.response.status). An entry status
    that does not read as one is logged and the reply is taken as delivered: the server answered
    2xx, so the write most likely applied, and a retry of an if-match update that did apply would
    end in a 412 and a false dead-letter. PHI-safe: only the code is named, never the entry's
    ``status`` text or ``outcome``.

    A reply that repeats a JSON key is read twice, keeping the first and keeping the last value of
    each key (vault BACKLOG #2812), and judged as any other only when the readings agree and no
    occurrence of a repeated key reads a third way (vault BACKLOG #3796); see :func:`_agreed_reading`.

    The entry's ``etag``/``location``/``lastModified`` describe the updated resource, so a field the
    entry carries with a non-null value suppresses the reply header of the same name, which
    describes the Bundle, even when the entry's value is then dropped. At least a value that is not
    a JSON string, carries a C0 control character or DEL, or is longer than a header value may be,
    is dropped: it came from a JSON body, which, unlike an HTTP header line, bounds none of those.
    The rest are offered to the #154 allow-list."""
    try:
        obj: dict[str, Any] | None = FhirPeek.parse(body).obj
    except FhirPeekError:
        obj = None
    # Judged outside the handler, so nothing rides on the refusal's __context__ (BACKLOG #2048).
    if obj is None:
        # FhirPeek refuses a repeated key; a reply whose two readings agree is judged as before.
        obj = _agreed_reading(body)
        if obj is None:
            return headers, "unparseable"
    verdict = _entry_verdict(obj)
    if isinstance(verdict, DeliveryError):
        raise verdict
    response = _entry_response(obj)
    if response is None:
        return headers, verdict
    if _entry_status(response) is None:
        logger.warning(
            "FHIR transaction-response entry carries no readable status; taking the 2xx reply "
            "as delivered"
        )
    present = {
        name: response[field]
        for name, field in _ENTRY_RESPONSE_HEADERS.items()
        if response.get(field) is not None
    }
    usable = {
        name: value
        for name, value in present.items()
        if isinstance(value, str)
        and not has_control_char(value)
        and len(value) <= MAX_OUTBOUND_HEADER_VALUE_LEN
    }
    taken = {name.lower() for name in present}
    kept = {name: value for name, value in headers.items() if name.lower() not in taken}
    captured = {**kept, **capture_response_headers(usable, allowlist)}
    return captured, verdict


class FhirDestination(DestinationConnector):
    """Deliver a FHIR resource to a FHIR server over REST (create/update/transaction; ADR 0022)."""

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # Read strictly, and first: on every branch, and before a hop guard can log a crossing for
        # a build this refuses. bool("false") is True (vault BACKLOG #3234 added step 8).
        allow_expired = flag_from_settings(s, "tls_allow_expired")
        # The same for the behaviour flags, so a build they refuse logs no listed loosening first.
        capture_response_flag = flag_from_settings(s, "capture_response")
        dynamic_headers_flag = flag_from_settings(s, "dynamic_headers")
        url = s.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError(
                "FHIR destination requires a 'url' setting (the FHIR service base URL)"
            )
        _reject_config_control_chars(url, "url")
        scheme = url_scheme(url, "FHIR destination 'url'")
        if scheme not in ("http", "https"):
            raise ValueError(
                f"{hop_name_prefix(config.name)}"
                + setting_must_be("FHIR destination 'url'", "http or https")
            )
        refuse_url_credentials(url, "FHIR destination 'url'")
        self.base_url = url
        # BACKLOG #2060: names this hop in a bounded-read refusal, which never carries the URL.
        self._hop = hop_identity("FHIR", config.name)
        # BACKLOG #5529: refused before any hop gate, so a build this refuses logs no crossing.
        from messagefoundry.transports.http_auth import (
            refuse_authorization_signer_beside_credential,
            refuse_http_digest_conflicts,
        )

        digest_selected = refuse_http_digest_conflicts(s)
        _refuse_unsendable_static_headers(s, setting="FHIR destination", connection=config.name)
        self.fhir_version: str = str(s.get("fhir_version", "R4B"))
        self.format: str = str(s.get("format", "json"))
        if self.format != "json":
            # JSON-only MVP; FHIR-XML is deferred to a hardened-lxml path (ADR 0022 Options #5).
            # The received value is left out, as for interaction below (#1183).
            raise ValueError(
                f"FHIR destination format must be one of {('json',)} (JSON only; ADR 0022)"
            )
        self.interaction: str = str(s.get("interaction", "create"))
        if self.interaction not in _INTERACTIONS:
            # The received value is left out: an env() value reaches this check at build, and a
            # wrongly bound key can hold a credential (#1183, as resolve_env_settings does).
            raise ValueError(f"FHIR destination interaction must be one of {_INTERACTIONS}")
        conditional = s.get("conditional")
        self.conditional: str | None = str(conditional) if conditional else None
        if self.conditional is not None and self.conditional not in _CONDITIONALS:
            raise ValueError(
                f"FHIR destination conditional must be one of {_CONDITIONALS} or unset"
            )
        # Screened HERE rather than on the send path: it reaches an unencoded URL interpolation AND
        # the If-None-Exist HEADER value, and the header sink has none of the URL limb's incidental
        # neutralisations (urllib.parse.unwrap strips a trailing CRLF; Request.full_url splits at '#'
        # client-side -- neither touches a header value).
        _q = s.get("conditional_query") or None
        self.conditional_query: str | None = (
            _reject_config_control_chars(str(_q), "conditional_query") if _q else None
        )
        if self.conditional in ("if-none-exist", "conditional-update") and not (
            # BACKLOG #5911: all spaces is no search; the header form would send it as one.
            self.conditional_query and self.conditional_query.strip()
        ):
            raise ValueError(
                f"FHIR destination conditional={self.conditional!r} requires a 'conditional_query' "
                "setting (the search parameters)"
            )
        if self.conditional_query is not None:
            _refuse_unsendable_conditional_query(
                self.conditional_query, self.conditional, url.rstrip("/")
            )
        # BACKLOG #5911: the If-None-Exist value is this connection's setting, bounded above, so _post
        # leaves it out of the message-derived set. Belt and braces: the check above already keeps an
        # over-length value from reaching the send-time gate.
        self._connector_header_names: frozenset[str] = (
            frozenset({"If-None-Exist"}) if self.conditional == "if-none-exist" else frozenset()
        )
        if self.conditional is not None and self.interaction in _BUNDLE_INTERACTIONS:
            # A connection-level conditional applies to a single create/update, not a Bundle — it would
            # be silently ignored for transaction/batch (per-entry conditionals go in Bundle.entry.request
            # in the Handler). Refuse the incoherent combo at wiring time rather than no-op it.
            raise ValueError(
                f"FHIR destination conditional={self.conditional!r} is incompatible with "
                f"interaction={self.interaction!r}; set per-entry Bundle.entry.request fields instead"
            )
        # vault BACKLOG #2804: a transaction/batch body is the Handler's own Bundle, so each entry's
        # method and URL are screened against these lists before the post (in _exchange, off the
        # event loop). None on every other interaction, the engine's own update wrap included.
        self._entry_screen = entry_screen_settings(
            self.interaction, s.get("allowed_entry_methods"), s.get("allowed_entry_types")
        )
        # Whether this connection's writes are updates by id, as _resolve_request dispatches.
        self._is_update = takes_update(self.interaction, self.conditional)
        self.update_url_form: str = str(s.get("update_url_form") or "transaction")
        if self.update_url_form not in _UPDATE_URL_FORMS:
            raise ValueError(f"FHIR destination update_url_form must be one of {_UPDATE_URL_FORMS}")
        self._path_form = self.update_url_form == "path"
        if self._path_form and not self._is_update:
            # Nothing else carries an id in the URL, so the setting would do nothing. Refused
            # rather than ignored, as the conditional/transaction combination above is.
            raise ValueError(
                "FHIR destination update_url_form='path' applies only to interaction='update' "
                "or conditional='if-match'"
            )
        if self._path_form:
            # vault BACKLOG #2550, a listed loosening. Named by connection only: the ids are per message.
            logger.warning(
                "FHIR destination %s sends updates in the PATH form (update_url_form='path'): each "
                "message's resource id appears in the request URL (PUT {base}/{type}/{id}), and so in "
                "the receiving server's access logs. This is a listed loosening of owner ruling R3 "
                "(ASVS 14.2.1); see docs/SECURITY-LOOSENING.md",
                config.name,
            )
        # BACKLOG #5959: above zero and within the socket bound; request_timeout_seconds says why.
        self.timeout: float = request_timeout_seconds(
            s.get("timeout_seconds", 30.0), knob="timeout_seconds", transport="FHIR destination"
        )
        self.encoding: str = s.get("encoding", "utf-8")
        # ADR 0013: capture the FHIR server reply (assigned resource / ETag / OperationOutcome). Default
        # False → returns None, byte-identical.
        self.capture_response: bool = capture_response_flag
        # #154: allow-list of HTTP response headers to capture — Location/ETag of a FHIR create are the
        # motivating case. Empty default → byte-identical. Shared parser/filter with REST.
        self.capture_response_headers = normalize_header_allowlist(
            s.get("capture_response_headers")
        )
        # #68: opt in to per-message HTTP headers a Handler stamps into the ADR 0081 metadata bag
        # (http.header.* entries). Default False → the delivery worker skips the metadata read and send
        # is byte-identical. When True, consumes_metadata tells the worker to pass this message's bag.
        self.consumes_metadata: bool = dynamic_headers_flag
        self._headers = self._build_headers(s)
        # vault BACKLOG #1965: on an update sent as a transaction entry, a static conditional header,
        # which qualified every PUT, moves into the entry with the rest; on the outer POST it would
        # qualify the Bundle. The path form (#2550) is a plain PUT, so its headers stay where they are.
        wraps_update = self._is_update and not self._path_form
        self._static_conditionals = {
            name: self._headers.pop(name)
            for name in list(self._headers)
            if wraps_update and name.lower() in _ENTRY_CONDITIONAL_FIELDS
        }
        # BACKLOG #5911: a static url or header the wire refuses fails the connection here, as a
        # bad conditional_query does, rather than every message at send time. Before any hop gate,
        # so a build this screen refuses leaves no crossing record (#5529). A static
        # conditional moved into the Bundle entry above is JSON there, never an HTTP header, so it
        # is not judged by the header rules.
        refuse_unsendable_static_request(url, self._headers, setting="FHIR destination")
        # #200 (ADR 0092): the per-connection insecure-hop attestation, keying the posture-keyed refusal.
        attested = config.tls_hop_attested
        # ADR 0153 decision 2: the OPPOSITE per-connection declaration — this hop is cleartext, is not
        # secure, and that is accepted (WARN + audit, never a silent ALLOW).
        accepted, accept_reason = config.cleartext_accepted, config.cleartext_reason
        # Captured at construction; re-asserted (zero I/O) at the byte-crossing in _post (decision 4).
        self._hop_guard: InsecureHopGuard | None = None
        # BACKLOG #112/#127/#128 (ADR 0126): per-connection forward/egress proxy (None → byte-identical).
        self._proxy: ProxyConfig | None = egress_route_from_settings(
            s,
            dest_scheme=scheme,
            cleartext_accepted=accepted,
            cleartext_reason=accept_reason,
            connection=config.name,
            builds_token_hop=True,  # bearer_provider_from_settings, below
        )
        proxy_dest = self._proxy.for_host(self.base_url) if self._proxy is not None else None
        proxy_handlers = proxy_dest.opener_handlers() if proxy_dest is not None else ()

        if proxy_dest is not None:
            # Pre-emptive Proxy-Authorization (Basic; empty for Digest/none) — tunnelled for https (0126).
            self._headers.update(proxy_dest.auth_headers())
        # BACKLOG #5350/#5353: a conditional query rides the request line or the If-None-Exist
        # header, so a credential in it reaches the server, and any proxy or log that records it.
        # Read only where _resolve_request sends it. The refusals below count what this finds, and
        # each entry it finds is warned about, never by value, by the last statement of __init__.
        query_credentials = (
            _query_credentials_sent("conditional_query", self.conditional_query, query_only=True)
            if self.conditional in ("if-none-exist", "conditional-update")
            else []
        )
        enforce_outbound_length_limits(self.base_url, self._headers)
        refuse_cleartext_credentials(
            scheme,
            self._headers,
            self.base_url,
            credentials=[
                *http_credentials_sent(
                    ConnectorType.FHIR,
                    s,
                    cleartext=True,
                    proxied=hop_reaches_a_proxy(proxy_dest, proxy_handlers, self.base_url),
                ),
                *query_credentials,
            ],
            connection=config.name,
        )
        # ASVS 12.2.1: the FHIR resource/Bundle body is PHI, so a cleartext http egress to a
        # non-loopback host is refused even without credentials (loopback stays byte-identical).
        self._hop_guard = refuse_cleartext_egress(
            scheme,
            self.base_url,
            attested=attested,
            cleartext_accepted=accepted,
            cleartext_reason=accept_reason,
            connection=config.name,
        )
        # ASVS 4.1.5 (ADR 0018): opt-in detached-JWS signing; None = off (byte-identical). Built here so
        # a bad key fails loud at construction; the signature is minted in _post over the body bytes.
        self._signer: MessageSigner | None = signer_from_destination(config)
        # BACKLOG #5526 item 6, the FHIR twin (merge review of engine PR 3206, item 4): under the
        # Authorization name the signature would replace the configured or minted credential
        # _post writes before it.
        refuse_authorization_signer_beside_credential(
            None if self._signer is None else self._signer.header_name,
            s,
            digest=digest_selected,
            connection=config.name,
        )
        # ASVS 4.2.5: the detached-JWS headers are added after the URL/header gate above.
        # Message-independent, so they are bounded once here rather than on every send.
        enforce_signature_header_limits(self._signer, connector="FHIR destination")
        # ADR 0024 + #65: opt-in bearer-token auth — SMART (asymmetric JWT) OR OAuth2 client-credentials
        # (symmetric secret), unified behind the one bearer seam. None = off (byte-identical). Lazy import
        # breaks the rest <-> http_auth/smart cycle; built here so a bad key/secret/token_url fails loud.
        # The minted bearer is injected per-request in _post; the modes are mutually exclusive.
        from messagefoundry.transports.http_auth import bearer_provider_from_settings

        # ADR 0126: the token-endpoint call must ALSO traverse the proxy — thread the same ProxyConfig in.
        # #1660: and the instance [tls] trust-anchor policy, so the token hop verifies against the same
        # internal CA the delivery hop resolves below — it is resolved for the TOKEN host, which is
        # routinely a different authorization-server host from this FHIR base URL.
        self._token_provider = bearer_provider_from_settings(
            s, proxy=self._proxy, trust_anchor_policy=config.trust_anchor_policy
        )
        if self._token_provider is not None:
            # The bearer is injected per-request in _post, so the static-header cleartext check above
            # can't see it. Re-run the check treating the connection as credential-bearing, so an access
            # token never ships over cleartext http.
            refuse_cleartext_credentials(
                scheme,
                {**self._headers, "Authorization": "Bearer"},
                self.base_url,
                credentials=(),
                connection=config.name,
            )

        verify = bool_setting(s, "verify_tls", default=True)
        if verify:
            # #129 (ADR 0094): granular expiry-only relaxation — verify the chain's signatures + hostname
            # but tolerate an expired FHIR-server cert, and at least the other chain certificates' and a
            # CRL's validity windows (opt-in; default off = the shared verifying opener, byte-identical).
            # #1180 (ADR 0093): the client trust anchor for this https hop.
            anchor = http_family_trust_anchor(
                s, url=self.base_url, trust_anchor_policy=config.trust_anchor_policy
            )
            if scheme == "http":
                # The same refusal for an http url, worded so it does not say the hop verifies its
                # server: the opener makes no TLS connection to the partner (vault BACKLOG #5511).
                refuse_chain_check_on_os_roots(
                    anchor, cleartext=True, connection_kind="FHIR connection"
                )
            if allow_expired:
                self._opener: urllib.request.OpenerDirector = _expiry_relaxed_opener(
                    urllib.parse.urlsplit(self.base_url).hostname or "",
                    *proxy_handlers,
                    trust_anchor=anchor,
                )
            elif proxy_handlers or anchor.narrows:
                # A forward proxy → a per-connection verifying opener carrying it (never the shared one).
                # A narrowed trust anchor needs its own opener for the same reason.
                self._opener = _no_redirect_opener(*proxy_handlers, trust_anchor=anchor)
            else:
                self._opener = _shared_no_redirect_opener()
        else:
            # verify_tls=false makes the https hop MITM-able — a posture-keyed insecure hop (#200).
            guard = refuse_verify_off(
                scheme,
                self.base_url,
                connector="FHIR destination",
                connection=config.name,
                credentials=[*http_credentials_sent(ConnectorType.FHIR, s), *query_credentials],
                attested=attested,
            )
            if guard is not None:
                self._hop_guard = guard
            logger.warning(
                "FHIR destination %s has TLS verification DISABLED (verify_tls=false)",
                _redact_url(self.base_url),
            )
            self._opener = _insecure_opener(*proxy_handlers)
        # Vault BACKLOG #3533 item 6: a Handler's per-message headers meet the rule this hop's
        # static headers meet, at send.
        self._connection_name = config.name
        self._header_rule = dynamic_header_rule(scheme, self.base_url, verify_tls=verify)
        # #65: HTTP Digest — fold the challenge-answering handler into a per-connection opener (never the
        # shared one). None (default) → byte-identical. Mutually exclusive with a bearer provider.
        from messagefoundry.transports.http_auth import digest_handler_from_settings

        digest = digest_handler_from_settings(s, url=self.base_url)
        if digest is not None:
            # A bearer provider beside Digest was refused in refuse_http_digest_conflicts (#5529).
            if _is_shared_no_redirect_opener(self._opener):
                # _no_redirect_opener, not a bare build_opener: the bare form lets urllib fill in an
                # HTTPSHandler whose context the engine never names, so the forward-secrecy assertion
                # cannot reach this hop (ASVS 12.1.2).
                self._opener = _no_redirect_opener()
            self._opener.add_handler(digest)
        if verify:
            # #201 (ADR 0078 amendment): the verify-ON https hop validates the FHIR-server cert but does
            # no OCSP/CRL revocation — refuse an off-loopback production-PHI verified hop unless
            # revocation is attested or this hop's own opener checks a CRL (composes with #200).
            #
            # Last in __init__, below every statement that builds or replaces `self._opener`, and no
            # opener with tls_allow_expired: see refuse_unrevoked_verified_hop.
            refuse_unrevoked_verified_hop(
                scheme,
                self.base_url,
                connector="FHIR destination",
                revocation_attested=config.tls_revocation_attested,
                revocation_attested_reason=config.tls_revocation_attested_reason,
                opener=None if allow_expired else self._opener,
                expiry_relaxed=allow_expired,
                connection=config.name,
            )
        for found in query_credentials:
            logger.warning(
                "FHIR destination %s carries a credential in its conditional_query (%s). It is "
                "sent in the request URL or the If-None-Exist header, which the server or a proxy "
                "may log; see docs/SECURITY-LOOSENING.md (ASVS 14.2.1)",
                config.name,
                found,
            )

    def _build_headers(self, s: dict[str, Any]) -> dict[str, str]:
        """FHIR media type on Content-Type + Accept + static ``headers`` + optional bearer/basic auth."""
        media = "application/fhir+json"  # format is constrained to json in __init__ (XML deferred)
        headers: dict[str, str] = {"Content-Type": media, "Accept": media}
        extra = s.get("headers") or {}
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        token = s.get("bearer_token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        user, password = s.get("basic_user"), s.get("basic_password")
        if user and password:
            raw = f"{user}:{password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        return headers

    def _peek(self, payload: str) -> FhirPeek:
        """Cheap routing peek of the outgoing body. A non-FHIR body is a Handler bug → permanent
        dead-letter (a retry re-sends the same bad body)."""
        try:
            return FhirPeek.parse(payload)
        except FhirPeekError as exc:
            # A FhirPeekError's text is content-free; it says which refusal fired (a repeated key
            # is valid JSON, so "not parseable" alone would mislead the operator).
            raise NegativeAckError(
                f"outgoing FHIR body refused: {exc}", code="bad-body", permanent=True
            ) from exc

    def _resolve_request(self, payload: str) -> _FhirRequest:
        """Derive the method, url, extra per-request headers and any transaction wrapping from the
        interaction/conditional + the body.

        ResourceType/id/versionId are read from the outgoing body via FhirPeek. A missing required field
        is a permanent failure (retrying re-sends the same body). PHI-safe: errors name only the missing
        field, never the body.

        **An update never puts the resource id in the request URL** (vault BACKLOG #1965, ASVS 14.2.1,
        owner ruling R3). It resolves to a relative ``PUT {type}/{id}`` ENTRY with ``transaction`` set,
        and :meth:`_exchange` sends it as a one-entry ``transaction`` Bundle POSTed to the base, which
        the server processes as that update (https://hl7.org/fhir/R4B/http.html#transaction). The
        reasons and the site-facing consequences are stated once, in docs/CONNECTIONS.md, "An update
        keeps the resource id out of the URL". The one exception is ``update_url_form="path"``, an
        operator's listed loosening (vault BACKLOG #2550), which resolves to the plain
        ``PUT {base}/{type}/{id}`` with any ETag in the ``If-Match`` header."""
        base = self.base_url.rstrip("/")
        if self.interaction in _BUNDLE_INTERACTIONS:
            # The body is itself a Bundle; _exchange screens its entries (vault BACKLOG #2804).
            return _FhirRequest("POST", base, {})

        peek = self._peek(payload)
        resource_type = peek.resource_type
        if not resource_type:
            raise NegativeAckError(
                "outgoing FHIR body has no resourceType", code="no-resource-type", permanent=True
            )
        _reject_control_chars(resource_type, "resourceType")  # it flows into the URL path
        # Grammar-gate the message-derived type so a crafted resource can't smuggle path metacharacters
        # ('/', '..', '?', '#') into the path and redirect the write to another resource/operation.
        _validate_path_token(resource_type, _FHIR_TYPE_RE, "resourceType")
        type_seg = urllib.parse.quote(resource_type, safe="")  # defense-in-depth percent-encode

        if self.conditional == "conditional-update":
            return _FhirRequest("PUT", f"{base}/{type_seg}?{self.conditional_query}", {})
        if self.conditional == "if-none-exist":
            return _FhirRequest(
                "POST",
                f"{base}/{type_seg}",
                {"If-None-Exist": self.conditional_query or ""},
            )
        if self._is_update:  # update, or if-match; decided once in __init__
            interaction_headers: dict[str, str] = {}
            if self.conditional == "if-match":
                version_id = self._version_id(peek)
                if not version_id:
                    raise NegativeAckError(
                        "FHIR if-match requires the resource's meta.versionId",
                        code="no-version-id",
                        permanent=True,
                    )
                _reject_control_chars(version_id, "meta.versionId")  # it flows into the ifMatch
                # versionId is an id-typed FHIR value: gate it to the id grammar so it can't break
                # out of the W/"..." ETag (an ETag is not a place to encode, so reject).
                _validate_path_token(version_id, _FHIR_ID_RE, "meta.versionId")
                interaction_headers["If-Match"] = f'W/"{version_id}"'
            entry_url = f"{type_seg}/{urllib.parse.quote(self._require_id(peek), safe='')}"
            if self._path_form:  # vault BACKLOG #2550: the plain PUT, a listed loosening
                return _FhirRequest("PUT", f"{base}/{entry_url}", interaction_headers)
            return _FhirRequest("PUT", entry_url, interaction_headers, transaction=True)
        return _FhirRequest("POST", f"{base}/{type_seg}", {})  # create (default)

    @staticmethod
    def _require_id(peek: FhirPeek) -> str:
        if not peek.id:
            raise NegativeAckError(
                "FHIR update requires the resource id", code="no-id", permanent=True
            )
        # It flows into the entry's request.url, which the SERVER resolves as a path relative to the
        # base, or, in the path form (vault BACKLOG #2550), into the HTTP request path itself. The same
        # path gates serve both.
        _reject_control_chars(peek.id, "resource id")
        # Grammar-gate the message-derived id so '../$reindex'-style traversal can't redirect the write.
        # The path-id pattern also refuses '.' and '..', which a path resolver reads as this level or
        # the parent: 'Patient/..' would aim the write at the base.
        _validate_path_token(peek.id, _FHIR_PATH_ID_RE, "resource id")
        return peek.id

    @staticmethod
    def _version_id(peek: FhirPeek) -> str | None:
        meta = peek.obj.get("meta")
        if isinstance(meta, dict):
            version_id = meta.get("versionId")
            if isinstance(version_id, str) and version_id:
                return version_id
        return None

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | ReplyBodyDropped | None:
        # The hop first (zero I/O; _post repeats it). A hop no longer permitted is the connection's
        # fault and stops the lane with the row kept. Judged after any per-message refusal below,
        # it would dead-letter the row instead (Lander finding 6 on engine PR 2576).
        if self._hop_guard is not None:
            self._hop_guard.assert_delivery_url(self.base_url, connector="FHIR")
        request, extra_headers = self._request_for(payload, metadata)
        # urllib is blocking — keep it off the event loop (the delivery worker awaits this). The
        # transaction wrap and its reply parse ride the same thread: both scale with the body.
        body, status, headers, entry_outcome = await asyncio.to_thread(
            self._exchange, payload, request, extra_headers
        )
        # A non-2xx already raised inside _post (transient retry / permanent dead-letter). Here status is
        # 2xx: FHIR treats a 2xx as delivered (a returned OperationOutcome is captured, not an error).
        if isinstance(body, ReplyBodyDropped):
            # A plain write with capture off: delivered, and the worker records the drop on the
            # message (vault BACKLOG #3040 item 5).
            return body
        if not self.capture_response:
            return None
        if not body:
            return DeliveryResponse(
                body="", outcome="no_reply", detail=f"HTTP {status}", headers=headers
            )
        outcome = entry_outcome if entry_outcome is not None else _capture_outcome(body)
        return DeliveryResponse(
            body=body, outcome=outcome, detail=f"HTTP {status}", headers=headers
        )

    def _request_for(
        self, payload: str, metadata: Mapping[str, str] | None
    ) -> tuple[_FhirRequest, dict[str, str]]:
        """The resolved request and its extra headers, as :meth:`send` and :meth:`check_send` derive
        them from the body and the message's metadata. Pure, and raises the same refusals."""
        request = self._resolve_request(payload)
        # #68: fold this message's dynamic http.header.* entries into the per-request headers, MERGED
        # OVER the static ones but UNDER the connector's interaction headers (If-Match/If-None-Exist),
        # which are semantically required and must win. Pure; None gives none, byte-identical.
        dynamic_headers = outbound_headers_from_metadata(metadata)
        if self._header_rule is not None:
            # Only the Handler's headers: request.headers are the connector's own interaction headers.
            refuse_held_dynamic_headers(
                dynamic_headers,
                rule=self._header_rule,
                connector="FHIR destination",
                connection=self._connection_name,
            )
        return request, {**dynamic_headers, **request.headers}

    def check_send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        """The refusals :meth:`send` makes before it posts (vault BACKLOG #2829): the body's peek
        and path gates, the per-message headers, a Bundle the entry allow-lists do not cover, a
        body, or the transaction wrapping an update, its ``encoding`` cannot carry, and the
        send-time length gate over the message-derived URL and headers. No bearer or signature is
        minted, so the gate's arm over a minted credential is not here."""
        request, extra_headers = self._request_for(payload, metadata)
        if self._entry_screen is not None:
            _screen_bundle(payload, self.interaction, self._entry_screen)
        if request.transaction:
            base = self.base_url.rstrip("/")
            conditionals = {**self._static_conditionals, **extra_headers}
            sent_headers, body = _as_transaction(base, request, conditionals, payload)
            url = base
        else:
            sent_headers, body, url = extra_headers, payload, request.url
        encode_wire_body(body, self.encoding, transport="FHIR")
        enforce_send_time_length_limits(
            url,
            {**self._headers, **sent_headers},
            connector=f"FHIR {_redact_url(self.base_url)}",
            url_is_message_derived=True,
            message_header_names=frozenset(sent_headers) - self._connector_header_names,
        )

    def _exchange(
        self, payload: str, request: _FhirRequest, extra_headers: dict[str, str]
    ) -> tuple[str | ReplyBodyDropped, int, dict[str, str], str | None]:
        """Send one resolved request; the last element is the capture outcome of a wrapped update's
        reply, or ``None``. An update goes out as a one-entry ``transaction`` (vault BACKLOG #1965)
        and its reply is unwrapped; everything else goes to ``_post`` as resolved. A ``transaction``
        or ``batch`` connection's Bundle is screened first (vault BACKLOG #2804); the screen parses
        the whole body, so it runs here, on the worker thread."""
        if self._entry_screen is not None:
            _screen_bundle(payload, self.interaction, self._entry_screen)
        if not request.transaction:
            return (*self._post(payload, request.method, request.url, extra_headers), None)
        base = self.base_url.rstrip("/")
        # Static, then per-message, then the connector's own: the precedence a PUT had.
        outer, bundle = _as_transaction(
            base, request, {**self._static_conditionals, **extra_headers}, payload
        )
        body, status, headers = self._post(bundle, "POST", base, outer, wrapped=True)
        captured, outcome = _unwrap_transaction_reply(body, headers, self.capture_response_headers)
        return body, status, captured, outcome

    async def test_connection(self) -> None:
        await asyncio.to_thread(self._probe)

    def _probe(self) -> None:
        # Reachability only: a GET of the FHIR base metadata (CapabilityStatement) reaches the server
        # without POSTing a resource. Any HTTP response means the host answered; 401/403 means the
        # configured credentials would be rejected. Connection/DNS/TLS/timeout always fails.
        # BACKLOG #2196: the hop re-check _post runs, before the bearer is minted below.
        assert_probe_hop(self._hop_guard, self.base_url, connector="FHIR")
        url = f"{self.base_url.rstrip('/')}/metadata"
        headers = self._headers
        if self._token_provider is not None:
            # Acquire a real SMART token so reachability reflects the actual credentials. BACKLOG
            # #5795: a token request that cannot be built is a classified DeliveryError, and a
            # NegativeAckError from the token hop (a refused Digest challenge) is retyped to one,
            # since a probe raises only a plain DeliveryError, as the REST probe does.
            try:
                bearer = mint_bearer(
                    self._token_provider.access_token,
                    f"FHIR {_redact_url(self.base_url)} probe",
                    probe=True,
                )
            except NegativeAckError as exc:
                raise DeliveryError(str(exc)) from exc
            headers = {**self._headers, "Authorization": f"Bearer {bearer}"}
        try:
            req = urllib.request.Request(  # noqa: S310  # nosec B310 — scheme constrained to http(s) in __init__
                url, headers=headers, method="GET"
            )
        except ValueError as exc:
            # BACKLOG #5795: classified as the open's ValueError arm below classifies it.
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} rejected an invalid request value"
            ) from exc
        # ASVS 4.2.5: this probe MINTS a real bearer above (so reachability reflects the actual
        # credentials), and that token is the one value the construction gate could not see -- the URL
        # and the static headers were already bounded there. Gated here so an operator's "test
        # connection" fails with the real reason rather than an opaque wire error. The SOAP probe
        # mints and gates the same way (BACKLOG #5526).
        try:
            enforce_send_time_length_limits(
                req.full_url,
                headers,
                connector=f"FHIR {_redact_url(self.base_url)} probe",
                minted_credential_names=(
                    frozenset({"Authorization"})
                    if self._token_provider is not None
                    else frozenset()
                ),
            )
        except NegativeAckError as exc:
            if exc.credential_fault and self._token_provider is not None:
                self._token_provider.invalidate()
            raise DeliveryError(str(exc)) from exc  # BACKLOG #5795: as the REST probe retypes it
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                # ASVS 15.2.2: the probe body is discarded, but draining it unbounded would let a
                # reachability check be turned into a memory exhaustion. A CapabilityStatement is the
                # largest honest reply here and sits far under the 16 MiB ceiling.
                drain_bounded(resp, connector=f"{self._hop} probe")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise DeliveryError(
                    f"FHIR {_redact_url(self.base_url)} returned HTTP {exc.code} (check credentials)"
                ) from exc
            return  # any other status (the host answered) → reachable
        except urllib.error.URLError as exc:
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} unreachable: {exc.reason}"
            ) from exc
        except HttpAuthError as exc:
            # BACKLOG #2323: as in _post, with the fixed text on the DeliveryError a probe raises.
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} {AUTH_CHALLENGE_REFUSED}"
            ) from exc
        except (ValueError, http.client.InvalidURL) as exc:
            # BACKLOG #1793: classified like _post's arm, so the probe reply carries no urllib text.
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} rejected an invalid request value"
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise DeliveryError(f"FHIR {_redact_url(self.base_url)} failed: {exc}") from exc
        except EgressReplyError:
            # BACKLOG #2052: a refused reply head is an HTTPException too. It is already a
            # retryable DeliveryError with a fixed reason, so it passes through unchanged.
            raise
        except http.client.HTTPException as exc:
            # BACKLOG #2058: as in _post, so the probe reply names the class and nothing else.
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} sent a malformed HTTP reply "
                f"({type(exc).__name__})"
            ) from exc

    @overload
    def _post(
        self,
        payload: str,
        method: str,
        url: str,
        extra_headers: dict[str, str],
        *,
        wrapped: Literal[True],
    ) -> tuple[str, int, dict[str, str]]: ...

    @overload
    def _post(
        self,
        payload: str,
        method: str,
        url: str,
        extra_headers: dict[str, str],
        *,
        wrapped: bool = False,
    ) -> tuple[str | ReplyBodyDropped, int, dict[str, str]]: ...

    def _post(
        self,
        payload: str,
        method: str,
        url: str,
        extra_headers: dict[str, str],
        *,
        wrapped: bool = False,
    ) -> tuple[str | ReplyBodyDropped, int, dict[str, str]]:
        # ``wrapped``: the payload is the one-entry transaction _exchange built around an update,
        # so the caller reads the reply for the entry status (vault BACKLOG #2180).
        # #200 (ADR 0092 decision 4): zero-I/O send-time re-assertion of a permitted insecure hop before
        # a byte crosses. ``url`` is a per-message write path but its host is always the base_url host, so
        # a None guard (secure/loopback base) is byte-identical.
        if self._hop_guard is not None:
            # BACKLOG #2989: classified, so a refusal does not leave _post as a raw ValueError.
            self._hop_guard.assert_delivery_url(self.base_url, connector="FHIR")
        data = encode_wire_body(payload, self.encoding, transport="FHIR")
        headers = {**self._headers, **extra_headers}
        if self._token_provider is not None:
            # ADR 0024: a fresh SMART bearer per request, acquired off-loop past the queue boundary (a
            # retry re-mints — re-run purity holds). Overrides any static bearer_token. BACKLOG
            # #5795: a token request that cannot be built is a configuration fault.
            bearer = mint_bearer(
                self._token_provider.access_token, f"FHIR {_redact_url(self.base_url)}"
            )
            headers["Authorization"] = f"Bearer {bearer}"
        if self._signer is not None:
            # ASVS 4.1.5 (ADR 0018): detached JWS over the body bytes, minted off-loop past the queue
            # boundary so a retry re-mints it (re-run purity holds).
            headers = {**headers, **self._signer.signature_headers(data)}
        # ASVS 4.2.5: FHIR is the one destination whose URL is genuinely per-message -- _resolve_request
        # builds it from the resource type (the id left the URL with vault BACKLOG #1965, bar #2550's
        # path form), and _FHIR_TYPE_RE bounds the type's grammar but not its LENGTH. The construction
        # gate only ever saw base_url, so without this a crafted resourceType ships an unbounded
        # request line. Placed before the try below because these raise NegativeAckError/DeliveryError,
        # which its handlers deliberately do not catch.
        try:
            enforce_send_time_length_limits(
                url,
                headers,
                connector=f"FHIR {_redact_url(self.base_url)}",
                url_is_message_derived=True,
                message_header_names=frozenset(extra_headers) - self._connector_header_names,
                minted_credential_names=(
                    frozenset({"Authorization"})
                    if self._token_provider is not None
                    else frozenset()
                ),
            )
        except NegativeAckError as exc:
            if exc.credential_fault and self._token_provider is not None:
                self._token_provider.invalidate()
            raise
        try:
            req = urllib.request.Request(  # noqa: S310  # nosec B310 — scheme constrained to http(s) in __init__
                url,
                data=data,
                headers=headers,
                method=method,
            )
            with self._opener.open(req, timeout=self.timeout) as resp:
                # ASVS 15.2.2: bounded on the socket read. A FHIR write returns the created resource
                # or an OperationOutcome, both orders of magnitude under the 16 MiB ceiling.
                # vault BACKLOG #2180: the status here is 2xx, so an over-cap body must not
                # re-send. What it does instead depends on who reads the body. A plain write with
                # capture off has no reader, so it is delivered and the body dropped. The other
                # two cases are a permanent refusal. A wrapped update's reply is read for the
                # entry status, so without it the outcome is unknown. With capture on the reply
                # is stored and may be passed on.
                # The owner ruling of 2026-10-05 names that principle and not these two refusals.
                # Refusing them is a reading of the ruling made when this was built, and the
                # owner may reverse that reading. The ruling's own wording covers the plain write
                # with capture off.
                body = read_2xx_reply_text(
                    resp,
                    connector=self._hop,
                    encoding=self.encoding,
                    body_is_needed=wrapped or self.capture_response,
                )
                status = int(getattr(resp, "status", 200))
                # #154: capture only the allow-listed response headers (empty allow-list → {}).
                headers_out = capture_response_headers(
                    getattr(resp, "headers", None), self.capture_response_headers
                )
                return body, status, headers_out
        except urllib.error.HTTPError as exc:
            try:
                # ASVS 15.2.2: the error body is bounded too. It is only ever read to CLASSIFY the
                # non-2xx, so an over-cap one is logged and dropped rather than raised: the delivery
                # already fails below on the status, and raising here would swap a classified
                # failure for an unclassified one.
                body = read_bounded_text(
                    exc,
                    connector=f"{self._hop} error body",
                    encoding=self.encoding,
                )
            except EgressReplyError as refused:
                # The FAMILY, not just the byte bound: a truncated error body is equally unusable
                # and equally worth a named warning. Catching only the member once sent the rest
                # of the family to a bare `except Exception` that logged nothing.
                logger.warning(
                    "%s returned an HTTP %s %s; classifying on the status alone",
                    self._hop,
                    exc.code,
                    refused_error_body_phrase(refused, "error body"),
                )
                body = ""
            except (OSError, ValueError, http.client.HTTPException) as failed:
                # BACKLOG #5910: what a socket read can raise, named so it logs as a failed read.
                # By class only: no reply byte.
                logger.warning(
                    "%s returned an HTTP %s error body the read failed on (%s); classifying on "
                    "the status alone",
                    self._hop,
                    exc.code,
                    type(failed).__name__,
                )
                body = ""
            except Exception as failed:  # noqa: BLE001 - a body we can't read becomes status-only
                # Anything else, a defect included, still falls through to the status, as before
                # BACKLOG #5910: a 5xx stays retryable and a 401 still invalidates the token,
                # rather than the raise reaching the delivery worker as an internal error. Logged
                # by class only: the exception text could carry reply bytes.
                logger.warning(
                    "%s returned an HTTP %s error body the read raised an unexpected %s on; "
                    "classifying on the status alone",
                    self._hop,
                    exc.code,
                    type(failed).__name__,
                )
                body = ""
            if self._token_provider is not None and exc.code == 401:
                # ADR 0024: the SMART token may have expired between mint and use — drop it and retry
                # with a fresh one (transient). A 403 stays permanent (an authz/scope denial a re-mint
                # won't fix; classified below). PHI/secret-safe: redacted url only, never the body.
                self._token_provider.invalidate()
                raise DeliveryError(
                    f"FHIR {_redact_url(self.base_url)} returned HTTP 401; refreshing SMART token"
                ) from exc
            # Non-2xx: _classify_fhir always returns a failure here (None only on 2xx). Raised for BOTH
            # capturing and non-capturing — a non-2xx is a transport/server failure, not a captured reply.
            raise (
                _classify_fhir(exc.code, body)
                or DeliveryError(f"FHIR endpoint answered HTTP {exc.code}")
            ) from exc
        except urllib.error.URLError as exc:  # DNS / connection refused / TLS / timeout
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} unreachable: {exc.reason}"
            ) from exc
        except HttpAuthError as exc:
            # BACKLOG #2323: a refused Digest challenge is the connection's fault, not this
            # message's. Before the ValueError arm, which it would otherwise match.
            raise auth_challenge_refused(f"FHIR {_redact_url(self.base_url)}") from exc
        except (ValueError, http.client.InvalidURL) as exc:
            # Backstop for an illegal request value urllib rejects (a CRLF in a header/URL that slipped
            # past the control-char guard; a conditional_query urllib would refuse is refused at
            # construction since BACKLOG #5911) — a permanent failure (a retry re-sends the same
            # body), never an escaping internal error. PHI-safe: redacted url only.
            #
            # InvalidURL is named EXPLICITLY because it is not a ValueError: its MRO is
            # InvalidURL -> HTTPException -> Exception, so it is neither a ValueError nor an OSError
            # and matched none of the arms here — including this one, which was written for exactly
            # the CRLF-in-a-URL case it raises. Without it the URL limb escapes send() as an
            # unhandled internal error instead of the classified permanent dead-letter above.
            raise NegativeAckError(
                f"FHIR {_redact_url(self.base_url)} rejected an invalid request value",
                code="bad-request-value",
                permanent=True,
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise DeliveryError(f"FHIR {_redact_url(self.base_url)} failed: {exc}") from exc
        except EgressReplyError:
            # BACKLOG #2052: a refused reply head is an HTTPException too. It is already a
            # retryable DeliveryError with a fixed reason, so it passes through unchanged.
            raise
        except http.client.HTTPException as exc:
            # BACKLOG #2058: BadStatusLine and LineTooLong are neither OSError nor URLError, so they
            # escaped send() as an internal error. Named by class only: the text can echo reply
            # bytes. Last, so InvalidURL stays permanent and RemoteDisconnected keeps its wording.
            raise DeliveryError(
                f"FHIR {_redact_url(self.base_url)} sent a malformed HTTP reply "
                f"({type(exc).__name__})"
            ) from exc


register_destination(ConnectorType.FHIR, FhirDestination)


# --- handler-callable live FHIR read (fhir_lookup, ADR 0043) ------------------
# The read-side mirror of DatabaseLookupExecutor: a GET-only executor reused by the RegistryRunner from
# the graph's FhirLookup specs. It reuses rest.py's hardened opener (TLS-verifying, no-redirect — a 3xx
# can't divert a PHI-bearing read to another host; ASVS 15.3.2), the SMART bearer (ADR 0024), and the
# pure parsing/fhir/ codec to parse the reply. Read-only is STRUCTURAL: it builds only a GET (no verb, no
# body), so a Handler cannot mutate the FHIR server through it (FHIR writes stay on FhirDestination).


def _encode_search_params(params: FhirSearchParams) -> str:
    """Encode a structured search into a URL query string, at **both** layers.

    **The URL layer: percent-encoding.** A value can never inject an extra FHIR search *parameter*
    (CWE-88 argument injection, ASVS 1.2.2). ``urlencode(quote_via=quote, safe="")`` encodes **every**
    reserved char in each key/value, so an ``&``/``=``/``#`` in a value becomes ``%26``/``%3D``/``%23``
    and the server parses back exactly the parameters this function was handed — one value stays one
    value. A ``list`` value becomes repeated params (``identifier=a&identifier=b``), which FHIR reads as
    an AND. Returns ``""`` for empty ``params`` (a search of the whole resource type).

    **The FHIR value layer: percent-encoding does not neutralise ``,`` ``|`` ``$``, so the value's
    KIND decides what happens to them** (BACKLOG #1243). A server percent-decodes first and *then*
    reads FHIR's syntax inside the decoded value, so a decode re-forms those separators with their
    meaning live. :func:`~messagefoundry.fhirsearch.resolve_search_pairs` therefore resolves each value
    by kind before it is encoded here, and **refuses** rather than escapes: a plain ``str`` carrying
    one of the three raises, a :class:`~messagefoundry.fhirsearch.FhirToken` splits the system and code
    halves, and a :class:`~messagefoundry.fhirsearch.FhirRaw` is author syntax and rides through. The
    vocabulary, the specification citations and why it refuses live once, on
    :mod:`messagefoundry.fhirsearch` — read that module before passing message data into ``params``."""
    return urllib.parse.urlencode(
        resolve_search_pairs(params), quote_via=urllib.parse.quote, safe=""
    )


def _resolve_read_url(
    base: str,
    query: str,
    params: FhirSearchParams | None = None,
) -> str:
    """Build a read-only ``GET`` URL from a ``FhirLookup`` ``query``: a read-by-id (``"Patient/123"``) or a
    path-only search (``"Patient"``) plus structured ``params``.

    Grammar-gates the resource-type and id **path segments** to the FHIR token/id grammars (the same gate
    ``FhirDestination`` applies to a write path, CWE-918): a crafted query can't smuggle ``/``, ``..``,
    ``#``, ``@`` (or a leading ``/`` / absolute URL) into the path and redirect the read to another
    resource/operation — or off the allow-listed host.

    **There is exactly one search form, and it is encoded by construction** (ASVS 1.2.2, BACKLOG #1243).
    Every value goes through :func:`_encode_search_params`, which holds the URL layer by percent-encoding
    and the FHIR value layer by resolving each value's kind — see that function's docstring before
    passing message-derived data. A ``?``-query in ``query`` is **refused**: the flat author-encoded
    form was removed rather than gated behind a setting, because a setting leaves the unencoded sink one
    config edit away and closes the requirement on a default instead of on the absence of the sink.

    A read-by-id keeps the id in the path, outside vault BACKLOG #1965's scope; docs/CONNECTIONS.md,
    "An update keeps the resource id out of the URL", says why.

    Raises a PHI-safe ``ValueError`` (it names only the offending shape/segment, never the query's
    parameter values)."""
    raw = query.strip()
    if not raw:
        raise ValueError("FHIR read query is empty")
    path_part, sep, search_part = raw.partition("?")
    segments = path_part.split("/")
    if not (1 <= len(segments) <= 2):
        # Only {ResourceType} or {ResourceType}/{id} — never a nested/operation path.
        raise ValueError("FHIR read path must be 'ResourceType' or 'ResourceType/id'")
    resource_type = segments[0]
    if not _FHIR_TYPE_RE.match(resource_type):
        raise ValueError("FHIR read resourceType is not a valid FHIR token")
    type_seg = urllib.parse.quote(resource_type, safe="")
    path = type_seg
    if len(segments) == 2:
        resource_id = segments[1]
        if not _FHIR_PATH_ID_RE.match(resource_id):  # also refuses an id of only dots
            raise ValueError("FHIR read id is not a valid FHIR id")
        path = f"{type_seg}/{urllib.parse.quote(resource_id, safe='')}"
    url = f"{base.rstrip('/')}/{path}"
    if sep:
        # The flat '?'-query is GONE (BACKLOG #1243). It appended the caller's string unencoded, and the
        # three-shape screen that used to stand here ('#', a second '?', a decoded control char) was the
        # statement of the shortfall, not a control -- its own comment said it declined to touch the
        # '&'/'='/'|' separators that carry the injection. PHI-safe: names the shape only, never the query.
        raise ValueError(
            "FHIR read: a '?'-query is not supported; pass search parameters via params="
        )
    if params is not None:
        encoded = _encode_search_params(params)
        return f"{url}?{encoded}" if encoded else url
    return url


def _mint_bearer(token: Any, prefix: str) -> str:
    """Mint the SMART bearer for a lookup, raising :class:`FhirLookupError` if the mint fails.

    The mint runs before the GET's own ``try``. The provider raises ``DeliveryError`` for a failed
    mint: a refused or unreachable endpoint, an unparseable reply, or a refused reply body (an
    ``EgressReplyError``, or, for a 2xx reply in a content coding, the ``token-reply-coded``
    ``NegativeAckError`` of BACKLOG #5910; both are subclasses). It can raise ``ValueError`` for a
    request it cannot build or encode; an over-length configured value is refused when the provider
    is built instead (BACKLOG #5800). Neither is a lookup error, so a Handler that caught ``FhirLookupError``
    missed it (BACKLOG #1980). The ``DeliveryError`` text names the redacted token URL and a status
    or reason, or, for a refused reply body, only the fixed hop label (BACKLOG #2060). It never
    carries the client assertion or the reply body, so it is echoed like
    the sibling mappings. The ``ValueError`` is summarised with a fixed message."""
    from messagefoundry.config.fhir_lookup import FhirLookupError

    try:
        bearer: str = token.access_token()
    except DeliveryError as exc:
        raise FhirLookupError(f"{prefix}: {exc}") from exc
    except ValueError as exc:
        raise FhirLookupError(
            f"{prefix}: the SMART token request could not be built (check smart_token_url and the "
            "proxy credential)"
        ) from exc
    return bearer


def _bounded_lookup_request(url: str, headers: dict[str, str], label: str) -> None:
    """:func:`enforce_outbound_length_limits` for a ``FhirLookup``, its refusal named by
    :func:`hop_name_prefix` (BACKLOG #8299 item 9)."""
    try:
        enforce_outbound_length_limits(url, headers)
    except ValueError as exc:
        raise ValueError(f"{hop_name_prefix(label)}FhirLookup {exc}") from exc


class _LookupPlan(NamedTuple):
    """What :meth:`FhirLookupExecutor._planned` settles for one lookup before any is built."""

    url: str
    scheme: str
    headers: dict[str, str]
    timeout: float
    attested: bool
    accepted: bool
    reason: str | None
    revocation_attested: bool
    revocation_reason: str | None
    #: The read hop's trust anchor, resolved here, and chain-checked here for an http url only;
    #: an https url's chain check runs when the build loop builds its opener. ``None`` with
    #: verify_tls off.
    anchor: TrustAnchor | None


class FhirLookupExecutor:
    """GET-only executor for handler-callable **live** FHIR reads (``fhir_lookup``, ADR 0043).

    Built by the :class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner` from the graph's
    ``FhirLookup`` specs (``env()``-resolved + ``[egress].allowed_http``-checked by the runner). For each
    named connection it builds the hardened opener (TLS-verifying, no-redirect), the request headers, and
    an optional SMART Backend Services token provider (the same provider/cache/401-invalidate the FHIR
    outbound uses). :meth:`read` issues a read-by-id / search ``GET`` **off the event loop** and returns
    the parsed result as a plain dict (a resource, or a searchset ``Bundle``); the Handler reads it via the
    pure ``parsing/fhir/`` codec.

    **PHI/secret-safe:** an error names only routing-safe identifiers (connection, HTTP status, an
    ``OperationOutcome`` issue code, a redacted host) — never the returned body, the query's parameter
    values, or the SMART token."""

    def __init__(
        self,
        connections: Mapping[str, Mapping[str, Any]],
        *,
        egress: EgressSettings,
        trust_anchor_policy: TrustAnchorPolicy | None = None,
        failed: Mapping[str, str] | None = None,
        warn_query_credentials: bool = True,
    ) -> None:
        # `egress` is required and every connection is checked against it before anything is built,
        # so no caller can construct an executor that reads from an unchecked host (vault BACKLOG #2605).
        # `warn_query_credentials` drops only the warning, never a refusal (vault BACKLOG #2910).
        from messagefoundry.transports.egress import check_fhir_lookup_allowed

        # Vault BACKLOG #3008: the lookups the runner could not build at start, name -> reason. Each
        # is isolated like a lane: no opener exists for it, and every read or probe on it is refused
        # before anything is sent.
        self._failed: dict[str, str] = dict(failed or {})

        for cname, s in connections.items():
            check_fhir_lookup_allowed(
                cname, s, egress, warn_query_credentials=warn_query_credentials
            )
        # connections: name -> already-env-resolved settings (the runner substitutes env() first).
        # trust_anchor_policy (#1180, ADR 0093): the instance [tls] client anchor policy, threaded by
        # the runner. A FhirLookup connection has no Destination to carry it (unlike every other
        # HTTP-family hop), which is why this executor's opener map could not name an internal CA at
        # all. `None` (a direct test build) = the OS trust store, byte-identical.
        from messagefoundry.transports.smart import (
            smart_auth_configured,
            token_provider_from_settings,
        )

        # BACKLOG #5911, #8299 items 2, 3 and 9: the checks _planned runs, for every lookup, come
        # before any lookup is built, so a lookup one of them refuses leaves no hop-gate crossing
        # record (#5529). A refusal later in the loop below, from a check _planned does not run,
        # still can leave one, from the failing lookup itself or from a lookup built before it.
        planned = {
            cname: self._planned(cname, raw, trust_anchor_policy)
            for cname, raw in connections.items()
        }
        self._base: dict[str, str] = {}
        self._headers: dict[str, dict[str, str]] = {}
        self._timeout: dict[str, float] = {}
        self._encoding: dict[str, str] = {}
        self._opener: dict[str, urllib.request.OpenerDirector] = {}
        self._token: dict[str, Any] = {}  # name -> SmartBackendTokenProvider | None
        # #200 (ADR 0092): per-connection send-time guard, re-asserted (zero I/O) before each GET
        # (decision 4), the probe's included (BACKLOG #2059).
        self._hop_guard: dict[str, InsecureHopGuard | None] = {}
        # BACKLOG #2059: reads the Handler bridge stopped waiting for, per connection, while their
        # thread is still running. See abandon(). Touched from worker threads and the loop, so locked.
        self._abandoned: dict[str, list[concurrent.futures.Future[Any]]] = {}
        self._abandoned_lock = threading.Lock()
        for cname, raw in connections.items():
            s = dict(raw)
            # The name every audit record and refusal for this lookup renders. Prefixed because lookups
            # are their own namespace: an outbound and a lookup may share a name, and the records must
            # still tell them apart. The same prefix the loosening reports use (accepted_cleartext_hops).
            label = fhir_lookup_record_name(cname)
            plan = planned[cname]
            url, scheme, headers = plan.url, plan.scheme, plan.headers
            attested, lk_accepted, lk_reason = plan.attested, plan.accepted, plan.reason
            self._base[cname] = url
            self._timeout[cname] = plan.timeout
            self._encoding[cname] = str(s.get("encoding", "utf-8"))
            smart = smart_auth_configured(s)
            # BACKLOG #112/#127/#128 (ADR 0126): per-connection forward/egress proxy for the read hop AND
            # the SMART token endpoint (None → byte-identical). Bypass resolved per target host (#128).
            # BACKLOG #5911, vault #8299 item 5: a SMART lookup meets the outbounds' early refusal
            # of a Digest web proxy on its https token hop, so the refusal comes before this
            # lookup's proxy credential crossing is judged and recorded. A lookup builds SMART only,
            # so the OAuth2 settings beside it, which name no provider it builds, are set aside.
            # They are set aside for the route alone: the early refusal reads which provider the
            # settings configure, and two configured providers would make it pass.
            proxy = egress_route_from_settings(
                {k: v for k, v in s.items() if not k.startswith("oauth2_")} if smart else s,
                dest_scheme=scheme,
                cleartext_accepted=lk_accepted,
                cleartext_reason=lk_reason,
                connection=label,
                builds_token_hop=smart,
            )
            proxy_dest = proxy.for_host(url) if proxy is not None else None
            proxy_handlers = proxy_dest.opener_handlers() if proxy_dest is not None else ()
            if proxy_dest is not None:
                headers.update(proxy_dest.auth_headers())  # pre-emptive Proxy-Authorization (0126)
                # ASVS 4.2.5: _planned bounded the static url and headers; this bounds the header
                # just added, after the proxy route's gate.
                _bounded_lookup_request(url, headers, label)
            # The read sends Authorization (static or SMART) — refuse it over cleartext http.
            # BACKLOG #8299 item 4: judged before the SMART provider is built, so a lookup this
            # refuses builds no token hop. smart_auth_configured is the provider's own switch.
            check_headers = {**headers, "Authorization": "Bearer"} if smart else headers
            refuse_cleartext_credentials(
                scheme,
                check_headers,
                url,
                credentials=http_credentials_sent(
                    ConnectorType.FHIR,
                    s,
                    lookup=True,
                    cleartext=True,
                    proxied=hop_reaches_a_proxy(proxy_dest, proxy_handlers, url),
                ),
                connection=label,
            )
            # #1660: the SMART token hop takes the same instance [tls] anchor policy the read hop
            # resolves below, against the TOKEN host rather than this lookup's base URL.
            token = token_provider_from_settings(
                s, proxy=proxy, trust_anchor_policy=trust_anchor_policy
            )
            # ASVS 12.2.1: a cleartext read pulls the PHI resource/searchset back over the wire, so a
            # cleartext http read to a non-loopback host is refused too (loopback stays byte-identical).
            self._hop_guard[cname] = refuse_cleartext_egress(
                scheme,
                url,
                attested=attested,
                cleartext_accepted=lk_accepted,
                cleartext_reason=lk_reason,
                connection=label,
            )
            self._headers[cname] = headers
            self._token[cname] = token
            lookup_anchor = plan.anchor
            if lookup_anchor is not None:
                self._opener[cname] = (
                    _no_redirect_opener(*proxy_handlers, trust_anchor=lookup_anchor)
                    if proxy_handlers or lookup_anchor.narrows
                    else _shared_no_redirect_opener()
                )
                # BACKLOG #2193 (ADR 0173): the read hop verifies the FHIR server's certificate, but
                # stdlib ssl checks no OCSP or CRL, so a revoked certificate would still be accepted on
                # the hop that pulls patient data back. Called AFTER the opener, and handed it, so a
                # [tls].crl_file that reached THIS lookup's own context relaxes the refusal and a
                # lookup the CRL never reached keeps it (BACKLOG #2188).
                refuse_unrevoked_verified_hop(
                    scheme,
                    url,
                    connector=f"FhirLookup {cname!r}",
                    revocation_attested=plan.revocation_attested,
                    revocation_attested_reason=plan.revocation_reason,
                    opener=self._opener[cname],
                    connection=label,
                    description="sends read requests over verified https, with no certificate "
                    "revocation checking,",
                )
            else:
                # verify_tls=false makes the https hop MITM-able — a posture-keyed insecure hop (#200).
                guard = refuse_verify_off(
                    scheme,
                    url,
                    connector=f"FhirLookup {cname!r}",
                    connection=label,
                    credentials=http_credentials_sent(ConnectorType.FHIR, s, lookup=True),
                    attested=attested,
                )
                if guard is not None:
                    self._hop_guard[cname] = guard
                logger.warning(
                    "FhirLookup %s has TLS verification DISABLED (verify_tls=false)",
                    _redact_url(url),
                )
                self._opener[cname] = _insecure_opener(*proxy_handlers)

    @classmethod
    def _planned(
        cls, cname: str, s: Mapping[str, Any], trust_anchor_policy: TrustAnchorPolicy | None
    ) -> _LookupPlan:
        """What this lookup's checks run before any lookup is built settle, once it passes them
        (BACKLOG #8299 items 2, 3 and 9): its base url, scheme and static headers, screened and
        bounded, its timeout, its hop declarations, the SMART settings refusals of BACKLOG #5800
        and the ``smart_timeout_seconds`` and ``smart_expiry_skew_seconds`` refusals of BACKLOG
        #5959, and its read hop's trust anchor, with the #5511 chain-check refusal of an http url. At
        least the SMART refusals and a non-bool ``verify_tls`` name the setting and not the lookup.
        The build loop runs at least the cleartext-credential check, the #5511 refusal of an https
        url on the OS roots, and the rest of the SMART provider's checks later, so a refusal from
        one of those can still follow a crossing record.

        #1241: the SECOND url construction site in this module. The destination screens its own;
        screening one and not its sibling reproduces the asymmetry the item reports. BACKLOG #5911:
        the destination's static-settings screen runs here too."""
        url = s.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError(f"FhirLookup {cname!r} requires a 'url' setting (the FHIR base URL)")
        _reject_config_control_chars(url, "url", f"lookup {cname!r}")
        scheme = url_scheme(url, f"FhirLookup {cname!r} 'url'")
        if scheme not in ("http", "https"):
            raise ValueError(setting_must_be(f"FhirLookup {cname!r} 'url'", "http or https"))
        refuse_url_credentials(url, f"FhirLookup {cname!r} 'url'")
        # Named by hop_name_prefix, whose `;` keeps a credential-word lookup name from making
        # the log scrubber redact the rest of the refusal.
        label = fhir_lookup_record_name(cname)
        _refuse_unsendable_static_headers(s, setting="FhirLookup", connection=label)
        headers = cls._build_headers(s)
        refuse_unsendable_static_request(url, headers, setting=f"FhirLookup {cname!r}")
        # BACKLOG #5959: above zero and within the socket bound; request_timeout_seconds says why.
        timeout = request_timeout_seconds(
            s.get("timeout_seconds", 30.0),
            knob="timeout_seconds",
            transport=f"FhirLookup {cname!r}",
        )
        # ASVS 4.2.5: the lookup's static url and headers are bounded at construction, as the
        # destination's are. Before this gate was added here, they were unbounded on both sides.
        _bounded_lookup_request(url, headers, label)
        # #200 (ADR 0092): the per-connection insecure-hop attestation keys the posture-keyed refusal.
        # Validated like the DB lookups': a flag written into this mutable dict without its
        # reason is refused here rather than crossing unexplained.
        # ADR 0153: a FhirLookup connection has no Destination, so its cleartext-acceptance pair
        # arrives in these settings, mirrored from the spec's typed fields by
        # wiring_runner._fhir_lookup_settings (never from a raw key in `spec.settings`, BACKLOG #2050).
        # Vault BACKLOG #3139: a refusal from either reader names the lookup, as the url checks do.
        try:
            attested = hop_attestation_from_settings(s)
            accepted, reason, _ = cleartext_acceptance_from_settings(s)
            # FhirLookupSpec refuses an acceptance or a revocation attestation with no reason,
            # and FhirLookup() and the runner's settings builder refuse the attested-plus-
            # accepted pair. A directly built executor meets those rules here too.
            _check_cleartext_acceptance(accepted, reason)
            rev_attested, rev_reason, _ = revocation_attestation_from_settings(s)
            _check_revocation_attestation(rev_attested, rev_reason)
            check_attested_and_accepted(attested, accepted)
        except ValueError as exc:
            raise ValueError(f"FhirLookup {cname!r}: {exc}") from exc
        # Merge review of engine PR 3206, item 1: main's #5800 SMART settings refusals and #5511
        # http chain-check refusal read no wire, so they run here, before any lookup reaches a hop
        # gate, rather than in the build loop after the gates of the lookups built before this one.
        from messagefoundry.transports.smart import refuse_unusable_smart_settings

        refuse_unusable_smart_settings(s)
        anchor: TrustAnchor | None = None
        if bool_setting(s, "verify_tls", default=True):
            # #1180 (ADR 0093): the sanctioned live read-only lookup against an internal FHIR
            # server is the most on-point instance of 12.3.4's condition in the product, and it
            # could not name an anchor at all.
            anchor = http_family_trust_anchor(
                s,
                url=url,
                trust_anchor_policy=trust_anchor_policy,
                cell=f"FhirLookup {cname!r}",
            )
            if scheme == "http":
                # The same refusal for an http url, worded so it does not say the hop verifies its
                # server: the opener makes no TLS connection to the partner (vault BACKLOG #5511).
                refuse_chain_check_on_os_roots(
                    anchor, cleartext=True, connection_kind=f"FhirLookup {cname!r}"
                )
        return _LookupPlan(
            url,
            scheme,
            headers,
            timeout,
            attested,
            accepted,
            reason,
            rev_attested,
            rev_reason,
            anchor,
        )

    @staticmethod
    def _build_headers(s: Mapping[str, Any]) -> dict[str, str]:
        """``Accept: application/fhir+json`` + static ``headers`` + optional static bearer/basic auth (a
        SMART bearer, when composed, is injected per-request in :meth:`_get`, overriding any static one)."""
        media = "application/fhir+json"
        headers: dict[str, str] = {"Accept": media}
        extra = s.get("headers") or {}
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        token = s.get("bearer_token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        user, password = s.get("basic_user"), s.get("basic_password")
        if user and password:
            raw = f"{user}:{password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        return headers

    @property
    def connections(self) -> frozenset[str]:
        """The declared lookup connection names."""
        return frozenset(self._base)

    @property
    def failed(self) -> dict[str, str]:
        """``{lookup: reason}`` for each lookup that failed to build at start (vault BACKLOG #3008).
        Empty when every lookup built. A copy, so a caller cannot change the executor's record."""
        return dict(self._failed)

    def _refuse_failed(self, connection: str, prefix: str) -> None:
        """Refuse a read or a probe on a lookup that failed to build, before anything is sent. The
        Handler sees a :class:`FhirLookupError`, so the message takes the error path. The reason
        stays in the server log, because this text reaches the message's error record."""
        if connection in self._failed:
            from messagefoundry.config.fhir_lookup import FhirLookupError

            raise FhirLookupError(
                f"{prefix}: this lookup failed to start and is isolated, so nothing was sent. "
                "Fix the cause, then reload or restart; the server log says why"
            )

    def abandon(self, connection: str, pending: concurrent.futures.Future[Any]) -> None:
        """Record that the Handler bridge stopped waiting for ``pending``, a read on ``connection``.

        The GET runs in a thread, and a thread cannot be cancelled, so a read the bridge gave up on
        keeps running until its own socket timeout. A Handler that retried at once used to start a
        second live read beside it, and a slow server could pile them up (BACKLOG #2059). While an
        abandoned read is still running, :meth:`read` refuses a new one on the same connection.
        ``pending`` being done is the whole "still running" signal, however it finished. A read
        abandoned before its coroutine even started finds itself here and refuses, so it sends
        nothing at all.

        This bounds how many reads a retry adds, not how long an abandoned one runs. Its thread
        still stops only at its per-operation timeout, so a server that drips its reply refuses
        every read on that connection until it finishes. That is fail-closed on purpose: the
        alternative is a live read per retry. The record lives on this executor, so a reload that
        builds a new one starts empty."""
        with self._abandoned_lock:
            self._abandoned.setdefault(connection, []).append(pending)
        # Dropped as soon as it finishes: a done future holds the parsed resource, or an error whose
        # traceback frames hold the minted bearer and the message-derived URL. A future that is
        # already done runs this at once.
        pending.add_done_callback(functools.partial(self._forget, connection))

    def _forget(self, connection: str, done: concurrent.futures.Future[Any]) -> None:
        with self._abandoned_lock:
            pending = self._abandoned.get(connection, [])
            if done in pending:
                pending.remove(done)
            if not pending:
                self._abandoned.pop(connection, None)

    def _still_running(self, connection: str) -> bool:
        """Whether a read on ``connection`` the bridge abandoned has not finished yet."""
        with self._abandoned_lock:
            return any(not f.done() for f in self._abandoned.get(connection, ()))

    def _assert_hop(self, connection: str, prefix: str) -> None:
        """Re-assert (zero I/O) that ``connection``'s insecure hop is still permitted, before a byte
        crosses (#200, ADR 0092 decision 4). A ``None`` guard (a secure or loopback hop) does nothing.

        A refusal is a :class:`FhirLookupError`, like every other failure of this executor. The raw
        ``InsecureHopRefused`` is a ``ValueError``, which the sandbox worker does not catch, so it
        reached the Handler as a crash rather than as a lookup error (BACKLOG #2059). Its text names
        the redacted base and the host, as the sibling arms here do. For a base with no host it
        names neither (BACKLOG #2207)."""
        from messagefoundry.config.fhir_lookup import FhirLookupError

        guard = self._hop_guard.get(connection)
        if guard is None:
            return
        try:
            guard.assert_send_url(self._base[connection])
        except InsecureHopRefused as exc:
            raise FhirLookupError(f"{prefix}: {exc}") from exc

    async def read(
        self,
        connection: str,
        query: str,
        params: FhirSearchParams | None = None,
    ) -> dict[str, Any]:
        """Issue a read-only ``GET`` for ``query`` against ``connection`` and return the parsed result.

        ``query`` and ``params`` are resolved by :func:`_resolve_read_url`, which refuses a ``?``-query
        and encodes each value via :func:`_encode_search_params`. **Read that function's docstring
        before passing message-derived data:** percent-encoding is a URL-layer control only, so a plain
        ``str`` value carrying a FHIR value-layer separator is **refused** here rather than sent.

        Runs the blocking GET **off the event loop** (the engine loop awaits this; ``fhir_lookup``
        bridges in from the handler's worker thread via ``run_coroutine_threadsafe``). Raises
        :class:`~messagefoundry.config.fhir_lookup.FhirLookupError` (PHI/secret-safe) on an unknown
        connection, an earlier read on it that timed out and is still running (see :meth:`abandon`),
        an invalid query path, a refused search value, a refused hop, a non-2xx, an unparseable body,
        or a network/timeout error."""
        # Lazy import keeps transports/ from importing config at module load (config imports transports).
        from messagefoundry.config.fhir_lookup import FhirLookupError

        self._refuse_failed(connection, f"fhir_lookup on {connection!r}")
        if connection not in self._base:
            known = ", ".join(sorted(self._base)) or "(none declared)"
            raise FhirLookupError(
                f"fhir_lookup: no FhirLookup connection named {connection!r} (declared: {known})"
            )
        if self._still_running(connection):
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: a read on this connection timed out and is still "
                "running; refusing to start another until it ends"
            )
        try:
            url = _resolve_read_url(self._base[connection], query, params)
        except ValueError as exc:
            # PHI-safe: the raised ValueError names only the offending shape/segment, or a refused
            # parameter key and separator character -- never a query value (BACKLOG #1243).
            raise FhirLookupError(f"fhir_lookup on {connection!r}: {exc}") from exc
        body, status = await asyncio.to_thread(self._get, connection, url)
        return self._parse(connection, body, status)

    def _get(self, connection: str, url: str) -> tuple[str, int]:
        """The blocking GET (off-loop). Injects a fresh SMART bearer when composed; on a 401 invalidates
        the cached token so the next read re-mints. PHI/secret-safe: errors name only the redacted host +
        HTTP status, never the body or token."""
        from messagefoundry.config.fhir_lookup import FhirLookupError

        base = self._base[connection]
        self._assert_hop(connection, f"fhir_lookup on {connection!r}")
        encoding = self._encoding[connection]
        headers = dict(self._headers[connection])
        token = self._token[connection]
        if token is not None:
            bearer = _mint_bearer(token, f"fhir_lookup on {connection!r}")
            headers["Authorization"] = f"Bearer {bearer}"
        # ASVS 4.2.5. ``url`` here is built per call, so it is the most message-derived URL in the
        # engine, and the minted bearer is added just above -- neither was ever measured. A
        # FhirLookupError (not a delivery error) because this read runs inside a Handler: there is no
        # message to dead-letter, the Handler sees the failure directly. The message carries the class
        # and the length only, never the URL or the header name -- a lookup query can carry PHI.
        violation = find_outbound_length_violation(url, headers)
        if violation is not None:
            if violation.name == "Authorization" and token is not None:
                token.invalidate()  # cached; without this every retry re-sends the same bad token
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: the built {violation.kind} is {violation.length} "
                f"chars, over the {violation.limit}-char limit"
            )
        req = urllib.request.Request(  # noqa: S310  # nosec B310 — scheme constrained to http(s) in __init__
            url, headers=headers, method="GET"
        )
        try:
            with self._opener[connection].open(req, timeout=self._timeout[connection]) as resp:
                # ASVS 15.2.2 -- the byte bound on the live lookup (ADR 0043). This is the one egress
                # read whose size a Handler's own query shapes: a `_count` the Handler chose, or a
                # partner that ignores paging, would otherwise buffer a whole searchset inside the
                # transform worker, where it is charged against the engine and not against a message.
                read_body = read_bounded_text(
                    resp,
                    # A fixed label (BACKLOG #2060): the arm below prefixes the connection.
                    connector="FHIR lookup",
                    encoding=encoding,
                )
                status = int(getattr(resp, "status", 200))
                return read_body, status
        except EgressReplyError as exc:
            # A FhirLookupError, not a delivery error: this read runs inside a Handler, so there is
            # no message to dead-letter and the Handler sees the failure directly. Caught as the
            # FAMILY so a refusal added beside the byte bound cannot escape a Handler as a raw
            # DeliveryError -- the sandbox worker catches only (DbLookupError, FhirLookupError), so
            # one that slips past here is reclassified as a handler crash.
            raise FhirLookupError(f"fhir_lookup on {connection!r}: {exc}") from exc
        except urllib.error.HTTPError as exc:
            if token is not None and exc.code == 401:
                token.invalidate()  # the bearer may have expired between mint and use — drop it
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} returned HTTP {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:  # DNS / connection refused / TLS / timeout
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} unreachable: {exc.reason}"
            ) from exc
        except HttpAuthError as exc:
            # BACKLOG #2323: this opener carries the web proxy's Digest handler, whose refusal is a
            # ValueError the arm below would report as a bad request value. A FhirLookupError, as
            # every failure of this Handler-side read is.
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} {AUTH_CHALLENGE_REFUSED}"
            ) from exc
        except (ValueError, http.client.InvalidURL) as exc:
            # BACKLOG #1793: the destination's arm, for the Handler-side read. An escaped InvalidURL
            # reached messages.error as "handler error: ..." carrying urllib's text.
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} rejected an invalid "
                "request value"
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} failed: {exc}"
            ) from exc
        except http.client.HTTPException as exc:
            # A malformed status or header line (BadStatusLine, LineTooLong) is neither an OSError
            # nor a URLError (BACKLOG #1980). Named by class only: its text can echo reply bytes.
            # After the OSError arm, so RemoteDisconnected (both kinds) keeps the OSError wording.
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR {_redact_url(base)} sent a malformed HTTP "
                f"reply ({type(exc).__name__})"
            ) from exc

    def _parse(self, connection: str, body: str, status: int) -> dict[str, Any]:
        """Parse a 2xx reply body into a resource / searchset ``Bundle`` dict via the pure codec. PHI-safe:
        an unparseable body / error OperationOutcome names only the connection + a routing-safe issue
        code/status, never the body."""
        from messagefoundry.config.fhir_lookup import FhirLookupError

        try:
            return FhirPeek.parse(body).obj
        # RecursionError: a deeply nested body (BACKLOG #1980). FhirPeek maps it to FhirPeekError
        # since BACKLOG #1600; this arm keeps the lookup safe if that mapping ever regresses.
        except (FhirPeekError, RecursionError) as exc:
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: FHIR server returned an unparseable body (HTTP {status})"
            ) from exc

    async def test_connection(self, connection: str) -> None:
        """Reachability probe: a ``GET {base}/metadata`` (the ``CapabilityStatement``) over the hardened
        opener — reaches the server without reading a clinical resource. Any HTTP response means the host
        answered; a 401/403 means the configured credentials would be rejected (mirrors
        :meth:`FhirDestination._probe`). Runs off the event loop."""
        await asyncio.to_thread(self._probe, connection)

    def _probe(self, connection: str) -> None:
        from messagefoundry.config.fhir_lookup import FhirLookupError

        prefix = f"FhirLookup {connection!r}"
        self._refuse_failed(connection, prefix)
        base = self._base[connection]
        # The probe sends the same credential the read does, over the same hop, so it gets the same
        # send-time re-check (BACKLOG #2059). Before the mint, as in _get.
        self._assert_hop(connection, prefix)
        url = f"{base.rstrip('/')}/metadata"
        headers = dict(self._headers[connection])
        token = self._token[connection]
        if token is not None:
            bearer = _mint_bearer(token, prefix)
            headers["Authorization"] = f"Bearer {bearer}"
        # ASVS 4.2.5. ``url`` here is built per call, so it is the most message-derived URL in the
        # engine, and the minted bearer is added just above -- neither was ever measured. A
        # FhirLookupError (not a delivery error) because this read runs inside a Handler: there is no
        # message to dead-letter, the Handler sees the failure directly. The message carries the class
        # and the length only, never the URL or the header name -- a lookup query can carry PHI.
        violation = find_outbound_length_violation(url, headers)
        if violation is not None:
            if violation.name == "Authorization" and token is not None:
                token.invalidate()  # cached; without this every retry re-sends the same bad token
            raise FhirLookupError(
                f"fhir_lookup on {connection!r}: the built {violation.kind} is {violation.length} "
                f"chars, over the {violation.limit}-char limit"
            )
        req = urllib.request.Request(  # noqa: S310  # nosec B310 — scheme constrained to http(s) in __init__
            url, headers=headers, method="GET"
        )
        try:
            with self._opener[connection].open(req, timeout=self._timeout[connection]) as resp:
                # ASVS 15.2.2: the probe body is discarded, but an unbounded drain would let a
                # reachability check be turned into a memory exhaustion.
                drain_bounded(resp, connector="FHIR lookup probe")  # connection prefixed below
        except EgressReplyError as exc:
            raise FhirLookupError(f"FhirLookup {connection!r}: {exc}") from exc
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise FhirLookupError(
                    f"FhirLookup {connection!r}: FHIR {_redact_url(base)} returned HTTP {exc.code} "
                    "(check credentials)"
                ) from exc
            return  # any other status (the host answered) → reachable
        except urllib.error.URLError as exc:
            raise FhirLookupError(
                f"FhirLookup {connection!r}: FHIR {_redact_url(base)} unreachable: {exc.reason}"
            ) from exc
        except HttpAuthError as exc:
            # BACKLOG #2323: as in _get.
            raise FhirLookupError(
                f"FhirLookup {connection!r}: FHIR {_redact_url(base)} {AUTH_CHALLENGE_REFUSED}"
            ) from exc
        except (ValueError, http.client.InvalidURL) as exc:
            raise FhirLookupError(
                f"FhirLookup {connection!r}: FHIR {_redact_url(base)} rejected an invalid "
                "request value"
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise FhirLookupError(
                f"FhirLookup {connection!r}: FHIR {_redact_url(base)} failed: {exc}"
            ) from exc
        except http.client.HTTPException as exc:
            # As in _get: named by class only, and after the OSError arm (BACKLOG #1980).
            raise FhirLookupError(
                f"FhirLookup {connection!r}: FHIR {_redact_url(base)} sent a malformed HTTP reply "
                f"({type(exc).__name__})"
            ) from exc
