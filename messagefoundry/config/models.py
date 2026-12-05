# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Connector configuration models — the transport-level building blocks.

A :class:`Source`/:class:`Destination` is a transport endpoint (type + free-form
``settings`` validated by the connector) plus delivery behaviour. The code-first
wiring layer (:mod:`messagefoundry.config.wiring`) builds these from a connection's
``ConnectionSpec`` to resolve connectors via the registry; routing/filtering/transforming
is done in code-first Router/Handler scripts, not here.

These models are intentionally transport-agnostic: a transport's settings stay free-form here.
Adding a new transport still touches this file, for at least its :class:`ConnectorType` member.
"""

from __future__ import annotations

import errno
from collections.abc import Mapping
from datetime import datetime, time
from enum import Enum
from types import MappingProxyType
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from messagefoundry.config.bool_numbers import NumbersRefuseBool
from messagefoundry.config.input_hiding import _InputHidingModel
from messagefoundry.config.tls_policy import TrustAnchorPolicy

# Re-exported: the enum moved to a stdlib-only leaf so `parsing/` can use it without loading this
# package (BACKLOG #1596). Every `from messagefoundry.config.models import ContentType` still works.
from messagefoundry.content_type import ContentType as ContentType
from messagefoundry.controlchars import has_control_char

# AckMode is defined in the client-importable MLLP leaf (BACKLOG #1697) so a client can name it
# without importing this package; it is re-exported here, where the engine has always found it.
from messagefoundry.mllpcodec import AckMode as AckMode


class ConnectorType(str, Enum):  # noqa: UP042
    """Built-in transport connectors. A closed set: a new transport is a new member here, and no
    plugin can add a value at runtime. Opening it to plugins would be new work."""

    MLLP = "mllp"
    TCP = "tcp"  # raw TCP with configurable delimiter framing (X12 over TCP, ADR 0003)
    HTTP = (
        "http"  # inbound HTTP/1.1 listen source — connector-owned web-service receiver (ADR 0023)
    )
    FILE = "file"
    REST = "rest"  # generic HTTP destination (ADR 0003)
    DATABASE = "database"  # SQL destination — SQL Server first (ADR 0003)
    SOAP = "soap"  # SOAP / web-service destination over HTTP (ADR 0003)
    REMOTEFILE = "remotefile"  # remote-file transport — SFTP / FTP / FTPS (source + destination)
    TIMER = "timer"  # clock-driven source — emits a configured body on a schedule (source only, ADR 0011)
    X12 = "x12"  # raw-TCP X12 EDI — ISA/IEA-framed (no transport sentinel), source + destination (ADR 0012)
    LOOPBACK = "loopback"  # inert inbound — messages arrive only via ingress_handoff (re-ingress, ADR 0013)
    PT = "passthrough"  # internal pass-through inbound — a Handler Sends here; its own router re-routes (ADR 0013 generalized)
    FHIR = "fhir"  # FHIR REST destination — POST/PUT a resource or transaction Bundle to a server (ADR 0022)
    DIMSE = "dimse"  # raw DICOM upper-layer — C-STORE SCP source + C-STORE SCU/C-ECHO destination (ADR 0025)
    DICOMWEB = "dicomweb"  # DICOMweb STOW-RS over HTTP — outbound store/send destination (ADR 0025 Phase 2)
    EMAIL = (
        "email"  # SMTP-send outbound email destination — plain-text message via smtplib (ADR 0029)
    )
    # Direct-Project S/MIME-over-SMTP outbound destination — SIGN then ENCRYPT the PHI body to a
    # per-partner recipient cert, deliver over STARTTLS SMTP (ADR 0085, PR1 outbound only).
    DIRECT = "direct"
    # DATABASE also has an inbound poll source (DatabasePoll, ADR 0003 §3 + 0004); REMOTEFILE is both
    # source and destination. TIMER is source-only (it generates, never delivers). HTTP is the inbound
    # web-service LISTEN source (ADR 0023) — a connector-owned bound HTTP/1.1 socket, NOT a route in
    # api/ (that would break the one-way transports/ ↛ api/ rule); REST/SOAP/FHIR/DICOMWEB stay outbound
    # destinations and the inbound FHIR (#20) / DICOMweb STOW-RS (#24) facades are HTTP-source consumers.
    # DIMSE is the C-STORE SCP source (gated by the TCP egress arm as a raw socket) AND the C-STORE SCU
    # destination; DICOMWEB is the STOW-RS destination (gated by the HTTP egress arm, like REST/SOAP/FHIR).
    # An inbound DICOMweb (STOW-RS) receiver is destination-only here — it awaits the HTTP listener (ADR 0023).


# Seconds. The default `connect_timeout` of every DATABASE-backed declaration (Database/DatabasePoll,
# DatabaseLookup, DatabaseRef) and the value the connector falls back to when a mapping omits it.
# Defined once so the declared default and the applied default cannot drift (BACKLOG #2089).
DEFAULT_DB_CONNECT_TIMEOUT = 15
#: The default DATABASE ``statement_timeout`` on the SQL Server preset, in seconds (BACKLOG #5756):
#: the store's own ``[store].command_timeout`` default. 0 is no limit. On the generic dialect it
#: applies only to a driver family known to take the setting, and other families default to 0
#: (``transports/database.py``, ``_TIMEOUT_DEFAULT_FAMILIES``).
DEFAULT_DB_STATEMENT_TIMEOUT = 30


def check_db_connect_timeout(value: object, label: str) -> int:
    """Return a DATABASE ``connect_timeout`` as whole seconds, at least 1, or raise ``ValueError``
    (BACKLOG #2089). There is no upper cap.

    Parsed as ``_lookup_max_rows`` in ``transports/database.py`` parses ``max_rows``: an int, or a
    string an env() ref resolved to, is accepted; a bool (an int to Python) and a fractional number
    (which ``int()`` would quietly truncate) are refused. ``label`` names the declaration. The message
    names the setting and never the value, because a resolved env() value stays out of errors
    (BACKLOG #1183)."""
    return whole_seconds(
        value,
        f"{label} connect_timeout must be a whole number of seconds, at least 1 (value withheld)",
        minimum=1,
    )


def whole_seconds(value: object, refusal: str, *, minimum: int, maximum: int | None = None) -> int:
    """``value`` as whole seconds within ``[minimum, maximum]``, or ``ValueError(refusal)``: the
    parse rule :func:`check_db_connect_timeout` states, shared with the DATABASE connector's
    ``statement_timeout`` (BACKLOG #5756). ``refusal`` must not quote the value."""
    if isinstance(value, bool):
        raise ValueError(refusal)
    # Raised after the handler ends: int()'s ValueError quotes the value (BACKLOG #1796).
    seconds: int | None
    try:
        seconds = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):
        seconds = None
    if seconds is None or seconds < minimum or (maximum is not None and seconds > maximum):
        raise ValueError(refusal)
    if not isinstance(value, str) and seconds != value:  # 2.5, not truncated to 2
        raise ValueError(refusal)
    return seconds


class AckAfter(str, Enum):  # noqa: UP042
    """**When** an inbound connection sends its ACK, in the staged pipeline (ADR 0001).

    ``INGEST`` (default): ACK-on-receipt — the ACK is sent as soon as the raw message is durably
    committed to the ingress stage, before routing/transform/delivery run (decoupling intake from a
    slow downstream). ``DELIVERED``: defer the ACK until outbound delivery succeeds (end-to-end
    confirmation). ``DELIVERED`` is **not yet implemented** in Step A — wiring it raises
    ``WiringError`` (it needs the listener to hold/replay the ACK from the delivery worker); the enum
    + threading exist so the follow-up is a small change. Distinct from
    :class:`AckMode` (which selects the ACK *code* family, not its timing)."""

    INGEST = "ingest"
    DELIVERED = "delivered"


class OrderingMode(str, Enum):  # noqa: UP042
    """How an outbound connection's queue is drained.

    ``FIFO`` (default): strict in-order per outbound connection — the worker delivers the oldest
    enqueued message and **blocks the head on failure** (a stuck message holds the lane until it
    succeeds, dead-letters, or is purged) so HL7 dependencies (ADT→ORM→ORU) are never reordered.
    ``UNORDERED``: failure isolation, **not** concurrency. It claims a batch and rotates past a
    backing-off message, so one stuck row does not hold the lane. The lane still sends **one message
    at a time**, so relaxing ordering does not raise a single connection's throughput. Parallelism
    comes from running more outbound connections.

    An ``UNORDERED`` lane runs its own delivery worker in **either** claim mode (ADR 0066 D4), so the
    setting means the same thing under the shipped ``claim_mode="pooled"`` as under ``per_lane``. The
    consumer is chosen when the lane starts and a reload does not move a live lane between consumers,
    so switching a running lane from ``FIFO`` to ``UNORDERED`` takes effect at the next engine start.
    """

    FIFO = "fifo"
    UNORDERED = "unordered"


class Priority(str, Enum):  # noqa: UP042
    """Per-connection DR / priority tier (ADR 0048, #61). Governs **when a connection runs** (whether
    its listener binds / its connector builds in a given run of the engine under a DR run-profile),
    **never what it does** — routing/filtering stays code-first in Handlers. Layered as the same
    global-default + per-connection-override idiom proven for ``RetryPolicy`` / ``OrderingMode`` /
    per-connection retention (#34) / embedded-doc pruning (#47).

    An ``Enum`` is not orderable by default, so the tier carries an **explicit total order** (a backing
    ``rank``) so a threshold comparison is unambiguous. The total order is ``CRITICAL > NORMAL > LOW``;
    a DR run-profile starts a connection iff ``resolved.rank >= threshold.rank``. The signal is reusable
    beyond DR (load-shedding, ordered startup, alert severity), but ADR 0048 only specifies its DR
    run-profile use.
    """

    CRITICAL = "critical"
    NORMAL = "normal"
    LOW = "low"

    @property
    def rank(self) -> int:
        """The tier's place in the total order — higher = more critical. The DR run-profile compares
        ranks (``resolved.rank >= threshold.rank``) so the threshold semantics are unambiguous."""
        return {"critical": 2, "normal": 1, "low": 0}[self.value]


class InternalErrorPolicy(str, Enum):  # noqa: UP042
    """What a worker does when an **internal/code error** hits a message: on an outbound's delivery
    worker, at least an ``Exception`` other than a ``DeliveryError`` escaping a connector's
    ``send`` (our bug, not the partner's); on an inbound's router and transform workers, at least a
    router or handler raise. A per-outbound ``internal_error`` sets it for that outbound's
    delivery worker. The ``[delivery]``
    ``internal_error`` default sets it for every other delivery worker and for every router and
    transform worker.

    ``CONTINUE`` (default): error-and-continue — dead-letter the offending row (replayable) and move
    on, so a code bug can't wedge the whole lane. ``STOP``: halt the worker and raise a
    ``connection_stopped`` alert — for operators who would rather a lane freeze (and page someone)
    than auto-dead-letter on an unexpected error.

    **STOP and the retry cap (vault BACKLOG #3211).** STOP hands the row to ``mark_failed``, which
    dead-letters it only when its attempts, counting the one that just failed, have reached a finite
    ``max_attempts``. This bounds a stop and re-arm loop on a row that always crashes. A batched
    outbound hands the whole batch to ``mark_batch_failed``, which decides from the first member
    still open (the first present when every member is resolved): when that member has reached the
    cap, the dead-letter takes every member still open, whatever its own attempts. A member already
    delivered, dead-lettered or cancelled keeps its state. A WARNING says when a stop dead-letters,
    and names at most 10 of the affected messages.

    The delivery cap is the outbound's own ``retry`` policy's ``max_attempts`` when it has one
    (code-first ``retry=RetryPolicy(...)``, or ``[outbound.retry]`` in ``connections.toml``), and
    ``[delivery] retry_max_attempts`` otherwise. The router and transform workers always take
    ``[delivery] retry_max_attempts``. How to replay a dead-lettered row is in
    ``docs/USER-GUIDE.md``, *A lane stopped processing*.

    Partner rejections (``NegativeAckError``) and transport failures are unaffected — this governs
    only the engine-internal-error case.
    """

    CONTINUE = "continue"
    STOP = "stop"


def require_flag(value: object, key: str) -> bool:
    """Return ``value`` if it is a real ``bool``; refuse anything else, naming ``key`` (vault BACKLOG #2232).

    For the hop-policy flags (``tls_hop_attested``, ``tls_revocation_attested``,
    ``cleartext_accepted``). ``bool("false")`` is ``True``, so a lax read would honour the string
    ``"false"`` as the flag SET; an ``env()`` reference is truthy too. ``connections.toml`` already
    refuses both (``connections_file._require_bool``); this is the same rule for the code-first
    factories and the settings-driven seams. A typed pydantic field (``Source``, ``Destination``,
    ``[logging].forward_hop_attested``) is lax ``bool`` and coerces before this runs."""
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false, not {type(value).__name__}")
    return value


def flag_from_settings(settings: Mapping[str, Any], key: str) -> bool:
    """The one reader of a hop-policy flag out of a raw settings mapping (vault BACKLOG #2232), and
    a strict read of another default-off boolean connector setting (vault BACKLOG #3234).

    Absent, or ``None``, means ``False``. A real ``bool`` is returned as is. Anything else raises
    :class:`ValueError` naming ``key`` (:func:`require_flag`), so a mapping that was written past
    every factory cannot cross a refusal on a truthy string."""
    value = settings.get(key)
    return False if value is None else require_flag(value, key)


def bool_setting(settings: Mapping[str, Any], key: str, *, default: bool) -> bool:
    """A boolean connector setting, where an explicit ``None`` or an empty string means
    ``default``, as absence does.

    ``bool(settings.get(key, True))`` reads an explicit ``None`` as ``False``, which turns a
    default-on check such as ``tls_verify`` OFF (vault BACKLOG #3230). ``bool("")`` does the same,
    so an empty string is unset too (vault BACKLOG #3533 item 11); for a default-off setting that
    reads as it did. A literal empty string on a boolean setting is refused at load and at the
    builds ``config.wiring.refuse_bool_literals`` names, so there the empty-string rule serves only
    a mapping that reached this reader some other way.

    Any other value must be a real ``bool``, and anything else raises :class:`ValueError` naming
    ``key`` (:func:`require_flag`, vault BACKLOG #3234). ``bool()`` read ``0`` as off and
    ``"false"`` as on, so a connector built directly from a ``Source`` or ``Destination``, which
    passes neither refusal above, could turn a default-on check off. An unresolved ``env()``
    reference is not a ``bool`` either: a reader that runs before resolution handles it first.

    Use it for a transport setting with a default, such as a TLS check, and read it the same way in
    every connector and every reader that reports on it, so the two cannot disagree. Use
    :func:`flag_from_settings` instead for a hop-policy flag (``tls_hop_attested`` and its kin), or
    another setting that defaults off and must refuse an empty string too."""
    value = settings.get(key)
    return default if value is None or value == "" else require_flag(value, key)


#: The client TLS settings ``Tcp()`` and ``X12()`` take, each at the value an unset one has. Only
#: their destinations read them: a raw-TCP or X12 listener has no TLS (BACKLOG #311).
RAW_CLIENT_TLS_DEFAULTS: Mapping[str, object] = MappingProxyType(
    {
        "tls": False,
        "tls_cert_file": None,
        "tls_key_file": None,
        "tls_key_password": None,  # nosec B105 -- the unset value, not a secret
        "tls_ca_file": None,
        "tls_ca_pin": None,
        "tls_verify": True,
        "tls_check_hostname": True,
        "tls_allow_expired": False,
        "tls_ciphers": None,
    }
)


def raw_listener_tls_settings(settings: Mapping[str, Any]) -> list[str]:
    """The client TLS settings of :data:`RAW_CLIENT_TLS_DEFAULTS` that ``settings`` sets to other
    than its unset value, in that order. A raw-TCP or X12 inbound that sets one is refused, since
    its listener never reads it and would accept cleartext while the config reads as TLS. An
    ``env()`` reference counts as set; ``None`` counts as unset."""
    return [
        key
        for key, unset in RAW_CLIENT_TLS_DEFAULTS.items()
        if (value := settings.get(key)) is not None and value != unset
    ]


def refuse_listener_tls(settings: Mapping[str, Any], *, transport: str) -> None:
    """Refuse a client TLS setting on a raw-TCP or X12 LISTENER (BACKLOG #311), one text for the
    wiring's inbound refusal and the listener's own backstop. Raises ``ValueError`` naming the
    settings (:func:`raw_listener_tls_settings`), never their values."""
    if keys := raw_listener_tls_settings(settings):
        raise ValueError(
            f"{transport} listener has no TLS, so it would never read {', '.join(keys)}. Terminate "
            "TLS in front of it and declare tls_hop_attested, or remove the setting; TLS is an "
            "outbound setting here"
        )


def _check_flag_with_reason(
    flag: bool, reason: str | None, *, flag_name: str, reason_name: str, flag_means: str, why: str
) -> None:
    """The three fail-loud rules every flag-plus-mandatory-reason pair shares: a reason without the
    flag, the flag without a reason, and a blank reason. One body, so the pairs cannot drift apart;
    each caller supplies only its names and the sentence saying why the reason is required.

    The flag must be a real ``bool`` (vault BACKLOG #2232). A code-first factory passes the author's
    value straight here, and the string ``"false"`` is truthy, so it would otherwise pass as a set flag
    and be mirrored into settings as ``True``."""
    require_flag(flag, flag_name)
    if reason is not None and not flag:
        raise ValueError(
            f"{reason_name} is set without {flag_name}=true — set the flag to {flag_means}, "
            "or drop the reason"
        )
    if flag and reason is None:
        raise ValueError(f"{flag_name}=true requires {reason_name} — {why}")
    if flag and reason is not None and not reason.strip():
        raise ValueError(f"{reason_name} must be non-empty when provided")


def _check_hop_attestation(attested: bool, reason: str | None) -> None:
    """Load-validate the per-connection insecure-hop attestation pair (#200, ADR 0092 / 0153).

    Three rules, all fail-loud at load:

    #. a reason without the flag is a config mistake (the operator meant to attest but didn't);
    #. a blank/whitespace-only reason is rejected;
    #. **the flag without a reason is rejected** (ADR 0153 decision 2, retro-fitted). An attestation
       asserting *this hop is secure by means the engine cannot see* is precisely the claim that most
       needs a written justification when it is audited — it is the one input that can silently ALLOW
       an enforcing cleartext hop. Nothing is deployed, so there is no config to migrate.

    Shared verbatim with ``[logging].forward_hop_attested`` (``settings.LoggingSettings``), which
    re-raises under its own field names. Rule 3 reaches that sibling **deliberately**: it is documented
    as "the ``[logging]`` sibling of a connection's ``tls_hop_attested``" and ``docs/PHI.md`` already
    described its reason as mandatory, so scoping the rule away from it would keep a documented
    guarantee un-enforced in exactly the place an auditor would look."""
    _check_flag_with_reason(
        attested,
        reason,
        flag_name="tls_hop_attested",
        reason_name="tls_hop_attested_reason",
        flag_means="attest the hop is secure",
        why="an attestation that this hop is secure by means the engine cannot see must record WHY, "
        "for the audit trail (ADR 0153)",
    )


def require_hop_reason(reason: object) -> str | None:
    """The reason half of a ``tls_hop_attested`` pair, held to one rule (vault BACKLOG #3139).

    ``None``, or a ``str`` with no control character. The reason is written into WARNING lines and
    into the loosening report, so a CR or LF in it could forge a line. Both readers of a settings
    carrier's pair call this: :func:`hop_attestation_from_settings` below, and
    ``config.wiring._hop_attestation_entries`` behind every factory and the build check. Before
    #3139 the first one ``str()``-ed any value and passed a control character."""
    if reason is None:
        return None
    if not isinstance(reason, str):
        raise ValueError(f"tls_hop_attested_reason must be a string, not {type(reason).__name__}")
    if has_control_char(reason):
        raise ValueError("tls_hop_attested_reason must not contain control characters")
    return reason


def hop_attestation_from_settings(settings: Mapping[str, Any]) -> bool:
    """Read and load-validate the insecure-hop attestation pair out of a resolved settings mapping
    (BACKLOG #1666), for the carriers that have no :class:`Source`/:class:`Destination` model to hold
    it: the ``db_lookup`` executor, the SQL-backed reference source and the ``FhirLookup`` read
    executor. :class:`Destination`'s own validator runs it on its settings too, because at least the
    anonymous-FTP guard reads the attestation there, where ``_dest_config`` mirrors the typed field.

    Same three fail-loud rules as :func:`_check_hop_attestation` — this is that validator with the
    mapping read in front of it, so these carriers cannot drift from the modelled ones or each other.
    The reason is read by :func:`require_hop_reason`, the rule the factories use too.

    ``DatabaseLookup()``, ``DatabaseRef()`` and ``FhirLookup()`` write the pair into the mapping from
    their own ``tls_hop_attested`` parameters (owner ruling 2026-09-24). The mapping stays mutable, so
    this reader can meet a value no factory wrote. ``config.wiring.attested_secure_hops`` lists every
    flag that is not ``None`` or ``False``, which covers every value this reader honours, and
    ``config.wiring.refuse_unresolved_hop_flags`` refuses a non-bool flag before ``env()`` resolves
    (vault BACKLOG #2232). That runs in the build check, at start and at each reference sync, not
    in ``load_config``."""
    attested = flag_from_settings(settings, "tls_hop_attested")
    reason = require_hop_reason(settings.get("tls_hop_attested_reason"))
    _check_hop_attestation(attested, reason)
    return attested


def _check_cleartext_acceptance(accepted: bool, reason: str | None) -> None:
    """Load-validate the per-outbound cleartext-acceptance pair (ADR 0153 decision 2).

    The exact inverse of :func:`_check_hop_attestation`, with the opposite claim: ``tls_hop_attested``
    says *this hop IS secure by means the engine cannot see* (ALLOW, silent); ``cleartext_accepted``
    says *this hop is NOT secure and we accept that* (WARN, logged + audited at every construction).
    They are deliberately separate fields — collapsing them would leave the audit trail unable to
    distinguish a proxy-terminated hop from plaintext PHI on a flat network, which is the one
    distinction it exists to preserve.

    Same three fail-loud rules: the flag without a reason, a blank/whitespace-only reason, and a reason
    without the flag. The engine can check a reason is *present and non-blank*; it cannot check that it
    is *true* — a placeholder reason is a review problem, not a load problem."""
    _check_flag_with_reason(
        accepted,
        reason,
        flag_name="cleartext_accepted",
        reason_name="cleartext_reason",
        flag_means="accept the cleartext hop",
        why="an accepted risk that stops being visible has stopped being accepted and started being "
        "forgotten (ADR 0153)",
    )


def check_attested_and_accepted(attested: bool, accepted: bool) -> None:
    """Refuse a declaration that claims its hop is both secure and not secure.

    The body hop's disposition checks the attestation first, so on a cleartext body hop with both set
    the acceptance's WARN and audit record never fire, and the hop crosses silently while declaring
    an accepted risk. (The proxy leg reads the acceptance alone, so there the pair adds nothing; it
    is refused as an incoherent declaration all the same.) The factories refuse the pair through
    ``config.wiring``; this is the one rule they share with :class:`Destination` and the
    ``FhirLookup`` read executor, so neither can be constructed directly with the pair. It runs at
    construction only: :class:`Destination` does not validate on assignment, so a flag set on a
    built model afterwards is not re-checked."""
    if attested and accepted:
        raise ValueError(
            "tls_hop_attested (this hop IS secure) and cleartext_accepted (this hop is NOT "
            "secure) are opposite claims. Declare the one that is true"
        )


def _check_revocation_attestation(attested: bool, reason: str | None) -> None:
    """Load-validate the per-connection revocation-attestation pair (ADR 0173 §1.5 item 4).

    ``tls_revocation_attested`` says *a revocation-checking PKI covers this verifying hop outside the
    engine*. It can cross an enforcing refusal, so it carries a mandatory
    ``tls_revocation_attested_reason`` the audit line records, exactly as ADR 0153's
    ``cleartext_reason`` does for an accepted cleartext hop. The engine can check a reason is
    present; it cannot check that it is true."""
    _check_flag_with_reason(
        attested,
        reason,
        flag_name="tls_revocation_attested",
        reason_name="tls_revocation_attested_reason",
        flag_means="attest revocation checking for this hop",
        why="name the PKI or terminator that checks revocation for this hop, so the audit record "
        "says what was relied on",
    )


class Source(_InputHidingModel):
    """An inbound connector endpoint.

    Input-hiding for the reason :class:`Destination` is: ``settings`` holds resolved secrets."""

    type: ConnectorType
    # The declaring inbound connection's name, carried so a connector can NAME itself in an operator-
    # facing log line (#333 — the generic-ODBC TLS reminder was anonymous, and its remedy is
    # per-connection). Unlike :attr:`Destination.name` this is OPTIONAL: a Source is also built directly
    # in tests and DSN-shape checks where there is no graph, and the runner's `_source_config` is the one
    # production path that fills it (from `InboundConnection.name`).
    name: str | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    ack_mode: AckMode = AckMode.ORIGINAL
    # Per-connection insecure-hop attestation (#200, ADR 0092): the operator affirms THIS connection's
    # transport hop is legitimately secure by other means (a proxy-terminated / trusted-segment hop),
    # so the posture-keyed hop-refusal gate ALLOWs it even on a production-PHI instance. Default False →
    # the gate keys purely on posture (every existing connection is byte-identical). A surgical opt-in
    # that replaces reliance on the blunt global MEFOR_ALLOW_INSECURE_TLS escape; audited by the cell
    # when it suppresses a would-be production refusal. `tls_hop_attested_reason` records why (audit).
    tls_hop_attested: bool = False
    tls_hop_attested_reason: str | None = None
    # BACKLOG #1005: the INBOUND mirror of Destination.tls_revocation_attested. Per-connection
    # attestation that a revocation-checking PKI backs a VERIFYING mTLS listener -- the operator
    # taking responsibility for revocation, exactly as the outbound flag does.
    #
    # Needed because the three server builders load a CA and set CERT_REQUIRED but check no
    # revocation, so a revoked-but-chain-valid client authenticates until its notAfter. #1005 adds
    # an opt-in `tls_crl_file`; this flag is what lets a site whose PKI covers revocation OUT of the
    # engine decline it without being refused. Every sibling refusal here pairs with an attestation
    # (`tls_hop_attested` for a cleartext/verify-off hop, #200), and a revocation refusal with no
    # escape would be the only control without one.
    #
    # Default False -> keyed purely on posture, so every existing inbound is byte-identical.
    # DISTINCT from tls_hop_attested: that one attests a hop is secure DESPITE no/weak TLS; this one
    # attests that a VERIFYING hop's certificates are checked for revocation elsewhere. Authored as a
    # top-level inbound key (inbound() / connections.toml) and filled by the runner's _source_config;
    # `tls_revocation_attested_reason` is mandatory with it and rides into the audit line.
    # BACKLOG #2193: the same pair is the FTPS poller's attestation. That inbound dials out and
    # verifies a SERVER, and RemoteFileSource runs the outbound RevocationHopGuard on it.
    tls_revocation_attested: bool = False
    tls_revocation_attested_reason: str | None = None
    # Vault BACKLOG #2370: the instance [tls] client trust-anchor policy, for the one inbound that
    # dials out and verifies a server, the FTPS poller. Filled by the runner's _source_config, as
    # Destination.trust_anchor_policy is by _dest_config. Default = the no-op policy.
    trust_anchor_policy: TrustAnchorPolicy = Field(default_factory=TrustAnchorPolicy)

    @model_validator(mode="after")
    def _validate_hop_attestation(self) -> Source:
        # The reason is written into WARNING lines, so a CR or LF in it could forge one.
        _check_hop_attestation(
            self.tls_hop_attested, require_hop_reason(self.tls_hop_attested_reason)
        )
        _check_revocation_attestation(
            self.tls_revocation_attested, self.tls_revocation_attested_reason
        )
        return self


class RetryPolicy(NumbersRefuseBool):
    """Outbound delivery retry/backoff. ``max_attempts`` is the number of delivery attempts before a
    failure dead-letters.

    **The default is 100 — finite** (BACKLOG #1051). Under the shipped backoff below that is a
    28,215 s (7 h 50 m 15 s) window before a row gives up, which is long enough to ride out a partner
    outage and short enough that a lane cannot wedge indefinitely. It is safe as a default because of
    two properties, both asserted in ``tests/test_retry_cap_default.py``: attempts are counted **per
    row**, so a long outage burns the cap on roughly the lane heads rather than the whole backlog;
    and an exhausted row **dead-letters into the replayable DLQ**, so nothing is discarded.

    ``max_attempts=None`` is still expressible and still means **retry forever** — now a written
    decision for a partner that must never advance past a message, rather than what you get by saying
    nothing. Under FIFO a forever-retrying head blocks its lane until it succeeds or an operator
    purges it. A permanent ``AR`` reject is the exception to all of this — it fails fast without
    consuming the budget (see :class:`~messagefoundry.transports.base.NegativeAckError`).

    The three backoff fields are bounded (vault BACKLOG #2761): a positive, finite base and cap, and
    a finite multiplier of at least 1. A zero or negative base loaded clean and retried a down
    partner in a tight loop; an infinite cap scheduled a retry that never comes due. ``max_attempts``
    is deliberately left unfloored here: ``RetryPolicy(max_attempts=0)`` is the internal idiom for a
    permanent, no-retry failure, and the operator-facing floor lives on the ``[delivery]`` twin."""

    # Assignment is validated too, so a code-first ``policy.backoff_seconds = 0`` cannot step around
    # the bounds below.
    model_config = ConfigDict(validate_assignment=True)

    max_attempts: int | None = 100
    backoff_seconds: float = Field(default=5.0, gt=0, allow_inf_nan=False)
    backoff_multiplier: float = Field(default=2.0, ge=1, allow_inf_nan=False)
    max_backoff_seconds: float = Field(default=300.0, gt=0, allow_inf_nan=False)

    def backoff_for(self, attempts: int) -> float:
        """The delay before the next attempt of a row whose post-claim attempt count is ``attempts``:
        ``min(max_backoff_seconds, backoff_seconds * backoff_multiplier ** (attempts - 1))``, the
        exponent floored at 0. The one formula every store's ``mark_failed`` and batch head use.

        Computed without ever raising (vault BACKLOG #2761). The power is evaluated before the
        ``min``, so under retry-forever with the shipped multiplier of 2 it raised ``OverflowError``
        at attempt 1025, from inside a delivery failure arm. Past that point the delay is the cap, so
        the lane keeps the cap's pace at any attempt count. Below it the result is the plain formula,
        bit for bit. An attempt count of 0 (a replay or release reset under a late worker) floors to
        the base, so a multiplier of 0 reaching here unvalidated cannot raise ``ZeroDivisionError``
        either (ADR 0157 Amendment A)."""
        exponent = max(attempts - 1, 0)
        try:
            return min(
                self.max_backoff_seconds, self.backoff_seconds * self.backoff_multiplier**exponent
            )
        except OverflowError:
            # The power left float range (past 1.8e308), so the true delay is at or past the cap: for
            # any cap under 1e15 seconds the base would have to be below 1e-293 for it not to be.
            return self.max_backoff_seconds


def infinite_age_is_off(value: float | None) -> float | None:
    """An infinite alert age, which can never be crossed, is the TOML spelling of off, TOML having no
    null: read it as ``None`` so the runner skips the store read an off dimension needs no read for,
    and a JSON view of the threshold carries ``null``, not a non-standard ``Infinity`` (BACKLOG
    #5778). Negative infinity never reaches here: ``gt=0`` refuses it first."""
    if value is not None and value == float("inf"):
        return None
    return value


class BuildupThreshold(NumbersRefuseBool):
    """When to raise a ``queue_buildup`` alert for a lane whose backlog is not draining. An outbound
    lane is the classic case: a head retrying its way toward :attr:`RetryPolicy.max_attempts`. The cap
    eventually unblocks the lane, but hours later and only by dead-lettering, so the alert is what an
    operator actually acts on. Ingress and routed lanes fire it too, against the global default
    threshold, when a slow router or transform backs them up (BACKLOG #290).

    A lane crosses the threshold when its **pending depth** reaches ``max_depth`` *or* its **oldest
    pending message's age** reaches ``max_oldest_seconds``. ``None`` disables that dimension; both
    ``None`` disables buildup alerting for the connection. The age dimension defaults on (a head stuck
    over five minutes is a problem in any environment); depth is opt-in (a healthy ceiling depends on
    the connection's throughput, so there's no safe universal default).

    A set dimension must be greater than zero (BACKLOG #5778): a depth below one, or an age of zero
    or below, is crossed by every lane that holds a message, so it pages on each one; NaN is never
    crossed, so it would turn the alert off unseen. A boolean is refused rather than read as 1. An
    infinite age loads as ``None``, the dimension off (:func:`infinite_age_is_off`). Assignment is
    validated too, so a code-first ``threshold.max_depth = 0`` is refused as construction is."""

    model_config = ConfigDict(validate_assignment=True)

    max_depth: int | None = Field(default=None, ge=1)
    max_oldest_seconds: float | None = Field(default=300.0, gt=0)

    @field_validator("max_oldest_seconds", mode="after")
    @classmethod
    def _inf_is_off(cls, value: float | None) -> float | None:
        return infinite_age_is_off(value)


class StallThreshold(NumbersRefuseBool):
    """When to raise a ``message_stall`` alert for an outbound lane (Corepoint "Max Message Stall"):
    the lane's **oldest undelivered message** has been waiting too long. Modeled on
    :class:`BuildupThreshold` but a single age dimension — it reuses the same oldest-pending age
    (``delivered_age``) that drives the connections dashboard, not a new metric.

    A lane crosses when its oldest pending message's age reaches ``max_oldest_seconds``. ``None`` (the
    default) **disables** the stall alert for the connection — deny-by-default/off unless an operator
    configures a threshold (it overlaps ``queue_buildup``'s age dimension, so it is opt-in to avoid
    double-paging by default). Resolution mirrors the other per-lane policies: per-connection
    ``stall=`` override > the ``[delivery]`` global default > built-in (off).

    A set threshold must be greater than zero, and not a boolean, for the reasons
    :class:`BuildupThreshold` gives (BACKLOG #5778). An infinite age loads as ``None``, off. Assignment
    is validated, as on :class:`BuildupThreshold`."""

    model_config = ConfigDict(validate_assignment=True)

    max_oldest_seconds: float | None = Field(default=None, gt=0)

    @field_validator("max_oldest_seconds", mode="after")
    @classmethod
    def _inf_is_off(cls, value: float | None) -> float | None:
        return infinite_age_is_off(value)


#: BACKLOG #5768: the rise, in messages, a lane's backlog must clear before saturation fires.
#: ``pipeline.saturation.SaturationDetector`` says why the floor exists and how it is measured.
#: Five is a JUDGMENT with no measured anchor: past a single message or a small burst, and small
#: beside the depth a buildup alert is usually set at.
SATURATION_MIN_GROWTH_DEFAULT = 5
#: The largest floor that loads. A floor this high already makes the alert a depth ceiling in
#: disguise, which ``queue_buildup`` does better.
SATURATION_MIN_GROWTH_MAX = 1_000_000


class SaturationThreshold(NumbersRefuseBool):
    """When to raise a ``saturation`` alert for a lane (BACKLOG #93, ADR 0014 amendment): the lane is
    *becoming* overloaded — its pending backlog is **rising sustained** across the sampling window.

    Unlike :class:`BuildupThreshold`/:class:`StallThreshold`, which trip on an ABSOLUTE snapshot (a
    depth / oldest-age ceiling), this trips on the DERIVATIVE. Sustained rising depth is, by
    conservation of the queue, arrivals > departures (ingest > drain) held over the window, so a
    bursty-but-DRAINING lane (which spikes then falls back) does not trip while a genuinely saturating
    one does — the point of the signal.

    ``sustain_samples`` is how many consecutive non-decreasing depth samples (with a net rise, past
    ``min_growth``) must be observed before the alert fires (the detector keeps ``sustain_samples + 1`` samples, so it needs
    that many observations to prime). ``None`` (the default) **disables** the saturation alert for the
    connection — deny-by-default/off unless an operator opts in (it overlaps ``queue_buildup``'s age
    dimension, so it is opt-in to avoid double-paging). Resolution mirrors the other per-lane policies:
    the ``[delivery]`` global default > built-in (off).

    ``min_growth`` is the rise, in messages, the alert needs before it fires (BACKLOG #5768,
    :data:`SATURATION_MIN_GROWTH_DEFAULT`). A boolean on either field is refused rather than read as
    1 or 0, by the guard the settings sections share (BACKLOG #5509). Assignment is validated, as on
    :class:`BuildupThreshold` (BACKLOG #5778)."""

    model_config = ConfigDict(validate_assignment=True)

    sustain_samples: int | None = Field(default=None, ge=2)
    min_growth: int = Field(
        default=SATURATION_MIN_GROWTH_DEFAULT, ge=1, le=SATURATION_MIN_GROWTH_MAX
    )


_ZONE_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_+-")


def _malformed_zone_name(name: str) -> bool:
    """Whether ``name`` cannot be an IANA zone key on its face: a ``/`` component longer than 255
    characters, or a character outside ``[A-Za-z0-9/_+-]``."""
    return any(len(part) > 255 for part in name.split("/")) or not set(name) <= _ZONE_NAME_CHARS


class ActiveWindow(NumbersRefuseBool):
    """One **active window** in a per-connection schedule (BACKLOG #147, ADR 0095).

    The window is a recurring time-of-day span on a set of weekdays, evaluated in its own IANA
    ``timezone`` (default ``UTC``) — so a feed can be scheduled in the site's local time regardless of
    the engine host's clock. ``days`` are ``datetime.weekday()`` ordinals (``0`` = Monday … ``6`` =
    Sunday). ``start``/``end`` are wall-clock times of day: a window with ``start < end`` is a same-day
    span (``[start, end)``, end-exclusive); a window with ``start > end`` **wraps past midnight** (e.g.
    ``22:00``–``06:00``) and is anchored on its **start** weekday, so the after-midnight tail belongs to
    the day the window began. ``start == end`` is rejected as ambiguous (an empty or 24-hour span — use
    a full-day window explicitly if that is meant).

    Whether being *inside* a window means the connection is **up** (an availability window) or **down**
    (a maintenance window) is decided by :attr:`Schedule.invert`, not here — a window only answers
    :meth:`contains`.

    Assignment is validated, field and span checks included (BACKLOG #5778)."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    #: Weekdays the window's START falls on — ``datetime.weekday()`` ordinals (0=Mon … 6=Sun).
    days: frozenset[int] = Field(min_length=1)
    start: time  # inclusive local time-of-day the window opens
    end: time  # exclusive local time-of-day the window closes (wraps past midnight when <= start)
    timezone: str = "UTC"  # IANA tz name the start/end/days are evaluated in

    @field_validator("days")
    @classmethod
    def _check_days(cls, days: frozenset[int]) -> frozenset[int]:
        # Names the rule, never the value: connections_file._policy says why (BACKLOG #5778).
        if any(d < 0 or d > 6 for d in days):
            raise ValueError(
                "active-window days must be datetime.weekday() ordinals 0..6 (0=Mon, 6=Sun)"
            )
        return days

    @field_validator("timezone")
    @classmethod
    def _check_timezone(cls, tz: str) -> str:
        # Resolve the IANA name at load so a typo fails loud in dry-run / `messagefoundry check`,
        # not silently at the first schedule tick. ZoneInfo is stdlib (no new dependency).
        # Names the rule, never the value (connections_file._policy, BACKLOG #5778), and is raised
        # after the handler, so ZoneInfo's own text, which repeats the name, is not chained.
        known = True
        unreadable: str | None = None
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError):
            known = False
        except OSError as exc:
            # ENAMETOOLONG or EINVAL on a malformed name is the name's fault. The Windows UCRT also
            # maps every Win32 error missing from its table to EINVAL, so on a well-formed name, and
            # on any other errno, it is the database failing to read. strerror only: the filename
            # repeats the name.
            if exc.errno in (errno.ENAMETOOLONG, errno.EINVAL) and _malformed_zone_name(tz):
                known = False
            else:
                unreadable = exc.strerror or type(exc).__name__
        if unreadable is not None:
            raise ValueError(f"active-window timezone database could not be read: {unreadable}")
        if not known:
            raise ValueError("active-window timezone is not a known IANA zone name, such as UTC")
        return tz

    @field_validator("start", "end")
    @classmethod
    def _check_naive(cls, value: time) -> time:
        # The window's zone is ``timezone``; a tzinfo on the time itself would be a second, conflicting
        # zone. :meth:`contains` compares naive local times, so an offset-bearing value would raise
        # TypeError at every schedule tick rather than at load (BACKLOG #5779), and any other tzinfo
        # would be ignored there unseen.
        if value.tzinfo is not None:
            raise ValueError(
                "active-window start/end must be a wall-clock time with no tzinfo or UTC offset "
                "(set the window's zone with `timezone`)"
            )
        return value

    @field_validator("start", "end")
    @classmethod
    def _check_span(cls, value: time, info: ValidationInfo) -> time:
        # A field validator, not an ``after`` model validator: pydantic stores an assigned value
        # before an ``after`` model validator runs, so a refused ``window.end = window.start``
        # would leave that span in place. Here the other end is read from ``info.data``, which at
        # construction holds ``start`` by the time ``end`` is checked, and on assignment holds
        # both.
        other = info.data.get("end" if info.field_name == "start" else "start")
        if other is not None and value == other:
            raise ValueError(
                "active-window start and end must differ (start == end is ambiguous — use "
                "00:00..00:00 is not allowed; express a full day as a distinct start/end)"
            )
        return value

    def contains(self, now_utc: datetime) -> bool:
        """Whether ``now_utc`` (a timezone-aware UTC instant) lies within this window, evaluated in the
        window's own timezone. Same-day spans test ``start <= t < end`` on a matching weekday; a
        past-midnight span (``start > end``) matches either the evening tail on the start weekday
        (``t >= start``) OR the morning tail on the day AFTER a start weekday (``t < end``)."""
        local = now_utc.astimezone(ZoneInfo(self.timezone))
        t = local.timetz().replace(tzinfo=None)
        today = local.weekday()
        if self.start < self.end:
            return today in self.days and self.start <= t < self.end
        # Wrap past midnight: the evening portion is on the start day; the morning portion belongs to
        # the window that OPENED yesterday, so its anchor weekday is (today - 1) mod 7.
        yesterday = (today - 1) % 7
        return (today in self.days and t >= self.start) or (yesterday in self.days and t < self.end)


class Schedule(BaseModel):
    """A per-connection **active-window schedule** (BACKLOG #147, ADR 0095) the RegistryRunner honors to
    auto-start and auto-stop a connection on a time-of-day / day-of-week calendar.

    ``None`` on a connection (the default) means **always-on** — no scheduler task is created and the
    connection's lifecycle is byte-identical to before this feature. When set, the connection is
    considered *scheduled-up* whenever :meth:`is_active` is true and *scheduled-down* otherwise; the
    runner parks a scheduled-down connection with a **clean stop** (the same drain/stop the API uses,
    never a crash) and starts a scheduled-up one via the same start path.

    ``invert`` picks the polarity of the ``windows``: with ``invert=False`` (default) they are
    **availability** windows — the connection is UP *inside* any window and parked outside. With
    ``invert=True`` they are **maintenance** windows — the connection is parked *inside* any window and
    UP outside (the way to say "down every night 02:00–03:00 for the partner's maintenance").
    Assignment is validated (BACKLOG #5778); a ``windows`` list changed in place, such as by
    ``windows.clear()``, is not."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    windows: list[ActiveWindow] = Field(min_length=1)
    invert: bool = False

    def is_active(self, now_utc: datetime) -> bool:
        """Whether the connection should be **up** at ``now_utc`` (a timezone-aware UTC instant). True
        when ``now_utc`` is inside some window (availability) — or OUTSIDE every window when
        ``invert`` makes the windows maintenance downtime."""
        inside = any(w.contains(now_utc) for w in self.windows)
        return (not inside) if self.invert else inside


class BatchConfig(NumbersRefuseBool):
    """Opt-in per-outbound HL7 **batch aggregation** (BACKLOG #134 / ADR 0082): coalesce up to
    ``max_count`` consecutive outbound messages on this lane into ONE ``BHS``…``BTS`` envelope on a
    single send.

    The delivery worker claims the lane's contiguous FIFO head-prefix and triggers a send when **either**
    ``max_count`` rows are ready **or** the head row has waited ``max_wait_ms`` — whichever comes first
    (count-or-timeout **on the head**, so a partial batch never strands and strict FIFO never reorders).
    All N complete in one transaction. The envelope framing is **deterministic given a member set** (no
    clock — BHS-7 from the head's re-run-stable ingest time, BHS-11 from the head member's control id); a
    crash **before** the send re-runs cleanly, and a crash **after** the send re-sends the batch (which may
    coalesce newly-arrived rows into a larger envelope), so at-least-once relies on the partner being
    **per-message idempotent** (dedup by MSH-10) — the standard HL7-batch behaviour (ADR 0082).

    Constraints (enforced at wiring time, not here): **MLLP (HL7v2) outbounds only** — there is no
    BHS/BTS analogue for other transports — and **not** on a response-capturing / re-ingressing outbound
    (ADR 0013), since one batch-level ACK cannot fan out to N per-row captured replies. ``max_wait_ms``
    trades tail latency for envelope size. Assignment is validated, so a code-first
    ``batch.max_count = 10**9`` cannot step around the bounds below (BACKLOG #5778)."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # ge=2: framing a single message is not a batch. le=1000: an upper bound so the coalescing loop
    # (which holds the lane's processing slot for up to max_count sequential claims) can never pin a
    # slot unboundedly — a batch of 1000 messages is already very large.
    max_count: int = Field(ge=2, le=1000)
    max_wait_ms: int = Field(ge=1)  # head age-out (ms) that flushes a short batch


class SignatureAlgorithm(str, Enum):  # noqa: UP042
    """JWS algorithm for opt-in per-connection outbound message signing (ASVS 4.1.5, ADR 0018) and for
    the SMART Backend Services ``client_assertion`` JWT (ADR 0024).

    All are produced with the **core** ``cryptography`` dependency (no new package). ``RS256``/``RS384``
    (RSASSA-PKCS1-v1_5) are **deterministic** — the same key + payload always yields the same signature;
    ``PS256`` (RSASSA-PSS) and ``ES256``/``ES384`` (ECDSA) are **randomized** (a fresh signature per
    call, like the WS-Security nonce, ADR 0015). ``RS384``/``ES384`` (SHA-384) are the two algorithms
    SMART Backend Services **SHALL** support for the client-assertion JWT (ADR 0024); the rest are
    SHA-256."""

    RS256 = "RS256"  # RSASSA-PKCS1-v1_5 + SHA-256 (RSA key; deterministic)
    PS256 = "PS256"  # RSASSA-PSS + SHA-256 (RSA key; randomized)
    ES256 = "ES256"  # ECDSA P-256 (secp256r1) + SHA-256 (EC key; randomized)
    RS384 = "RS384"  # RSASSA-PKCS1-v1_5 + SHA-384 (RSA key; deterministic) — SMART Backend Services (ADR 0024)
    ES384 = "ES384"  # ECDSA P-384 (secp384r1) + SHA-384 (EC key; randomized) — SMART Backend Services (ADR 0024)


#: ``sign_enabled`` read with the model's lax ``bool`` coercion.
_SIGN_FLAG: Final = TypeAdapter(bool)


def _sign_flag_is_off(value: object, where: str) -> bool:
    """Whether ``sign_enabled`` reads as false, as :class:`OutboundSigning` reads it. ``None`` is
    undecided, not false. An unreadable value raises a :class:`ValueError` that names ``where`` and
    the setting, raised outside the handler so neither its text nor its chain holds the value
    (BACKLOG #296)."""
    if value is None:
        return False
    readable = True
    try:
        enabled = _SIGN_FLAG.validate_python(value)
    except ValidationError:
        readable = False
    if not readable:
        raise ValueError(f"{where}: sign_enabled must be a boolean")
    return not enabled


class OutboundSigning(_InputHidingModel):
    """Opt-in per-connection message signing for a **REST/SOAP outbound** (ASVS 4.1.5, ADR 0018).

    OFF unless configured. When set, the connector mints a **detached JWS** (RFC 7515 Appendix F) over
    the exact outbound payload bytes in ``send()`` — past the queue boundary, like the WS-Security
    timestamp/nonce (ADR 0015), so a retry re-mints it and routers/transforms stay pure — and carries it
    in the ``header_name`` HTTP header. The receiver verifies it against the matching **public** key,
    out-of-band per partner contract (the signing code's :func:`verify` counterpart does this). RSA
    (``RS256``/``PS256``) or ECDSA (``ES256``) via the core ``cryptography`` library — no new dependency.

    ``private_key`` is the signing key as **inline PEM** *(use* :func:`~messagefoundry.config.wiring.env`
    *for the secret)* **or a path to a PEM file** (the file, like a TLS key, is protected by OS perms).
    Put every secret — an inline key, or ``private_key_password`` for an encrypted key — in ``env()`` so
    it is never stored in config. The key never leaves the box; only the public-verifiable signature does.

    Authored code-first with :func:`~messagefoundry.transports.signing.with_signing` over a ``Rest()`` /
    ``Soap()`` spec, or assembled from flat ``sign_*`` connector settings via :meth:`from_settings`."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    algorithm: SignatureAlgorithm = SignatureAlgorithm.RS256
    private_key: str  # inline PEM (use env() for the secret) or a path to a PEM private-key file
    private_key_password: str | None = None  # passphrase for an encrypted key (secret — use env())
    key_id: str | None = None  # JWS 'kid' so the receiver can select the verifying key
    header_name: str = "X-JWS-Signature"  # the HTTP header that carries the detached JWS

    @classmethod
    def from_settings(
        cls, settings: Mapping[str, Any], *, connection: str | None = None
    ) -> OutboundSigning | None:
        """Build from flat ``sign_*`` connector settings, or ``None`` when signing isn't configured.

        ``None`` when neither ``sign_private_key`` nor ``sign_enabled`` is named, or when the key
        is empty and ``sign_enabled`` reads as false. ``connection`` names the outbound in a
        refusal. The flat keys (vs a nested table) keep each value a top-level setting that ``env()``
        resolution and ``connections.toml`` decoding already handle. Recognized keys: ``sign_enabled``,
        ``sign_algorithm``, ``sign_private_key``, ``sign_private_key_password``, ``sign_key_id``,
        ``sign_header``. An unknown/typo'd field raises (``extra='forbid'``).

        An empty key raises ``ValueError`` when ``sign_enabled`` or ``sign_private_key`` is named
        and the flag does not read as false (BACKLOG #5364): signing was asked for, or left
        undecided by an ``env()`` flag, and reading the missing key as "off" would deliver every
        message unsigned. The model's default for an absent flag is on, so only an explicit false
        keeps an empty key off. With a key, the model refuses an undecided flag the same way."""
        key = settings.get("sign_private_key")
        if not key:
            if "sign_enabled" not in settings and "sign_private_key" not in settings:
                return None
            where = (
                "outbound signing" if connection is None else f"outbound connection {connection!r}"
            )
            if not _sign_flag_is_off(settings.get("sign_enabled", True), where):
                raise ValueError(
                    f"{where}: sign_enabled is not false but sign_private_key is empty; set the "
                    "signing key, or set sign_enabled to false to send unsigned"
                )
            return None
        data: dict[str, Any] = {"private_key": key}
        if "sign_enabled" in settings:
            data["enabled"] = settings["sign_enabled"]
        if settings.get("sign_algorithm"):
            data["algorithm"] = settings["sign_algorithm"]
        if settings.get("sign_private_key_password"):
            data["private_key_password"] = settings["sign_private_key_password"]
        if settings.get("sign_key_id"):
            data["key_id"] = settings["sign_key_id"]
        if settings.get("sign_header"):
            data["header_name"] = settings["sign_header"]
        return cls.model_validate(data)


class WindowsCredential(_InputHidingModel):
    """A per-endpoint **alternate Windows / network-share credential** for a File (UNC/SMB) endpoint
    (ADR 0132, BACKLOG #111).

    A File connection may authenticate to a local/UNC share under a Windows identity **distinct from
    the engine service account** — the Corepoint-parity gap for a site that isolates share access
    per-feed rather than granting the service account blanket access. The credential is established via
    ``LogonUser`` + per-thread impersonation (win32 ctypes, no pywin32, no privilege — see
    :mod:`messagefoundry.transports.wincred`); it is **win32-only** (a non-Windows host raises a clear
    error at construction, never a silent no-op).

    ``username`` may be ``user`` (with a separate ``domain``), ``DOMAIN\\user``, or a ``user@domain``
    UPN (leave ``domain`` unset for the last two). The ``password`` is a **secret**: supply it via
    :func:`~messagefoundry.config.wiring.env` only — never inline in source/config (enforced by the
    ``File(...)`` factory) — and it is never logged. Assembled from the flat ``credential_*`` connector
    settings via :meth:`from_settings`, mirroring :meth:`OutboundSigning.from_settings`."""

    model_config = ConfigDict(extra="forbid")

    username: str
    domain: str | None = None
    password: str  # secret — supply via env() only (never inline); never logged

    @field_validator("username", "password")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        if not value or not value.strip():
            raise ValueError(f"file credential {info.field_name} must be non-empty")
        return value

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> WindowsCredential | None:
        """Build from flat ``credential_*`` connector settings, or ``None`` when no alternate credential
        is configured (so every existing File connection is byte-identical).

        The credential is OFF (``None``) unless ``credential_username`` is present. Recognized keys:
        ``credential_username``, ``credential_domain`` (optional), ``credential_password`` (required
        alongside a username — its absence is a config error, since a share credential needs a
        password). The flat keys keep each value a top-level setting that ``env()`` resolution and
        ``connections.toml`` decoding already handle (a nested table would not resolve ``env()``)."""
        username = settings.get("credential_username")
        if not username:
            return None
        if not settings.get("credential_password"):
            raise ValueError(
                "file credential_username is set without credential_password — a Windows/UNC share "
                "credential needs a password (supply it via env())"
            )
        data: dict[str, Any] = {
            "username": username,
            "password": settings["credential_password"],
        }
        if settings.get("credential_domain"):
            data["domain"] = settings["credential_domain"]
        return cls.model_validate(data)


class Destination(_InputHidingModel, NumbersRefuseBool):
    """An outbound connector endpoint. Each outbound connection queues independently
    so a slow/failed one never blocks the others.

    Input-hiding because ``settings`` holds resolved secrets, and a refusal from a validator here
    carries the whole input on the error."""

    name: str
    type: ConnectorType
    settings: dict[str, Any] = Field(default_factory=dict)
    retry: RetryPolicy = Field(default_factory=RetryPolicy)
    # Shadow / parallel-run mode (#15): when True the delivery worker runs the full pipeline + count-
    # and-log but SUPPRESSES the real egress (no bytes/SQL leave the box) and finalizes the message
    # PROCESSED, so a shadow instance can process real traffic without double-delivering to live
    # partners. A deployment-wide [shadow].simulate_all_egress forces this on for every outbound.
    simulate: bool = False
    # ASVS 4.1.5 (ADR 0018): opt-in per-connection detached-JWS signing for REST/SOAP outbound. None
    # (the default) = OFF — every existing outbound is byte-identical. Assembled from the env-resolved
    # sign_* settings by the runner's _dest_config; the connector mints the signature in send().
    sign: OutboundSigning | None = None
    # BACKLOG #107: opt-in per-outbound escape-hatch — emit the reserved HL7 structural separators
    # (field/component/repetition/subcomponent) as RAW bytes instead of their \F\ \S\ \R\ \T\ escape
    # sequences on serialize, for the rare partner that cannot decode HL7 escapes. Default False → every
    # existing outbound is BYTE-IDENTICAL. Enabling it DELIBERATELY produces non-conformant output (that
    # is the point); read via _dest_config from the outbound's env-resolved `hl7_raw_separators` setting
    # and applied in the MLLP connector's send() before framing (HL7v2/MLLP outbound only today).
    hl7_raw_separators: bool = False
    # Per-connection insecure-hop attestation (#200, ADR 0092) — see :class:`Source`. On an outbound the
    # attested hop is the egress crossing (e.g. a cleartext http hop into a trusted segment / a
    # proxy-terminated TLS hop): with `tls_hop_attested=true` the posture-keyed refusal gate ALLOWs it
    # even on production-PHI. Default False → keyed purely on posture (existing outbounds byte-identical).
    tls_hop_attested: bool = False
    tls_hop_attested_reason: str | None = None
    # ADR 0153 decision 2 — the HONEST escape for a peer that cannot do TLS, and the exact opposite
    # claim to tls_hop_attested above: "this hop is NOT secure, and we accept that". It yields WARN,
    # never ALLOW — the hop is crossed, but loudly logged at EVERY construction and audited, because an
    # accepted risk that stops being visible has stopped being accepted. DESTINATION-ONLY: inbound
    # binds are governed by _inbound_insecure_bind_permitted + the four exposed-gates, so the same pair
    # on Source would be a setting nothing consumes. Transitional on every outbound that has `tls =
    # true` to migrate to, Tcp()/X12() included since BACKLOG #311. Default off → nothing changes
    # shape until an operator declares something. Surfaced as a loosening (security_loosenings / GET /security/posture) and
    # listed by `messagefoundry check`, so the accepted set is never invisible.
    cleartext_accepted: bool = False
    cleartext_reason: str | None = None
    # #201 (ADR 0078 amendment): per-connection attestation that a revocation-checking PKI backs a
    # VERIFYING outbound TLS hop (MLLP-over-TLS / https REST-SOAP-FHIR). The engine performs no OCSP/CRL
    # (stdlib ssl has none), so an off-loopback production-PHI verified hop is REFUSED at construction /
    # check / dry-run unless this flag (or the blanket MEFOR_TLS_REVOCATION_ATTESTED env) is set — the
    # operator taking responsibility for revocation, exactly like the ADR 0078 in-process [api] gate.
    # Default False → keyed purely on posture (existing verifying outbounds are byte-identical). Distinct
    # from tls_hop_attested (which attests a CLEARTEXT/verify-off hop is secure by other means, #200).
    # Authored as a top-level outbound key (outbound() / connections.toml), threaded by _dest_config;
    # `tls_revocation_attested_reason` is mandatory with it and rides into the guard's audit line.
    tls_revocation_attested: bool = False
    tls_revocation_attested_reason: str | None = None
    # #190 (ADR 0093): the instance-wide [tls] client trust-anchor policy, threaded by the runner's
    # _dest_config so the internal-outbound TLS context builders (MLLP/DICOM/FTPS) resolve the same
    # anchor at build_check AND live construction. Default = system/None → a no-op (the OS trust store
    # verifies the peer, byte-identical). A connection's own tls_ca_file always wins verbatim; the
    # policy only supplies the org internal CA to an internal hop that named none. NEVER disables
    # verification, so it composes with the connectors' fail-closed no-CA/verify-off/cleartext refusals.
    trust_anchor_policy: TrustAnchorPolicy = Field(default_factory=TrustAnchorPolicy)
    # #136 (ADR 0065 amendment): cosmetic per-message "Waiting for Reply" display delay (seconds). The
    # MLLP connector stamps a side-band waiting marker around its ACK read; the connection is shown
    # "waiting for reply" only once this many seconds have elapsed since the send. DISPLAY ONLY — no
    # runtime/delivery effect, and explicitly independent of `timeout_seconds`/pacing. Default 0.0 =
    # show immediately (byte-identical delivery). Threaded from OutboundConnection by _dest_config.
    waiting_display_delay: float = 0.0

    @model_validator(mode="after")
    def _validate_hop_attestation(self) -> Destination:
        # The reason is written into WARNING lines (at least the MLLP, DICOM, email and database
        # guards log it), so a CR or LF in it could forge one; the settings copy is checked below.
        _check_hop_attestation(
            self.tls_hop_attested, require_hop_reason(self.tls_hop_attested_reason)
        )
        _check_cleartext_acceptance(self.cleartext_accepted, self.cleartext_reason)
        # The settings-driven seams (at least the anonymous-FTP guard) read the attestation from
        # ``settings``, where _dest_config mirrors the typed field. So that carrier is held to the
        # same flag, reason and control-character rules, and the pair is judged on either.
        settings_attested = hop_attestation_from_settings(self.settings)
        check_attested_and_accepted(
            self.tls_hop_attested or settings_attested, self.cleartext_accepted
        )
        _check_revocation_attestation(
            self.tls_revocation_attested, self.tls_revocation_attested_reason
        )
        return self


class Validation(NumbersRefuseBool):
    """Parse/validate behaviour. Tolerant by default — non-conformant messages
    still route; ``strict`` runs full hl7apy structural validation and NACKs on failure.

    "Structural", not "profile": hl7apy checks a message against the official HL7 structure
    for its version. It does not take a conformance profile, and neither does this model."""

    hl7_version: str | None = None  # e.g. "2.5.1"; None = infer from MSH-12
    strict: bool = False
    # No ``profile`` field, deliberately. It read ``profile: str | None = None  # path to a
    # conformance profile, optional`` until 2026-09-06 and was removed alongside the sibling
    # ``profile`` parameter on messagefoundry/parsing/validate.py, whose comment carries the full
    # argument. Two facts specific to this field: no authoring path could set it (``inbound()``
    # never passed it, so neither could connections.toml), and nothing anywhere read it. Removing
    # it changes no construction, because this model takes Pydantic's default ``extra="ignore"``
    # -- ``Validation(profile=...)`` was silently ignored before and is silently ignored now.

    # Wall-clock seconds a strict hl7apy validate may run before the message dead-letters (#89, DoS
    # backstop against a pathological body that makes hl7apy's structure/cardinality parse spin). A
    # slow-parse input can otherwise pin the listener; the timeout bounds it. ``None`` inherits the
    # engine default (``_STRICT_VALIDATE_TIMEOUT_SECONDS``); ``<= 0`` disables the backstop.
    strict_timeout_s: float | None = None


def remote_file_protocol(settings: Mapping[str, Any]) -> str:
    """The wire protocol a REMOTEFILE connection speaks: ``protocol`` lowercased, SFTP when unset.

    The ONE normalisation (BACKLOG #1182). The transport's client factory and both of its
    construction guards read it, and so does the static-credential inventory, so a classifier
    cannot call an upper-case or missing ``protocol`` FTP while the transport dials SFTP. It lives
    here rather than in the transport so the pure ``config`` classifier needs no transport import.
    It does not validate the value; the transport's construction does."""
    return str(settings.get("protocol", "sftp")).lower()
