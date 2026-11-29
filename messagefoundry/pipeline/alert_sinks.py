# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Real :class:`~messagefoundry.pipeline.alerts.AlertSink` transports — webhook + email.

The :class:`AlertSink` emit methods are called **inline on a delivery worker** and must be cheap and
non-blocking (the lane is already stalled when we're alerting — the notification must never block or
hang it). So :class:`NotifierAlertSink` does no network I/O inline: each event is built and dropped on
a bounded in-memory queue, and a **background task** drains the queue and performs the actual sends
(webhook POST / SMTP) off the event loop via :func:`asyncio.to_thread`. A send failure is logged and
the other transports still run — alerting is best-effort and never breaks delivery.

Transports use only the **standard library** (``urllib.request`` / ``smtplib``), so wiring real
notifications adds no dependency. Payloads have no message-body field, but they are **not**
PHI-free: some events still send free-text ``detail``/``reason`` off the box. docs/PHI.md row
10 names at least some of them, and is not a complete list.

Construction is config-driven: :func:`notifier_from_settings` turns an
:class:`~messagefoundry.config.settings.AlertsSettings` into a :class:`NotifierAlertSink`, or ``None``
when neither transport is configured (the engine then falls back to the logging sink).
"""

from __future__ import annotations

import abc
import asyncio
import datetime
import fnmatch
import html
import http.client
import json
import logging
import smtplib
import string
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from email.message import EmailMessage
from typing import Any, Generic, Protocol, TypeVar, cast

from messagefoundry.config.alert_webhook import (
    alert_host_allowed as alert_host_allowed,  # re-exported: __main__ and the tests import it here
)
from messagefoundry.config.alert_webhook import refuse_unbuildable_webhook_url
from messagefoundry.config.secretprovider import SecretProvider, resolve_connector_secret
from messagefoundry.config.settings import (
    _ALERT_CONTROL_EVENT_TYPES,
    AlertRule,
    AlertSeverity,
    AlertsSettings,
    EscalationTier,
)
from messagefoundry.config.tls_policy import (
    HopPosture,
    RevocationHopGuard,
    TrustAnchorPolicy,
    build_asserted_https_handler,
    build_smtp_tls_context,
    current_hop_posture,
    hop_url_host,
    smtp_login_approved,
)
from messagefoundry.connection_names import is_connection_name
from messagefoundry.controlchars import has_control_char, has_lone_surrogate
from messagefoundry.keyed_lock import KeyedLock, hold_keyed_lock
from messagefoundry.pipeline.alerts import (
    UNREACHED_ROLLUP_SOURCE,
    cert_monitor_stalled_detail,
    config_changed_detail,
    crl_expiry_detail,
    crl_reload_refused_detail,
    intake_pause_detail,
    remote_debug_refused_detail,
    sandbox_worker_refused_detail,
    shown_error_class,
)
from messagefoundry.restore_notice import RESTORE_ROLLBACK_NOTICE
from messagefoundry.transports.base import DeliveryError

# Not lazy, unlike the two transports imports below: _NoRedirectHandler subclasses one at import.
# Importing this module already loads the transports package through pipeline/__init__.py, so these
# add no import cost.
from messagefoundry.transports.bounded_read import NoRedirectHandler, build_strict_opener
from messagefoundry.transports.email import checked_envelope, envelope_refusal_under

__all__ = [
    "AlertTransport",
    "WebhookTransport",
    "EmailTransport",
    "AlertRuleSet",
    "NotifierAlertSink",
    "notifier_from_settings",
]

log = logging.getLogger(__name__)


class ControlCallback(Protocol):
    """#144 (ADR 0128): the injected async connection-control callback the notifier calls when a rule
    with a ``control_action`` fires. ``action`` is ``restart_inbound`` / ``restart_outbound`` and
    ``target`` is the connection name. Wired from ``api/app.py`` to the ``RegistryRunner`` so the sink
    never imports the runner (ADR 0128 §2).

    ``default_target`` is True when the rule set no ``control_target``, so ``target`` is the event's
    own bare name. The event does not say which namespace that name came from, and inbound and
    outbound names are separate namespaces, so the callback must not aim it at the other side
    (BACKLOG #2528)."""

    def __call__(self, action: str, target: str, *, default_target: bool) -> Awaitable[None]: ...


# Bound the in-memory backlog so a wedged transport (unreachable webhook) can't grow without limit;
# excess events are dropped with a warning rather than stalling the worker that enqueues them.
_MAX_QUEUE = 1000

# BACKLOG #5907 step 1: the bound on each transport's own queue (NotifierAlertSink's lanes). Each
# transport drains its own queue, so a slow or failing one fills only its own and cannot hold an
# alert from another; an alert its full queue refuses is counted (transport_dropped) and logged.
_LANE_MAX_QUEUE = 1000

# How long a cancelled drain waits for its alert sends to end their cancel cleanup (BACKLOG #5907).
# Short and fixed, so a send that swallows the cancel or cleans up slowly cannot hold the drain,
# and with it aclose(), much past its caller's timeout; a send still running then is left and
# logged. It stays under the API teardown's cut grace (api/app.py _CUT_GRACE_SECONDS, 0.1 s), so the
# drain's part of a close the teardown cuts ends inside that grace; test_alert_sinks pins the order.
# It bounds only the sends: aclose()'s wait for control tasks is not bounded by it.
_DRAIN_CANCEL_GRACE_SECONDS = 0.05

# Vault BACKLOG #3100 item 14: the instance-key prefix of a rollup of unreachable directory
# accounts, which opens an instance per set of accounts and has no inverse. Each new set is a new
# key, so on a flapping directory the per-key cooldown and occurrence entries would grow without
# bound. For these keys only, the notifier keeps both entries for the most recently emitted
# _ROLLUP_KEYS_KEPT keys and drops those of the least recent (NotifierAlertSink._keep_rollup). A
# key dropped that way pages on its next emit at the base escalation tier, as after a restart,
# while the durable tier keeps its highest. Bounded by count, not by cooldown, so no rollup's
# throttle or escalation changes until that many other sets have paged since it.
_ROLLUP_KEY_PREFIX = f"ad_reconcile_aborted:{UNREACHED_ROLLUP_SOURCE}:"
_ROLLUP_KEYS_KEPT = 1024


class _AlertStateStore(Protocol):
    """The narrow alert-state slice (ADR 0044, #56) the sink uses — a structural subset of the store's
    ``QueueStore`` protocol, kept inline so this module stays dependency-light. The upsert/auto-resolve
    are pure observers (no queue row, no finalizer) and are scheduled fail-soft off ``_emit``."""

    async def upsert_alert_instance(
        self,
        *,
        event_type: str,
        connection: str,
        severity: str,
        reason: str | None = ...,
        escalation_tier: int = ...,
        now: float | None = ...,
    ) -> None: ...

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = ...
    ) -> int: ...

    async def list_active_alert_instances(
        self,
        *,
        limit: int = ...,
        allowed_channels: Sequence[str] | None,
        suspended_until_after: float | None = ...,
    ) -> Sequence[Any]: ...


class _Generation(Protocol):
    """A live instance's generation (``store.AlertGeneration``)."""

    @property
    def id(self) -> int: ...
    @property
    def count(self) -> int: ...


class _FencedStore(_AlertStateStore, Protocol):
    """The read and the write a fenced resolve needs (BACKLOG #4916). Every shipped store has
    them; a store without them resolves unfenced, as before."""

    async def upsert_alert_instance(
        self,
        *,
        event_type: str,
        connection: str,
        severity: str,
        reason: str | None = ...,
        escalation_tier: int = ...,
        now: float | None = ...,
        raised_by: str | None = ...,
    ) -> None: ...

    async def open_alert_generations(
        self, *, event_type: str, connection: str | None = ...
    ) -> Sequence[_Generation]: ...

    async def resolve_alert_instances_fenced(
        self,
        *,
        event_type: str,
        connection: str,
        raised_by: str,
        seen: Any,
        now: float | None = ...,
    ) -> int: ...


def _fences(store: object) -> bool:
    return hasattr(store, "open_alert_generations") and hasattr(
        store, "resolve_alert_instances_fenced"
    )


class _ResolveFence:
    """Bound an auto-resolve to the raises it speaks for, with no clock (BACKLOG #4916).

    A resolve waits behind its key's FIFO lock, and its retries wait too, while another engine
    shard or node on the same store may raise the same key. Unfenced, the resolve then closes that
    newer raise. A ``last_seen <= now`` guard was refuted (decision d20261030T211551515-1de84e):
    under cross-node clock skew it leaves an alert open for good. The fence compares no clock.

    Each raise stamps the instance with its writer's random id (``raised_by``), and the resolve
    closes only what that id and a snapshot of the key allow. ``docs/adr/0044-operator-alert-state.md``,
    the BACKLOG #4916 amendment, states the rule. Only a store without the fence methods resolves
    unfenced."""

    def __init__(
        self,
        store: _FencedStore,
        *,
        event_type: str,
        connection: str,
        writer_id: str,
        verdict: bool,
    ) -> None:
        self._store = store
        self._verdict = verdict
        self._event_type = event_type
        self._connection = connection
        self._writer_id = writer_id
        self._snapshot: asyncio.Future[Sequence[_Generation]] | None = None
        self.superseded = False

    def begin(self) -> None:
        self._snapshot = self._read()

    def _read(self) -> asyncio.Future[Sequence[_Generation]]:
        return asyncio.ensure_future(
            self._store.open_alert_generations(
                event_type=self._event_type, connection=self._connection
            )
        )

    def end(self) -> None:
        snapshot = self._snapshot
        if snapshot is None:
            return
        if not snapshot.done():
            snapshot.cancel()
        elif not snapshot.cancelled():
            snapshot.exception()  # retrieved, so asyncio does not report a failed read again

    async def resolve(self, now: float) -> int:
        assert self._snapshot is not None  # begin ran
        self.superseded = False
        try:
            seen = await self._snapshot
        except Exception:
            # The attempt fails, so the retry loop logs it and tries again, and the next attempt
            # reads afresh: re-awaiting this failed read would fail every retry, and closing only
            # this writer's own raise would miss one an earlier run of this process left
            # (BACKLOG #4916, review round-c69a5607).
            self._snapshot = self._read()
            raise
        closed = await self._store.resolve_alert_instances_fenced(
            event_type=self._event_type,
            connection=self._connection,
            raised_by=self._writer_id,
            seen=seen[0] if seen else None,
            now=now,
        )
        if not closed and self._verdict:
            # The UPDATE has committed, so a fault here must not reach the retry loop: a retry
            # would run the resolve again and end in a false "gave up" ERROR. Not knowing, keep
            # what the clear dropped (superseded), which is the safe side.
            try:
                live = bool(
                    await self._store.open_alert_generations(
                        event_type=self._event_type, connection=self._connection
                    )
                )
            except Exception as exc:
                # Assumed, not observed: its own line, so the log never states a cause it did not see.
                self.superseded = True
                log.warning(
                    "alert-instance resolve for %s %r closed nothing and the re-read failed (%s); "
                    "assuming the instance is still open and keeping its in-memory alert state",
                    self._event_type,
                    self._connection,
                    type(exc).__name__,
                )
                return closed
            if live:
                self.superseded = True
                log.info(
                    "alert-instance resolve for %s %r closed nothing: a live instance remains "
                    "whose newest raise this clear does not speak for, so it stays open",
                    self._event_type,
                    self._connection,
                )
        return closed


#: Auto-resolution map (ADR 0044 D2): an inverse lifecycle event type resolves the matching open
#: instance(s) of the failure event type it cancels. ``connection_restored`` cancels the
#: ``connection_error`` raised on ``connection_lost``; ``connection_started``, which the runner emits
#: only for an operator's start or restart (``AlertSink.connection_started``, BACKLOG #1741), clears a
#: ``connection_stopped``. Keyed by the inverse event's ``type`` → the failure event ``type`` it resolves.
_AUTO_RESOLVE: dict[str, str] = {
    "connection_restored": "connection_error",  # kind config_fault: _CONFIG_FAULT_INSTANCE
    "connection_started": "connection_stopped",
    # #145: a leadership step-down / clean release / self-fence resolves this node's open leadership_acquired
    # instance; a DR fail-back resolves the open dr_activated. The open set then tracks the live leaders.
    "leadership_lost": "leadership_acquired",
    "dr_released": "dr_activated",
    # BACKLOG #5965: an activation, or a release that leaves a restarted box passive, resolves the
    # open critical dr_restarted_passive for the same box label. dr_activated and dr_released emit it.
    "dr_restart_cleared": "dr_restarted_passive",
    # #305: a start that OBSERVED a clean store principal resolves the open over-grant warning.
    "store_privilege_clean": "store_privilege_warning",
    # #2903 (ADR 0216): a start that read a Vault token and found it clean can resolve the open
    # warning for the same hop, fenced as the ADR 0044 BACKLOG #4916 amendment states.
    "vault_privilege_clean": "vault_privilege_warning",
    # #290: a bound that cleared its resume line resolves the open intake pause for the same bound.
    "intake_resumed": "intake_paused",
    # #2136: a reconcile pass that is evidence the breaker is not tripped, or that no hold stands,
    # resolves the open instance of that alert. Both carry the fixed "directory-reconciler" label.
    # #2538: the breaker inverse also resolves the referral's own ad_reconcile_aborted instance,
    # raised under the "directory-reconciler-referral" label once no referral stands.
    "ad_reconcile_breaker_cleared": "ad_reconcile_aborted",
    "ad_reconcile_hold_released": "ad_reconcile_held",
    # #2904: a CRL file the reload no longer refuses resolves the open refusal for the same file
    # on the same process.
    "crl_reload_applied": "crl_reload_refused",
    # vault BACKLOG #2613: a start with no security loosening resolves the open posture alert under
    # the same posture:start key, so for the same engine process.
    "posture_restored": "posture_loosened",
}


#: The alert instance of a ``connection_error`` of kind ``config_fault``, new in PR 3069 (BACKLOG
#: #5910): its own notification throttle, escalation count and instance, apart from a transport
#: ``connection_error``, so neither's page suppresses the other's or replaces its reason. A rule's
#: control action is not split this way: it is throttled per ``(event_type, connection)``
#: (``NotifierAlertSink._last_control``). ``connection_restored`` of the same kind resolves it.
#: ADR 0044's 2026-11-19 amendment states the instance key, and the 2026-11-19 amendment to ADR 0128 section 4 states the
#: notification and control throttles.
_CONFIG_FAULT_INSTANCE = "connection_error.config_fault"


def _instance_type(event: dict[str, Any]) -> str:
    """The event type an alert instance, and the sink's per-key state, is keyed on."""
    etype = str(event.get("type", ""))
    if etype == "connection_error" and event.get("kind") == "config_fault":
        return _CONFIG_FAULT_INSTANCE
    return etype


_T = TypeVar("_T")


class _BackgroundDispatcher(abc.ABC, Generic[_T]):  # noqa: UP046
    """A bounded in-memory queue drained by a single background task — the shared lifecycle behind
    :class:`NotifierAlertSink` (operator alerts) and the per-user security-event notifier. The queue
    caps the backlog so a wedged downstream can't grow memory without bound; excess items are dropped
    with a warning (see :meth:`_enqueue`).

    Subclasses implement :meth:`_handle` for the per-item work. It runs inside the background task,
    must push any blocking I/O off the loop (``asyncio.to_thread``), and must be **best-effort** — it
    swallows its own errors and never raises, since an exception out of ``_handle`` would kill the
    drain loop. It calls the ``delivered`` callback it is given once the item is delivered, which
    takes the item off :attr:`undelivered`; a second call for the same item does nothing.
    Items are handled one at a time; :class:`NotifierAlertSink`'s :meth:`_handle` only hands each
    item on to one bounded queue per transport, each drained by its own task (BACKLOG #5907 step
    1), and a cancel of a transport's task is bounded as :meth:`NotifierAlertSink._cut_sends`
    says. A cancel does not stop a worker thread a send started with ``asyncio.to_thread``, so
    that runs on to its own timeout.
    Lifecycle: :meth:`start` once an event loop is running (the ASGI lifespan does this),
    :meth:`aclose` on shutdown (enqueues a ``None`` sentinel, drains what's queued, then stops)."""

    def __init__(self, *, max_queue: int = _MAX_QUEUE) -> None:
        self._queue: asyncio.Queue[_T | None] = asyncio.Queue(maxsize=max_queue)
        self._task: asyncio.Task[None] | None = None
        # Queued, in flight, or handled without being delivered (BACKLOG #5907 step 4). api.app's
        # startup unwind (_unwind_failed_start) logs an alert notifier's count after its close,
        # its open_store failure path included since BACKLOG #5907 routed it there; it is handed
        # no security notifier. At least api.app's managed shutdown and __main__'s offline alert
        # feed close an alert notifier without reading the count. CORRECTED 2026-11-23 (BACKLOG
        # #8350 item 2): this read "Read at least by api.app's startup unwind, which logs it after
        # its close", which did not say that other closes leave it unread.
        self._undelivered = 0

    def _enqueue(self, item: _T, *, dropped: str | None) -> bool:
        """Non-blocking enqueue; on a full queue, drop the item with a warning (``dropped`` names it).
        Returns whether the item was queued.

        ``dropped=None`` drops without a line, for an item whose drop must not show in the general
        log (a lock notice, BACKLOG #1131; see ``auth.notifications.LOG_SILENT_EVENT_TYPES``)."""
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            if dropped is not None:
                log.warning("%s queue full; dropping %s", type(self).__name__, dropped)
            return False
        self._undelivered += 1
        return True

    @property
    def undelivered(self) -> int:
        """How many items were queued and not yet reported delivered, a count only (BACKLOG
        #5907): an item leaves it when :meth:`_handle` calls its ``delivered`` callback. What
        counts as delivered, and when a call can still come, is each subclass's :meth:`_handle`,
        for alerts :meth:`NotifierAlertSink._handle`."""
        return self._undelivered

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run())

    async def aclose(self) -> None:
        if self._task is None:
            return
        await self._queue.put(None)  # sentinel: drain what's queued, then stop
        try:
            await self._task
        finally:
            self._task = None

    async def _run(self) -> None:
        while True:
            item = await self._queue.get()
            if item is None:
                return
            await self._handle(item, self._one_shot_delivered())

    def _one_shot_delivered(self) -> Callable[[], None]:
        """The ``delivered`` callback for one item: its first call takes the item off
        :attr:`undelivered`, and any later call does nothing."""
        counted = False

        def delivered() -> None:
            nonlocal counted
            if not counted:
                counted = True
                self._undelivered -= 1

        return delivered

    @abc.abstractmethod
    async def _handle(self, item: _T, delivered: Callable[[], None]) -> None:
        """Process one queued item (best-effort, blocking I/O off-loop), calling ``delivered``
        once it is delivered. Must not raise."""


class AlertTransport(Protocol):
    """One delivery channel for an alert event. ``send`` does the actual (blocking) I/O — the
    :class:`NotifierAlertSink` always calls it from a background task, never inline on a worker.
    Each transport has its own bounded queue and task (BACKLOG #5907 step 1), so the transports a
    rule selected send concurrently and a send must not rely on a sibling's having run first; each
    gets its own shallow copy of the event.
    A send returns once its channel took the alert and raises when it did not, since
    :meth:`NotifierAlertSink._handle` counts a send that returned before a drain cancel reached it
    as delivered (BACKLOG #5907 step 4): a send that swallows its own failure reads as delivered.
    A send that raises ``CancelledError`` before a drain cancel reached it, as
    :meth:`NotifierAlertSink._handle` decides that, loses that transport's alert, logged, and the
    cancel ends that send's child task, not its siblings or the drain. A send must end promptly
    once cancelled: on a drain cancel, one still running past :data:`_DRAIN_CANCEL_GRACE_SECONDS`
    is left running, past ``aclose()``. A send the drain's cancel reached never counts as
    delivered, whether it raises or returns.

    ``recipients`` (#146) is the per-rule EMAIL recipient override the matching rule carried (``None`` =
    the transport's own default); ``context`` (#138) carries the extra non-PHI template values the
    notifier popped off the event (rule label + effective cooldown). Both are meaningful only to
    :class:`EmailTransport`; other transports (the webhook) accept and ignore them so the fan-out
    can call every transport uniformly."""

    name: str

    async def send(
        self,
        event: dict[str, Any],
        *,
        recipients: Sequence[str] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None: ...


def _subject(event: dict[str, Any]) -> str:
    severity = str(event.get("severity", "warning")).upper()
    subject = f"[MessageFoundry] {severity} {event['type']} — {event['connection']}"
    # One header line. Some keys carry operator-authored names (a username or a directory group,
    # BACKLOG #315), and a line break in one makes EmailMessage refuse the header, which would drop
    # the page. Collapse every character str.splitlines() breaks on, as _render_subject does for CR/LF.
    return " ".join(subject.splitlines())


def _body(event: dict[str, Any]) -> str:
    lines = [f"{k}: {v}" for k, v in event.items() if not k.startswith("_")]
    return "\n".join(lines)


# --- #138 (ADR 0127) operator-editable alert-email templates -----------------
#
# A template is a {name} placeholder string over the CLOSED non-PHI allowlist (settings
# ``_ALERT_TEMPLATE_VARS``), validated at config-load. Rendering re-walks ``string.Formatter().parse``
# (never ``str.format`` — no attribute/index/format-spec surface) and substitutes only allowlisted
# values; the HTML variant HTML-escapes every substituted value (the operator's literal markup is left
# intact). The subject strips CR/LF (header-injection defence). Values are non-PHI by construction.

_TEMPLATE_FORMATTER = string.Formatter()


def _iso_ts(ts: Any) -> str:
    """Render an epoch-seconds timestamp as ISO-8601 UTC, or ``""`` when absent/unparseable (a template
    value must never raise — it is best-effort formatting on the alert path)."""
    if ts is None:
        return ""
    try:
        return datetime.datetime.fromtimestamp(float(ts), tz=datetime.UTC).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def _num(value: Any) -> str:
    """Render a numeric template value (depth / age / cooldown), or ``""`` when the event lacks it."""
    return "" if value is None else str(value)


def _template_values(event: Mapping[str, Any], context: Mapping[str, Any]) -> dict[str, str]:
    """Build the substitution values for an alert-email template — EXACTLY the keys in
    ``_ALERT_TEMPLATE_VARS`` (a test pins the two in sync). All values are strings and non-PHI by
    construction; ``context`` carries the rule label + effective cooldown the notifier popped off the
    event (never on the webhook wire)."""
    return {
        "severity": str(event.get("severity", "warning")),
        "type": str(event.get("type", "")),
        "connection": str(event.get("connection", "")),
        "timestamp": _iso_ts(event.get("ts")),
        "depth": _num(event.get("depth")),
        "oldest_age_seconds": _num(event.get("oldest_age_seconds")),
        "cooldown_seconds": _num(context.get("cooldown_seconds")),
        "rule_id": str(context.get("rule_id") or ""),
    }


def _render_template(template: str, values: Mapping[str, str], *, escape: bool) -> str:
    """Substitute allowlisted ``{name}`` placeholders in ``template`` from ``values``. ``escape`` HTML-
    escapes each substituted VALUE (not the literal markup) for the HTML part. The template was validated
    at config-load, so every field name is a bare allowlisted identifier."""
    out: list[str] = []
    for literal, field, _spec, _conv in _TEMPLATE_FORMATTER.parse(template):
        out.append(literal)
        if field is not None:
            value = values.get(field, "")
            out.append(html.escape(value) if escape else value)
    return "".join(out)


def _render_subject(template: str, values: Mapping[str, str]) -> str:
    """Render a subject template and collapse CR/LF to spaces — a subject is one header line, so a
    stray newline (header-injection) is neutralised (values are non-PHI regardless)."""
    rendered = _render_template(template, values, escape=False)
    return rendered.replace("\r", " ").replace("\n", " ")


class _NoRedirectHandler(NoRedirectHandler):
    """Refuse to follow HTTP redirects on the outbound webhook POST (ASVS 15.3.2): a 3xx could
    divert the alert to an unintended host or be chained to probe an internal endpoint. Returning
    ``None`` makes urllib raise on the redirect instead of following it, so the send fails (logged)
    — the safe default for a fire-and-forget webhook."""


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Build the shared webhook opener: verifying https, never follows a redirect.

    The ``HTTPSHandler`` is NAMED rather than left for ``build_opener`` to fill in. urllib's default
    handler builds its own TLS context, which the engine never held a reference to — so this hop's
    suite list was inherited and unchecked. :func:`~messagefoundry.config.tls_policy.
    build_asserted_https_handler` returns that same default handler with its context asserted forward-
    secret (ASVS 12.1.2). It substitutes nothing: see that function for why replacing the context
    would have changed the handshake. Handler-for-handler identical to the previous
    ``build_opener(_NoRedirectHandler)``, apart from two deliberate changes. The suite list takes the
    approved AEAD default every engine-built hop takes (BACKLOG #300). And ``build_strict_opener``
    reads each reply with the strict response class, keeping the same TLS context (BACKLOG #2052).

    A named function apart from :func:`_shared_no_redirect_opener`, so a test can call the exact
    construction the shared opener is built from and get a fresh one.

    Built through the ``tls_policy`` factory so this module still never names ``ssl`` itself, matching
    the plain-data TLS settings :class:`EmailTransport` carries for the same reason."""
    return build_strict_opener(
        _NoRedirectHandler,
        build_asserted_https_handler(connector="alert webhook destination"),
    )


_shared_opener: urllib.request.OpenerDirector | None = None
_shared_opener_lock = threading.Lock()


def _shared_no_redirect_opener() -> urllib.request.OpenerDirector:
    """The shared opener, reused for every webhook POST: built on first use, the same object after.

    Built on first use, not at import (BACKLOG #2484): an OpenSSL build that refuses a list the engine
    sets on every TLS context raises ``EngineTlsListRefused`` from the build, and at import that
    surfaced as a failed import of this module, not as a refusal of the webhook. A build that raises
    caches nothing, so the next POST is refused the same way. The lock keeps two threads racing the
    first POST to one opener, as the REST twin does."""
    global _shared_opener
    opener = _shared_opener
    if opener is not None:
        return opener
    with _shared_opener_lock:
        if _shared_opener is None:
            _shared_opener = _build_no_redirect_opener()
        return _shared_opener


#: The webhook hop's OWN way across its revocation refusal (BACKLOG #2193). The connection-shaped
#: default names ``[tls].crl_file`` and a connection's attestation, and neither reaches this hop: it
#: dials through :func:`_shared_no_redirect_opener`, built with no trust anchor, so no CRL can
#: reach its context, and it is not a connection. So the attestation pair is the only lever, as on
#: the Vault hops (ADR 0173 section 12).
_WEBHOOK_WAYS_ACROSS = (
    "No CRL can reach this hop. Set [alerts].webhook_tls_revocation_attested = true with an "
    "[alerts].webhook_tls_revocation_attested_reason that says what covers revocation of the "
    "webhook host's certificate."
)

#: The alerts SMTP login's OWN way across its revocation refusal (BACKLOG #2193). ``[tls].crl_file``
#: reaches this hop's context through the trust anchor :func:`send_plain_email` resolves, but
#: only where the caller handed the sink a ``[tls]`` policy, so it is offered beside the
#: ``[alerts]`` pair only then; a connection's attestation is not, as this is no connection.
#: Each remedy is written out in full, so a grep for the sentence a refusal printed finds it.
_ALERT_SMTP_WAYS_ACROSS = (
    "Configure [tls].crl_file so the engine checks a CRL on this hop (it is instance-wide: every "
    "non-loopback hop it reaches then needs its issuer's CRL in that file, or its handshake "
    "fails), or set [alerts].email_tls_revocation_attested = true with an "
    "[alerts].email_tls_revocation_attested_reason. Or remove [alerts].email_username and the "
    "password to send unauthenticated, which takes no revocation guard."
)

#: The same refusal's way across where the sink was built with no ``[tls]`` policy (BACKLOG
#: #5527): ``[tls].crl_file`` cannot reach this hop's context then, whatever the file says, so
#: setting it is not offered as a remedy on its own.
_ALERT_SMTP_WAYS_ACROSS_NO_POLICY = (
    "This sink was built with no [tls] policy, so [tls].crl_file does not reach this hop. "
    "Set [alerts].email_tls_revocation_attested = true with an "
    "[alerts].email_tls_revocation_attested_reason, or build the sink with the instance [tls] "
    "policy (trust_anchor_policy where the sink or its notifier factory is called, or "
    "tls_settings for an app) and a [tls].crl_file holding the relay issuer's CRL (it is "
    "instance-wide: every non-loopback hop it reaches then needs its issuer's CRL in that file, "
    "or its handshake fails). Or remove [alerts].email_username and the password to send "
    "unauthenticated, which takes no revocation guard."
)


def _alert_hop_posture(posture: HopPosture | None) -> HopPosture:
    """The posture both ``[alerts]`` revocation guards judge on: the one passed, else the ambient
    one, else enforcing. **An unknown posture counts as enforcing**, by ADR 0173 section 12, as on
    the Vault hops and the AI broker, though those two do not read the stamped posture first; it
    cannot relax a hop. This differs from at least the LDAPS bind, the OIDC legs and the FTPS hops,
    where :meth:`RevocationHopGuard.enforce_construction` no-ops with no posture."""
    if posture is not None:
        return posture
    ambient = current_hop_posture()
    return ambient if ambient is not None else HopPosture.fail_closed(enforcing=None)


#: The ``[alerts]`` revocation attestation flags as the two guard calls below name them, so each
#: call names its flag once: it is both the flag the reason check names and, prefixed, the
#: declaration the attested-crossing line names. They are not the only spelling. The remedy
#: sentences above and the ``AlertsSettings`` fields spell the same names again.
_WEBHOOK_ATTESTATION = "webhook_tls_revocation_attested"
_EMAIL_ATTESTATION = "email_tls_revocation_attested"


def _attested_with_a_reason(attested: bool, reason: str | None, *, flag: str) -> bool:
    """Whether an ``[alerts]`` revocation attestation counts, refusing one that cannot be recorded.

    The settings load refuses a flag with no reason, a blank one, or one holding a control
    character or a lone surrogate; a transport built directly skips that load, so the guard
    refuses them here too, as the AI broker does. The reason is written into the attested-crossing
    WARNING, where a CR or LF could forge a log line. Only the value ``True`` counts."""
    if attested is not True:
        return False
    if not (reason and reason.strip()):
        raise ValueError(
            f"[alerts].{flag}=true requires an [alerts].{flag}_reason that says what covers "
            "revocation of the hop's certificate"
        )
    if has_control_char(reason) or has_lone_surrogate(reason):
        raise ValueError(
            f"[alerts].{flag}_reason must not contain control characters or lone surrogates"
        )
    return True


def _refuse_off_allowlist_smtp_host(host: str, allowed_hosts: Sequence[str]) -> None:
    """Refuse an ``[alerts]`` SMTP relay that ``[alerts].smtp_allowed_hosts`` does not admit.

    Run where :class:`EmailTransport` and the security notifier are built and at every send, before
    any other work, whatever the login and TLS settings: a relay with no login takes no revocation
    guard, and this check must not ride behind that guard's early return."""
    if not alert_host_allowed(host, allowed_hosts):
        raise ValueError(
            f"SMTP host {host!r} is not in the configured allowlist, [alerts].smtp_allowed_hosts"
        )


def _refuse_webhook_revocation(
    url: str,
    *,
    posture: HopPosture | None,
    attested: bool,
    attested_reason: str | None,
) -> None:
    """Apply the ADR 0173 revocation-hop guard to the https alert webhook (BACKLOG #2193 slice (d)).

    The POST can carry the webhook's path token, which Slack and Teams treat as the credential, over
    https the engine verifies. Stdlib ssl checks no OCSP or CRL there, so a revoked but unexpired
    certificate would be accepted with no refusal and no record.

    ``context=None``: the hop dials through :func:`_shared_no_redirect_opener`, and no
    CRL reaches it, so the owner ruling of 2026-10-27 gave it an attestation pair on the pattern of
    ADR 0173 section 12, and no CRL lever. ``posture`` is PASSED, because the sink is built in the
    API lifespan outside every ``active_hop_posture`` scope. ``None`` reads the ambient posture, and
    where none is stamped it counts as enforcing (:func:`_alert_hop_posture`), not as the no-op the
    LDAPS bind keeps. A cleartext ``http`` URL takes no revocation guard: there is no certificate,
    and the cleartext refusal owns that hop.

    It reads no allowlist. :class:`WebhookTransport` refuses a host off
    ``[alerts].webhook_allowed_hosts`` before it calls this (BACKLOG #5088), so every host judged
    here is one the egress policy admits, and an off-allowlist host is refused at the build rather
    than built unjudged."""
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        return
    RevocationHopGuard.capture(
        # The host urllib dials, percent-decoded as urllib decodes it (vault BACKLOG #3533 item
        # 14): "[::1%3a2]" dials ::1:2, not ::1 in zone "3a2". A userinfo URL, which could make a
        # parser disagree with it, is refused before this runs (refuse_url_credentials).
        host=urllib.parse.unquote(hop_url_host(url, cell="[alerts].webhook_url")),
        cell="[alerts] webhook POST (verified TLS, no revocation check)",
        description=(
            "can carry the alert webhook's path token over verified https and performs no "
            "certificate revocation checking"
        ),
        attested=_attested_with_a_reason(attested, attested_reason, flag=_WEBHOOK_ATTESTATION),
        context=None,
        posture=_alert_hop_posture(posture),
        ways_across=_WEBHOOK_WAYS_ACROSS,
        attested_reason=attested_reason,
        connection=None,  # the alerts sink, not a connection
        declaration=f"[alerts].{_WEBHOOK_ATTESTATION}",
    ).enforce_construction()


def _alerts_smtp_context(
    *,
    host: str,
    verify: bool,
    ca_file: str | None,
    trust_anchor_policy: TrustAnchorPolicy | None,
) -> Any:  # an ssl.SSLContext; this module never imports ssl (the crypto inventory gate)
    """The ``[alerts]`` SMTP hop's TLS context: the one recipe :func:`send_plain_email` sends on
    and :func:`_refuse_alert_smtp_revocation` judges (BACKLOG #2193), so the two cannot drift."""
    return build_smtp_tls_context(
        host=host,
        cell=ALERTS_SMTP_CELL,
        verify=verify,
        ca_file=ca_file,
        trust_anchor_policy=trust_anchor_policy,
        ca_setting="[alerts].email_tls_ca_file",
    )


def _refuse_alert_smtp_revocation(
    *,
    host: str,
    use_tls: bool,
    username: str | None,
    tls_verify: bool,
    tls_ca_file: str | None,
    trust_anchor_policy: TrustAnchorPolicy | None,
    posture: HopPosture | None,
    attested: bool,
    attested_reason: str | None,
) -> None:
    """Apply the ADR 0173 revocation-hop guard to the ``[alerts]`` SMTP login (BACKLOG #2193 slice
    (c)). Called where :class:`EmailTransport` and the security notifier are built.

    With ``username`` set, every send runs SMTP AUTH, so the login password crosses a STARTTLS hop
    the engine verifies. Stdlib ssl checks no OCSP or CRL, so a revoked but unexpired relay
    certificate would be accepted with no refusal and no record. The owner ruling of 2026-10-27
    guards that hop, with ``[tls].crl_file`` or the ``[alerts]`` attestation pair as the levers.
    ``[tls].crl_file`` reaches the hop only where the caller passes ``trust_anchor_policy``, so
    the refusal offers it only then (BACKLOG #5527).

    **A hop with no login takes no guard**, by the same ruling, recorded in ADR 0173: it carries no
    credential. The decline does not rest on what the body holds, and an alert body is not PHI-free
    in the shipped code: the docs/PHI.md logging-inventory rows 11 and 12 say what crosses, and
    ADR 0173's note of 2026-11-10 records the owner ruling that this decline stands. A hop with
    ``use_tls`` or ``tls_verify`` off builds no verifying context, and a login over one is refused
    at load and again at each send, so there is nothing for this guard to judge.

    It reads no allowlist. Both callers refuse a relay off ``[alerts].smtp_allowed_hosts`` before
    they call this (BACKLOG #5088), with or without a login, so every relay judged here is one the
    egress policy admits, and an off-allowlist relay is refused at the build rather than built
    unjudged.

    The context is built by :func:`_alerts_smtp_context`, the recipe :func:`send_plain_email` runs
    for every send, from the same arguments, so a ``[tls].crl_file`` that really loads there relaxes the refusal, and the guard
    never reads the setting. A CRL that cannot be loaded refuses here, and so at the build.

    ``posture`` is PASSED, because both callers are built outside every ``active_hop_posture``
    scope. ``None`` reads the ambient posture, and where none is stamped it counts as enforcing
    (:func:`_alert_hop_posture`), as for the webhook."""
    if username is None or not use_tls or not tls_verify:
        return
    RevocationHopGuard.capture(
        host=host,
        cell="[alerts] SMTP login to the relay (verified TLS, no revocation check)",
        description=(
            "carries the [alerts] SMTP login password over verified STARTTLS but performs no "
            "certificate revocation checking"
        ),
        attested=_attested_with_a_reason(attested, attested_reason, flag=_EMAIL_ATTESTATION),
        context=_alerts_smtp_context(
            host=host,
            verify=True,
            ca_file=tls_ca_file,
            trust_anchor_policy=trust_anchor_policy,
        ),
        posture=_alert_hop_posture(posture),
        ways_across=(
            _ALERT_SMTP_WAYS_ACROSS
            if trust_anchor_policy is not None
            else _ALERT_SMTP_WAYS_ACROSS_NO_POLICY
        ),
        attested_reason=attested_reason,
        connection=None,  # the alerts sink and the security notifier, not a connection
        declaration=f"[alerts].{_EMAIL_ATTESTATION}",
    ).enforce_construction()


class WebhookTransport:
    """POST the event as JSON to a configured URL (fronts Slack/Teams/PagerDuty/custom webhooks)."""

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 10.0,
        allowed_hosts: tuple[str, ...] = (),
        posture: HopPosture | None = None,
        revocation_attested: bool = False,
        revocation_attested_reason: str | None = None,
    ) -> None:
        # The posture-free checks, stated once in config/alert_webhook.py, which settings load
        # runs too (vault BACKLOG #3533 item 14). It returns the value it judged, with the
        # whitespace it strips gone; the revocation guard, each POST and the dial read that value.
        url = refuse_unbuildable_webhook_url(url, allowed_hosts)
        # BACKLOG #2484: build the shared opener here, so an OpenSSL that refuses the engine's list
        # refuses the start, as the #5088 allowlist check does, rather than failing every POST.
        _shared_no_redirect_opener()
        # BACKLOG #2193 slice (d): last, so a URL another check refuses never logs a crossing.
        _refuse_webhook_revocation(
            url,
            posture=posture,
            attested=revocation_attested,
            attested_reason=revocation_attested_reason,
        )
        self.url = url
        self.timeout = timeout
        # Optional egress allowlist (lower-cased); empty = any host. SSRF defense-in-depth (1.3.6).
        self.allowed_hosts = tuple(h.lower() for h in allowed_hosts)
        self.name = "webhook"

    async def send(
        self,
        event: dict[str, Any],
        *,
        recipients: Sequence[str] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        # recipients (#146) + context (#138) are EMAIL-only; a webhook has neither a per-rule recipient nor
        # an email template — accept and ignore them so the notifier's fan-out is uniform.
        await asyncio.to_thread(self._post, event)

    def _post(self, event: dict[str, Any]) -> None:
        # Guard the scheme before opening: urllib would otherwise honour file:/ftp:/custom schemes
        # (bandit B310). The URL is operator-configured, but an https-only check is cheap
        # defense-in-depth so a typo'd or hostile config can't turn an alert POST into a local-file
        # read. With the scheme provably https here, the Request nosec is justified.
        url = refuse_unbuildable_webhook_url(self.url, self.allowed_hosts)
        # Never serialize INTERNAL routing keys (``_``-prefixed: e.g. the #146 ``_recipients`` override)
        # onto the wire — the fan-out pops them before send, but strip defensively so a webhook
        # payload can never carry recipient addresses / internal metadata even if a key slips through.
        payload = {k: v for k, v in event.items() if not k.startswith("_")}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310  # nosec B310 — scheme guarded to https above
            url,  # the value the screen judged, as its contract says
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # Bounded so the drain cannot be turned into a memory exhaustion by a webhook host that
        # answers an alert POST with an arbitrarily large body (ASVS 15.2.2). Imported lazily.
        from messagefoundry.transports.bounded_read import drain_2xx_reply

        # Defence in depth (vault BACKLOG #3533 item 14): http.client's InvalidURL quotes the
        # request target, whose path can carry the webhook's token. The screen above refuses the
        # shapes known to raise it, and any other is re-raised with fixed text, outside the
        # handler, so no chain link holds the original either.
        unsendable = False
        try:
            # The no-redirect opener (not urllib.request.urlopen) so a 3xx can't divert the POST
            # (15.3.2).
            with _shared_no_redirect_opener().open(req, timeout=self.timeout) as resp:
                # Drain (bounded) so the connection can be reused/closed cleanly. The body is
                # discarded, so completeness is not checked: the POST has already been accepted by
                # this point, and failing the drain on a short reply would report an alert as
                # undelivered when the host took it. The byte bound still applies -- an unbounded
                # drain is a memory exhaustion whether or not anyone reads the bytes.
                #
                # An over-cap body after a 2xx counts as delivered, with a WARNING: owner ruling
                # 2026-10-12 (#3040 item 1), which extends the owner ruling of 2026-10-05, "decide
                # by who reads the body", to this sink. Nothing reads this body. The label is
                # fixed, so the WARNING does not carry the configured host.
                drain_2xx_reply(resp, connector="alert webhook")
        except http.client.InvalidURL:
            unsendable = True
        if unsendable:
            raise http.client.InvalidURL(
                "[alerts].webhook_url could not be sent by http.client; the URL is not repeated "
                "here, since its path can carry the webhook's token"
            )


#: The name the alerts SMTP hop logs under. The security notifier registers its verification-off
#: warning under the same name at construction (BACKLOG #1131), so the two must not drift.
ALERTS_SMTP_CELL = "alerts SMTP transport"


def send_plain_email(
    *,
    host: str,
    port: int,
    sender: str,
    recipients: list[str],
    subject: str,
    body: str,
    use_tls: bool = True,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 30.0,
    allowed_hosts: tuple[str, ...] = (),
    html_body: str | None = None,
    tls_verify: bool = True,
    tls_ca_file: str | None = None,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
) -> None:
    """Send one email via SMTP (STARTTLS by default). Blocking — call via ``asyncio.to_thread``. Shared
    by :class:`EmailTransport` (ops alerts) and the per-user security-event notifier. An optional
    ``allowed_hosts`` egress allowlist gates the SMTP host. ``body`` (plain text) is ALWAYS the primary
    part; ``html_body`` (#138) adds an HTML **alternative** (``multipart/alternative``) when provided —
    the message is never HTML-only.

    **The STARTTLS hop is VERIFIED (#323, layer 3).** ``smtplib.starttls()`` takes no context by
    default and falls back to :func:`ssl._create_stdlib_context`, which **is**
    ``ssl._create_unverified_context`` — measured on CPython 3.14.6: ``verify_mode=CERT_NONE``,
    ``check_hostname=False``. So this hop was encrypted but **unauthenticated**: an on-path attacker
    presenting any certificate read the alert body and the SMTP AUTH credential. It now builds an
    explicit verifying context through the same :func:`~messagefoundry.config.tls_policy.
    build_smtp_tls_context` factory as the EMAIL and DIRECT connectors (layers 1–2), so all three SMTP
    cells share one policy.

    ``tls_verify=False`` is the audited escape and is **not** gated here. This cell is built OUTSIDE
    ``build_check_registry``'s ``active_hop_posture`` scope — measured: the contextvar is stamped only
    in ``pipeline/wiring_runner.py`` — so the connectors' clamped
    ``weakened_tls_escape_permitted_here()`` read no posture here. It fell back to the UNCLAMPED escape
    and gave an enforcing PHI instance no refusal at all; since vault BACKLOG #2354 it fails closed,
    which would refuse with no way across. Either way it cannot carry an acknowledgment. The refusal is therefore an acknowledgment
    switch at the **serve gate** (``[security].allow_unverified_alert_smtp_tls``) instead, which is
    also why layer 3 was deferred out of layers 1–2 rather than folded in.

    There is deliberately **no** ``SMTP_SSL`` arm: this cell has never had one, so
    ``[alerts].email_smtp_port=465`` (implicit TLS) does not work here and is out of scope — see #323's
    residual, which states it rather than fixing it silently."""
    _refuse_off_allowlist_smtp_host(host, allowed_hosts)
    # SMTP AUTH over an un-encrypted channel puts the password on the wire (BACKLOG #1171, ASVS
    # 11.4.1). The AUTH call below runs whenever a username is set, while STARTTLS runs only when
    # `use_tls` — so `[alerts].email_use_tls=false` beside `email_username` sent the credential in
    # cleartext, with no refusal at the function, at EmailTransport, or at the serve gate.
    #
    # ABSOLUTE, matching the sibling arms rather than introducing a second rule: transports/email.py
    # and transports/direct.py already refuse this exact combination at construction, and their tests
    # set the escape env var and still assert the raise. So there is no escape here either — a
    # credential over cleartext is refused on every instance, in every environment.
    #
    # IT LIVES HERE RATHER THAN AT THE SERVE GATE, and the docstring above is precisely why that is
    # consistent: the tls_verify=false decision was pushed to the serve gate because it needs the
    # CLAMPED posture, which this module cannot read. This refusal needs NO posture, so the chokepoint
    # every caller passes belongs to it — EmailTransport.send and security_notify both pass the same
    # `[alerts].email_use_tls` knob, so one refusal here covers both rather than two that can drift.
    if username is not None and not use_tls:
        raise ValueError(
            "alerts SMTP sends AUTH credentials over cleartext (use_tls=false); refused — "
            "credentials require STARTTLS. Set [alerts].email_use_tls=true, or drop "
            "[alerts].email_username/email_password to send unauthenticated."
        )
    # Vault BACKLOG #3533 item 3: nor to a relay whose certificate is not verified. AlertsSettings
    # refuses that pair at load; this repeats it for a caller that never built one, such as a
    # direct EmailTransport or SecurityEventNotifier.
    if username is not None and not tls_verify:
        raise ValueError(
            "alerts SMTP would send AUTH credentials to a relay whose certificate is not verified "
            "(tls_verify=false); refused, with no escape. Set [alerts].email_tls_verify=true, or "
            "drop [alerts].email_username/email_password to send unauthenticated."
        )
    # The Email destination's address rule, here at the chokepoint every caller passes, so a rule's
    # recipient override and a per-user notice address are held to it too. MAIL FROM and RCPT TO are
    # passed explicitly below rather than derived from a parse of the headers (vault BACKLOG #2870).
    envelope = checked_envelope(ALERTS_SMTP_CELL, sender, recipients)
    # Built AFTER the allowlist check, deliberately, so a disallowed host raises before ANY other
    # work happens. The builds refuse it first since BACKLOG #5088, so this is the send's own
    # copy of that order, which test_the_build_and_the_send_apply_one_allowlist_test pins.
    tls_context = (
        _alerts_smtp_context(
            host=host,
            verify=tls_verify,
            ca_file=tls_ca_file,
            trust_anchor_policy=trust_anchor_policy,
        )
        if use_tls
        else None
    )
    msg = EmailMessage()
    # The Subject header refuses some lone surrogates as it is set, and set_content() and
    # add_alternative() encode with a bare str.encode(). Each raises a UnicodeEncodeError whose text
    # names the character and whose `.object` is the whole value, and the notifier logs a failed
    # send with exc_info. Keep only the type name, and raise outside the handler so neither chain
    # link holds that error (vault BACKLOG #3011). The subject and the body get separate arms, as
    # the Email destination's headers and body do, so the refusal names the right one.
    failure = ""
    try:
        msg["Subject"] = subject
    except UnicodeError as exc:
        failure = type(exc).__name__
    if failure:
        raise ValueError(f"{ALERTS_SMTP_CELL}: the alert subject could not be encoded ({failure})")
    envelope.address(msg)
    try:
        msg.set_content(body)  # plain-text part is always kept (never HTML-only)
        if html_body is not None:
            msg.add_alternative(html_body, subtype="html")
    except UnicodeError as exc:
        failure = type(exc).__name__
    if failure:
        raise ValueError(f"{ALERTS_SMTP_CELL}: the alert body could not be encoded ({failure})")
    refusal: DeliveryError | None = None
    try:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            if use_tls:
                # context= is REQUIRED (#323): starttls()'s own default verifies NOTHING.
                smtp.starttls(context=tls_context)
            if username is not None:
                # NOT smtp.login(): it tries CRAM-MD5 FIRST, an HMAC over MD5 (BACKLOG #1171,
                # ASVS 11.4.1). The refusal above already guarantees use_tls here, so
                # channel_encrypted is not merely asserted -- it is the same value that gate read.
                # The helper's own cleartext-AUTH refusal is absolute, matching that gate: this
                # cell has no escape, and neither do the two connectors.
                smtp_login_approved(
                    smtp,
                    username,
                    password or "",
                    channel_encrypted=use_tls,
                    cell=ALERTS_SMTP_CELL,
                )
            # A recipient refusal raises what CheckedEnvelope.send says: an error that names the
            # cell and counts, never an address or a reply text (vault BACKLOG #2924, #2884).
            envelope.send(smtp, msg, cell=ALERTS_SMTP_CELL)
    except smtplib.SMTPException as exc:
        # A QUIT refused after a permanent refusal must not hide it; raised below, outside this
        # handler. Any other SMTP failure propagates unchanged.
        refusal = envelope_refusal_under(exc)
        if refusal is None:
            raise
    if refusal is not None:
        raise refusal


class EmailTransport:
    """Send the event as an email via SMTP (STARTTLS by default). By default a fixed subject + key/value
    plain-text body; with #138 (ADR 0127) templates configured, an operator-authored subject / plain body
    / HTML alternative over the closed non-PHI variable allowlist (validated at config-load)."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        sender: str,
        recipients: list[str],
        use_tls: bool = True,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 30.0,
        allowed_hosts: tuple[str, ...] = (),
        subject_template: str | None = None,
        body_template: str | None = None,
        html_template: str | None = None,
        tls_verify: bool = True,
        tls_ca_file: str | None = None,
        trust_anchor_policy: TrustAnchorPolicy | None = None,
        posture: HopPosture | None = None,
        revocation_attested: bool = False,
        revocation_attested_reason: str | None = None,
    ) -> None:
        # BACKLOG #5088: the allowlist send_plain_email applies first at every send, here first at
        # the build, so a relay it would refuse at every send refuses the start instead. Ahead of
        # the revocation guard, which reads no allowlist and skips a relay with no login.
        _refuse_off_allowlist_smtp_host(host, allowed_hosts)
        # send_plain_email checks the addresses at every send. Checking here too means a bad
        # [alerts].email_from or email_to refuses at startup, not at the first alert (#2870).
        checked_envelope(ALERTS_SMTP_CELL, sender, recipients)
        # BACKLOG #2193 slice (c): the login's revocation guard, at the build rather than per send,
        # so an enforcing instance refuses the start, not the first alert.
        _refuse_alert_smtp_revocation(
            host=host,
            use_tls=use_tls,
            username=username,
            tls_verify=tls_verify,
            tls_ca_file=tls_ca_file,
            trust_anchor_policy=trust_anchor_policy,
            posture=posture,
            attested=revocation_attested,
            attested_reason=revocation_attested_reason,
        )
        self.host = host
        self.port = port
        self.sender = sender
        self.recipients = recipients
        self.use_tls = use_tls
        self.username = username
        self.password = password
        self.timeout = timeout
        # #323 layer 3: carried as PLAIN DATA, not a pre-built ssl.SSLContext, so this module and
        # security_notify.py never name `ssl` and the single context factory stays in config/tls_policy.py.
        self.tls_verify = tls_verify
        self.tls_ca_file = tls_ca_file
        self.trust_anchor_policy = trust_anchor_policy
        # Optional egress allowlist (lower-cased) for the SMTP host; empty = any (WP-11c, parity with
        # the webhook allowlist). The alert payload has no message-body field, but it can carry
        # free-text detail (docs/PHI.md row 11); this allowlist is the egress control for that hop.
        self.allowed_hosts = tuple(h.lower() for h in allowed_hosts)
        # #138: operator-editable templates (None = fixed subject/body). Validated at config-load.
        self.subject_template = subject_template
        self.body_template = body_template
        self.html_template = html_template
        self.name = "email"

    async def send(
        self,
        event: dict[str, Any],
        *,
        recipients: Sequence[str] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        await asyncio.to_thread(self._send, event, recipients, context)

    def _send(
        self,
        event: dict[str, Any],
        recipients: Sequence[str] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        # #146: a matching rule may re-target the email — use its recipients when present, else the
        # global [alerts].email_to this transport was built with. Addresses are operator config (not PHI).
        to = list(recipients) if recipients else self.recipients
        # #138: render operator templates when configured, else the fixed subject/body. The plain-text
        # part is ALWAYS present (an html_template alone still sends the default/plain body as text).
        subject = _subject(event)
        body = _body(event)
        html_body: str | None = None
        if self.subject_template or self.body_template or self.html_template:
            values = _template_values(event, context or {})
            if self.subject_template:
                subject = _render_subject(self.subject_template, values)
            if self.body_template:
                body = _render_template(self.body_template, values, escape=False)
            if self.html_template:
                html_body = _render_template(self.html_template, values, escape=True)
        send_plain_email(
            host=self.host,
            port=self.port,
            sender=self.sender,
            recipients=to,
            subject=subject,
            body=body,
            use_tls=self.use_tls,
            username=self.username,
            password=self.password,
            timeout=self.timeout,
            allowed_hosts=self.allowed_hosts,
            html_body=html_body,
            tls_verify=self.tls_verify,
            tls_ca_file=self.tls_ca_file,
            trust_anchor_policy=self.trust_anchor_policy,
        )


@dataclass(frozen=True)
class _RuleDecision:
    """How to handle one event: its ``severity``, the transports to fire (``None`` = every configured
    transport; ``()`` = suppress entirely), the re-alert ``cooldown_seconds`` (``None`` = the notifier's
    global ``realert_seconds``), and the per-rule email ``recipients`` override (``None`` = the global
    ``[alerts].email_to``; #146)."""

    severity: str
    transports: tuple[str, ...] | None
    cooldown_seconds: float | None
    recipients: tuple[str, ...] | None = None
    rule_id: str | None = None  # #138 — the matching rule's operator label ({rule_id} template var)
    control_action: str | None = None  # #144 — restart_inbound/restart_outbound to fire on match
    control_target: str | None = None  # #144 — the connection to act on (None = the event's own)
    # #81 (ADR 0133) — the matched rule's occurrence-driven escalation tiers, SORTED ascending by
    # after_count so _emit applies the highest satisfied tier by the in-memory occurrence count. () = none.
    escalate: tuple[EscalationTier, ...] = ()


# An event matching no rule keeps today's behaviour: warning, every transport, the global throttle, the
# global recipient list, no rule label, no control action.
_DEFAULT_DECISION = _RuleDecision(
    severity=AlertSeverity.WARNING.value,
    transports=None,
    cooldown_seconds=None,
    recipients=None,
    rule_id=None,
    control_action=None,
    control_target=None,
)


#: The severity an event type carries where that is not warning: when no rule matches it, and
#: when the matching rule names no ``severity`` of its own (:meth:`AlertRuleSet.decide`). A rule
#: that names one still sets it. BACKLOG #5965: an activated DR box that came back up passive
#: holds no DR role, and the owner's ruling of 2026-11-25 makes that page critical.
_DEFAULT_SEVERITY: dict[str, str] = {
    "dr_restarted_passive": AlertSeverity.CRITICAL.value,
}


class AlertRuleSet:
    """Evaluate operator alert rules (ADR 0014) against an event, returning the **first** matching
    rule's :class:`_RuleDecision` (severity / transports / cooldown) or the default. Pure and
    synchronous, so the notifier consults it inline on the worker and it is unit-testable without the
    async sink."""

    def __init__(self, rules: Sequence[AlertRule]) -> None:
        self._rules = tuple(rules)

    def decide(self, event: Mapping[str, Any], now: float | None = None) -> _RuleDecision:
        # #81 (ADR 0133): `now` (epoch wall-clock) makes schedule-aware rules time-dependent; the caller
        # (_emit) passes time.time(). None keeps the previous unconditional behaviour for direct callers.
        now_dt = datetime.datetime.fromtimestamp(
            time.time() if now is None else now, tz=datetime.UTC
        )
        default_severity = _DEFAULT_SEVERITY.get(str(event.get("type", "")))
        for rule in self._rules:
            if self._matches(rule, event, now_dt):
                # #143: a per-rule static mute suppresses the NOTIFICATION (transports=()) — equivalent to
                # transports=[], but reads as intent. State is still recorded (AC-3, in _emit before the
                # suppression return) and a #144 control action still fires (quiet auto-remediation).
                transports: tuple[str, ...] | None
                if rule.mute:
                    transports = ()
                else:
                    transports = None if rule.transports is None else tuple(rule.transports)
                recipients = None if rule.recipients is None else tuple(rule.recipients)
                # #81: carry the escalation tiers SORTED ascending by after_count so _emit applies the
                # highest satisfied tier and breaks at the first unsatisfied one.
                escalate = tuple(sorted(rule.escalate, key=lambda t: t.after_count))
                # BACKLOG #5965: a rule that leaves `severity` out keeps the event type's default.
                severity = rule.severity.value
                if default_severity is not None and "severity" not in rule.model_fields_set:
                    severity = default_severity
                return _RuleDecision(
                    severity,
                    transports,
                    rule.cooldown_seconds,
                    recipients,
                    rule.id,
                    rule.control_action,
                    rule.control_target,
                    escalate,
                )
        if default_severity is not None:
            return replace(_DEFAULT_DECISION, severity=default_severity)
        return _DEFAULT_DECISION

    @staticmethod
    def _matches(rule: AlertRule, event: Mapping[str, Any], now_dt: datetime.datetime) -> bool:
        etype = str(event.get("type", ""))
        if rule.event_type != "any" and rule.event_type != etype:
            return False
        # Case-sensitive, OS-independent glob (connection names are case-sensitive).
        if not fnmatch.fnmatchcase(str(event.get("connection", "")), rule.connection):
            return False
        # #81 (ADR 0133): schedule-aware — a scheduled rule applies ONLY when its Schedule is active at the
        # event time (or, with invert, only outside its windows). No schedule = always applies.
        if rule.schedule is not None and not rule.schedule.is_active(now_dt):
            return False
        # Depth applies only to queue_buildup (you can't be "over depth" on a stopped connection); the
        # age threshold applies to BOTH age-carrying events — queue_buildup and message_stall (#50) —
        # since both fire on the same oldest-undelivered age (delivered_age). A rule setting a threshold
        # never matches an event type that lacks it.
        if rule.min_depth is not None:  # noqa: SIM102
            if etype != "queue_buildup" or int(event.get("depth", 0)) < rule.min_depth:
                return False
        if rule.min_oldest_seconds is not None:  # noqa: SIM102
            if etype not in ("queue_buildup", "message_stall") or (
                float(event.get("oldest_age_seconds", 0.0)) < rule.min_oldest_seconds
            ):
                return False
        return True


@dataclass
class _ClearedState:
    """The in-memory alert state one clear dropped for a key, held until its durable resolve
    settles (:meth:`NotifierAlertSink._resolve_settled`): a ``connection_started``'s (BACKLOG
    #1741), or any other auto-resolving inverse's (BACKLOG #4916), whose ``last`` and ``control``
    are always None."""

    last: float | None
    occurrences: int | None
    suspended: float | None
    control: float | None = None

    def absorb(self, earlier: _ClearedState) -> None:
        """Take over an earlier clear whose resolve failed: its count adds, and the newer cooldowns
        and suspend stand."""
        if earlier.occurrences is not None:
            self.occurrences = earlier.occurrences + (self.occurrences or 0)
        if self.last is None:
            self.last = earlier.last
        if self.suspended is None:
            self.suspended = earlier.suspended
        if self.control is None:
            self.control = earlier.control


@dataclass(frozen=True, repr=False)
class _LaneItem:
    """One alert queued for one transport (BACKLOG #5907 step 1). Every transport the alert went
    to holds the same item, so ``delivered``, the alert's one-shot callback, is shared. No repr:
    the event can carry a partner's free text (docs/PHI.md)."""

    event: dict[str, Any]
    recipients: Sequence[str] | None
    context: Mapping[str, Any]
    delivered: Callable[[], None]


def _take_queued(queue: asyncio.Queue[Any]) -> int:
    """Empty ``queue`` without waiting and return how many items it held, a sentinel not
    counted."""
    taken = 0
    while True:
        try:
            item = queue.get_nowait()
        except asyncio.QueueEmpty:
            return taken
        if item is not None:
            taken += 1


def _textless(exc: BaseException) -> BaseException:
    """A fresh exception standing for ``exc`` with none of its text, for a close to raise where
    ``exc``'s message or chain can carry alert content (CLAUDE.md section 9). A ``SystemExit``
    keeps an int or ``None`` code, a ``KeyboardInterrupt`` stays one, and anything else becomes a
    ``RuntimeError`` naming only the type."""
    if isinstance(exc, SystemExit):
        code = exc.code
        return SystemExit(code if code is None or isinstance(code, int) else 1)
    if isinstance(exc, KeyboardInterrupt):
        return KeyboardInterrupt()
    return RuntimeError(f"an alert transport's queue task ended with {type(exc).__name__}")


class _Lane:
    """One transport's bounded queue and the task that drains it (BACKLOG #5907 step 1)."""

    def __init__(self, transport: AlertTransport, max_queue: int) -> None:
        self.transport = transport
        self.queue: asyncio.Queue[_LaneItem | None] = asyncio.Queue(maxsize=max_queue)
        self.task: asyncio.Task[None] | None = None
        #: Alerts this transport's full queue refused, over the sink's life.
        self.dropped = 0


class NotifierAlertSink(_BackgroundDispatcher[dict[str, Any]]):
    """:class:`AlertSink` that fans each event out to one or more :class:`AlertTransport` on a
    background task, with a per-(event, connection) re-alert throttle. An optional :class:`AlertRuleSet`
    (ADR 0014) refines each event's severity, which transports fire, the cooldown, and suppression;
    with no rules the behaviour is byte-identical (every event → every transport, global throttle).

    Each transport has its own bounded queue, drained by its own task (BACKLOG #5907 step 1): the
    shared drain only hands each event on to the queue of every transport its rule selected, so a
    slow or failing transport holds back only the alerts queued for it, never another transport's.
    A full transport queue refuses the alert for that transport alone, counted in
    :attr:`transport_dropped` and logged; a close logs, per queue, how many alerts were still
    queued once nothing would send them. Both stay in :attr:`undelivered` unless another
    transport delivered them.

    The emit methods are synchronous and return immediately (enqueue only). Call :meth:`start` once a
    loop is running (the ASGI lifespan does this) and :meth:`aclose` on shutdown."""

    def __init__(
        self,
        transports: list[AlertTransport],
        *,
        realert_seconds: float = 300.0,
        rules: Sequence[AlertRule] | None = None,
        store: _AlertStateStore | None = None,
        lane_max_queue: int | None = None,
    ) -> None:
        super().__init__()
        # BACKLOG #5907 step 1: one bounded queue and drain task per transport, in transport order.
        bound = _LANE_MAX_QUEUE if lane_max_queue is None else lane_max_queue
        if bound < 1:
            # asyncio.Queue takes 0 or less as no bound, which would undo the bound itself.
            raise ValueError(f"lane_max_queue must be at least 1, not {bound}")
        self._lanes = [_Lane(t, bound) for t in transports]
        self._realert_seconds = realert_seconds
        self._rules = AlertRuleSet(rules or [])
        self._last_sent: dict[str, float] = {}
        # ADR 0128 section 4, amended 2026-11-19 (owner ruling): per "<event_type>:<connection>", when a rule's
        # control action was last dispatched. The control throttle reads only this map, apart from
        # the notification throttle above, whether or not that emit's page was throttled. The 2026-11-19
        # amendment to ADR 0128 section 4 states the bound per (event_type, connection) and at least
        # its limits.
        self._last_control: dict[str, float] = {}
        # Durable alert-state (ADR 0044, #56): when wired, every emit upserts a resolvable instance on
        # the (type, connection) key BEFORE the throttle, and an inverse signal auto-resolves it. None =
        # state tracking off (byte-identical to pre-#56 — fire-and-forget only).
        self._store = store
        self._state_tasks: set[asyncio.Task[None]] = set()
        # BACKLOG #3756: the state-write tasks now waiting out a resolve's retry backoff, so
        # drain_state can stop them at its deadline without cancelling a write in flight. Once
        # drain_state has run, no write starts a retry: the store is about to close.
        self._retrying: set[asyncio.Task[Any]] = set()
        self._retries_closed = False
        # BACKLOG #2272 defect 8: a FIFO lock per "<type>:<connection>" instance key. Each state write
        # holds its key's lock, so a raise and its clear land in emit order; writes for different keys
        # stay concurrent. An entry is dropped once no write holds or awaits it.
        self._state_locks: dict[str, KeyedLock] = {}
        # BACKLOG #4916: this sink's raises carry this random id, so its own clears can close them
        # and no other process's clear can close a newer one (_ResolveFence). Per process.
        self._writer_id = uuid.uuid4().hex
        # #143 (ADR 0044 amendment): windowed NOTIFICATION-mute cache — (type:connection) → until-epoch.
        # The synchronous suspend gate _emit consults; in-memory + per-node (the same advisory posture as
        # the _last_sent throttle above). The DURABLE record is alert_instance.suspended_until; this cache
        # is seeded from it at startup (prime_suspensions) and updated live by the API suspend/resume route.
        self._suspended: dict[str, float] = {}
        # #81 (ADR 0133): per-(type:connection) OCCURRENCE counter driving occurrence-based escalation.
        # Mirrors the store's `count` (both increment once per emit) but read SYNCHRONOUSLY in _emit to
        # pick the escalation tier. In-memory + per-node (advisory, like _last_sent); reset on auto-resolve
        # + operator resolve (the durable count/escalation_tier is the cross-restart record).
        self._occurrences: dict[str, int] = {}
        # Vault BACKLOG #3100 item 14: the rollup keys (_ROLLUP_KEY_PREFIX) whose _last_sent and
        # _occurrences entries are kept, least recently emitted first (_keep_rollup).
        self._rollup_keys: OrderedDict[str, None] = OrderedDict()
        # BACKLOG #1741: the state each connection_started cleared, per key, in the order its durable
        # resolve was scheduled, kept until that resolve lands or fails (_resolve_settled).
        self._pending_clears: dict[str, list[_ClearedState]] = {}
        # #144 (ADR 0128): the injected async connection-control callback (action, target) → awaitable,
        # wired by the api/app.py lifespan to RegistryRunner.restart_inbound/restart_outbound. None = no
        # control wired (a control_action rule then no-ops, logged). The sink NEVER imports the runner.
        self._control_cb: ControlCallback | None = None
        self._control_tasks: set[asyncio.Task[None]] = set()
        # BACKLOG #5907: send tasks a cut drain left still running past its grace.
        self._left_sends: set[asyncio.Task[None]] = set()
        # BACKLOG #5907: how many sends were still running when a drain cancel reached them, over
        # the sink's life (sends_cut).
        self._sends_cut = 0
        # BACKLOG #5907 step 1: how many aclose() calls are running, so start() refuses to run
        # inside one (a start there left the alerts emitted during the close where nothing sent
        # them).
        self._closes_running = 0
        # Set while a cancelled shared drain cuts the transports' tasks (_run), for start().
        self._drain_cutting = False
        # BACKLOG #5909: set by stop_control, so a rule firing after the shutdown clear logs why.
        self._control_stopped = False
        # Vault BACKLOG #3849: told (transport name, event) after each send that returned without
        # raising before a drain cancel reached it. None, as `serve` leaves it, changes nothing.
        self._delivery_observer: Callable[[str, dict[str, Any]], None] | None = None

    # --- AlertSink emit methods (sync, non-blocking) -------------------------

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self._emit({"type": "connection_stopped", "connection": name, "detail": detail})

    def queue_buildup(self, name: str, *, depth: int, oldest_age_seconds: float) -> None:
        self._emit(
            {
                "type": "queue_buildup",
                "connection": name,
                "depth": depth,
                "oldest_age_seconds": round(oldest_age_seconds, 1),
            }
        )

    def lane_stuck(self, name: str, *, detail: str) -> None:
        # ADR 0070 retry_forever: a pooled lane is retrying a persistent T17 infra fault at capped
        # backoff (never STOPped), or held retrying a failed re-pend of its claimed rows (BACKLOG
        # #1611). The shared _emit throttle keys on (type, connection), so an ongoing
        # stuck lane collapses to one notification per cooldown; detail is a PHI-free stage+streak reason.
        self._emit({"type": "lane_stuck", "connection": name, "detail": detail})

    def message_stall(self, name: str, *, oldest_age_seconds: float) -> None:
        # #50: the oldest undelivered message aged past the StallThreshold. The shared _emit throttle
        # keys on (type, connection), so an ongoing stall collapses to one notification per cooldown.
        self._emit(
            {
                "type": "message_stall",
                "connection": name,
                "oldest_age_seconds": round(oldest_age_seconds, 1),
            }
        )

    def saturation_rising(
        self, name: str, *, stage: str, depth: int, depth_start: int, growth_per_second: float
    ) -> None:
        # #93 (ADR 0014 amendment): the lane is BECOMING overloaded — its backlog is rising sustained
        # (the ingest>drain derivative). The shared _emit throttle keys on (type, connection), so an
        # ongoing saturation collapses to one notification per cooldown; the payload carries only the
        # queue-shape derivative (stage + start/end depth + growth rate — no PHI).
        self._emit(
            {
                "type": "saturation",
                "connection": name,
                "stage": stage,
                "depth": depth,
                "depth_start": depth_start,
                "growth_per_second": round(growth_per_second, 3),
            }
        )

    def connection_error(
        self,
        name: str,
        *,
        kind: str,
        detail: str | None = None,
        error_class: str | None = None,
    ) -> None:
        # #46: an outbound lane went down. _emit's notification throttle keys on (type, connection),
        # with a config_fault kind under a key of its own (_instance_type), so a retry storm on one
        # lane collapses to one notification per kind per cooldown. detail can echo a
        # partner's reply, so it rides under _detail: stored as the alert reason, popped in _handle
        # before any transport sees the event (BACKLOG #5021). Off-box carries the class instead.
        self._emit(
            {
                "type": "connection_error",
                "connection": name,
                "kind": kind,
                "error_class": shown_error_class(error_class),
                "_detail": detail,
            }
        )

    def log_write_failed(
        self, name: str, *, stage: str, reason: str, stopped: int | None = None
    ) -> None:
        # #122 (ADR 0162): an application-log sink was rolled (stage 1) or is unwritable (stage 2). The
        # sink LABEL stands in for "connection" so the realert throttle + ADR 0044 dedup key per sink,
        # exactly like storage_threshold does with a DB path. The payload is the sink label, the stage,
        # a safe_exc reason and a count — never message content, and never the record that failed to
        # write. This is the one alert whose delivery path must not depend on the application log, which
        # is why it goes through the notifier's transports rather than a log line.
        self._emit(
            {
                "type": "log_write_failed",
                "connection": name,
                "stage": stage,
                "detail": reason,
                "stopped": stopped,
            }
        )

    def log_forward_failed(self, name: str, *, reason: str, count: int = 0) -> None:
        # BACKLOG #2612: the off-box forwarder is absent, losing records or not sending. The
        # caller's `forwarder:<kind>` label, with its process suffix where one applies, stands in
        # for "connection", as the sink label does for log_write_failed, so the throttle and the
        # alert row are per kind and per process.
        self._emit(
            {
                "type": "log_forward_failed",
                "connection": name,
                "detail": reason,
                "count": count,
            }
        )

    def storage_threshold(self, path: str, *, size_bytes: int, limit_bytes: int) -> None:
        # The DB path stands in for "connection" so the realert throttle + subject keying work
        # uniformly; the event carries no message content (no PHI), only sizes.
        self._emit(
            {
                "type": "storage_threshold",
                "connection": path,
                "size_bytes": size_bytes,
                "limit_bytes": limit_bytes,
            }
        )

    def intake_paused(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        # #290 (ASVS 15.2.2): intake paused on a bound. `intake:<reason>[@<process>]` stands in for
        # "connection", so each bound on each engine process is its own instance and throttle key.
        # `detail` is what the instance's reason column shows, built by the same helper the logging
        # sink uses. The monitor re-raises this
        # while a pause holds, and _emit's (type, connection) throttle collapses the repeats, as
        # for queue_buildup. Counts and sizes only: no message content, no PHI.
        self._emit(
            {
                "type": "intake_paused",
                "connection": name,
                "reason": reason,
                "value": value,
                "limit": limit,
                "store_kind": store_kind,
                "detail": intake_pause_detail(
                    reason=reason, value=value, limit=limit, store_kind=store_kind
                ),
            }
        )

    def intake_resumed(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        # #290: the INVERSE -- no page; auto-resolves the open intake_paused via _AUTO_RESOLVE.
        self._record_state({"type": "intake_resumed", "connection": name}, "info")

    def cert_expiry(self, name: str, *, path: str, not_after: str, days_remaining: int) -> None:
        # The cert label stands in for "connection" so the realert throttle keys per cert; the payload
        # carries the PEM path + expiry only (no key material, no message content — no PHI).
        self._emit(
            {
                "type": "cert_expiry",
                "connection": name,
                "path": path,
                "not_after": not_after,
                "days_remaining": days_remaining,
            }
        )

    def cert_monitor_stalled(self, name: str, *, seconds: float) -> None:
        # Vault BACKLOG #5885: a cert-expiry scan pass ran past `seconds`. `cert_monitor:scan`,
        # with any process suffix, stands in for "connection". The blocked file's path is not
        # passed in. `detail` is what the instance's reason column shows.
        self._emit(
            {
                "type": "cert_monitor_stalled",
                "connection": name,
                "seconds": seconds,
                "detail": cert_monitor_stalled_detail(seconds=seconds),
            }
        )

    def crl_expiry(
        self,
        name: str,
        *,
        path: str,
        not_after: str,
        days_remaining: int,
        held_copy: bool = False,
        detail: str = "",
        shared_with: tuple[str, ...] = (),
    ) -> None:
        """BACKLOG #1005. Routed exactly like :meth:`cert_expiry` -- same fan-out, same redaction --
        because a CRL path is config metadata and carries no PHI. Kept a SEPARATE method because an
        expired CRL fails every handshake it verifies, inbound or outbound, rather than degrading one
        identity, so an operator filtering on it is asking a different question.

        Vault BACKLOG #2319: a date that is a running hop's held copy says so. The event gains
        ``held_copy``, ``shared_with`` and a ``detail`` only when there is something to say, so a
        plain CRL alert's payload is what it was. The event's ``detail`` is
        :func:`~messagefoundry.pipeline.alerts.crl_expiry_detail`: the held-copy marker, then the
        scan's ``detail``, then the other rows. It also becomes the alert instance's reason, which
        the store cuts to about 200 characters, so the marker and the scan's remedy lead."""
        event: dict[str, Any] = {
            "type": "cert_expiry",
            "connection": f"{name} (CRL)",
            "path": path,
            "not_after": not_after,
            "days_remaining": days_remaining,
        }
        if held_copy:
            event["held_copy"] = True
        if shared_with:
            event["shared_with"] = list(shared_with)
        if note := crl_expiry_detail(held_copy=held_copy, detail=detail, shared_with=shared_with):
            event["detail"] = note
        self._emit(event)

    def crl_reload_refused(
        self,
        name: str,
        *,
        path: str,
        remedy_class: str,
        stale_contexts: int,
        remedy: str,
        start_refuses: bool = False,
    ) -> None:
        # Vault BACKLOG #2904: the reload refused a replaced CRL file. `crl_reload:<path>[@<process>]`
        # stands in for "connection", so each file on each engine process is its own instance and
        # throttle key. The payload is the path, a class token, a count and fixed words: the
        # refusal's reason quotes CRL issuer names and dates, so it is never passed in. `detail` is
        # what the instance's reason column shows, built by the helper the logging sink uses. The
        # runner raises this for each file version and as a reminder while the refusal stands
        # (vault BACKLOG #3543). A call inside the cooldown, a second version or a reminder,
        # updates the open instance and does not page again. crl_reload_applied ends that
        # cooldown, so it never throttles a refusal after a clear.
        event: dict[str, Any] = {
            "type": "crl_reload_refused",
            "connection": name,
            "path": path,
            "remedy_class": remedy_class,
            "stale_contexts": stale_contexts,
            "detail": crl_reload_refused_detail(
                remedy_class=remedy_class,
                stale_contexts=stale_contexts,
                remedy=remedy,
                start_refuses=start_refuses,
            ),
        }
        if start_refuses:
            # Only when there is something to say, as crl_expiry adds its held-copy keys.
            event["start_refuses"] = True
        self._emit(event)

    def crl_reload_applied(self, name: str, *, path: str) -> None:
        # #2904: the INVERSE -- no page; auto-resolves the open crl_reload_refused via _AUTO_RESOLVE.
        # It also ends the cooldown for that file, so a refusal that follows this clear inside the
        # cooldown pages at once and does not wait for the runner's next reminder.
        self._last_sent.pop(f"crl_reload_refused:{name}", None)
        self._record_state({"type": "crl_reload_applied", "connection": name}, "info")

    def secret_rotation_due(
        self,
        name: str,
        *,
        class_id: str,
        last_rotated: str,
        days_overdue: int,
        enforced: bool = False,
    ) -> None:
        # #195b (ADR 0019 §5) / ASVS 13.3.4: a tracked secret is overdue/near-due for rotation. The secret
        # label stands in for "connection" so the realert throttle keys per secret; the payload carries the
        # secret's config/env IDENTIFIER + rotation dates + the ENFORCE-escalation flag only (never a key
        # value or its keyed-MAC fingerprint — no PHI). `enforced` lets a matching rule tag it CRITICAL.
        self._emit(
            {
                "type": "secret_rotation",
                "connection": name,
                "secret": class_id,
                "last_rotated": last_rotated,
                "days_overdue": days_overdue,
                "enforced": enforced,
            }
        )

    def initial_credential_expiring(
        self, name: str, *, expires_at: str, hours_remaining: int
    ) -> None:
        # ASVS 6.4.5 (BACKLOG #1141): an admin-issued temporary password is unclaimed and near its
        # deadline. `user:<username>` stands in for "connection", so the throttle and the alert
        # instance key per account. Rules still match it: AlertRule.connection defaults to "*". So
        # when a catch-all rule is the first match, its mute or transports=[] silences this reminder.
        # No control_action fires on it: AlertRule refuses one on a non-connection event type, and
        # _emit skips it (BACKLOG #1898). `reason` carries the deadline into the durable alert row.
        # The payload is the ISO deadline and whole hours remaining only: never the password, no PHI.
        self._emit(
            {
                "type": "initial_credential_expiring",
                "connection": name,
                "expires_at": expires_at,
                "hours_remaining": hours_remaining,
                "reason": f"unclaimed; stops working at {expires_at}",
            }
        )

    def approval_stale_requester(self, approval_id: str, *, operation: str, reason: str) -> None:
        # ASVS 8.3.2: a dual-control release was refused on the requester's standing. The approval id
        # stands in for "connection", so the throttle and the ADR 0044 instance key per request: two
        # different stale requests both page, and repeated tries on one request fold into one. The
        # reason slug lands in the instance's reason column. No username, no params, no PHI.
        self._emit(
            {
                "type": "approval_stale_requester",
                "connection": approval_id,
                "operation": operation,
                "reason": reason,
            }
        )

    def approval_too_early(self, name: str, *, operation: str) -> None:
        # BACKLOG #287 (ASVS 2.4.2): a release came in under the dwell floor and was refused.
        # `approval:<id>` stands in for "connection", as for approval_approver_provenance, so each
        # request is its own instance and repeated early tries on it fold into one. No PHI.
        self._emit(
            {
                "type": "approval_too_early",
                "connection": name,
                "operation": operation,
                "reason": "approve arrived before [approvals].min_dwell_seconds",
            }
        )

    def approval_approver_provenance(
        self, name: str, *, operation: str, changed: tuple[str, ...]
    ) -> None:
        # BACKLOG #315, #2125: a release or a resolve went ahead with an account that changed after
        # the request. `approval:<id>` (a release) or `approval:<id>:resolve` stands in for
        # "connection", so each flagged act is its own instance (the key's grammar is on
        # AlertSink). The slugs land in the reason column. No PHI.
        self._emit(
            {
                "type": "approval_approver_provenance",
                "connection": name,
                "operation": operation,
                "changed": list(changed),
                # "acting": the approver on a release, the resolver on a resolve. The key says which.
                "reason": "acting account changed after the request: " + ", ".join(changed),
            }
        )

    def audit_write_failed(self, name: str, *, action: str) -> None:
        # vault BACKLOG #2255: an audit row was lost. `approval:<id>` stands in for "connection", as
        # for approval_too_early, so each request is its own instance. A resolution's lost
        # provenance row uses `approval:<id>:resolve`, its own instance (vault BACKLOG #3438), and a
        # queue listing's lost row uses `approval:listing` (vault BACKLOG #3747). An
        # inline config reload uses `config_reload:inline` (vault BACKLOG #2254), and the IdP
        # step-up return audit budget's backstop `step_up_return:audit_budget:<action>` (BACKLOG
        # #3965). The directory reconciler uses `directory-reconciler:<action>` for a row a
        # completed pass could not write (BACKLOG #3018 step 2), and a directory sign-in
        # `directory-sign-in:<action>` for a role-sync row refused twice (BACKLOG #2221). The
        # action name lands in the reason column.
        # The ERROR log line beside it carries the row's detail on some paths and only the exception
        # on others (docs/SECURITY.md). No PHI.
        self._emit(
            {
                "type": "audit_write_failed",
                "connection": name,
                "action": action,
                # Not "was not written" alone: a COMMIT can land with its reply lost (vault
                # BACKLOG #3193 item 4). A budget-shed row (step_up_return:...) is never written.
                "reason": f"the {action} audit row was not written, or its write's outcome is "
                "unknown",
            }
        )

    def audit_offbox_copy_missing(self, name: str, *, action: str) -> None:
        # vault BACKLOG #3193 N1: the gate read the row's write back as committed, and only its
        # off-box copy is missing (AlertSink.audit_offbox_copy_missing says why). Keyed
        # `approval:<id>`, as audit_write_failed is, and its own instance. No PHI.
        self._emit(
            {
                "type": "audit_offbox_copy_missing",
                "connection": name,
                "action": action,
                "reason": f"the {action} audit row's off-box copy was not written",
            }
        )

    def administrator_granted(self, name: str, *, via: str, granted_by: str) -> None:
        # BACKLOG #315: the Administrator role was granted. `user:<username>` or `ad-group:<group>`
        # stands in for "connection" (the key's grammar is on AlertSink). `granted_by` is the granting
        # administrator's operator account name, or the fixed marker `<directory>` when a directory
        # sign-in's role sync or a reconcile pass made the grant (vault BACKLOG #2610, #3141). Never
        # message content.
        # Vault BACKLOG #3229: every administrator_granted call pops the _last_sent key built from
        # the no_enabled_administrator alert type and the granted target, so a loss after an
        # administrator_granted re-grant is not held back by the earlier loss's cooldown. A
        # reconciler re-grant raises administrator_granted too (vault BACKLOG #3141), so it pops the
        # key the same way. The pop builds that key with its own f-string in `_emit`'s key format;
        # tests/test_directory_last_admin_alert.py pins the match.
        # Only a `user:` target can match a loss key, so an `ad-group:` grant pops nothing. _last_sent is
        # per process, so this clears the cooldown in this process only. _occurrences and _suspended
        # are kept. Unlike crl_reload_applied, this resolves no open instance.
        self._last_sent.pop(f"no_enabled_administrator:{name}", None)
        self._emit(
            {
                "type": "administrator_granted",
                "connection": name,
                "via": via,
                "granted_by": granted_by,
                "reason": f"{via} by {granted_by}",
            }
        )

    def ad_reconcile_aborted(self, name: str, *, reason: str, probed: int, detail: str) -> None:
        # ADR 0079 mechanism 2: the mass-revoke breaker tripped and the pass applied nothing, or one
        # or more probes were referred (BACKLOG #2538), refused for the configuration (BACKLOG
        # #3010) or faulted (BACKLOG #3100) and left unjudged, or the directory stayed unreachable
        # for a run of passes (BACKLOG #3709), or one account's probe kept failing to reach it
        # (BACKLOG #3100); at least those, and `reason` tells which. The
        # fixed source label keys the throttle, so a standing misconfiguration that trips every pass
        # pages once per cooldown rather than once per pass. `detail` is the latched operator explanation,
        # and it is what the instance's reason column shows (detail wins over reason there).
        self._emit(
            {
                "type": "ad_reconcile_aborted",
                "connection": name,
                "reason": reason,
                "probed": probed,
                "detail": detail,
            }
        )

    def ad_reconcile_held(self, name: str, *, reason: str, undetermined: int, detail: str) -> None:
        # ADR 0195: the reconciler is holding accounts whose userAccountControl it cannot read. Its own
        # type, so the throttle key (`ad_reconcile_held:<source>`) is apart from the breaker's, and a
        # pass that both holds and trips pages for each. `detail` is the latched operator explanation.
        self._emit(
            {
                "type": "ad_reconcile_held",
                "connection": name,
                "reason": reason,
                "undetermined": undetermined,
                "detail": detail,
            }
        )

    def ad_reconcile_breaker_cleared(self, name: str) -> None:
        # #2136: the INVERSE -- no page; auto-resolves the open ad_reconcile_aborted via _AUTO_RESOLVE,
        # the breaker's or, under the referral's label, the referral's (#2538).
        self._record_state({"type": "ad_reconcile_breaker_cleared", "connection": name}, "info")

    def ad_reconcile_hold_released(self, name: str) -> None:
        # #2136: the INVERSE -- no page; auto-resolves the open ad_reconcile_held via _AUTO_RESOLVE.
        self._record_state({"type": "ad_reconcile_hold_released", "connection": name}, "info")

    def no_enabled_administrator(self, name: str, *, via: str) -> None:
        # Vault BACKLOG #3229: a directory role change left no enabled Administrator. `user:<username>`
        # stands in for "connection", as on administrator_granted. `via` is the closed pair ad-sync /
        # ad-reconcile. Never message content.
        self._emit(
            {
                "type": "no_enabled_administrator",
                "connection": name,
                "via": via,
                "reason": f"no enabled Administrator remains after {via}",
            }
        )

    def ad_session_revoked(self, name: str, *, reason: str) -> None:
        # ADR 0079 mechanism 2: a directory principal's sessions were revoked. Keyed on the username so
        # each revoked principal is its own instance. The username is an operator account name, the same
        # value the auth.ad_session_revoked audit row carries as its actor; it is not message content.
        self._emit({"type": "ad_session_revoked", "connection": name, "reason": reason})

    def gcm_invocations(self, name: str, *, key_id: str, invocations: int, ceiling: int) -> None:
        # ASVS 11.3.4: the active DEK is approaching its AES-GCM invocation ceiling. The key label
        # stands in for "connection" so the realert throttle + subject keying + rule matching work
        # uniformly; the payload carries the one-way key_id fingerprint + counts only (no key material,
        # no PHI).
        self._emit(
            {
                "type": "gcm_invocations",
                "connection": name,
                "key_id": key_id,
                "invocations": invocations,
                "ceiling": ceiling,
            }
        )

    def integrity_drift(self, name: str, *, reason: str, drift_count: int) -> None:
        # #54: startup attestation found in-place-tampered engine module(s). The label ("engine-
        # integrity") stands in for "connection" so the realert throttle + subject keying + rule
        # matching work uniformly; the payload carries only a PHI-free reason + the drifted count.
        self._emit(
            {
                "type": "integrity_drift",
                "connection": name,
                "reason": reason,
                "drift_count": drift_count,
            }
        )

    def update_available(self, name: str, *, current_version: str, pinned_version: str) -> None:
        # #30 (ADR 0026): a newer version is pinned than is running. The package name ("messagefoundry")
        # stands in for "connection" so the realert throttle + subject keying + rule matching work
        # uniformly; the payload carries ONLY version strings (no PHI, no dependency list).
        self._emit(
            {
                "type": "update_available",
                "connection": name,
                "current_version": current_version,
                "pinned_version": pinned_version,
            }
        )

    def backup_failed(self, name: str, *, kind: str, detail: str | None = None) -> None:
        # #60 (ADR 0049): a DR backup failed. The source label ("dr_backup") stands in for "connection"
        # so the realert throttle + subject keying + rule matching work uniformly; the payload carries
        # only the failing phase (kind) + a PHI-free, safe_exc-scrubbed reason (no body, no key bytes).
        self._emit({"type": "backup_failed", "connection": name, "kind": kind, "detail": detail})

    def store_privilege_warning(
        self, name: str, *, finding: str, excess_count: int, detail: str
    ) -> None:
        # #305 (ASVS 13.2.2): the store privilege preflight's WARN arm. The subject ("store") stands in
        # for "connection" so the realert throttle + subject keying + rule matching work uniformly; the
        # payload is the finding, a count and the preflight's redacted summary (role NAMES, no secret).
        event: dict[str, Any] = {
            "type": "store_privilege_warning",
            "connection": name,
            "finding": finding,
            "detail": detail,
        }
        if finding == "over_granted":
            # An unobservable read counted nothing; a 0 here would read as a clean result.
            event["excess_count"] = excess_count
        self._emit(event)

    def store_privilege_clean(self, name: str) -> None:
        # #305: the INVERSE — no page; auto-resolves the open store_privilege_warning via _AUTO_RESOLVE.
        self._record_state({"type": "store_privilege_clean", "connection": name}, "info")

    def vault_privilege_warning(
        self, name: str, *, finding: str, refusing_count: int, detail: str
    ) -> None:
        # #2903 (ADR 0216): the Vault privilege preflight's non-clean arm. The subject
        # ("vault:<hop>") stands in for "connection", as the store preflight's does; the payload is
        # the finding, a count and the hop's judgment (policy names and paths, never a token).
        event: dict[str, Any] = {
            "type": "vault_privilege_warning",
            "connection": name,
            "finding": finding,
            "detail": detail,
        }
        if finding == "over_granted":
            # An unobservable read judged nothing; a 0 here would read as a clean result.
            event["refusing_count"] = refusing_count
        self._emit(event)

    def vault_privilege_clean(self, name: str) -> None:
        # #2903: the INVERSE -- no page; auto-resolves the open vault_privilege_warning.
        self._record_state({"type": "vault_privilege_clean", "connection": name}, "info")

    def config_changed(
        self,
        name: str,
        *,
        fingerprint: str,
        previous_fingerprint: str,
        node: str | None,
        shard: str | None,
        baseline_action: str,
        baseline_actor: str | None,
        baseline_at: str,
        baseline_node: str | None,
        comparison: str = "compared",
    ) -> None:
        # vault BACKLOG #2597: the start's config differs from the store's baseline. The
        # subject (`config:<12 hex>`) stands in for "connection", so each distinct config is its own
        # instance; nothing auto-resolves it. Digests, node and engine shard labels, an action
        # name, a username, a time and the comparison marker only: never the config dir, a git
        # commit or message content.
        self._emit(
            {
                "type": "config_changed",
                "connection": name,
                "detail": config_changed_detail(
                    fingerprint=fingerprint,
                    previous_fingerprint=previous_fingerprint,
                    baseline_action=baseline_action,
                    baseline_node=baseline_node,
                    baseline_at=baseline_at,
                    comparison=comparison,
                ),
                "fingerprint": fingerprint,
                "previous_fingerprint": previous_fingerprint,
                "node": node,
                "shard": shard,
                "baseline_action": baseline_action,
                "baseline_actor": baseline_actor,
                "baseline_at": baseline_at,
                "baseline_node": baseline_node,
                # vault BACKLOG #2944: a partial digest or a directory that moved during the load.
                "comparison": comparison,
            }
        )

    def leadership_acquired(self, node: str, *, role: str, epoch: int | None = None) -> None:
        # #145: a node went non-leader→leader (HA failover / election). The node id stands in for
        # "connection" so the realert throttle + rule matching key per node; the payload carries only
        # node/role/epoch (cluster-topology facts — no PHI). leadership_lost is the auto-resolving inverse.
        self._emit(
            {
                "type": "leadership_acquired",
                "connection": node,
                "node": node,
                "role": role,
                "epoch": epoch,
            }
        )

    def leadership_lost(self, node: str, *, role: str, reason: str) -> None:
        # #145: the INVERSE — no notification (a step-down needs no page); auto-resolves this node's open
        # leadership_acquired instance via _AUTO_RESOLVE (ADR 0044), mirroring connection_restored.
        self._record_state({"type": "leadership_lost", "connection": node}, "info")

    def dr_activated(self, node: str, *, role: str) -> None:
        # #145 (ADR 0048): a third-tier DR standby was promoted. The DR box label stands in for
        # "connection"; the payload carries only node/role (no PHI). dr_released is the auto-resolving inverse.
        # BACKLOG #5965: the box serves again, so the critical restart alert for it closes first.
        self._record_state({"type": "dr_restart_cleared", "connection": node}, "info")
        self._emit({"type": "dr_activated", "connection": node, "node": node, "role": role})

    def dr_released(self, node: str, *, role: str) -> None:
        # #145 (ADR 0048): the INVERSE — a clean fail-back needs no page; auto-resolves the open
        # dr_activated instance via _AUTO_RESOLVE (ADR 0044).
        self._record_state({"type": "dr_released", "connection": node}, "info")
        # BACKLOG #5965: a release also settles a restarted box's open critical restart alert.
        self._record_state({"type": "dr_restart_cleared", "connection": node}, "info")

    def dr_restarted_passive(self, node: str) -> None:
        # BACKLOG #5965 (ADR 0048): a box whose newest own record is an activation started
        # passive. The open dr_activated no longer describes this box, so it is closed
        # through its own inverse, and the critical instance that replaces it is raised. Node
        # label only, no PHI.
        self._record_state({"type": "dr_released", "connection": node}, "info")
        self._emit({"type": "dr_restarted_passive", "connection": node, "node": node})

    def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
        # vault BACKLOG #2613: one detector of the audit-stream rule layer fired. `signal` is the
        # event type, so each detector routes and throttles on its own; the subject stands in for
        # "connection". A count and a fixed sentence only: never a body, an id or a row's detail.
        self._emit({"type": signal, "connection": name, "count": count, "detail": detail})

    def posture_restored(self, name: str) -> None:
        # vault BACKLOG #2613: the INVERSE -- no page; auto-resolves the open posture_loosened via
        # _AUTO_RESOLVE.
        self._record_state({"type": "posture_restored", "connection": name}, "info")

    def store_restored(self, name: str, *, detail: str, last_audit_at: str) -> None:
        # BACKLOG #2614: the first start on a restored store revoked every session. The subject
        # stands in for "connection". `last_audit_at` rides whole because the reason column
        # redacts a date. `rollback_notice` rides whole because the reason column keeps only
        # `detail`, cut to about 200 characters (BACKLOG #5094); it reaches the webhook JSON and
        # the default email body, and `detail` points at the CLI that prints it for the paths it
        # does not reach. `detail` is fixed words, an age, a count and a time, `last_audit_at` a
        # time and `rollback_notice` fixed text: never a row's content.
        self._emit(
            {
                "type": "store_restored",
                "connection": name,
                "detail": detail,
                "last_audit_at": last_audit_at,
                "rollback_notice": RESTORE_ROLLBACK_NOTICE,
            }
        )

    def remote_debug_refused(self, name: str, *, count: int, total: int) -> None:
        # vault BACKLOG #2742: the remote-debugging guard refused injected scripts.
        # `remote_debug:refused[@<process>]` stands in for "connection", so each engine process is
        # its own instance and throttle key. Two counts and fixed words: the injecting process
        # chooses the script's file name, so it is never passed in. `detail` is what the
        # instance's reason column shows, built by the helper the logging sink uses. The watch
        # raises this at most once per pass. A second raise inside the cooldown updates the
        # instance and does not page again.
        self._emit(
            {
                "type": "remote_debug_refused",
                "connection": name,
                "count": count,
                "total": total,
                "detail": remote_debug_refused_detail(count=count, total=total),
            }
        )

    def sandbox_worker_refused(self, name: str, *, content_only: bool) -> None:
        # vault BACKLOG #2724: a sandbox worker was refused for a graph mismatch. The inbound's own
        # name is the "connection", so the instance is per inbound and channel scope applies. Fixed
        # words only: the refusal text stays on the message's last error, never in the alert.
        self._emit(
            {
                "type": "sandbox_worker_refused",
                "connection": name,
                "detail": sandbox_worker_refused_detail(content_only=content_only),
            }
        )

    def set_store(self, store: _AlertStateStore | None) -> None:
        """Wire (or clear) the alert-state store (ADR 0044, #56). The lifespan calls this once the store
        is open, since :func:`notifier_from_settings` builds the sink from settings before the store
        exists. None disables state tracking (fire-and-forget only)."""
        self._store = store

    def set_control_callback(self, cb: ControlCallback | None) -> None:
        """Wire (or clear) the #144 (ADR 0128) connection-control callback. The ``api/app.py`` lifespan
        calls this once the engine/runner exist, since :func:`notifier_from_settings` builds the sink
        before them. The sink NEVER imports :class:`RegistryRunner` — the callback is injected DOWN.
        None disables control actions (a ``control_action`` rule then no-ops, logged). Wiring a
        callback ends a :meth:`stop_control`, so a later clear logs as a wiring fault again."""
        self._control_cb = cb
        if cb is not None:
            self._control_stopped = False

    def set_delivery_observer(self, observer: Callable[[str, dict[str, Any]], None] | None) -> None:
        """Wire (or clear) a callback told ``(transport name, event)`` each time a transport's send
        returns without raising: the relay accepted every recipient, or the webhook answered 2xx
        (vault BACKLOG #3849). A send a drain cancel reached before it returned is not told, as
        :meth:`_handle` says. The offline ``provision-admin`` uses it to tell a page that went out
        from one the notifier only accepted. Called on the event loop as each send returns, in no
        set order across transports; an observer that raises is logged and never stops the drain."""
        self._delivery_observer = observer

    # --- #143 (ADR 0044 amendment) windowed suspend / mute (notification-only) ---

    def suspend(self, event_type: str, connection: str, *, until: float) -> None:
        """Mute NOTIFICATIONS for ``(event_type, connection)`` until ``until`` (an epoch) — the running-
        sink half of the operator's windowed suspend (``POST /alerts/{id}/suspend``). The durable record
        is ``alert_instance.suspended_until``; the API calls this so the mute takes effect immediately
        without waiting for a re-observation. NOTIFICATION-only (AC-3): the durable instance keeps firing
        into the state observer (it stays open/counted/visible) — only the transport enqueue is gated.
        In-memory + per-node (the ``_last_sent`` throttle's advisory posture)."""
        self._suspended[f"{event_type}:{connection}"] = until

    def resume(self, event_type: str, connection: str) -> None:
        """Clear a windowed suspend for ``(event_type, connection)`` (``POST /alerts/{id}/resume``) so
        re-alerts resume immediately. Does NOT reset the escalation counter — the condition persists."""
        self._suspended.pop(f"{event_type}:{connection}", None)
        for cleared in self._pending_clears.get(f"{event_type}:{connection}", ()):
            # A failed resolve must not bring back what the operator lifted.
            cleared.suspended = None

    def forget(self, event_type: str, connection: str) -> None:
        """Drop ALL in-memory advisory state for ``(event_type, connection)`` — the suspend window AND the
        #81 escalation occurrence counter. Called by the API on an operator **resolve** (the condition is
        closed), so a later re-open of the same key starts un-suspended at the base escalation tier,
        matching the fresh durable instance the store opens."""
        self._suspended.pop(f"{event_type}:{connection}", None)
        self._occurrences.pop(f"{event_type}:{connection}", None)
        for cleared in self._pending_clears.get(f"{event_type}:{connection}", ()):
            cleared.suspended = cleared.occurrences = None

    async def prime_suspensions(self) -> None:
        """Seed the in-memory suspend cache from durable ``alert_instance.suspended_until`` at startup, so
        a suspend set before this process started is honored without waiting for the condition to re-fire.
        A no-op when no store is wired. Best-effort — a store error is swallowed (the notify path is
        unaffected). Only still-future windows are loaded; an already-elapsed window is ignored.

        It reads only the live instances suspended past now, so the store's cap of 1000 is not spent
        on unsuspended ones, as rollups of unreachable accounts, which have no inverse, can be
        (vault BACKLOG #3100 item 14)."""
        store = self._store
        if store is None:
            return
        now = time.time()
        try:
            rows = await store.list_active_alert_instances(
                limit=1000, allowed_channels=None, suspended_until_after=now
            )
        except Exception:
            log.warning("alert suspend-cache prime failed", exc_info=True)
            return
        for a in rows:
            until = getattr(a, "suspended_until", None)
            if until is not None and until > now:
                self._suspended[f"{a.event_type}:{a.connection}"] = float(until)

    def connection_restored(self, name: str, *, kind: str = "connection_lost") -> None:
        """An outbound lane recovered (the inverse of ``connection_error`` of the same ``kind``). Records
        NO notification (a recovery needs no page — the runner only stores the lifecycle row) but, when
        alert-state is wired (ADR 0044), **auto-resolves** the matching open ``connection_error`` instance
        so the dashboard clears. A no-op when no store is set (byte-identical to pre-#56)."""
        self._record_state(
            {"type": "connection_restored", "connection": name, "kind": kind}, "info"
        )

    def connection_started(self, name: str) -> None:
        """The inverse of ``connection_stopped`` (BACKLOG #1741; the Protocol says when it fires: only
        an operator's start or restart). No notification; auto-resolves the open instance when
        alert-state is wired, which drops its occurrence count, tier and suspend entry. With
        alert-state wired it also ends the notification and control cooldowns, so a stop that
        follows is a new incident that pages and dispatches its rule's control action, whatever
        rule restart is in flight. Without alert-state there is no instance to resolve, and the
        cooldowns stand.

        The clear is provisional until the durable resolve lands: a stop emitted before the write
        lands must already see it to page. If the write fails, or never runs, the row stays open,
        so the cooldowns, count and suspend entry go back (:meth:`_resolve_settled`)."""
        if self._store is None:
            return
        key = f"connection_stopped:{name}"
        cleared = _ClearedState(
            self._last_sent.pop(key, None),
            self._occurrences.pop(key, None),
            self._suspended.pop(key, None),
            self._last_control.pop(key, None),
        )
        self._pending_clears.setdefault(key, []).append(cleared)
        try:
            self._record_state(
                {"type": "connection_started", "connection": name},
                "info",
                on_settled=lambda landed: self._resolve_settled(key, cleared, landed=landed),
            )
        except Exception:
            # Nothing was scheduled, so the row stays open (a no-op if the write settled already).
            self._resolve_settled(key, cleared, landed=False)
            raise

    def _resolve_settled(self, key: str, cleared: _ClearedState, *, landed: bool) -> None:
        """Settle the in-memory state a clear dropped, once its durable resolve has landed or
        failed: :meth:`connection_started`'s (BACKLOG #1741), or any other inverse's (BACKLOG
        #4916). A landed resolve closed the row, so the state stays
        cleared, every earlier clear still waiting is settled with it, and a suspend set while it was
        in flight muted the row it closed and goes too. A failed one left the row open: a later
        start's resolve still queued behind it then takes the state over and decides in its turn, or,
        with none queued, the state goes back. A stop emitted in between bumped the open row too, so
        its count adds to the restored one; a cooldown or suspend set in between is newer than the
        cleared one and stands."""
        queue = self._pending_clears.get(key, [])
        index = next((i for i, c in enumerate(queue) if c is cleared), None)
        if index is None:
            return
        if landed:
            del queue[: index + 1]
            self._suspended.pop(key, None)
        else:
            del queue[index]
            if index < len(queue):
                queue[index].absorb(cleared)
            else:
                if cleared.occurrences is not None:
                    self._occurrences[key] = cleared.occurrences + self._occurrences.get(key, 0)
                if cleared.last is not None:
                    self._last_sent.setdefault(key, cleared.last)
                if cleared.control is not None:
                    self._last_control.setdefault(key, cleared.control)
                if cleared.suspended is not None:
                    self._suspended.setdefault(key, cleared.suspended)
        if not queue:
            self._pending_clears.pop(key, None)

    @staticmethod
    def _apply_escalation(
        decision: _RuleDecision, occurrences: int
    ) -> tuple[str, tuple[str, ...] | None, tuple[str, ...] | None, int]:
        """#81 (ADR 0133): apply the highest OCCURRENCE-satisfied escalation tier over the base decision.
        ``decision.escalate`` is sorted ascending by ``after_count`` (see :meth:`AlertRuleSet.decide`), so
        we accumulate every tier the count has crossed and break at the first unsatisfied one — the last
        applied is the highest. Returns ``(severity, transports, recipients, tier_level)`` where
        ``tier_level`` (0 = base) is the number of crossed tiers, persisted to ``alert_instance``."""
        severity = decision.severity
        transports = decision.transports
        recipients = decision.recipients
        tier = 0
        for step in decision.escalate:
            if occurrences < step.after_count:
                break  # sorted ascending → no later tier is satisfied either
            tier += 1
            if step.severity is not None:
                severity = step.severity.value
            if step.transports is not None:
                transports = tuple(step.transports)
            if step.recipients is not None:
                recipients = tuple(step.recipients)
        return severity, transports, recipients, tier

    def _emit(self, event: dict[str, Any]) -> None:
        now_wall = time.time()
        # #81: schedule-aware decide is time-dependent, so pass the wall clock.
        decision = self._rules.decide(event, now_wall)
        key = f"{_instance_type(event)}:{event['connection']}"
        if key.startswith(_ROLLUP_KEY_PREFIX):
            self._keep_rollup(key)
        # #81 (ADR 0133): occurrence-driven escalation. The in-memory occurrence count mirrors the store's
        # `count` (both bump once per emit); apply the highest tier the count has crossed. tier is persisted
        # to alert_instance.escalation_tier via _record_state below.
        occ = self._occurrences.get(key, 0) + 1
        self._occurrences[key] = occ
        severity, transports, recipients, tier = self._apply_escalation(decision, occ)
        # Durable alert-state (ADR 0044, #56) is recorded BEFORE the suppression/throttle returns: an
        # instance reflects the open *condition*, which a notification choice (suppress/throttle) must
        # not hide (AC-3). connection_restored/started auto-resolve their matching open instance instead.
        self._record_state(event, severity, escalation_tier=tier)
        cooldown = (
            decision.cooldown_seconds
            if decision.cooldown_seconds is not None
            else self._realert_seconds
        )
        now = time.monotonic()
        last = self._last_sent.get(key)
        throttled = last is not None and now - last < cooldown
        if not throttled:
            self._last_sent[key] = now
        # #144 (ADR 0128 section 4, amended 2026-11-19 by owner ruling): the auto-remediation control action is
        # decided on its own throttle, _last_control, per (event_type, connection), whether or not
        # the notification was throttled. It is recorded only when a control task is dispatched, so
        # an emit the guards below skip does not hold back a later restart. A skip is logged only
        # on an emit whose notification is not throttled, so a skip that repeats on every emit
        # logs once per notification cooldown. It runs BEFORE the notification returns, so a rule
        # may auto-remediate QUIETLY (transports=[]) or alongside a page. Dispatched off-worker +
        # never-raise (see _dispatch_control).
        if decision.control_action is not None:
            control_key = f"{event['type']}:{event['connection']}"
            last_control = self._last_control.get(control_key)
            if last_control is None or now - last_control >= cooldown:
                subject = str(event["connection"])
                dispatched = False
                if event["type"] not in _ALERT_CONTROL_EVENT_TYPES:
                    # BACKLOG #1898: AlertRule refuses this pair at load, so a loaded rule never
                    # reaches here. This covers only a rule built past that validator
                    # (model_construct).
                    if not throttled:
                        log.warning(
                            "alert control_action %s skipped: event type %r is not connection-scoped",
                            decision.control_action,
                            event["type"],
                        )
                elif not is_connection_name(subject):
                    # BACKLOG #2527: an allowed type can still carry a stand-in. reference_sync and
                    # state_convergence raise connection_stopped under a colon key, which no
                    # connection name can hold. The event is then not about a connection, so no
                    # restart fires, not even at an explicit control_target. The subject is not
                    # logged: a stand-in is not a connection name, and this line must not echo
                    # whatever it is.
                    if not throttled:
                        log.warning(
                            "alert control_action %s skipped: the %r event is not about a connection",
                            decision.control_action,
                            event["type"],
                        )
                elif decision.control_target is not None:
                    dispatched = self._dispatch_control(
                        decision.control_action,
                        decision.control_target,
                        default_target=False,
                        log_skip=not throttled,
                    )
                else:
                    dispatched = self._dispatch_control(
                        decision.control_action,
                        subject,
                        default_target=True,
                        log_skip=not throttled,
                    )
                if dispatched:
                    self._last_control[control_key] = now
        if throttled:
            return  # the notification is throttled for this window
        # #143 (ADR 0044 amendment): the windowed suspend gate — NOTIFICATION-only. The durable instance
        # was already recorded above (AC-3: a suspended alert stays open/counted/visible), and any #144
        # control action already dispatched; a still-active suspend window only mutes the transport enqueue.
        # An elapsed window (now >= until) falls through and re-alerts, so expiry needs no timer/sweep.
        suspended_until = self._suspended.get(key)
        if suspended_until is not None:
            if now_wall < suspended_until:
                return  # muted for the window — notification suppressed, condition still visible
            del self._suspended[key]  # window elapsed — drop the stale entry and notify normally
        # #81: the escalated transports (a tier may raise/route/suppress) drive suppression + fan-out.
        if transports is not None and not transports:
            return  # a rule/tier suppressed the NOTIFICATION (any control action already dispatched above)
        event["ts"] = time.time()
        event["severity"] = severity  # carried in the payload (webhook JSON / email subject)
        if transports is not None:
            event["_transports"] = list(transports)  # internal routing; popped before send
        if recipients is not None:
            # #146: per-rule EMAIL recipient override — an internal routing key popped in _handle before
            # any send, so the webhook payload NEVER carries recipient addresses (defense also in _post).
            event["_recipients"] = list(recipients)
        # #138: the email-template context (rule label + effective cooldown) — internal ``_``-keys popped
        # in _handle into the render context, so they never cross the webhook wire (_post strips ``_*``).
        event["_rule_id"] = decision.rule_id or ""
        event["_cooldown_seconds"] = cooldown
        self._enqueue(event, dropped=f"{event['type']} for {event['connection']!r}")

    def _keep_rollup(self, key: str) -> None:
        """Mark a rollup key as the most recently emitted, and drop the cooldown and occurrence
        entries of the least recent beyond :data:`_ROLLUP_KEYS_KEPT` (vault BACKLOG #3100 item 14;
        :data:`_ROLLUP_KEY_PREFIX` says why). A suspend entry stays: an operator's act, or the
        startup prime's bounded read, adds one, not an emit."""
        self._rollup_keys[key] = None
        self._rollup_keys.move_to_end(key)
        while len(self._rollup_keys) > _ROLLUP_KEYS_KEPT:
            oldest, _ = self._rollup_keys.popitem(last=False)
            self._last_sent.pop(oldest, None)
            self._occurrences.pop(oldest, None)

    # --- durable alert-state side observer (ADR 0044, #56) -------------------

    # BACKLOG #3756: the waits between an inverse's resolve attempts, so it is tried one more time
    # than there are waits before the sink gives up and logs an ERROR. Each wait runs while the
    # retry holds the key's lock, so a later write for that key waits it out. Only the waits are
    # bounded here: each attempt also takes as long as the store takes to fail, which on SQLite
    # can be its whole busy timeout. Once drain_state runs, no further retry starts, and
    # test_alert_state pins that the waits alone fit inside engine._ALERT_STATE_DRAIN_SECONDS.
    _INVERSE_RETRY_DELAYS: tuple[float, ...] = (0.25, 0.5, 1.0)

    def _record_state(
        self,
        event: dict[str, Any],
        severity: str,
        *,
        escalation_tier: int = 0,
        on_settled: Callable[[bool], None] | None = None,
    ) -> None:
        """Schedule the alert-instance upsert (or auto-resolve) off ``_emit`` — a fail-soft side observer
        (ADR 0044 D2). Synchronous + non-blocking: it only creates a background task, never awaits the
        store. A no-op when no store is wired (state tracking off). The store write never raises into the
        ``_emit`` caller — a failure is swallowed/logged in :meth:`_run_state` so it can't wedge a worker.
        An inverse's resolve is retried there a bounded number of times (BACKLOG #3756); an upsert is
        tried once. ``on_settled`` is called once: True when the write lands, False when its last
        attempt fails, it is cancelled, or it never runs (no loop, or cancelled before its first
        step)."""
        store = self._store
        if store is None:
            return
        etype = _instance_type(event)
        connection = str(event.get("connection", ""))
        inverse_of = _AUTO_RESOLVE.get(etype)
        if etype == "connection_restored" and event.get("kind") == "config_fault":
            inverse_of = _CONFIG_FAULT_INSTANCE
        # The instance key both writes touch: an upsert's own type, or the failure type a clear resolves.
        key = f"{inverse_of or etype}:{connection}"
        # Stamp the row with the emit time: a write may now wait behind a slow one for the same key,
        # and first_seen / last_seen / resolved_at should say when the condition changed, not when
        # the store caught up.
        now = time.time()
        if inverse_of is not None:
            # #143/#81: a resolved condition has nothing left to mute OR escalate — drop the windowed-
            # suspend cache entry AND the escalation occurrence counter for the resolved key, so a later
            # re-open of the SAME key starts un-suspended at the base tier (the durable suspended_until /
            # escalation_tier were on the now-resolved row and never return via list_active).
            # BACKLOG #4916: the drop is provisional, as connection_started's is (BACKLOG #1741). A
            # fenced resolve can leave the row open on purpose, so what it dropped goes back if it
            # does not land (_resolve_settled). connection_started passes its own on_settled and
            # has already taken both entries, so nothing is queued for it here.
            suspended = self._suspended.pop(key, None)
            occurrences = self._occurrences.pop(key, None)
            # Queued even when it dropped nothing: a later clear's entry is what takes an earlier
            # failed one's state over in _resolve_settled, rather than that state going back.
            if on_settled is None:
                cleared = _ClearedState(None, occurrences, suspended)
                self._pending_clears.setdefault(key, []).append(cleared)

                def settle_cleared(landed: bool) -> None:
                    self._resolve_settled(key, cleared, landed=landed)

                on_settled = settle_cleared

            # Only a settle callback reads the superseded verdict, so only then is it paid for.
            fence = (
                _ResolveFence(
                    cast(_FencedStore, store),
                    event_type=inverse_of,
                    connection=connection,
                    writer_id=self._writer_id,
                    verdict=on_settled is not None,
                )
                if _fences(store)
                else None
            )

            # A factory, not a built coroutine: a coroutine can be awaited only once, and a retry
            # needs a fresh one. Nothing is built until the background task runs.
            def write() -> Awaitable[Any]:
                if fence is not None:
                    return fence.resolve(now)
                return store.resolve_alert_instances_for(
                    event_type=inverse_of, connection=connection, now=now
                )

        else:
            fence = None
            # reason: the diagnostic the event carries. _detail is a reason kept off the wire
            # (connection_error, BACKLOG #5021); the stored copy is masked until revealed (#2443).
            raw_reason = event.get("_detail") or event.get("detail") or event.get("reason")
            reason = str(raw_reason) if raw_reason is not None else None

            # Only a store that fences takes the writer id; a test double without it still works.
            raised_by = self._writer_id if _fences(store) else None

            def write() -> Awaitable[Any]:
                if raised_by is None:
                    return store.upsert_alert_instance(
                        event_type=etype,
                        connection=connection,
                        severity=severity,
                        reason=reason,
                        escalation_tier=escalation_tier,
                        now=now,
                    )
                return cast(_FencedStore, store).upsert_alert_instance(
                    event_type=etype,
                    connection=connection,
                    severity=severity,
                    reason=reason,
                    escalation_tier=escalation_tier,
                    now=now,
                    raised_by=raised_by,
                )

        settle: Callable[[bool], None] | None = None
        if on_settled is not None:
            settled = False

            def settle(landed: bool) -> None:
                nonlocal settled
                if not settled:
                    settled = True
                    try:
                        on_settled(landed)
                    except Exception:
                        log.exception("alert-instance settle callback failed")

        wrapper = self._run_state(
            write, key, settle, resolves=inverse_of, connection=connection, fence=fence
        )
        try:
            task = asyncio.ensure_future(wrapper)
        except RuntimeError:
            # No running loop (e.g. an emit on a non-async test path) — the state write is best-effort,
            # so drop it rather than raise into the caller. The notification path is unaffected, and
            # no retry can help: there is no loop to run one on. Close the wrapper so it does not
            # warn "never awaited"; the store coroutine was never built.
            wrapper.close()
            if settle is not None:
                settle(False)
            return
        self._state_tasks.add(task)

        def _done(t: asyncio.Task[None]) -> None:
            self._state_tasks.discard(t)
            if settle is not None:
                # A no-op once _run_state settled; this covers a cancel before its first step.
                settle(False)

        task.add_done_callback(_done)

    async def _run_state(
        self,
        write: Callable[[], Awaitable[Any]],
        key: str,
        on_settled: Callable[[bool], None] | None = None,
        *,
        resolves: str | None = None,
        connection: str = "",
        fence: _ResolveFence | None = None,
    ) -> None:
        """Run one alert-instance write under its key's lock. ``resolves`` names the alert type an
        inverse's write resolves; such a write is retried (BACKLOG #3756), an upsert is not.
        ``fence`` bounds a resolve to the raises it speaks for (BACKLOG #4916); it begins here,
        at the task's first step, before the task queues on the lock. A fenced resolve another
        process's newer raise superseded settles as not landed, with no retry."""
        # BACKLOG #2272 defect 8: each write was its own task, so a slow upsert could land after the
        # resolve emitted behind it and leave a cleared condition open (or the reverse). Each write now
        # holds its key's FIFO lock. Tasks take their first step in the order they were created, so
        # they queue on the lock in emit order, and a waiter cancelled mid-queue keeps the rest in order.
        # The retries and their waits run INSIDE the lock, so a write emitted later for the same key
        # cannot land between a failed attempt and the retry that follows it.
        delays = () if resolves is None else self._INVERSE_RETRY_DELAYS
        attempts = len(delays) + 1
        landed = False
        tried = 0
        task = asyncio.current_task()
        try:
            if fence is not None:
                fence.begin()
            async with hold_keyed_lock(self._state_locks, key):
                for tried in range(1, attempts + 1):
                    try:
                        await write()
                    except Exception as exc:
                        # The alert-instance write is a side observer: a store error must never wedge
                        # a delivery worker or drop the notification. Log metadata only (no event body):
                        # every attempt's exception type, and the traceback once, on the last attempt.
                        last = tried == attempts or self._retries_closed
                        log.warning(
                            "alert-instance state write failed (%s)",
                            type(exc).__name__,
                            exc_info=last,
                        )
                        if last:
                            break
                        # Only the wait is cancellable by drain_state, never a write in flight.
                        if task is not None:
                            self._retrying.add(task)
                        try:
                            await asyncio.sleep(delays[tried - 1])
                        finally:
                            self._retrying.discard(task)
                    else:
                        landed = fence is None or not fence.superseded
                        break
            if resolves is not None and not landed and not (fence and fence.superseded):
                log.error(
                    "alert-instance resolve gave up after %d attempt(s): any open %s alert for %r "
                    "stays open",
                    tried,
                    resolves,
                    connection,
                )
        except asyncio.CancelledError:
            if resolves is not None and not landed:
                log.error(
                    "alert-instance resolve was cancelled before it landed: any open %s alert for "
                    "%r stays open",
                    resolves,
                    connection,
                )
            raise
        except Exception:
            # Outside the write itself (the key lock's bookkeeping): still never raise.
            log.warning("alert-instance state write failed", exc_info=True)
        finally:
            if fence is not None:
                fence.end()
            # A cancel, too, is settled as not landed: the row is most likely still open.
            if on_settled is not None:
                on_settled(landed)

    async def drain_state(self, timeout: float) -> None:
        """Wait up to ``timeout`` seconds for the alert-instance writes already scheduled. The engine
        calls it before it closes the store, so a clear raised on the way out (an unpinned cluster
        node's intake_resumed, BACKLOG #2272) is written rather than lost to the close. A write in
        flight at the deadline is left to fail as before. When the wait ends, or is itself
        cancelled, no write starts a retry any more (BACKLOG #3756), and a resolve then waiting
        out its retry backoff is cancelled and logged at ERROR, so none goes on retrying against
        the store being closed. This never raises and does not wait for the cancelled writes to
        finish."""
        try:
            pending = set(self._state_tasks)
            if pending:
                await asyncio.wait(pending, timeout=timeout)
        finally:
            self._retries_closed = True
            retrying = [t for t in self._retrying if not t.done()]
            for task in retrying:
                task.cancel()
            if retrying:
                log.error(
                    "%d alert-instance resolve(s) waiting to retry when the alert-state drain "
                    "ended were cancelled",
                    len(retrying),
                )

    # --- #144 (ADR 0128) connection-control action (off-worker, never-raise) --

    def stop_control(self) -> None:
        """Clear the control callback for shutdown (BACKLOG #5909), so no rule fires a restart
        from here on, and a rule that would have logs that the engine is shutting down rather
        than a wiring fault. A control task dispatched before this keeps running: cancelling a
        restart partway could leave a listener the runner no longer tracks, so it is left to
        finish, and the runner's stop waits for it on the reload lock. :meth:`aclose` cancels any
        still running once the engine has stopped."""
        self._control_cb = None
        self._control_stopped = True

    async def aclose(self) -> None:
        """Drain and stop the delivery task, then cancel the control tasks still running when the
        drain wait ends and wait for each to end (BACKLOG #5909). The lifespan closes this sink
        after engine.stop(), so such a task can only meet a stopped runner. Runs even when the sink
        was never started. A close cancelled while its sentinel waits on a full queue cancels the
        delivery task too and waits for it (BACKLOG #5907), so the startup unwind's cut does not
        leave the drain running after the store closed; a send that outlives the drain's grace is
        still left running (:meth:`_cut_sends`). A cut close of the security notifier cancels
        its drain too, and then starts recording, where it has an audit sink, each notice the cut
        left unsent (BACKLOG #6832); a write that meets the closed store is lost.

        The transports' own queues (BACKLOG #5907 step 1) are drained after the shared one: each
        takes a sentinel behind what it holds and its task is waited for. A close cut before they
        end cancels every transport's task still running, whose running send is cut as
        :meth:`_cut_sends` says, and logs per transport how many alerts were still queued.
        A :meth:`start` while this runs raises ``RuntimeError``."""
        drain = self._task
        self._closes_running += 1
        try:
            await self._aclose(drain)
        finally:
            self._closes_running -= 1

    async def _aclose(self, drain: asyncio.Task[None] | None) -> None:
        """The body of :meth:`aclose`, which holds :attr:`_closes_running` around it."""
        try:
            await super().aclose()
            await self._close_lanes()
        finally:
            try:
                try:
                    if drain is not None and not drain.done():
                        drain.cancel()
                        self._task = None
                        await asyncio.gather(drain, return_exceptions=True)
                finally:
                    try:
                        await self._cut_lanes()
                    finally:
                        # Synchronous, so a repeat cancel cannot skip it. Not on a sink never
                        # started, whose queue a later start() still sends, as it always did.
                        if drain is not None:
                            self._log_left()
            finally:
                # In a finally of its own (BACKLOG #5907 step 3), so a second cancel landing on
                # the drain's wait still cancels the control tasks dispatched before the drain wait
                # ends. Read after that wait, so a task dispatched during it is cancelled too.
                pending = [task for task in self._control_tasks if not task.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    log.warning(
                        "%d alert control_action task(s) still running at shutdown were cancelled",
                        len(pending),
                    )
                    await asyncio.gather(*pending, return_exceptions=True)

    def _dispatch_control(
        self, action: str, target: str, *, default_target: bool, log_skip: bool = True
    ) -> bool:
        """Schedule the injected connection-control callback OFF the delivery worker (a fire-and-forget
        task, exactly like the ADR 0044 state observer). Synchronous + non-blocking: it only creates the
        task, never awaits the runner, so a slow/hung restart can never stall the worker that emitted the
        alert. A no-op when no callback is wired, logged when ``log_skip`` is set. Returns whether a
        task was scheduled."""
        cb = self._control_cb
        if cb is None and self._control_stopped:
            # Shutdown cleared it on purpose (stop_control), so this is not a wiring fault.
            if log_skip:
                log.info("alert control_action %s for %r not run: shutting down", action, target)
            return False
        if cb is None:
            if log_skip:
                log.warning(
                    "alert control_action %s for %r requested but no control callback is wired",
                    action,
                    target,
                )
            return False
        run = self._run_control(cb, action, target, default_target=default_target)
        try:
            task = asyncio.ensure_future(run)
        except RuntimeError:
            # No running loop (e.g. a control emit on a non-async test path) — best-effort, drop it rather
            # than raise into the caller. The notification path is unaffected. Closing the coroutine
            # spares a never-awaited warning.
            run.close()
            return False
        self._control_tasks.add(task)
        task.add_done_callback(self._control_tasks.discard)
        return True

    @staticmethod
    async def _run_control(
        cb: ControlCallback, action: str, target: str, *, default_target: bool
    ) -> None:
        try:
            await cb(action, target, default_target=default_target)
        except Exception:
            # NEVER-RAISE (ADR 0128 §3): a rejected/hung restart (unknown / not-deployed / shard-not-owner
            # connection) must never break alerting or delivery. Swallow + log metadata only (no PHI).
            log.warning("alert control_action %s for %r failed", action, target, exc_info=True)

    @property
    def sends_cut(self) -> int:
        """How many sends were still running when a cancel of their transport's task reached
        them, over the sink's life (BACKLOG #5907): a count only, read at least by api.app's
        startup unwind."""
        return self._sends_cut

    @property
    def transport_dropped(self) -> dict[str, int]:
        """How many alerts each transport's full queue refused, by transport name, over the sink's
        life (BACKLOG #5907 step 1). Each refusal is also logged as a WARNING naming the transport.
        An alert refused this way stays in :attr:`undelivered` unless another transport delivered
        it."""
        dropped: dict[str, int] = {}
        for lane in self._lanes:
            name = lane.transport.name
            dropped[name] = dropped.get(name, 0) + lane.dropped
        return dropped

    @property
    def _transports(self) -> list[AlertTransport]:
        """The sink's transports, in order, read from the lanes so the two cannot differ."""
        return [lane.transport for lane in self._lanes]

    def start(self) -> None:
        """Start the shared drain and each transport's own task (BACKLOG #5907 step 1).

        A task that has ended, at least one cancelled from elsewhere, is started again, the
        shared drain included, so nothing emitted after this start sits on a queue no task
        drains; an exception the ended task held is logged by type only and not raised. Raises
        ``RuntimeError`` while :meth:`aclose` runs, or while a cancelled shared drain still cuts
        the transports' tasks: the close or the cut would take the alerts a start there routed,
        or leave them on a transport queue with no task."""
        if self._closes_running:
            raise RuntimeError("NotifierAlertSink.start() called while its aclose() is running")
        if self._drain_cutting:
            raise RuntimeError(
                "NotifierAlertSink.start() called while its cancelled drain still cuts its "
                "transports' tasks"
            )
        if self._task is not None and self._task.done():
            self._retire(self._task, "the alert notifier's drain")
            self._task = None
        super().start()
        for lane in self._lanes:
            if lane.task is not None and lane.task.done():
                self._retire(lane.task, f"alert transport {lane.transport.name}'s queue task")
                lane.task = None
            if lane.task is None:
                lane.task = asyncio.create_task(
                    self._run_lane(lane), name=f"alert transport lane {lane.transport.name}"
                )

    @staticmethod
    def _retire(task: asyncio.Task[None], what: str) -> None:
        """Read an ended task's outcome before :meth:`start` replaces it, so asyncio never logs
        its exception as unretrieved, text and traceback included; logged here by type only,
        since its text or chain can carry alert content (CLAUDE.md section 9)."""
        if task.cancelled():
            return
        if (exc := task.exception()) is not None:
            log.warning("%s had ended with %s; started again", what, type(exc).__name__)

    async def _run(self) -> None:
        """The shared drain. A cancel of it reaches every transport's task too (BACKLOG #5907 step
        1), as it reached every running send when the drain ran them itself, so a cancelled drain
        ends only once no send of this sink still runs, bar one left past
        :data:`_DRAIN_CANCEL_GRACE_SECONDS`. A drain that ends on its sentinel does not wait for
        the transports' tasks: :meth:`aclose` does."""
        try:
            await super()._run()
        except asyncio.CancelledError:
            # start() refuses while this is set: _cut_lanes clears each lane's task before it
            # waits, and a lane started in that wait would outlive this drain.
            self._drain_cutting = True
            try:
                await self._cut_lanes()
            finally:
                try:
                    self._log_left()
                finally:
                    self._drain_cutting = False
            raise

    async def _close_lanes(self) -> None:
        """Drain every transport's queue and wait for its task to end (BACKLOG #5907 step 1): each
        takes a sentinel behind the alerts it holds, all at once, so one full queue does not hold
        another's sentinel back, and a task that ends without taking its sentinel does not hold
        the close. Once every task has ended, an exception one ended with is logged by type and
        raised as a fresh one with none of its text (:func:`_textless`), and a task
        that ended cancelled is logged and raises ``CancelledError``, as the shared drain's cancel
        does from its close. So api.app's startup unwind, when it cannot read the cut-send count,
        still reads that close as one that did not finish and may have cut a send
        (``_log_unwind_undelivered``). The other transports' queues are drained first either
        way."""
        running = [(lane, lane.task) for lane in self._lanes if lane.task is not None]
        await asyncio.gather(*(self._close_lane(lane, task) for lane, task in running))
        escaped: BaseException | None = None
        for lane, task in running:
            lane.task = None
            if task.cancelled():
                log.warning(
                    "alert transport %s's queue task ended cancelled, before or during the close",
                    lane.transport.name,
                )
                if escaped is None:
                    escaped = asyncio.CancelledError()
            elif (exc := task.exception()) is not None:
                # The type only: an exception's text or chain can carry alert content.
                log.warning(
                    "alert transport %s's queue task ended with %s",
                    lane.transport.name,
                    type(exc).__name__,
                )
                if escaped is None:
                    escaped = _textless(exc)
        if escaped is not None:
            # Raised outside any handler, so it carries no context; a fresh one has no cause.
            raise escaped

    @staticmethod
    async def _close_lane(lane: _Lane, task: asyncio.Task[None]) -> None:
        """Put one transport's sentinel, and wait for its task to end, or for the task alone if it
        ends before a full queue takes the sentinel."""
        if task.done():
            return
        put = asyncio.ensure_future(lane.queue.put(None))
        try:
            await asyncio.wait([put, task], return_when=asyncio.FIRST_COMPLETED)
            await asyncio.wait([task])
        finally:
            put.cancel()  # a no-op once the sentinel is in

    async def _cut_lanes(self) -> None:
        """Cancel every transport's task a close did not end, and wait for each (BACKLOG #5907
        step 1); a running send is cut as :meth:`_cut_sends` says. An exception a task ended with
        is logged by type only. A no-op after a close that ended every task; :meth:`_log_left`
        counts what the tasks left queued."""
        tasks: list[asyncio.Task[None]] = []
        for lane in self._lanes:
            task, lane.task = lane.task, None
            if task is not None:
                task.cancel()
                tasks.append(task)
        if not tasks:
            return
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for task, result in zip(tasks, results, strict=True):
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                # The type only: an exception's text or chain can carry alert content.
                log.warning(
                    "alert transport task %s ended with %s",
                    task.get_name(),
                    type(result).__name__,
                )

    def _log_left(self) -> None:
        """Take every alert still queued, on the shared queue and on each transport's, off it and
        count it in one WARNING per queue (BACKLOG #5907 step 1): once the tasks that drain them
        have ended, nothing will send them. Synchronous, so a repeat cancel cannot skip it. Each
        stays in :attr:`undelivered` unless a transport delivered it. Counts and transport names
        only, nothing of the alerts."""
        left = _take_queued(self._queue)
        if left:
            log.warning("%d alert(s) still on the alert notifier's queue were not sent", left)
        for lane in self._lanes:
            left = _take_queued(lane.queue)
            if left:
                log.warning(
                    "%d alert(s) still queued for alert transport %s were not sent",
                    left,
                    lane.transport.name,
                )

    async def _handle(self, event: dict[str, Any], delivered: Callable[[], None]) -> None:
        """Hand the event on to the queue of each transport its rule selected (BACKLOG #5907
        step 1); that transport's own task sends it (:meth:`_send`).

        The rule for :attr:`undelivered` (step 4): the alert leaves it when a selected transport's
        send returns before the drain's cancel reaches that send, at the first such return in
        time, the point at which the delivery observer is told, whatever its siblings do or when.
        A sibling that failed fast and one the drain's cancel cut count alike. A send the cancel
        reached does not count, whether it then raised or swallowed the cancel and returned,
        since nothing tells a send that took the alert from one that gave up. So a send left
        running past the cut's grace never takes the alert off, and a send through
        ``asyncio.to_thread``, as at least :class:`WebhookTransport`'s and
        :class:`EmailTransport`'s are, ends at once on the cancel while its worker thread runs on,
        and a delivery that thread then makes is not counted."""
        targets = event.pop("_transports", None)  # a rule's transport subset (None = all)
        # #146: pop the per-rule EMAIL recipient override BEFORE the fan-out so it never reaches the
        # webhook (which serializes the event to JSON); only the email transport consumes it.
        recipients = event.pop("_recipients", None)
        # #5021: a reason kept off the wire. _record_state already read it in _emit.
        event.pop("_detail", None)
        # #138: pop the email-template context (rule label + effective cooldown) into a side mapping so the
        # event delivered to every transport is clean (no internal ``_``-keys); only the email uses it.
        context = {
            "rule_id": event.pop("_rule_id", ""),
            "cooldown_seconds": event.pop("_cooldown_seconds", None),
        }
        lanes = [lane for lane in self._lanes if targets is None or lane.transport.name in targets]
        if not lanes:
            # Not reached through notifier_from_settings today: it builds no sink without a
            # transport, its cross-check refuses a rule naming an unconfigured one, and _emit
            # enqueues nothing for an empty transport list. A sink built by hand can get here.
            log.warning(
                "alert %s/%r selected no configured transport and was not sent",
                event.get("type"),
                event.get("connection"),
            )
            return
        item = _LaneItem(event, recipients, context, delivered)
        for lane in lanes:
            if lane.task is not None and lane.task.done():
                # Its task ended, cancelled from elsewhere, so nothing drains this queue: dropped
                # and counted at once rather than queued where nothing would send it.
                lane.dropped += 1
                log.warning(
                    "alert transport %s queue task has ended; dropping %s for %r "
                    "(%d dropped on it)",
                    lane.transport.name,
                    event.get("type"),
                    event.get("connection"),
                    lane.dropped,
                )
                continue
            try:
                lane.queue.put_nowait(item)
            except asyncio.QueueFull:
                # Never silent: counted (transport_dropped) and logged, naming the event's type and
                # connection as the shared queue's drop line does, never its free text.
                lane.dropped += 1
                log.warning(
                    "alert transport %s queue full; dropping %s for %r (%d dropped on it)",
                    lane.transport.name,
                    event.get("type"),
                    event.get("connection"),
                    lane.dropped,
                )

    async def _run_lane(self, lane: _Lane) -> None:
        """Drain one transport's queue, one alert at a time, until its sentinel (BACKLOG #5907
        step 1). A slow send here holds only the alerts queued for this transport."""
        while True:
            item = await lane.queue.get()
            if item is None:
                return
            await self._send(lane.transport, item)

    async def _send(self, transport: AlertTransport, item: _LaneItem) -> None:
        """Send one queued alert through one transport, in a child task of its own, so a send that
        cancels its own task ends that child and not this transport's task (BACKLOG #5907). A
        cancel of this transport's task is passed on to the send and bounded by
        :data:`_DRAIN_CANCEL_GRACE_SECONDS` (:meth:`_cut_sends`)."""
        event, recipients, context = item.event, item.recipients, item.context
        delivered = item.delivered

        # The sends the drain's cancel reached while they ran, filled by _cut_sends before it
        # passes the cancel on: none of them counts as delivered, whatever it then does. The
        # line is drawn when a CancelledError reaches deliver's handler, not when the send first
        # meets the cancel: one that reaches it before _cut_sends has put the send here is logged
        # as that transport's loss, whoever requested it, and still ends the send. A send still
        # running when _cut_sends runs, one that awaits a cleanup after meeting its own cancel
        # included, is put here first, and its CancelledError then reads as the drain's.
        reached: set[asyncio.Task[None]] = set()
        # The sends whose own cancel deliver has already logged.
        logged_cancel: set[asyncio.Task[None] | None] = set()

        async def deliver() -> None:
            # A shallow copy per send: the sends run at once, some in worker threads, so a top-level
            # key a transport or the observer adds or drops cannot break a sibling iterating its own.
            # The values, recipients and context stay shared, and every transport only reads them.
            sent = dict(event)
            try:
                await transport.send(sent, recipients=recipients, context=context)
            except asyncio.CancelledError:
                me = asyncio.current_task()
                if me not in reached:
                    # A cancel the drain's cut did not pass on: that transport lost the alert, so
                    # say so at once, once (the loop after the wait skips a send named here). The
                    # cancel still goes on, as every cancel must: the child ends cancelled, which
                    # leaves its siblings and the drain running. No exc_info: a cancel's message
                    # is whatever its caller passed, and the traceback prints the chain it was
                    # raised in, so either can carry alert text this line keeps out (CLAUDE.md
                    # section 9).
                    logged_cancel.add(me)
                    log.warning(
                        "alert transport %s was cancelled for %s/%r",
                        transport.name,
                        event.get("type"),
                        event.get("connection"),
                    )
                raise
            except Exception as exc:
                # Best-effort: a failing transport must not drop the event for the others, nor
                # ever propagate into the engine. The line names the event's type and connection,
                # never its free text, which can echo a partner's reply (docs/PHI.md row 10).
                if transport.name == "webhook":
                    # The webhook's URL is its credential, and a send's exception text can quote
                    # it (an http.client InvalidURL does), so this line names the class, and for
                    # an HTTPError its integer status code, with no message and no exc_info
                    # (vault BACKLOG #3533 item 14).
                    failure = type(exc).__name__
                    if isinstance(exc, urllib.error.HTTPError) and type(exc.code) is int:
                        failure = f"{failure} {exc.code}"
                    log.warning(
                        "alert transport %s failed for %s/%r: %s",
                        transport.name,
                        event.get("type"),
                        event.get("connection"),
                        failure,
                    )
                else:
                    # The other transports' exceptions were made safe to log with their text
                    # and traceback (vault BACKLOG #2884, #3011), which name what went wrong.
                    log.warning(
                        "alert transport %s failed for %s/%r",
                        transport.name,
                        event.get("type"),
                        event.get("connection"),
                        exc_info=True,
                    )
                return
            if asyncio.current_task() in reached:
                # The drain's cancel reached this send, which swallowed it and returned: whether
                # its channel took the alert is unknown, so it does not count. A transport name
                # only, as on the cut's own line.
                log.warning(
                    "alert transport %s returned after the drain's cancel reached it; "
                    "not counted as delivered",
                    transport.name,
                )
                return
            # Here rather than from each child's outcome, since a send that cancels its own task
            # leaves the child cancelled whether or not it returned.
            delivered()
            observer = self._delivery_observer
            if observer is not None:
                try:
                    observer(transport.name, sent)
                except Exception:
                    log.warning("alert delivery observer failed", exc_info=True)

        send = asyncio.create_task(deliver(), name=transport.name)
        try:
            await asyncio.wait([send])
        except asyncio.CancelledError:
            await self._cut_sends([send], reached)
            raise
        if send.cancelled():
            if send not in logged_cancel:
                # This transport's task was not cancelled, and deliver did not log this cancel:
                # at least a send that cancelled its own task and returned before the cancel
                # landed, or an observer that raised CancelledError. Say so rather than drop it;
                # the lane goes on.
                log.warning(
                    "alert transport %s ended cancelled after its send for %s/%r",
                    transport.name,
                    event.get("type"),
                    event.get("connection"),
                )
        elif (exc := send.exception()) is not None:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise exc
            # What deliver let out, past its own handlers: logged by type only, since its text or
            # chain can carry alert content, and the lane goes on, so one alert cannot end this
            # transport's task and leave its queue undrained.
            log.error(
                "alert transport %s send for %s/%r ended with %s; its queue goes on",
                transport.name,
                event.get("type"),
                event.get("connection"),
                type(exc).__name__,
            )

    async def _cut_sends(
        self, sends: list[asyncio.Task[None]], reached: set[asyncio.Task[None]]
    ) -> None:
        """A transport's task was cancelled during its send (BACKLOG #5907; the lines below call
        that task the drain, since step 1 gave each transport its own): pass the cancel on to
        each send, every repeat of it too, and wait at most :data:`_DRAIN_CANCEL_GRACE_SECONDS` for
        them to end. The sends still running at the cancel go into ``reached`` first, which keeps
        each from counting as delivered (:meth:`_handle`); their transports are named in a
        WARNING per transport task, which says nothing of how each send then ends, and a send
        still running after the grace is left, held and counted in another."""
        reached.update(task for task in sends if not task.done())
        running = [task.get_name() for task in sends if task in reached]  # named by _handle
        self._sends_cut += len(running)
        if running:
            # Transport names only, nothing of the alert, as the left-send line below is a count.
            log.warning(
                "alert transport(s) %s still sending when its queue task was cancelled",
                ", ".join(running),
            )
        for task in sends:
            task.cancel()
            task.add_done_callback(self._settle_cut_send)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _DRAIN_CANCEL_GRACE_SECONDS
        pending = {task for task in sends if not task.done()}
        repeated = False
        while pending and (remaining := deadline - loop.time()) > 0:
            try:
                _, pending = await asyncio.wait(pending, timeout=remaining)
            except asyncio.CancelledError:
                # A repeat of the drain's cancel: it reaches the sends as the first did, and the
                # grace, not the repeat, still ends this wait. Noted once, as a source that
                # re-delivers a cancel on every await would otherwise log a line per pass.
                if not repeated:
                    repeated = True
                    log.info("alert drain cancelled again while its sends end; passed on to them")
                for task in pending:
                    task.cancel()
                pending = {task for task in pending if not task.done()}
        if pending:
            # A count only: no event content, since a send left here is named by nothing an
            # operator could act on.
            log.warning(
                "%d alert send task(s) still running %.2fs after the drain was cancelled were left",
                len(pending),
                _DRAIN_CANCEL_GRACE_SECONDS,
            )
            self._left_sends.update(pending)  # held, so the loop does not drop a running task

    def _settle_cut_send(self, task: asyncio.Task[None]) -> None:
        """Done callback of a send the drain's cancel reached: release it, and read its outcome so
        the loop never reports it unretrieved. Only the exception's type is logged, since its text
        or chain can carry alert content (CLAUDE.md section 9)."""
        self._left_sends.discard(task)
        if not task.cancelled() and (exc := task.exception()) is not None:
            log.warning("alert send cut with the drain ended with %s", type(exc).__name__)


def configured_alert_transport_names(alerts: AlertsSettings) -> set[str]:
    """The transport names :func:`notifier_from_settings` would configure, without building any.

    Exported for the AUTHORING surfaces (``messagefoundry alert add``). The startup cross-check below
    is fail-loud, but startup is the wrong place to first learn that a rule cannot route: the rule
    editor is the trap's front door, and a rule written there would otherwise refuse only at the next
    start. Deliberately builds nothing — no secret resolution, no SMTP object — so it is safe to call
    from an edit path. The two names mirror the ``self.name`` values at ``WebhookTransport`` (``webhook``)
    and ``EmailTransport`` (``email``); the email transport needs all THREE of host/from/to, which is
    the asymmetry that makes a half-configured [alerts] block look configured."""
    names: set[str] = set()
    if alerts.webhook_url:
        names.add("webhook")
    if alerts.email_smtp_host and alerts.email_from and alerts.email_to:
        names.add("email")
    return names


def alerts_without_email(alerts: AlertsSettings) -> AlertsSettings:
    """``alerts`` with the email transport dropped, for a lifespan whose SMTP CA was refused
    (BACKLOG #3470), or an offline command that refuses the SMTP hop (vault BACKLOG #3849). A
    refused CA must never suppress an alert.

    * Each rule and escalation tier stops naming ``email``. The notifier refuses a rule naming a
      transport it lacks, and the other transports would go with it.
    * A rule or tier that named only email now names every transport left. An empty list means
      suppress, and the operator never asked for that. ``None`` would not do for a tier: it keeps
      its rule's transports, which may be an empty list. An explicit empty list stays one.
    * With no transport left there is no notifier, and the engine's logging sink logs each
      alert. Only a rule that names a transport is kept then. The notifier refuses it, and the
      lifespan logs that refusal. The rest route only the notifier, and kept they would log
      advice to configure the email that is configured.
    * The SMTP password reference is dropped, so no secret is resolved for a transport that is
      not built. A secret store that is down cannot abort the start before the CA refusal."""
    return _alerts_without(
        alerts,
        "email",
        {
            "email_to": [],
            "email_password_secret": None,  # nosec B105 -- clears a secret reference, sets no value
        },
    )


def alerts_without_webhook(alerts: AlertsSettings) -> AlertsSettings:
    """``alerts`` with the webhook transport dropped, as :func:`alerts_without_email` drops email,
    for an offline command whose webhook cannot be built (vault BACKLOG #3849): a webhook refused
    at construction must not also cost a relay that would have taken the alert."""
    return _alerts_without(alerts, "webhook", {"webhook_url": None})


def _alerts_without(alerts: AlertsSettings, name: str, unset: dict[str, Any]) -> AlertsSettings:
    """``alerts`` with transport ``name`` dropped by ``unset``, its rules re-routed as
    :func:`alerts_without_email` says."""
    left = sorted(configured_alert_transport_names(alerts) - {name})

    def _without(transports: list[str] | None) -> list[str] | None:
        if transports is None:
            return None
        kept = [t for t in transports if t != name]
        if transports and not kept:
            return list(left)
        return kept

    rules = [
        rule.model_copy(
            update={
                "transports": _without(rule.transports),
                "escalate": [
                    tier.model_copy(update={"transports": _without(tier.transports)})
                    for tier in rule.escalate
                ],
            }
        )
        for rule in alerts.rules
    ]
    if not left:
        rules = [r for r in rules if r.transports or any(t.transports for t in r.escalate)]
    return alerts.model_copy(update={**unset, "rules": rules})


def check_rule_recipients(rule: AlertRule, sender: str, where: str) -> None:
    """Refuse a rule's or a tier's recipient override that the email transport would send to and
    that fails the address rule :func:`send_plain_email` applies at every send (vault BACKLOG #2870).

    Run when the notifier is built and when ``alert add`` writes a rule, so a bad override fails
    there rather than at the first alert it matches. Each level is resolved the way
    :meth:`NotifierAlertSink._apply_escalation` resolves it: a tier's ``None`` keeps the level
    below, tiers apply in ``after_count`` order, and a mute sends nothing. Only a level whose
    effective transports include email has its effective recipients checked, because no other
    override reaches a send. Raises :class:`ValueError` naming ``where`` and the level that set the
    recipients, never the address."""
    transports: tuple[str, ...] | None = (
        () if rule.mute else (None if rule.transports is None else tuple(rule.transports))
    )
    recipients, label = rule.recipients, where
    levels = [(transports, recipients, label)]
    tiers = sorted(enumerate(rule.escalate), key=lambda pair: pair[1].after_count)
    for j, step in tiers:
        if step.transports is not None:
            transports = tuple(step.transports)
        if step.recipients is not None:
            recipients, label = step.recipients, f"{where}.escalate[{j}]"
        levels.append((transports, recipients, label))
    for transports, recipients, label in levels:
        if recipients and (transports is None or "email" in transports):
            checked_envelope(label, sender, recipients)


def notifier_from_settings(
    alerts: AlertsSettings,
    *,
    secret_provider: SecretProvider | None = None,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
    posture: HopPosture | None = None,
) -> NotifierAlertSink | None:
    """Build a :class:`NotifierAlertSink` from ``[alerts]`` settings, or ``None`` when no transport is
    configured (the caller then leaves the engine on its default logging sink).

    Rules are cross-validated against the configured transports BEFORE the zero-transport return, so a
    ``[[alerts.rules]]`` block that routes to a transport this instance does not configure raises here
    even when NO transport is configured at all. That case used to be accepted and then silently never
    applied. Rules that name no transport still build a ``None`` sink, with a warning when any exist.

    ``secret_provider`` (ADR 0019 §5) resolves the SMTP password from a ``[secrets].provider`` when
    ``email_password_secret`` is set (fail-closed); ``None``/no reference → the env-sourced
    ``email_password`` is used, byte-identical to before.

    ``trust_anchor_policy`` (#190, ADR 0093) supplies the instance ``[tls]`` internal-CA fallback to the
    SMTP hop when ``[alerts].email_tls_ca_file`` names none of its own (#323 layer 3). It only chooses
    WHICH roots verify the relay — it never turns verification off.

    ``posture`` keys both transports' revocation guards
    (BACKLOG #2193): an off-box https webhook, and an SMTP login to an off-box relay, are refused on
    an enforcing posture unless their ``[alerts]`` attestation pair is set or, for SMTP only, a
    ``[tls].crl_file`` reaches the hop. For those guards ``None`` with none stamped counts as
    enforcing (ADR 0173 section 12)."""
    if alerts.email_smtp_host and alerts.email_from and alerts.email_to:
        # BACKLOG #5088: before the SMTP password is read, so a relay the allowlist forbids costs no
        # secret-store read for it, and a store that is down cannot hide the relay's refusal. The
        # build repeats it.
        _refuse_off_allowlist_smtp_host(alerts.email_smtp_host, alerts.smtp_allowed_hosts)
    if alerts.webhook_url:
        # Vault BACKLOG #3533 item 18: the same reason, for the webhook's checks that log nothing.
        # The build repeats them. The webhook itself is still built after the read, so its
        # revocation guard never logs a crossing for a sink the read then stops.
        refuse_unbuildable_webhook_url(alerts.webhook_url, alerts.webhook_allowed_hosts)
    smtp_password = resolve_connector_secret(
        secret_provider,
        ref=alerts.email_password_secret,
        literal=alerts.email_password,
        label="[alerts].email_password",
    )
    transports: list[AlertTransport] = []
    if alerts.webhook_url:
        transports.append(
            WebhookTransport(
                alerts.webhook_url,
                timeout=alerts.webhook_timeout,
                allowed_hosts=tuple(alerts.webhook_allowed_hosts),
                # The derived instance posture keys the https hop's revocation guard (BACKLOG #2193).
                posture=posture,
                revocation_attested=alerts.webhook_tls_revocation_attested,
                revocation_attested_reason=alerts.webhook_tls_revocation_attested_reason,
            )
        )
    if alerts.email_smtp_host and alerts.email_from and alerts.email_to:
        transports.append(
            EmailTransport(
                host=alerts.email_smtp_host,
                port=alerts.email_smtp_port,
                sender=alerts.email_from,
                recipients=list(alerts.email_to),
                use_tls=alerts.email_use_tls,
                username=alerts.email_username,
                password=smtp_password,
                timeout=alerts.email_timeout,
                allowed_hosts=tuple(alerts.smtp_allowed_hosts),
                # #138: operator-editable templates (None = fixed subject/body; validated at config-load).
                subject_template=alerts.email_subject_template,
                body_template=alerts.email_body_template,
                html_template=alerts.email_html_template,
                # #323 layer 3: the STARTTLS hop verifies by default. email_tls_verify=false is the
                # audited escape, refused at the serve gate unless [security].allow_unverified_alert_smtp_tls.
                tls_verify=alerts.email_tls_verify,
                tls_ca_file=alerts.email_tls_ca_file,
                trust_anchor_policy=trust_anchor_policy,
                # BACKLOG #2193: the login's revocation guard reads the same posture.
                posture=posture,
                revocation_attested=alerts.email_tls_revocation_attested,
                revocation_attested_reason=alerts.email_tls_revocation_attested_reason,
            )
        )
    # Fail loud at config time if a rule routes to a transport that isn't configured (a typo or a
    # missing webhook_url/email block) — caught at startup/reload, not silently swallowed at send.
    #
    # This runs BEFORE the zero-transport early return, deliberately. It used to sit after it, so a
    # [[alerts.rules]] block on an instance with NO configured transport was accepted and then silently
    # never applied, while the IDENTICAL rule alongside one transport was a hard ValueError — the
    # fail-loud guarantee held everywhere except the state an operator is most likely in while first
    # setting alerts up. With zero transports `configured` is empty, so a rule naming ANY transport now
    # refuses at startup and names the keys to add. A rule that names NO transport is unaffected and
    # still starts, which is what keeps the ordinary "rules but no [alerts] block yet" path working.
    configured = {t.name for t in transports}
    email_sender = alerts.email_from if "email" in configured else None
    for i, rule in enumerate(alerts.rules):
        unknown = [t for t in (rule.transports or []) if t not in configured]
        if unknown:
            raise ValueError(
                f"[alerts].rules[{i}] routes to unconfigured transport(s) {unknown}; "
                f"configured: {sorted(configured)}"
            )
        # #81 (ADR 0133): an escalation tier's transport override must also name only configured transports.
        for j, step in enumerate(rule.escalate):
            unknown_tier = [t for t in (step.transports or []) if t not in configured]
            if unknown_tier:
                raise ValueError(
                    f"[alerts].rules[{i}].escalate[{j}] routes to unconfigured transport(s) "
                    f"{unknown_tier}; configured: {sorted(configured)}"
                )
        if email_sender:
            check_rule_recipients(rule, email_sender, f"[alerts].rules[{i}]")
    if not transports:
        if alerts.rules:
            # Every rule here names no transport (one that did would have raised above), so this is not
            # a refusal — but the rules cannot page anyone, and that used to be entirely silent.
            log.warning(
                "[alerts] declares %d routing rule(s) but no transport is configured, so alerts fall "
                "through to the logging sink and none of these rules can notify anyone. Configure "
                "webhook_url, or email_smtp_host + email_from + email_to.",
                len(alerts.rules),
            )
        return None
    return NotifierAlertSink(transports, realert_seconds=alerts.realert_seconds, rules=alerts.rules)
