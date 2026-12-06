# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Operational alert emit-points for the delivery pipeline.

The conservative ordering defaults (FIFO head-of-line blocking, a ~7 h 50 m retry cap before a row
dead-letters, stop-connection on internal error) are only *safe* if an operator is told when a lane
stalls — the cap bounds the wedge, it does not report it, so a stopped connection or a
building backlog needs a human. A full alerting/notification framework is future work
(``docs/BACKLOG.md`` item 5); until it lands, the delivery worker emits these events to an
:class:`AlertSink` whose default implementation simply **logs** them at ``WARNING``. Wiring a real
notifier later is then a matter of passing a different sink to the
:class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner` — the emit-points don't change.

This module is engine-side and dependency-light (stdlib logging only), so it never pulls the API or
console into the engine.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Protocol

from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.redaction import log_timestamp
from messagefoundry.restore_notice import RESTORE_NOTICE_POINTER, RESTORE_ROLLBACK_NOTICE

__all__ = [
    "DR_RESTART_CLOSE_GUIDANCE",
    "INTAKE_DEPTH_REASON",
    "INTAKE_DISK_REASON",
    "REMINDER_SECONDS",
    "STORE_RESTORED_SUBJECT",
    "UNREACHED_ROLLUP_SOURCE",
    "AlertSink",
    "HELD_COPY_NOTE",
    "LoggingAlertSink",
    "cert_monitor_stalled_detail",
    "config_changed_detail",
    "crl_expiry_detail",
    "crl_reload_refused_detail",
    "intake_pause_detail",
    "remote_debug_refused_detail",
    "sandbox_worker_refused_detail",
    "shown_error_class",
    "store_restored_detail",
    "utc_or_unknown",
]

log = logging.getLogger(__name__)

#: The two ``reason`` values of :meth:`AlertSink.intake_paused` (BACKLOG #290). Defined here so both
#: sinks and the monitor share one spelling; ``pipeline/intake_bound.py`` binds the same objects as
#: ``DEPTH_REASON`` and ``DISK_REASON``.
INTAKE_DEPTH_REASON = "staged_depth"
INTAKE_DISK_REASON = "disk_floor"

#: The source label prefix of a rollup of unreachable directory accounts' ``ad_reconcile_aborted``
#: instance, ``<this>:<key>`` (vault BACKLOG #3100 item 14). The API raises it; why each rollup is
#: keyed by its accounts is said there, at ``_UNREACHED_ROLLUP_SOURCE``. Defined here so the
#: notifier, which bounds its in-memory state for these instances, shares the one spelling.
UNREACHED_ROLLUP_SOURCE = "directory-reconciler-unreached-rollup"

#: How often an emitter raises a condition that persists again: ``queue_buildup``, ``message_stall``
#: and ``saturation`` in ``wiring_runner``, and ``intake_paused`` in ``intake_bound``. One value, so
#: the emitters' cadences cannot drift apart (BACKLOG #2272). It does not set the notifier's own
#: cooldown, ``[alerts].realert_seconds``, which an operator can raise; a cooldown longer than this
#: throttles some reminders, by that operator's choice.
REMINDER_SECONDS = 300.0

#: How an operator closes ``dr_restarted_passive`` (BACKLOG #5965). Both restart ERROR lines in
#: ``dr`` carry it because they print under every alert sink, where a sink's own CRITICAL line may
#: not; ``LoggingAlertSink``'s CRITICAL line carries it too. The close is best effort and needs alert instances, so the hand route names that condition.
#: Passed as a ``%s`` argument, never joined into a format string, so a ``%`` here stays text.
DR_RESTART_CLOSE_GUIDANCE = (
    "How to end this state, by activating or by recording that the box stays passive, is in "
    "docs/CONFIGURATION.md, the [dr] enabled row. Where [alerts] configures a webhook or email "
    "transport and this alert is still open once you have decided, resolve it by hand "
    "(POST /alerts/{alert_id}/resolve, or Resolve in the web console)."
)


def intake_pause_detail(*, reason: str, value: int, limit: int, store_kind: str) -> str:
    """The one-line, PHI-free description of an intake pause both sinks show. It must stay true on a
    reminder raised inside the hysteresis band, where the measurement is back on the right side of
    the bound but the pause still holds, so it says what STARTED the pause. A depth read stops at
    limit + 1, so the depth line quotes no value; the disk reading is exact, so its line does. That
    reading is the last one taken: a reminder raised while the probe fails carries it (#2272)."""
    if reason == INTAKE_DISK_REASON:
        return (
            f"intake paused: free space fell below the {limit} MiB floor; {value} MiB free at the last reading "
            f"({store_kind} store)"
        )
    return f"intake paused: the staged backlog went over {limit} messages ({store_kind} store)"


#: The longest node id :func:`config_changed_detail` quotes whole. A node id is ``host:pid:tag``,
#: and a host name may run to 253 characters (vault BACKLOG #2944).
_DETAIL_NODE_MAX = 56
#: How much of a shortened node id's end :func:`_short_node` keeps: room for the ``:pid:tag``.
_DETAIL_NODE_TAIL = 24


def _short_node(node: str, limit: int) -> str:
    """``node`` whole when it fits ``limit``, else its head and its ``pid:tag`` tail around
    ``...``, so both the host and the process it names stay readable. Not
    ``intake_bound.process_alert_subject``'s shortening: that one must give a stable alert key, so
    it ends in a checksum; this one is prose for a reader."""
    if len(node) <= limit:
        return node
    head = limit - _DETAIL_NODE_TAIL - len("...")
    return f"{node[:head]}...{node[-_DETAIL_NODE_TAIL:]}"


def config_changed_detail(
    *,
    fingerprint: str,
    previous_fingerprint: str,
    baseline_action: str,
    baseline_node: str | None,
    baseline_at: str,
    comparison: str,
) -> str:
    """The one-line description of a ``config_changed`` alert both sinks show (vault BACKLOG #2597).

    It must hold for a config that changed on purpose and for one node that diverged from the rest,
    so it states the two digests and where the older one came from and judges neither. It says
    ``found``, not ``started on``: ``fingerprint`` can be the directory's after an edit this
    process did not run. Digests are cut to 12 hex characters here; the event carries them whole.
    No path and no git commit.

    The alert instance's reason column keeps only about the first 200 characters, and its cut drops
    a token that straddles the limit whole. So a marker (any ``comparison`` but ``compared``) leads,
    then the baseline's time and node, and a node id longer than :data:`_DETAIL_NODE_MAX`, less
    what the marker takes, is shortened here. That keeps the whole line inside the cut for a
    baseline action name of up to 36 characters; the event carries the node whole (vault BACKLOG
    #2944, #3765). The store's redaction replaces the ISO time in that column as date-shaped text,
    so there it reads ``[redacted]``; the event's ``baseline_at`` carries it whole."""
    lead = "" if comparison == "compared" else f"{comparison}: "
    node = _short_node(baseline_node, _DETAIL_NODE_MAX - len(lead)) if baseline_node else "unknown"
    return (
        f"{lead}baseline {baseline_at or 'unknown'} on node {node} ({baseline_action}): found "
        f"config {fingerprint[:12]}, baseline config {previous_fingerprint[:12]}"
    )


#: The words that mark a ``crl_expiry`` date as a held copy's (vault BACKLOG #2319). One spelling,
#: so the log line, the notifier's ``detail`` and a test all say the same thing.
HELD_COPY_NOTE = "Date is a running hop's held copy, not the file's."


def crl_expiry_detail(*, held_copy: bool, detail: str, shared_with: tuple[str, ...]) -> str:
    """The PHI-free note both sinks add to a ``crl_expiry`` alert (vault BACKLOG #2319), or ``""``
    when no hop holds an older copy and no other row names the file.

    The alert instance's reason column keeps only about the first 200 characters, so the short
    held-copy marker leads, then ``detail`` (the scan's remedy and the settings holding the copy),
    then the other rows that name the file."""
    parts = [HELD_COPY_NOTE] if held_copy else []
    if detail:
        parts.append(detail)
    if shared_with:
        also = f"The same file also serves {', '.join(shared_with)}"
        if held_copy or detail:
            also += "; a held copy is matched by its file, so each of those rows reports it too"
        parts.append(f"{also}.")
    return " ".join(parts)


def crl_reload_refused_detail(
    *, remedy_class: str, stale_contexts: int, remedy: str, start_refuses: bool = False
) -> str:
    """The one-line description of a ``crl_reload_refused`` alert both sinks show (vault BACKLOG
    #2904). Fixed words, a count and the engine's own remedy sentence: nothing read from the CRL.

    The alert instance's reason column keeps only about the first 200 characters, so the class
    and the count lead. A warning not to restart yet comes next, ahead of a remedy that can lead
    to a restart, because a reader may see only the start of the line. The reason is not part of this
    alert, because it quotes CRL issuer names and dates; the reload's ERROR line has it."""
    parts = [
        f"CRL reload refused ({remedy_class}): {stale_contexts} running TLS context(s) keep the "
        "copy they hold."
    ]
    if start_refuses:
        # "At least": the time is when one cause of a refusal ends, not a promise that a start
        # loads the file then. A private copy a start cannot make, for one, still refuses after
        # it (vault BACKLOG #3506).
        parts.append(
            "A start refuses this file too at least until its CRL takes effect, so do not restart "
            "before then."
        )
    if remedy:
        parts.append(f"{remedy}.")
    parts.append("The crl_reload ERROR line in the engine log gives the reason.")
    return " ".join(parts)


def remote_debug_refused_detail(*, count: int, total: int) -> str:
    """The one-line description of a ``remote_debug_refused`` alert both sinks show (vault BACKLOG
    #2742). Counts and fixed words: never a script's file name, which the injecting process
    chooses. The alert instance's reason column keeps only about the first 200 characters, so the
    count leads."""
    return (
        f"refused {count} script(s) another process injected through the interpreter's remote "
        f"debugging ({total} since this process started). None ran. WARNING lines in the engine "
        "log may name the files."
    )


def cert_monitor_stalled_detail(*, seconds: float) -> str:
    """The one-line description of a ``cert_monitor_stalled`` alert both sinks show (vault BACKLOG
    #5885). A number and fixed words: never the path of the file the scan is blocked on."""
    return (
        f"a certificate expiry scan has run for {seconds:.0f}s, likely on a blocked certificate or "
        "CRL read; no expiry alert is raised for the files after it, or by any later scan, until "
        "it returns."
    )


def sandbox_worker_refused_detail(*, content_only: bool) -> str:
    """The one-line description of a ``sandbox_worker_refused`` alert both sinks show (vault
    BACKLOG #2724). Fixed words that name the cause and the remedy: never a message body, and not
    the refusal itself, which the runner logs whole in a WARNING line. The alert instance's reason
    column keeps only about the first 200 characters, so the cause and the remedy lead."""
    # A worker runs the engine's config snapshot and never reads the directory (vault BACKLOG
    # #2596), so an edit on disk is not a cause, and a reload does not cure a graph that differs
    # by name.
    if content_only:
        cause = (
            "The worker ran other config module bytes than the engine loaded. Reload the config."
        )
    else:
        cause = (
            "Config likely reads a variable the worker lacks: list it in "
            "[sandbox].pass_environment (no MEFOR_* name, no secret) and restart."
        )
    return (
        f"{cause} Until then every message on this inbound fails at routing or transform: "
        'dead-lettered as ERROR under internal_error = "continue", or the inbound stops under '
        '"stop". A WARNING line in the engine log names what differs.'
    )


#: The longest exception class name a ``connection_error`` alert shows (BACKLOG #8194 item 1).
_SHOWN_ERROR_CLASS_MAX = 64


def shown_error_class(error_class: str | None) -> str:
    """The exception class a ``connection_error`` alert shows in the log and off the box, or the
    fixed token ``unnamed error`` for any other value (BACKLOG #3210, #5021).

    Only ASCII letters, at most :data:`_SHOWN_ERROR_CLASS_MAX` of them, pass (BACKLOG #8194 item
    1). A dynamically built class can be any identifier, such as ``Err_MRN12345``, and the class now
    leaves the box through every ``[alerts]`` transport. Letters alone still pass a name such as
    ``DeliveryError`` or ``gaierror``; a real class name with a digit or an underscore, such as
    ``S3Error``, shows as the fixed token too, the safe direction. The bound is on the name's
    shape, not where it came from: a dynamically built name of letters alone still passes."""
    if (
        type(error_class) is str
        and len(error_class) <= _SHOWN_ERROR_CLASS_MAX
        and error_class.isascii()
        and error_class.isalpha()
    ):
        return error_class
    return "unnamed error"


#: The subject a ``store_restored`` alert is raised under (BACKLOG #2614). No connection can be
#: named this: the name grammar has no colon.
STORE_RESTORED_SUBJECT = "store:restored"


def utc_or_unknown(ts: float | None) -> str:
    """``ts`` as ISO 8601 UTC to the second, or ``unknown`` for ``None`` or a value the platform
    cannot render (an archive's time is not always authenticated, BACKLOG #2614)."""
    if ts is None:
        return "unknown"
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    except (OverflowError, OSError, ValueError):
        return "unknown"


#: The oldest archive age, in days, :func:`store_restored_detail` writes as a number. A manifest's
#: time parses as a calendar date, so its age is at most about 739,000 days, but the time the
#: start reads is the store's restore marker, where a value written outside ``restore`` can be any
#: finite float and print hundreds of digits. Capped, the count and the pointer still fit the
#: reason column's cut (BACKLOG #5094).
_STORE_RESTORED_MAX_AGE_DAYS = 99_999
#: How far after the restore an archive's time may fall and still read as an age: the hour of
#: clock skew ``restore``'s age refusal allows (``dr_backup._ARCHIVE_CLOCK_SKEW_SECONDS``, which
#: this module cannot import: dr_backup imports it).
_STORE_RESTORED_CLOCK_SKEW = 3600.0


def store_restored_detail(
    *,
    archive_created_at: float | None,
    last_audit_at: float | None,
    restored_at: float,
    revoked: int,
) -> str:
    """The description of a ``store_restored`` alert both sinks show (BACKLOG #2614). Fixed
    words, an age in days, a count,
    :data:`~messagefoundry.restore_notice.RESTORE_NOTICE_POINTER` (BACKLOG #5094) and a time in
    UTC: nothing read from a row's content.

    The alert instance's reason column keeps only about the first 200 characters, and the store's
    redaction turns the time in it into ``[redacted]``. So the age and the count lead and the
    pointer follows, all three short enough to fit that cut whole, and the time comes last, naming
    the ``store_restored`` audit row, which carries it whole. The notice itself rides the event as
    its own ``rollback_notice`` key."""
    if archive_created_at is None or archive_created_at > restored_at + _STORE_RESTORED_CLOCK_SKEW:
        # A time after the restore says the backup host's clock was wrong, as the age refusal
        # reads it, so "0.0 days old" would understate what to re-apply.
        age = "of unknown age"
    else:
        days = max(0.0, restored_at - archive_created_at) / 86400
        age = (
            f"{days:.1f} days old"
            if days <= _STORE_RESTORED_MAX_AGE_DAYS
            else f"over {_STORE_RESTORED_MAX_AGE_DAYS} days old"
        )
    return (
        f"Started on a store restored from an archive {age}; {revoked} session(s) revoked. "
        f"Re-apply what it undid: {RESTORE_NOTICE_POINTER} The archive's newest audit row "
        f"is {utc_or_unknown(last_audit_at)} (also in the store_restored audit row)."
    )


class AlertSink(Protocol):
    """Where the delivery pipeline reports operational stalls. A real notifier (email/PagerDuty/…)
    implements this later; today the default :class:`LoggingAlertSink` just logs.

    Implementations must be cheap and non-blocking — they run inline on a delivery worker, so a slow
    sink would stall the lane it's reporting on. Never raise: an alert failure must not break delivery.
    """

    def connection_stopped(self, name: str, *, detail: str) -> None:
        """A connection is down until an operator intervenes (fix + reload/restart). At least: an
        outbound delivery worker halted (``InternalErrorPolicy.STOP`` on an internal/code error, a
        credential or configuration fault), an inbound's router or transform worker halted under the
        same policy, a connection failed to build or bind at start (ADR 0031; ``detail`` starts
        ``failed to start:``), or a log-write halt stopped it (#122). For a connection, ``name`` is
        the bare connection name, whichever direction stopped. Some raises are not about a
        connection and carry a prefixed stand-in instead, which no connection name can hold (the
        name grammar has no colon): at least ``reference:<set>`` for a reference set that failed to
        sync, ``fhir_lookup:<name>`` for a lookup that failed to build, and
        ``cluster:transform-state`` for a state-convergence failure. ``detail`` says what stopped."""
        ...

    def connection_started(self, name: str) -> None:
        """An operator started an inbound connection and it is up: its listener is bound, with no
        open cause left on it or on an outbound of the same name (BACKLOG #1741).
        The **inverse** of :meth:`connection_stopped`, as :meth:`connection_restored` is of
        :meth:`connection_error`. Emits **no** notification; it exists so durable alert-state (ADR
        0044) can **auto-resolve** the open ``connection_stopped`` instance for ``name``, such as an
        inbound's bind failure. Auto-resolve-only, never a rule-targetable alert type. The default
        :class:`LoggingAlertSink` and any state-less sink treat it as a no-op. ``name`` is always a
        bare inbound name, so it never resolves a prefixed stand-in instance. Only one door raises
        it: an operator's start or restart of the inbound, including a start of an inbound that is
        already listening. Every other start never does, at least the engine's own ``start()``, a
        committed reload, a reload's rollback, the scheduler and every alert rule's
        ``restart_inbound``. A fresh process cannot see an earlier run's causes, so an open stop
        keeps its durable instance, ack and suspend across a service restart and a reload; the
        cooldown and the escalation count are per-process memory, so a service restart resets
        them whatever this event does. A rule-driven loop must keep counting, so a rule's restart
        also keeps the cooldown and the count. On that door, at least these starts never raise it: an
        outbound's own start; a start where the runner cannot see every cause (on a clustered node,
        or on an engine shard that does not own the bare name as an outbound lane, even with no
        outbound of that name in its own registry); and a start while the
        outbound namesake is under an operator-style pause, which a log-write halt's pause looks
        like. A park the engine or the calendar made of the outbound namesake does not hold it back.
        ``RegistryRunner._emit_inbound_started`` holds the checks. ``name`` is the connection label
        only (no PHI)."""
        ...

    def queue_buildup(self, name: str, *, depth: int, oldest_age_seconds: float) -> None:
        """A lane's backlog crossed a depth / oldest-in-lane-age threshold — e.g. a retry-forever
        head is blocking an outbound lane, or a slow router or transform is backing up an ingress or
        routed lane. ``name`` is the lane's connection; the stage is not passed. (Emitted by the
        buildup detector — ordering Layer 4b.)"""
        ...

    def lane_stuck(self, name: str, *, detail: str) -> None:
        """A pooled lane is retrying a **persistent T17 machinery/infra fault** at capped backoff under
        the ``retry_forever`` infra-fault policy (ADR 0070) — the head has re-faulted past the stuck
        horizon but the lane is deliberately never STOPped, so this is an **alert only, never terminal**
        (auto-resolved on the next clean head via ADR-0044 durable state when wired). Distinct from
        :meth:`connection_stopped` (the ``stop``-policy terminal) so an operator can route a "still
        retrying, look at the dependency" signal apart from a halted lane. ``name`` is the stage-lane
        label; ``detail`` is a PHI-free reason (stage + streak). Emitted by the ``StageDispatcher``.
        Under ``retry_forever`` it also fires for a serializer HOLDING its lane while the re-pend of
        its claimed rows keeps failing (BACKLOG #1611), which the ADR 0070 streak cannot reach.

        It also fires, under either policy, for a **per-lane worker** (at least every worker under
        ``claim_mode = per_lane``, and a pooled outbound lane's own delivery worker) whose faults
        and failed re-pends reach ``infra_fault_stop_after`` with no progress between them, over at
        least the pooled backoff's horizon for that count (BACKLOG #6785): such a worker has no STOP
        path for the fault, so this page is its signal. A row that keeps faulting while other rows
        on the same pass resolve (an UNORDERED lane) does not page, in per-lane or pooled mode. Once per streak; ``name`` is
        then the worker's lane, an inbound or an outbound name."""
        ...

    def message_stall(self, name: str, *, oldest_age_seconds: float) -> None:
        """An outbound connection's **oldest undelivered message** aged past the configured
        ``StallThreshold`` (Corepoint "Max Message Stall", #50). Fired off the same oldest-pending age
        (``delivered_age``) as :meth:`queue_buildup`, but on a dedicated age-only threshold so an
        operator can page on "a message stuck > N seconds" independently of backlog *depth*. Off by
        default (deny-by-default — only fires when a threshold is configured). No PHI — the connection
        name + age only."""
        ...

    def saturation_rising(
        self, name: str, *, stage: str, depth: int, depth_start: int, growth_per_second: float
    ) -> None:
        """A lane is **becoming** overloaded (#93, ADR 0014 amendment): its pending backlog has been
        **rising sustained** across the sampling window — the DERIVATIVE signal, distinct from the
        absolute-snapshot ceilings of :meth:`queue_buildup` / :meth:`message_stall`. Sustained rising
        depth is, by conservation of the queue, ingest > drain held over the window, so a
        bursty-but-DRAINING lane (a spike that then falls back) never fires this while a genuinely
        saturating one does. ``name`` is the lane (connection) label; ``stage`` is the pipeline stage
        (``ingress``/``routed``/``outbound``) the backlog is growing in; ``depth`` is the current
        pending depth, ``depth_start`` the window's starting depth, ``growth_per_second`` the net rise
        rate. Off by default (deny-by-default — only fires when a threshold is configured). No PHI —
        the connection name + queue-shape derivative only. Emitted by the ``RegistryRunner``."""
        ...

    def log_write_failed(
        self, name: str, *, stage: str, reason: str, stopped: int | None = None
    ) -> None:
        """An **application-log sink** failed a write (BACKLOG #122, ADR 0162). ``name`` labels the sink
        (``"stdout"`` / ``"file"``); ``stage`` is ``"rolled"`` (stage 1 — the broken file was renamed
        aside and a fresh one opened, nothing stopped) or ``"unwritable"`` (stage 2 — the replacement
        failed too); ``reason`` is a ``safe_exc``-scrubbed cause; ``stopped`` is how many connections
        the fail-closed stop halted (None when nothing was stopped).

        **This alert is the operator's channel of last resort, and that is the point:** the sink it
        reports on is the one that just broke, so a log line about it may never land. The notifier's
        email/webhook transports do not go through the application log, so the page survives the failure
        the page is about. Carries the sink label, stage, reason and a count — never message content (no
        PHI), and never the record whose write failed. Dedicated rather than reusing
        :meth:`connection_stopped` so an operator can route "the engine went deaf" apart from one
        stalled lane; the stage-2 stop ALSO emits :meth:`connection_stopped` per halted connection, so
        the existing per-connection stop machinery still sees the stop and names its cause."""
        ...

    def log_forward_failed(self, name: str, *, reason: str, count: int = 0) -> None:
        """The **off-box log forwarder** is absent, losing records or not sending (BACKLOG #2612).
        ``name`` is ``forwarder:<kind>``, with ``@node:<node_id>`` or ``@shard:<id>`` appended where
        several engine processes share the store, so each kind on each process is its own alert.
        ``reason`` is fixed words naming the cause, and every kind sends a ``count``.
        The kinds, and when each fires: ``pipeline/log_forward_watch.py``, which emits this.

        Counts, fixed words and this process's own label only: never a record, the collector's
        host name or an exception text."""
        ...

    def connection_error(
        self,
        name: str,
        *,
        kind: str,
        detail: str | None = None,
        error_class: str | None = None,
    ) -> None:
        """An outbound connection's delivery lane went **down** — the first transport failure
        (``DeliveryError``) after the lane was healthy, edge-triggered and throttled per lane and kind
        so a retry storm fires at most one alert per lane per kind per cooldown (#46, Corepoint "connection lost"). ``kind`` is the connection-
        event kind (``connection_lost``, or ``config_fault`` under ADR 0095 Amendment B.2);
        ``detail`` is a ``safe_exc`` reason, and it can echo transport text, so an implementation must not assume it is free of message content, and must
        not send it off the box (BACKLOG #5021).
        ``error_class`` is the failing exception's class name (BACKLOG #3210). A partner *rejection*
        (``NegativeAckError``) is NOT a connection error and does not fire this, except as ADR 0095
        Amendment B.2 says."""
        ...

    def storage_threshold(self, path: str, *, size_bytes: int, limit_bytes: int) -> None:
        """The message store grew past the configured ``[retention] max_db_mb`` advisory threshold.
        Emitted by the :class:`~messagefoundry.pipeline.retention.RetentionRunner` once per pass while
        over the limit; ``path`` identifies the DB, never any message content (no PHI)."""
        ...

    def intake_paused(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        """The engine PAUSED intake on one of its two bounds (BACKLOG #290, ASVS 15.2.2). The
        ingest-side signal: :meth:`queue_buildup` keys on one lane, while this one says every source
        that honours the pause has stopped reading.

        ``reason`` is ``staged_depth`` (the staged backlog, ingress plus routed rows in the one
        store, went over ``[inbound].max_staged_depth``; ``value`` and ``limit`` are message counts,
        and ``value`` is capped at one past ``limit`` because the read only asks "over or not") or
        ``disk_floor`` (free space on the SQLite store's volume fell below
        ``[retention].min_free_disk_mb``; ``value`` and ``limit`` are MiB). ``store_kind`` is the
        store backend (``sqlite``, ``sqlserver`` or ``postgres``). ``name`` is
        ``intake:<reason>@<process>`` (``node:<id>`` or ``shard:<id>``), or ``intake:<reason>`` on
        a lone engine, so each bound on each process is its own instance: a drained backlog cannot
        resolve a low-disk pause, and one node's clear cannot resolve another node's pause (BACKLOG
        #2272). An unpinned cluster node's id changes on every restart, so that node clears its own
        instances when it stops, and a subject no process raises again for
        :data:`~messagefoundry.pipeline.intake_bound.STALE_SECONDS` is resolved by the sweep of
        another engine process with an alert sink on the same store, where one runs (BACKLOG
        #3269). It is not
        a connection-scoped event, so no rule's ``control_action`` fires on it (BACKLOG #1898).
        Its colon also keeps ``name`` outside the connection-name grammar, which guards only the
        default target, never a rule's ``control_target``. Carries counts and sizes only: no
        message content, no PHI. Raised when a pause
        starts and again about every five minutes while it holds, as :meth:`queue_buildup` is, so a
        notifier's re-alert, escalation and suspend logic see a condition that persists. Emitted by
        :class:`~messagefoundry.pipeline.intake_bound.IntakeBoundMonitor`;
        :meth:`intake_resumed` is its auto-resolving inverse."""
        ...

    def intake_resumed(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        """The INVERSE of :meth:`intake_paused`: the bound named by ``reason`` cleared its resume
        line. Emits **no** notification (a recovery needs no page); it exists so durable alert-state
        (ADR 0044) **auto-resolves** the open ``intake_paused`` instance for the same ``name``. Also
        raised once per start for a bound measured clear of its resume line, or one that is OFF
        (then ``value`` and ``limit`` are 0), so a pause left open by an engine that stopped
        while paused is cleared by the next clean start, as :meth:`store_privilege_clean` does. Same
        fields as :meth:`intake_paused`. No PHI."""
        ...

    def cert_expiry(self, name: str, *, path: str, not_after: str, days_remaining: int) -> None:
        """A watched certificate is expired or within the configured warn window: a served or
        presented TLS certificate, or a certificate setting such as the OIDC client certificate. ``name`` labels
        which cert (``"api"``, a connection name, or a setting's dotted name such as
        ``"auth.oidc_client_certificate"``); ``path`` is the PEM file; ``not_after`` is the
        ISO expiry; ``days_remaining`` is negative once expired. No key material is read or logged.
        Emitted by the :class:`~messagefoundry.pipeline.cert_expiry.CertExpiryRunner`."""
        ...

    def cert_monitor_stalled(self, name: str, *, seconds: float) -> None:
        """A cert-expiry scan pass has run for ``seconds``, most likely on a certificate or CRL
        read that is blocked, so the rows after it, and every later pass, raise no ``cert_expiry``
        or ``crl_expiry`` alert until it returns (vault BACKLOG #5885). ``name`` is
        :data:`~messagefoundry.pipeline.cert_expiry.CERT_MONITOR_SUBJECT`, with the engine
        process's ``@node:<id>`` or ``@shard:<id>`` suffix where the runner is given one; the
        colon keeps it outside the connection-name grammar, so no rule's ``control_action`` fires
        on it. Raised on the event loop by the
        :class:`~messagefoundry.pipeline.cert_expiry.CertExpiryRunner` once the pass runs past
        its stall threshold, and again each threshold while it still runs. It carries no file
        path. Its ``detail`` is :func:`cert_monitor_stalled_detail`.
        Nothing resolves it automatically; an operator resolves the instance."""
        ...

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
        """A configured CRL is expired or within the warn window (BACKLOG #1005). ``name`` labels
        the inbound connection, or the setting that names the CRL, such as ``"tls.crl_file"`` for
        the CRLs on outbound hops (BACKLOG #299); ``path`` is the PEM; ``not_after`` is the ISO
        ``nextUpdate``; ``days_remaining`` is negative once expired.

        **Whose date it is (vault BACKLOG #2319).** ``held_copy`` is True when ``not_after`` is not
        the file's: it is the ``nextUpdate`` of an older copy that a running TLS hop still holds,
        which lapses before the file does. Replacing the file again does not move that date; the
        reload has to apply the file to the hop, or a restart has to rebuild it. ``detail`` says what
        to do, in the words the scan logs, then which settings hold the older copy; it is set
        whenever a hop holds a copy that differs from the file, even one that is not the date. ``shared_with``
        names the other monitored settings or connections whose rows name the same file. A held
        copy is matched by its file, not its hop, so it is reported under every row naming that
        file, and ``detail`` says which hop holds it. All three carry config metadata only: no key
        material and no message content.

        **SEPARATE FROM :meth:`cert_expiry` BECAUSE THE REMEDY AND THE BLAST RADIUS DIFFER.** An
        expiring server certificate degrades one identity and is fixed by reissuing it. An expired
        CRL makes OpenSSL fail EVERY handshake it verifies -- not merely those of revoked
        certificates. A listener then refuses every client, and an outbound hop cannot connect to
        its peer. So an unrefreshed CRL is a total interface outage, and the fix is a PKI refresh
        rather than a reissue. Emitting both down one method would give an operator one string for
        two causes with opposite remedies."""
        ...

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
        """The CRL reload refused to apply a replaced CRL file, so running TLS contexts keep the
        copy they hold (vault BACKLOG #2904). A revocation added to the new file is not enforced
        on those hops until the file is applied. :meth:`crl_expiry` cannot say this: it speaks
        only once the held copy nears its ``nextUpdate``.

        ``name`` is ``crl_reload:<path>``, with ``@node:<id>`` or ``@shard:<id>`` appended where
        several engine processes share the store, because each process holds its own contexts.
        ``<path>`` is the CRL file's absolute path, case-folded on Windows, and shortened to a
        checksum plus its tail when long. ``path`` is the file's absolute path, case kept, as the
        reload reads it; a relative path in a setting appears here in its absolute form.
        ``remedy_class`` is
        a short token for what the operator does next (``restart``, ``fix_file``, ``wait`` and so
        on; ``pipeline/crl_reload.py`` holds the set). ``stale_contexts`` counts the contexts
        still on the old copy at the last pass that reported the refusal, so a reminder carries
        the latest count, not the one first raised. ``remedy`` is the engine's own fixed
        sentence for that class. ``start_refuses`` is True when the remedy can send the operator
        to a restart, as one that names a restart or says a start can load the file does, and a
        start would refuse the file too, at least until one of its CRLs takes effect.

        **No CRL contents.** The refusal's reason quotes CRL issuer names and dates, so it stays
        in the engine log and is never passed here. Not a connection-scoped event: one CRL file
        can serve many hops, and the colon keeps ``name`` outside the connection-name grammar.

        Raised at once for each file version, as the reload's ERROR line is logged, and again
        as a reminder while that refusal stands (vault BACKLOG #3543). Emitted on the event loop by
        :class:`~messagefoundry.pipeline.crl_reload.CrlReloadRunner`;
        :meth:`crl_reload_applied` is its auto-resolving inverse."""
        ...

    def crl_reload_applied(self, name: str, *, path: str) -> None:
        """The INVERSE of :meth:`crl_reload_refused`: the refusal for the CRL file at ``path`` no
        longer stands on this process. The file was applied to every context that held an older
        copy, or it was put back to the bytes they hold, or no context holds it any more. Also
        raised when the runner stops, because a restart rebuilds every context from the file.

        Emits **no** notification (a recovery needs no page); it exists so durable alert-state
        (ADR 0044) **auto-resolves** the open ``crl_reload_refused`` instance for the same
        ``name``. Raised for an alert this runner raised once the refusal is gone from the record:
        a pass that could not read the file, or that failed, clears nothing. Also raised once
        per held file outside a CA bundle, at the first pass that judges it with no refusal
        standing, whether or not any alert is open: such a call can resolve nothing, at start or
        later. It clears an alert an earlier run under the same identity left open, by dying
        without stopping or because its clear at stop failed (vault BACKLOG #3543). An alert for
        a file no hop holds now, or one raised under another identity, such as an unpinned
        cluster node's, stays open for an operator."""
        ...

    def secret_rotation_due(
        self,
        name: str,
        *,
        class_id: str,
        last_rotated: str,
        days_overdue: int,
        enforced: bool = False,
    ) -> None:
        """A tracked long-lived secret is overdue (or within the warn window) for rotation (#195b, ADR
        0019 §5; widened to keyed-MAC-fingerprinted classes in ASVS 13.3.4 / BACKLOG #282). ``name`` labels
        the secret (e.g. ``"store data-encryption key"``); ``class_id`` is the secret's config/env
        **identifier** (e.g. ``"MEFOR_STORE_ENCRYPTION_KEY"``); ``last_rotated`` is the ISO date it was
        last rotated (operator-configured, or the engine's auto-detected tracked/rotation stamp);
        ``days_overdue`` is positive once past the max age, negative while still within the warn window.
        ``enforced`` is the ASVS-13.3.4 ENFORCE escalation: ``True`` when the DEK is past ``max_age +
        grace`` under ``[security].enforcement=ENFORCE`` at restart, so an operator can triage it at a
        higher severity than a routine reminder. **No key material** is ever read or logged — only the
        identifier + rotation dates + a one-way keyed-MAC fingerprint (no value, no PHI). Emitted by the
        :class:`~messagefoundry.pipeline.secret_rotation.SecretRotationRunner`. Dedicated (not reusing
        :meth:`cert_expiry`) so an operator can route a rotation reminder apart from a cert-expiry alert."""
        ...

    def initial_credential_expiring(
        self, name: str, *, expires_at: str, hours_remaining: int
    ) -> None:
        """An **admin-issued temporary password** (a create-user or reset credential, still
        ``must_change_password``) is UNCLAIMED and near the instant the login gate stops accepting it
        (ASVS 6.4.5, BACKLOG #1141). ``name`` is ``user:<holder's username>``, so the throttle and
        the alert instance key per account; ``expires_at`` is the ISO instant; ``hours_remaining`` is
        the whole hours left (``0`` in the final hour).

        The prefix does not hide the event from rules. ``AlertRule.connection`` defaults to ``"*"``,
        so a catch-all rule matches it. Where a catch-all rule is the first match, its ``mute`` or
        ``transports=[]`` silences this reminder. No ``control_action`` fires on it, since it is not
        a connection-scoped event (BACKLOG #1898). Rules apply only where
        ``[alerts]`` has a transport; without one, :class:`LoggingAlertSink` logs every event.

        This is the OPERATOR's copy. The holder and the issuing administrator each get their own
        security notice at their notification address (BACKLOG #2007), where one can be found; this
        alert reaches the operator whether or not they do. If the credential lapses unclaimed, reset
        it again. The alert does not resolve itself when the holder claims it, so check the account
        before a reset. Carries **only** the
        username, the deadline and the hours: never the password, and no message content (no PHI).
        Emitted once per credential per process by the API-lifespan reminder task."""
        ...

    def approval_stale_requester(self, approval_id: str, *, operation: str, reason: str) -> None:
        """A second approver tried to release a held dual-control request, and the release was
        REFUSED because the requester no longer holds the authority it needs (ASVS 8.3.2). ``reason``
        is a closed-set slug: ``requester_missing``, ``requester_disabled``,
        ``requester_lacks_permission``, ``requester_out_of_scope`` or ``requester_unverifiable``.
        Keyed on ``approval_id`` so each refused request pages on its own. Carries the id, the
        operation key and the slug only: no username, no params, no message content (no PHI). The
        ``approval.stale_requester`` audit row is the durable record; this is the page. Emitted by
        :class:`~messagefoundry.api.approvals.ApprovalGate`."""
        ...

    def approval_too_early(self, name: str, *, operation: str) -> None:
        """A second approver tried to release a held dual-control request younger than
        ``[approvals].min_dwell_seconds``, and the release was REFUSED (ASVS 2.4.2, BACKLOG #287). A
        release that fast is quicker than the published human-timing floor, so it is worth a look:
        it may be a script. Not raised when the request reads as younger than zero, since that is a
        clock behind the requester's and not a fast approver.

        ``name`` is ``approval:<approval id>``, the key :meth:`approval_approver_provenance` uses. It
        is not a connection-scoped event, so no rule's ``control_action`` fires on it (BACKLOG
        #1898). Its colon also keeps ``name`` outside the connection-name grammar, which guards
        only the default target, never a rule's ``control_target``.
        The prefix does not hide the event from rules: a catch-all rule still matches it for
        severity, routing and mute. Repeated early tries on one request fold into one instance.
        Nothing resolves the instance when the request is later decided, so an operator resolves
        it. Carries the key, the
        operation key and a fixed reason string: no username, no params, no PHI. The
        ``approval.too_early`` audit row is the durable record. Emitted by
        :class:`~messagefoundry.api.approvals.ApprovalGate`."""
        ...

    def approval_approver_provenance(
        self, name: str, *, operation: str, changed: tuple[str, ...]
    ) -> None:
        """A held dual-control request was RELEASED by an approver whose account changed after the
        request was made (BACKLOG #315; why, on ``ApprovalGate._approver_changes``), or an
        interrupted release was RESOLVED by such an account (BACKLOG #2125). The act went ahead:
        this flags it and refuses nothing. ``name`` is ``approval:<approval id>`` for a release and
        ``approval:<approval id>:resolve`` for a resolution, so each is its own instance. It is
        not a connection-scoped event, so no rule's ``control_action`` fires on it (BACKLOG #1898),
        and the colon keeps ``name`` outside the connection-name grammar, which guards only the
        default target, never a rule's ``control_target``.
        ``changed`` holds one or more of
        ``account_created``, ``password_changed`` and ``totp_enrolled``. Carries the key, the
        operation key and the slugs only: no username, no params, no PHI. The
        ``approval.approver_provenance`` audit row is the durable record. Emitted by
        :class:`~messagefoundry.api.approvals.ApprovalGate`."""
        ...

    def audit_write_failed(self, name: str, *, action: str) -> None:
        """An audit row could not be written (vault BACKLOG #2255). The audit log is the record an
        incident responder reads, and a store that refuses its writes was otherwise visible only in
        the engine log, which nobody pages on.

        ``name`` keys the subject the lost row was about. The approval gate uses ``approval:<approval
        id>``, the key :meth:`approval_too_early` uses, ``approval:<approval id>:resolve`` for a
        resolution's lost provenance row (vault BACKLOG #3438), and ``approval:listing`` for a lost
        ``approval.standing_shown`` row, which belongs to a listing rather than to one request
        (vault BACKLOG #3747), and ``approval:<approval id>:seal-check`` for a lost
        ``approval.seal_check_unavailable`` row (vault BACKLOG #8202). ``POST /config/reload`` uses
        ``config_reload:inline`` when it loses the ``config_reload_attempted`` row it writes before
        an ungated reload, and then refuses the reload with 503 (vault BACKLOG #2254). The IdP
        step-up return's audit budget uses ``step_up_return:audit_budget:<action>`` when its
        all-callers backstop stops a row, at most once a window per action (BACKLOG #3965); that
        row was shed by the budget, not refused by the store. The directory reconciler uses
        ``directory-reconciler:<action>`` for a row a completed pass could not write, once per
        action per pass (BACKLOG #3018 step 2), and a directory sign-in
        ``directory-sign-in:<action>`` for a role-sync row the store refused twice (BACKLOG
        #2221). The sign-in key also pages when the role write raised again on its retry without
        the row, whatever that error was, so the roles may have been written with no row although
        no row was refused on its own; on the reconciler that raise ends the pass, which pages
        nothing for it. ``action`` is
        the audit action of the row, lost or possibly never written, such as ``approval.approved``. The row's detail is NOT
        carried. The ERROR log line written beside this alert carries the row's detail on some paths
        and only the exception on others; docs/SECURITY.md says which. It is raised whether the gate
        then refused the request (a claim it could not write with its ``approval.release_attempted``
        row answers 503) or went ahead (the operation had already run). It is not a connection-scoped
        event, so no
        rule's ``control_action`` fires on it (BACKLOG #1898), and the colon keeps ``name`` outside
        the connection-name grammar. Repeated failures on one key fold into one instance, and
        every inline reload's into the one ``config_reload:inline`` instance, and every queue
        listing's into the one ``approval:listing`` instance, until an operator resolves it.
        Nothing resolves it automatically. Carries the key and the action name only:
        no username, no params, no PHI.

        **A failed write is not proof the row is missing.** A COMMIT can land with its reply lost,
        so the reason says the row was not written OR its write's outcome is unknown (vault BACKLOG
        #3193 item 4); a row the step-up return budget sheds is never written. Where the gate reads
        back that its own write committed, it raises :meth:`audit_offbox_copy_missing` instead. A
        request read back with a seal that fails still raises this one, and so does an outcome
        read-back that does not show its own write committed; docs/SECURITY.md says which."""
        ...

    def audit_offbox_copy_missing(self, name: str, *, action: str) -> None:
        """An audit row whose write the approval gate read back as committed has no off-box copy
        (vault BACKLOG #3193 N1). The store tees a row off-box only after a COMMIT it saw succeed,
        so when the write reported an error and its COMMIT landed anyway, the forwarded audit
        stream lacks the row and nothing else reports the gap. Distinct from
        :meth:`audit_write_failed`, whose row may be missing from the store too.

        docs/SECURITY.md, in its approvals section, says which read-backs raise it. ``name`` is
        ``approval:<approval id>`` and ``action`` the row's audit action, as for
        :meth:`audit_write_failed`. Not connection-scoped, so no rule's ``control_action`` fires on
        it, and repeated raises on one key fold into one instance until an operator resolves it.
        Carries the key and the action name only: no username, no params, no PHI."""
        ...

    def administrator_granted(self, name: str, *, via: str, granted_by: str) -> None:
        """The built-in Administrator role was granted through the console API (BACKLOG #315). Every
        approver is an Administrator, so this is how a second approver gets minted. ``via`` is
        ``account_created`` or ``roles_changed`` with ``name`` = ``user:<username>``, or
        ``ad_group_map`` with ``name`` = ``ad-group:<group>`` when a group newly maps to the role.
        A directory sign-in whose role sync newly grants the role (vault BACKLOG #2610) raises it
        with ``name`` = ``user:<username>`` and ``via`` = ``directory_sign_in_negotiate``,
        ``directory_sign_in_sso`` or ``directory_sign_in_oidc``, naming the route; when that
        role sync holds an error until after its revoke and notice, or the revoke raises, the
        route has no outcome, and the service raises it with ``via`` = ``directory_sign_in``
        instead (BACKLOG #2221). A directory
        reconcile pass whose role re-diff newly grants it (vault BACKLOG #3141) raises it with
        ``name`` = ``user:<username>`` and ``via`` = ``directory_reconcile``. The offline
        ``provision-admin`` command raises it on every Administrator it grants (vault BACKLOG #3849
        B5) with ``name`` = ``user:<username>``, ``via`` = ``provision_admin`` and ``granted_by`` =
        ``cli:<OS user>``, through the ``[alerts]`` notifier it builds as ``serve`` does.
        Both keys are outside the connection-name grammar for the same reason as
        :meth:`approval_approver_provenance`. ``granted_by`` is the acting administrator's username,
        or ``<directory>`` on a directory sign-in or reconcile pass, where no administrator acted.
        No PHI. Emitted by the API's user-administration and directory sign-in routes, and for the
        reconciler through the callable :func:`administrator_granted_alert` builds, which the API
        lifespan hands to the auth service, so ``auth/`` never imports a sink."""
        ...

    def no_enabled_administrator(self, name: str, *, via: str) -> None:
        """A directory-driven role change took the built-in Administrator role from its last
        enabled holder, so no enabled Administrator remains (vault BACKLOG #3229). The same event
        as the ``auth.no_enabled_administrator`` audit row. ``name`` is ``user:<username>``, the
        demoted account; ``via`` is ``ad-sync`` (a directory sign-in's role sync) or
        ``ad-reconcile`` (the session reconciler).

        The change was applied, not refused: by owner ruling 2026-10-13 (#3229) the directory
        stays authoritative. This alert is how the operators learn the instance has no enabled
        Administrator; ``provision-admin`` at the host runs again once none exists (vault BACKLOG
        #2711 is the open recovery row). Nothing resolves it automatically. No PHI. Raised through
        the callable :func:`no_enabled_administrator_alert` builds, which the API lifespan hands to
        the auth service, so ``auth/`` never imports a sink."""
        ...

    def ad_reconcile_aborted(self, name: str, *, reason: str, probed: int, detail: str) -> None:
        """A directory reconciliation pass revoked nothing for some or all signed-in accounts and
        needs an operator (ADR 0079 mechanism 2). Either the mass-revoke circuit breaker tripped
        (``reason`` ``mass_revoke_breaker``), so the pass applied NOTHING, the same event as the
        ``auth.ad_reconcile_aborted`` audit row; or the directory answered one or more probes with a
        referral (``directory_referral``, BACKLOG #2538, the ``auth.ad_reconcile_referred`` row),
        which leaves the referred accounts unjudged and may sit beside revocations the pass applied;
        or one or more probes raised a fault the engine could not read (``probe_fault``, BACKLOG
        #3100, the ``auth.ad_reconcile_faulted`` row), which leaves those accounts unjudged the same
        way; or the directory refused one or more probes with a result code that points at the
        configuration, such as a deleted or moved search base (``directory_misconfigured``, BACKLOG
        #3010, the ``auth.ad_reconcile_misconfigured`` row), which leaves those accounts unjudged the
        same way; or one account's group search was refused for the engine's own bound
        (``group_search_deadline`` or ``group_search_cap``, vault BACKLOG #3696), raised once as
        the account enters that state, which leaves it unjudged too; or the directory has stayed
        unreachable for ``[auth].ad_reconcile_outage_passes`` passes running
        (``directory_unavailable``, BACKLOG #3709, the ``auth.ad_reconcile_skipped`` row whose
        ``passes`` the page names), raised once per run; or that setting's count of one account's
        last ``2K - 1`` probes, K being the setting, have failed to reach the directory, an outage
        pass's probes included
        (``account_unreachable``, BACKLOG #3100, the ``auth.ad_reconcile_unreached`` row), raised
        once as the account enters that state. The type's name predates every case but the first.
        Read ``reason`` before naming the cause.

        ``name`` labels the source: ``"directory-reconciler"`` for the breaker,
        ``"directory-reconciler-referral"`` for a referral, ``"directory-reconciler-probe-fault"``
        for a probe fault, ``"directory-reconciler-misconfigured"`` for a configuration refusal,
        ``"directory-reconciler-service-bind"`` for a refused service-account bind, raised beside
        whatever else that refusal raises,
        ``"directory-reconciler-paging:<username>"`` for a paging refusal,
        ``"directory-reconciler-outage"`` for a lasting outage, and
        ``"directory-reconciler-unreached:<username>"`` for an unreached account, or
        ``"directory-reconciler-unreached-rollup:<key>"`` for a rollup of those entering on one
        pass, keyed by those accounts (``AuthService._record_unreached_accounts`` decides when,
        and the API's ``_UNREACHED_ROLLUP_SOURCE`` says why), so each
        is its own instance and throttle. ``reason`` is one of those eight closed-set slugs.
        ``probed`` is, for
        the breaker, how many principals the pass judged, its denominator, and a paging refusal
        carries that same count of candidates the pass took up, asked or not, which counts any
        id-less row: a paging refusal concerns one account, and its count is still the pass's. For
        a referral, a configuration refusal, a refused service-account bind, a probe fault, a
        lasting outage and an unreached account it is how many
        probes the pass sent to the directory, which leaves out an id-less row (BACKLOG #3170).
        ``detail`` is the operator-facing explanation the auth service latches, or for a paging
        refusal, a refused service-account bind or a lasting outage a fixed sentence. No PHI.
        Emitted by the API-lifespan reconciler task, never from ``auth/``. A single
        whole-directory outage pass is NOT this event for its outage: it is audited as
        ``auth.ad_reconcile_skipped`` and raises no outage page, because the accounts are fine.
        A pass where every probe fails and none is referred, refused or faults is such an outage.
        Such a pass still raises this event under ``"directory-reconciler-service-bind"`` when a
        probe met a refused service-account bind (BACKLOG #8161), with reason
        ``directory_misconfigured`` though the pass reads as an outage, and no audit row of its
        own."""
        ...

    def ad_reconcile_held(self, name: str, *, reason: str, undetermined: int, detail: str) -> None:
        """A directory reconciliation pass held the sessions of accounts whose ``userAccountControl``
        it could not read, and revoked none of them (ADR 0195). The same event as the
        ``auth.ad_reconcile_held`` audit row, raised on every pass while the hold is engaged,
        including a pass the mass-revoke breaker also aborts. ``name`` labels the source
        (``"directory-reconciler"``), so this type throttles apart from ``ad_reconcile_aborted``;
        ``reason`` is the closed-set slug ``user_account_control_undetermined``; ``undetermined`` is
        how many signed-in accounts read undetermined; ``detail`` is the operator-facing explanation
        the auth service latches. No PHI. Emitted by the API-lifespan reconciler task, never from
        ``auth/``. :meth:`ad_reconcile_hold_released` is its auto-resolving inverse."""
        ...

    def ad_reconcile_breaker_cleared(self, name: str) -> None:
        """The INVERSE of :meth:`ad_reconcile_aborted` (BACKLOG #2136): a pass that is evidence the
        mass-revoke breaker is not tripped, or, under the referral's source label, that no referral
        stands (BACKLOG #2538), as the auth service judges it
        (``AuthService._mark_reconcile_clears`` states the test). Emits **no** notification; when
        alert-state is wired (ADR 0044) it auto-resolves the open ``ad_reconcile_aborted`` instance
        for the same ``name``: ``"directory-reconciler"`` for the breaker's instance, and
        ``"directory-reconciler-referral"`` for the referral's, and ``"directory-reconciler-outage"``
        for a lasting outage's, on a pass that reached the directory after a run that paged
        (``AuthService._note_directory_outage``, BACKLOG #3709), and
        ``"directory-reconciler-service-bind"`` for a refused service bind's, on the test
        ``AuthService._note_service_bind`` states. Raised on every such pass, except where
        ``api/app.py::_is_sole_reconciler`` says another reconciler may run, at least on a
        ``[cluster]`` node or in an engine that runs more than one engine shard
        (``api/app.py::_without_clears`` says why), and while the open instance is one an earlier
        run left open (``api/app.py::_without_inherited_clears``). The sole-reconciler gate does
        not see every engine on the store; ``AuthService._mark_reconcile_clears`` names at least
        the cases that can still resolve falsely. No PHI. Emitted by the API-lifespan reconciler task, never from
        ``auth/``."""
        ...

    def ad_reconcile_hold_released(self, name: str) -> None:
        """The INVERSE of :meth:`ad_reconcile_held` (BACKLOG #2136): a pass that is evidence no
        undetermined-wave hold stands, as the auth service judges it
        (``AuthService._mark_reconcile_clears`` states the test, which is not the breaker's).
        Emits **no** notification; when alert-state is wired
        (ADR 0044) it auto-resolves the open ``ad_reconcile_held`` instance for the same ``name``
        (``"directory-reconciler"``). Raised as :meth:`ad_reconcile_breaker_cleared` is. No PHI.
        Emitted by the API-lifespan reconciler task, never from ``auth/``."""
        ...

    def ad_session_revoked(self, name: str, *, reason: str) -> None:
        """A directory reconciliation pass revoked a directory principal's live sessions, because the
        account left the directory, its mapped roles changed, or the directory would withdraw or
        narrow its channel scope (ADR 0079 mechanism 2, ADR 0198). The same event as the
        ``auth.ad_session_revoked`` audit row. ``name`` is the account's username, so each revoked
        principal pages on its own; ``reason`` is ``directory_absent``, ``directory_disabled``,
        ``directory_undetermined``, ``directory_object_id_missing`` (BACKLOG #2434),
        ``roles_changed`` or ``scope_changed``.
        No PHI. Emitted by the API-lifespan reconciler task, never from ``auth/``."""
        ...

    def gcm_invocations(self, name: str, *, key_id: str, invocations: int, ceiling: int) -> None:
        """The active store data-encryption key has crossed the AES-GCM soft invocation threshold
        (2**31 of the 2**32 birthday ceiling) on its PERSISTED, fleet-wide cumulative count (ASVS
        11.3.4). ``name`` labels the key's role (``"store data-encryption key"``); ``key_id`` is the
        one-way SHA-256 fingerprint already embedded in every ciphertext marker — **never key material**;
        ``invocations`` is the cumulative count and ``ceiling`` the fail-closed limit. Carries no PHI and
        no key bytes. Emitted by the
        :class:`~messagefoundry.pipeline.gcm_invocations.GcmInvocationRunner`. Dedicated (not reusing
        :meth:`secret_rotation_due`) because this is a MEASURED exhaustion signal with a hard stop behind
        it, not a calendar reminder — crossing the ceiling refuses further encrypts, so it warrants its
        own routing/severity."""
        ...

    def integrity_drift(self, name: str, *, reason: str, drift_count: int) -> None:
        """Startup self-attestation found loaded engine module(s) that do not match the installed
        wheel ``RECORD`` baseline — a runtime in-place tamper tripwire (ADR 0041 D3, #54). ``name``
        labels the source; startup attestation uses at least ``"engine-integrity"``, and
        :mod:`messagefoundry.integrity` defines its other subjects, including the web console's
        (BACKLOG #1802). ``reason`` is a PHI-free summary string;
        ``drift_count`` is how many module files drifted. Carries no file content (no PHI, nothing
        sensitive). Emitted by :func:`~messagefoundry.integrity.run_startup_attestation`. Dedicated
        rather than reusing :meth:`connection_stopped` so an operator can route/triage a tamper signal
        independently of a stalled delivery lane."""
        ...

    def update_available(self, name: str, *, current_version: str, pinned_version: str) -> None:
        """A newer MessageFoundry version is pinned/installed than is running (#30, ADR 0026). ``name``
        labels the package (``"messagefoundry"``); ``current_version`` is the running
        :data:`messagefoundry.__version__`; ``pinned_version`` is what the install pins. Carries **only**
        version strings — no PHI, no dependency list, no host data. Emitted by
        :class:`~messagefoundry.pipeline.update_check.UpdateCheckRunner` (the no-network local diff)."""
        ...

    def connection_restored(self, name: str, *, kind: str = "connection_lost") -> None:
        """An outbound lane recovered — the **inverse** of :meth:`connection_error` of the same ``kind``.
        Emits **no** notification (a recovery needs no page); it exists so durable alert-state (ADR 0044,
        #56) can **auto-resolve** the matching open ``connection_error`` instance when wired. The default
        :class:`LoggingAlertSink` and any state-less sink treat it as a no-op. ``name`` is the connection
        label only (no PHI)."""
        ...

    def backup_failed(self, name: str, *, kind: str, detail: str | None = None) -> None:
        """A scheduled or on-demand DR backup failed (ADR 0049, #60) — the snapshot, encrypt, write, or
        restore-verify step. ``name`` labels the source (``"dr_backup"``); ``kind`` is the failing phase
        (``snapshot``/``encrypt``/``write``/``verify``/``destination``/``space``, the last when the
        run would not fit on its staging or destination volume). One kind is not a failure: ``cleanup``
        is a good run whose plaintext staging could not be cleared, and it is raised under its own
        subject, ``"dr_backup:staging"``, so it never shares a failed backup's throttle or instance
        (BACKLOG #1174). ``detail`` is a PHI-free,
        ``safe_exc``-scrubbed error **class/reason** — never a message body or key material. Dedicated
        (not reusing :meth:`storage_threshold`) so an operator can route/triage a backup failure
        independently of a store-size alert. Emitted by the
        :class:`~messagefoundry.pipeline.dr_backup.BackupRunner` (and the ``backup`` CLI), so a silent
        backup failure surfaces as an alert + the ``dr_backup`` ERROR disposition, not as a missing
        archive discovered during a disaster."""
        ...

    def store_privilege_warning(
        self, name: str, *, finding: str, excess_count: int, detail: str
    ) -> None:
        """The store privilege preflight took its WARN arm at start (BACKLOG #305, ASVS 13.2.2):
        ``finding`` is ``"over_granted"`` (the store principal holds ``excess_count`` privilege(s)
        beyond the documented grant) or ``"unobservable"`` (the probe could not read the principal,
        which is not a clean result; ``excess_count`` is then 0 and means nothing). ``name`` is the
        subject, ``store:<principal>@<database>``, or ``store`` when the probe named no principal. ``detail`` is the
        preflight's summary line: principal, database and role NAMES only, already redacted -- no
        secret, no message content. Fired before any refusal, so a refused start still pages, and on an
        over-grant the ADR 0199 opt-out accepts, which quiets nothing. Emitted by
        :func:`~messagefoundry.store.privilege.run_store_privilege_preflight`."""
        ...

    def store_privilege_clean(self, name: str) -> None:
        """The INVERSE of :meth:`store_privilege_warning`: a start whose preflight OBSERVED a clean
        store principal. No page; when alert-state is wired (ADR 0044) it auto-resolves the open
        warning for the same subject, so a fixed grant clears the dashboard, fenced as the ADR 0044
        BACKLOG #4916 amendment states, so a warning another process raised may stay open."""
        ...

    def vault_privilege_warning(
        self, name: str, *, finding: str, refusing_count: int, detail: str
    ) -> None:
        """The Vault privilege preflight found a Vault token over-granted, or could not read it, at
        start (BACKLOG #2903, ADR 0216). ``finding`` is ``"over_granted"`` or ``"unobservable"``.
        ``refusing_count`` is how many of the over-grants are in the class that refuses a start
        under ``enforce`` (``privilege_check.VAULT_REFUSING_CLASS``); it is 0 for a token
        whose over-grants are all in the warning class, and means nothing for ``"unobservable"``.
        ``name`` is the subject, ``vault:<hop>`` (``vault:store`` or ``vault:secrets``). ``detail``
        is the hop's judgment with control characters escaped: policy names, paths and capabilities
        only, never a token, an accessor or a digest of either, and no message content. Fired
        before any refusal, so a refused start still pages, and on a grant the opt-out accepts,
        which quiets nothing. Emitted by
        :func:`~messagefoundry.vault_preflight.run_vault_privilege_preflight`."""
        ...

    def vault_privilege_clean(self, name: str) -> None:
        """The INVERSE of :meth:`vault_privilege_warning`: a start whose preflight read a Vault
        token and found it clean. No page; when alert-state is wired (ADR 0044) it can auto-resolve
        the open warning for the same subject; see ``docs/SECURITY.md``'s *A warning still open
        after a clean start*."""
        ...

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
        """A start found a config whose ADR 0041 D1 fingerprint differs from the store's baseline
        (vault BACKLOG #2597): the directory's just after the load, or that of the bytes the load
        read, so either one differing raises it, and two digests that left out different files
        differ. The baseline is the newest usable
        ``config_loaded`` or ``config_reload`` audit row from any node or engine shard, since
        every one of them shares one config directory; a row whose digest its process never checked
        is passed over, so the baseline can be older than the newest row. So an edit applied first by ``POST
        /config/reload`` and then restarted does not fire it, and an edit that only a restart picked
        up does, by design: nothing else separates that deploy from an unrecorded edit.

        ``name`` is ``config:<first 12 hex of fingerprint>``, so each distinct config is its own
        instance to acknowledge, and nothing resolves it. ``fingerprint`` and
        ``previous_fingerprint`` are the two whole digests; ``node`` and ``shard`` are this
        process's; ``baseline_action``, ``baseline_actor``, ``baseline_at`` (ISO-8601 UTC) and
        ``baseline_node`` describe the row the older digest came from. Never a path, a git commit
        or message content (no PHI). It is not a connection-scoped event, so no rule's
        ``control_action`` fires on it (BACKLOG #1898). Raised once per start at most, never on a
        fresh store, a baseline without a digest, or one taken under another fingerprint scheme.

        ``comparison`` is the start's outcome: ``compared``, or a marker that a digest the start
        took left out a file it could not read (``partial_start_digest``), the baseline's did
        (``partial_baseline``), the directory changed after the start's load read it
        (``changed_during_load``), or the start has no digest of the bytes it loaded and judged
        only the directory (``no_start_digest``). ``fingerprint`` is the digest that differs: the
        directory's when it does, else that of the bytes the load read. A marker adds to the page;
        it never suppresses one (vault BACKLOG #2944, #3765)."""
        ...

    def leadership_acquired(self, node: str, *, role: str, epoch: int | None = None) -> None:
        """A node went **non-leader → leader** (BACKLOG #145) — an active-passive HA failover / the
        initial election. The page-worthy edge the failover blind spot hid: an operator sees leadership
        *move* without polling ``/cluster/status``. ``node`` is the cluster node id (also the throttle
        key); ``role`` is ``"leader"``; ``epoch`` is the held H1 leader epoch. Carries **only**
        node/role/epoch — cluster-topology facts, never message content (no PHI). Emitted by the cluster
        coordinators (``DbCoordinator`` / ``SqlServerCoordinator``); :meth:`leadership_lost` is its
        auto-resolving inverse."""
        ...

    def leadership_lost(self, node: str, *, role: str, reason: str) -> None:
        """A node **lost / self-fenced / cleanly released** leadership (BACKLOG #145) — the **inverse** of
        :meth:`leadership_acquired`. Emits **no** notification (a step-down needs no page); it exists so
        durable alert-state (ADR 0044) **auto-resolves** the matching open ``leadership_acquired`` instance
        (the open set then tracks the current leaders). ``node`` is the node id; ``role`` is ``"follower"``;
        ``reason`` is a PHI-free cause, at least ``"lease taken or expired"`` / ``"self-fenced"`` /
        ``"released"`` / ``"lease claim returned past the fence timeout"`` (BACKLOG #5711) /
        ``"heartbeat lapsed"`` (BACKLOG #5710).
        The default :class:`LoggingAlertSink` logs it; a state-less sink treats it as a no-op."""
        ...

    def dr_activated(self, node: str, *, role: str) -> None:
        """A third-tier DR standby was **promoted** (BACKLOG #145, ADR 0048) — the primary is down and this
        box is now serving the priority feeds. Page-worthy. ``node`` is the DR box's host label (also the
        throttle key); ``role`` is ``"dr_standby"``. Carries **only** node/role (no PHI). Emitted by
        :class:`~messagefoundry.pipeline.dr.DrCoordinator` on ``activate``; :meth:`dr_released` is its
        auto-resolving inverse."""
        ...

    def dr_released(self, node: str, *, role: str) -> None:
        """A DR box **failed back** to the recovered primary (BACKLOG #145, ADR 0048) — the **inverse** of
        :meth:`dr_activated`. Emits **no** notification (a fail-back needs no page); it **auto-resolves**
        the matching open ``dr_activated`` instance (ADR 0044). ``node`` is the DR box label; ``role`` is
        ``"primary"`` (leadership handed back). Also raised by ``POST /dr/release`` on a restarted
        passive box, which hands nothing back and only records that it stays passive (BACKLOG
        #5965). No PHI."""
        ...

    def dr_restarted_passive(self, node: str) -> None:
        """A DR box whose newest own activate or release record is an **activation** started
        **passive** (BACKLOG #5965, ADR 0048), so it may have been serving when it went down; a
        store restored from a snapshot taken while it was activated reads the same. It holds no
        DR role and never re-activates itself: once the operator has confirmed the primary is not
        serving, the operator runs ``POST /dr/activate``. Also raised when the start could not
        read whether the box was activated. Page-worthy, and CRITICAL unless a matching rule names
        its own severity. It closes the open ``dr_activated`` instance for ``node``, which no
        longer describes this passive box; the next ``dr_activated`` or ``dr_released`` for
        ``node`` closes this one. What a release does here is stated once, in
        docs/CONFIGURATION.md, the [dr] enabled row.
        ``node`` is the label the coordinator's ``dr_activated`` carries: the host, and on an
        engine shard the engine shard identity too. No PHI."""
        ...

    # --- vault BACKLOG #2613: the security-signal rule layer -----------------------------------

    def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
        """A detector of the audit-stream rule layer fired (vault BACKLOG #2613;
        :mod:`messagefoundry.pipeline.security_signals`). ``signal`` is the alert event type, one of
        ``SECURITY_SIGNAL_TYPES``, so each detector routes on its own. ``name`` is the subject that
        stands in for "connection": ``signin:<client address>``, ``account:<username>``,
        ``inbound:<name>``, ``logging:debug`` or ``posture:start``, the last with ``@node:<id>``
        or ``@shard:<id>`` appended where several engine processes share the store. A windowed
        detector also raises under a shared ``<prefix>:*``, such as ``signin:*``, which names no
        one subject. ``count`` is how many rows or refusals tripped it; under ``<prefix>:*`` it can
        be a floor, the counts carried from subjects pushed out of a full table. ``detail`` is a fixed sentence built from counts, a
        level name or switch names.

        Never a message body, a message id, a typed username, a peer's address for
        ``peer_refused_burst``, or an audit row's detail. None is connection-scoped, so no rule's
        ``control_action`` fires on one. Only ``posture_loosened`` resolves itself, through
        :meth:`posture_restored`; an operator resolves the others."""
        ...

    def posture_restored(self, name: str) -> None:
        """The INVERSE of the ``posture_loosened`` security signal: a start recorded an empty
        loosenings list in a ``config_loaded`` row marked neither ``superseded`` nor
        ``baseline_unchecked``, and a live posture read then named none (vault BACKLOG #2613).
        Emits **no**
        notification (a recovery needs no page); it exists so durable alert-state (ADR 0044)
        **auto-resolves** the open ``posture_loosened`` instance for the same ``name``, which is
        ``posture:start`` with this process's ``@node:<id>`` or ``@shard:<id>`` suffix where several
        engine processes share the store, so one process's clean start never clears another's. An
        unpinned cluster node's id changes on every start, so it raises this for its own alert as
        it shuts down; docs/SECURITY.md, *Audit*, says when the alert can stay open anyway. A
        start that could not read its list raises neither. No PHI."""
        ...

    # --- vault BACKLOG #2742: a script the remote-debugging guard refused ----------------------

    def remote_debug_refused(self, name: str, *, count: int, total: int) -> None:
        """The engine's remote-debugging guard refused one or more scripts that another process
        injected into this process (vault BACKLOG #2742, :mod:`messagefoundry.remotedebug`).
        Nothing in them ran. It still means a process on this host was allowed to attach to the
        engine and tried to run code inside it.

        ``name`` is ``remote_debug:refused``, with ``@node:<id>`` or ``@shard:<id>`` appended
        where several engine processes share the store, because the count is each process's own.
        ``count`` is how many scripts were refused since the sink last took this alert, and
        ``total`` how many since the process started.

        **Never a script's file name.** The injecting process chooses it, so it stays in the
        engine's log output, usually the guard's WARNING line (docs/SECURITY-LOOSENING.md names
        the exceptions). Counts and this process's own label only: no message content, no PHI.

        Raised at most once per pass of
        :class:`~messagefoundry.pipeline.remote_debug_watch.RemoteDebugRefusalWatch`, on the event
        loop, however many scripts were refused, so the injecting process does not set the rate.
        The engine runs that watch. Of the commands, only ``serve`` builds an engine, so only
        ``serve`` raises this. An application that builds its own engine may have no guard at
        all; docs/SECURITY-LOOSENING.md says what that means. It is not a connection-scoped event,
        so no rule's ``control_action`` fires on it. The colon keeps ``name`` outside the
        connection-name grammar. Nothing resolves it: a refusal is an event, not a state that can
        clear, so an operator resolves the instance. The ``remote_debug_refused`` audit row is the
        durable record."""
        ...

    # --- vault BACKLOG #2724: a sandbox worker refused for a graph mismatch -------------------

    def sandbox_worker_refused(self, name: str, *, content_only: bool) -> None:
        """A ``[sandbox].mode = "subprocess"`` worker for inbound ``name`` was refused, because the
        graph it loaded differs from the one the engine serves (vault BACKLOG #2724, owner ruling
        2026-10-16: alert, keep dead-letter). ``content_only`` is True when only the config
        modules' bytes differ: the worker ran other bytes than the engine loaded. Since vault BACKLOG
        #2596 a worker runs the snapshot the engine sends it, so an edit on disk is not a cause.

        Raised once per refusal, on the event loop, by the runner: not again for each later
        message the session refuses from its cached refusal, and not for a refusal the runner
        finds overtaken (``RegistryRunner._sandboxed_dispatch`` says when, BACKLOG #6830): that
        message runs again instead, and its rerun's refusal, if the cause stands, raises it. A
        reload makes fresh sessions, so a refusal that outlives the reload raises again, from the
        fresh session. A sink that raises here is logged, not retried. ``name`` is the inbound
        connection's name.
        Fixed words only, built by :func:`sandbox_worker_refused_detail`: no message content, no
        PHI. Not in the control-action set: a restart reloads nothing, so it cannot clear this.
        Nothing resolves it automatically; an operator resolves the instance after the reload."""
        ...

    # --- BACKLOG #2614: the first start after a restore -----------------------------------------

    def store_restored(self, name: str, *, detail: str, last_audit_at: str) -> None:
        """The engine started on a store that ``messagefoundry restore`` placed, and recorded it:
        every session was revoked and a ``store_restored`` audit row written (BACKLOG #2614).
        What the restore undid, which an operator must apply again, is
        :data:`~messagefoundry.restore_notice.RESTORE_ROLLBACK_NOTICE` (BACKLOG #5094), fixed
        text that is not passed in: a sink adds it itself where it has the room, as the logging
        sink's line and the notifier's ``rollback_notice`` key do. ``detail`` names the command
        that prints it, for every path that shows only ``detail``.

        ``name`` is :data:`STORE_RESTORED_SUBJECT`. ``detail`` is built by
        :func:`store_restored_detail`: an age, a count, fixed words and a time, no PHI.
        ``last_audit_at`` is that time on its own, as ISO 8601 UTC or ``unknown``, because the
        store's redaction turns a date in the alert instance's reason column into
        ``[redacted]``; the event carries it whole. Raised once per restore, by the start that
        consumed the marker. Nothing resolves it automatically."""
        ...


class LoggingAlertSink:
    """Default :class:`AlertSink`: log each event it implements, most at ``WARNING``. Others log at
    at least ``DEBUG``, ``INFO``, ``ERROR`` and ``CRITICAL``, and an inverse such as
    ``connection_started`` is a no-op (BACKLOG #8194 item 3). No message-body field, but not
    PHI-free: an event's free-text detail or reason can go into the line (docs/PHI.md row 13)."""

    def connection_stopped(self, name: str, *, detail: str) -> None:
        # Not "outbound ... internal error": a start failure, an inbound router or transform halt and
        # a log-write halt raise this too (#1741). The detail names the cause, and on some paths the
        # direction; a dual-role name's log-write halt logs two lines that do not say which half.
        log.warning("ALERT connection_stopped: connection %r stopped: %s", name, detail)

    def connection_started(self, name: str) -> None:
        # State-less sink: a recovery needs no page and there is no instance to auto-resolve, so this
        # is a no-op, as connection_restored is. ADR 0044, BACKLOG #1741.
        return

    def queue_buildup(self, name: str, *, depth: int, oldest_age_seconds: float) -> None:
        log.warning(
            # "lane", not "outbound": ingress and routed lanes fire this too (BACKLOG #290).
            "ALERT queue_buildup: lane %r backlog depth=%d oldest=%.0fs",
            name,
            depth,
            oldest_age_seconds,
        )

    def lane_stuck(self, name: str, *, detail: str) -> None:
        log.warning(
            # The detail names the policy where it is one: a per-lane page fires under either.
            "ALERT lane_stuck: lane %r retrying a persistent fault: %s",
            name,
            detail,
        )

    def message_stall(self, name: str, *, oldest_age_seconds: float) -> None:
        log.warning(
            "ALERT message_stall: outbound %r oldest undelivered message stalled %.0fs",
            name,
            oldest_age_seconds,
        )

    def saturation_rising(
        self, name: str, *, stage: str, depth: int, depth_start: int, growth_per_second: float
    ) -> None:
        log.warning(
            "ALERT saturation: lane %r (%s) backlog RISING — depth %d->%d (+%.2f/s); ingest exceeding drain",
            name,
            stage,
            depth_start,
            depth,
            growth_per_second,
        )

    def connection_error(
        self,
        name: str,
        *,
        kind: str,
        detail: str | None = None,
        error_class: str | None = None,
    ) -> None:
        """This line is general-log text, so it names the caller's exception class and never reads
        ``detail``, which can echo transport text (BACKLOG #3210)."""
        log.warning(
            "ALERT connection_error: outbound %r %s (%s); the reason is not logged",
            name,
            kind,
            shown_error_class(error_class),
        )

    def log_write_failed(
        self, name: str, *, stage: str, reason: str, stopped: int | None = None
    ) -> None:
        # The honest caveat, stated once where it lives: this default sink LOGS, and the thing that
        # just failed is a log sink. If the failure is process-wide this line goes nowhere — which is
        # exactly why the guard also writes a PHI-free stderr line of last resort, and why an operator
        # who wants to be told routes this event to the email/webhook notifier instead.
        log.warning(
            "ALERT log_write_failed: application-log sink %r %s (%s)%s",
            name,
            stage,
            reason,
            "" if stopped is None else f"; {stopped} connection(s) stopped",
        )

    def log_forward_failed(self, name: str, *, reason: str, count: int = 0) -> None:
        # This default sink LOGS, and stdout still works when the forwarder does not. The line
        # also goes to the forwarder it is about, where it may be the next record lost.
        log.warning("ALERT log_forward_failed: %s (%s; count %d)", name, reason, count)

    def storage_threshold(self, path: str, *, size_bytes: int, limit_bytes: int) -> None:
        log.warning(
            "ALERT storage_threshold: store %r is %.1f MB, over the %.1f MB retention limit",
            path,
            size_bytes / 1_000_000,
            limit_bytes / 1_000_000,
        )

    def intake_paused(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        log.warning(
            "ALERT intake_paused: %r %s",
            name,
            intake_pause_detail(reason=reason, value=value, limit=limit, store_kind=store_kind),
        )

    def intake_resumed(
        self, name: str, *, reason: str, value: int, limit: int, store_kind: str
    ) -> None:
        # The inverse (auto-resolve) event; no page, so DEBUG: the monitor already logged at INFO.
        log.debug(
            "ALERT intake_resumed: %r clear on the %s store (%s: %d against a limit of %d)",
            name,
            store_kind,
            reason,
            value,
            limit,
        )

    def cert_expiry(self, name: str, *, path: str, not_after: str, days_remaining: int) -> None:
        if days_remaining < 0:
            log.warning(
                "ALERT cert_expiry: %r certificate (%s) EXPIRED %d day(s) ago (not_after=%s)",
                name,
                path,
                -days_remaining,
                log_timestamp(not_after),
            )
        else:
            log.warning(
                "ALERT cert_expiry: %r certificate (%s) expires in %d day(s) (not_after=%s)",
                name,
                path,
                days_remaining,
                log_timestamp(not_after),
            )

    def cert_monitor_stalled(self, name: str, *, seconds: float) -> None:
        log.warning(
            "ALERT cert_monitor_stalled: %r %s", name, cert_monitor_stalled_detail(seconds=seconds)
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
        # Vault BACKLOG #2319: say whose date this is before the line that gives it, so the line
        # below is not read as the file's. At the same level, since a held copy's lapse is the
        # outage just as the file's would be.
        if note := crl_expiry_detail(held_copy=held_copy, detail=detail, shared_with=shared_with):
            log.log(
                logging.ERROR if days_remaining < 0 else logging.WARNING,
                "crl_expiry: %r CRL %s: %s",
                name,
                path,
                note,
            )
        # An EXPIRED crl fails every handshake it verifies, so it is an ERROR rather than a warning:
        # the hop is effectively down, not merely approaching a deadline (BACKLOG #1005). The wording
        # names no direction, because the same CRL may guard a listener or an outbound hop (#299):
        # a listener refuses every client, and an outbound hop cannot connect to its peer.
        # A hop reads its CRL when it builds its TLS context and keeps that copy. The reload pass
        # (pipeline/crl_reload.py) applies a replaced file to a running hop within about a minute,
        # and the scan judges the copies live contexts hold as well as the file (BACKLOG #299). So a
        # copy the reload refused keeps this alert up, and the scan's own warning says why.
        if days_remaining < 0:
            log.error(
                "crl_expiry: %r CRL expired at %s (%d day(s) ago) — every TLS handshake it "
                "verifies fails (a listener refuses every client; an outbound hop cannot connect to "
                "its peer). Replace the file, and restart the engine if the scan still reports a running "
                "hop holding the old copy: %s",
                name,
                log_timestamp(not_after),
                -days_remaining,
                path,
            )
        else:
            log.warning(
                "crl_expiry: %r CRL expires at %s (%d day(s) left). Replace the file before then, "
                "or every TLS handshake it verifies will fail, and restart the engine if the scan "
                "still reports a running hop holding the old copy: %s",
                name,
                log_timestamp(not_after),
                days_remaining,
                path,
            )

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
        # The reload has already logged the refusal at ERROR, with its reason. This line is the
        # alert's own record on this stream, and it leaves the reason out as the notifier does.
        log.warning(
            "ALERT crl_reload_refused: %r CRL file %s: %s",
            name,
            path,
            crl_reload_refused_detail(
                remedy_class=remedy_class,
                stale_contexts=stale_contexts,
                remedy=remedy,
                start_refuses=start_refuses,
            ),
        )

    def crl_reload_applied(self, name: str, *, path: str) -> None:
        # The inverse (auto-resolve) event; no page, so DEBUG: the runner already logged at INFO.
        log.debug("ALERT crl_reload_applied: %r CRL file %s is no longer refused", name, path)

    def secret_rotation_due(
        self,
        name: str,
        *,
        class_id: str,
        last_rotated: str,
        days_overdue: int,
        enforced: bool = False,
    ) -> None:
        if enforced:
            # ASVS 13.3.4 ENFORCE escalation: past max_age + grace under strict enforcement. Logged at
            # ERROR (vs the routine WARNING) so it is triaged at a higher severity.
            log.error(
                "ALERT secret_rotation: %r (%s) is OVERDUE for rotation by %d day(s) past the enforced "
                "grace (last_rotated=%s) — [security].enforcement=ENFORCE",
                name,
                class_id,
                days_overdue,
                last_rotated,
            )
        elif days_overdue > 0:
            log.warning(
                "ALERT secret_rotation: %r (%s) is OVERDUE for rotation by %d day(s) "
                "(last_rotated=%s)",
                name,
                class_id,
                days_overdue,
                last_rotated,
            )
        else:
            log.warning(
                "ALERT secret_rotation: %r (%s) is due for rotation in %d day(s) (last_rotated=%s)",
                name,
                class_id,
                -days_overdue,
                last_rotated,
            )

    def initial_credential_expiring(
        self, name: str, *, expires_at: str, hours_remaining: int
    ) -> None:
        log.warning(
            "ALERT initial_credential_expiring: the temporary password issued to %r is UNCLAIMED and "
            "stops working in %d hour(s) (expires %s) -- the holder must sign in and change it, or "
            "an administrator must reset it again after it lapses",
            name,
            hours_remaining,
            expires_at,
        )

    def approval_stale_requester(self, approval_id: str, *, operation: str, reason: str) -> None:
        log.warning(
            "ALERT approval_stale_requester: release of %s request %r refused (%s)",
            operation,
            approval_id,
            reason,
        )

    def approval_too_early(self, name: str, *, operation: str) -> None:
        log.warning(
            "ALERT approval_too_early: release of %s request %r refused, it was younger than the "
            "minimum dwell",
            operation,
            name,
        )

    def approval_approver_provenance(
        self, name: str, *, operation: str, changed: tuple[str, ...]
    ) -> None:
        log.warning(
            "ALERT approval_approver_provenance: %s request %r was released (key approval:<id>) "
            "or resolved (key approval:<id>:resolve) by an account that changed after the "
            "request (%s)",
            operation,
            name,
            ", ".join(changed),
        )

    def audit_write_failed(self, name: str, *, action: str) -> None:
        log.warning(
            "ALERT audit_write_failed: the %s audit row for %r was not written, or its write's "
            "outcome is unknown",
            action,
            name,
        )

    def audit_offbox_copy_missing(self, name: str, *, action: str) -> None:
        log.warning(
            "ALERT audit_offbox_copy_missing: the %s audit row for %r is in the store, but its "
            "off-box copy was not written",
            action,
            name,
        )

    def administrator_granted(self, name: str, *, via: str, granted_by: str) -> None:
        # Scrubbed at the call site for CodeQL py/log-injection (alert 207); scrub_log_argument
        # says why. The scrub runs over ``repr``, which has escaped the log alphabet already, so
        # the two quoted values read as ``%r`` wrote them. Scrubbing first and then formatting with
        # ``%r`` would double each backslash.
        log.warning(
            "ALERT administrator_granted: %s was given the Administrator role (%s) by %s",
            scrub_log_argument(repr(name)),
            scrub_log_argument(via),
            scrub_log_argument(repr(granted_by)),
        )

    def no_enabled_administrator(self, name: str, *, via: str) -> None:
        # Scrubbed as administrator_granted's line above is, and for the same reason.
        log.warning(
            "ALERT no_enabled_administrator: a directory role change (%s) took Administrator from "
            "%s, and no enabled Administrator remains",
            scrub_log_argument(via),
            scrub_log_argument(repr(name)),
        )

    def ad_reconcile_aborted(self, name: str, *, reason: str, probed: int, detail: str) -> None:
        log.warning(
            # The count is the candidates the pass took up for the breaker and a paging refusal, or
            # the probes the pass asked for a referral, a configuration refusal, a probe fault, a
            # lasting outage and an unreached account (BACKLOG #3170, #3709, #3100); see
            # AlertSink.ad_reconcile_aborted.
            "ALERT ad_reconcile_aborted: %r left accounts unrevoked or unjudged, in a pass counting "
            "%d principal(s) "
            "(%s): %s",
            name,
            probed,
            reason,
            detail,
        )

    def ad_reconcile_held(self, name: str, *, reason: str, undetermined: int, detail: str) -> None:
        log.warning(
            "ALERT ad_reconcile_held: %r is holding %d undetermined account(s) (%s): %s",
            name,
            undetermined,
            reason,
            detail,
        )

    def ad_reconcile_breaker_cleared(self, name: str) -> None:
        # The inverse (auto-resolve) event, raised on every clear pass; no page, so DEBUG.
        # The referral's source label raises it too, once no referral stands (BACKLOG #2538), and
        # the outage's, on a reach after a run that paged (BACKLOG #3709), and the refused service
        # bind's (AuthService._note_service_bind states when).
        log.debug("ALERT ad_reconcile_breaker_cleared: %r found its condition clear", name)

    def ad_reconcile_hold_released(self, name: str) -> None:
        # The inverse (auto-resolve) event, raised on every clear pass; no page, so DEBUG. A hold
        # the auth service releases while its message is set is logged there at WARNING.
        log.debug("ALERT ad_reconcile_hold_released: %r found no hold standing", name)

    def ad_session_revoked(self, name: str, *, reason: str) -> None:
        log.warning(
            "ALERT ad_session_revoked: directory principal %r had its sessions revoked (%s)",
            name,
            reason,
        )

    def gcm_invocations(self, name: str, *, key_id: str, invocations: int, ceiling: int) -> None:
        log.warning(
            "ALERT gcm_invocations: %r (key_id=%s) has encrypted %d value(s), %.1f%% of the %d "
            "fail-closed AES-GCM ceiling — rotate the key (`messagefoundry rotate-key`) before it stops",
            name,
            key_id,
            invocations,
            100.0 * invocations / ceiling if ceiling else 0.0,
            ceiling,
        )

    def integrity_drift(self, name: str, *, reason: str, drift_count: int) -> None:
        log.warning(
            # One channel, several subjects: engine-module attestation, the audit chain and the
            # store cipher (#1169) all report here, so the line names the finding generically.
            "ALERT integrity_drift: %r reported %d integrity finding(s): %s",
            name,
            drift_count,
            reason,
        )

    def update_available(self, name: str, *, current_version: str, pinned_version: str) -> None:
        log.warning(
            "ALERT update_available: %r running %s but %s is pinned/installed — update available",
            name,
            current_version,
            pinned_version,
        )

    def connection_restored(self, name: str, *, kind: str = "connection_lost") -> None:
        # State-less sink: a recovery needs no page and there is no instance to auto-resolve, so this is
        # a no-op (the connection_event lifecycle row is recorded by the runner, not here). ADR 0044 #56.
        return

    def backup_failed(self, name: str, *, kind: str, detail: str | None = None) -> None:
        log.warning("ALERT backup_failed: %r %s backup failed: %s", name, kind, detail or "")

    def store_privilege_warning(
        self, name: str, *, finding: str, excess_count: int, detail: str
    ) -> None:
        # An unobservable read never read the grant, so a "0 beyond the grant" count would read clean.
        counted = (
            f"{excess_count} privilege(s) beyond the documented grant"
            if finding == "over_granted"
            else "the principal's privileges were not read"
        )
        log.warning("ALERT store_privilege_warning: %r %s (%s): %s", name, finding, counted, detail)

    def store_privilege_clean(self, name: str) -> None:
        # The inverse (auto-resolve) event; no page, so DEBUG: the preflight already logged at INFO.
        log.debug("ALERT store_privilege_clean: %r store principal observed clean", name)

    def vault_privilege_warning(
        self, name: str, *, finding: str, refusing_count: int, detail: str
    ) -> None:
        # An unobservable read never judged the grant, so a "0 in the refusing class" would read clean.
        counted = (
            f"{refusing_count} grant(s) in the refusing class"
            if finding == "over_granted"
            else "the token's grants were not read"
        )
        log.warning("ALERT vault_privilege_warning: %r %s (%s): %s", name, finding, counted, detail)

    def vault_privilege_clean(self, name: str) -> None:
        # The inverse (auto-resolve) event; no page, so DEBUG: the preflight already logged at INFO.
        log.debug("ALERT vault_privilege_clean: %r Vault token observed clean", name)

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
        log.warning(
            # The detail may shorten the baseline node to fit a reason column. A log line has no
            # such cut, so it carries that node whole, as the event does (vault BACKLOG #3765).
            "ALERT config_changed: %r %s (this node %s, engine shard %s; baseline node %s, "
            "actor %s; fingerprint %s, previous %s; comparison %s)",
            name,
            config_changed_detail(
                fingerprint=fingerprint,
                previous_fingerprint=previous_fingerprint,
                baseline_action=baseline_action,
                baseline_node=baseline_node,
                baseline_at=baseline_at,
                comparison=comparison,
            ),
            node,
            shard,
            baseline_node,
            baseline_actor,
            fingerprint,
            previous_fingerprint,
            comparison,
        )

    def leadership_acquired(self, node: str, *, role: str, epoch: int | None = None) -> None:
        log.warning(
            "ALERT leadership_acquired: node %r became %s (epoch=%s) — HA leadership moved",
            node,
            role,
            epoch,
        )

    def leadership_lost(self, node: str, *, role: str, reason: str) -> None:
        # The inverse (auto-resolve) event; informative but not a page — logged at INFO.
        log.info("ALERT leadership_lost: node %r is now %s (%s)", node, role, reason)

    def dr_activated(self, node: str, *, role: str) -> None:
        log.warning(
            "ALERT dr_activated: DR box %r PROMOTED (%s) — serving priority feeds (primary down)",
            node,
            role,
        )

    def dr_released(self, node: str, *, role: str) -> None:
        # The inverse (auto-resolve) event, logged at INFO, no page. Raised by a fail-back and by a
        # release that leaves a restarted box passive (BACKLOG #5965), so the line claims no hand-back.
        log.info(
            "ALERT dr_released: DR box %r released; it is not activated as DR",
            node,
        )

    def dr_restarted_passive(self, node: str) -> None:
        log.critical(
            "ALERT dr_restarted_passive: DR box %r started PASSIVE and may have been serving when "
            "it went down -- the ERROR line before this says what this start found. It holds no "
            "DR role until POST /dr/activate, to be run only once you have confirmed the "
            "primary is not serving; an inbound an operator starts on it still binds. %s",
            node,
            DR_RESTART_CLOSE_GUIDANCE,
        )

    # --- vault BACKLOG #2613: the security-signal rule layer -----------------------------------

    def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
        log.warning("ALERT %s: %r %s (count %d)", signal, name, detail, count)

    def posture_restored(self, name: str) -> None:
        # The inverse (auto-resolve) event; no page, so DEBUG: the start logged its posture.
        # Raised by a clean start whose live posture read named no loosening, or by an unpinned
        # cluster node once its graph has stopped. A reload after that read is not seen, so this
        # says the alert was cleared, not that the engine runs clean; docs/SECURITY.md says why.
        log.debug("ALERT posture_restored: %r the open posture alert is cleared", name)

    def remote_debug_refused(self, name: str, *, count: int, total: int) -> None:
        # The guard usually logs one WARNING for each refusal, with the script's file name, but
        # not always (docs/SECURITY-LOOSENING.md). This line is the alert's own record on this
        # stream, and it carries no name.
        log.warning(
            "ALERT remote_debug_refused: %r %s",
            name,
            remote_debug_refused_detail(count=count, total=total),
        )

    def store_restored(self, name: str, *, detail: str, last_audit_at: str) -> None:
        # BACKLOG #5094: the notice is fixed text, so the log line carries it whole.
        log.warning("ALERT store_restored: %r %s %s", name, detail, RESTORE_ROLLBACK_NOTICE)

    def sandbox_worker_refused(self, name: str, *, content_only: bool) -> None:
        log.warning(
            "ALERT sandbox_worker_refused: inbound %r: %s",
            name,
            sandbox_worker_refused_detail(content_only=content_only),
        )


#: The ``integrity_drift`` subject for a store-cipher refusal (BACKLOG #1169). Its own subject so it
#: throttles and routes apart from engine attestation and the audit-chain check.
STORE_CIPHER_SUBJECT = "store-cipher"

#: The cell-AAD table name the uploaded-file store seals under (``uploads.py``). Spelled here so this
#: module does not import the uploads store for one string; a test pins the two spellings together.
UPLOADED_FILE_TABLE = "uploaded_file"

#: The ``integrity_drift`` subject for a refused plaintext UPLOAD (BACKLOG #1169). Apart from
#: ``store-cipher`` on purpose. Legacy plaintext uploads are expected after a first key-enable and
#: refuse on every listing, so on the store's subject they would share its throttle, escalation and
#: suspend key. A real planted store row could then be throttled behind them, or muted along with
#: them.
UPLOAD_CIPHER_SUBJECT = "upload-cipher"


#: The ``integrity_drift`` subject for an authority row whose integrity seal did not verify (BACKLOG
#: #2592). Its own subject, so it throttles and routes apart from the cipher and the audit chain.
AUTHORITY_SEAL_SUBJECT = "authority-seal"

#: The ``integrity_drift`` subject prefix for a seal-failed dual-control request that was rejected
#: (BACKLOG #3638), written ``<prefix>:<approval id>``. Apart from :data:`AUTHORITY_SEAL_SUBJECT`
#: because the notifier's cooldown and escalation count are per subject. On that subject, any
#: authority row's report inside the cooldown would hold this page back, and a second reject's too.
AUTHORITY_SEAL_REJECTED_SUBJECT = "authority-seal-rejected"


def authority_seal_alert(
    sink: AlertSink, *, subject: str = AUTHORITY_SEAL_SUBJECT
) -> Callable[[str], None]:
    """An alert callable for :class:`~messagefoundry.auth.service.AuthService`: each call raises
    ``integrity_drift`` under ``subject`` with the given reason.

    The reason names a row kind and an id (a short prefix, or an approval request's full id), never
    another row value, so it carries no PHI.
    Never raises: an alert failure must not change what a sign-in or a request resolves to."""

    def _raise(reason: str) -> None:
        try:
            sink.integrity_drift(subject, reason=reason, drift_count=1)
        except Exception:  # noqa: BLE001 — an alert-sink failure must never break a request
            log.warning("authority-seal integrity alert could not be delivered")

    return _raise


def authority_seal_page(sink: AlertSink) -> Callable[[str, str], None]:
    """A store's seal page hook, armed on its
    :class:`~messagefoundry.store.row_seal.SealPager` (decision d20261109T200352805-599b24 on ADR
    0217, item 5): each call, with a subject and a reason, raises ``integrity_drift`` on ``sink``.
    The store builds the subject, at least ``authority-seal-transit`` for an Outage. The reason
    names no token or Vault reply. It may name a row by its ref
    (:func:`~messagefoundry.store.row_seal.seal_row_ref`): a session by 12 characters of its token
    hash, any other row by its stored id, control characters scrubbed and bounded with a checksum,
    so a short user id appears whole.

    A sink failure propagates to the pager, whose ``page`` logs it and never raises, so a revoke is
    unchanged and a capped Unverifiable subject spends no slot on a page no sink took."""

    def _raise(subject: str, reason: str) -> None:
        sink.integrity_drift(subject, reason=reason, drift_count=1)

    return _raise


def no_enabled_administrator_alert(sink: AlertSink) -> Callable[[str, str], None]:
    """An alert callable for :class:`~messagefoundry.auth.service.AuthService`: each call, with a
    username and a ``via``, raises :meth:`AlertSink.no_enabled_administrator` keyed
    ``user:<username>`` (vault BACKLOG #3229).

    Never raises: an alert failure must not change what a sign-in or a reconcile pass does."""

    def _raise(username: str, via: str) -> None:
        try:
            sink.no_enabled_administrator(f"user:{username}", via=via)
        except Exception:  # noqa: BLE001 — an alert-sink failure must never break a request
            log.warning("the no_enabled_administrator alert could not be delivered", exc_info=True)

    return _raise


def administrator_granted_alert(sink: AlertSink, *, granted_by: str) -> Callable[[str, str], None]:
    """An alert callable for :class:`~messagefoundry.auth.service.AuthService`: each call, with a
    username and a ``via``, raises :meth:`AlertSink.administrator_granted` keyed ``user:<username>``
    and naming ``granted_by`` (vault BACKLOG #3141). The API passes its directory marker, because
    the service calls this only for a grant the directory made.

    Never raises: an alert failure must not change what a reconcile pass does."""

    def _raise(username: str, via: str) -> None:
        try:
            sink.administrator_granted(f"user:{username}", via=via, granted_by=granted_by)
        except Exception:  # noqa: BLE001 — an alert-sink failure must never break a request
            log.warning("the administrator_granted alert could not be delivered", exc_info=True)

    return _raise


#: The prefix of the ``audit_write_failed`` key for the IdP step-up return's audit budget, raised
#: when its all-callers backstop stops a row (BACKLOG #3965). The key is this, a colon, and the
#: stopped row's audit action, so each action is its own instance and throttle key at the sink. The
#: colon keeps it outside the connection-name grammar, as for the other keys of that alert.
STEP_UP_RETURN_AUDIT_KEY = "step_up_return:audit_budget"


def step_up_return_audit_alert(sink: AlertSink) -> Callable[[str], None]:
    """An alert callable for :class:`~messagefoundry.auth.service.AuthService`: each call, with the
    audit action of the row the step-up return audit budget's backstop stopped, raises
    :meth:`AlertSink.audit_write_failed` keyed ``<STEP_UP_RETURN_AUDIT_KEY>:<action>`` (BACKLOG
    #3965). The service calls it at most once a window per action. The row was shed by a budget,
    not refused by the store; the key names the budget so a responder does not look at the store.

    Carries the key and the action name only. Never raises: an alert failure must not change what a
    step-up return answers."""
    return _keyed_audit_write_failed(sink, STEP_UP_RETURN_AUDIT_KEY, "step-up return")


def _keyed_audit_write_failed(sink: AlertSink, prefix: str, source: str) -> Callable[[str], None]:
    """A callable that raises :meth:`AlertSink.audit_write_failed` keyed ``<prefix>:<action>`` for
    each action it is given, and logs a sink failure at WARNING, naming ``source``, rather than
    raising it: an alert failure must never break a request."""

    def _raise(action: str) -> None:
        try:
            sink.audit_write_failed(f"{prefix}:{action}", action=action)
        except Exception:  # noqa: BLE001 — an alert-sink failure must never break a request
            log.warning(
                "the %s audit_write_failed alert could not be delivered", source, exc_info=True
            )

    return _raise


#: The prefix of the ``audit_write_failed`` key for a directory sign-in's role-sync row the store
#: refused in the role write's transaction and on its own too (BACKLOG #2221;
#: :meth:`AlertSink.audit_write_failed` says when else it fires). The action follows a colon, as
#: for the other keys of that alert.
DIRECTORY_SIGN_IN_AUDIT_KEY = "directory-sign-in"


def directory_sign_in_audit_alert(sink: AlertSink) -> Callable[[str], None]:
    """An alert callable for :class:`~messagefoundry.auth.service.AuthService`: each call, with the
    audit action of a directory sign-in's role-sync row the store refused twice, or of one whose
    role write raised again without it (:meth:`AlertSink.audit_write_failed`), raises
    :meth:`AlertSink.audit_write_failed` keyed ``<DIRECTORY_SIGN_IN_AUDIT_KEY>:<action>`` (BACKLOG
    #2221). Carries the key and the action name only. Never raises."""
    return _keyed_audit_write_failed(sink, DIRECTORY_SIGN_IN_AUDIT_KEY, "directory sign-in")


def alert_store_cipher_refusal(sink: AlertSink, table: str, column: str) -> None:
    """Raise the refusal alert for an unmarked value in ``table.column``: ``upload-cipher`` for the
    uploaded-file store, ``store-cipher`` for everything else.

    Names only the cell, which the cipher took from the AAD: never the row key and never the value,
    so it carries no PHI. Never raises: an alert failure must not change what a read or an open does."""
    if table == UPLOADED_FILE_TABLE:
        # The uploaded-file store (BACKLOG #1169, owner ruling 2026-09-23). Unlike a store column, a
        # plaintext file here is usually legitimate: one written before the key was enabled. So the
        # reason offers the remedies, and promises none, because rotate-key does not seal every one
        # (BACKLOG #2322, #3183). Still the surface only: never a file id and never a filename.
        subject = UPLOAD_CIPHER_SUBJECT
        reason = (
            f"the keyed store refused a plaintext uploaded file ({table}.{column}): one stored before "
            "the key was enabled, or a planted one. An operator may seal it by running 'messagefoundry "
            "rotate-key' with the engine stopped. If rotate-key leaves it unsealed for good, an "
            "operator may delete it, or the retention prune may remove it once it expires, where "
            "either can. docs/PHI.md section 3 names at least some kinds neither can remove"
        )
    else:
        subject = STORE_CIPHER_SUBJECT
        reason = (
            f"the keyed store found an unmarked value in cipher column {table}.{column} (a stripped "
            "marker or a planted plaintext row); every read of it is refused"
        )
    try:
        sink.integrity_drift(subject, reason=reason, drift_count=1)
    except Exception:  # noqa: BLE001 — an alert-sink failure must never break a read path
        log.warning("store-cipher integrity alert could not be delivered")


def store_cipher_refusal_forwarder(
    sink: AlertSink, loop: asyncio.AbstractEventLoop
) -> Callable[[str, str], None]:
    """A cipher refusal hook that raises :func:`alert_store_cipher_refusal` on ``sink``.

    On the loop's own thread it alerts at once, so a refusal that aborts a store open is delivered
    before the caller unwinds. From any other thread (an off-loop decrypt) it hops onto ``loop``."""

    def _refused(table: str, column: str) -> None:
        try:
            running: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            alert_store_cipher_refusal(sink, table, column)
        else:
            loop.call_soon_threadsafe(alert_store_cipher_refusal, sink, table, column)

    return _refused


#: The ``integrity_drift`` subject for a queue row whose payload failed the tag its own routing fields
#: build (BACKLOG #2593). Its own subject, so it throttles and routes apart from the cipher refusal.
QUEUE_TAG_SUBJECT = "queue-tag"

#: The ``integrity_drift`` subject for a queue row whose payload is corrupt rather than drift
#: (BACKLOG #5884), and the table name ``store.queue_tag.QUEUE_CORRUPT_ALERT_TABLE`` hands the
#: tag-failure hook for one. One of the ``queue-<cause>`` subjects below.
QUEUE_CORRUPT_SUBJECT = "queue-corrupt"

#: How every queue-row subject begins: ``store.queue_tag``'s ``queue_alert_table`` hands the
#: tag-failure hook ``queue-<cause>``, and that name is the subject (BACKLOG #8264), the two
#: above among them. The notifier's cooldown is per subject, so on one shared
#: subject a wave of one cause would hold back another's page, a failed tag's above all.
_QUEUE_CAUSE_SUBJECT_PREFIX = "queue-"


def alert_cell_tag_failure(sink: AlertSink, table: str, reason: str) -> None:
    """Raise ``integrity_drift`` for a store cell its tag-checked open refused, whatever the cause
    the reason states: a failed row tag, or for a queue row any cause
    ``store.queue_tag.QUEUE_TAG_CAUSES`` names, each under its own subject. The reason names a stage
    and a short row-id prefix, never a row value, so it carries no PHI. Never raises."""
    # Any other table, ``queue`` included, takes ``<table>-tag``.
    subject = table if table.startswith(_QUEUE_CAUSE_SUBJECT_PREFIX) else f"{table}-tag"
    try:
        sink.integrity_drift(subject, reason=reason, drift_count=1)
    except Exception:  # noqa: BLE001 — an alert-sink failure must never undo the dead-letter
        log.warning("cell-tag integrity alert could not be delivered")


def cell_tag_failure_forwarder(
    sink: AlertSink, loop: asyncio.AbstractEventLoop
) -> Callable[[str, str], None]:
    """A cipher tag-failure hook that raises :func:`alert_cell_tag_failure` on ``sink``, hopping onto
    ``loop`` when it fires on another thread (the shape of :func:`store_cipher_refusal_forwarder`)."""

    def _failed(table: str, reason: str) -> None:
        try:
            running: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            alert_cell_tag_failure(sink, table, reason)
        else:
            loop.call_soon_threadsafe(alert_cell_tag_failure, sink, table, reason)

    return _failed
