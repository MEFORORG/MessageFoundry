# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Startup preflight on the **privileges of each Vault token** the engine uses (BACKLOG #2903,
ADR 0216, ASVS 13.2.2).

``serve`` runs it after the store opens and before any listener binds, beside the store privilege
preflight (:mod:`messagefoundry.store.privilege`, ADR 0199) and under the same teardown discipline.
It probes each Vault consumer with the probe ``check-privileges`` runs
(:func:`messagefoundry.privilege_probes.probe_vault`): a client built by the provider's own
constructor, with the token read again from the source the provider reads it from (the variable,
or the secrets-directory file, which is read afresh on every call). So a token replaced between
the store open and this read is the one judged, while a provider that keeps the client it built,
such as the Transit cipher, goes on using the token it read; a token replaced after this read is
judged only at the next start. It judges the readings with
:func:`messagefoundry.privilege_check.vault_hops`. The
probes run side by side, the start waits for each to finish, and the judged hops are kept for
``GET /security/posture``.

**What it refuses is** :func:`~messagefoundry.privilege_check.vault_preflight_outcome` **and nothing
else**, which ADR 0216 and ``docs/SECURITY.md`` (*What serve does with a Vault finding*) describe:
under ``[security].enforcement = enforce``, a grant in the refusing class
(:data:`~messagefoundry.privilege_check.VAULT_REFUSING_CLASS`) unless
``[security].allow_over_granted_vault_token`` accepts it (audited), and a probe failure that is not
a network failure, a timeout or a 403 (:func:`~messagefoundry.privilege_probes.excused_failure`),
which the opt-out does not lift. Every other finding warns and writes an audit row. Under ``warn``
nothing refuses.

**Every finding also raises an alert, and a clean read can resolve it** (slice B). A hop that is
not clean fires ``vault_privilege_warning`` BEFORE any refusal, so a refused start still pages, as
the store preflight's ``store_privilege_warning`` does; a hop read clean fires
``vault_privilege_clean``, which pages nobody and can auto-resolve an open warning for the same
hop. The subject is the hop alone (:func:`vault_privilege_alert_subject`), never anything about the
token, so processes that share one store share each hop's alert: a clean start by one can resolve
the warning another raised on a different token, so a closed alert does not prove the over-grant
is gone.
``docs/SECURITY.md`` (*Each backend hop's least privilege*, *A warning still open after a clean
start*) says what to do with a warning still open.

**Nothing secret is written.** A hop's detail names policy names, paths and capabilities, never a
token, an accessor or a digest of either; the log line escapes every control character a server
sent.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import threading
from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING, Protocol

from messagefoundry.audit_write import write_audit_soft
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.exception_origin import exception_chain
from messagefoundry.privilege_check import (
    VAULT_OVER_GRANT_OPT_OUT,
    VAULT_REFUSING_CLASS,
    HopPrivilege,
    HopState,
    VaultConsumer,
    vault_consumers,
    vault_hops,
    vault_preflight_outcome,
    vault_refusal_reason,
)
from messagefoundry.privilege_probes import (
    VaultTokenReading,
    preload_vault_probe_imports,
    unexcused_cause,
)
from messagefoundry.store.privilege import PreflightOutcome

if TYPE_CHECKING:  # pragma: no cover - typing only
    from messagefoundry.config.settings import ServiceSettings

log = logging.getLogger(__name__)

__all__ = [
    "VAULT_PRIVILEGE_ALERT_SUBJECT",
    "VAULT_PRIVILEGE_AUDIT_ACTION",
    "VaultAuditStore",
    "VaultPrivilegeAlertSink",
    "VaultPrivilegeError",
    "capped_detail",
    "capped_refusing",
    "run_vault_privilege_preflight",
    "vault_privilege_alert_subject",
]

#: The audit action of the row each probed Vault hop writes at every start.
VAULT_PRIVILEGE_AUDIT_ACTION = "vault_privilege_preflight"

#: The longest hop detail an audit row or a log line keeps. The detail lists each path asked about
#: with its capabilities, so a token with many policies makes a long one.
_AUDIT_DETAIL_LIMIT = 2000

#: The most refusing reasons an audit row lists, and the longest each one is kept (vault BACKLOG
#: #4851). A reason names a server-chosen policy name or path, so neither is bounded by the server;
#: the row's ``refusing_count`` keeps the true number.
_AUDIT_REFUSING_LIMIT = 20
_AUDIT_REASON_LIMIT = 300


def capped_refusing(hop: HopPrivilege) -> list[str]:
    """The hop's refusing reasons as the audit row and ``GET /security/posture`` keep them: at most
    :data:`_AUDIT_REFUSING_LIMIT`, each cut to :data:`_AUDIT_REASON_LIMIT` characters. Beside it,
    ``len(hop.refusing)`` keeps the true count."""
    return [r[:_AUDIT_REASON_LIMIT] for r in hop.refusing[:_AUDIT_REFUSING_LIMIT]]


def capped_detail(hop: HopPrivilege) -> str:
    """The hop's detail as the audit row and ``GET /security/posture`` keep it, cut to
    :data:`_AUDIT_DETAIL_LIMIT` characters."""
    return hop.detail[:_AUDIT_DETAIL_LIMIT]


class VaultPrivilegeError(RuntimeError):
    """Raised by the preflight when ``vault_preflight_outcome`` refuses a Vault hop under
    ``enforce``: a grant in the refusing class with no accepted opt-out, or an unexcused probe
    failure. The caller refuses to start before any listener binds."""


class VaultAuditStore(Protocol):
    """The one store method this preflight calls."""

    async def record_audit(self, action: str, *, actor: str | None, detail: str | None) -> None: ...


class VaultPrivilegeAlertSink(Protocol):
    """The two :class:`~messagefoundry.pipeline.alerts.AlertSink` methods this preflight calls,
    named here as :class:`~messagefoundry.store.privilege.PrivilegeAlertSink` names the store's;
    every ``AlertSink`` satisfies it structurally."""

    def vault_privilege_warning(
        self, name: str, *, finding: str, refusing_count: int, detail: str
    ) -> None: ...

    def vault_privilege_clean(self, name: str) -> None: ...


#: The alert subject's prefix (the ``connection`` key the notifier throttles and keys durable state
#: on). :func:`vault_privilege_alert_subject` adds a colon after it, which keeps every subject
#: outside the connection-name grammar; the bare prefix is a legal connection name.
VAULT_PRIVILEGE_ALERT_SUBJECT = "vault"


def vault_privilege_alert_subject(hop: HopPrivilege) -> str:
    """``vault:<hop>``, as ``vault:store`` or ``vault:secrets``.

    Keyed by the hop and by nothing about the token: fixing an over-grant usually means a new token
    with other policies, and a subject that followed the token would leave the old warning open
    for ever. The cost is the one the module docstring names for a shared store."""
    return f"{VAULT_PRIVILEGE_ALERT_SUBJECT}:{hop.hop.removeprefix('vault.')}"


def _alert(sink: VaultPrivilegeAlertSink, hop: HopPrivilege, outcome: PreflightOutcome) -> None:
    """Raise the hop's warning when ``outcome`` (from
    :func:`~messagefoundry.privilege_check.vault_preflight_outcome`) is a finding, or its clean
    inverse when the hop read clean; any other state judged nothing, so it raises neither. Best
    effort, like the audit row: a sink that raises is logged and never masks the finding or the
    refusal."""
    subject = vault_privilege_alert_subject(hop)
    try:
        if outcome is not PreflightOutcome.CLEAN:
            sink.vault_privilege_warning(
                subject,
                finding=hop.state.value,
                refusing_count=len(hop.refusing),
                detail=scrub_log_argument(hop.detail)[:_AUDIT_DETAIL_LIMIT],
            )
        elif hop.state is HopState.CLEAN:
            sink.vault_privilege_clean(subject)
    except Exception:  # noqa: BLE001 - alerting is best-effort; never mask the finding
        log.exception("vault privilege preflight: the alert sink raised")


def _probe_failed(consumer: VaultConsumer, exc: BaseException) -> VaultTokenReading:
    """The reading for a probe that raised ``exc``. A probe that raises never aborts the start
    here: the probe reports its own failures, but a token re-read or an unrouted consumer kind can
    still raise, and under ``enforcement = warn`` nothing here may refuse. The raise becomes a
    reading with one problem. Unless :func:`~messagefoundry.privilege_probes.excused_failure`
    excuses it, the reading also names it in ``unexcused``, which refuses under ``enforce``: a code
    defect is never a pass. A ``BaseException`` that is not an ``Exception`` is never excused. Only
    the exception's type is kept, so no library or server text reaches the log or the audit row."""
    name = type(exc).__name__
    problem = f"the probe raised {name}"
    try:
        cause = unexcused_cause(exc) if isinstance(exc, Exception) else name
    except Exception:  # noqa: BLE001 - a classifier that raises excuses nothing: fail closed
        cause = name
    unexcused = () if cause is None else (cause,)
    log.warning("vault privilege preflight: %s: %s", consumer.hop, problem)
    return VaultTokenReading(problems=(problem,), unexcused=unexcused)


def _clear_tracebacks(exc: BaseException) -> None:
    """Drop the traceback of ``exc`` and of every exception it carries, whose tracebacks reach the
    same probe frames, so those frames are freed now rather than at a collector pass. Best effort:
    a chain that cannot be walked whole keeps what it did not reach until that pass."""
    try:
        exc.__traceback__ = None
        for link in exception_chain(exc):
            link.__traceback__ = None
    except Exception:  # noqa: BLE001 - freeing early is best effort; it judges nothing
        log.debug("vault privilege preflight: a raise's chain could not be walked whole")


async def _probe_all(
    consumers: list[VaultConsumer], probe: Callable[[VaultConsumer], VaultTokenReading]
) -> list[VaultTokenReading]:
    """Every consumer's reading, the probes run side by side, each off the event loop (vault
    BACKLOG #4851). The start waits for every probe to finish, as it did when they ran one after
    the other: the preflight's own clock never turns a probe into a reading; a request the Vault
    client's timeout ends still reads as a timeout, which only warns (decision
    d20261202T202356290-48e563). Nothing here ends a probe early: only the client's own
    per-request timeouts end a request, as they do for the store open, and a hang they do not end,
    such as a reply that trickles in, holds the start. A name lookup the resolver gives up on is a
    network failure, which only warns. Each probe
    runs on a daemon thread of its own, not the loop's default executor, so a start cancelled
    while a probe runs does not wait on it, nor does the interpreter's exit; the thread runs on,
    and may go on calling Vault with the token, until the probe ends."""
    loop = asyncio.get_running_loop()
    # The probes import their providers lazily. Done here, once, before any probe thread starts,
    # so the probe threads do not import those modules side by side (vault BACKLOG #4851). This
    # runs in the startup preflight, before any listener binds.
    preload_vault_probe_imports()

    async def one(consumer: VaultConsumer) -> VaultTokenReading:
        done: asyncio.Future[VaultTokenReading | BaseException] = loop.create_future()
        # Under the caller's context, as asyncio.to_thread would run it.
        context = contextvars.copy_context()

        def deliver(outcome: VaultTokenReading | BaseException) -> None:
            if not done.done():
                done.set_result(outcome)
            elif isinstance(outcome, BaseException):
                # The start was cancelled, so nobody reads it; the raise is still logged.
                log.warning(
                    "vault privilege preflight: %s: the probe raised %s after its start stopped "
                    "waiting",
                    consumer.hop,
                    type(outcome).__name__,
                )
                _clear_tracebacks(outcome)

        def run() -> None:
            # The thread only runs the probe and hands back its reading or whatever it raised, a
            # raising log call inside the probe included. Between the probe and the delivery,
            # nothing there logs or classifies; the loop classifies and logs a raise
            # (:func:`_probe_failed`).
            outcome: VaultTokenReading | BaseException
            try:
                outcome = context.run(probe, consumer)
            except BaseException as exc:  # noqa: BLE001 - every raise is delivered, never a pass
                outcome = exc

            # Bound as a default, not passed as an argument: asyncio's debug mode logs a slow
            # callback's arguments, and with them a raise's text.
            def hand_over(delivered: VaultTokenReading | BaseException = outcome) -> None:
                deliver(delivered)

            try:
                loop.call_soon_threadsafe(hand_over)
            except RuntimeError:  # the loop closed after a cancelled start stopped waiting
                # Nobody waits on this thread any more, so a log call that raises here holds
                # nothing up. A raise is named by its type only, as the loop would name it.
                if isinstance(outcome, BaseException):
                    log.warning(
                        "vault privilege preflight: %s: the probe raised %s after its loop closed",
                        consumer.hop,
                        type(outcome).__name__,
                    )
                    _clear_tracebacks(outcome)
                else:
                    log.debug(
                        "vault privilege preflight: %s finished after its loop closed",
                        consumer.hop,
                    )
            finally:
                # The loop, or the late branch here, clears a raise's traceback. One that is read
                # is freed when the loop clears its traceback.
                del outcome, hand_over

        try:
            threading.Thread(
                target=run, name=f"vault-privilege-probe-{consumer.hop}", daemon=True
            ).start()
        except RuntimeError as exc:  # no thread to be had, such as at the thread limit
            # A reading rather than a raise, so warn never aborts the start (vault BACKLOG
            # #4851). The token went unread for a reason the ruling does not excuse, so it is
            # named unexcused, as any other failure here is, and refuses under enforce.
            problem = f"the probe could not start a thread ({type(exc).__name__})"
            log.warning("vault privilege preflight: %s: %s", consumer.hop, problem)
            return VaultTokenReading(problems=(problem,), unexcused=(type(exc).__name__,))
        try:
            outcome = await done
        except asyncio.CancelledError:
            # A raise handed over just before the cancel is logged, as one handed over after it.
            if done.done() and not done.cancelled():
                deliver(done.result())
            raise
        if isinstance(outcome, BaseException):
            try:
                return _probe_failed(consumer, outcome)
            finally:
                # Its traceback, and those of the raises it carries, hold the probe's frames, the
                # token among them, and the probe thread's ``run`` frame, which reaches it back
                # through ``done``: a cycle only a collector pass would free. Cleared once read;
                # an error the probe caught itself can still hold them until a collector pass.
                _clear_tracebacks(outcome)
        return outcome

    return list(await asyncio.gather(*(one(c) for c in consumers)))


async def run_vault_privilege_preflight(
    settings: ServiceSettings,
    store: VaultAuditStore,
    *,
    enforcing: bool,
    over_grant_accepted: bool,
    probe: Callable[[VaultConsumer], VaultTokenReading],
    alert_sink: VaultPrivilegeAlertSink | None = None,
) -> list[HopPrivilege]:
    """Probe every Vault token ``settings`` puts to use, report each, and refuse where
    :func:`~messagefoundry.privilege_check.vault_preflight_outcome` says so.

    ``probe`` is :func:`~messagefoundry.privilege_probes.probe_vault` bound to the settings and the
    instance hop posture; it makes network calls and an hvac client, so it runs off the event loop.
    With no Vault consumer configured nothing is probed and no row is written, as SQLite's store
    preflight writes none.

    Each probed hop writes one ``vault_privilege_preflight`` audit row, best-effort, BEFORE any
    refusal, so a refused start is durable. With an ``alert_sink``, each hop also raises
    ``vault_privilege_warning``, or ``vault_privilege_clean`` when it reads clean, best-effort and
    before any refusal. Returns the judged hops.

    Raises :class:`VaultPrivilegeError` naming every refused hop."""
    consumers = vault_consumers(settings)
    if not consumers:
        return []
    readings = await _probe_all(consumers, probe)
    hops = vault_hops(consumers, readings)
    outcomes = [
        vault_preflight_outcome(hop, enforcing=enforcing, over_grant_accepted=over_grant_accepted)
        for hop in hops
    ]
    refused = [h for h, o in zip(hops, outcomes, strict=True) if o is PreflightOutcome.REFUSE]
    for hop, outcome in zip(hops, outcomes, strict=True):
        refusing = outcome is PreflightOutcome.REFUSE
        # An accepted grant is recorded as accepted only where the start goes ahead: with another
        # hop refusing, the opt-out let nothing start.
        accepted = outcome is PreflightOutcome.ACCEPTED and not refused
        if outcome is PreflightOutcome.CLEAN:
            log.info("vault privilege preflight: %s %s", hop.hop, hop.state.value)
        else:
            log.warning(
                "vault privilege preflight: %s %s, enforcing=%s, partial=%s: %s%s",
                hop.hop,
                hop.state.value,
                enforcing,
                hop.partial,
                scrub_log_argument(capped_detail(hop)),
                "; REFUSING to start" if refusing else "",
            )
        if accepted:
            log.warning(
                "AUDIT: starting an enforcing instance on an over-granted Vault token (%s) because "
                "%s=true -- the token holds %s (Vault privilege opt-out override)",
                hop.hop,
                VAULT_OVER_GRANT_OPT_OUT,
                VAULT_REFUSING_CLASS,
            )
        if alert_sink is not None:
            _alert(alert_sink, hop, outcome)
        detail = {
            "hop": hop.hop,
            "state": hop.state.value,
            "refusing": capped_refusing(hop),
            "refusing_count": len(hop.refusing),
            "partial": hop.partial,
            "unexcused": list(hop.unexcused),
            "detail": capped_detail(hop),
            "enforcing": enforcing,
            "refused": refusing,
            "over_grant_accepted": accepted,
        }
        # Best effort, and ``defects=()``: a raise here would mask the refusal below, as in the
        # store preflight (vault BACKLOG #2260).
        await write_audit_soft(
            partial(
                store.record_audit,
                VAULT_PRIVILEGE_AUDIT_ACTION,
                actor=None,
                detail=json.dumps(detail),
            ),
            log=log,
            message="vault privilege preflight: failed to record the audit row",
            defects=(),
        )
    if refused:
        reason = vault_refusal_reason(refused, over_grant_accepted=over_grant_accepted)
        raise VaultPrivilegeError(f"{reason}; refusing to start")
    return hops
