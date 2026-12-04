# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A service-account bind the directory refuses with invalidCredentials (49) still pages as the
directory being unreachable, whatever else it pages (BACKLOG #8161).

Each test here runs a sequence of reconcile passes through the real auth service and a notifier
sink with alert state, and asserts that the lasting outage's page, or an unreached account's,
reaches the transport. The sequences use only APIs that predate BACKLOG #8161, so the same file
runs unchanged on the engine from before it, where every assertion holds too. The service bind's
own page is added on top of these and must take none of them away.

``K`` is ``[auth].ad_reconcile_outage_passes``. Synthetic data only; nothing here touches PHI.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import pytest
from ldap3.core.results import (
    RESULT_INVALID_CREDENTIALS,
    RESULT_INVALID_DN_SYNTAX,
    RESULT_NO_SUCH_OBJECT,
)

from messagefoundry.api.app import _OUTAGE_ALERT_SOURCE as _OUTAGE
from messagefoundry.api.app import _UNREACHED_ALERT_SOURCE, _alert_reconcile_plan
from messagefoundry.auth import ldap as ldap_module
from messagefoundry.auth.ldap import LdapReferralError
from messagefoundry.auth.service import AuthService
from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
from messagefoundry.store.store import AuditAppend, MessageStore
from tests.test_ad_user_account_control import (
    _open_alerts,
    _pass,
    _settings,
    _settle,
    _signed_in_estate,
)
from tests.test_alert_sinks import _drain, _RecordingTransport

K = 3
_UNREACHED = f"{_UNREACHED_ALERT_SOURCE}:"


def _refused_bind() -> Exception:
    """What the directory layer raises for a service bind refused with 49."""
    return ldap_module._unanswered("service-account bind", RESULT_INVALID_CREDENTIALS, bind=True)


def _refused_bind_dn() -> Exception:
    """What it raises for a service bind refused with invalidDNSyntax (34)."""
    return ldap_module._unanswered("service-account bind", RESULT_INVALID_DN_SYNTAX, bind=True)


def _refused_search() -> Exception:
    """What it raises for a user search refused with noSuchObject (32), as a deleted base is."""
    return ldap_module._unanswered("user search", RESULT_NO_SUCH_OBJECT)


def _referral() -> Exception:
    return LdapReferralError("AD referred the user search to another server")


class _Directory:
    """Over the estate's authenticator: per account, what its next probe meets. An account with
    no entry is answered by the estate's double, PRESENT."""

    def __init__(self, service: AuthService, monkeypatch: pytest.MonkeyPatch) -> None:
        self.refusal: dict[str, Callable[[], Exception]] = {}
        self.everyone: Callable[[], Exception] | None = None
        ldap = service._ldap
        assert ldap is not None
        answer = ldap.probe_principal

        def probe(username: str, **kwargs: Any) -> Any:
            refuse = self.refusal.get(username, self.everyone)
            if refuse is not None:
                raise refuse()
            return answer(username, **kwargs)

        monkeypatch.setattr(ldap, "probe_principal", probe)


def _sink(store: MessageStore, transport: _RecordingTransport, cooldown: float = 0.0) -> Any:
    return NotifierAlertSink([transport], store=store, realert_seconds=cooldown)


async def _suspend_everything_open(store: MessageStore, sink: NotifierAlertSink) -> None:
    """An operator suspends every open instance for an hour, as the API's suspend route does."""
    await _settle(sink)
    until = time.time() + 3600
    for instance in await store.list_active_alert_instances(allowed_channels=None):
        audit = AuditAppend("alert_suspend", actor="operator", detail=None)
        assert await store.suspend_alert_instance(instance.id, until=until, audit=audit)
        sink.suspend(instance.event_type, instance.connection, until=until)


def _pages(transport: _RecordingTransport, source: str) -> list[dict[str, Any]]:
    return [
        e
        for e in transport.events
        if e["type"] == "ad_reconcile_aborted" and str(e["connection"]).startswith(source)
    ]


@pytest.mark.parametrize(
    "recovery",
    [
        pytest.param(None, id="present"),
        pytest.param(_refused_search, id="refused-search-only"),
        pytest.param(_referral, id="referral-only"),
    ],
)
async def test_a_refusal_that_recovers_and_returns_under_a_suspend_pages_the_outage_again(
    monkeypatch: pytest.MonkeyPatch, recovery: Callable[[], Exception] | None
) -> None:
    """49 for K passes pages the outage. The operator suspends what is open. One pass reaches the
    directory, answered for every account, or only refused for a deleted search base, or only
    referred; each ends the outage run and resolves its instance, which drops the suspend. 49 for
    K more passes then pages the outage again."""
    names = ["user00", "user01"]
    settings = {"ad_reconcile_outage_passes": K}
    async with _signed_in_estate(monkeypatch, names, **settings) as (_d, service, store, _t):
        directory = _Directory(service, monkeypatch)
        transport = _RecordingTransport("t")
        sink = _sink(store, transport)
        try:
            directory.everyone = _refused_bind
            for _ in range(K):
                await _pass(service, sink)
            await _suspend_everything_open(store, sink)
            directory.everyone = recovery
            back = await _pass(service, sink)
            assert back.outage_clear
            await _settle(sink)
            directory.everyone = _refused_bind
            for _ in range(K):
                await _pass(service, sink)
        finally:
            await _settle(sink)
        await _drain(sink)
        assert len(_pages(transport, _OUTAGE)) == 2, "the returning outage paged nobody"


async def test_a_restart_inside_k_passes_still_pages_the_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """49 for K - 1 passes, the operator suspends whatever is open, the engine restarts, and 49
    lasts K more passes: the restarted process counts the run afresh and pages the outage."""
    names = ["user00", "user01"]
    settings = {"ad_reconcile_outage_passes": K}
    async with _signed_in_estate(monkeypatch, names, **settings) as (_d, service, store, _t):
        directory = _Directory(service, monkeypatch)
        directory.everyone = _refused_bind
        transport = _RecordingTransport("t")
        sink = _sink(store, transport)
        try:
            for _ in range(K - 1):
                await _pass(service, sink)
            await _suspend_everything_open(store, sink)
        finally:
            await _settle(sink)  # no state write may outlive the store
        await _drain(sink)

        restarted = AuthService(store, _settings(**settings), ldap=service._ldap)
        await restarted.initialize()
        after = _RecordingTransport("after")
        fresh = _sink(store, after)
        try:
            await fresh.prime_suspensions()
            for _ in range(K):
                await _pass(restarted, fresh)
        finally:
            await _settle(fresh)
        await _drain(fresh)
        assert len(_pages(after, _OUTAGE)) == 1, "the restarted process never paged the outage"


async def test_an_account_refused_beside_an_answered_one_pages_as_unreached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One account's service bind is refused with 49 on every pass while another's is answered,
    and the operator suspends whatever the first pass opened: once the refused account's window
    holds K failures it pages as unreached."""
    names = ["user00", "user01"]
    settings = {"ad_reconcile_outage_passes": K}
    async with _signed_in_estate(monkeypatch, names, **settings) as (_d, service, store, _t):
        directory = _Directory(service, monkeypatch)
        directory.refusal["user00"] = _refused_bind
        transport = _RecordingTransport("t")
        sink = _sink(store, transport)
        try:
            first = await _pass(service, sink)
            assert first.aborted is None
            await _suspend_everything_open(store, sink)
            for _ in range(K - 1):
                await _pass(service, sink)
        finally:
            await _settle(sink)
        await _drain(sink)
        assert [e["connection"] for e in _pages(transport, _UNREACHED)] == [
            f"{_UNREACHED}user00"
        ], "the refused account never paged as unreached"


async def test_a_long_cooldown_does_not_hold_back_the_outage_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Under a one-hour cooldown: a service bind refused for its DN pages, a pass recovers, and
    49 then lasts K passes. The outage has paged nothing yet, so its page goes out at once."""
    names = ["user00", "user01"]
    settings = {"ad_reconcile_outage_passes": K}
    async with _signed_in_estate(monkeypatch, names, **settings) as (_d, service, store, _t):
        directory = _Directory(service, monkeypatch)
        transport = _RecordingTransport("t")
        sink = _sink(store, transport, cooldown=3600.0)
        try:
            directory.everyone = _refused_bind_dn
            await _pass(service, sink)
            directory.everyone = None
            await _pass(service, sink)
            directory.everyone = _refused_bind
            for _ in range(K):
                await _pass(service, sink)
        finally:
            await _settle(sink)
        await _drain(sink)
        assert len(_pages(transport, _OUTAGE)) == 1, "the cooldown held back the outage page"


class _RaisingOnServiceBindSink(NotifierAlertSink):
    """A sink that breaks its never-raise contract on the refused service bind's page only. The
    source is spelled out rather than imported, so this file still runs on the engine from before
    BACKLOG #8161, where nothing pages under it, so there the test below fails on its floor."""

    raised = 0

    def ad_reconcile_aborted(self, name: str, *, reason: str, probed: int, detail: str) -> None:
        if name == "directory-reconciler-service-bind":
            self.raised += 1
            raise RuntimeError("synthetic sink fault")
        super().ad_reconcile_aborted(name, reason=reason, probed=probed, detail=detail)


async def test_a_sink_raising_on_the_service_bind_page_still_clears_the_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """49 for K passes pages the outage. The next pass reaches the directory for one account while
    the other's bind is still refused, so it clears the outage and also pages the refused bind. A
    sink that raises on that page must not cost the clear, which resolves the outage's instance."""
    names = ["user00", "user01"]
    settings = {"ad_reconcile_outage_passes": K}
    async with _signed_in_estate(monkeypatch, names, **settings) as (_d, service, store, _t):
        directory = _Directory(service, monkeypatch)
        transport = _RecordingTransport("t")
        sink = _RaisingOnServiceBindSink([transport], store=store, realert_seconds=0.0)

        escaped: list[RuntimeError] = []

        async def lifespan_pass() -> Any:
            # The lifespan loop catches what the alerting raises; record it rather than hide it.
            plan = await service.reconcile_directory_sessions()
            try:
                _alert_reconcile_plan(plan, service, sink)
            except RuntimeError as exc:
                escaped.append(exc)
            return plan

        outage = ("ad_reconcile_aborted", _OUTAGE)
        try:
            directory.everyone = _refused_bind
            for _ in range(K):
                await lifespan_pass()
            await _settle(sink)
            assert outage in await _open_alerts(store), "the outage never opened"
            directory.everyone = None
            directory.refusal["user00"] = _refused_bind
            raised_before = sink.raised
            back = await lifespan_pass()
            assert back.outage_clear
            assert sink.raised > raised_before, "the back pass never raised on the service bind"
        finally:
            await _settle(sink)
        await _drain(sink)
        assert len(_pages(transport, _OUTAGE)) == 1
        assert outage not in await _open_alerts(store), "the outage's clear was lost"
        assert escaped == [], "a sink fault on the service bind's page escaped the alerting"
