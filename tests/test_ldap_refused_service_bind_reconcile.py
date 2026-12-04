# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A service-account bind the directory refuses pages on every reconcile pass that meets it, under
its own source, in addition to everything it already paged (BACKLOG #8161, #3010, #3017 L3).

A bind refused with invalidCredentials (49) is still read as the directory not being reached: it
counts toward the lasting outage's page and an account's unreached window, as it always did. A bind
refused with a configuration code still reads as misconfigured. On top of either, the pass pages
``directory-reconciler-service-bind``, whose text names ``[auth].ad_bind_dn`` and its password,
because a wrong or expired service password or a locked service account recurs on every pass while
it lasts. Neither reading strikes or revokes. tests/test_ldap_refused_service_bind_outage_pages.py
holds the sequences that show no page ``origin/main`` raises is lost.

The controls: an outage code on the same bind, and 49 on an operation that is not the service
bind, set nothing.

Synthetic data only; nothing here touches PHI.
"""

from __future__ import annotations

import copy
import logging
import pickle
import time
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest
from ldap3.core.results import (
    RESULT_BUSY,
    RESULT_INVALID_CREDENTIALS,
    RESULT_INVALID_DN_SYNTAX,
    RESULT_STRONGER_AUTH_REQUIRED,
    RESULT_UNAVAILABLE,
)

from messagefoundry.api.app import _MISCONFIGURED_ALERT_SOURCE as _MISCONFIGURED
from messagefoundry.api.app import _OUTAGE_ALERT_SOURCE as _OUTAGE
from messagefoundry.api.app import _SERVICE_BIND_ALERT_SOURCE as _SERVICE_BIND
from messagefoundry.api.app import _alert_reconcile_plan
from messagefoundry.auth import ldap as ldap_module
from messagefoundry.auth.ldap import LdapUnansweredError
from messagefoundry.auth.reconcile import (
    MISCONFIGURED_ABORT,
    OUTAGE_ABORT,
    Probe,
    ProbeOutcome,
    plan_pass,
)
from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
from messagefoundry.store.store import AuditAppend
from tests.test_ad_user_account_control import (
    _AUTH,
    _alive,
    _audited,
    _pass,
    _settings,
    _settle,
    _signed_in_estate,
)
from tests.test_alert_sinks import _drain, _RecordingTransport
from tests.test_approval_requester_recheck import _Sink

#: The service account the estate's settings bind as.
_SERVICE_DN = _settings().ad_bind_dn

#: Stands for the diagnostic text a directory sends with a refused bind. It must never reach an
#: audit row, an alert or a log line.
_LEAK = "80090308: LdapErr: synthetic-leak-refused-bind"


@pytest.fixture(autouse=True)
def _fresh_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test sees its own once-per-process warnings."""
    monkeypatch.setattr(ldap_module, "_object_guid_shapes_warned", set())


@pytest.mark.parametrize(
    ("operation", "code", "bind", "configuration", "refused_bind"),
    [
        pytest.param(
            "service-account bind", RESULT_INVALID_CREDENTIALS, True, False, True, id="bind-49"
        ),
        pytest.param(
            "service-account bind", RESULT_INVALID_DN_SYNTAX, True, True, True, id="bind-34"
        ),
        # THE CONTROLS: codes that judged nothing, and 49 on an operation that is not a bind.
        pytest.param("service-account bind", RESULT_UNAVAILABLE, True, False, False, id="bind-52"),
        pytest.param(
            "service-account bind",
            RESULT_STRONGER_AUTH_REQUIRED,
            True,
            False,
            False,
            id="bind-8",
        ),
        pytest.param("service-account bind", None, True, False, False, id="bind-no-code"),
        pytest.param(
            "user search", RESULT_INVALID_CREDENTIALS, False, False, False, id="search-49"
        ),
        pytest.param("user bind", RESULT_BUSY, False, False, False, id="user-bind-51"),
    ],
)
def test_a_refused_bind_is_marked_and_keeps_its_reading(
    operation: str, code: int | None, bind: bool, configuration: bool, refused_bind: bool
) -> None:
    """A refused service bind is marked, and its code still decides the reading: 49 is not a
    configuration code, so it keeps reading as the directory being unavailable."""
    refusal = ldap_module._unanswered(operation, code, bind=bind)
    assert refusal.configuration is configuration
    assert refusal.refused_bind is refused_bind
    reads_configuration = "the engine reads it as a fault in the configuration" in str(refusal)
    assert reads_configuration is configuration, str(refusal)
    if code == RESULT_INVALID_CREDENTIALS and bind:
        assert "reads the directory as unavailable until it is fixed" in str(refusal)


def test_the_refused_bind_mark_survives_a_copy_and_a_pickle() -> None:
    """``BaseException`` rebuilds from its message, then restores the attributes from its
    ``__dict__``, so the mark must live there."""
    refusal = ldap_module._unanswered("service-account bind", RESULT_INVALID_CREDENTIALS, bind=True)
    for clone in (copy.copy(refusal), pickle.loads(pickle.dumps(refusal))):
        assert isinstance(clone, LdapUnansweredError)
        assert clone.refused_bind is True and clone.configuration is False
        assert (str(clone), clone.code) == (str(refusal), RESULT_INVALID_CREDENTIALS)


def _refuse_the_service_bind(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    """Over the estate's ldap3 double, end the service account's bind with ``code``, as ldap3
    leaves a refused bind: ``bind()`` answers ``False`` and the result carries the code."""
    base = ldap3.Connection

    class Refusing(base):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            # A refused bind's socket is closed without an unbind; the estate's double has none.
            self.strategy = SimpleNamespace(close=lambda: None)

        def bind(self) -> bool:
            if self._bind_dn == _SERVICE_DN:
                self.result = {
                    "result": code,
                    "description": "x",
                    "message": _LEAK,
                    "dn": _LEAK,
                    "type": "bindResponse",
                }
                return False
            return bool(super().bind())

    monkeypatch.setattr(ldap3, "Connection", Refusing)


@pytest.mark.parametrize(
    ("code", "refused"),
    [
        pytest.param(RESULT_INVALID_CREDENTIALS, True, id="49-invalidCredentials"),
        # THE CONTROL: an outage code on the same bind is an outage and nothing more.
        pytest.param(RESULT_UNAVAILABLE, False, id="52-unavailable"),
    ],
)
async def test_a_refused_service_bind_pages_on_every_pass_beside_the_outage(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: int,
    refused: bool,
) -> None:
    """Through the real authenticator and the real reconciler. Three signed-in accounts, and a
    service bind the directory refuses on every pass. Each pass is an outage pass, as it always
    was, so the outage pages once the run reaches ``[auth].ad_reconcile_outage_passes``; a bind
    refused with 49 also pages under its own source on every pass."""
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    names = ["user00", "user01", "user02"]
    outage_passes = 2
    passes = 4
    async with _signed_in_estate(monkeypatch, names, ad_reconcile_outage_passes=outage_passes) as (
        _directory,
        service,
        store,
        tokens,
    ):
        _refuse_the_service_bind(monkeypatch, code)
        user = await store.get_user_by_username(names[0])
        assert user is not None
        probe = await service._probe_principal(user)
        assert (probe.outcome, probe.refused_bind) == (ProbeOutcome.UNAVAILABLE, refused)

        sink = _Sink()
        for n in range(1, passes + 1):
            plan = await _pass(service, sink)
            assert plan.revocations == ()
            assert plan.directory_outage and plan.outage_passes == n
            assert plan.refused_bind is refused
        assert await _alive(service, tokens) == set(names)
        assert await _audited(store, "auth.ad_session_revoked") == []
        assert await _audited(store, "auth.ad_reconcile_misconfigured") == []
        # The directory's diagnostic text reaches no page or log line.
        assert all(_LEAK not in str(e[2].get("detail", "")) for e in sink.events)
        assert _LEAK not in caplog.text  # formatted records, tracebacks included
        pages = [e[1] for e in sink.events if e[0] == "ad_reconcile_aborted"]
        outage = [e[2]["reason"] for e in sink.events if e[1] == _OUTAGE]
        assert outage == [OUTAGE_ABORT], "the outage did not page as it does on main"
        assert pages.count(_SERVICE_BIND) == (passes if refused else 0)
        assert service.directory_reconcile_misconfigured is None
        if refused:
            [detail] = {e[2]["detail"] for e in sink.events if e[1] == _SERVICE_BIND}
            # The setting a refused bind points at leads the text, and the whole text fits the
            # store's 200-character cut of an alert instance's reason.
            assert "[auth].ad_bind_dn" in detail and "password" in detail, detail
            assert len(detail) <= 200, len(detail)


async def test_a_refused_service_bind_still_pages_while_the_search_refusal_is_suspended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A notifier keys a suspend on the alert's type and source. An operator who suspends the
    search refusal's page, for a deleted group base, must still be paged when the service password
    then expires, so the refused service bind pages under its own source."""
    names = ["user00", "user01"]
    async with _signed_in_estate(monkeypatch, names) as (_directory, service, _store, _tokens):
        _refuse_the_service_bind(monkeypatch, RESULT_INVALID_CREDENTIALS)
        transport = _RecordingTransport("t")
        sink = NotifierAlertSink([transport], realert_seconds=0.0)
        sink.suspend("ad_reconcile_aborted", _MISCONFIGURED, until=time.time() + 3600)
        plan = await _pass(service, sink)
        assert plan.directory_outage and plan.refused_bind
        # THE CONTROL: the suspend mutes what it names, a search refusal's page.
        sink.ad_reconcile_aborted(
            _MISCONFIGURED, reason=MISCONFIGURED_ABORT, probed=1, detail="search refused"
        )
        await _drain(sink)
        assert [
            (e["connection"], e["reason"])
            for e in transport.events
            if e["type"] == "ad_reconcile_aborted"
        ] == [(_SERVICE_BIND, MISCONFIGURED_ABORT)]


async def test_a_suspended_refused_service_bind_pages_again_after_the_bind_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An operator suspends the refused bind's page, the bind then recovers without a restart,
    as when a lockout ends, and 49 comes back inside the suspend window. The recovery resolves the
    instance, as the outage's clear resolves the outage's, and a resolve drops the suspend, so the
    second refusal pages."""
    names = ["user00", "user01"]
    async with _signed_in_estate(monkeypatch, names) as (_directory, service, store, _tokens):
        answering = ldap3.Connection
        transport = _RecordingTransport("t")
        # No cooldown, so the suspend alone decides; the store holds the instance the operator
        # suspends, as the API's suspend route reads it.
        sink = NotifierAlertSink([transport], store=store, realert_seconds=0.0)
        try:
            _refuse_the_service_bind(monkeypatch, RESULT_INVALID_CREDENTIALS)
            first = await _pass(service, sink)
            assert first.directory_outage and first.refused_bind
            assert not first.service_bind_clear  # the pass that pages is no evidence of a clear
            await _settle(sink)
            [opened] = await store.list_active_alert_instances(allowed_channels=None)
            assert (opened.event_type, opened.connection) == ("ad_reconcile_aborted", _SERVICE_BIND)
            until = time.time() + 3600
            audit = AuditAppend("alert_suspend", actor="operator", detail=None)
            assert await store.suspend_alert_instance(opened.id, until=until, audit=audit)
            sink.suspend(opened.event_type, opened.connection, until=until)
            # THE CONTROL: with no recovery between, the suspend mutes the refusal's next page.
            muted = await _pass(service, sink)
            assert muted.refused_bind and not muted.service_bind_clear
            await _drain(sink)

            monkeypatch.setattr(ldap3, "Connection", answering)  # the bind recovers
            back = await _pass(service, sink)
            assert back.aborted is None and back.service_bind_clear
            await _settle(sink)
            assert await store.list_active_alert_instances(allowed_channels=None) == []

            _refuse_the_service_bind(monkeypatch, RESULT_INVALID_CREDENTIALS)
            again = await _pass(service, sink)
            assert again.refused_bind and not again.service_bind_clear
            await _drain(sink)
            # Three failed probes of each account's last four also page each as unreached, as on
            # main; only the refused bind's own pages are counted here.
            assert [
                e["connection"] for e in transport.events if e["connection"] == _SERVICE_BIND
            ] == [_SERVICE_BIND] * 2, "the second refusal paged nobody"
        finally:
            await _settle(sink)  # no state write may outlive the store


def _probe(n: int, kind: Any) -> Probe:
    """A probe of account ``n``: ``"bind49"`` a service bind refused with 49, ``"bind34"`` one
    refused for its DN, ``"search"`` a search refused for its base, or a plain outcome."""
    if kind == "bind49":
        return Probe(f"u{n}", f"user{n}", ProbeOutcome.UNAVAILABLE, refused_bind=True)
    if kind == "bind34":
        return Probe(f"u{n}", f"user{n}", ProbeOutcome.MISCONFIGURED, refused_bind=True)
    if kind == "search":
        return Probe(f"u{n}", f"user{n}", ProbeOutcome.MISCONFIGURED)
    return Probe(f"u{n}", f"user{n}", kind)


def _plan(kinds: list[Any]) -> Any:
    return plan_pass(
        [_probe(n, k) for n, k in enumerate(kinds)],
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=3,
        max_absolute=10,
        max_fraction=0.5,
    )


@pytest.mark.parametrize(
    ("paged", "outcomes", "cleared"),
    [
        pytest.param(True, [ProbeOutcome.PRESENT], True, id="paged-then-judged"),
        # A pass that reached the directory with no refused bind, as the outage's clear reads it.
        pytest.param(True, [ProbeOutcome.REFERRED], True, id="referred-only"),
        pytest.param(True, ["search"], True, id="refused-search-only"),
        # THE CONTROLS: a process that never paged, passes that did not reach the directory, a
        # pass whose only rows are id-less, and passes that met a refused bind.
        pytest.param(False, [ProbeOutcome.PRESENT], False, id="never-paged"),
        pytest.param(True, [ProbeOutcome.UNAVAILABLE], False, id="unavailable-only"),
        pytest.param(True, [ProbeOutcome.FAULT], False, id="fault-only"),
        pytest.param(True, [ProbeOutcome.UNKEYED], False, id="unkeyed-only"),
        pytest.param(True, ["bind49", ProbeOutcome.PRESENT], False, id="bind-beside-an-answer"),
        pytest.param(True, ["bind34", ProbeOutcome.PRESENT], False, id="dn-beside-an-answer"),
    ],
)
async def test_the_service_bind_clear_needs_a_page_a_reach_and_no_refused_bind(
    monkeypatch: pytest.MonkeyPatch, paged: bool, outcomes: list[Any], cleared: bool
) -> None:
    """``service_bind_clear`` is set only once this process has paged a refused bind, and then
    only on a pass with no refused bind that reached the directory (``plan.reached_directory``)."""
    plan = _plan(outcomes)
    async with _signed_in_estate(monkeypatch, ["user00"]) as (_directory, service, _s, _t):
        service._reconcile_service_bind_paged = paged
        assert service._note_service_bind(plan).service_bind_clear is cleared


@pytest.mark.parametrize(
    ("kinds", "sources"),
    [
        pytest.param(["bind49"], [_SERVICE_BIND], id="bind-49"),
        pytest.param(["bind34"], [_MISCONFIGURED, _SERVICE_BIND], id="bind-34"),
        # THE CONTROLS: a refused search keeps its source alone, and a pass with both raises both.
        pytest.param(["search"], [_MISCONFIGURED], id="search"),
        pytest.param(["bind49", "search"], [_MISCONFIGURED, _SERVICE_BIND], id="both"),
    ],
)
@pytest.mark.parametrize("answered", [False, True], ids=["aborted", "beside-an-answer"])
def test_the_refused_bind_page_is_added_to_what_the_pass_raised(
    kinds: list[str], sources: list[str], answered: bool
) -> None:
    """A refused service bind raises under ``directory-reconciler-service-bind`` on every shape of
    pass, an outage-shaped one included, beside the configuration refusal's page where its code
    raises that, never in place of it."""
    plan = _plan(kinds + ([ProbeOutcome.PRESENT] if answered else []))
    assert plan.refused_bind is any(k.startswith("bind") for k in kinds)
    sink = _Sink()
    _alert_reconcile_plan(plan, _AUTH, sink)  # type: ignore[arg-type]
    assert [e[1] for e in sink.events if e[0] == "ad_reconcile_aborted"] == sources
