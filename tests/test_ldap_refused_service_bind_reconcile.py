# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A service-account bind the directory refuses with invalidCredentials (49) is a configuration
refusal to the session reconciler, not an outage (BACKLOG #3010, #3017 L3).

The refusal's own text tells the operator to fix ``[auth].ad_bind_dn`` and its password. Read as an
outage, the reconciler would page only once the run of outage passes reached
``[auth].ad_reconcile_outage_passes``, although a wrong or expired service password, or a locked
service account, recurs on every pass while it lasts. It now reads as ``MISCONFIGURED``, which
alerts on every pass, like a bind refused with a code that names its DN. Neither reading strikes or
revokes.

The controls: an outage code on the same bind, and 49 on an operation that is not a bind, still
read as the directory not answering.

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
    ("operation", "code", "bind", "configuration"),
    [
        pytest.param("service-account bind", RESULT_INVALID_CREDENTIALS, True, True, id="bind-49"),
        pytest.param("service-account bind", RESULT_INVALID_DN_SYNTAX, True, True, id="bind-34"),
        # THE CONTROLS: codes that judged nothing, and 49 on an operation that is not a bind.
        pytest.param("service-account bind", RESULT_UNAVAILABLE, True, False, id="bind-52"),
        pytest.param(
            "service-account bind", RESULT_STRONGER_AUTH_REQUIRED, True, False, id="bind-8"
        ),
        pytest.param("service-account bind", None, True, False, id="bind-no-code"),
        pytest.param("user search", RESULT_INVALID_CREDENTIALS, False, False, id="search-49"),
        pytest.param("user bind", RESULT_BUSY, False, False, id="user-bind-51"),
    ],
)
def test_a_refused_bind_reads_as_a_configuration_refusal(
    operation: str, code: int | None, bind: bool, configuration: bool
) -> None:
    """RED before the fix for ``bind-49``: the refusal read as the directory being unavailable."""
    refusal = ldap_module._unanswered(operation, code, bind=bind)
    assert refusal.configuration is configuration
    reads_configuration = "the engine reads it as a fault in the configuration" in str(refusal)
    assert reads_configuration is configuration, str(refusal)


def test_the_configuration_reading_survives_a_copy_and_a_pickle() -> None:
    """``BaseException`` rebuilds from its message, then restores the attributes from its
    ``__dict__``, so the reading must live there."""
    refusal = ldap_module._unanswered("service-account bind", RESULT_INVALID_CREDENTIALS, bind=True)
    for clone in (copy.copy(refusal), pickle.loads(pickle.dumps(refusal))):
        assert isinstance(clone, LdapUnansweredError)
        assert clone.configuration is True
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
    ("code", "misconfigured"),
    [
        pytest.param(RESULT_INVALID_CREDENTIALS, True, id="49-invalidCredentials"),
        # THE CONTROL: an outage code on the same bind is still an outage.
        pytest.param(RESULT_UNAVAILABLE, False, id="52-unavailable"),
    ],
)
async def test_a_refused_service_bind_pages_on_every_pass_and_never_revokes(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: int,
    misconfigured: bool,
) -> None:
    """Through the real authenticator and the real reconciler. Three signed-in accounts, and a
    service bind the directory refuses on every pass.

    RED before the fix for 49: each pass was a plain outage, which paged only once the run reached
    ``[auth].ad_reconcile_outage_passes``."""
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
        expected = ProbeOutcome.MISCONFIGURED if misconfigured else ProbeOutcome.UNAVAILABLE
        assert (await service._probe_principal(user)).outcome is expected

        sink = _Sink()
        for n in range(1, passes + 1):
            plan = await _pass(service, sink)
            assert plan.revocations == ()
            if misconfigured:
                assert plan.aborted == MISCONFIGURED_ABORT
                assert plan.outage_passes == 0
            else:
                assert plan.directory_outage
                assert plan.outage_passes == n
        assert await _alive(service, tokens) == set(names)
        assert await _audited(store, "auth.ad_session_revoked") == []
        refused = await _audited(store, "auth.ad_reconcile_misconfigured")
        assert len(refused) == (passes if misconfigured else 0)
        # The directory's diagnostic text reaches no row, page or log line.
        assert all(_LEAK not in str(dict(r)["detail"]) for r in refused)
        assert all(_LEAK not in str(e[2].get("detail", "")) for e in sink.events)
        assert _LEAK not in caplog.text  # formatted records, tracebacks included
        pages = [e[1] for e in sink.events if e[0] == "ad_reconcile_aborted"]
        if misconfigured:
            assert pages == ["directory-reconciler-service-bind"] * passes
            alert = service.directory_reconcile_misconfigured
            assert alert is not None
            # The setting a refused bind points at leads the message, inside the store's
            # 200-character cut of an alert instance's reason.
            assert "[auth].ad_bind_dn" in alert[:200] and "password" in alert[:200], alert
            assert "never revoked while the refusal lasts" in alert[:200], alert
        else:
            outage = [e[2]["reason"] for e in sink.events if e[1] == "directory-reconciler-outage"]
            assert pages == ["directory-reconciler-outage"] and outage == [OUTAGE_ABORT]
            assert service.directory_reconcile_misconfigured is None


async def test_a_refused_service_bind_still_pages_while_the_search_refusal_is_suspended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A notifier keys a suspend on the alert's type and source. An operator who suspends the
    search refusal's page, for a deleted group base, must still be paged when the service password
    then expires, so the refused service bind pages under its own source.

    RED before the fix: the refused bind paged under the search refusal's source, which the
    suspend muted."""
    names = ["user00", "user01"]
    async with _signed_in_estate(monkeypatch, names) as (_directory, service, _store, _tokens):
        _refuse_the_service_bind(monkeypatch, RESULT_INVALID_CREDENTIALS)
        transport = _RecordingTransport("t")
        sink = NotifierAlertSink([transport], realert_seconds=0.0)
        sink.suspend(
            "ad_reconcile_aborted", "directory-reconciler-misconfigured", until=time.time() + 3600
        )
        plan = await _pass(service, sink)
        assert plan.aborted == MISCONFIGURED_ABORT
        # THE CONTROL: the suspend mutes what it names, a search refusal's page.
        sink.ad_reconcile_aborted(
            "directory-reconciler-misconfigured",
            reason=MISCONFIGURED_ABORT,
            probed=1,
            detail="search refused",
        )
        await _drain(sink)
        assert [
            (e["connection"], e["reason"])
            for e in transport.events
            if e["type"] == "ad_reconcile_aborted"
        ] == [("directory-reconciler-service-bind", MISCONFIGURED_ABORT)]


async def test_a_suspended_refused_service_bind_pages_again_after_the_bind_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An operator suspends the refused bind's page, the bind then recovers without a restart,
    as when a lockout ends, and 49 comes back inside the suspend window. The recovery resolves the
    instance, as the outage's clear resolves the outage's, and a resolve drops the suspend, so the
    second refusal pages.

    RED before the fix: nothing resolved the refused bind's instance, so the suspend stood and the
    second refusal paged nobody."""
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
            assert first.aborted == MISCONFIGURED_ABORT and first.refused_bind
            assert not first.service_bind_clear  # the pass that pages is no evidence of a clear
            await _settle(sink)
            [opened] = await store.list_active_alert_instances(allowed_channels=None)
            assert (opened.event_type, opened.connection) == (
                "ad_reconcile_aborted",
                "directory-reconciler-service-bind",
            )
            until = time.time() + 3600
            audit = AuditAppend("alert_suspend", actor="operator", detail=None)
            assert await store.suspend_alert_instance(opened.id, until=until, audit=audit)
            sink.suspend(opened.event_type, opened.connection, until=until)
            # THE CONTROL: with no recovery between, the suspend mutes the refusal's next page.
            muted = await _pass(service, sink)
            assert muted.aborted == MISCONFIGURED_ABORT and not muted.service_bind_clear
            await _drain(sink)

            monkeypatch.setattr(ldap3, "Connection", answering)  # the bind recovers
            back = await _pass(service, sink)
            assert back.aborted is None and back.service_bind_clear
            await _settle(sink)
            assert await store.list_active_alert_instances(allowed_channels=None) == []

            _refuse_the_service_bind(monkeypatch, RESULT_INVALID_CREDENTIALS)
            again = await _pass(service, sink)
            assert again.aborted == MISCONFIGURED_ABORT and not again.service_bind_clear
            await _drain(sink)
            assert [
                e["connection"] for e in transport.events if e["type"] == "ad_reconcile_aborted"
            ] == ["directory-reconciler-service-bind"] * 2, "the second refusal paged nobody"
        finally:
            await _settle(sink)  # no state write may outlive the store


@pytest.mark.parametrize(
    ("paged", "outcomes", "cleared"),
    [
        pytest.param(True, [ProbeOutcome.PRESENT], True, id="paged-then-judged"),
        # THE CONTROLS: a process that never paged, a pass that judged nothing, a pass whose only
        # rows are id-less, and a pass that judged an account beside a refused bind.
        pytest.param(False, [ProbeOutcome.PRESENT], False, id="never-paged"),
        pytest.param(True, [ProbeOutcome.REFERRED], False, id="referred-only"),
        pytest.param(True, ["search"], False, id="refused-search-only"),
        pytest.param(True, [ProbeOutcome.UNAVAILABLE], False, id="unavailable-only"),
        pytest.param(True, [ProbeOutcome.UNKEYED], False, id="unkeyed-only"),
        pytest.param(True, ["bind", ProbeOutcome.PRESENT], False, id="bind-beside-an-answer"),
    ],
)
async def test_the_service_bind_clear_needs_a_page_and_a_judged_account_and_no_refused_bind(
    monkeypatch: pytest.MonkeyPatch, paged: bool, outcomes: list[Any], cleared: bool
) -> None:
    """``service_bind_clear`` is set only once this process has paged a refused bind, and then
    only on a pass with no refused bind that judged an account."""
    probes = [
        Probe(f"u{n}", f"user{n}", ProbeOutcome.MISCONFIGURED, refused_bind=o == "bind")
        if o in ("bind", "search")
        else Probe(f"u{n}", f"user{n}", o)
        for n, o in enumerate(outcomes)
    ]
    plan = plan_pass(
        probes,
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=3,
        max_absolute=10,
        max_fraction=0.5,
    )
    async with _signed_in_estate(monkeypatch, ["user00"]) as (_directory, service, _s, _t):
        service._reconcile_service_bind_paged = paged
        assert service._note_service_bind(plan).service_bind_clear is cleared


@pytest.mark.parametrize(
    ("bind", "search", "sources"),
    [
        pytest.param(True, False, ["directory-reconciler-service-bind"], id="bind"),
        # THE CONTROLS: a refused search keeps its source, and a pass with both raises both.
        pytest.param(False, True, ["directory-reconciler-misconfigured"], id="search"),
        pytest.param(
            True,
            True,
            ["directory-reconciler-service-bind", "directory-reconciler-misconfigured"],
            id="both",
        ),
    ],
)
@pytest.mark.parametrize("answered", [False, True], ids=["aborted", "beside-an-answer"])
def test_each_refusal_raises_under_its_own_source(
    bind: bool, search: bool, sources: list[str], answered: bool
) -> None:
    """A refused service bind raises under ``directory-reconciler-service-bind`` and a refused
    search under ``directory-reconciler-misconfigured``, on an aborted pass and on one that judged
    another account."""
    probes = [
        Probe(f"u{n}", f"user{n}", ProbeOutcome.MISCONFIGURED, refused_bind=refused)
        for n, refused in enumerate([True] * bind + [False] * search)
    ]
    if answered:
        probes.append(Probe("ok", "ok", ProbeOutcome.PRESENT))
    plan = plan_pass(
        probes,
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=3,
        max_absolute=10,
        max_fraction=0.5,
    )
    assert (plan.refused_bind, plan.refused_search) == (bind, search)
    assert (plan.aborted == MISCONFIGURED_ABORT) is not answered
    sink = _Sink()
    _alert_reconcile_plan(plan, _AUTH, sink)  # type: ignore[arg-type]
    assert [e[1] for e in sink.events if e[0] == "ad_reconcile_aborted"] == sources
