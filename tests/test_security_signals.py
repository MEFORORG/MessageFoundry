# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The security-signal rule layer over the audit stream (vault BACKLOG #2613).

Each detector has a test that fires it and a control that does not. The tap is exercised through a
real SQLite store, so the rows reach the detector the way production rows do: after the commit,
through the off-box tee."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import socket
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from messagefoundry.api import app as app_module
from messagefoundry.auth.audit_visibility import DIRECTORY_LOCKED_REFUSAL_DETAIL
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.settings import (
    _ALERT_CONTROL_EVENT_TYPES,
    _ALERT_EVENT_TYPES,
    _SECURITY_SIGNAL_COUNTS,
    AlertsSettings,
    AuthSettings,
    ClusterSettings,
    _security_signal_loosenings,
)
from messagefoundry.connection_names import inbound_record_name
from messagefoundry.pipeline import security_signals
from messagefoundry.pipeline.alert_sinks import _AUTO_RESOLVE, NotifierAlertSink
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.security_signals import (
    _DIRECTORY_LOCKED_DETAIL,
    MAX_SUBJECT_ALERTS,
    MAX_SUBJECTS,
    SECURITY_SIGNAL_TYPES,
    SecuritySignalDetector,
    SecuritySignalThresholds,
    install_security_signals,
)
from messagefoundry.store import audit_tee
from messagefoundry.store.store import MessageStore
from messagefoundry.transports import admission
from messagefoundry.transports.admission import (
    ListenerAdmission,
    add_refusal_observer,
    remove_refusal_observer,
)
from messagefoundry.transports.dicom import DicomScpSource
from messagefoundry.transports.receipt import receipt_handler


class _Sink(LoggingAlertSink):
    """Records each security signal as ``(signal, subject, count, detail)``."""

    def __init__(self) -> None:
        self.signals: list[tuple[str, str, int, str]] = []

    def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
        self.signals.append((signal, name, count, detail))


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _thresholds(**overrides: Any) -> SecuritySignalThresholds:
    return dataclasses.replace(
        SecuritySignalThresholds.from_settings(AlertsSettings()), **overrides
    )


def _detector(**thresholds: Any) -> tuple[SecuritySignalDetector, _Sink, _Clock]:
    sink, clock = _Sink(), _Clock()
    return (
        SecuritySignalDetector(sink, _thresholds(**thresholds), clock=clock),
        sink,
        clock,
    )


def _rows(
    det: SecuritySignalDetector,
    action: str,
    n: int,
    *,
    actor: str | None = "alice",
    client: str | None = "10.1.2.3",
    detail: str | None = None,
) -> None:
    for _ in range(n):
        det.observe(action, actor, None, client, detail)


# --- the six detectors ----------------------------------------------------------------------------


def test_signin_failure_burst_fires_per_address_and_never_names_the_typed_username() -> None:
    det, sink, _ = _detector(signin_failures=5)
    _rows(det, "auth.login_failed", 5, actor="hunter2-typed-in-the-name-box")
    ((signal, subject, count, detail),) = sink.signals
    assert (signal, subject, count) == ("signin_failure_burst", "signin:10.1.2.3", 5)
    assert "hunter2" not in subject and "hunter2" not in detail


def test_signin_failures_spread_across_addresses_do_not_fire() -> None:
    det, sink, _ = _detector(signin_failures=5)
    for i in range(20):
        det.observe("auth.login_failed", "alice", None, f"10.0.0.{i}", None)
    assert sink.signals == []


def test_signin_failures_spread_over_time_do_not_fire() -> None:
    det, sink, clock = _detector(signin_failures=5, window_seconds=60)
    for _ in range(12):
        _rows(det, "auth.login_failed", 1)
        clock.now += 15  # four per window, never five
    assert sink.signals == []


def test_access_denied_burst_counts_all_three_refusals_for_one_account() -> None:
    det, sink, _ = _detector(denials=6)
    for action in ("auth.permission_denied", "auth.channel_denied", "auth.mfa_denied") * 2:
        det.observe(action, "mallory", None, "10.9.9.9", json.dumps({"path": "/x"}))
    assert [(s, n, c) for s, n, c, _d in sink.signals] == [
        ("access_denied_burst", "account:mallory", 6)
    ]


def test_denials_below_the_threshold_do_not_fire() -> None:
    det, sink, _ = _detector(denials=6)
    _rows(det, "auth.permission_denied", 5, actor="mallory")
    _rows(det, "auth.permission_denied", 5, actor="bob")
    assert sink.signals == []


def test_body_view_burst_fires_and_restarts_its_count() -> None:
    det, sink, _ = _detector(body_views=4)
    _rows(det, "message_body_view", 4, detail=json.dumps({"message_id": "m-secret"}))
    _rows(det, "message_body_view", 3)
    ((signal, subject, count, detail),) = sink.signals
    assert (signal, subject, count) == ("body_view_burst", "account:alice", 4)
    assert "m-secret" not in detail  # never a message id
    _rows(det, "message_body_view", 1)
    assert len(sink.signals) == 2


def test_bulk_export_fires_on_one_large_export() -> None:
    det, sink, _ = _detector(export_messages=1000)
    det.observe("messages_export", "alice", None, None, json.dumps({"selected": 1000}))
    assert [(s, n, c) for s, n, c, _d in sink.signals] == [("bulk_export", "account:alice", 1000)]


def test_bulk_export_sums_one_accounts_exports_over_the_window() -> None:
    det, sink, clock = _detector(export_messages=1000, window_seconds=60)
    det.observe("messages_export", "alice", None, None, json.dumps({"selected": 999}))
    det.observe("messages_export", "bob", None, None, json.dumps({"selected": 999}))
    clock.now += 61
    det.observe("messages_export", "alice", None, None, json.dumps({"selected": 600}))
    assert sink.signals == []  # the controls: other accounts, and an export past the window
    det.observe("messages_export", "alice", None, None, json.dumps({"selected": 400}))
    assert [(s, n, c) for s, n, c, _d in sink.signals] == [("bulk_export", "account:alice", 1000)]


@pytest.mark.parametrize(
    ("action", "detail"),
    [
        ("message_body_view", json.dumps({"message_id": "m1"})),
        ("attachment_download", None),
        ("outbound.read", json.dumps({"message_id": "m1", "count": 2})),
        ("response.read", json.dumps({"message_id": "m1", "count": 1, "body": True})),
    ],
)
def test_every_stored_body_read_counts_toward_body_view_burst(
    action: str, detail: str | None
) -> None:
    det, sink, _ = _detector(body_views=3)
    _rows(det, action, 3, detail=detail)
    assert [s for s, _n, _c, _d in sink.signals] == ["body_view_burst"]


@pytest.mark.parametrize(
    ("action", "detail"),
    [
        ("outbound.read", json.dumps({"message_id": "m1", "count": 0})),
        ("response.read", json.dumps({"message_id": "m1", "count": 3, "body": False})),
        ("response.read", json.dumps({"message_id": "m1", "count": 0, "body": True})),
    ],
)
def test_a_read_that_returned_no_body_does_not_count(action: str, detail: str) -> None:
    det, sink, _ = _detector(body_views=3)
    _rows(det, action, 10, detail=detail)
    assert sink.signals == []


def test_a_contended_local_sign_in_counts_once_as_a_wrong_password_does() -> None:
    """BACKLOG #5653: a contended local sign-in writes the visible ``bad_credentials`` stand-in and
    the hidden true row, both ``auth.login_failed``. Only the stand-in counts, so the burst signal
    counts the sign-in once, as it counts a wrong password. RED on the head that counted both."""
    from messagefoundry.auth.audit_visibility import LOCAL_MINT_CONTENDED_DETAILS

    det, sink, _ = _detector(signin_failures=3)
    for detail in sorted(LOCAL_MINT_CONTENDED_DETAILS):
        _rows(det, "auth.login_failed", 3, detail=detail)
    assert sink.signals == []  # the hidden rows alone never trip it
    _rows(det, "auth.login_failed", 3, detail=json.dumps({"reason": "bad_credentials"}))
    assert [c for _s, _n, c, _d in sink.signals] == [3]
    # The directory leg's contended row is visible and has no stand-in, so it still counts.
    det, sink, _ = _detector(signin_failures=3)
    ad = json.dumps(
        {"contention": "busy", "provider": "ad", "reason": "session_mint_contended"},
        sort_keys=True,
    )
    _rows(det, "auth.login_failed", 3, detail=ad)
    assert [c for _s, _n, c, _d in sink.signals] == [3]


def test_the_withheld_directory_lock_refusal_is_not_counted() -> None:
    assert _DIRECTORY_LOCKED_DETAIL == DIRECTORY_LOCKED_REFUSAL_DETAIL
    det, sink, _ = _detector(signin_failures=3)
    _rows(det, "auth.login_failed", 10, detail=DIRECTORY_LOCKED_REFUSAL_DETAIL)
    assert sink.signals == []  # a lock refusal alone never trips it
    _rows(det, "auth.login_failed", 3, detail=json.dumps({"reason": "bad_credentials"}))
    assert [c for _s, _n, c, _d in sink.signals] == [3]


def test_a_spread_of_subjects_collapses_onto_one_shared_subject() -> None:
    det, sink, _ = _detector(signin_failures=2)
    for i in range(MAX_SUBJECT_ALERTS + 3):
        _rows(det, "auth.login_failed", 2, client=f"198.51.100.{i}")
    subjects = [n for _s, n, _c, _d in sink.signals]
    assert subjects[:MAX_SUBJECT_ALERTS] == [f"signin:198.51.100.{i}" for i in range(5)]
    assert subjects[MAX_SUBJECT_ALERTS:] == ["signin:*"] * 3


def test_one_subject_tripping_often_keeps_its_name_and_spends_no_one_elses() -> None:
    det, sink, _ = _detector(signin_failures=2)
    _rows(det, "auth.login_failed", 2 * (MAX_SUBJECT_ALERTS + 2), client="203.0.113.1")
    _rows(det, "auth.login_failed", 2, client="203.0.113.2")
    subjects = [n for _s, n, _c, _d in sink.signals]
    assert set(subjects) == {"signin:203.0.113.1", "signin:203.0.113.2"}


def test_a_long_subject_is_cut_to_fit_the_alert_table() -> None:
    det, sink, _ = _detector(denials=1)
    _rows(det, "auth.permission_denied", 1, actor="u" * 300)
    ((_s, subject, _c, _d),) = sink.signals
    assert len(subject) <= 200 and subject.startswith("account:uuu")


@pytest.mark.parametrize("detail", [None, "not json", "[1]", json.dumps({"selected": "9999"})])
def test_bulk_export_ignores_a_detail_it_cannot_read(detail: str | None) -> None:
    det, sink, _ = _detector(export_messages=1)
    det.observe("messages_export", "alice", None, None, detail)
    assert sink.signals == []


def test_log_level_debug_fires_on_a_raise_to_debug_and_on_a_refused_one() -> None:
    det, sink, _ = _detector()
    det.observe(
        "logging_level_change", "op", None, None, json.dumps({"from": "INFO", "to": "INFO"})
    )
    det.observe(
        "logging_level_change_denied",
        "op",
        None,
        None,
        json.dumps({"from": "INFO", "requested": "WARNING", "reason": "production_instance"}),
    )
    assert sink.signals == []  # the controls: a level other than DEBUG
    det.observe(
        "logging_level_change", "op", None, None, json.dumps({"from": "INFO", "to": "DEBUG"})
    )
    det.observe(
        "logging_level_change_denied",
        "op",
        None,
        None,
        json.dumps({"from": "INFO", "requested": "debug", "reason": "production_instance"}),
    )
    assert [(s, n) for s, n, _c, _d in sink.signals] == [
        ("log_level_debug", "logging:debug"),
        ("log_level_debug", "logging:debug"),
    ]
    assert "raised to DEBUG by op" in sink.signals[0][3]
    assert "refused" in sink.signals[1][3]


@pytest.mark.parametrize("loosenings", [[], None])
def test_posture_loosened_does_not_fire_without_a_listed_loosening(loosenings: Any) -> None:
    det, sink, _ = _detector()
    det.observe("config_loaded", "system", None, None, json.dumps({"loosenings": loosenings}))
    assert sink.signals == []


def test_posture_loosened_fires_with_the_switch_names() -> None:
    det, sink, _ = _detector()
    det.observe(
        "config_loaded",
        "system",
        None,
        None,
        json.dumps({"loosenings": ["security.allow_x", "store.encryption_off"]}),
    )
    ((signal, subject, count, detail),) = sink.signals
    assert (signal, subject, count) == ("posture_loosened", "posture:start", 2)
    assert "security.allow_x, store.encryption_off" in detail


def test_a_zero_threshold_switches_a_detector_off() -> None:
    det, sink, _ = _detector(signin_failures=0, denials=0, body_views=0, export_messages=0)
    _rows(det, "auth.login_failed", 50)
    _rows(det, "auth.permission_denied", 50)
    _rows(det, "message_body_view", 500)
    det.observe("messages_export", "alice", None, None, json.dumps({"selected": 10**6}))
    assert sink.signals == []


def test_unwatched_actions_and_lock_rows_raise_nothing() -> None:
    det, sink, _ = _detector(signin_failures=1, denials=1)
    for action in (
        "auth.login_locked",
        "auth.directory_login_locked",
        "auth.account_locked",
        "auth.permission_granted",
    ):
        _rows(det, action, 5)
    assert sink.signals == []


def test_the_subject_table_is_bounded() -> None:
    """The table holds MAX_SUBJECTS. Ten evictions at a threshold of 2 carry five raises under the
    shared subject (BACKLOG #5508)."""
    det, sink, _ = _detector(signin_failures=2)
    for i in range(MAX_SUBJECTS + 10):
        det.observe("auth.login_failed", None, None, f"addr-{i}", None)
    assert len(det._signin._seen) == MAX_SUBJECTS
    assert [(s, n, c) for s, n, c, _d in sink.signals] == [
        ("signin_failure_burst", "signin:*", 2)
    ] * 5


def test_the_overflow_expires_and_stays_bounded_between_hits() -> None:
    """The overflow's expiry and memory bound, checked after every hit on a clock that only moves
    forward. Subjects of three entries each are evicted, and the window leaves a carried entry about
    six seconds, so each carry must expire the entries of the subject carried two before it. With
    that expiry the overflow settles at eight entries and never reaches the threshold of 10; without
    it the carried entries would pile up and raise. At each carry no entry at or before the cutoff
    may still be counted, and the running total must match the entries."""
    window_seconds = 3.0 * MAX_SUBJECTS + 6
    window = security_signals._Window(10, window_seconds)
    for i in range(MAX_SUBJECTS + 50):
        for t in (0.0, 1.0, 2.0):
            now = 3.0 * i + t
            assert window.hit(f"s-{i}", now) == (None, None)
            assert window._overflow_total == sum(w for _t, w in window._overflow) <= 8
            if window._overflow and t == 0.0:
                assert min(window._overflow)[0] > now - window_seconds
    assert len(window._overflow) == 8, "the carries must have reached the overflow"


def test_a_signin_burst_spread_past_the_subject_table_still_raises() -> None:
    """BACKLOG #5508: one refused sign-in from each of MAX_SUBJECTS + 20 addresses. Each address is
    pushed out of the table before it could reach the threshold, so dropping its count would raise
    nothing. The 20 evicted counts carry into the overflow and raise once, under the shared subject,
    naming no address."""
    det, sink, _ = _detector(signin_failures=20)
    for i in range(MAX_SUBJECTS + 20):
        det.observe(
            "auth.login_failed", None, None, f"10.{i // 65536}.{i // 256 % 256}.{i % 256}", None
        )
    ((signal, subject, count, detail),) = sink.signals
    assert (signal, subject, count) == ("signin_failure_burst", "signin:*", 20)
    assert "10." not in detail
    assert detail.startswith("at least 20 refused sign-ins")
    assert f"the {MAX_SUBJECTS} sources this detector counts one by one" in detail


def test_a_spread_burst_cycling_through_more_addresses_than_the_table_raises() -> None:
    """The shape the eviction gap would have hidden best: the same addresses come round again, each
    evicted before its next refusal, so no per-address counter ever passes 1."""
    det, sink, _ = _detector(signin_failures=5)
    for _ in range(3):
        for i in range(MAX_SUBJECTS + 1):
            det.observe("auth.login_failed", None, None, f"addr-{i}", None)
    assert sink.signals, "a cycling spread past the table must raise"
    assert {(s, n) for s, n, _c, _d in sink.signals} == {("signin_failure_burst", "signin:*")}


@pytest.mark.parametrize(("gap", "expected"), [(61, []), (59, [("signin:*", 5)])])
def test_a_carried_count_expires_with_the_window(gap: int, expected: list[tuple[str, int]]) -> None:
    """The control for the two tests above: an evicted subject keeps its entries' own times, so a
    count older than the window is not carried. The same evictions inside the window do raise."""
    det, sink, clock = _detector(signin_failures=5, window_seconds=60)
    for i in range(MAX_SUBJECTS):
        det.observe("auth.login_failed", None, None, f"old-{i}", None)
    clock.now += gap
    for i in range(5):
        det.observe("auth.login_failed", None, None, f"new-{i}", None)
    assert [(n, c) for _s, n, c, _d in sink.signals] == expected


def test_an_evicted_subject_older_than_the_overflow_merges_in_time_order() -> None:
    """The carry that interleaves: the evicted subject holds an entry older than the newest already
    carried. Expiry must still find it first, or a stale entry would stay counted, and the running
    total must match the entries."""
    window = security_signals._Window(10**6, 60.0)
    window.hit("a", 1000.0)
    for i in range(MAX_SUBJECTS - 1):
        window.hit(f"b-{i}", 1001.0)
    window.hit("a", 1002.0)  # "a" now holds 1000 and 1002, and is the most recent subject
    for i in range(MAX_SUBJECTS):  # evicts every b-*, then "a", whose 1000 is older than 1001
        window.hit(f"c-{i}", 1003.0)
    assert min(window._overflow)[0] == 1000.0
    window.hit("d", 1060.5)  # cutoff 1000.5: the 1000 entry expires, the 1001 entries do not
    assert min(window._overflow)[0] == 1001.0
    assert window._overflow_total == sum(w for _t, w in window._overflow) == MAX_SUBJECTS + 1


def test_a_failing_sink_never_reaches_the_audit_writer() -> None:
    class _Broken(LoggingAlertSink):
        def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
            raise RuntimeError("sink down")

    det = SecuritySignalDetector(_Broken(), _thresholds(signin_failures=1))
    det.observe("auth.login_failed", None, None, "10.0.0.1", None)  # must not raise


# --- settings and sinks ---------------------------------------------------------------------------


def test_the_signal_types_are_routable_and_only_the_posture_one_resolves() -> None:
    assert SECURITY_SIGNAL_TYPES <= _ALERT_EVENT_TYPES
    assert not SECURITY_SIGNAL_TYPES & _ALERT_CONTROL_EVENT_TYPES
    assert not SECURITY_SIGNAL_TYPES & set(_AUTO_RESOLVE)
    assert SECURITY_SIGNAL_TYPES & set(_AUTO_RESOLVE.values()) == {"posture_loosened"}
    assert _AUTO_RESOLVE["posture_restored"] == "posture_loosened"
    assert "posture_restored" not in _ALERT_EVENT_TYPES  # an inverse pages nobody


def test_settings_defaults_and_bounds() -> None:
    s = AlertsSettings()
    assert s.security_signals is True
    t = SecuritySignalThresholds.from_settings(s)
    assert (
        t.window_seconds,
        t.signin_failures,
        t.denials,
        t.body_views,
        t.export_messages,
        t.peer_refusals,
        t.enabled,
    ) == (300.0, 20, 20, 100, 5000, 100, True)
    off = SecuritySignalThresholds.from_settings(AlertsSettings(security_signals=False))
    assert off.enabled is False
    with pytest.raises(ValidationError):
        AlertsSettings(security_window_seconds=0)
    with pytest.raises(ValidationError):
        AlertsSettings(security_window_seconds=float("inf"))
    with pytest.raises(ValidationError):
        AlertsSettings(security_denials=-1)


async def test_the_notifier_pages_a_signal_under_its_own_type_with_labels_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[dict[str, Any]] = []
    sink = NotifierAlertSink([], realert_seconds=300.0)

    def _capture(event: dict[str, Any], **_routing: Any) -> None:
        sent.append(dict(event))

    # The fan-out to the transports' queues (BACKLOG #5907 step 1) receives the finished event.
    monkeypatch.setattr(sink, "_fan_out", _capture)
    sink.security_signal("account:alice", signal="bulk_export", count=1500, detail="one export")
    sink.security_signal("account:alice", signal="bulk_export", count=1500, detail="one export")
    assert len(sent) == 1  # the realert throttle collapses the repeat
    event = sent[0]
    assert (event["type"], event["connection"], event["count"], event["detail"]) == (
        "bulk_export",
        "account:alice",
        1500,
        "one export",
    )
    assert {k for k in event if not k.startswith("_")} == {
        "type",
        "connection",
        "count",
        "detail",
        "ts",
        "severity",
    }


# --- the tap: a real store, after the commit ------------------------------------------------------


async def test_rows_reach_the_detector_through_the_store_tee(tmp_path: Path) -> None:
    sink = _Sink()
    remove = install_security_signals(
        sink, _thresholds(signin_failures=3), asyncio.get_running_loop()
    )
    store = await MessageStore.open(str(tmp_path / "s.db"))
    try:
        for _ in range(3):
            await store.record_audit(
                "auth.login_failed", actor="whoever", detail="{}", client="192.0.2.7"
            )
        assert [(s, n) for s, n, _c, _d in sink.signals] == [
            ("signin_failure_burst", "signin:192.0.2.7")
        ]
        remove()
        for _ in range(3):
            await store.record_audit("auth.login_failed", detail="{}", client="192.0.2.7")
        assert len(sink.signals) == 1  # removed: the control
    finally:
        remove()  # idempotent
        await store.close()


async def test_a_marked_directory_lock_refusal_from_the_real_writer_is_not_counted(
    tmp_path: Path,
) -> None:
    """BACKLOG #3726: a directory lock refusal is written under its own action, which the sign-in
    detector does not read, even when the OIDC floor-exempt marker rides it. Counting it would show
    a lock to a reader without users:manage. The control: the same writer's ``disabled`` refusal,
    an ordinary ``auth.login_failed``, does count."""
    sink = _Sink()
    store = await MessageStore.open(str(tmp_path / "s.db"))
    remove = install_security_signals(
        sink, _thresholds(signin_failures=3), asyncio.get_running_loop()
    )
    try:
        service = AuthService(store, AuthSettings())
        marker = {"callback_floor_exempt_amr": ["wia"]}
        for _ in range(5):
            await service._refuse_directory_row("jdoe", "locked", client="192.0.2.9", extra=marker)
        assert sink.signals == []
        for _ in range(3):
            await service._refuse_directory_row(
                "jdoe", "disabled", client="192.0.2.9", extra=marker
            )
        assert [(s, n) for s, n, _c, _d in sink.signals] == [
            ("signin_failure_burst", "signin:192.0.2.9")
        ]
    finally:
        remove()
        await store.close()


async def test_a_row_teed_off_the_loop_thread_is_judged_on_the_loop() -> None:
    sink = _Sink()
    loop = asyncio.get_running_loop()
    remove = install_security_signals(sink, _thresholds(), loop)
    try:
        seen_on: list[int] = []
        original = sink.security_signal

        def _record(name: str, *, signal: str, count: int, detail: str) -> None:
            seen_on.append(threading.get_ident())
            original(name, signal=signal, count=count, detail=detail)

        sink.security_signal = _record  # type: ignore[method-assign]
        detail = json.dumps({"from": "INFO", "to": "DEBUG"})
        thread = threading.Thread(
            target=lambda: cast(Any, audit_tee).emit_audit_tee(
                action="logging_level_change",
                actor="op",
                channel_id=None,
                detail=detail,
                ts=0.0,
                row_id=1,
                seq=1,
                row_hash="0" * 64,
            )
        )
        thread.start()
        thread.join()
        assert sink.signals == []  # not judged on the writer's thread
        for _ in range(50):
            if sink.signals:
                break
            await asyncio.sleep(0.01)
        assert [s for s, _n, _c, _d in sink.signals] == ["log_level_debug"]
        assert seen_on == [threading.get_ident()]
    finally:
        remove()


def test_an_observer_fault_does_not_stop_the_next_observer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The once-per-process flag is restored afterwards, so no later test sees it already set.
    monkeypatch.setattr(audit_tee, "_OBSERVER_FAILURE_LOGGED", False)
    seen: list[str] = []

    def broken(*_args: Any) -> None:
        raise RuntimeError("boom")

    def good(action: str, *_rest: Any) -> None:
        seen.append(action)

    audit_tee.add_audit_observer(broken)
    audit_tee.add_audit_observer(good)
    try:
        audit_tee.emit_audit_tee(
            action="anything",
            actor=None,
            channel_id=None,
            detail=None,
            ts=0.0,
            row_id=1,
            seq=1,
            row_hash="0" * 64,
        )
    finally:
        audit_tee.remove_audit_observer(broken)
        audit_tee.remove_audit_observer(good)
    assert seen == ["anything"]


# --- refused peers: the one input that is not an audit row ----------------------------------------


class _Writer:
    """The one thing admission reads off a writer: the peer's address."""

    def __init__(self, host: str) -> None:
        self.host = host

    def get_extra_info(self, key: str) -> object:
        return (self.host, 50000) if key == "peername" else None


def _admission(**caps: Any) -> ListenerAdmission:
    settings: dict[str, Any] = {
        "max_connections": None,
        "max_connections_per_host": None,
        "source_ip_allowlist": None,
    }
    settings.update(caps)
    return ListenerAdmission(transport="MLLP", name="IB_ACME_ADT", **settings)


def _refuse(gate: ListenerAdmission, n: int, host: str = "203.0.113.9") -> None:
    for _ in range(n):
        assert gate.check(cast(Any, _Writer(host)), host) is not None


def test_peer_refused_burst_fires_per_listener_and_never_names_the_address() -> None:
    det, sink, _ = _detector(peer_refusals=4)
    for i in range(4):  # four addresses, one listener: a scan still trips it
        det.observe_refusal("IB_ACME_ADT")
        det.observe_refusal(f"IB_OTHER_{i}")
    ((signal, subject, count, detail),) = sink.signals
    assert (signal, subject, count) == ("peer_refused_burst", "inbound:IB_ACME_ADT", 4)
    assert "allowlist" in detail


def test_refusals_below_the_threshold_or_past_the_window_do_not_fire() -> None:
    det, sink, clock = _detector(peer_refusals=4, window_seconds=60)
    for _ in range(3):
        det.observe_refusal("IB_ACME_ADT")
    clock.now += 61
    for _ in range(3):
        det.observe_refusal("IB_ACME_ADT")
    assert sink.signals == []


def test_a_flood_raises_once_per_listener_per_window() -> None:
    det, sink, clock = _detector(peer_refusals=4, window_seconds=60)
    for _ in range(400):
        det.observe_refusal("IB_ACME_ADT")
    det.observe_refusal("IB_OTHER")  # the control: another listener still counts
    assert [n for _s, n, _c, _d in sink.signals] == ["inbound:IB_ACME_ADT"]
    clock.now += 61
    for _ in range(4):
        det.observe_refusal("IB_ACME_ADT")
    assert [n for _s, n, _c, _d in sink.signals] == ["inbound:IB_ACME_ADT"] * 2


def test_a_long_window_holds_a_listener_quiet_for_at_most_five_minutes() -> None:
    det, sink, clock = _detector(peer_refusals=2, window_seconds=86400)
    for _ in range(2):
        det.observe_refusal("IB_ACME_ADT")
    assert det.refusal_quiet("IB_ACME_ADT")
    clock.now += 301
    assert not det.refusal_quiet("IB_ACME_ADT")
    for _ in range(2):
        det.observe_refusal("IB_ACME_ADT")
    assert len(sink.signals) == 2


def test_a_refusal_alert_the_sink_refused_starts_no_quiet_period() -> None:
    class _Flaky(_Sink):
        def __init__(self) -> None:
            super().__init__()
            self.down = True

        def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
            if self.down:
                raise RuntimeError("sink down")
            super().security_signal(name, signal=signal, count=count, detail=detail)

    sink, clock = _Flaky(), _Clock()
    det = SecuritySignalDetector(sink, _thresholds(peer_refusals=2), clock=clock)
    for _ in range(2):
        det.observe_refusal("IB_ACME_ADT")
    assert not det.refusal_quiet("IB_ACME_ADT")  # nobody received it, so nothing is held back
    sink.down = False
    for _ in range(2):
        det.observe_refusal("IB_ACME_ADT")
    assert [n for _s, n, _c, _d in sink.signals] == ["inbound:IB_ACME_ADT"]
    # The control: the alert the sink took does start the quiet period.
    assert det.refusal_quiet("IB_ACME_ADT")


#: Planted in every failing sink's exception message, to prove the log never carries it.
_LEAK_TOKEN = "LEAK-7f3a"


class _Switchable(_Sink):
    """A sink whose calls raise while ``down`` holds; records what it took otherwise."""

    def __init__(self) -> None:
        super().__init__()
        self.down = True
        self.restored: list[str] = []

    def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
        if self.down:
            raise RuntimeError(f"{_LEAK_TOKEN} sink down for {name}")
        super().security_signal(name, signal=signal, count=count, detail=detail)

    def posture_restored(self, name: str) -> None:
        if self.down:
            raise RuntimeError(f"{_LEAK_TOKEN} sink down for {name}")
        self.restored.append(name)


def _failed_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if "could not be raised" in r.getMessage()]


def test_every_failed_raise_is_logged_with_the_exception_type_only(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink, clock = _Switchable(), _Clock()
    det = SecuritySignalDetector(sink, _thresholds(peer_refusals=1), clock=clock)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        for _ in range(500):
            det.observe_refusal("IB_ACME_ADT")
        lines = _failed_lines(caplog)
        # This detector may be a refusal's only record, so no failed raise goes unlogged.
        assert (
            lines
            == ["security-signal alert peer_refused_burst could not be raised: RuntimeError"] * 500
        )
        # caplog.text is formatted with each record's exception text too, so a sink message
        # that reached a record would show here, token and subject both.
        assert "sink down" not in caplog.text and _LEAK_TOKEN not in caplog.text
        assert "IB_ACME_ADT" not in caplog.text
        sink.down = False
        det.observe_refusal("IB_ACME_ADT")
    assert len(_failed_lines(caplog)) == 500  # the raise that worked writes no line


def test_a_failure_line_takes_a_threshold_of_refusals(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Why logging each failed raise needs no throttle: a refused peer cannot write a line per
    connection, because the window starts again at each raise, failed or not."""
    det = SecuritySignalDetector(_Switchable(), _thresholds(peer_refusals=100), clock=_Clock())
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        for _ in range(250):
            det.observe_refusal("IB_ACME_ADT")
    assert len(_failed_lines(caplog)) == 2


def test_a_spread_of_failing_subjects_logs_each_failed_raise(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Switchable()
    det = SecuritySignalDetector(sink, _thresholds(signin_failures=1), clock=_Clock())
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        for i in range(1000):
            det.observe("auth.login_failed", None, None, f"2001:db8::{i:x}", None)
        # The control: another event type names its own type in its own line.
        det.observe("logging_level_change", "op", None, None, json.dumps({"to": "DEBUG"}))
    lines = _failed_lines(caplog)
    assert len([line for line in lines if "signin_failure_burst" in line]) == 1000
    assert len([line for line in lines if "log_level_debug" in line]) == 1
    assert "2001:db8" not in caplog.text


def test_success_for_another_subject_writes_no_line_and_hides_no_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _Picky(_Sink):
        def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
            if name == "signin:bad":
                raise RuntimeError(_LEAK_TOKEN)
            super().security_signal(name, signal=signal, count=count, detail=detail)

    sink = _Picky()
    det = SecuritySignalDetector(sink, _thresholds(signin_failures=1), clock=_Clock())
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        for _ in range(200):
            det.observe("auth.login_failed", None, None, "bad", None)
            det.observe("auth.login_failed", None, None, "good", None)
    assert len(_failed_lines(caplog)) == 200
    assert len(sink.signals) == 200  # the control: the good subject's raises all went through
    assert _LEAK_TOKEN not in caplog.text


def test_each_failure_line_names_its_own_exception_type(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _Mixed(_Sink):
        def security_signal(self, name: str, *, signal: str, count: int, detail: str) -> None:
            raise (TypeError if name.endswith("a") else ValueError)(_LEAK_TOKEN)

    det = SecuritySignalDetector(_Mixed(), _thresholds(signin_failures=1), clock=_Clock())
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        for _ in range(200):
            det.observe("auth.login_failed", None, None, "a", None)
            det.observe("auth.login_failed", None, None, "b", None)
    kinds = [line.rsplit(": ", 1)[1] for line in _failed_lines(caplog)]
    assert kinds == ["TypeError", "ValueError"] * 200
    assert _LEAK_TOKEN not in caplog.text


async def test_a_release_whose_resolve_fails_leaves_the_alert_open_and_nothing_retries_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Switchable()
    sink.down = False
    remove = install_security_signals(
        sink, _thresholds(), asyncio.get_running_loop(), resolve_on_stop=True
    )
    try:
        cast(Any, audit_tee).emit_audit_tee(
            action="config_loaded",
            actor="system",
            channel_id=None,
            detail=json.dumps({"loosenings": ["security.allow_x"]}),
            ts=0.0,
            row_id=1,
            seq=1,
            row_hash="0" * 64,
        )
        assert [s for s, _n, _c, _d in sink.signals] == ["posture_loosened"]
        sink.down = True
        with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
            remove()  # the production caller, which the lifespan runs once
    finally:
        remove()  # idempotent on the observers
    assert sink.restored == []
    assert [line.split(" could")[0] for line in _failed_lines(caplog)] == [
        "security-signal alert posture_restored"
    ]
    sink.down = False
    remove()  # a second call, which the lifespan never makes, still resolves nothing
    assert sink.restored == []


async def test_a_call_still_queued_at_release_logs_its_failed_raise(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Switchable()
    remove = install_security_signals(
        sink, _thresholds(peer_refusals=1), asyncio.get_running_loop()
    )
    try:
        with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
            admission.notify_refusal("IB_0")  # on the loop's thread, so judged at once
            # Joined without yielding, so both hops onto the loop are still queued when remove()
            # runs. Two of them, because the first failure after a release is not the one a held
            # count would lose.
            for name in ("IB_1", "IB_2"):
                other = threading.Thread(target=admission.notify_refusal, args=(name,))
                other.start()
                other.join()
            remove()
            assert len(_failed_lines(caplog)) == 1  # the control: the hops have not run yet
            await asyncio.sleep(0)
    finally:
        remove()
    assert len(_failed_lines(caplog)) == 3


def test_failed_raises_spend_no_named_slot() -> None:
    sink = _Switchable()
    det = SecuritySignalDetector(sink, _thresholds(peer_refusals=1), clock=_Clock())
    for i in range(MAX_SUBJECT_ALERTS + 2):
        det.observe_refusal(f"IB_{i}")
        det.observe_refusal(f"IB_{i}")  # a retry of the same failing subject
    sink.down = False
    det.observe_refusal("IB_NEW")
    assert [n for _s, n, _c, _d in sink.signals] == ["inbound:IB_NEW"]
    # The control: delivered raises do spend slots, so the sixth distinct one collapses.
    for i in range(MAX_SUBJECT_ALERTS):
        det.observe_refusal(f"IB_LATER_{i}")
    assert sink.signals[-1][1] == "inbound:*"


def test_the_refusal_sentence_states_the_quiet_period() -> None:
    det, sink, _ = _detector(peer_refusals=1, window_seconds=3600)
    det.observe_refusal("IB_ACME_ADT")
    assert "not counted for 300 s" in sink.signals[0][3]
    det, sink, _ = _detector(peer_refusals=1, window_seconds=60)
    det.observe_refusal("IB_ACME_ADT")
    assert "not counted for 60 s" in sink.signals[0][3]


def test_the_refusal_subject_is_spelled_as_an_inbound_record_name() -> None:
    det, sink, _ = _detector(peer_refusals=1)
    det.observe_refusal("IB_ACME_ADT")
    assert sink.signals[0][1] == inbound_record_name("IB_ACME_ADT")


def test_two_long_inbound_names_with_one_head_keep_two_subjects() -> None:
    det, sink, _ = _detector(peer_refusals=1)
    head = "IB_" + "X" * 240
    det.observe_refusal(head + "_A")
    det.observe_refusal(head + "_B")
    subjects = [n for _s, n, _c, _d in sink.signals]
    assert len(set(subjects)) == 2 and all(len(n) <= 200 for n in subjects)


def test_a_zero_peer_refusal_count_switches_that_detector_off() -> None:
    det, sink, _ = _detector(peer_refusals=0)
    for _ in range(500):
        det.observe_refusal("IB_ACME_ADT")
    assert sink.signals == []


async def test_allowlist_and_cap_refusals_reach_the_detector_and_a_stopping_one_does_not() -> None:
    sink = _Sink()
    remove = install_security_signals(
        sink, _thresholds(peer_refusals=3), asyncio.get_running_loop()
    )
    try:
        _refuse(_admission(source_ip_allowlist=["10.0.0.0/8"]), 2)
        full = _admission(max_connections=1)
        full.admit("192.0.2.1")
        _refuse(full, 1)
        assert [(s, n, c) for s, n, c, _d in sink.signals] == [
            ("peer_refused_burst", "inbound:IB_ACME_ADT", 3)
        ]
        # The controls: a stopping listener's refusal and an admitted peer are not counted.
        stopping = _admission(source_ip_allowlist=["10.0.0.0/8"])
        stopping.stopping = True
        _refuse(stopping, 5)
        assert _admission().check(cast(Any, _Writer("10.1.1.1")), "10.1.1.1") is None
        remove()
        _refuse(_admission(source_ip_allowlist=["10.0.0.0/8"]), 5)  # removed: nothing counts
        assert len(sink.signals) == 1
    finally:
        remove()  # idempotent


def test_a_dicom_refusal_reaches_the_refusal_observers() -> None:
    seen: list[str] = []
    scp = DicomScpSource(
        Source(
            type=ConnectorType.DIMSE,
            name="IB_PACS",
            settings={
                "ae_title": "MEFOR_SCP",
                "host": "127.0.0.1",
                "port": 0,
                "source_ip_allowlist": ["10.0.0.0/8"],
            },
        )
    )
    add_refusal_observer(seen.append)
    try:
        assert scp._admit_connection(("203.0.113.9", 40000)) is False
        # The controls: an admitted peer, and a refusal past admission that is neither an
        # allowlist nor a cap refusal (a first PDU that is not an association request), are not
        # counted.
        assert scp._admit_connection(("10.1.1.1", 40000)) is True
        scp._log_refused_peer(
            "203.0.113.9", "a connection", "the first PDU is not an A-ASSOCIATE-RQ"
        )
    finally:
        remove_refusal_observer(seen.append)
    assert seen == ["IB_PACS"]


async def test_a_dicom_refusal_at_a_connection_cap_reaches_the_refusal_observers() -> None:
    pytest.importorskip("pynetdicom", reason="DICOM SCP tests need the [dicom] extra")
    seen: list[str] = []
    scp = DicomScpSource(
        Source(
            type=ConnectorType.DIMSE,
            name="IB_PACS",
            settings={"ae_title": "MEFOR_SCP", "host": "127.0.0.1", "port": 0},
        )
    )

    async def handler(_data: bytes) -> str | None:
        return None

    await scp.start(receipt_handler(handler))
    try:
        server = cast(Any, scp._server)
        server._take_slot = lambda _host: "the pending-connection cap is full"
        add_refusal_observer(seen.append)
        try:
            with socket.socket() as request:  # unconnected: the refusal only shuts it down
                server.process_request(request, ("192.0.2.1", 40000))
        finally:
            remove_refusal_observer(seen.append)
    finally:
        await scp.stop()
    assert seen == ["IB_PACS"]


def _verification_association(port: int, calling_ae: str = "MODALITY1") -> Any:
    """An association request from a stand-in modality, held open if the SCP accepts it."""
    from pynetdicom import AE
    from pynetdicom.sop_class import Verification  # type: ignore[attr-defined]

    ae = AE(ae_title=calling_ae)
    ae.add_requested_context(Verification)
    return ae.associate("127.0.0.1", port, ae_title="MEFOR_SCP")


def _rj(assoc: Any) -> tuple[int, int, int]:
    """The (result, source, reason) of the A-ASSOCIATE-RJ the requestor received."""
    rj = assoc.acceptor.primitive
    return (rj.result, rj.result_source, rj.diagnostic)


async def test_a_dicom_max_associations_rejection_reaches_the_refusal_observers() -> None:
    pytest.importorskip("pynetdicom", reason="DICOM SCP tests need the [dicom] extra")
    seen: list[str] = []
    scp = DicomScpSource(
        Source(
            type=ConnectorType.DIMSE,
            name="IB_PACS",
            settings={
                "ae_title": "MEFOR_SCP",
                "host": "127.0.0.1",
                "port": 0,
                "max_associations": 1,
                "calling_ae_allowlist": ["MODALITY1"],
            },
        )
    )

    async def handler(_data: bytes) -> str | None:
        return None

    await scp.start(receipt_handler(handler))
    add_refusal_observer(seen.append)
    held: Any = None
    try:
        # The controls, both below the limit: a calling AE outside the allowlist is rejected and
        # not counted, and a listed one is admitted and notifies nothing.
        stranger = await asyncio.to_thread(_verification_association, scp.sockport, "STRANGER")
        assert stranger.is_rejected and _rj(stranger) == (0x01, 0x01, 0x03)
        # Its rejected association counts at pynetdicom's limit check until its thread ends, so
        # wait for that, as the DICOM SCP tests' _until does, before holding the one slot.
        deadline = time.monotonic() + 5.0
        while cast(Any, scp._server).active_associations:
            assert time.monotonic() < deadline, "the rejected association never ended"
            await asyncio.sleep(0.01)
        held = await asyncio.to_thread(_verification_association, scp.sockport)
        assert held.is_established
        rejected = await asyncio.to_thread(_verification_association, scp.sockport)
        assert rejected.is_rejected and _rj(rejected) == (0x02, 0x03, 0x02)  # local limit
        # The requestor can read the RJ before the SCP's thread fires EVT_REJECTED, so poll.
        deadline = time.monotonic() + 5.0
        while not seen and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.2)  # and give a second notify the chance to show
        assert seen == ["IB_PACS"]
    finally:
        remove_refusal_observer(seen.append)
        if held is not None and held.is_established:
            await asyncio.to_thread(held.release)
        await scp.stop()


def test_a_failing_refusal_observer_never_reaches_the_listener(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(admission, "_OBSERVER_FAILURE_LOG_AFTER", 0.0)

    def broken(_connection: str) -> None:
        raise RuntimeError("observer down")

    add_refusal_observer(broken)
    try:
        refusal = _admission(source_ip_allowlist=["10.0.0.0/8"]).check(
            cast(Any, _Writer("203.0.113.9")), "203.0.113.9"
        )
        admission.notify_refusal("IB_ACME_ADT")  # a second fault logs nothing more
    finally:
        remove_refusal_observer(broken)
    assert refusal is not None and refusal.kind == "peer_not_allowlisted"
    warned = [r for r in caplog.records if "refusal observer failed" in r.getMessage()]
    assert len(warned) == 1 and warned[0].levelno == logging.WARNING


# --- the layer switched off is a loosening, and the posture detector still reports it -------------


def _loosenings(alerts: AlertsSettings) -> list[str]:
    return [name for name, _risk in _security_signal_loosenings(alerts)]


def test_the_layer_off_or_a_detector_at_zero_is_a_named_loosening() -> None:
    assert _loosenings(AlertsSettings()) == []  # the control: shipped defaults loosen nothing
    assert _loosenings(AlertsSettings(security_signals=False)) == ["alerts.security_signals"]
    assert _loosenings(
        AlertsSettings(security_signals=False, security_denials=0, security_peer_refusals=0)
    ) == ["alerts.security_signals"]
    assert _loosenings(AlertsSettings(security_denials=0, security_peer_refusals=0)) == [
        "alerts.security_denials",
        "alerts.security_peer_refusals",
    ]


def test_a_count_above_its_default_or_a_shorter_window_is_a_named_loosening() -> None:
    assert _loosenings(AlertsSettings(security_signin_failures=21)) == [
        "alerts.security_signin_failures"
    ]
    assert _loosenings(AlertsSettings(security_window_seconds=60)) == [
        "alerts.security_window_seconds"
    ]
    # The controls: a stricter count, and a longer window, loosen nothing, and nor does a
    # shorter window that no running counting detector reads.
    assert _loosenings(AlertsSettings(security_signin_failures=5)) == []
    assert _loosenings(AlertsSettings(security_window_seconds=600)) == []
    off = AlertsSettings.model_validate(
        {"security_window_seconds": 60, **{f: 0 for f, _s, _w in _SECURITY_SIGNAL_COUNTS}}
    )
    assert "alerts.security_window_seconds" not in _loosenings(off)


def test_the_count_table_covers_every_count_setting_and_only_signal_types() -> None:
    counts = {
        name
        for name, field in AlertsSettings.model_fields.items()
        if name.startswith("security_") and field.annotation is int
    }
    assert {field for field, _signal, _what in _SECURITY_SIGNAL_COUNTS} == counts
    assert {signal for _field, signal, _what in _SECURITY_SIGNAL_COUNTS} <= SECURITY_SIGNAL_TYPES


def test_the_peer_refusal_count_is_bounded() -> None:
    AlertsSettings(security_peer_refusals=100_000)
    with pytest.raises(ValidationError):
        AlertsSettings(security_peer_refusals=100_001)


def test_the_layer_off_still_raises_its_posture_and_nothing_else() -> None:
    det, sink, _ = _detector(enabled=False, signin_failures=1, denials=1, peer_refusals=1)
    _rows(det, "auth.login_failed", 5)
    _rows(det, "auth.permission_denied", 5)
    det.observe("logging_level_change", "op", None, None, json.dumps({"to": "DEBUG"}))
    det.observe_refusal("IB_ACME_ADT")
    assert sink.signals == []
    det.observe(
        "config_loaded",
        "system",
        None,
        None,
        json.dumps({"loosenings": ["alerts.security_signals"]}),
    )
    assert [(s, n) for s, n, _c, _d in sink.signals] == [("posture_loosened", "posture:start")]
    assert "alerts.security_signals" in sink.signals[0][3]


@pytest.mark.parametrize("off", [{"enabled": False}, {"peer_refusals": 0}])
async def test_a_detector_that_counts_no_refusal_registers_no_refusal_observer(
    off: dict[str, Any],
) -> None:
    before = admission._REFUSAL_OBSERVERS
    remove = install_security_signals(_Sink(), _thresholds(**off), asyncio.get_running_loop())
    try:
        assert before == admission._REFUSAL_OBSERVERS
    finally:
        remove()
    remove = install_security_signals(_Sink(), _thresholds(), asyncio.get_running_loop())
    try:
        assert len(admission._REFUSAL_OBSERVERS) == len(before) + 1  # the control: on, it does
    finally:
        remove()
    assert before == admission._REFUSAL_OBSERVERS


# --- posture_restored: the inverse that resolves posture_loosened ---------------------------------


class _PostureSink(_Sink):
    def __init__(self) -> None:
        super().__init__()
        self.restored: list[str] = []

    def posture_restored(self, name: str) -> None:
        self.restored.append(name)


def _start(det: SecuritySignalDetector, loosenings: Any) -> None:
    det.observe("config_loaded", "system", None, None, json.dumps({"loosenings": loosenings}))


def test_a_clean_start_raises_posture_restored_and_a_loosened_or_unread_one_does_not() -> None:
    sink = _PostureSink()
    det = SecuritySignalDetector(sink, _thresholds())
    _start(det, ["security.allow_x"])
    _start(det, None)  # an unread list says nothing either way
    assert sink.restored == []
    _start(det, [])
    assert sink.restored == ["posture:start"]
    assert [s for s, _n, _c, _d in sink.signals] == ["posture_loosened"]


def test_a_clean_listed_start_a_reload_superseded_does_not_restore_a_loosened_posture() -> None:
    """A pinned node starts loosened and raises. Its next start's snapshot is clean, but a reload
    onto a loosened graph lands before the row is written. The row lists nothing, because it reads
    the snapshot, and the engine is still running loosened."""
    sink = _PostureSink()
    subject = "posture:start@node:pinned-1"
    first = SecuritySignalDetector(sink, _thresholds(), identity=lambda: "node:pinned-1")
    _start(first, ["cleartext_accepted"])
    assert [n for _s, n, _c, _d in sink.signals] == [subject]
    second = SecuritySignalDetector(sink, _thresholds(), identity=lambda: "node:pinned-1")
    second.observe(
        "config_loaded",
        "system",
        None,
        None,
        json.dumps({"loosenings": [], "superseded": True, "baseline_unchecked": True}),
    )
    assert sink.restored == []
    # The control: the next plain clean start, on that same subject, does resolve it.
    third = SecuritySignalDetector(sink, _thresholds(), identity=lambda: "node:pinned-1")
    _start(third, [])
    assert sink.restored == [subject]


@pytest.mark.parametrize(
    "marks",
    [
        pytest.param({"superseded": True}, id="superseded"),
        pytest.param(
            {
                "baseline_unchecked": True,
                "degraded": True,
                "failed_steps": ["start_swap_check"],
            },
            id="start_swap_check",
        ),
        pytest.param({"baseline_unchecked": True, "comparison": "read_failed"}, id="read_failed"),
        pytest.param(
            {"baseline_unchecked": True, "comparison": "no_start_digest"}, id="no_start_digest"
        ),
    ],
)
def test_a_marked_clean_start_restores_nothing(marks: dict[str, Any]) -> None:
    sink = _PostureSink()
    det = SecuritySignalDetector(sink, _thresholds())
    det.observe("config_loaded", "system", None, None, json.dumps({"loosenings": [], **marks}))
    assert sink.restored == []
    assert sink.signals == []


def test_a_mark_that_is_not_set_still_lets_a_clean_start_restore() -> None:
    """What a plain clean start's row may carry: a comparison, no marks, and a degraded baseline's
    outcome, which is not an unchecked one."""
    sink = _PostureSink()
    det = SecuritySignalDetector(sink, _thresholds())
    detail: dict[str, Any] = {
        "loosenings": [],
        "comparison": "degraded_baseline",
        "changed": None,
    }
    det.observe("config_loaded", "system", None, None, json.dumps(detail))
    assert sink.restored == ["posture:start"]


async def _clean_start_through_install(sink: _PostureSink, **install: Any) -> Any:
    """A real install, one clean unmarked row through the tee, and the remover, not yet run."""
    remove = install_security_signals(sink, _thresholds(), asyncio.get_running_loop(), **install)
    cast(Any, audit_tee).emit_audit_tee(
        action="config_loaded",
        actor="system",
        channel_id=None,
        detail=json.dumps({"loosenings": []}),
        ts=0.0,
        row_id=1,
        seq=1,
        row_hash="0" * 64,
    )
    return remove


async def _settled() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


@pytest.mark.parametrize(
    ("reading", "resolved"),
    [(True, True), (False, False)],
)
async def test_a_clean_row_resolves_only_on_a_clean_live_read(
    reading: bool, resolved: bool
) -> None:
    async def _read() -> bool:
        return reading

    sink = _PostureSink()
    remove = await _clean_start_through_install(sink, live_posture_clean=_read)
    try:
        await _settled()
    finally:
        remove()
    assert sink.restored == (["posture:start"] if resolved else [])


async def test_a_live_read_that_raises_resolves_nothing_and_logs_only_the_type(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def _read() -> bool:
        raise RuntimeError(_LEAK_TOKEN)

    sink = _PostureSink()
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        remove = await _clean_start_through_install(sink, live_posture_clean=_read)
        try:
            await _settled()
        finally:
            remove()
    assert sink.restored == []
    assert "RuntimeError" in caplog.text and _LEAK_TOKEN not in caplog.text


async def test_an_install_with_no_live_read_resolves_nothing() -> None:
    sink = _PostureSink()
    remove = await _clean_start_through_install(sink)
    try:
        await _settled()
    finally:
        remove()
    assert sink.restored == []


async def test_a_read_still_running_at_removal_resolves_nothing() -> None:
    release = asyncio.Event()
    entered = asyncio.Event()

    async def _read() -> bool:
        entered.set()
        await release.wait()
        return True

    sink = _PostureSink()
    remove = await _clean_start_through_install(sink, live_posture_clean=_read)
    await entered.wait()
    remove()
    release.set()
    await _settled()
    assert sink.restored == []


async def test_a_row_judged_after_removal_starts_no_read() -> None:
    reads: list[int] = []

    async def _read() -> bool:
        reads.append(1)
        return True

    sink = _PostureSink()
    remove = install_security_signals(
        sink, _thresholds(), asyncio.get_running_loop(), live_posture_clean=_read
    )
    # Joined without yielding, so the hop onto the loop is still queued when remove() runs.
    other = threading.Thread(
        target=cast(Any, audit_tee).emit_audit_tee,
        kwargs={
            "action": "config_loaded",
            "actor": "system",
            "channel_id": None,
            "detail": json.dumps({"loosenings": []}),
            "ts": 0.0,
            "row_id": 1,
            "seq": 1,
            "row_hash": "0" * 64,
        },
    )
    other.start()
    other.join()
    remove()
    await _settled()
    assert reads == [] and sink.restored == []


async def test_a_stop_resolve_needs_no_live_read() -> None:
    """An unpinned node's subject dies with the process, so its stop-time inverse is not gated. The
    read cannot speak for a process that is leaving, and no later start could resolve it."""

    async def _read() -> bool:
        return False

    sink = _PostureSink()
    remove = install_security_signals(
        sink,
        _thresholds(),
        asyncio.get_running_loop(),
        identity=lambda: "node:h-1",
        resolve_on_stop=True,
        live_posture_clean=_read,
    )
    cast(Any, audit_tee).emit_audit_tee(
        action="config_loaded",
        actor="system",
        channel_id=None,
        detail=json.dumps({"loosenings": ["security.allow_x"]}),
        ts=0.0,
        row_id=1,
        seq=1,
        row_hash="0" * 64,
    )
    remove()
    assert sink.restored == ["posture:start@node:h-1"]


def test_the_unchecked_mark_is_spelled_as_the_api_writes_it() -> None:
    """The detector reads the mark off a ``config_loaded`` row, which the API writes."""
    assert security_signals._BASELINE_UNCHECKED == app_module._BASELINE_UNCHECKED


def test_the_posture_subject_names_the_process_where_several_share_the_store() -> None:
    sink = _PostureSink()
    det = SecuritySignalDetector(sink, _thresholds(), identity=lambda: "node:a")
    _start(det, ["security.allow_x"])
    _start(det, [])
    assert [n for _s, n, _c, _d in sink.signals] == ["posture:start@node:a"]
    assert sink.restored == ["posture:start@node:a"]


def test_an_identity_fault_on_a_clean_row_restores_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken() -> str | None:
        raise RuntimeError(_LEAK_TOKEN)

    sink = _PostureSink()
    _start(SecuritySignalDetector(sink, _thresholds()), ["security.allow_x"])
    assert [n for _s, n, _c, _d in sink.signals] == ["posture:start"]  # the open bare alert
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.security_signals"):
        _start(SecuritySignalDetector(sink, _thresholds(), identity=broken), [])
    assert sink.restored == []
    assert "RuntimeError" in caplog.text and _LEAK_TOKEN not in caplog.text
    # The control: the same row with an identity it can read, none for a lone engine, resolves it.
    _start(SecuritySignalDetector(sink, _thresholds()), [])
    assert sink.restored == ["posture:start"]


def test_an_identity_fault_still_raises_under_the_bare_subject() -> None:
    def broken() -> str | None:
        raise RuntimeError("coordinator down")

    sink = _PostureSink()
    _start(SecuritySignalDetector(sink, _thresholds(), identity=broken), ["security.allow_x"])
    assert [(s, n) for s, n, _c, _d in sink.signals] == [("posture_loosened", "posture:start")]


async def test_resolve_on_stop_clears_the_posture_alert_this_process_raised() -> None:
    sink = _PostureSink()
    loop = asyncio.get_running_loop()
    remove = install_security_signals(
        sink, _thresholds(), loop, identity=lambda: "node:h-1", resolve_on_stop=True
    )
    try:
        detail = json.dumps({"loosenings": ["security.allow_x"]})
        cast(Any, audit_tee).emit_audit_tee(
            action="config_loaded",
            actor="system",
            channel_id=None,
            detail=detail,
            ts=0.0,
            row_id=1,
            seq=1,
            row_hash="0" * 64,
        )
    finally:
        remove()
    assert sink.restored == ["posture:start@node:h-1"]
    # The controls: without the flag, or with nothing raised, a stop resolves nothing.
    quiet = _PostureSink()
    install_security_signals(quiet, _thresholds(), loop, resolve_on_stop=True)()
    assert quiet.restored == []


class _Coordinator:
    def __init__(self, clustered: bool) -> None:
        self.clustered = clustered

    def is_clustered(self) -> bool:
        return self.clustered


class _Engine:
    def __init__(self, identity: str | None, clustered: bool) -> None:
        self.instance_identity = identity
        self.coordinator = _Coordinator(clustered)


@pytest.mark.parametrize(
    ("clustered", "node_id", "resolved_at_stop"),
    [(True, None, True), (True, "pinned", False), (False, None, False)],
)
async def test_the_lifespan_wiring_names_the_process_and_resolves_only_an_unpinned_node(
    clustered: bool, node_id: str | None, resolved_at_stop: bool
) -> None:
    sink = _PostureSink()
    engine = _Engine("node:h-1" if clustered else None, clustered)
    remove = app_module._install_security_signals(
        cast(Any, engine),
        sink,
        AlertsSettings(security_signals=False),  # installed even with the layer off
        ClusterSettings(node_id=node_id),
        object(),  # no clean row here, so nothing reads the state
    )
    hook = getattr(engine, "on_graph_stopped", None)
    try:
        cast(Any, audit_tee).emit_audit_tee(
            action="config_loaded",
            actor="system",
            channel_id=None,
            detail=json.dumps({"loosenings": ["alerts.security_signals"]}),
            ts=0.0,
            row_id=1,
            seq=1,
            row_hash="0" * 64,
        )
    finally:
        remove()
    subject = "posture:start@node:h-1" if clustered else "posture:start"
    assert [(s, n) for s, n, _c, _d in sink.signals] == [("posture_loosened", subject)]
    assert sink.restored == []  # the remover does not: the graph is still serving
    assert (hook is not None) == resolved_at_stop
    if hook is not None:
        hook()
    assert sink.restored == ([subject] if resolved_at_stop else [])


def test_a_failing_posture_restored_never_reaches_the_audit_writer() -> None:
    class _Broken(LoggingAlertSink):
        def posture_restored(self, name: str) -> None:
            raise RuntimeError("sink down")

    _start(SecuritySignalDetector(_Broken(), _thresholds()), [])  # must not raise


async def test_the_notifier_resolves_posture_loosened_without_a_page() -> None:
    upserts: list[str] = []
    resolves: list[tuple[str, str]] = []

    class _Store:
        async def upsert_alert_instance(self, *, event_type: str, **_kw: Any) -> None:
            upserts.append(event_type)

        async def resolve_alert_instances_for(
            self, *, event_type: str, connection: str, **_kw: Any
        ) -> None:
            resolves.append((event_type, connection))

    sink = NotifierAlertSink([], store=cast(Any, _Store()))
    sink.posture_restored("posture:start")
    for _ in range(50):
        if resolves:
            break
        await asyncio.sleep(0.01)
    assert resolves == [("posture_loosened", "posture:start")]
    assert upserts == []


def test_the_logging_sink_logs_posture_restored_at_debug(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.pipeline.alerts"):
        LoggingAlertSink().posture_restored("posture:start")
    (record,) = caplog.records
    assert record.levelno == logging.DEBUG and "posture_restored" in record.getMessage()


def test_security_md_states_the_live_subject_table_size() -> None:
    """docs/SECURITY.md gives operators the table size, since the overflow alert starts past it;
    pinned so the figure moves with the constant (BACKLOG #5508)."""
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SECURITY.md").read_text("utf-8")
    assert f"at most {MAX_SUBJECTS} subjects one by one (`MAX_SUBJECTS`)" in doc
