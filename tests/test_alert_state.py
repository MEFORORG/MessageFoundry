# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Operator alert-state — the resolvable ``alert_instance`` store layer + the ``NotifierAlertSink``
side-observer that upserts/auto-resolves it (ADR 0044, #56).

Covers the load-bearing invariants: the open->ack->resolve lifecycle, de-dup on ADR 0014's
``(event_type, connection)`` throttle key, recording even when a rule suppresses the notification,
auto-resolution on the inverse lifecycle signal, the side-observer guarantee (no queue row / no
finalizer touched / never raises into ``_emit``), and three-backend schema/method parity.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import sqlite3
import threading
import warnings
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import AlertRule, AlertSeverity
from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
from messagefoundry.store.crypto import MARKER_PREFIX, generate_key, make_cipher
from messagefoundry.store.store import (
    _ALERT_SEVERITY_RANK,
    _ALERT_SEVERITY_RANK_SQL,
    AlertSummary,
    MessageStore,
)
from tests._store_audit import ALERT_AUDIT

# --- store lifecycle ---------------------------------------------------------


async def test_first_fire_opens_instance(tmp_path: Path) -> None:
    # AC-1: first fire opens one `open` instance with count=1 and first_seen == last_seen.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        rows = await store.list_active_alert_instances(allowed_channels=None)
        assert len(rows) == 1
        a = rows[0]
        assert a.event_type == "connection_error" and a.connection == "OB_X"
        assert a.status == "open" and a.count == 1
        assert a.first_seen == 100.0 and a.last_seen == 100.0
        assert a.severity == "critical"
    finally:
        await store.close()


async def test_refire_dedupes_on_throttle_key(tmp_path: Path) -> None:
    # AC-2: a re-fire folds into the existing open instance (count++ / last_seen advances), no 2nd row.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_X", severity="warning", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_X", severity="critical", now=150.0
        )
        rows = await store.list_active_alert_instances(allowed_channels=None)
        assert len(rows) == 1
        a = rows[0]
        assert a.count == 2
        assert a.first_seen == 100.0 and a.last_seen == 150.0
        assert a.severity == "critical"  # last write wins
        # A DIFFERENT key opens a distinct instance (de-dup is per (type, connection)).
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_Y", severity="warning", now=160.0
        )
        assert len(await store.list_active_alert_instances(allowed_channels=None)) == 2
    finally:
        await store.close()


async def test_ack_transitions_and_excludes_from_open_count(tmp_path: Path) -> None:
    # AC-4 (store half): ack sets acknowledged + acked_by/acked_at and drops out of the open count.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert (
            await store.ack_alert_instance(a.id, actor="scott", now=200.0, audit=ALERT_AUDIT)
            is True
        )
        got = await store.get_alert_instance(a.id, allowed_channels=None)
        assert got is not None
        assert got.status == "acknowledged" and got.acked_by == "scott" and got.acked_at == 200.0
        # acknowledged stays VISIBLE on the active list but is EXCLUDED from alerts_active (open count).
        assert {r.id for r in await store.list_active_alert_instances(allowed_channels=None)} == {
            a.id
        }
        assert await store.count_open_alerts_by_connection() == {}
        # an unknown / already-resolved id returns False
        assert await store.ack_alert_instance(99999, actor="scott", audit=ALERT_AUDIT) is False
    finally:
        await store.close()


async def test_acknowledged_refire_stays_acknowledged(tmp_path: Path) -> None:
    # An acknowledged instance that re-fires folds in (count++) but does NOT pop back to open.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        await store.ack_alert_instance(a.id, actor="scott", now=120.0, audit=ALERT_AUDIT)
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=130.0
        )
        got = await store.get_alert_instance(a.id, allowed_channels=None)
        assert got is not None
        assert got.status == "acknowledged" and got.count == 2 and got.last_seen == 130.0
        assert await store.count_open_alerts_by_connection() == {}  # still not "open"
    finally:
        await store.close()


async def test_resolve_and_reopen(tmp_path: Path) -> None:
    # Resolve closes the instance; the SAME key may then open a FRESH instance (the partial index frees it).
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert await store.resolve_alert_instance(a.id, now=200.0, audit=ALERT_AUDIT) is True
        assert await store.list_active_alert_instances(allowed_channels=None) == []
        assert (
            await store.resolve_alert_instance(a.id, audit=ALERT_AUDIT) is False
        )  # already resolved
        # the key is now free — a new fire opens a brand-new (distinct id) open instance
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="warning", now=300.0
        )
        (b,) = await store.list_active_alert_instances(allowed_channels=None)
        assert b.id != a.id and b.status == "open" and b.count == 1
    finally:
        await store.close()


async def test_auto_resolves_on_inverse_signal(tmp_path: Path) -> None:
    # AC-5 (store half): the inverse-event resolver closes the matching live instance(s) for the key.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_Y", severity="critical", now=110.0
        )
        n = await store.resolve_alert_instances_for(
            event_type="connection_error", connection="OB_X", now=200.0
        )
        assert n == 1
        assert {
            r.connection for r in await store.list_active_alert_instances(allowed_channels=None)
        } == {"OB_Y"}
        # a no-match resolve is a no-op (0)
        assert (
            await store.resolve_alert_instances_for(event_type="connection_error", connection="ZZ")
            == 0
        )
    finally:
        await store.close()


async def test_count_open_by_connection(tmp_path: Path) -> None:
    # AC-6 (store half): count_open_alerts_by_connection counts ONLY open instances, per connection.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_X", severity="warning", now=101.0
        )
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_Y", severity="critical", now=102.0
        )
        (acked,) = [
            r
            for r in await store.list_active_alert_instances(allowed_channels=None)
            if r.connection == "OB_Y"
        ]
        await store.ack_alert_instance(
            acked.id, actor="scott", audit=ALERT_AUDIT
        )  # ack drops OB_Y to 0 open
        assert await store.count_open_alerts_by_connection() == {"OB_X": 2}
    finally:
        await store.close()


async def test_summary_counts_past_any_page_and_ranks_by_severity(tmp_path: Path) -> None:
    # #1564, the defect itself: 200 warnings plus ONE older critical. The bell derived both numbers
    # from list_active_alert_instances(limit=200), so the critical fell off the newest-first page and
    # it reported count=200, severity=warning. The aggregate sees all 201 rows and the critical wins.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_OLD", severity="critical", now=1.0
        )
        for i in range(200):
            await store.upsert_alert_instance(
                event_type=f"queue_buildup_{i}",
                connection="OB_X",
                severity="warning",
                now=100.0 + i,
            )
        # The page the bell used to count: full, and the older critical is not on it.
        page = await store.list_active_alert_instances(limit=200, allowed_channels=None)
        assert len(page) == 200 and all(a.severity == "warning" for a in page)

        summary = await store.summarize_active_alert_instances(allowed_channels=None)
        assert summary.total == 201
        assert summary.worst_severity == "critical"
    finally:
        await store.close()


async def test_summary_is_scoped_and_counts_acknowledged(tmp_path: Path) -> None:
    # Two properties the aggregate must not lose, either of which would be silent:
    #   1. it applies `allowed_channels`, so it cannot disclose the existence or severity of an alert
    #      outside the caller's channels (a leak strictly worse than the truncation being fixed);
    #   2. "active" is open OR acknowledged -- the predicate list_active_alert_instances uses, NOT
    #      count_open_alerts_by_connection's open-only one, which would drop acked rows the bell counts.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="IN_MINE", severity="warning", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="connection_error", connection="IN_THEIRS", severity="critical", now=101.0
        )
        (mine,) = [
            r
            for r in await store.list_active_alert_instances(allowed_channels=None)
            if r.connection == "IN_MINE"
        ]
        await store.ack_alert_instance(mine.id, actor="scott", audit=ALERT_AUDIT)

        scoped = await store.summarize_active_alert_instances(allowed_channels=["IN_MINE"])
        assert scoped.total == 1, "acknowledged instances stay active and stay counted"
        assert scoped.worst_severity == "warning", (
            "the out-of-scope critical must not reach the bell"
        )

        assert await store.summarize_active_alert_instances(allowed_channels=[]) == AlertSummary(
            total=0, worst_severity=None
        )
        unscoped = await store.summarize_active_alert_instances(allowed_channels=None)
        assert unscoped == AlertSummary(total=2, worst_severity="critical")
    finally:
        await store.close()


async def test_summary_ignores_resolved_and_unrankable_severities(tmp_path: Path) -> None:
    # A resolved instance leaves the aggregate entirely. And a severity outside ADR 0014's vocabulary
    # ranks below every known one (SQL `ELSE 0`), so it is counted but can never be reported as the
    # worst -- the same thing the console helper did with a list it could not rank.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_X", severity="nonsense", now=101.0
        )
        assert await store.summarize_active_alert_instances(allowed_channels=None) == AlertSummary(
            total=2, worst_severity="critical"
        )

        (crit,) = [
            r
            for r in await store.list_active_alert_instances(allowed_channels=None)
            if r.severity == "critical"
        ]
        await store.resolve_alert_instance(crit.id, audit=ALERT_AUDIT)
        assert await store.summarize_active_alert_instances(allowed_channels=None) == AlertSummary(
            total=1, worst_severity=None
        )

        await store.resolve_alert_instances_for(event_type="queue_buildup", connection="OB_X")
        assert await store.summarize_active_alert_instances(allowed_channels=None) == AlertSummary(
            total=0, worst_severity=None
        )
    finally:
        await store.close()


def test_severity_rank_covers_the_whole_vocabulary() -> None:
    # The store ranks severities; `config.settings.AlertSeverity` OWNS the vocabulary. A member added
    # there and not ranked here would fall to the SQL `ELSE 0` floor -- counted, but never able to win
    # the bell, silently and with no import error. That is the same shape as the defect #1564 fixed,
    # one layer down, so the coupling is asserted rather than left to a comment.
    assert set(_ALERT_SEVERITY_RANK) == {s.value for s in AlertSeverity}
    assert sorted(_ALERT_SEVERITY_RANK.values()) == list(range(1, len(AlertSeverity) + 1))


def test_severity_rank_sql_quotes_its_literals() -> None:
    # The ranking BEHAVIOUR is guarded by test_summary_counts_past_any_page_and_ranks_by_severity,
    # which a name-MAX implementation fails. This pins the one property that test cannot see, because
    # SQLite would accept it either way in some shapes: each severity is single-QUOTED. Unquoted,
    # `WHEN info` parses as a column reference rather than a literal.
    for name in _ALERT_SEVERITY_RANK:
        assert f"'{name}'" in _ALERT_SEVERITY_RANK_SQL
    assert _ALERT_SEVERITY_RANK["critical"] > _ALERT_SEVERITY_RANK["warning"]


async def test_reason_encrypted_at_rest(tmp_path: Path) -> None:
    # Metadata-only + the scrubbed reason is encrypted at rest (parity with connection_event.reason).
    key = generate_key()
    cipher = make_cipher(key)
    db = tmp_path / "enc.db"
    store = await MessageStore.open(db, cipher=cipher)
    try:
        await store.upsert_alert_instance(
            event_type="connection_error",
            connection="OB_X",
            severity="critical",
            reason="connect refused to 10.0.0.9",
            now=100.0,
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert a.reason == "connect refused to 10.0.0.9"  # decrypted at the boundary
    finally:
        await store.close()
    con = sqlite3.connect(db)
    try:
        raw = con.execute("SELECT reason FROM alert_instance").fetchone()[0]
        # Version-agnostic marker: the claim is "enciphered at rest", not which mfenc format wrote it.
        # That belongs to the cipher — v1 from make_cipher's default here, v2 wherever the store builds
        # its cipher via build_cipher (write_v2=[store].aad_bind) or under MEFOR_TEST_FORCE_AAD_BIND.
        assert isinstance(raw, str) and raw.startswith(MARKER_PREFIX)  # ciphertext on disk
        assert "refused" not in raw
    finally:
        con.close()


async def test_purge_resolved_only(tmp_path: Path) -> None:
    # AC-8 (retention half): only RESOLVED instances older than the cutoff are pruned; open/ack survive.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_OPEN", severity="critical", now=100.0
        )
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_RESOLVED", severity="critical", now=100.0
        )
        (r,) = [
            x
            for x in await store.list_active_alert_instances(allowed_channels=None)
            if x.connection == "OB_RESOLVED"
        ]
        await store.resolve_alert_instance(r.id, now=100.0, audit=ALERT_AUDIT)
        purged = await store.purge_alert_instances(older_than=200.0)
        assert purged == 1  # the resolved one
        assert {
            x.connection for x in await store.list_active_alert_instances(allowed_channels=None)
        } == {"OB_OPEN"}
        # a too-recent resolved row is NOT purged
        await store.upsert_alert_instance(
            event_type="queue_buildup", connection="OB_RECENT", severity="warning", now=500.0
        )
        (rec,) = [
            x
            for x in await store.list_active_alert_instances(allowed_channels=None)
            if x.connection == "OB_RECENT"
        ]
        await store.resolve_alert_instance(rec.id, now=500.0, audit=ALERT_AUDIT)
        assert await store.purge_alert_instances(older_than=200.0) == 0
    finally:
        await store.close()


async def test_escalation_tier_persisted_monotonic(tmp_path: Path) -> None:
    # #81 (store half): upsert persists escalation_tier and keeps it MONOTONIC within an open instance
    # (a lower tier on a later fire never lowers it); a resolve+reopen starts fresh at the given tier.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="warning", now=100.0
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert a.escalation_tier == 0
        await store.upsert_alert_instance(
            event_type="connection_error",
            connection="OB_X",
            severity="critical",
            escalation_tier=2,
            now=110.0,
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert a.escalation_tier == 2 and a.count == 2
        # a later fire at a LOWER tier does not lower it (monotonic MAX/GREATEST/CASE)
        await store.upsert_alert_instance(
            event_type="connection_error",
            connection="OB_X",
            severity="warning",
            escalation_tier=1,
            now=120.0,
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert a.escalation_tier == 2
        # resolve + reopen starts a fresh instance at the fresh tier
        await store.resolve_alert_instance(a.id, now=130.0, audit=ALERT_AUDIT)
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="warning", now=140.0
        )
        (b,) = await store.list_active_alert_instances(allowed_channels=None)
        assert b.id != a.id and b.escalation_tier == 0
    finally:
        await store.close()


async def _assert_suspended_until_after_reads_only_open_suspends(store: Any) -> None:
    """Vault BACKLOG #3100 item 14, the suspend prime's read, run on each backend: with
    ``suspended_until_after`` set, only live instances suspended past it are read, under the
    channel scope and the limit, so newer unsuspended ones cannot crowd one out."""
    for connection, now in (("OB_X", 100.0), ("OB_Y", 200.0), ("OB_Z", 300.0)):
        await store.upsert_alert_instance(
            event_type="connection_error", connection=connection, severity="critical", now=now
        )
    rows = {r.connection: r for r in await store.list_active_alert_instances(allowed_channels=None)}
    assert await store.suspend_alert_instance(rows["OB_X"].id, until=9.0e9, audit=ALERT_AUDIT)
    assert await store.suspend_alert_instance(rows["OB_Z"].id, until=500.0, audit=ALERT_AUDIT)
    [newest] = await store.list_active_alert_instances(limit=1, allowed_channels=None)
    assert newest.connection == "OB_Z"  # the control: unfiltered, the cap keeps only the newest
    for scope in (None, ["OB_X", "OB_Y"]):
        got = await store.list_active_alert_instances(
            limit=1, allowed_channels=scope, suspended_until_after=1000.0
        )
        assert [r.connection for r in got] == ["OB_X"], scope
    assert (
        await store.list_active_alert_instances(
            allowed_channels=["OB_Y", "OB_Z"], suspended_until_after=1000.0
        )
        == []
    )


async def test_suspended_until_after_reads_only_open_suspends(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await _assert_suspended_until_after_reads_only_open_suspends(store)
    finally:
        await store.close()


async def test_suspended_until_after_binds_in_order_on_the_server_stores() -> None:
    """Vault BACKLOG #3100 item 14. The Postgres and SQL Server reads are run for real only on
    their hosted legs, so this pins, with no server, that the filter's value is bound where its
    placeholder sits: Postgres numbers ``$n`` from the params, and SQL Server's ``TOP (?)`` keeps
    the first one. A misbound value would fail the read, and the prime would seed no suspend."""
    from messagefoundry.store.postgres import PostgresStore
    from messagefoundry.store.sqlserver import SqlServerStore

    seen: list[tuple[str, tuple[Any, ...]]] = []

    class _Pool:
        async def fetch(self, sql: str, *params: Any) -> list[Any]:
            seen.append((sql, params))
            return []

    pg = PostgresStore.__new__(PostgresStore)
    pg._pool = _Pool()
    await pg.list_active_alert_instances(
        limit=5, allowed_channels=["OB_X"], suspended_until_after=1000.0
    )
    sql, params = seen.pop()
    assert params == (["OB_X"], 1000.0, 5)  # the scope binds as one array
    assert "suspended_until > $2" in sql and "LIMIT $3" in sql

    async def _fetchall(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        seen.append((sql, params))
        return []

    ss = SqlServerStore.__new__(SqlServerStore)
    ss._fetchall = _fetchall  # type: ignore[method-assign]
    await ss.list_active_alert_instances(
        limit=5, allowed_channels=["OB_X"], suspended_until_after=1000.0
    )
    sql, params = seen.pop()
    assert params == (5, "OB_X", "OB_X", 1000.0)  # the exact scope binds the names twice (#5659)
    assert sql.count("?") == 4 and sql.index("connection IN") < sql.index("suspended_until > ?")


async def test_suspend_and_resume_instance(tmp_path: Path) -> None:
    # #143 (store half): suspend sets suspended_until (NOTIFICATION-only — status/count/visibility
    # untouched, so the instance stays on the active list); resume clears it.
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        (a,) = await store.list_active_alert_instances(allowed_channels=None)
        assert a.suspended_until is None
        got = await store.suspend_alert_instance(a.id, until=500.0, now=100.0, audit=ALERT_AUDIT)
        assert got is not None and got.suspended_until == 500.0
        # AC-3: still open, still counted, still visible — suspend gates NOTIFICATION only.
        assert got.status == "open"
        assert await store.count_open_alerts_by_connection() == {"OB_X": 1}
        (still,) = await store.list_active_alert_instances(allowed_channels=None)
        assert still.suspended_until == 500.0
        # resume clears the window
        resumed = await store.resume_alert_instance(a.id, audit=ALERT_AUDIT)
        assert resumed is not None and resumed.suspended_until is None
        # unknown / resolved id -> None (both suspend and resume)
        assert await store.suspend_alert_instance(99999, until=500.0, audit=ALERT_AUDIT) is None
        await store.resolve_alert_instance(a.id, now=600.0, audit=ALERT_AUDIT)
        assert await store.suspend_alert_instance(a.id, until=700.0, audit=ALERT_AUDIT) is None
        assert await store.resume_alert_instance(a.id, audit=ALERT_AUDIT) is None
    finally:
        await store.close()


async def test_instance_write_is_side_observer(tmp_path: Path) -> None:
    # AC-9 (store half): an alert-instance write touches NO queue row and does not change message counts
    # or disposition — it is invisible to the finalizer (which scans `FROM queue` only).
    store = await MessageStore.open(tmp_path / "a.db")
    try:
        before = await store.stats()
        await store.upsert_alert_instance(
            event_type="connection_error", connection="OB_X", severity="critical", now=100.0
        )
        after = await store.stats()
        assert after == before  # no message/queue rows created
    finally:
        await store.close()


# --- the NotifierAlertSink side observer -------------------------------------


class _RecordingStore:
    """A minimal in-memory stand-in for the alert-state slice the sink uses, so the sink wiring can be
    exercised without a real store. Records the upsert/auto-resolve calls the sink makes."""

    def __init__(self) -> None:
        self.upserts: list[dict[str, object]] = []
        self.resolves: list[dict[str, object]] = []
        self.raise_on_upsert = False

    async def upsert_alert_instance(
        self,
        *,
        event_type: str,
        connection: str,
        severity: str,
        reason: str | None = None,
        escalation_tier: int = 0,
        now: float | None = None,
    ) -> None:
        if self.raise_on_upsert:
            raise RuntimeError("boom")  # the sink must swallow this (AC-9)
        self.upserts.append(
            {
                "event_type": event_type,
                "connection": connection,
                "severity": severity,
                "reason": reason,
                "escalation_tier": escalation_tier,
            }
        )

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = None
    ) -> int:
        self.resolves.append({"event_type": event_type, "connection": connection})
        return 1

    async def list_active_alert_instances(
        self,
        *,
        limit: int = 1000,
        allowed_channels: object,
        suspended_until_after: float | None = None,
    ) -> list[Any]:
        return []


async def _drain(sink: NotifierAlertSink) -> None:
    # Let the fire-and-forget state tasks the sink scheduled run to completion.
    for _ in range(10):
        if not sink._state_tasks:
            break
        await asyncio.gather(*list(sink._state_tasks), return_exceptions=True)
        await asyncio.sleep(0)


async def test_emit_upserts_instance_on_throttle_key() -> None:
    store = _RecordingStore()
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    assert store.upserts == [
        {
            "event_type": "connection_error",
            "connection": "OB_X",
            "severity": AlertSeverity.WARNING.value,
            "reason": "refused",
            "escalation_tier": 0,
        }
    ]


async def test_suppressed_notification_still_recorded() -> None:
    # AC-3: a rule that suppresses the NOTIFICATION (transports=[]) still records the instance — the
    # dashboard shows the open condition the operator chose not to be paged about.
    store = _RecordingStore()
    rule = AlertRule(event_type="connection_error", connection="*", transports=[])
    sink = NotifierAlertSink([], rules=[rule], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    assert len(store.upserts) == 1  # recorded despite suppression
    assert store.upserts[0]["connection"] == "OB_X"


async def test_per_rule_mute_still_records_instance() -> None:
    # #143 (AC-3): a per-rule static mute (mute=True) suppresses the NOTIFICATION but STILL records the
    # instance — the dashboard shows the open condition the operator chose to mute.
    store = _RecordingStore()
    rule = AlertRule(event_type="connection_error", connection="*", mute=True)
    sink = NotifierAlertSink([], rules=[rule], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    assert len(store.upserts) == 1 and store.upserts[0]["connection"] == "OB_X"


async def test_connection_restored_auto_resolves() -> None:
    # AC-5 (sink half): the inverse signal resolves the matching connection_error instance, with NO
    # notification path involved.
    store = _RecordingStore()
    sink = NotifierAlertSink([], store=store)
    sink.connection_restored("OB_X")
    await _drain(sink)
    assert store.upserts == []  # a recovery records no new instance
    assert store.resolves == [{"event_type": "connection_error", "connection": "OB_X"}]


async def test_state_write_failure_never_raises() -> None:
    # AC-9 (sink half): a store error in the side observer is swallowed — it never propagates into the
    # synchronous _emit caller (a delivery worker) and the notification path is unaffected.
    store = _RecordingStore()
    store.raise_on_upsert = True
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")  # must not raise
    await _drain(sink)  # the background task swallows the RuntimeError


async def test_no_store_is_noop() -> None:
    # With no store wired (state tracking off) the sink behaves byte-identically to pre-#56: emit works,
    # no state tasks are scheduled.
    sink = NotifierAlertSink([])  # store=None
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    sink.connection_restored("OB_X")
    assert sink._state_tasks == set()


# --- per-key write ordering (BACKLOG #2272 defect 8) --------------------------


class _GatedStore(_RecordingStore):
    """A recording store that holds open instances by key and can stall one write kind on a gate.

    ``open`` is the state a real store would end in; ``log`` is the order the writes landed."""

    def __init__(self, *, slow: str) -> None:
        super().__init__()
        # "upsert" or "resolve": that kind waits on ``gate`` for one named connection.
        self.slow = slow
        self.slow_connection = "OB_X"
        self.gate = asyncio.Event()
        self.open: set[str] = set()
        self.log: list[str] = []

    async def _maybe_wait(self, kind: str, connection: str) -> None:
        if kind == self.slow and connection == self.slow_connection:
            await self.gate.wait()

    async def upsert_alert_instance(
        self,
        *,
        event_type: str,
        connection: str,
        severity: str,
        reason: str | None = None,
        escalation_tier: int = 0,
        now: float | None = None,
    ) -> None:
        await self._maybe_wait("upsert", connection)
        self.open.add(f"{event_type}:{connection}")
        self.log.append(f"upsert {connection}")

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = None
    ) -> int:
        await self._maybe_wait("resolve", connection)
        self.open.discard(f"{event_type}:{connection}")
        self.log.append(f"resolve {connection}")
        return 1


async def _spin(turns: int = 20) -> None:
    for _ in range(turns):
        await asyncio.sleep(0)


async def test_slow_raise_then_fast_clear_ends_resolved() -> None:
    # The raise's upsert stalls; the clear emitted after it must not land first, or the store ends
    # with a condition open that the engine already cleared.
    store = _GatedStore(slow="upsert")
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    sink.connection_restored("OB_X")
    await _spin()
    assert store.log == []  # the resolve waits behind the stalled upsert for the same key
    store.gate.set()
    await _drain(sink)
    assert store.log == ["upsert OB_X", "resolve OB_X"]
    assert store.open == set()
    assert sink._state_locks == {}  # the per-key lock entry is dropped once nothing holds it


async def test_slow_clear_then_fast_raise_ends_open() -> None:
    # The reverse order: a clear stalls and a fresh raise follows. The raise must win.
    store = _GatedStore(slow="resolve")
    sink = NotifierAlertSink([], store=store)
    sink.connection_restored("OB_X")
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _spin()
    store.gate.set()
    await _drain(sink)
    assert store.log == ["resolve OB_X", "upsert OB_X"]
    assert store.open == {"connection_error:OB_X"}


async def test_writes_for_different_keys_stay_concurrent() -> None:
    # Control: a stalled write for OB_X must not hold up a write for OB_Y.
    store = _GatedStore(slow="upsert")
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    sink.connection_error("OB_Y", kind="connection_lost", detail="refused")
    await _spin()
    assert store.log == ["upsert OB_Y"]  # OB_Y landed while OB_X is still stalled
    store.gate.set()
    await _drain(sink)
    assert store.log == ["upsert OB_Y", "upsert OB_X"]


def _new_state_task(sink: NotifierAlertSink, before: set[asyncio.Task[None]]) -> asyncio.Task[None]:
    (task,) = sink._state_tasks - before
    return task


async def test_cancelled_holder_releases_the_next_write() -> None:
    # A write cancelled while it holds the key must let the one queued behind it run.
    store = _GatedStore(slow="upsert")
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    first = _new_state_task(sink, set())
    sink.connection_restored("OB_X")
    await _spin()
    first.cancel()
    await _drain(sink)
    assert store.log == ["resolve OB_X"]
    assert store.open == set()


async def test_cancelled_middle_waiter_keeps_later_writes_in_order() -> None:
    # A slow upsert holds the key with three writes queued behind it. Cancelling the middle one must
    # leave the other two in emit order, and a write emitted after the cancel must still queue last.
    store = _GatedStore(slow="upsert")
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")  # A: stalls
    await _spin()  # A now holds the lock and waits on the gate
    store.slow = "none"  # so only A stalls; later upserts run once they hold the lock
    sink.connection_restored("OB_X")  # B: waits
    before = set(sink._state_tasks)
    sink.connection_error("OB_X", kind="connection_lost", detail="again")  # C: cancelled below
    middle = _new_state_task(sink, before)
    sink.connection_error("OB_X", kind="connection_lost", detail="last")  # D: waits
    await _spin()
    middle.cancel()
    await _spin()
    assert middle.cancelled()
    sink.connection_restored("OB_X")  # E: emitted after the cancel
    await _spin()
    assert store.log == []  # everything still queued behind the stalled upsert
    store.gate.set()
    await _drain(sink)
    assert store.log == ["upsert OB_X", "resolve OB_X", "upsert OB_X", "resolve OB_X"]
    assert store.open == set()
    assert sink._state_locks == {}


async def test_write_cancelled_before_it_starts_leaks_no_coroutine() -> None:
    # Loop shutdown cancels fresh tasks before their first step. Neither the wrapper they carry nor
    # a store coroutine may be left to warn "never awaited" at garbage collection; since BACKLOG
    # #3756 the store coroutine is built only once the task runs.
    store = _GatedStore(slow="upsert")
    sink = NotifierAlertSink([], store=store)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        sink.connection_error("OB_X", kind="connection_lost", detail="refused")
        sink.connection_restored("OB_X")
        tasks = list(sink._state_tasks)
        for task in tasks:
            task.cancel()
        await _spin()
        assert all(task.cancelled() for task in tasks)
        del tasks  # drop the last references so the wrappers are collected here
        gc.collect()
    assert not _store_coroutine_leaks(caught)
    assert store.log == []


# --- bounded retry of an inverse's resolve (BACKLOG #3756) ---------------------


class _FlakyResolveStore(_GatedStore):
    """A gated store whose resolve fails its first ``fail`` calls, then lands."""

    def __init__(self, *, fail: int) -> None:
        super().__init__(slow="none")
        self.fail = fail
        self.resolve_calls = 0
        self.upsert_calls = 0

    async def upsert_alert_instance(self, **kwargs: Any) -> None:
        self.upsert_calls += 1
        if self.raise_on_upsert:
            raise RuntimeError("boom")
        await super().upsert_alert_instance(**kwargs)

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = None
    ) -> int:
        self.resolve_calls += 1
        if self.resolve_calls <= self.fail:
            raise sqlite3.OperationalError("synthetic: database is locked")
        return await super().resolve_alert_instances_for(
            event_type=event_type, connection=connection, now=now
        )


@pytest.fixture
def no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    zeros = (0.0,) * len(NotifierAlertSink._INVERSE_RETRY_DELAYS)
    monkeypatch.setattr(NotifierAlertSink, "_INVERSE_RETRY_DELAYS", zeros)


_ATTEMPTS = len(NotifierAlertSink._INVERSE_RETRY_DELAYS) + 1
_SINK_LOG = "messagefoundry.pipeline.alert_sinks"


def _errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.usefixtures("no_backoff")
async def test_a_resolve_that_fails_then_lands_resolves_the_alert(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert _ATTEMPTS > 1
    store = _FlakyResolveStore(fail=_ATTEMPTS - 1)
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    settled: list[bool] = []
    with caplog.at_level(logging.WARNING, logger=_SINK_LOG):
        sink._record_state(
            {"type": "connection_restored", "connection": "OB_X"}, "info", on_settled=settled.append
        )
        await _drain(sink)
    assert store.resolve_calls == _ATTEMPTS
    assert store.open == set()
    assert settled == [True]
    assert _errors(caplog) == []


@pytest.mark.usefixtures("no_backoff")
async def test_a_resolve_that_always_fails_gives_up_and_logs_an_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = _FlakyResolveStore(fail=10 * _ATTEMPTS)
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    settled: list[bool] = []
    with caplog.at_level(logging.WARNING, logger=_SINK_LOG):
        sink._record_state(
            {"type": "connection_restored", "connection": "OB_X"}, "info", on_settled=settled.append
        )
        await _drain(sink)
    assert store.resolve_calls == _ATTEMPTS
    assert store.open == {"connection_error:OB_X"}
    assert settled == [False]  # once, after the last attempt
    (error,) = _errors(caplog)
    assert "connection_error" in error and "'OB_X'" in error
    assert "connection_error:OB_X" not in error  # the fields, never the state key
    assert sink._state_locks == {}


@pytest.mark.usefixtures("no_backoff")
async def test_an_upsert_is_not_retried() -> None:
    store = _FlakyResolveStore(fail=0)
    store.raise_on_upsert = True
    sink = NotifierAlertSink([], store=store)
    sink.connection_error("OB_X", kind="connection_lost", detail="refused")
    await _drain(sink)
    assert store.upsert_calls == 1


def test_the_retry_waits_fit_inside_the_stop_drain() -> None:
    # The waits alone; an attempt's own time is not bounded here (see the constant's comment).
    from messagefoundry.pipeline.engine import _ALERT_STATE_DRAIN_SECONDS

    assert sum(NotifierAlertSink._INVERSE_RETRY_DELAYS) < _ALERT_STATE_DRAIN_SECONDS


async def test_a_raise_emitted_during_a_resolve_retry_lands_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The resolve fails once and waits out its backoff. A raise emitted meanwhile for the same key
    # must not land in that gap, or the retry would then close a condition that is open again.
    # The backoff waits on a gate rather than the clock, so the test does not race a timer.
    gate = asyncio.Event()
    real_sleep = asyncio.sleep

    async def gated_sleep(delay: float, result: Any = None) -> Any:
        if delay == 30.0:
            await gate.wait()
            return result
        return await real_sleep(delay, result)

    monkeypatch.setattr(NotifierAlertSink, "_INVERSE_RETRY_DELAYS", (30.0, 30.0, 30.0))
    monkeypatch.setattr(asyncio, "sleep", gated_sleep)
    store = _FlakyResolveStore(fail=1)
    sink = NotifierAlertSink([], store=store)
    sink.connection_restored("OB_X")
    await _spin()
    assert store.resolve_calls == 1  # the first attempt failed; the retry is waiting
    try:
        sink.connection_error("OB_X", kind="connection_lost", detail="refused")
        await _spin()
        assert store.upsert_calls == 0  # queued behind the resolve's retry, under the key's lock
    finally:
        gate.set()
    await _drain(sink)
    assert store.log == ["resolve OB_X", "upsert OB_X"]
    assert store.open == {"connection_error:OB_X"}
    assert sink._state_locks == {}


async def test_drain_state_cancels_a_retry_still_running_at_its_deadline(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(NotifierAlertSink, "_INVERSE_RETRY_DELAYS", (30.0, 30.0, 30.0))
    store = _FlakyResolveStore(fail=10 * _ATTEMPTS)
    sink = NotifierAlertSink([], store=store)
    settled: list[bool] = []
    with caplog.at_level(logging.WARNING, logger=_SINK_LOG):
        sink._record_state(
            {"type": "connection_restored", "connection": "OB_X"}, "info", on_settled=settled.append
        )
        (task,) = sink._state_tasks
        try:
            await _spin()
            assert store.resolve_calls == 1  # failed once, now sleeping its 30 s backoff
            await asyncio.wait_for(sink.drain_state(0), timeout=5.0)
            await _spin()
        finally:
            task.cancel()
    assert task.cancelled()
    assert store.resolve_calls == 1
    assert settled == [False]
    errors = _errors(caplog)
    assert any("alert-state drain ended" in e for e in errors)
    assert any("cancelled before it landed" in e and "'OB_X'" in e for e in errors)
    assert sink._state_tasks == set() and sink._state_locks == {} and sink._retrying == set()


async def test_drain_state_leaves_a_first_attempt_running_at_its_deadline() -> None:
    # A write on its first attempt is not cancelled at the deadline, so a clear raised on the way
    # out can still land while the store closes (BACKLOG #2272). Only a retry is stopped.
    store = _GatedStore(slow="resolve")
    sink = NotifierAlertSink([], store=store)
    sink.connection_restored("OB_X")
    (task,) = sink._state_tasks
    await _spin()
    await asyncio.wait_for(sink.drain_state(0), timeout=5.0)
    await _spin()
    assert not task.done()
    store.gate.set()
    await _drain(sink)
    assert store.log == ["resolve OB_X"]


@pytest.mark.usefixtures("no_backoff")
async def test_no_retry_starts_once_drain_state_has_run(caplog: pytest.LogCaptureFixture) -> None:
    # The store is about to close, so a resolve that fails after the drain gives up at once.
    store = _FlakyResolveStore(fail=10 * _ATTEMPTS)
    sink = NotifierAlertSink([], store=store)
    await sink.drain_state(0)
    with caplog.at_level(logging.WARNING, logger=_SINK_LOG):
        sink.connection_restored("OB_X")
        await _drain(sink)
    assert store.resolve_calls == 1
    (error,) = _errors(caplog)
    assert "gave up after 1 attempt" in error


def _store_coroutine_leaks(caught: list[warnings.WarningMessage]) -> list[str]:
    # Match only this sink's coroutines: the session-scoped loop may collect an unrelated test's
    # leak inside the same block.
    names = ("upsert_alert_instance", "resolve_alert_instances_for", "_run_state")
    return [
        str(w.message)
        for w in caught
        if "never awaited" in str(w.message) and any(n in str(w.message) for n in names)
    ]


def test_emit_with_no_running_loop_leaks_no_coroutine() -> None:
    # An emit off any event loop drops the state write. The wrapper must not be left to warn
    # "never awaited", and no store coroutine may be built (BACKLOG #3756).
    store = _GatedStore(slow="none")
    sink = NotifierAlertSink([], store=store)

    def emit() -> None:
        sink.connection_error("OB_X", kind="connection_lost", detail="refused")
        sink.connection_restored("OB_X")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        # A fresh thread has no event loop at all; the test thread may hold the session loop.
        worker = threading.Thread(target=emit)
        worker.start()
        worker.join()
        gc.collect()
    assert not _store_coroutine_leaks(caught)
    assert sink._state_tasks == set()


# --- three-backend parity (AC-8) ---------------------------------------------


_ALERT_API = frozenset(
    {
        "upsert_alert_instance",
        "list_active_alert_instances",
        "ack_alert_instance",
        "resolve_alert_instance",
        "resolve_alert_instances_for",
        "suspend_alert_instance",  # #143 windowed suspend
        "resume_alert_instance",  # #143 windowed resume
        "get_alert_instance",
        "count_open_alerts_by_connection",
        "summarize_active_alert_instances",  # #1564 scoped nav-bell aggregate
        "purge_alert_instances",
        "open_alert_generations",  # BACKLOG #3269 expiry sweep, #4916 resolve fence
        "resolve_alert_generation",  # BACKLOG #3269
        "resolve_alert_instances_fenced",  # BACKLOG #4916
    }
)


def test_three_backend_parity_methods() -> None:
    # AC-8 (parity half): all three backends + the QueueStore Protocol the engine depends on define the
    # SAME public alert-instance method set.
    from messagefoundry.store.base import QueueStore
    from messagefoundry.store.postgres import PostgresStore
    from messagefoundry.store.sqlserver import SqlServerStore

    for cls in (MessageStore, PostgresStore, SqlServerStore, QueueStore):
        assert set(dir(cls)) >= _ALERT_API, cls.__name__


def _create_body(stmt: str, table: str) -> str:
    """The balanced-paren body of the ``CREATE TABLE ... <table> (...)`` in a single DDL ``stmt``."""
    marker = "alert_instance ("
    assert table == "alert_instance"
    i = stmt.find(marker)
    assert i != -1, f"statement does not create {table}: {stmt[:60]}"
    start = stmt.index("(", i)
    depth = 0
    for j in range(start, len(stmt)):
        if stmt[j] == "(":
            depth += 1
        elif stmt[j] == ")":
            depth -= 1
            if depth == 0:
                return stmt[start + 1 : j]
    raise AssertionError("unbalanced parentheses in CREATE TABLE body")


def _columns_from_body(body: str) -> set[str]:
    # strip SQL line comments first (the SQLite DDL annotates each column inline) so a comment word is
    # never mistaken for a column, then split on TOP-LEVEL commas only (so IDENTITY(1,1) stays intact).
    clean = "\n".join(line.split("--", 1)[0] for line in body.splitlines())
    parts: list[str] = []
    depth = 0
    cur = ""
    for ch in clean:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    cols: set[str] = set()
    for line in parts:
        line = line.strip()
        if not line or line.upper().startswith(("CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN")):
            continue
        token = line.split()[0].strip("[]").strip('"')
        cols.add(token.lower())
    return cols


def _alert_table_columns_sqlite() -> set[str]:
    from messagefoundry.store import store as sqlite_mod

    return _columns_from_body(_create_body(sqlite_mod._SCHEMA, "alert_instance"))


def _alert_table_columns(schema_stmts: list[str]) -> set[str]:
    stmt = next(s for s in schema_stmts if "alert_instance (" in s)
    return _columns_from_body(_create_body(stmt, "alert_instance"))


def test_three_backend_parity_columns() -> None:
    # AC-8 (parity half): the alert_instance columns match across SQLite / Postgres / SQL Server DDL.
    from messagefoundry.store import postgres as pg
    from messagefoundry.store import sqlserver as ms

    expected = {
        "id",
        "event_type",
        "connection",
        "severity",
        "status",
        "first_seen",
        "last_seen",
        "count",
        "reason",
        "acked_by",
        "acked_at",
        "resolved_at",
        "suspended_until",  # #143 windowed suspend
        "escalation_tier",  # #81 occurrence-driven escalation
        "raised_by",  # BACKLOG #4916 newest raise's writer, for the resolve fence
    }
    assert _alert_table_columns_sqlite() == expected
    assert _alert_table_columns(pg._SCHEMA) == expected
    assert _alert_table_columns(ms._SCHEMA) == expected


@pytest.mark.parametrize("matched", [True, False], ids=["matched", "unmatched"])
async def test_sqlserver_alert_writes_read_the_match_from_output_not_rowcount(
    matched: bool,
) -> None:
    """Vault BACKLOG #3217, review round two: SQL Server's alert mutations decided whether to
    append their audit row from ``cursor.rowcount``, which a session-wide ``SET NOCOUNT ON`` can
    make read -1, so a matched change could commit with no row. The match now comes from the
    statement's ``OUTPUT`` rowset. A scripted cursor whose count always reads -1 stands in for the
    server; only the hosted SQL Server leg runs the real statements."""
    import contextlib

    from messagefoundry.store.sqlserver import SqlServerStore

    executed: list[str] = []
    appended: list[bool] = []

    class _Cursor:
        rowcount = -1

        async def execute(self, sql: str, params: tuple[Any, ...]) -> None:
            executed.append(sql)

        async def fetchall(self) -> list[tuple[int]]:
            return [(7,)] if matched else []

    cur = _Cursor()

    @contextlib.asynccontextmanager
    async def _acquire() -> Any:
        yield object()

    @contextlib.asynccontextmanager
    async def _cursor(_conn: Any) -> Any:
        yield cur

    async def _append(_cur: Any, _written: Any, audit: Any, applied: bool) -> None:
        if audit is not None and audit(applied) is not None:
            appended.append(applied)

    async def _commit(_conn: Any) -> None:
        return None

    store = SqlServerStore.__new__(SqlServerStore)
    fakes = {
        "_acquire": _acquire,
        "_cursor": _cursor,
        "_append_operator_audit": _append,
        "_commit": _commit,
    }
    for name, fake in fakes.items():
        setattr(store, name, fake)
    assert await store.ack_alert_instance(7, actor="op", audit=ALERT_AUDIT, now=1.0) is matched
    assert appended == ([True] if matched else [])
    assert "OUTPUT inserted.id" in executed[0]
