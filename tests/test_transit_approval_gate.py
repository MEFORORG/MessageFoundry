# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The approval gate under the Transit row sealer (ADR 0217): an Unverifiable request is denied as a
Forged one is, under its own audit action and page, and an Outage refuses the request with a 503,
pages under the Outage subject, records no seal failure and writes a best-effort row of its own.
Synthetic data only."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.api.approvals import ApprovalError, ApprovalGate
from messagefoundry.auth.permissions import Permission
from messagefoundry.auth.service import (
    AUTHORITY_SEAL_FAILED_ACTION,
    AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
)
from messagefoundry.config.settings import ApprovalsSettings
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.store.crypto import CipherError, generate_key, make_cipher
from messagefoundry.store.row_seal import (
    TRANSIT_OUTAGE_SUBJECT,
    UNVERIFIABLE_SUBJECT_PREFIX,
    TransitRowSealer,
)
from messagefoundry.store.store import MessageStore
from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS
from tests._pending_approval_store_contract import _resolve, _StandingStore
from tests._transit_seal_fake import FakeBackend, with_version


@pytest.fixture
async def transit(tmp_path: Path) -> AsyncIterator[tuple[MessageStore, FakeBackend, Path]]:
    path = tmp_path / "transit.db"
    store = await MessageStore.open(path, cipher=make_cipher(generate_key(), write_v2=True))
    backend = FakeBackend()
    store._row_sealer = TransitRowSealer(backend)
    try:
        yield store, backend, path
    finally:
        await store.close()


def _sql(path: Path, sql: str, params: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute(sql, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


def _gate(store: MessageStore) -> ApprovalGate:
    async def run(_params: Any) -> dict[str, Any]:
        return {}

    gate = ApprovalGate(
        _StandingStore(store),
        ApprovalsSettings(enabled=True, operations=["dead_letter_replay"], min_dwell_seconds=0.0),
        resolve_identity=_resolve,
    )
    gate.register("dead_letter_replay", "op", run, permission=Permission.MESSAGES_REPLAY)
    return gate


async def _executing(store: MessageStore, path: Path, approval_id: str) -> None:
    """A release stranded in ``executing``, claimed by a node with no heartbeat. Its fields are
    moved outside the store, which only matters if Transit answers its seal at all."""
    await store.create_pending_approval(
        approval_id=approval_id,
        operation="dead_letter_replay",
        params='{"n": "synthetic"}',
        requester="r",
        requester_user_id="r-id",
        requested_at=1.0,
        expires_at=None,
    )
    _sql(
        path,
        "UPDATE pending_approvals SET status='executing', approver='ap', decided_at=2.0,"
        " claim_owner='node:gone' WHERE id=?",
        (approval_id,),
    )


def _plant_unverifiable(path: Path, approval_id: str) -> None:
    """Name version 5 in the stored seal, which the stand-in does not hold: Transit answers 400
    while its probe works, the Unverifiable answer."""
    (seal,) = _sql(path, "SELECT seal FROM pending_approvals WHERE id=?", (approval_id,))[0]
    _sql(
        path,
        "UPDATE pending_approvals SET seal=? WHERE id=?",
        (with_version(str(seal), "5"), approval_id),
    )


async def _rows(store: MessageStore, action: str, approval_id: str) -> list[Any]:
    return [
        r
        for r in await store.list_audit(action=action, limit=50)
        if approval_id in str(r["detail"])
    ]


def _arm(store: MessageStore) -> list[str]:
    pages: list[str] = []
    store.seal_pager().arm(lambda subject, _reason: pages.append(subject))
    return pages


async def test_an_unverifiable_executing_release_is_hidden_audited_and_paged(
    transit: tuple[MessageStore, FakeBackend, Path],
) -> None:
    store, _, path = transit
    await _executing(store, path, "a-1")
    _plant_unverifiable(path, "a-1")
    pages = _arm(store)
    gate = _gate(store)

    assert await gate.list_executing() == []  # left out, as a Forged row is, never a 500
    with pytest.raises(ApprovalError) as refused:
        await gate.interrupt_stranded("a-1", actor="op", actor_user_id="op-id")
    assert refused.value.status == 409

    audited = await _rows(store, AUTHORITY_SEAL_UNVERIFIABLE_ACTION, "a-1")
    assert len(audited) == 1  # throttled per request, as a Forged report is
    assert '"stored_version": 5' in str(audited[0]["detail"])
    assert await _rows(store, AUTHORITY_SEAL_FAILED_ACTION, "a-1") == []
    assert len(pages) == 1 and pages[0].startswith(f"{UNVERIFIABLE_SUBJECT_PREFIX}:approval:a-1:")
    assert _sql(path, "SELECT status FROM pending_approvals WHERE id=?", ("a-1",)) == [
        ("executing",)
    ]


@pytest.mark.parametrize("route", ["list_executing", "interrupt_stranded"])
async def test_an_outage_refuses_the_route_with_a_503_and_pages_without_a_seal_failure_row(
    transit: tuple[MessageStore, FakeBackend, Path], route: str
) -> None:
    store, backend, path = transit
    await _executing(store, path, "a-1")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    pages = _arm(store)
    gate = _gate(store)

    backend.down = True
    try:
        with pytest.raises(ApprovalError) as refused:
            if route == "list_executing":
                await gate.list_executing()
            else:
                await gate.interrupt_stranded("a-1", actor="op", actor_user_id="op-id")
    finally:
        backend.down = False
    assert refused.value.status == 503
    assert refused.value.headers is not None and "Retry-After" in refused.value.headers
    assert pages == [TRANSIT_OUTAGE_SUBJECT]
    # The best-effort row is written after the 503; let it land before reading the audit log.
    assert await gate.drain(_BOUND_SECONDS) == []
    assert await _rows(store, AUTHORITY_SEAL_UNVERIFIABLE_ACTION, "a-1") == []
    assert await _rows(store, AUTHORITY_SEAL_FAILED_ACTION, "a-1") == []
    assert _sql(path, "SELECT status FROM pending_approvals WHERE id=?", ("a-1",)) == [
        ("executing",)
    ]


#: The best-effort row a request met by a Vault transit Outage writes (ADR 0217, the Outage row:
#: "the refused request itself is audited where the audit append still works"). Written out, not
#: imported, so this file pins the action name the audit trail carries.
_OUTAGE_ACTION = "approval.seal_check_unavailable"


@pytest.mark.parametrize("route", ["list_executing", "interrupt_stranded"])
async def test_an_outage_writes_one_best_effort_row_per_request_and_pages_each_time(
    transit: tuple[MessageStore, FakeBackend, Path], route: str
) -> None:
    """Vault BACKLOG #8202 item 146: an Outage at the gate's seal check wrote no row, so a request
    it refused went unaudited though this store's audit append still works. The row is throttled
    per request, as the gate's other seal reports are; the page is not."""
    store, backend, path = transit
    await _executing(store, path, "a-1")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    pages = _arm(store)
    gate = _gate(store)

    backend.down = True
    try:
        for _ in range(2):
            with pytest.raises(ApprovalError) as refused:
                if route == "list_executing":
                    await gate.list_executing()
                else:
                    await gate.interrupt_stranded("a-1", actor="op", actor_user_id="op-id")
            assert refused.value.status == 503
            # The engine's one temporary-refusal interval (vault BACKLOG #8202 item 153).
            assert refused.value.headers == {
                "Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)
            }
    finally:
        backend.down = False
    # The 503 does not wait on the row; the gate's drain does.
    assert await gate.drain(_BOUND_SECONDS) == []
    audited = await _rows(store, _OUTAGE_ACTION, "a-1")
    assert len(audited) == 1
    assert audited[0]["actor"] == "system"
    assert '"kind": "approval"' in str(audited[0]["detail"])
    assert pages == [TRANSIT_OUTAGE_SUBJECT, TRANSIT_OUTAGE_SUBJECT]
    # An Outage records no seal failure, under either cause.
    assert await _rows(store, AUTHORITY_SEAL_UNVERIFIABLE_ACTION, "a-1") == []
    assert await _rows(store, AUTHORITY_SEAL_FAILED_ACTION, "a-1") == []


async def test_an_outage_row_is_throttled_per_request_not_once_for_all(
    transit: tuple[MessageStore, FakeBackend, Path],
) -> None:
    """A second request refused inside the interval still writes its own row: the throttle is
    keyed by request, so one request's row cannot hold back another's."""
    store, backend, path = transit
    await _executing(store, path, "a-1")
    await _executing(store, path, "a-2")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    gate = _gate(store)

    backend.down = True
    try:
        for approval_id in ("a-1", "a-2"):
            with pytest.raises(ApprovalError):
                await gate.interrupt_stranded(approval_id, actor="op", actor_user_id="op-id")
    finally:
        backend.down = False
    assert await gate.drain(_BOUND_SECONDS) == []
    assert len(await _rows(store, _OUTAGE_ACTION, "a-1")) == 1
    assert len(await _rows(store, _OUTAGE_ACTION, "a-2")) == 1


async def test_an_outage_names_no_refusal_and_no_outcome(
    transit: tuple[MessageStore, FakeBackend, Path], caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8202 item 145: ADR 0217 (c) item 4 says an Outage's text never says "the
    request was refused", since there may be no request, nor that Vault did not answer, since it
    may have; and the gate's own read-back after a write, or after a release ran, meets the same
    check, where "nothing was done" would be false. The page, the WARNING and the 503 say only that
    the seal could not be checked."""
    store, backend, path = transit
    await _executing(store, path, "a-1")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    reasons: list[str] = []
    store.seal_pager().arm(lambda _subject, reason: reasons.append(reason))
    gate = _gate(store)

    backend.down = True
    try:
        with (
            caplog.at_level(logging.WARNING, logger="messagefoundry.api.approvals"),
            pytest.raises(ApprovalError) as refused,
        ):
            await gate.list_executing()
    finally:
        backend.down = False
    assert await gate.drain(_BOUND_SECONDS) == []
    assert len(reasons) == 1
    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.name == "messagefoundry.api.approvals" and r.levelno == logging.WARNING
    ]
    assert warnings == [reasons[0]]
    for text in (reasons[0], str(refused.value.detail)):
        assert "Vault transit" in text
        assert "refused" not in text
        assert "nothing was done" not in text
        assert "answer" not in text


class _LostAuditSink(LoggingAlertSink):
    def __init__(self) -> None:
        super().__init__()
        self.lost: list[tuple[str, str]] = []

    def audit_write_failed(self, name: str, *, action: str) -> None:
        self.lost.append((name, action))


async def test_an_outage_row_that_cannot_be_written_is_paged_under_its_own_key(
    transit: tuple[MessageStore, FakeBackend, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row is best effort: during an Outage the append may fail too. The 503 still stands, the
    loss is paged as ``audit_write_failed``, and under ``approval:<id>:seal-check``, so it cannot
    fold into the page for a lost ``approval.requested`` or outcome row on the same request, which
    is keyed ``approval:<id>``. The slot is spent either way, so a Vault that stays down is not
    asked again on the next load."""
    store, backend, path = transit
    await _executing(store, path, "a-1")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    sink = _LostAuditSink()
    gate = ApprovalGate(
        _StandingStore(store),
        ApprovalsSettings(enabled=True, operations=["dead_letter_replay"], min_dwell_seconds=0.0),
        resolve_identity=_resolve,
        alert_sink=sink,
    )

    async def refuse(_action: str, **_kw: Any) -> None:
        raise sqlite3.OperationalError("synthetic: the audit append is down too")

    monkeypatch.setattr(gate._store, "record_audit", refuse)
    backend.down = True
    try:
        for _ in range(2):
            with pytest.raises(ApprovalError) as refused:
                await gate.list_executing()
            assert refused.value.status == 503
    finally:
        backend.down = False
    assert await gate.drain(_BOUND_SECONDS) == []
    assert sink.lost == [("approval:a-1:seal-check", _OUTAGE_ACTION)]


class _HungBackend(FakeBackend):
    """A Vault whose verify ends with no reply that settles it: at the backend's own read timeout,
    or with a gateway or load balancer in front answering 504 or 408 for it. The backend wraps
    the Transit client's error in a ``CipherError``, as the real one does."""

    def __init__(self) -> None:
        super().__init__()
        self.cause: BaseException | None = None

    def verify_seal_hmac(self, key_name: str, digest: bytes, mac: str) -> bool:
        if self.cause is not None:
            raise CipherError("synthetic: Transit row seal verify failed") from self.cause
        return super().verify_seal_hmac(key_name, digest, mac)


def _hung_cause(kind: str) -> BaseException:
    """The Transit client's error for ``kind``. ``requests``' timeouts and connection errors are
    ``OSError``; hvac raises a 504 or 408 reply as ``UnexpectedError``, carrying the status the
    store's client records on it (``keyprovider_vault.is_vault_timeout_reply``)."""
    if kind == "timeout":
        return TimeoutError("synthetic: Vault did not reply before the read timeout")
    exceptions = pytest.importorskip("hvac.exceptions", reason="needs the [vault] extra")
    error: BaseException = exceptions.UnexpectedError("synthetic: the gateway timed out on Vault")
    error.mefor_reply_status = int(kind.removeprefix("gateway-"))  # type: ignore[attr-defined]
    return error


#: The proof bound: the 503 and a concurrent store write each finish well inside it.
_BOUND_SECONDS = 2.0


@pytest.mark.parametrize("kind", ["timeout", "gateway-504", "gateway-408"])
async def test_a_hung_vault_never_starts_the_append_and_pages_the_row_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    """The Lander's holds on vault BACKLOG #8202's rebuild: under ``vault_transit`` the audit
    append's MAC is itself a Transit call made under the store's writer lock, so an append attempted
    while Vault does not reply would hold that lock until Transit's own timeout. A gateway in front
    of a hung Vault answers 504 or 408, which is no settling reply either. Here the append, inside
    the store's real writer lock, stands in as a MAC that does not return. The gate must not start
    it: the 503 comes back inside the bound, a concurrent store write that needs the writer lock
    completes inside it, and the row is reported lost through the existing ERROR and page."""
    cause = _hung_cause(kind)
    store = await MessageStore.open(
        tmp_path / "hung.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    release = asyncio.Event()
    try:
        backend = _HungBackend()
        store._row_sealer = TransitRowSealer(backend)
        await _executing(store, tmp_path / "hung.db", "a-1")
        store._row_sealer = TransitRowSealer(backend)  # nothing cached
        sink = _LostAuditSink()
        gate = ApprovalGate(
            _StandingStore(store),
            ApprovalsSettings(
                enabled=True, operations=["dead_letter_replay"], min_dwell_seconds=0.0
            ),
            resolve_identity=_resolve,
            alert_sink=sink,
        )
        started = asyncio.Event()
        real_append = store._append_audit_row

        async def hung_append(action: str, **kw: Any) -> Any:
            # Called by the real record_audit under the store's writer lock.
            started.set()
            await release.wait()
            return await real_append(action, **kw)

        monkeypatch.setattr(store, "_append_audit_row", hung_append)
        backend.cause = cause
        with caplog.at_level(logging.ERROR, logger="messagefoundry.api.approvals"):
            try:
                with pytest.raises(ApprovalError) as refused:
                    await asyncio.wait_for(gate.list_executing(), _BOUND_SECONDS)
            finally:
                backend.cause = None
        assert refused.value.status == 503
        # A store write that needs the writer lock the append would hold completes inside the bound.
        await asyncio.wait_for(
            store.create_pending_approval(
                approval_id="a-2",
                operation="dead_letter_replay",
                params='{"n": "synthetic"}',
                requester="r",
                requester_user_id="r-id",
                requested_at=3.0,
                expires_at=None,
            ),
            _BOUND_SECONDS,
        )
        assert not started.is_set()
        assert sink.lost == [("approval:a-1:seal-check", _OUTAGE_ACTION)]
        errors = [
            r.getMessage()
            for r in caplog.records
            if r.name == "messagefoundry.api.approvals"
            and r.levelno == logging.ERROR
            and _OUTAGE_ACTION in r.getMessage()
        ]
        assert len(errors) == 1
        assert "failed at the connection level or timed out" in errors[0]
        assert "gave no reply" not in errors[0]
    finally:
        release.set()
        await store.close()


async def test_the_503_does_not_wait_on_the_outage_row_and_drain_lands_it(
    transit: tuple[MessageStore, FakeBackend, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Lander's holds on vault BACKLOG #8202's rebuild: where Vault replied with a failure the
    row is tried, but the 503 does not wait on it, since on the restart reconcile's path that wait
    would sit under the gate's owner lock. The write runs as a task the gate tracks, so no caller,
    cancelled or not, can drop it with no record, and :meth:`ApprovalGate.drain` waits for it."""
    store, backend, path = transit
    await _executing(store, path, "a-1")
    store._row_sealer = TransitRowSealer(backend)  # nothing cached
    gate = _gate(store)
    entered = asyncio.Event()
    release = asyncio.Event()
    real_append = gate._store.record_audit

    async def slow_append(action: str, **kw: Any) -> None:
        entered.set()
        await release.wait()
        await real_append(action, **kw)

    monkeypatch.setattr(gate._store, "record_audit", slow_append)
    backend.down = True
    try:
        with pytest.raises(ApprovalError) as refused:
            await asyncio.wait_for(gate.list_executing(), _BOUND_SECONDS)
        assert refused.value.status == 503
        await asyncio.wait_for(entered.wait(), _BOUND_SECONDS)
        assert list(gate._inflight.values()) == ["a-1"]
    finally:
        backend.down = False
        release.set()
    assert await gate.drain(_BOUND_SECONDS) == []
    assert len(await _rows(store, _OUTAGE_ACTION, "a-1")) == 1
