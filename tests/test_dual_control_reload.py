# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ADR 0041 D2 — dual-control config:deploy / POST /config/reload (BACKLOG #53).

WHERE ``config_reload`` is in ``[approvals].operations`` and ``[approvals].enabled``, a non-dry-run
reload is held (202) for a *distinct* second approver — the requester can never self-approve, and both
identities land in the hash-chained audit. Deny-by-default: when ``config_reload`` is NOT gated (the
shipping posture), a reload executes inline exactly as before.

Covers AC-5 (held 202, graph not swapped), AC-6 (self-approval refused 403), AC-7 (released by a
distinct approver; both identities + the fingerprint-bearing config_reload row audited), AC-8 (inline
when not gated).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from fastapi import HTTPException

from messagefoundry.api import create_app
from messagefoundry.api.app import (
    _audit_refused_reload,
    _audit_reload_attempt,
    _compare_start_config,
    _record_reload_audit,
    _reload_result,
)
from messagefoundry.api.models import ReloadResult
from messagefoundry.auth import Role
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import PathVerdict
from messagefoundry.auth.service import AuthService
from messagefoundry.config.fingerprint import ConfigDirMissing
from messagefoundry.config.settings import (
    AlertsSettings,
    ApiSettings,
    ApprovalsSettings,
    AuthSettings,
    EgressSettings,
    LoggingSettings,
    StoreSettings,
    TlsSettings,
)
from messagefoundry.config.wiring import Registry, WiringError
from messagefoundry.pipeline import Engine, ReloadOutcome
from messagefoundry.store import MessageStore
from messagefoundry.transports.base import SourceStartupError
from tests._admin_account import create_local_user_chosen
from tests._approval_queue import release_blocked
from tests._bound_proof import reproving_transport
from tests._share_fault import _share_fault
from tests.test_config_fingerprint import INVALID_DIR_NAMES, _unreadable
from tests.test_config_source_trust import (
    _CLEAN_READ,
    _EVERYONE_WRITE_READ,
    _SELF,
    _never_admin,
)
from tests.test_trust_anchors import _block, _FaultyAuditStore, _judged_clean

PW = "a-strong-test-passphrase"


# min_dwell_seconds=0: this suite releases a reload within milliseconds of holding it, which the
# shipped ASVS 2.4.2 floor would refuse. tests/test_approval_min_dwell.py covers the floor.
GATED = ApprovalsSettings(enabled=True, operations=["config_reload"], min_dwell_seconds=0.0)
NOT_GATED = ApprovalsSettings(enabled=True, operations=["dead_letter_replay"])  # reload NOT held


def _write_valid_config(cfg: Path, inbox: Path, outdir: Path) -> None:
    cfg.mkdir(parents=True, exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    outdir.mkdir(parents=True, exist_ok=True)
    (cfg / "cfg.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, Send, File\n"
        f"inbound('IB_T_ADT', File(directory={str(inbox)!r}, pattern='*.hl7', "
        "poll_seconds=1.0), router='r')\n"
        f"outbound('FILE-OUT_T_ADT', File(directory={str(outdir)!r}))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('FILE-OUT_T_ADT', msg)\n",
        encoding="utf-8",
    )


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    # The engine's startup --config dir is the default (and only allowed) reload root, so the held
    # request can omit config_dir and the approver replays the same on-disk bundle.
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    eng = await Engine.create(
        tmp_path / "dc.db",
        poll_interval=0.02,
        config_dir=cfg,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _service(engine: Engine) -> AuthService:
    # Dual-control reload is a step-up admin flow, not an MFA test: pin require_mfa=False so the
    # BACKLOG #187 secure default (require_mfa now ON) doesn't 403 the reload before the approval path.
    # The shipped default: the action-bound proof is on, and reproving_transport re-proves for it
    # as a JSON client does (vault BACKLOG #3241). tests/test_bound_step_up_injection.py
    # pins the gate itself.
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    return service


def _client(
    engine: Engine,
    service: AuthService,
    approvals: ApprovalsSettings,
    *,
    raise_app_exceptions: bool = True,
) -> httpx.AsyncClient:
    app = create_app(engine, auth=service, approvals=approvals)
    transport = reproving_transport(PW, app=app, raise_app_exceptions=raise_app_exceptions)
    return httpx.AsyncClient(transport=transport, base_url="http://t")


def _fail_config_reload_audit(
    monkeypatch: pytest.MonkeyPatch, engine: Engine, failing: str = "config_reload"
) -> None:
    """Make only the ``failing`` audit write fail, so every other row (the login, the request)
    still lands."""
    real = engine.store.record_audit

    async def _record(action: str, **kwargs: Any) -> None:
        if action == failing:
            raise sqlite3.OperationalError("disk I/O error")
        await real(action, **kwargs)

    monkeypatch.setattr(engine.store, "record_audit", _record)


async def _add(service: AuthService, username: str, *roles: Role) -> None:
    uid = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=None,
        roles=[r.value for r in roles],
        actor="test",
    )
    user = await service.store.get_user(uid)  # clear forced first-login rotation
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )


async def _token(c: httpx.AsyncClient, username: str) -> dict[str, str]:
    r = await c.post(
        "/auth/login", json={"username": username, "password": PW, "provider": "local"}
    )
    return {"Authorization": f"Bearer {r.json()['token']}"}


# --- AC-5: a gated reload is held (202) and the live graph is not swapped ------


async def test_config_reload_is_held_for_approval(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)  # holds config:deploy
    async with _client(engine, service, GATED) as c:
        r = await c.post("/config/reload", json={}, headers=await _token(c, "deployer"))
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["status"] == "pending_approval" and body["operation"] == "config_reload"
        # the reload was NOT applied inline — no config_reload row yet (only the request)
        actions = [a["action"] for a in await engine.store.list_audit(limit=50)]
        assert "config_reload" not in actions
        assert "approval.requested" in actions


# --- AC-6: the requester cannot approve their own reload (403) -----------------


async def test_config_reload_requires_distinct_second_approver(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "admin1", Role.ADMINISTRATOR)
    await _add(service, "admin2", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        a1 = await _token(c, "admin1")
        approval_id = (await c.post("/config/reload", json={}, headers=a1)).json()["approval_id"]
        # the requester is not a valid second approver
        assert (await c.post(f"/approvals/{approval_id}/approve", headers=a1)).status_code == 403
        # ...and the reload has still not executed
        assert "config_reload" not in [a["action"] for a in await engine.store.list_audit(limit=50)]
        # a distinct approver releases it; the captured reload now runs
        a2 = await _token(c, "admin2")
        ok = await c.post(f"/approvals/{approval_id}/approve", headers=a2)
        assert ok.status_code == 200, ok.text
        out = ok.json()
        assert out["requested_by"] == "admin1" and out["approved_by"] == "admin2"
        assert out["result"]["inbound"] == 1  # the held reload executed on release


async def test_a_released_reload_answers_the_whole_inline_shape(engine: Engine) -> None:
    """A released reload's ``result`` is a dumped ``ReloadResult``, so neither path can drop a field
    the other reports (vault BACKLOG #3746). Compared whole, as
    ``test_reload_endpoint_applies_config`` compares the inline one: a hand-copied dict would pass a
    field-by-field check."""
    _approval_id, r = await _hold_then_release(engine, await _service(engine), {})
    assert r.status_code == 200, r.text
    whole = ReloadResult(
        inbound=1, outbound=1, routers=1, handlers=1, running=True, restart_required=[]
    ).model_dump()
    assert r.json()["result"] == whole
    rows = await engine.store.list_audit(action="approval.approved")
    assert json.loads(rows[0]["detail"])["result"] == whole


async def test_a_reload_answer_makes_the_preflights_names_text(tmp_path: Path) -> None:
    """The answer is built after the swap, where a validation error would report a reload that ran
    as failed (BACKLOG #1940), and the names come from a callback. Text suits every reader."""
    outcome = ReloadOutcome(
        registry=Registry(),
        applied=True,
        directory=tmp_path,
        restart_required=cast(tuple[str, ...], (7,)),
    )
    engine = cast(Engine, SimpleNamespace(registry_runner=None))
    answer = _reload_result(engine, outcome, [], dry_run=False)
    assert answer.restart_required == ["7"]


# --- AC-7: release re-executes + audits both identities + the fingerprint -------


async def test_config_reload_audits_both_identities(engine: Engine) -> None:
    import json

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    await _add(service, "approver", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        approval_id = (
            await c.post("/config/reload", json={}, headers=await _token(c, "op"))
        ).json()["approval_id"]
        admin = await _token(c, "approver")
        assert (await c.post(f"/approvals/{approval_id}/approve", headers=admin)).status_code == 200
    rows = await engine.store.list_audit(limit=50)
    audited = {(str(r["action"]), str(r["actor"])) for r in rows}
    assert ("approval.requested", "op") in audited  # the maker
    assert ("approval.approved", "approver") in audited  # the distinct checker
    # the released reload recorded the ADR 0041 D1 fingerprint-bearing config_reload row
    reload_rows = [r for r in rows if r["action"] == "config_reload"]
    assert reload_rows, "expected a config_reload audit row from the released reload"
    detail = json.loads(reload_rows[-1]["detail"])
    assert "fingerprint" in detail and detail["dry_run"] is False


# --- BACKLOG #1940: a failed trailing audit row does not relabel a swap as failed ----


async def test_released_reload_whose_audit_row_fails_is_not_compensated_to_failed(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The graph swaps, then the executor's config_reload row fails. Pre-fix the raise reached the
    gate's compensation, so the request read 'failed' for a reload that ran."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    await _add(service, "approver", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        approval_id = (
            await c.post("/config/reload", json={}, headers=await _token(c, "op"))
        ).json()["approval_id"]
        admin = await _token(c, "approver")
        _fail_config_reload_audit(monkeypatch, engine)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
            ok = await c.post(f"/approvals/{approval_id}/approve", headers=admin)
        assert ok.status_code == 200, ok.text
        assert ok.json()["result"]["inbound"] == 1  # the reload really swapped the graph

        # PR 1607 review finding 7: the release reports the lost row the way the inline route does,
        # so approval.approved records that this reload has no config_reload row.
        assert ok.json()["result"]["degraded"] is True
        assert ok.json()["result"]["failures"] == ["audit"]

    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "approved"
    assert await engine.store.list_audit(action="approval.failed") == []
    approved = await engine.store.list_audit(action="approval.approved")
    assert len(approved) == 1
    assert json.loads(approved[0]["detail"])["result"]["failures"] == ["audit"]
    assert any(
        r.levelno == logging.ERROR and "reload swapped the graph" in r.getMessage()
        for r in caplog.records
    )


async def test_the_reload_audit_takes_no_fingerprint_after_the_swap(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-2 finding on this branch was a post-swap fingerprint whose fault escaped after the graph
    swapped. Since vault BACKLOG #2597 the row reads the digest the engine took BEFORE the swap, so
    the writer hashes nothing after it, and the row names the digest GET /config/provenance
    compares against."""
    import messagefoundry.config.fingerprint as fp_mod

    calls: list[object] = []
    real = fp_mod.config_fingerprint_detail

    def _counting(path: Path, **kwargs: Any) -> dict[str, object]:
        calls.append(path)
        return real(path, **kwargs)

    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "deployer")
        monkeypatch.setattr(fp_mod, "config_fingerprint_detail", _counting)
        r = await c.post("/config/reload", json={}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["inbound"] == 1 and r.json()["failures"] == []
    assert len(calls) == 1, "one digest per applied reload, taken before the swap"
    rows = await engine.store.list_audit(action="config_reload")
    assert len(rows) == 1
    loaded = engine.loaded_config_fingerprint
    assert loaded is not None
    assert json.loads(rows[0]["detail"])["fingerprint"] == loaded["fingerprint"]


async def test_inline_reload_whose_audit_row_fails_reports_the_swap_it_made(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """PR 1607 review finding 7. The ungated route shares _record_reload_audit and had the old shape:
    the graph swapped, the config_reload row failed, and the operator got a 500 for a reload that
    ran. It now answers 200, names the lost row as a degraded step, and logs it at ERROR."""
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    # raise_app_exceptions=False, so the pre-fix 500 arrives as a response rather than a raise.
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "deployer")
        _fail_config_reload_audit(monkeypatch, engine)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
            r = await c.post("/config/reload", json={}, headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["inbound"] == 1 and body["degraded"] is True and body["failures"] == ["audit"]
    live = engine.registry_runner  # the new graph is live: the swap happened
    assert live is not None and len(live.registry.inbound) == 1
    assert any(
        r.levelno == logging.ERROR and "reload swapped the graph" in r.getMessage()
        for r in caplog.records
    )


# --- AC-8: ungated reload executes inline (deny-by-default) --------------------


async def test_config_reload_inline_when_not_gated(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED) as c:
        r = await c.post("/config/reload", json={}, headers=await _token(c, "deployer"))
        assert r.status_code == 200, r.text  # executed inline, not held
        assert r.json()["inbound"] == 1
    assert "config_reload" in [a["action"] for a in await engine.store.list_audit(limit=50)]


# --- vault BACKLOG #2254: an ungated reload proves the audit log works before it swaps ----


async def test_an_inline_reload_the_audit_log_refuses_does_not_deploy(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Pre-fix nothing was written before the swap, so an audit log that refused writes still let
    the new config go live, and the only trace was the degraded `audit` step on the answer."""
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    before = engine.registry_runner
    reloads: list[object] = []
    real_reload = engine.reload_detail

    async def _counting(*args: Any, **kwargs: Any) -> Any:
        reloads.append(args)
        return await real_reload(*args, **kwargs)

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "deployer")
        monkeypatch.setattr(engine, "reload_detail", _counting)
        _fail_config_reload_audit(monkeypatch, engine, "config_reload_attempted")
        with caplog.at_level(logging.WARNING):
            r = await c.post("/config/reload", json={}, headers=headers)
    assert r.status_code == 503, r.text
    assert "did not run" in r.json()["detail"]
    assert reloads == [], "the engine was never asked to load or swap"
    assert engine.registry_runner is before
    assert engine.last_reload_dir is None
    assert await engine.store.list_audit(action="config_reload") == []
    messages = [rec.getMessage() for rec in caplog.records]
    assert any("refused the config_reload_attempted row" in m for m in messages)
    assert any(
        "audit_write_failed" in m and "config_reload_attempted" in m and "config_reload:inline" in m
        for m in messages
    ), "the default LoggingAlertSink raised the alert"


async def test_an_inline_reload_writes_its_attempt_row_before_the_swap(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    seen: list[tuple[str, object]] = []
    real_record = engine.store.record_audit

    async def _spy(action: str, **kwargs: Any) -> None:
        # What the engine is running at the moment each row is written: last_reload_dir moves only
        # once an applied reload has swapped the graph.
        seen.append((action, engine.last_reload_dir))
        await real_record(action, **kwargs)

    async with _client(engine, service, NOT_GATED) as c:
        headers = await _token(c, "deployer")
        monkeypatch.setattr(engine.store, "record_audit", _spy)
        r = await c.post("/config/reload", json={}, headers=headers)
    assert r.status_code == 200, r.text
    assert dict(seen)["config_reload_attempted"] is None, "written before the swap"
    assert dict(seen)["config_reload"] is not None
    (row,) = await engine.store.list_audit(action="config_reload_attempted")
    assert row["actor"] == "deployer"
    assert json.loads(row["detail"]) == {"requested": None, "dry_run": False}


async def test_a_dry_run_and_a_released_reload_write_no_attempt_row(engine: Engine) -> None:
    """A dry run swaps nothing. A released reload already has the gate's approval.release_attempted
    row before it, so a second pre-swap row would only repeat it."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    await _add(service, "approver", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        op = await _token(c, "op")
        dry = await c.post("/config/reload", json={"dry_run": True}, headers=op)
        assert dry.status_code == 200, dry.text
        approval_id = (await c.post("/config/reload", json={}, headers=op)).json()["approval_id"]
        ok = await c.post(f"/approvals/{approval_id}/approve", headers=await _token(c, "approver"))
        assert ok.status_code == 200, ok.text
    assert await engine.store.list_audit(action="config_reload_attempted") == []
    assert len(await engine.store.list_audit(action="approval.release_attempted")) == 1


# --- vault BACKLOG #2257: each reload's row names its own config ---------------


async def test_two_overlapping_reloads_each_record_their_own_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reload's row is written after its swap, outside the runner's swap lock. Pre-fix the row
    read the engine's live state then, so a second reload that swapped in between put its own
    directory, counts and digest on the first reload's row. Here reload A is held in its post-swap
    reference sync while reload B runs to completion."""
    cfg_a, cfg_b = tmp_path / "cfg_a", tmp_path / "cfg_b"
    _write_valid_config(cfg_a, tmp_path / "in_a", tmp_path / "out_a")
    _write_valid_config(cfg_b, tmp_path / "in_b", tmp_path / "out_b")
    # B differs from A by a second inbound, so its counts and digest both differ.
    (cfg_b / "cfg2.py").write_text(
        "from messagefoundry import inbound, File\n"
        f"inbound('IB_T_ORU', File(directory={str(tmp_path / 'in_b2')!r}, pattern='*.hl7', "
        "poll_seconds=1.0), router='r')\n",
        encoding="utf-8",
    )
    (tmp_path / "in_b2").mkdir()
    engine = await Engine.create(
        tmp_path / "overlap.db",
        poll_interval=0.02,
        config_dir=cfg_a,
        config_reload_roots=[cfg_b],
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        await _add(service, "alice", Role.ADMINISTRATOR)
        await _add(service, "bob", Role.ADMINISTRATOR)
        a_held, release_a = asyncio.Event(), asyncio.Event()
        real_sync = engine._reconcile_reference_sync

        async def _hold_a(*, startup: bool) -> None:
            if not a_held.is_set():  # A, after its swap and before its row
                a_held.set()
                await release_a.wait()
            await real_sync(startup=startup)

        async with _client(engine, service, NOT_GATED) as c:
            alice, bob = await _token(c, "alice"), await _token(c, "bob")
            monkeypatch.setattr(engine, "_reconcile_reference_sync", _hold_a)
            reload_a = asyncio.ensure_future(c.post("/config/reload", json={}, headers=alice))
            try:
                await asyncio.wait_for(a_held.wait(), timeout=30)
                # B swaps and writes its row while A sits between its own swap and its row.
                r_b = await c.post("/config/reload", json={"config_dir": str(cfg_b)}, headers=bob)
            finally:
                release_a.set()  # never leave A parked, whatever failed above
            r_a = await asyncio.wait_for(reload_a, timeout=30)
        assert r_a.status_code == 200 and r_b.status_code == 200, (r_a.text, r_b.text)
        assert (r_a.json()["inbound"], r_b.json()["inbound"]) == (1, 2)
        assert engine.last_reload_dir == cfg_b.resolve(), "B's graph is the one running"

        newest_first = await engine.store.list_audit(action="config_reload")
        assert [r["actor"] for r in newest_first] == ["alice", "bob"]
        rows = {r["actor"]: json.loads(r["detail"]) for r in newest_first}
        digest_a, _ = await engine.fingerprint_bundle(cfg_a.resolve())
        digest_b, _ = await engine.fingerprint_bundle(cfg_b.resolve())
        assert digest_a is not None and digest_b is not None
        assert digest_a["fingerprint"] != digest_b["fingerprint"]
        for actor, cfg, inbound, digest in (
            ("alice", cfg_a, 1, digest_a),
            ("bob", cfg_b, 2, digest_b),
        ):
            row = rows[actor]
            assert row["dir"] == str(cfg.resolve()), actor
            assert row["inbound"] == inbound, actor
            assert row["fingerprint"] == digest["fingerprint"], actor
        # A's row is the newest but names a graph the engine no longer runs, so it is no baseline:
        # the next start passes over it to B's.
        assert rows["alice"]["superseded"] is True and rows["alice"]["baseline_unchecked"] is True
        assert "superseded" not in rows["bob"] and "baseline_unchecked" not in rows["bob"]
    finally:
        await engine.stop()


async def test_a_reload_that_swaps_then_rolls_back_marks_no_earlier_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lander hold on PR 2135. Reload A sits between its swap and its row while reload B swaps and
    then fails and rolls back to A's graph. A's row is written while B's graph is briefly live. A
    graph-identity test then marked A's row superseded, so the next start compared against an
    older row and raised a false config_changed. Only a committed reload moves the loaded
    fingerprint, so A's row must stay a baseline."""
    cfg_a, cfg_b = tmp_path / "cfg_a", tmp_path / "cfg_b"
    _write_valid_config(cfg_a, tmp_path / "in_a", tmp_path / "out_a")
    _write_valid_config(cfg_b, tmp_path / "in_b", tmp_path / "out_b")
    (cfg_b / "extra.py").write_text("# B differs from A\n", encoding="utf-8")
    engine = await Engine.create(
        tmp_path / "rollback.db",
        poll_interval=0.02,
        config_dir=cfg_a,
        config_reload_roots=[cfg_b],
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        digest_a, _ = await engine.fingerprint_bundle(cfg_a.resolve())
        assert digest_a is not None
        # An older baseline under another digest: the row a false alert would compare against.
        await engine.store.record_audit(
            "config_loaded",
            actor="system",
            detail=json.dumps({**digest_a, "fingerprint": "0" * 64, "dry_run": False}),
        )
        service = await _service(engine)
        await _add(service, "alice", Role.ADMINISTRATOR)
        await _add(service, "bob", Role.ADMINISTRATOR)
        a_held, release_a = asyncio.Event(), asyncio.Event()
        b_mid_swap, a_written = asyncio.Event(), asyncio.Event()
        a_written_mid_swap = asyncio.Event()
        real_sync = engine._reconcile_reference_sync
        real_record = engine.store.record_audit

        async def _hold_a(*, startup: bool) -> None:
            if not a_held.is_set():  # A, after its swap and before its row
                a_held.set()
                await release_a.wait()
            await real_sync(startup=startup)

        async def _spy(action: str, **kwargs: Any) -> None:
            await real_record(action, **kwargs)
            if action == "config_reload" and kwargs.get("actor") == "alice":
                a_written.set()

        async def _fail_b(*_args: Any) -> None:
            # B's registry is live here, before the rollback. Let A write its row now, then fail.
            b_mid_swap.set()
            # Bounded: B holds the runner's reload lock here, and runs on past a client timeout.
            await asyncio.wait_for(a_written.wait(), timeout=30)
            a_written_mid_swap.set()  # proves the ordering; a timeout above would skip this
            raise RuntimeError("an outbound would not start")

        async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
            alice, bob = await _token(c, "alice"), await _token(c, "bob")
            monkeypatch.setattr(engine, "_reconcile_reference_sync", _hold_a)
            monkeypatch.setattr(engine.store, "record_audit", _spy)
            reload_a = asyncio.ensure_future(c.post("/config/reload", json={}, headers=alice))
            reload_b: asyncio.Future[httpx.Response] | None = None
            try:
                await asyncio.wait_for(a_held.wait(), timeout=30)
                rr = engine.registry_runner
                assert rr is not None
                monkeypatch.setattr(rr, "_reconcile_outbounds", _fail_b)
                reload_b = asyncio.ensure_future(
                    c.post("/config/reload", json={"config_dir": str(cfg_b)}, headers=bob)
                )
                await asyncio.wait_for(b_mid_swap.wait(), timeout=30)
            finally:
                release_a.set()  # never leave A parked, whatever failed above
            r_a = await asyncio.wait_for(reload_a, timeout=30)
            assert reload_b is not None
            r_b = await asyncio.wait_for(reload_b, timeout=30)
        assert r_a.status_code == 200, r_a.text
        assert r_b.status_code == 500, r_b.text  # B failed after its swap and rolled back
        assert a_written_mid_swap.is_set(), "A's row was not written while B's graph was live"
        assert engine.last_reload_dir == cfg_a.resolve(), "A's graph is the one running"

        (row,) = await engine.store.list_audit(action="config_reload")
        detail = json.loads(row["detail"])
        assert row["actor"] == "alice" and detail["fingerprint"] == digest_a["fingerprint"]
        assert "superseded" not in detail and "baseline_unchecked" not in detail
        outcome, comparison = await _compare_start_config(engine, digest_a, on_disk=digest_a)
        assert outcome == "compared" and comparison is not None
        assert comparison.baseline_action == "config_reload"
        assert not comparison.changed, "a false config_changed on the next start"
    finally:
        await engine.stop()


async def test_a_reload_row_written_after_the_fingerprint_moved_is_no_baseline(
    engine: Engine,
) -> None:
    """vault BACKLOG #2257: a reload row written after the loaded fingerprint moved on names a digest
    the engine no longer reports, so it marks itself superseded. The move is stood in for by the
    rebind a later reload performs."""
    outcome = await engine.reload_detail(propagate=False)
    assert outcome.fingerprint is not None
    assert await _record_reload_audit(engine, actor="before", loaded=outcome) == []
    loaded = engine.loaded_config_fingerprint
    assert loaded is not None
    engine.loaded_config_fingerprint = dict(loaded)  # what a later committed reload does
    assert await _record_reload_audit(engine, actor="after", loaded=outcome) == []
    rows = {r["actor"]: json.loads(r["detail"]) for r in await engine.store.list_audit()}
    assert "superseded" not in rows["before"]
    assert rows["after"]["superseded"] is True and rows["after"]["baseline_unchecked"] is True
    assert rows["after"]["fingerprint"] == outcome.fingerprint["fingerprint"]


# --- a dry-run is never held (it swaps nothing) -------------------------------


async def test_dry_run_reload_is_never_held(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        r = await c.post(
            "/config/reload", json={"dry_run": True}, headers=await _token(c, "deployer")
        )
        assert r.status_code == 200, r.text  # dry-run pre-flight is read-only, never held
        assert r.json()["dry_run"] is True


# --- BACKLOG #2034: a released reload runs the settings-anchor preflight ------


async def test_a_released_reload_refuses_a_swapped_settings_anchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before BACKLOG #2034 only the inline route ran the settings-anchor preflight, so a reload held
    for a second approver went live on a substituted anchor when it was released. The engine now
    runs it on every real reload. The control is a release before the swap, which goes live."""
    from messagefoundry.config.fingerprint import config_fingerprint

    good = _block(b"good")
    anchor = tmp_path / "ad-ca.pem"
    anchor.write_bytes(good)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: PathVerdict(True))
    auth = AuthSettings(
        admin_write_min_interval_seconds=0,
        ad_tls_ca_cert_file=str(anchor),
        ad_tls_ca_cert_pin=hashlib.sha256(good).hexdigest(),
    )
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    store = await MessageStore.open(tmp_path / "dc.db")
    preflight = ta.make_settings_anchor_preflight(
        ta.collect_anchor_specs(
            auth,
            ApiSettings(),
            tls=TlsSettings(),
            alerts=AlertsSettings(),
            log_settings=LoggingSettings(),
            store=StoreSettings(),
        ),
        store,
        enforcing=True,
    )
    engine = Engine(
        store,
        poll_interval=0.02,
        config_dir=cfg,
        settings_preflight=preflight,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        await _add(service, "op", Role.ADMINISTRATOR)
        await _add(service, "approver", Role.ADMINISTRATOR)
        app = create_app(engine, auth=service, approvals=GATED)
        transport = reproving_transport(PW, app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            op, admin = await _token(c, "op"), await _token(c, "approver")

            async def hold_and_release() -> httpx.Response:
                held = await c.post("/config/reload", json={}, headers=op)
                assert held.status_code == 202, held.text
                approval_id = held.json()["approval_id"]
                return await c.post(f"/approvals/{approval_id}/approve", headers=admin)

            ok = await hold_and_release()  # the control: an unchanged anchor goes live
            assert ok.status_code == 200, ok.text
            live = engine.registry_runner
            assert live is not None
            before = live.registry

            anchor.write_bytes(_block(b"evil"))
            refused = await hold_and_release()
            # 422 as the inline route answers, not an unhandled 500 (raise_app_exceptions=False
            # would turn a crash into a response, so the exact code is what proves the handling).
            assert refused.status_code == 422, refused.text
            assert engine.registry_runner is live and live.registry is before  # nothing swapped
        rows = await store.list_audit(limit=100)
        assert "approval.failed" in [r["action"] for r in rows]
        failed = [json.loads(r["detail"]) for r in rows if r["action"] == "config_reload_failed"]
        # The settings preflight runs before the digest check, so the row says it was not reached
        # and names the approval it stopped (vault BACKLOG #2596).
        assert failed == [
            {
                "requested": None,
                "dry_run": False,
                "approved_fingerprint": config_fingerprint(cfg),
                "approval_digest_check": "not_reached",
                "reason": "trust_anchor",
            }
        ]
        events = [json.loads(r["detail"])["event"] for r in rows if r["action"] == ta.AUDIT_ACTION]
        assert "pin_mismatch" in events
    finally:
        await engine.stop()


async def test_a_released_reload_a_store_fault_stops_answers_422_and_says_not_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3746 item 5, end to end: a store that stops the settings preflight of a
    released reload answers 422, the approve route's answer for a refused release, not the 503
    ``_audit_refused_reload`` returns for an inline one. The row keeps ``store_unavailable``, and
    ``approval_digest_check`` ``not_reached`` is written only for a
    ``ConfigRefusedBeforeApprovalCheck``. The approval is marked failed and nothing swaps. Red
    under: the executor answering the status ``_audit_refused_reload`` returned, or the engine not
    keeping the store fault as the marker's cause."""
    from messagefoundry.config.fingerprint import config_fingerprint

    anchor = tmp_path / "ad-ca.pem"
    anchor.write_bytes(_block(b"good"))
    _judged_clean(monkeypatch)
    spec = ta.AnchorSpec("ad", "[auth].ad_tls_ca_cert_file", str(anchor), None)
    # Only the preflight's store fails, so the route's own rows land.
    faulty: Any = _FaultyAuditStore(None)
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    store = await MessageStore.open(tmp_path / "dc.db")
    engine = Engine(
        store,
        poll_interval=0.02,
        config_dir=cfg,
        settings_preflight=ta.make_settings_anchor_preflight([spec], faulty, enforcing=True),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        _approval_id, refused = await _hold_then_release(
            engine, service, {}, between=lambda: setattr(faulty, "fail", "list_audit")
        )
        assert refused.status_code == 422, refused.text
        assert "could not reach its store" in refused.json()["detail"]
        assert engine.registry_runner is None
        rows = await store.list_audit(limit=100)
        assert "approval.failed" in [r["action"] for r in rows]
        failed = [json.loads(r["detail"]) for r in rows if r["action"] == "config_reload_failed"]
        assert failed == [
            {
                "requested": None,
                "dry_run": False,
                "approved_fingerprint": config_fingerprint(cfg),
                "approval_digest_check": "not_reached",
                "reason": "store_unavailable",
            }
        ]
    finally:
        await engine.stop()


async def test_a_released_reload_names_a_changed_settings_anchor_it_cannot_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3015: a released reload reports ``restart_required`` as the inline route does, so
    dual control is not the quieter of the two. The control is a release before the swap, which
    reports an empty list."""
    good = _block(b"good")
    anchor = tmp_path / "ad-ca.pem"
    anchor.write_bytes(good)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: PathVerdict(True))
    auth = AuthSettings(admin_write_min_interval_seconds=0, ad_tls_ca_cert_file=str(anchor))
    specs = ta.collect_anchor_specs(
        auth,
        ApiSettings(),
        tls=TlsSettings(),
        alerts=AlertsSettings(),
        log_settings=LoggingSettings(),
        store=StoreSettings(),
    )
    (spec,) = specs
    # The consumer's load, which the restart report compares against.
    monkeypatch.setattr(ta, "_LOADED", {(spec.label, spec.path): hashlib.sha256(good).hexdigest()})
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    store = await MessageStore.open(tmp_path / "dc.db")
    engine = Engine(
        store,
        poll_interval=0.02,
        config_dir=cfg,
        settings_preflight=ta.make_settings_anchor_preflight(specs, store, enforcing=True),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        await _add(service, "op", Role.ADMINISTRATOR)
        await _add(service, "approver", Role.ADMINISTRATOR)
        app = create_app(engine, auth=service, approvals=GATED)
        transport = reproving_transport(PW, app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            op, admin = await _token(c, "op"), await _token(c, "approver")

            async def hold_and_release() -> dict[str, Any]:
                held = await c.post("/config/reload", json={}, headers=op)
                assert held.status_code == 202, held.text
                approval_id = held.json()["approval_id"]
                r = await c.post(f"/approvals/{approval_id}/approve", headers=admin)
                assert r.status_code == 200, r.text
                result: dict[str, Any] = r.json()["result"]
                return result

            assert (await hold_and_release())["restart_required"] == []
            anchor.write_bytes(_block(b"rotated"))
            assert (await hold_and_release())["restart_required"] == [spec.setting]
    finally:
        await engine.stop()


# --- vault BACKLOG #2459: a released reload is refused like an inline one, never a 500 ----------


async def _hold_then_release(
    engine: Engine, service: AuthService, body: dict[str, Any], between: Any = None
) -> tuple[str, httpx.Response]:
    """Hold a reload as one admin, run ``between``, then release it as another."""
    await _add(service, "op", Role.ADMINISTRATOR)
    await _add(service, "approver", Role.ADMINISTRATOR)
    # raise_app_exceptions=False, so the pre-fix 500 arrives as a response rather than a raise.
    async with _client(engine, service, GATED, raise_app_exceptions=False) as c:
        op, admin = await _token(c, "op"), await _token(c, "approver")
        held = await c.post("/config/reload", json=body, headers=op)
        assert held.status_code == 202, held.text
        approval_id = held.json()["approval_id"]
        if between is not None:
            between()
        return approval_id, await c.post(f"/approvals/{approval_id}/approve", headers=admin)


async def test_a_released_reload_whose_config_dir_vanished_answers_422_and_records_it(
    engine: Engine, tmp_path: Path
) -> None:
    """Before vault BACKLOG #2459 the executor caught WiringError only, so a directory removed
    between the hold and the release raised FileNotFoundError out of the approve route as a 500,
    with no config_reload_failed row. It now answers 422 with the inline route's detail, records
    the row the inline route records, and the gate marks the request failed. 422, not the inline
    404: on the approve route 404 means "no such approval request"."""
    import shutil

    service = await _service(engine)
    live = engine.registry_runner
    before = live.registry if live is not None else None
    approval_id, r = await _hold_then_release(
        engine, service, {}, between=lambda: shutil.rmtree(tmp_path / "cfg")
    )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "config directory not found"
    rr = engine.registry_runner
    assert (rr.registry if rr is not None else None) is before  # nothing swapped
    failed = [
        json.loads(row["detail"])
        for row in await engine.store.list_audit(action="config_reload_failed")
    ]
    assert failed == [{"requested": None, "dry_run": False, "reason": "not_found"}]
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"
    assert len(await engine.store.list_audit(action="approval.failed")) == 1


async def test_a_released_reload_outside_the_reload_roots_answers_422_and_records_it(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A held request's directory can leave the reload roots before its release, for one when a
    restart narrows them. Before vault BACKLOG #2459 its release raised ConfigReloadDenied as a
    500. It now answers 422 with the inline route's detail and its denied row. A directory already
    outside the roots is refused at request time instead (vault BACKLOG #2596), so the roots
    narrow here between the hold and the release."""
    from messagefoundry.pipeline import ConfigReloadDenied

    def _narrowed(_config_dir: object) -> Path:
        raise ConfigReloadDenied("outside the reload roots")

    service = await _service(engine)
    approval_id, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr(engine, "_resolve_reload_target", _narrowed),
    )
    assert r.status_code == 422, r.text  # not 403, which means self-approval on this route
    assert r.json()["detail"] == "config directory is not an allowed reload root"
    denied = [
        json.loads(row["detail"])
        for row in await engine.store.list_audit(action="config_reload_denied")
    ]
    assert denied == [{"requested": None, "dry_run": False}]
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"


async def test_a_refused_release_whose_audit_row_fails_still_answers_422(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vault BACKLOG #2255 review: the refusal's own row used to be a hard write, so an audit outage
    turned the mapped refusal into a raw 500. The refusal changed nothing, so it still answers 422
    and the lost row is logged at ERROR."""
    import shutil

    real = engine.store.record_audit

    async def _record(action: str, **kwargs: Any) -> None:
        if action == "config_reload_failed":
            raise sqlite3.OperationalError("disk I/O error")
        await real(action, **kwargs)

    service = await _service(engine)

    def _break() -> None:
        shutil.rmtree(tmp_path / "cfg")
        monkeypatch.setattr(engine.store, "record_audit", _record)

    with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
        _approval_id, r = await _hold_then_release(engine, service, {}, between=_break)
    assert r.status_code == 422, r.text
    assert any(
        rec.levelno == logging.ERROR and "config_reload_failed audit row failed" in rec.getMessage()
        for rec in caplog.records
    )


async def _refuse_audit(action: str, **kwargs: Any) -> None:
    raise sqlite3.OperationalError("disk I/O error")


#: An engine whose audit log refuses every write, for the lost-row log tests below.
_AUDIT_DOWN = cast(Engine, SimpleNamespace(store=SimpleNamespace(record_audit=_refuse_audit)))

#: A CR/LF in the actor and in the requested directory, each shaped to forge a log line.
_FORGING_ACTOR = "alice\nFORGED actor=root"
_FORGING_DIR = "/cfg\r\nFORGED config reload succeeded"


def _assert_no_forged_line(caplog: pytest.LogCaptureFixture) -> None:
    """caplog's handler has no ControlCharScrubFilter, so this reads each call site's own scrub."""
    records = [r for r in caplog.records if r.name == "messagefoundry.api.app"]
    assert records
    for record in records:
        message = record.getMessage()
        assert "\r" not in message and "\n" not in message, message


async def test_a_lost_refusal_row_cannot_forge_a_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """CodeQL py/log-injection on PR 2115. A refused reload logs the caller's requested directory
    twice: in the refusal WARNING and in the lost-row ERROR. Neither message may start a new line,
    and the lost row must still parse back to the detail that was lost. This reads the messages,
    not a traceback: a route's chained refusal is left to the handler filter, as app.py says."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        status, _answer = await _audit_refused_reload(
            _AUDIT_DOWN,
            ConfigDirMissing(f"config directory not found: {_FORGING_DIR}"),
            actor=_FORGING_ACTOR,
            requested=_FORGING_DIR,
            dry_run=False,
        )
    assert status == 404
    _assert_no_forged_line(caplog)
    [lost] = [r for r in caplog.records if "Lost row" in r.getMessage()]
    message = lost.getMessage()
    assert "actor=alice\\nFORGED actor=root " in message
    row = message.split(" detail=", 1)[1]
    assert json.loads(row) == {"requested": _FORGING_DIR, "dry_run": False, "reason": "not_found"}


async def test_the_other_lost_reload_rows_cannot_forge_a_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The same for the two sibling lost-row logs: a reload's own row after the swap, and the
    attempt row an ungated reload writes first. The fake engine has no coordinator, so the first
    one loses the row before its detail is built and logs the actor alone."""
    lost_actions: list[str] = []
    sink = SimpleNamespace(audit_write_failed=lambda name, *, action: lost_actions.append(action))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        steps = await _record_reload_audit(_AUDIT_DOWN, actor=_FORGING_ACTOR, loaded=None)
        with pytest.raises(HTTPException) as refused:
            await _audit_reload_attempt(
                _AUDIT_DOWN,
                actor=_FORGING_ACTOR,
                requested=_FORGING_DIR,
                client=None,
                alert_sink=cast(Any, sink),
            )
    assert steps and refused.value.status_code == 503
    assert lost_actions == ["config_reload_attempted"]
    _assert_no_forged_line(caplog)
    lost = [r.getMessage() for r in caplog.records if "Lost row" in r.getMessage()]
    assert len(lost) == 2
    assert json.loads(lost[1].split(" detail=", 1)[1]) == {
        "requested": _FORGING_DIR,
        "dry_run": False,
    }


async def _keep_audit(action: str, **kwargs: Any) -> None:
    return None


#: An engine whose audit log takes every write, so a refusal logs its WARNING and nothing else.
_AUDIT_UP = cast(Engine, SimpleNamespace(store=SimpleNamespace(record_audit=_keep_audit)))


def _refusal_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == "messagefoundry.api.app"
        and r.levelno == logging.WARNING
        and r.getMessage().startswith("config reload ")
    ]


@pytest.mark.parametrize(
    "long_dir",
    [
        "/opt/messagefoundry/" + "/".join(f"site-{i:02d}-feeds" for i in range(25)),
        "/opt/" + "a" * 4091,  # the longest config_dir FilesystemPath accepts, one token
    ],
)
async def test_a_missing_dir_refusal_logs_the_whole_long_path(
    caplog: pytest.LogCaptureFixture, long_dir: str
) -> None:
    """Lander hold on PR 2115. The refusal WARNING carries the real reload error, and
    ``safe_exc``'s default 200-character cut dropped the directory from a long config path. The
    whole path must reach the line, past where the old cut fell, up to the longest the API takes."""
    assert len(long_dir) > 300
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        status, answer = await _audit_refused_reload(
            _AUDIT_UP,
            ConfigDirMissing(f"config directory not found: {long_dir}"),
            actor="alice",
            requested=long_dir,
            dry_run=False,
        )
    assert (status, answer) == (404, "config directory not found")
    [warning] = _refusal_warnings(caplog)
    assert warning == (
        f"config reload failed (missing dir): ConfigDirMissing: config directory not found: {long_dir}"
    )


@pytest.mark.parametrize(
    ("cause", "prefix"),
    [
        (None, "config reload failed (invalid config): WiringError: "),
        (
            ta.TrustAnchorError("pin mismatch"),
            "config reload refused (trust anchor): WiringError: ",
        ),
    ],
)
async def test_an_invalid_config_refusal_cannot_forge_a_log_line_and_keeps_its_fix(
    caplog: pytest.LogCaptureFixture, cause: Exception | None, prefix: str
) -> None:
    """The 422 WiringError arm of the same WARNING, in both its wordings. A CR/LF in the error text
    must not start a new log line, and a long error keeps its tail, which is where a WiringError
    puts its fix."""
    fix = "fix: point tls_ca_file at a readable PEM bundle"
    padding = " ".join(f"step-{i:02d}-checked" for i in range(20))
    error = WiringError(
        f"inbound IB_X_ADT at {_FORGING_DIR}: tls_ca_file unreadable; {padding}; {fix}"
    )
    error.__cause__ = cause
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        status, answer = await _audit_refused_reload(
            _AUDIT_UP, error, actor="alice", requested=_FORGING_DIR, dry_run=False
        )
    assert (status, answer) == (422, "invalid configuration")
    _assert_no_forged_line(caplog)
    [warning] = _refusal_warnings(caplog)
    assert warning.startswith(prefix)
    assert "/cfg\\r\\nFORGED config reload succeeded" in warning
    assert warning.endswith(fix)


async def test_a_refusal_warning_is_still_bounded(caplog: pytest.LogCaptureFixture) -> None:
    """The lifted cut is a larger bound, not none: an error past REFUSAL_LOG_LIMIT is cut, so one
    refusal cannot write a 64 KiB line for every handler to re-scan on the event loop."""
    from messagefoundry.redaction import REFUSAL_LOG_LIMIT

    error = WiringError(" ".join(f"word-{i:05d}" for i in range(2000)))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        await _audit_refused_reload(
            _AUDIT_UP, error, actor="alice", requested="/cfg", dry_run=False
        )
    [warning] = _refusal_warnings(caplog)
    assert "word-00300" in warning  # well past the old 200-character cut
    assert "word-01999" not in warning
    assert len(warning) < REFUSAL_LOG_LIMIT + 200


async def test_a_refused_release_is_refused_and_recorded_inside_the_outliving_operation(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vault BACKLOG #2753 made a released reload outlive the approve request; vault BACKLOG #2459
    gave its refusal the inline route's row and answer. Batch 197 merged the two. This pins the
    structure that lets a refusal's row survive a timed-out approve, without timing one out: the
    outliving operation itself ends in the 422, not in the raw ConfigDirMissing, and the refusal
    row is already written when it ends."""
    from messagefoundry.api.approvals import ApprovalError
    from messagefoundry.api.outlive import OutlivingOperations

    ended: list[tuple[str, BaseException | None, int]] = []
    real_run = OutlivingOperations.run

    async def _spy(self: OutlivingOperations, coro: Any, label: str) -> Any:
        async def _watched() -> Any:
            try:
                result = await coro
            except BaseException as exc:
                rows = await engine.store.list_audit(action="config_reload_failed")
                ended.append((label, exc, len(rows)))
                raise
            ended.append((label, None, -1))
            return result

        return await real_run(self, _watched(), label)

    secret_dir = "missing-config-dir-text"

    async def _refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise ConfigDirMissing(f"config directory not found: {secret_dir}")

    monkeypatch.setattr(OutlivingOperations, "run", _spy)
    service = await _service(engine)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        _approval_id, r = await _hold_then_release(
            engine,
            service,
            {},
            between=lambda: monkeypatch.setattr(engine, "reload_detail", _refuse),
        )
    assert r.status_code == 422, r.text
    released = [(exc, rows) for label, exc, rows in ended if label == "released config reload"]
    assert len(released) == 1
    exc, rows_when_it_ended = released[0]
    assert isinstance(exc, ApprovalError) and exc.status == 422
    assert rows_when_it_ended == 1  # written inside the operation, not after it
    marks = [
        rec
        for rec in caplog.records
        if rec.getMessage().startswith("released config reload refused")
    ]
    assert len(marks) == 1
    assert marks[0].levelno == logging.WARNING
    # The marker names the type only, never the exception text.
    assert marks[0].getMessage() == "released config reload refused: ConfigDirMissing"


# --- BACKLOG #2183: a released reload audits an unreadable inbound CA as trust_anchor -------------


async def test_a_released_reload_audits_an_unreadable_inbound_ca_as_trust_anchor(
    tmp_path: Path,
) -> None:
    """The held-reload half of BACKLOG #2183. The inbound CA preflight raised its WiringError
    straight from the OSError, so the release audited invalid_config while a settings anchor's
    audited trust_anchor. The control is a release of the File graph first, which goes live."""
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    store = await MessageStore.open(tmp_path / "dc.db")
    engine = Engine(
        store,
        poll_interval=0.02,
        config_dir=cfg,
        registry_preflight=ta.make_registry_anchor_preflight(store, enforcing=True),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        await _add(service, "op", Role.ADMINISTRATOR)
        await _add(service, "approver", Role.ADMINISTRATOR)
        app = create_app(engine, auth=service, approvals=GATED)
        transport = reproving_transport(PW, app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            op, admin = await _token(c, "op"), await _token(c, "approver")

            async def hold_and_release() -> httpx.Response:
                held = await c.post("/config/reload", json={}, headers=op)
                assert held.status_code == 202, held.text
                approval_id = held.json()["approval_id"]
                return await c.post(f"/approvals/{approval_id}/approve", headers=admin)

            ok = await hold_and_release()  # the control: a graph with no inbound CA goes live
            assert ok.status_code == 200, ok.text
            live = engine.registry_runner
            assert live is not None
            before = live.registry

            gone = str(tmp_path / "gone.pem")
            (cfg / "cfg.py").write_text(
                "from messagefoundry import MLLP, File, Send, handler, inbound, outbound, router\n"
                f"inbound('ADT_IN', MLLP(port=21575, tls=True, tls_cert_file={gone!r}, "
                f"tls_ca_file={gone!r}), router='r')\n"
                f"outbound('OUT', File(directory={str(tmp_path / 'out')!r}))\n"
                "@router('r')\n"
                "def route(msg):\n"
                "    return ['h']\n"
                "@handler('h')\n"
                "def handle(msg):\n"
                "    return Send('OUT', msg)\n",
                encoding="utf-8",
            )
            refused = await hold_and_release()
            assert refused.status_code == 422, refused.text
            assert engine.registry_runner is live and live.registry is before  # nothing swapped
        rows = await store.list_audit(limit=100)
        failed = [json.loads(r["detail"]) for r in rows if r["action"] == "config_reload_failed"]
        assert failed == [{"requested": None, "dry_run": False, "reason": "trust_anchor"}]
    finally:
        await engine.stop()


# --- vault BACKLOG #2596, step 3: the approval names the bytes, and the release checks them ------


def _held_params(row: Any) -> dict[str, Any]:
    assert row is not None
    params: dict[str, Any] = json.loads(str(row["params"]))
    return params


def _edit_with_marker(cfg: Path, marker: Path) -> None:
    """Rewrite cfg.py so that loading it leaves ``marker`` behind, proving whether it ran."""
    src = (cfg / "cfg.py").read_text(encoding="utf-8")
    (cfg / "cfg.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\n" + src, encoding="utf-8"
    )


def _editing_load(cfg: Path, marker: Path) -> Any:
    """A ``load_config`` that edits ``cfg`` as a writer would mid-release, after the release read
    its snapshot, then loads what the release hands it."""
    from messagefoundry.config.wiring import load_config

    def _load(path: Path, **kwargs: Any) -> Any:
        _edit_with_marker(cfg, marker)
        return load_config(path, **kwargs)

    return _load


async def _failed_reload_rows(engine: Engine) -> list[dict[str, Any]]:
    return [
        json.loads(r["detail"])
        for r in await engine.store.list_audit(action="config_reload_failed")
    ]


async def _digest_mismatch_rows(engine: Engine) -> list[dict[str, Any]]:
    return [d for d in await _failed_reload_rows(engine) if d.get("reason") == "digest_mismatch"]


async def test_a_held_reload_names_the_config_digest_taken_at_request_time(
    engine: Engine, tmp_path: Path
) -> None:
    from messagefoundry.config.fingerprint import config_fingerprint

    service = await _service(engine)
    approval_id, r = await _hold_then_release(engine, service, {})
    assert r.status_code == 200, r.text
    params = _held_params(await engine.store.get_pending_approval(approval_id))
    assert params["fingerprint"] == config_fingerprint(tmp_path / "cfg")
    # The released reload's row records the very digest the approver released.
    rows = await engine.store.list_audit(action="config_reload")
    assert [json.loads(row["detail"])["fingerprint"] for row in rows] == [params["fingerprint"]]


async def test_a_release_after_the_config_was_edited_is_refused_before_any_of_it_runs(
    engine: Engine, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The approver saw one set of bytes; the requester, or anyone with write on the directory,
    changed them before the release. Before this the release loaded whatever was on disk."""
    from messagefoundry.config.fingerprint import config_fingerprint

    cfg, marker = tmp_path / "cfg", tmp_path / "ran.txt"
    approved = config_fingerprint(cfg)
    service = await _service(engine)
    live = engine.registry_runner
    before = live.registry if live is not None else None
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.app"):
        approval_id, r = await _hold_then_release(
            engine, service, {}, between=lambda: _edit_with_marker(cfg, marker)
        )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == (
        "the config changed after this reload was requested; request the reload again"
    )
    assert not marker.exists(), "the edited module ran before the refusal"
    rr = engine.registry_runner
    assert (rr.registry if rr is not None else None) is before  # nothing swapped
    assert await engine.store.list_audit(action="config_reload") == []
    assert await _digest_mismatch_rows(engine) == [
        {
            "requested": None,
            "dry_run": False,
            "reason": "digest_mismatch",
            "approved_fingerprint": approved,
            "current_fingerprint": config_fingerprint(cfg),
        }
    ]
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"
    assert len(await engine.store.list_audit(action="approval.failed")) == 1
    assert any("changed after its approval" in rec.getMessage() for rec in caplog.records)


async def test_an_edit_made_while_the_release_loads_neither_runs_nor_is_recorded(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2596 step 1. The release reads the directory once, checks that snapshot
    against the approval, and loads the snapshot, so an edit after that read never runs and the
    audit row names the approved bytes. Before, the edit ran its module code and a second check
    refused it after the fact. The control loads the edited directory afresh: its marker appears."""
    from messagefoundry.config.wiring import load_config

    cfg, marker = tmp_path / "cfg", tmp_path / "ran.txt"
    editing = _editing_load(cfg, marker)
    service = await _service(engine)
    approval_id, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr("messagefoundry.pipeline.engine.load_config", editing),
    )
    assert r.status_code == 200, r.text
    assert not marker.exists(), "the edit made after the release read the config ran"
    approved = _held_params(await engine.store.get_pending_approval(approval_id))["fingerprint"]
    rows = await engine.store.list_audit(action="config_reload")
    assert [json.loads(row["detail"])["fingerprint"] for row in rows] == [approved]
    assert await _digest_mismatch_rows(engine) == []
    load_config(cfg)  # the control
    assert marker.exists()


async def test_a_hold_that_captured_no_digest_is_refused_at_release(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail closed: an approval that names no bytes cannot release any. Since vault BACKLOG #3192
    the gate refuses it before its claim, so the queue shows ``params_no_fingerprint`` rather than
    offering Approve, and the request stays pending for a reject."""

    async def _none(_config_dir: object) -> None:
        return None

    monkeypatch.setattr(engine, "reload_target_approval", _none)
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    await _add(service, "approver", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        op, admin = await _token(c, "op"), await _token(c, "approver")
        held_r = await c.post("/config/reload", json={}, headers=op)
        assert held_r.status_code == 202, held_r.text
        approval_id = held_r.json()["approval_id"]
        assert await release_blocked(c, approval_id, admin) == "params_no_fingerprint"
        r = await c.post(f"/approvals/{approval_id}/approve", headers=admin)
    assert r.status_code == 409, r.text
    assert "no config digest" in r.json()["detail"]
    held = await engine.store.get_pending_approval(approval_id)
    assert held is not None and str(held["status"]) == "pending"
    assert _held_params(held)["fingerprint"] is None
    [row] = [
        json.loads(r["detail"])
        for r in await engine.store.list_audit(action="approval.params_no_fingerprint")
    ]
    assert row["approval_id"] == approval_id
    assert await engine.store.list_audit(action="approval.release_attempted") == []
    assert await engine.store.list_audit(action="config_reload_failed") == []
    assert await engine.store.list_audit(action="config_reload") == []


@pytest.mark.parametrize("held", [None, "A" * 64], ids=["none", "malformed"])
async def test_a_no_digest_hold_past_the_gate_is_still_refused_by_the_executor(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, held: str | None
) -> None:
    """The defence behind the gate's check (vault BACKLOG #3192): with that check made to pass, a
    release bound to no digest, or to one not of the form the engine writes, reaches the executor,
    which still refuses every config, 422 and ``no_approved_digest``, and loads nothing. The
    executor reads its own reference to the test, so only the gate's copy is patched."""
    from messagefoundry.pipeline import ApprovedConfig

    async def _held(_config_dir: object) -> ApprovedConfig | None:
        return None if held is None else ApprovedConfig(held)

    monkeypatch.setattr(engine, "reload_target_approval", _held)
    monkeypatch.setattr("messagefoundry.api.approvals.held_fingerprint", lambda _p: "bypassed")
    service = await _service(engine)
    approval_id, r = await _hold_then_release(engine, service, {})
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == (
        "this request named no config digest, so it cannot be released; request the reload again"
    )
    assert _held_params(await engine.store.get_pending_approval(approval_id))["fingerprint"] == held
    [row] = [
        json.loads(r["detail"])
        for r in await engine.store.list_audit(action="config_reload_failed")
    ]
    assert row["reason"] == "no_approved_digest"
    assert row["approved_fingerprint"] is None and isinstance(row["current_fingerprint"], str)
    assert await engine.store.list_audit(action="config_reload") == []


async def test_a_repeat_after_an_edit_is_a_new_request_not_a_rejoin(
    engine: Engine, tmp_path: Path
) -> None:
    """The digest is part of what a hold captures, so a repeat joins an open request only while the
    bytes are the ones that request named. The control is a repeat with nothing edited."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        op = await _token(c, "op")
        first = (await c.post("/config/reload", json={}, headers=op)).json()["approval_id"]
        again = (await c.post("/config/reload", json={}, headers=op)).json()["approval_id"]
        assert again == first  # the control: same bytes, same request
        _edit_with_marker(tmp_path / "cfg", tmp_path / "unused.txt")
        edited = (await c.post("/config/reload", json={}, headers=op)).json()["approval_id"]
        assert edited != first


async def test_an_ungated_reload_takes_no_request_time_digest(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An inline reload holds nothing, so it binds nothing and reads the directory no extra time."""

    async def _must_not_run(_config_dir: object) -> str:
        raise AssertionError("an ungated reload took a request-time digest")

    monkeypatch.setattr(engine, "reload_target_approval", _must_not_run)
    service = await _service(engine)
    await _add(service, "deployer", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED) as c:
        r = await c.post("/config/reload", json={}, headers=await _token(c, "deployer"))
    assert r.status_code == 200, r.text


async def test_an_unreadable_vcs_head_does_not_refuse_an_unchanged_release(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The approval binds content. A VCS head read that raises loses the whole fingerprint detail,
    so the binding must not rest on that detail, or every held reload would be refused. The read
    now reads a non-UTF-8 HEAD as unknown rather than raise (vault BACKLOG #5325); this keeps the
    binding off the detail should any fault still raise."""
    import messagefoundry.config.fingerprint as fp_mod

    def _bad_head(_start: Path) -> str | None:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    monkeypatch.setattr(fp_mod, "_git_head", _bad_head)
    service = await _service(engine)
    approval_id, r = await _hold_then_release(engine, service, {})
    assert r.status_code == 200, r.text
    params = _held_params(await engine.store.get_pending_approval(approval_id))
    assert isinstance(params["fingerprint"], str)
    assert r.json()["result"]["failures"] == ["config_fingerprint"]  # reported, not refused
    assert await _digest_mismatch_rows(engine) == []


# --- vault BACKLOG #2596, step 3 follow-ups: a refused release changes nothing, and says why -----


async def test_a_release_refused_at_the_second_check_keeps_the_running_env_values(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The release re-reads the environment's values before it loads. A refusal after that read
    must not leave the new values on the running graph, which no approver saw."""
    values = {"HOST": "approved.example.invalid"}
    monkeypatch.setattr(engine, "_env_values_provider", lambda: dict(values))
    await engine.reload_detail(dry_run=False)  # a live runner, on the first values
    runner = engine.registry_runner
    assert runner is not None
    eng_any, runner_any = cast(Any, engine), cast(Any, runner)
    assert eng_any._env_values == runner_any._env_values == {"HOST": "approved.example.invalid"}

    async def _refusing_preflight(_registry: object, _values: object) -> None:
        raise WiringError("the graph is refused after the values were read")

    def _between() -> None:
        values["HOST"] = "unreviewed.example.invalid"
        monkeypatch.setattr(engine, "_registry_preflight", _refusing_preflight)

    service = await _service(engine)
    _approval_id, r = await _hold_then_release(engine, service, {}, between=_between)
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["invalid_config"]
    assert engine.registry_runner is runner
    assert eng_any._env_values == runner_any._env_values == {"HOST": "approved.example.invalid"}
    # The control: an unrefused reload does apply the new values, so the assert above can fail.
    monkeypatch.setattr(engine, "_registry_preflight", None)
    await engine.reload_detail(dry_run=False)
    assert eng_any._env_values == runner_any._env_values == {"HOST": "unreviewed.example.invalid"}


async def test_a_swap_that_rolls_back_restarts_intake_on_the_old_env_values(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The values go live with the swap, and the swap itself can still fail and roll back to the
    old graph. The rollback restarts the old graph's intake on the old values, not the new ones."""
    first, second = {"HOST": "first.example.invalid"}, {"HOST": "second.example.invalid"}
    values = dict(first)
    monkeypatch.setattr(engine, "_env_values_provider", lambda: dict(values))
    await engine.reload_detail(dry_run=False)
    runner = engine.registry_runner
    assert runner is not None
    eng_any, runner_any = cast(Any, engine), cast(Any, runner)
    restarted_on: list[dict[str, Any]] = []
    real_start = runner_any._checked_inbound_start

    async def _recording_start(name: str) -> None:
        restarted_on.append(dict(runner_any._env_values))
        await real_start(name)

    async def _failing_reconcile(_old: object, _new: object) -> None:
        raise RuntimeError("an outbound connection failed to close")

    monkeypatch.setattr(runner, "_checked_inbound_start", _recording_start)
    monkeypatch.setattr(runner, "_reconcile_outbounds", _failing_reconcile)
    values.update(second)
    with pytest.raises(RuntimeError):
        await engine.reload_detail(dry_run=False)
    assert restarted_on and restarted_on[-1] == first  # the rollback's restart
    assert eng_any._env_values == runner_any._env_values == first


async def test_a_dry_run_checks_the_new_env_values_without_applying_them(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    values = {"HOST": "first.example.invalid"}
    monkeypatch.setattr(engine, "_env_values_provider", lambda: dict(values))
    await engine.reload_detail(dry_run=False)
    runner = engine.registry_runner
    assert runner is not None
    checked: list[object] = []
    real_check = runner.build_check_off_loop

    async def _recording_check(registry: Any, *env_values: Any) -> None:
        # Passes on only what it was given, so a call without the values fails the assert below
        # rather than the spy (the round-2 review).
        checked.append(env_values[0] if env_values else None)
        await real_check(registry, *env_values)

    monkeypatch.setattr(runner, "build_check_off_loop", _recording_check)
    values["HOST"] = "second.example.invalid"
    await engine.reload_detail(dry_run=True)
    assert checked == [{"HOST": "second.example.invalid"}]
    eng_any, runner_any = cast(Any, engine), cast(Any, runner)
    assert eng_any._env_values == runner_any._env_values == {"HOST": "first.example.invalid"}


async def test_a_load_failure_on_the_approved_bytes_is_still_invalid_config(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A load failure of the approved bytes is a bad graph, not an edit: the load runs the
    snapshot the release checked, so no edit can have caused it (vault BACKLOG #2596)."""

    def _fails(_path: Path, **_kwargs: Any) -> Any:
        raise WiringError("bad graph")

    service = await _service(engine)
    _approval_id, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr("messagefoundry.pipeline.engine.load_config", _fails),
    )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "invalid configuration"
    # The digest check ran and passed, so the row carries no not-reached marker.
    assert await _failed_reload_rows(engine) == [
        {"requested": None, "dry_run": False, "reason": "invalid_config"}
    ]


async def test_a_release_refused_by_the_source_trust_check_names_its_approval(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tamper that also loosens the config directory's permissions is refused by the trust check,
    which runs before the digest check, so its row reads ``invalid_config`` and not
    ``digest_mismatch``. The row now names the approval's digest and says the digest check was not
    reached, so it is not read as a refusal of the approved bytes (vault BACKLOG #2596). The
    loosening is the trust check's own refusal, stubbed, as a permission change cannot be made the
    same way on every platform; the stub is the name the snapshot read calls."""
    from messagefoundry.config import wiring
    from messagefoundry.config.fingerprint import config_fingerprint

    cfg, marker = tmp_path / "cfg", tmp_path / "ran.txt"
    approved = config_fingerprint(cfg)

    def _loosened(directory: Path) -> None:
        raise WiringError(f"refusing to load config from {directory}: it is writable by others")

    def _tamper() -> None:
        _edit_with_marker(cfg, marker)
        monkeypatch.setattr(wiring, "_assert_safe_config_source", _loosened)

    service = await _service(engine)
    live = engine.registry_runner
    before = live.registry if live is not None else None
    approval_id, r = await _hold_then_release(engine, service, {}, between=_tamper)
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "invalid configuration"
    assert not marker.exists(), "the edited module ran before the refusal"
    rr = engine.registry_runner
    assert (rr.registry if rr is not None else None) is before  # nothing swapped
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"
    # Digests and the marker only: the row's exact keys show no path or file content entered it.
    assert await _failed_reload_rows(engine) == [
        {
            "requested": None,
            "dry_run": False,
            "approved_fingerprint": approved,
            "approval_digest_check": "not_reached",
            "reason": "invalid_config",
        }
    ]


async def test_a_digest_that_cannot_be_taken_at_release_says_so(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Not "the config changed": nothing shows it did, and a new request would meet the same
    failure. The release names its own reason, and the cause is logged at WARNING. A file the
    digest cannot read fails it closed: before the round-3 review it was skipped, and the digest of
    the rest refused this as ``digest_mismatch``, or released it with that file unbound."""
    unreadable = {"on": False}
    _unreadable(monkeypatch, "cfg.py", when=unreadable)
    service = await _service(engine)
    with caplog.at_level(logging.WARNING):
        approval_id, r = await _hold_then_release(
            engine, service, {}, between=lambda: unreadable.update(on=True)
        )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == (
        "the engine could not read the config to check it against this request's approval; "
        "see the engine log"
    )
    approved = _held_params(await engine.store.get_pending_approval(approval_id))["fingerprint"]
    assert await _failed_reload_rows(engine) == [
        {
            "requested": None,
            "dry_run": False,
            "reason": "digest_unavailable",
            "approved_fingerprint": approved,
            "current_fingerprint": None,
        }
    ]
    warnings = [rec.getMessage() for rec in caplog.records if rec.levelno == logging.WARNING]
    assert any("config content digest failed" in m and "Permission denied" in m for m in warnings)
    assert not any("changed after its approval" in m for m in warnings)
    assert await engine.store.list_audit(action="config_reload") == []


@pytest.mark.parametrize(
    ("target", "status", "action"),
    [
        ("outside", 403, "config_reload_denied"),
        ("missing", 404, "config_reload_failed"),
    ],
)
async def test_a_hold_whose_target_cannot_resolve_is_refused_and_not_filed(
    engine: Engine, tmp_path: Path, target: str, status: int, action: str
) -> None:
    """Its release could only be refused, so a second approver would spend a review on nothing.
    The request is refused and audited as the inline reload refuses it, and no hold is filed."""
    outside = tmp_path / "elsewhere"
    _write_valid_config(outside, tmp_path / "in2", tmp_path / "out2")
    config_dir = str(outside if target == "outside" else tmp_path / "cfg" / "missing")
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        op = await _token(c, "op")
        r = await c.post("/config/reload", json={"config_dir": config_dir}, headers=op)
        assert r.status_code == status, r.text
        # The control: a target that resolves is still held.
        assert (await c.post("/config/reload", json={}, headers=op)).status_code == 202
    pending = await engine.store.list_pending_approvals(now=0.0, limit=10)
    assert len(pending) == 1
    assert json.loads(str(pending[0]["params"]))["config_dir"] is None
    assert len(await engine.store.list_audit(action=action)) == 1


# --- vault BACKLOG #2596, round 3: the approval digest fails closed, and round 2 is pinned -------


def _unresolvable(_config_dir: object) -> Path:
    raise PermissionError(13, "Permission denied", "a parent of the config directory")


async def test_a_request_made_while_a_file_is_unreadable_is_refused_and_files_no_hold(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The request-time digest fails closed too. Before the round-3 review it skipped the file and
    named the digest of the rest, so a release could load that file with no approval covering it.
    With no digest, the release could only be refused, so no hold is filed."""
    unreadable = {"on": True}
    _unreadable(monkeypatch, "cfg.py", when=unreadable)
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        op = await _token(c, "op")
        r = await c.post("/config/reload", json={}, headers=op)
        assert r.status_code == 422, r.text
        assert r.json()["detail"] == (
            "the engine could not read the config to take its digest for this request; "
            "see the engine log"
        )
        unreadable["on"] = False
        # The control: the same request, with the file readable, is held.
        assert (await c.post("/config/reload", json={}, headers=op)).status_code == 202
    assert len(await engine.store.list_pending_approvals(now=0.0, limit=10)) == 1
    assert await _failed_reload_rows(engine) == [
        {
            "requested": None,
            "dry_run": False,
            "reason": "digest_unavailable",
            "approved_fingerprint": None,
            "current_fingerprint": None,
        }
    ]


@pytest.mark.parametrize("approvals", [GATED, NOT_GATED], ids=["held", "inline"])
async def test_a_target_the_engine_cannot_list_is_unreadable_not_missing(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approvals: ApprovalsSettings
) -> None:
    """A parent the service account cannot traverse, or a directory it cannot list, fails the
    listing with an access error. ``is_dir`` answered False for the first, so it was audited as a
    missing directory, and an ungated reload of the second loaded an empty graph and was audited
    as ``invalid_config``. Both are refused as ``unreadable``, with no hold filed."""
    cfg = (tmp_path / "cfg").resolve()
    real_scandir = os.scandir

    def _scandir(path: Any) -> Any:
        if isinstance(path, (str, os.PathLike)) and Path(path).resolve() == cfg:
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, approvals, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        monkeypatch.setattr(os, "scandir", _scandir)
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
        assert r.status_code == 422, r.text
        assert r.json()["detail"] == (
            "the engine could not read the config directory; see the engine log"
        )
    assert await engine.store.list_pending_approvals(now=0.0, limit=10) == []
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["unreadable"]


def _lose_after_one_listing(
    monkeypatch: pytest.MonkeyPatch,
    cfg: Path,
    fails: Callable[[int], bool] = lambda listing: listing > 1,
    *,
    answers_is_dir: bool = False,
) -> None:
    """Fail every listing of ``cfg`` past the next one, which is the reload's target check, as a
    share Windows cannot reach fails, and answer ``Path.is_dir`` of it ``False``, as both do for a
    real one. The old load gate asked ``is_dir`` alone, so it called this a missing directory.
    ``fails`` picks the listings that fail by their number, from 1, in place of all past the
    first, and ``answers_is_dir`` leaves ``is_dir`` alone, for a share that comes and goes."""
    real_scandir, real_is_dir = os.scandir, Path.is_dir
    listings = 0

    def _scandir(path: Any) -> Any:
        nonlocal listings
        if isinstance(path, (str, os.PathLike)) and Path(path).resolve() == cfg:
            listings += 1
            if fails(listings):
                raise _share_fault()
        return real_scandir(path)

    def _is_dir(self: Path, **kwargs: Any) -> bool:
        return self.resolve() != cfg and real_is_dir(self, **kwargs)

    monkeypatch.setattr(os, "scandir", _scandir)
    if not answers_is_dir:
        monkeypatch.setattr(Path, "is_dir", _is_dir)


async def test_a_directory_lost_after_the_target_check_is_not_audited_as_missing_inline(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ungated reload's strict read fails, so the load reads the directory itself and refuses.
    Audited ``unreadable``, as the target check audits the same fault, not ``invalid_config``,
    which would send an operator looking for a config to fix (vault BACKLOG #5248 item 4)."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        _lose_after_one_listing(monkeypatch, (tmp_path / "cfg").resolve())
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == (
        "the engine could not read the config directory; see the engine log"
    )
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["unreadable"]


async def test_a_directory_unlistable_only_at_the_trust_walk_is_audited_unreadable(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lax load's first check lists the directory, and the trust walk's listing then fails:
    judged again, so it is ``unreadable`` too, not a source the walk could not vet (vault BACKLOG
    #5248 item 4)."""
    from messagefoundry.config import wiring

    cfg = (tmp_path / "cfg").resolve()
    walked = wiring._config_source_trust_lists
    lost = False

    def _walk(directory: Path, **kwargs: Any) -> tuple[list[Path], list[Path]]:
        nonlocal lost
        lost = True  # the share drops as the walk starts, after the load's own check listed it
        return walked(directory, **kwargs)

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        # The strict read already failed, as the test above has it, so the load reads lax.
        monkeypatch.setattr(
            Engine, "_reload_snapshot_blocking", staticmethod(lambda path, value_file=None: None)
        )
        _lose_after_one_listing(monkeypatch, cfg, lambda _listing: lost, answers_is_dir=True)
        monkeypatch.setattr(wiring, "_config_source_trust_lists", _walk)
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert lost, "the trust walk never ran, so this measured the first check"
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["unreadable"]


async def test_a_directory_moved_away_during_the_trust_walk_listing_is_not_found(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The walk's listing meets a directory moved away after the reload's checks: 404
    ``not_found`` end to end, the reason a missing directory always had (vault BACKLOG #5248 item
    1). PR 2715's head audited this ``invalid_config``; the read seam alone was pinned before."""
    from messagefoundry.config import wiring

    cfg = tmp_path / "cfg"
    walked = wiring._config_source_trust_lists

    def _moved_then_walked(directory: Path, **kwargs: Any) -> tuple[list[Path], list[Path]]:
        if cfg.exists():
            cfg.rename(tmp_path / "moved")
        return walked(directory, **kwargs)

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        monkeypatch.setattr(wiring, "_config_source_trust_lists", _moved_then_walked)
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert (tmp_path / "moved").is_dir(), "the directory was never moved, so nothing was measured"
    assert r.status_code == 404, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["not_found"]


async def test_a_directory_moved_away_before_its_windows_access_read_is_not_found(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The walk listed the directory, and it moved away before the Windows check read its owner
    and access list. That read fails not-found, which refused it as a source that could not be
    vetted, audited ``invalid_config`` (vault BACKLOG #5248 item 1). It is missing, as the
    listing would have said. The pure Windows enforcer runs here on every platform, over a fake
    reader at its ctypes boundary, as tests/test_config_source_trust.py drives it."""
    from messagefoundry.config import wiring

    gone = wiring._WinPathSecurity(status=2)
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        monkeypatch.setattr(
            wiring, "_check_trusted_paths", _windows_check_moving_away(tmp_path, gone)
        )
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert (tmp_path / "moved").is_dir(), "the directory was never moved, so nothing was measured"
    assert r.status_code == 404, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["not_found"]


def _windows_enforcer(probes: Any) -> Any:
    """The Windows enforcer over ``probes``, in place of ``_check_trusted_paths``. It drops the
    POSIX arm's ``unvetted`` option, which the Windows arm does not take: there a failed read goes
    to ``refuse``."""
    from messagefoundry.config import wiring

    def check(paths: Any, **options: Any) -> None:
        options.pop("unvetted", None)
        wiring._enforce_windows_paths(paths, probes, **options)

    return check


def _windows_check_moving_away(tmp_path: Path, answer: Any) -> Any:
    """The pure Windows enforcer over a fake reader that answers ``cfg``'s own read with
    ``answer`` and moves ``cfg`` away as it reads it; every other path reads clean."""
    from messagefoundry.config import wiring

    cfg = tmp_path / "cfg"

    def _read_path(path: Path) -> Any:
        if path.name == "cfg" and cfg.exists():
            cfg.rename(tmp_path / "moved")
            return answer
        return _CLEAN_READ

    probes = wiring._WinConfigSourceProbes(
        self_sid=_SELF, read_path=_read_path, owner_in_admins=_never_admin
    )
    return _windows_enforcer(probes)


async def test_a_policy_refusal_then_a_directory_moved_away_is_invalid_config_inline(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The trust check refused the directory on its policy, and the directory then moved away:
    the refusal stands, audited ``invalid_config``, not ``not_found``. Only a refusal that came
    from the directory being gone is answered as missing (vault BACKLOG #5248)."""
    from messagefoundry.config import wiring

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        monkeypatch.setattr(
            wiring,
            "_check_trusted_paths",
            _windows_check_moving_away(tmp_path, _EVERYONE_WRITE_READ),
        )
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert (tmp_path / "moved").is_dir(), "the directory was never moved, so nothing was measured"
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["invalid_config"]


async def test_a_policy_refusal_then_a_directory_moved_away_says_not_reached_released(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The release's trust check refused the directory on its policy, and it then moved away. The
    row keeps ``invalid_config`` with ``approval_digest_check`` ``not_reached`` and the approved
    digest, as any refusal before the digest check does (vault BACKLOG #5248, #2596)."""
    from messagefoundry.config import wiring
    from messagefoundry.config.fingerprint import config_fingerprint

    approved = config_fingerprint(tmp_path / "cfg")
    service = await _service(engine)
    _, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr(
            wiring,
            "_check_trusted_paths",
            _windows_check_moving_away(tmp_path, _EVERYONE_WRITE_READ),
        ),
    )
    monkeypatch.undo()
    assert (tmp_path / "moved").is_dir(), "the directory was never moved, so nothing was measured"
    assert r.status_code == 422, r.text
    assert await _failed_reload_rows(engine) == [
        {
            "requested": None,
            "dry_run": False,
            "approved_fingerprint": approved,
            "approval_digest_check": "not_reached",
            "reason": "invalid_config",
        }
    ]


def _lose_the_share_at_the_access_read(monkeypatch: pytest.MonkeyPatch, cfg: Path) -> list[bool]:
    """Answer ``cfg``'s own Windows owner and DACL read with Win32 53, a share Windows cannot reach,
    and fail every listing of ``cfg`` from then on. Returns a flag list, true once that read ran."""
    from messagefoundry.config import wiring

    lost = [False]

    def _read_path(path: Path) -> Any:
        if path.name == cfg.name:
            lost[0] = True
            return wiring._WinPathSecurity(status=53)
        return _CLEAN_READ

    probes = wiring._WinConfigSourceProbes(
        self_sid=_SELF, read_path=_read_path, owner_in_admins=_never_admin
    )
    monkeypatch.setattr(
        wiring,
        "_check_trusted_paths",
        _windows_enforcer(probes),
    )
    _lose_after_one_listing(monkeypatch, cfg, lambda _listing: lost[0], answers_is_dir=True)
    return lost


async def test_a_share_lost_at_the_windows_access_read_is_audited_unreadable(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The directory's own owner and DACL read failed because its share could not be reached
    (Win32 53), and the directory then stopped listing: ``unreadable``, as a share lost at the
    walk's listing is, not a source the check could not vet (#3535, vault BACKLOG #5248)."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        # The strict read already failed, as test_a_directory_lost_after_the_target_check_is_not_
        # audited_as_missing_inline has it, so the load reads lax.
        monkeypatch.setattr(
            Engine, "_reload_snapshot_blocking", staticmethod(lambda path, value_file=None: None)
        )
        lost = _lose_the_share_at_the_access_read(monkeypatch, (tmp_path / "cfg").resolve())
        r = await c.post("/config/reload", json={}, headers=op)
        monkeypatch.undo()
    assert lost[0], "the directory's own read never ran, so nothing was measured"
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["unreadable"]


async def test_a_share_lost_at_the_windows_access_read_is_digest_unavailable_released(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same fault on a release: its strict read raises the listing fault, so the release is
    refused as ``digest_unavailable``, as a share lost at the walk's listing is, not
    ``invalid_config`` with the digest check ``not_reached`` (#3535, vault BACKLOG #5248)."""
    installed: list[list[bool]] = []
    service = await _service(engine)
    _, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: installed.append(
            _lose_the_share_at_the_access_read(monkeypatch, (tmp_path / "cfg").resolve())
        ),
    )
    monkeypatch.undo()
    assert installed and installed[0][0], "the directory's own read never ran"
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["digest_unavailable"]


async def test_a_directory_lost_after_the_target_check_is_not_audited_as_missing_released(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A release has no digest to check, so it is refused before anything runs."""
    service = await _service(engine)
    _, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: _lose_after_one_listing(monkeypatch, (tmp_path / "cfg").resolve()),
    )
    monkeypatch.undo()
    assert r.status_code == 422, r.text
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["digest_unavailable"]


async def test_a_file_added_during_the_load_is_not_released_with_it(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3 refused this release because a later digest could not read the added file. Since
    vault BACKLOG #2596 the release loads the snapshot it checked, so the added module never runs
    and the row names the approved digest."""
    from messagefoundry.config.wiring import load_config

    cfg, marker = tmp_path / "cfg", tmp_path / "extra-ran.txt"

    def _load(path: Path, **kwargs: Any) -> Any:
        (cfg / "extra.py").write_text(
            f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8"
        )
        return load_config(path, **kwargs)

    service = await _service(engine)
    approval_id, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr("messagefoundry.pipeline.engine.load_config", _load),
    )
    assert r.status_code == 200, r.text
    assert not marker.exists(), "a module added after the release read the config ran"
    approved = _held_params(await engine.store.get_pending_approval(approval_id))["fingerprint"]
    rows = await engine.store.list_audit(action="config_reload")
    assert [json.loads(row["detail"])["fingerprint"] for row in rows] == [approved]


# --- vault BACKLOG #2596: the environment value file under the config directory ------------------

_APPROVED_VALUES = 'HOST = "approved.example.invalid"\n'
_UNREVIEWED_VALUES = 'HOST = "unreviewed.example.invalid"\n'


def _serve_values_provider(cfg: Path) -> Any:
    """The value provider ``serve`` builds, anchored at the config directory, so the value file it
    reads is the ``environments/dev.toml`` the approval digest covers."""
    from messagefoundry.__main__ import _environment_values_reader

    return _environment_values_reader(base_dir=cfg, dir_name="environments", environment="dev")


def _opaque_values_provider(cfg: Path) -> Callable[[], dict[str, Any]]:
    """An embedder's provider that reads the same file itself, so the engine cannot hand it the
    snapshot's bytes."""
    from messagefoundry.config.environments import load_environment_values

    def _read() -> dict[str, Any]:
        return load_environment_values(
            base_dir=cfg, dir_name="environments", environment="dev", environ={}
        )

    return _read


async def _values_engine(
    tmp_path: Path, approved_text: str | None, provider: Callable[[Path], Any]
) -> tuple[Engine, Path]:
    """The ``engine`` fixture's engine, given ``provider`` over a config directory whose
    ``environments/dev.toml`` holds ``approved_text``, or does not exist when it is ``None``."""
    cfg = tmp_path / "cfg"
    _write_valid_config(cfg, tmp_path / "in", tmp_path / "out")
    values_file = cfg / "environments" / "dev.toml"
    if approved_text is not None:
        values_file.parent.mkdir()
        values_file.write_text(approved_text, encoding="utf-8")
    engine = await Engine.create(
        tmp_path / "dc.db",
        poll_interval=0.02,
        config_dir=cfg,
        egress_settings=EgressSettings(deny_by_default=False),
        env_values_provider=provider(cfg),
    )
    return engine, values_file


def _edit_values_after_the_snapshot(
    monkeypatch: pytest.MonkeyPatch, values_file: Path, text: str
) -> None:
    """Write ``text`` to ``values_file`` right after the release reads its snapshot, and so before
    the value provider reads the file: the window a writer to the config directory would use."""
    from messagefoundry.config.wiring import read_trusted_snapshot

    def _read_then_edit(directory: Path, **kwargs: Any) -> Any:
        snapshot = read_trusted_snapshot(directory, **kwargs)
        values_file.parent.mkdir(exist_ok=True)
        values_file.write_text(text, encoding="utf-8")
        return snapshot

    monkeypatch.setattr("messagefoundry.pipeline.engine.read_trusted_snapshot", _read_then_edit)


async def test_a_value_file_edited_after_the_release_read_its_snapshot_never_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2596. The approval digest covers ``environments/dev.toml`` under the config
    directory. ``serve``'s provider reads the snapshot's bytes for it on a reload, so an edit made
    between the release's read and the provider's read never applies, and the release goes on with
    the approved values. Before, the provider read the file from disk again, and the edited values
    applied under the approved digest."""
    engine, values_file = await _values_engine(tmp_path, _APPROVED_VALUES, _serve_values_provider)
    approved_values = {"host": "approved.example.invalid"}
    try:
        assert cast(Any, engine)._env_values == approved_values
        service = await _service(engine)
        approval_id, r = await _hold_then_release(
            engine,
            service,
            {},
            between=lambda: _edit_values_after_the_snapshot(
                monkeypatch, values_file, _UNREVIEWED_VALUES
            ),
        )
        assert r.status_code == 200, r.text
        assert cast(Any, engine)._env_values == approved_values
        runner = engine.registry_runner
        assert runner is not None and cast(Any, runner)._env_values == approved_values
        approved = _held_params(await engine.store.get_pending_approval(approval_id))
        rows = await engine.store.list_audit(action="config_reload")
        assert [json.loads(row["detail"])["fingerprint"] for row in rows] == [
            approved["fingerprint"]
        ]
        # The control: a reload that reads the directory afresh applies the edited file.
        monkeypatch.undo()
        await engine.reload_detail(dry_run=False)
        assert cast(Any, engine)._env_values == {"host": "unreviewed.example.invalid"}
    finally:
        await engine.stop()


@pytest.mark.parametrize("approved_text", [None, _APPROVED_VALUES], ids=["created", "removed"])
async def test_a_value_file_created_or_removed_after_the_snapshot_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approved_text: str | None
) -> None:
    """Vault BACKLOG #2596. The snapshot's bytes cannot stand for a value file created since, nor
    for one removed since, whose access list can no longer be vetted. ``serve``'s provider refuses
    both, with nothing swapped and the running values kept."""
    engine, values_file = await _values_engine(tmp_path, approved_text, _serve_values_provider)
    try:
        await engine.reload_detail(dry_run=False)  # a live runner, on the approved values
        runner = engine.registry_runner
        assert runner is not None
        approved_values = {"host": "approved.example.invalid"} if approved_text else {}
        assert cast(Any, engine)._env_values == approved_values
        from messagefoundry.config.wiring import read_trusted_snapshot

        def _read_then_change(directory: Path, **kwargs: Any) -> Any:
            snapshot = read_trusted_snapshot(directory, **kwargs)
            if approved_text is None:
                values_file.parent.mkdir(exist_ok=True)
                values_file.write_text(_UNREVIEWED_VALUES, encoding="utf-8")
            else:
                values_file.unlink()
            return snapshot

        service = await _service(engine)
        _approval_id, r = await _hold_then_release(
            engine,
            service,
            {},
            between=lambda: monkeypatch.setattr(
                "messagefoundry.pipeline.engine.read_trusted_snapshot", _read_then_change
            ),
        )
        assert r.status_code == 422, r.text
        assert engine.registry_runner is runner  # nothing swapped
        assert cast(Any, engine)._env_values == approved_values
        assert cast(Any, runner)._env_values == approved_values
        assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["invalid_config"]
    finally:
        await engine.stop()


async def test_an_opaque_provider_s_value_file_edited_during_the_release_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2596. A provider the engine cannot hand the snapshot reads the file from
    disk, so the release takes the digest again after that read, and refuses an edit made in the
    window as ``digest_mismatch``, with nothing swapped and the running values kept."""
    from messagefoundry.config.fingerprint import config_fingerprint

    engine, values_file = await _values_engine(tmp_path, _APPROVED_VALUES, _opaque_values_provider)
    cfg = values_file.parent.parent
    try:
        await engine.reload_detail(dry_run=False)  # a live runner, on the approved values
        runner = engine.registry_runner
        assert runner is not None
        approved_values = {"host": "approved.example.invalid"}
        assert cast(Any, engine)._env_values == approved_values
        approved = config_fingerprint(cfg)
        service = await _service(engine)
        _approval_id, r = await _hold_then_release(
            engine,
            service,
            {},
            between=lambda: _edit_values_after_the_snapshot(
                monkeypatch, values_file, _UNREVIEWED_VALUES
            ),
        )
        assert r.status_code == 422, r.text
        assert engine.registry_runner is runner  # nothing swapped
        assert cast(Any, engine)._env_values == approved_values
        assert cast(Any, runner)._env_values == approved_values
        assert await _digest_mismatch_rows(engine) == [
            {
                "requested": None,
                "dry_run": False,
                "reason": "digest_mismatch",
                "approved_fingerprint": approved,
                "current_fingerprint": config_fingerprint(cfg),
            }
        ]
    finally:
        await engine.stop()


async def test_a_provider_with_a_from_snapshot_method_of_its_own_is_not_handed_the_snapshot(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A provider opts in to the snapshot by subclassing ``SnapshotEnvValuesProvider``. One that
    merely has a method of that name, such as an alternate constructor, is called plainly, so the
    release still checks the digest again after it reads."""
    calls: list[str] = []

    class _Provider:
        def __call__(self) -> dict[str, Any]:
            calls.append("plain")
            return {}

        def from_snapshot(self, _snapshot: object) -> dict[str, Any]:
            calls.append("from_snapshot")
            return {}

    monkeypatch.setattr(engine, "_env_values_provider", _Provider())
    service = await _service(engine)
    _approval_id, r = await _hold_then_release(engine, service, {})
    assert r.status_code == 200, r.text
    assert calls == ["plain"]


async def test_a_directory_moved_away_after_the_resolve_is_refused_as_missing(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing directory digested as an empty bundle, so a move after the resolve was audited as
    an edit, ``digest_mismatch``. It is a missing directory, and docs/SECURITY.md says so."""
    cfg = tmp_path / "cfg"
    real = engine._existing_reload_target

    async def _then_moved(config_dir: str | Path | None) -> Path:
        path = await real(config_dir)
        cfg.rename(tmp_path / "moved")
        return path

    service = await _service(engine)
    _approval_id, r = await _hold_then_release(
        engine,
        service,
        {},
        between=lambda: monkeypatch.setattr(engine, "_existing_reload_target", _then_moved),
    )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "config directory not found"
    assert await _failed_reload_rows(engine) == [
        {"requested": None, "dry_run": False, "reason": "not_found"}
    ]


async def test_a_release_whose_directory_cannot_be_resolved_is_refused_and_recorded(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An OSError other than FileNotFoundError escaped the refusals the executor catches, so the
    approve answered 500 with no config_reload_failed row (the round-2 review's F6)."""
    service = await _service(engine)
    with caplog.at_level(logging.WARNING):
        approval_id, r = await _hold_then_release(
            engine,
            service,
            {},
            between=lambda: monkeypatch.setattr(engine, "_resolve_reload_target", _unresolvable),
        )
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == (
        "the engine could not read the config directory; see the engine log"
    )
    assert await _failed_reload_rows(engine) == [
        {"requested": None, "dry_run": False, "reason": "unreadable"}
    ]
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"
    assert any(
        "config reload target could not be resolved" in rec.getMessage() for rec in caplog.records
    )


@pytest.mark.parametrize("approvals", [GATED, NOT_GATED], ids=["held", "inline"])
async def test_a_request_whose_directory_cannot_be_resolved_is_refused_and_files_no_hold(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, approvals: ApprovalsSettings
) -> None:
    """Held, it used to file a hold with no digest that its release could only refuse. Inline, it
    answered 500 with no row. Both are now the audited refusal."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, approvals, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        monkeypatch.setattr(engine, "_resolve_reload_target", _unresolvable)
        r = await c.post("/config/reload", json={}, headers=op)
        assert r.status_code == 422, r.text
        monkeypatch.undo()
        # The control: the same request with a target that resolves.
        again = await c.post("/config/reload", json={}, headers=op)
        assert again.status_code == (202 if approvals is GATED else 200), again.text
    pending = await engine.store.list_pending_approvals(now=0.0, limit=10)
    assert len(pending) == (1 if approvals is GATED else 0)
    assert [d["reason"] for d in await _failed_reload_rows(engine)] == ["unreadable"]


async def test_a_refused_hold_is_recorded_inside_an_outliving_operation(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The route's comment says every refusal past the hold is inside an outliving operation, so a
    request deadline cannot cut its row short. The refusal of a hold ran outside one (F4)."""
    from messagefoundry.api.outlive import OutlivingOperations

    ended: list[tuple[str, int]] = []
    real_run = OutlivingOperations.run

    async def _spy(self: OutlivingOperations, coro: Any, label: str) -> Any:
        async def _watched() -> Any:
            try:
                return await coro
            finally:
                rows = await engine.store.list_audit(action="config_reload_failed")
                ended.append((label, len(rows)))

        return await real_run(self, _watched(), label)

    monkeypatch.setattr(OutlivingOperations, "run", _spy)
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, GATED) as c:
        r = await c.post(
            "/config/reload",
            json={"config_dir": str(tmp_path / "cfg" / "missing")},
            headers=await _token(c, "op"),
        )
    assert r.status_code == 404, r.text
    assert ended == [("refused config reload", 1)]  # the row is written inside the operation


async def test_a_reload_cancelled_after_its_swap_committed_keeps_the_new_env_values(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 reads the values back from the runner whatever the swap's outcome. A cancellation
    after the swap committed left the engine on the old values while the runner ran the new ones."""
    first, second = {"HOST": "first.example.invalid"}, {"HOST": "second.example.invalid"}
    values = dict(first)
    monkeypatch.setattr(engine, "_env_values_provider", lambda: dict(values))
    await engine.reload_detail(dry_run=False)
    runner = engine.registry_runner
    assert runner is not None

    async def _cancelled() -> None:
        raise asyncio.CancelledError

    # The first await after the swap commits (RegistryRunner.reload, step 3a).
    monkeypatch.setattr(runner, "_reconcile_schedulers", _cancelled)
    values.update(second)
    with pytest.raises(asyncio.CancelledError):
        await engine.reload_detail(dry_run=False)
    eng_any, runner_any = cast(Any, engine), cast(Any, runner)
    assert engine.registry_runner is runner
    assert eng_any._env_values == runner_any._env_values == second


async def test_a_first_load_whose_runner_cannot_be_built_restores_the_env_values(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no runner yet, the values go live before the runner is built. Round 2 moved the build
    inside the block that puts them back, so a build that raises leaves the old values."""
    assert engine.registry_runner is None
    eng_any = cast(Any, engine)
    before = dict(eng_any._env_values)
    new = {"HOST": "new.example.invalid"}
    monkeypatch.setattr(engine, "_env_values_provider", lambda: dict(new))
    real_add = engine.add_registry

    def _refused(_registry: Any) -> Any:
        raise RuntimeError("the runner could not be built")

    monkeypatch.setattr(engine, "add_registry", _refused)
    with pytest.raises(RuntimeError):
        await engine.reload_detail(dry_run=False)
    assert engine.registry_runner is None
    assert eng_any._env_values == before
    # The control: with the build working, the same reload applies the new values.
    monkeypatch.setattr(engine, "add_registry", real_add)
    await engine.reload_detail(dry_run=False)
    assert eng_any._env_values == new


# --- vault BACKLOG #2596, PR 2239 review: a name no directory can have is missing -------------


@pytest.mark.parametrize("name", INVALID_DIR_NAMES)
@pytest.mark.parametrize("approvals", [GATED, NOT_GATED], ids=["held", "inline"])
async def test_a_name_no_directory_can_have_is_refused_as_missing(
    engine: Engine, tmp_path: Path, approvals: ApprovalsSettings, name: str
) -> None:
    """``is_dir`` answered False for such a name, so the reload answered 404 ``not_found``. Listing
    the target instead raised the OS error, and the reload answered 422 ``unreadable``. No
    directory can have the name, so it is missing again, held or inline, and no hold is filed."""
    config_dir = str(tmp_path / "cfg" / name)
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, approvals, raise_app_exceptions=False) as c:
        op = await _token(c, "op")
        r = await c.post("/config/reload", json={"config_dir": config_dir}, headers=op)
        assert r.status_code == 404, r.text
        assert r.json()["detail"] == "config directory not found"
    assert await engine.store.list_pending_approvals(now=0.0, limit=10) == []
    assert await _failed_reload_rows(engine) == [
        {"requested": config_dir, "dry_run": False, "reason": "not_found"}
    ]


@pytest.mark.parametrize("name", INVALID_DIR_NAMES)
async def test_the_gated_engine_path_refuses_a_name_no_directory_can_have_as_missing(
    engine: Engine, tmp_path: Path, name: str
) -> None:
    """:meth:`Engine.reload_target_approval` and an approval-bound reload both raise
    ``ConfigDirMissing``, not ``ConfigDirUnreadable``. Both refuse at the target check, before any
    digest is taken. The strict digest's own rule for such a name is pinned in
    tests/test_config_fingerprint.py."""
    from messagefoundry.config.fingerprint import config_fingerprint
    from messagefoundry.pipeline import ApprovedConfig

    config_dir = tmp_path / "cfg" / name
    with pytest.raises(ConfigDirMissing):
        await engine.reload_target_approval(config_dir)
    approval = ApprovedConfig(config_fingerprint(tmp_path / "cfg"))
    with pytest.raises(ConfigDirMissing):
        await engine.reload_detail(config_dir, approval=approval)


# --- BACKLOG #3157 item 3: only a missing directory is not_found ---------------------------------


def test_load_config_names_a_missing_directory_as_missing(tmp_path: Path) -> None:
    """A directory moved away after the reload's own check is still answered as missing."""
    from messagefoundry.config.wiring import load_config

    with pytest.raises(ConfigDirMissing):
        load_config(tmp_path / "moved-away")


def test_a_missing_directory_is_a_refusal_and_a_runner_file_not_found_is_not() -> None:
    """The tuple tells them apart now: ConfigDirMissing is the not_found refusal, and a plain
    FileNotFoundError falls to the catch sites' reload_fault branch with every other fault."""
    from messagefoundry.api.app import _RELOAD_REFUSALS

    assert isinstance(ConfigDirMissing("gone"), _RELOAD_REFUSALS)
    assert not isinstance(FileNotFoundError("a file the runner opened"), _RELOAD_REFUSALS)


_FAULT_DETAIL = "the reload failed inside the engine; see the engine log"


async def _raise_file_not_found(*_a: Any, **_k: Any) -> None:
    raise FileNotFoundError("a file the runner opened")


def _runner_raising(make: Callable[[], BaseException]) -> Any:
    """A runner method that raises a FRESH error on each call, so no traceback is carried from
    one test, or one call, into the next."""

    async def _raise(*_a: Any, **_k: Any) -> None:
        raise make()

    return _raise


#: Errors a runner start or swap can raise that no refusal maps: each must still be audited
#: (BACKLOG #3157). SourceStartupError stands for any other Exception type here; a real first-load
#: start isolates that one per inbound rather than raising it.
_RUNNER_FAULTS = pytest.mark.parametrize(
    "fault",
    [
        lambda: FileNotFoundError("a file the runner opened"),
        lambda: PermissionError("a certificate the runner could not open"),
        lambda: SourceStartupError("an inbound's directory is not there"),
    ],
    ids=["FileNotFoundError", "PermissionError", "SourceStartupError"],
)


@_RUNNER_FAULTS
async def test_a_runner_start_fault_is_a_fault_row_on_release(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    fault: Callable[[], Exception],
) -> None:
    """A fault raised starting or swapping the runner escaped the release as a raw 500 with no
    outcome row (a FileNotFoundError was once mapped to not_found). The released reload now writes
    config_reload_failed with reason reload_fault, never not_found, and answers the release's
    refusal."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    def _break_the_runner() -> None:
        monkeypatch.setattr(RegistryRunner, "start", _runner_raising(fault))
        monkeypatch.setattr(RegistryRunner, "reload", _runner_raising(fault))

    service = await _service(engine)
    approval_id, r = await _hold_then_release(engine, service, {}, between=_break_the_runner)
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == _FAULT_DETAIL
    rows = await _failed_reload_rows(engine)
    assert [(d["reason"], d["error"]) for d in rows] == [("reload_fault", type(fault()).__name__)]
    assert rows[0]["dry_run"] is False
    row = await engine.store.get_pending_approval(approval_id)
    assert row is not None and str(row["status"]) == "failed"


@_RUNNER_FAULTS
async def test_an_inline_runner_fault_answers_the_generic_error_and_a_fault_row(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    fault: Callable[[], Exception],
) -> None:
    """The inline route with the fault raised where it really is, in the runner's start or swap,
    rather than by a stubbed reload: 500 with the generic detail, and one reload_fault row after
    the attempt row (BACKLOG #3157)."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    monkeypatch.setattr(RegistryRunner, "start", _runner_raising(fault))
    monkeypatch.setattr(RegistryRunner, "reload", _runner_raising(fault))
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        r = await c.post("/config/reload", json={}, headers=await _token(c, "op"))
    assert r.status_code == 500, r.text
    assert r.json() == {"detail": _FAULT_DETAIL}
    rows = await _failed_reload_rows(engine)
    assert [(d["reason"], d["dry_run"], d["error"]) for d in rows] == [
        ("reload_fault", False, type(fault()).__name__)
    ]


async def test_a_swap_fault_on_a_running_graph_is_a_fault_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The swap path, not a first load: a graph is running, and the second reload's swap raises.
    Its answer and row are the same as a start fault's (BACKLOG #3157)."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        assert engine.registry_runner is not None  # so the next reload swaps, not starts
        monkeypatch.setattr(
            RegistryRunner, "reload", _runner_raising(lambda: PermissionError("a cert"))
        )
        r = await c.post("/config/reload", json={}, headers=headers)
    assert r.status_code == 500, r.text
    assert r.json() == {"detail": _FAULT_DETAIL}
    rows = await _failed_reload_rows(engine)
    assert [(d["reason"], d["error"]) for d in rows] == [("reload_fault", "PermissionError")]


async def test_a_cancelled_reload_is_not_audited_as_a_fault(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The catch-all is ``Exception``, never ``BaseException``: a cancellation of the reload still
    propagates, writes its own config_reload_interrupted row, and is never a reload_fault."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    monkeypatch.setattr(RegistryRunner, "start", _runner_raising(asyncio.CancelledError))
    monkeypatch.setattr(RegistryRunner, "reload", _runner_raising(asyncio.CancelledError))
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        with contextlib.suppress(asyncio.CancelledError):
            r = await asyncio.wait_for(c.post("/config/reload", json={}, headers=headers), 10.0)
            assert r.status_code != 200, r.text
    assert await _failed_reload_rows(engine) == []
    interrupted = await engine.store.list_audit(action="config_reload_interrupted")
    assert len(interrupted) == 1


@pytest.mark.parametrize("dry_run", [False, True])
async def test_an_inline_reload_file_not_found_answers_the_generic_error_and_a_fault_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, dry_run: bool
) -> None:
    """The inline route, a dry run included, answers the reload's generic error shape rather than
    a raw 500, and writes the fault row (BACKLOG #3157)."""
    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    monkeypatch.setattr(engine, "reload_detail", _raise_file_not_found)
    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        r = await c.post("/config/reload", json={"dry_run": dry_run}, headers=await _token(c, "op"))
    assert r.status_code == 500, r.text
    assert r.json() == {"detail": _FAULT_DETAIL}
    rows = await _failed_reload_rows(engine)
    assert [(d["reason"], d["dry_run"]) for d in rows] == [("reload_fault", dry_run)]


# --- BACKLOG #3157 item 4: a shutdown drain does not cut a reload's own row short -----------------


class _SlowAudit:
    """An audit log that takes a moment to write, so a cancel can land inside the write."""

    def __init__(self, *, fails: bool = False) -> None:
        self.entered = asyncio.Event()
        self.rows: list[str] = []
        self._fails = fails

    async def record_audit(self, action: str, **_kw: Any) -> None:
        self.entered.set()
        await asyncio.sleep(0.05)
        if self._fails:
            raise sqlite3.OperationalError("PROBE: the audit log refused the row")
        self.rows.append(action)


def _slow_writer(writer: str, store: _SlowAudit) -> tuple[Any, str]:
    """The writer under test over a fake engine, and the action it writes."""
    fake = cast(Engine, SimpleNamespace(store=store, coordinator=SimpleNamespace(node_id=None)))
    if writer == "refusal":
        refused = _audit_refused_reload(
            fake, ConfigDirMissing("gone"), actor="alice", requested="/cfg", dry_run=False
        )
        return refused, "config_reload_failed"
    if writer == "convergence":
        # A fault outside _RELOAD_REFUSALS, which the convergence path writes its own row for.
        from messagefoundry.api.app import _audit_failed_convergence

        return _audit_failed_convergence(fake, RuntimeError("PROBE"), 1, set()), (
            "config_reload_failed"
        )
    return _record_reload_audit(fake, actor="alice", loaded=None), "config_reload"


async def _drain_mid_write(op: Any, store: _SlowAudit) -> None:
    """Run ``op`` as an outliving operation, and let a shutdown drain cancel it mid write."""
    from messagefoundry.api.outlive import OperationInterrupted, OutlivingOperations

    outliving = OutlivingOperations()
    caller = asyncio.create_task(outliving.run(op, "config reload"))
    await asyncio.wait_for(store.entered.wait(), 5.0)
    assert await outliving.drain(timeout=0.0, grace=5.0) == ["config reload"]
    # The caller was never cancelled, so the drain's cancel reaches it as OperationInterrupted
    # (BACKLOG #5903), not as a CancelledError of its own.
    with pytest.raises(OperationInterrupted):
        await caller
    await asyncio.sleep(0.1)  # time for a write the cancel cut off to have landed, had it not been


@pytest.mark.parametrize("writer", ["refusal", "reload", "convergence"])
@pytest.mark.parametrize("shielded", [True, False])
async def test_a_shutdown_drain_does_not_cut_a_reload_row_short(
    writer: str, shielded: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The unshielded run is the control: the same cancel then loses the row."""
    from messagefoundry.api import app as app_module

    if not shielded:

        async def _plain(write: Any, _lost: Any) -> None:
            await write

        monkeypatch.setattr(app_module, "_write_through_cancel", _plain)
    store = _SlowAudit()
    op, action = _slow_writer(writer, store)
    await _drain_mid_write(op, store)
    assert store.rows == ([action] if shielded else [])


async def test_a_write_the_store_cancels_itself_is_a_failed_row_not_a_cancel() -> None:
    """Nobody cancelled the reload, so its row helper reports a lost row, as it promises, rather
    than letting a CancelledError escape into a caller nobody cancelled."""
    from messagefoundry.api.app import _RELOAD_AUDIT_STEP

    async def _cancelled_by_the_store(*_a: Any, **_k: Any) -> None:
        raise asyncio.CancelledError

    fake = cast(
        Engine,
        SimpleNamespace(
            store=SimpleNamespace(record_audit=_cancelled_by_the_store),
            coordinator=SimpleNamespace(node_id=None),
        ),
    )
    steps = await _record_reload_audit(fake, actor="alice", loaded=None)
    assert steps == [_RELOAD_AUDIT_STEP]


@pytest.mark.parametrize("writer", ["refusal", "reload"])
async def test_a_reload_row_that_fails_after_a_drain_cancel_is_logged(
    writer: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The cancel reaches the caller's fail-soft handler instead of the write's fault, so the loss
    is logged where the write ends, with the row."""
    store = _SlowAudit(fails=True)
    op, action = _slow_writer(writer, store)
    with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
        await _drain_mid_write(op, store)
    [lost] = [r for r in caplog.records if "after its operation was cancelled" in r.getMessage()]
    assert f"Lost row: action={action} actor=alice" in lost.getMessage()
    assert lost.exc_info is not None and isinstance(lost.exc_info[1], sqlite3.OperationalError)


class _HeldAudit(_SlowAudit):
    """An audit log whose write holds until ``release`` is set. It then fails, as one would on the
    store engine.stop() closes, or, with ``lands``, records the row."""

    def __init__(self, *, lands: bool = False) -> None:
        super().__init__()
        self.release = asyncio.Event()
        self._lands = lands

    async def record_audit(self, action: str, **_kw: Any) -> None:
        self.entered.set()
        await self.release.wait()
        if not self._lands:
            raise sqlite3.ProgrammingError("PROBE: the store is closed")
        self.rows.append(action)


async def _settle_unlanded() -> None:
    """Let the row writes a test left running end, so none outlives the test."""
    from messagefoundry.api.app import _UNLANDED_ROW_WRITES

    if _UNLANDED_ROW_WRITES:
        await asyncio.wait(set(_UNLANDED_ROW_WRITES), timeout=1.0)


@pytest.mark.parametrize("writer", ["refusal", "reload"])
async def test_a_row_wait_ends_inside_the_grace_the_drain_has_left(
    writer: str, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3157 against #3191: the drain's grace is a share of the shutdown budget, and can be
    shorter than the row wait. The wait is cut to what the grace has left, so the reload's task
    ends while the drain still waits for it, and the row it could not land is logged at ERROR
    rather than holding the shutdown."""
    from messagefoundry.api.outlive import OperationInterrupted, OutlivingOperations

    store = _HeldAudit()
    op, action = _slow_writer(writer, store)
    outliving = OutlivingOperations()
    caller = asyncio.create_task(outliving.run(op, "config reload"))
    try:
        await asyncio.wait_for(store.entered.wait(), 5.0)
        with caplog.at_level(logging.ERROR):
            assert await outliving.drain(timeout=0.0, grace=0.3) == ["config reload"]
            # The pin: the drain saw the reload end inside its grace, with nothing left rolling back.
            assert outliving.inflight == []
            assert not [r for r in caplog.records if "finished rolling back" in r.getMessage()]
            with pytest.raises(OperationInterrupted):
                await caller
            store.release.set()  # the write left running now meets the closed store
            await _settle_unlanded()
    finally:
        store.release.set()
        await _settle_unlanded()
    [lost] = [r for r in caplog.records if "after its operation was cancelled" in r.getMessage()]
    assert f"Lost row: action={action} actor=alice" in lost.getMessage()


async def test_a_drained_row_wait_is_not_cut_to_the_undrained_cap() -> None:
    """Under a drain the grace bounds the wait, so a row slower than the undrained cap, but inside
    the grace, still lands."""
    from messagefoundry.api.app import _ROW_CANCEL_WAIT_SECONDS
    from messagefoundry.api.outlive import OperationInterrupted, OutlivingOperations

    store = _HeldAudit(lands=True)
    op, action = _slow_writer("reload", store)
    outliving = OutlivingOperations()
    caller = asyncio.create_task(outliving.run(op, "config reload"))
    loop = asyncio.get_running_loop()
    try:
        await asyncio.wait_for(store.entered.wait(), 5.0)
        loop.call_later(_ROW_CANCEL_WAIT_SECONDS + 0.3, store.release.set)
        await outliving.drain(timeout=0.0, grace=_ROW_CANCEL_WAIT_SECONDS + 0.8)
        with pytest.raises(OperationInterrupted):
            await caller
        # Landed before the reload ended, so before a real shutdown would go on to close the store.
        assert store.rows == [action]
    finally:
        store.release.set()
        await _settle_unlanded()


async def test_the_grace_reaches_only_the_operations_the_drain_cancelled() -> None:
    """The grace is keyed by the drained operation's own task. A task it spawned, and a later
    operation on the same holder cancelled by anything but a drain, read None, not a stale grace."""
    from messagefoundry.api.outlive import OutlivingOperations, cancel_grace_left

    seen: dict[str, float | None] = {}
    children: list[asyncio.Task[None]] = []

    async def _waits(name: str, *, spawn: bool = False) -> None:
        if spawn:
            children.append(asyncio.create_task(_waits("child")))
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            seen[name] = cancel_grace_left()
            raise

    outliving = OutlivingOperations()
    first = asyncio.create_task(outliving.run(_waits("first", spawn=True), "first"))
    await asyncio.sleep(0.01)
    assert await outliving.drain(timeout=0.0, grace=1.0) == ["first"]
    second = asyncio.create_task(outliving.run(_waits("second"), "second"))
    await asyncio.sleep(0.01)
    for task in (*children, *outliving._inflight):
        task.cancel()
    await asyncio.gather(first, second, *children, return_exceptions=True)
    await asyncio.sleep(0)
    left = seen["first"]
    assert left is not None and 0 < left <= 1.0
    assert seen["child"] is None and seen["second"] is None


async def test_a_row_wait_with_no_grace_left_does_not_wait() -> None:
    """The bound is read when the cancel lands. With none of the drain's grace left, the cancel
    goes on at once and the write is left running."""
    from messagefoundry.uploads import _wait_to_completion

    reads: list[float] = []

    def _left() -> float:
        reads.append(0.0)
        return 0.0

    write = asyncio.ensure_future(asyncio.sleep(10))
    waiter = asyncio.ensure_future(_wait_to_completion(write, cancel_bound=_left))
    try:
        await asyncio.sleep(0)
        assert reads == []  # not read before the cancel
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(waiter, 1.0)
        assert reads == [0.0] and not write.done()
    finally:
        write.cancel()
        await asyncio.gather(write, return_exceptions=True)


def test_the_undrained_row_wait_fits_inside_the_engine_stop_reserve() -> None:
    """engine.stop()'s budget does not reach this wait, so the cap alone bounds a cancelled
    convergence reload's row wait there, and it must leave most of the reserve to the rest of the
    stop (BACKLOG #3191)."""
    from messagefoundry.api import app as app_module

    assert app_module._ROW_CANCEL_WAIT_SECONDS <= app_module._ENGINE_STOP_RESERVE_SECONDS / 3


@pytest.mark.parametrize("cause", ["executor-fault", "invalid-config"])
async def test_an_executor_fault_in_a_reload_build_is_never_an_invalid_config(
    engine: Engine, tmp_path: Path, cause: str
) -> None:
    """A reload whose connector builds the executor fails, by a broken pool, builds them on the
    fallback thread instead, since the pool never began them, and succeeds with no failed
    row: nothing is wrong with the config. The build that meets it first is the reload's build
    check, which goes through _build_off_loop too (Lander hold 6733221092, item 2). Red (Lander hold 6703767989):
    _build_off_loop raised a plain WiringError, which the route answered 422 invalid
    configuration with reason invalid_config; then (Lander hold 6730392844, item 3) an executor
    fault of its own type, which failed the reload where main, building on the loop, succeeded.
    The control is a config that really is wrong, which still answers 422 invalid_config."""
    from concurrent.futures.thread import BrokenThreadPool

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor

    def faulty(executor: Any, fn: Any, *args: Any) -> asyncio.Future[Any]:
        if "_build_off_loop" not in getattr(fn, "__qualname__", ""):
            return real(executor, fn, *args)
        queued: asyncio.Future[Any] = loop.create_future()
        queued.set_exception(BrokenThreadPool("a thread initializer failed"))
        return queued

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        cfg = tmp_path / "cfg"
        if cause == "invalid-config":
            text = (cfg / "cfg.py").read_text(encoding="utf-8")
            (cfg / "cfg.py").write_text(text.replace("router='r'", "router='nope'"), "utf-8")
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", faulty)
            r = await c.post("/config/reload", json={}, headers=headers)
    rows = await _failed_reload_rows(engine)
    if cause == "executor-fault":
        assert r.status_code == 200, r.text
        assert rows == []
    else:
        assert r.status_code == 422, r.text
        assert [d["reason"] for d in rows] == ["invalid_config"]


async def test_a_convergence_reload_records_an_executor_fault_as_a_reload_error(
    engine: Engine,
) -> None:
    """A convergence reload records an executor fault, as a hop with no on-loop fallback raises
    it, with reason reload_error and the fault's own type, not as a refused reload."""
    from concurrent.futures.thread import BrokenThreadPool

    from messagefoundry.api.app import _audit_failed_convergence

    await _audit_failed_convergence(
        engine, BrokenThreadPool("a thread initializer failed"), 7, set()
    )
    rows = await _failed_reload_rows(engine)
    assert [(d["reason"], d["error"], d["config_version"]) for d in rows] == [
        ("reload_error", "BrokenThreadPool", 7)
    ]


async def test_a_reload_executor_fault_leaves_the_previous_inbounds_running(
    engine: Engine,
) -> None:
    """The pool fails every connector build for the whole reload, the build check included.
    Every connector build the pool never began runs on a thread of its own, so the reload goes
    through and intake is up. Red (Lander hold 6704342060,
    item 1): the rollback built through the same pool, so IB_T_ADT failed to start and intake was
    left down; then (Lander hold 6730392844, item 3) the reload failed where main, building on the
    loop, succeeded."""
    from concurrent.futures.thread import BrokenThreadPool

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor

    def faulty(executor: Any, fn: Any, *args: Any) -> asyncio.Future[Any]:
        if "_build_off_loop" not in getattr(fn, "__qualname__", ""):
            return real(executor, fn, *args)
        queued: asyncio.Future[Any] = loop.create_future()
        queued.set_exception(BrokenThreadPool("a thread initializer failed"))
        return queued

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        rr = engine.registry_runner
        assert rr is not None and rr.inbound_running("IB_T_ADT")
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", faulty)
            r = await c.post("/config/reload", json={}, headers=headers)
            assert r.status_code == 200, r.text
            assert rr.inbound_running("IB_T_ADT")
            assert rr.inbound_failed("IB_T_ADT") is None


@pytest.mark.parametrize(
    "refusal",
    [
        "cannot schedule new futures after shutdown",
        "cannot schedule new futures after interpreter shutdown",
        "Executor shutdown has been called",
        "can't start new thread",
        "can't create new thread at interpreter shutdown",
    ],
)
async def test_a_bare_executor_refusal_in_a_reload_leaves_the_previous_inbounds_running(
    engine: Engine, refusal: str
) -> None:
    """A hop other than the connector build meets the executor's refusal at submit, a bare
    RuntimeError, and the pool stays refusing for the rollback. The rollback still restarts the
    previous inbounds, building what the pool refuses on a thread of its own. Red (Lander hold
    6704973771, item 1): only an executor fault from a connector build or a broken pool switched the
    rollback, so its builds met the refusing pool and IB_T_ADT was left down."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor
    refusing = False

    def faulty(executor: Any, fn: Any, *args: Any) -> asyncio.Future[Any]:
        if refusing and "_build_off_loop" in getattr(fn, "__qualname__", ""):
            raise RuntimeError(refusal)
        return real(executor, fn, *args)

    async def refused_hop(self: RegistryRunner, *_args: Any) -> Any:
        nonlocal refusing
        refusing = True
        raise RuntimeError(refusal)

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        rr = engine.registry_runner
        assert rr is not None and rr.inbound_running("IB_T_ADT")
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", faulty)
            patch.setattr(RegistryRunner, "_reconcile_outbounds", refused_hop)
            r = await c.post("/config/reload", json={}, headers=headers)
            assert r.status_code == 500, r.text
            assert rr.inbound_running("IB_T_ADT")
            assert rr.inbound_failed("IB_T_ADT") is None


async def test_a_reload_that_fails_for_another_reason_then_meets_a_refusing_pool_keeps_intake(
    engine: Engine,
) -> None:
    """A reload fails for a reason that is no executor fault, a bind conflict, and from then on the
    pool refuses a new thread, so the rollback's restarts meet the refusal. Each build the pool
    never began runs on a thread of its own, so the previous inbounds are running after the
    rollback. Red (Lander hold 6730392844, item 3): the rollback switched to on-loop builds only
    after an executor fault, so its builds met the refusing pool and IB_T_ADT was left down."""
    from messagefoundry.config.wiring import PortConflictError
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor
    refusing = False

    def faulty(executor: Any, fn: Any, *args: Any) -> asyncio.Future[Any]:
        if refusing and "_build_off_loop" in getattr(fn, "__qualname__", ""):
            raise RuntimeError("can't start new thread")
        return real(executor, fn, *args)

    async def bind_conflict(self: RegistryRunner, *_args: Any) -> Any:
        nonlocal refusing
        refusing = True
        raise PortConflictError("IB_T_ADT: port 2575 is already bound on 127.0.0.1")

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        rr = engine.registry_runner
        assert rr is not None and rr.inbound_running("IB_T_ADT")
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", faulty)
            patch.setattr(RegistryRunner, "_reconcile_outbounds", bind_conflict)
            r = await c.post("/config/reload", json={}, headers=headers)
            assert r.status_code != 200, r.text
            assert refusing
            assert rr.inbound_running("IB_T_ADT")
            assert rr.inbound_failed("IB_T_ADT") is None


@pytest.mark.parametrize("bad_config", [False, True])
@pytest.mark.parametrize("dry_run", [False, True])
async def test_a_reload_whose_build_check_submit_is_refused_checks_off_the_loop(
    engine: Engine, caplog: pytest.LogCaptureFixture, dry_run: bool, bad_config: bool
) -> None:
    """The pool refuses the reload's build check at submit, as a pool that cannot start a new
    thread does. The check never began, so it runs on a thread of its own, with a WARNING, and the
    reload, applied or a dry run, succeeds with no failed row, as on main, which ran the check on
    the loop. Only the check's own submit is refused, so every other hop of the reload meets the
    real pool. The control is a connector the check refuses, which the check run that way
    still refuses, 422 invalid_config. Red (Lander hold 6733221092, item 2): build_check_off_loop
    ran the check through asyncio.to_thread with no such fallback, so the reload failed
    reload_fault with a 500."""
    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    service = await _service(engine)
    await _add(service, "op", Role.ADMINISTRATOR)
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor
    real_check = RegistryRunner.build_check_off_loop
    checking: set[asyncio.Task[Any] | None] = set()
    refused: list[object] = []

    async def check(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        # A submit made from this task while it awaits the check is the check's own.
        task = asyncio.current_task()
        checking.add(task)
        try:
            await real_check(self, *args, **kwargs)
        finally:
            checking.discard(task)

    def refuse_connector(*_args: Any, **_kwargs: Any) -> None:
        raise WiringError("OB_X: connector build failed: a refused setting")

    def refusing(executor: Any, fn: Any, *args: Any) -> asyncio.Future[Any]:
        if asyncio.current_task() in checking:
            refused.append(fn)
            raise RuntimeError("can't start new thread")
        return real(executor, fn, *args)

    async with _client(engine, service, NOT_GATED, raise_app_exceptions=False) as c:
        headers = await _token(c, "op")
        first = await c.post("/config/reload", json={}, headers=headers)
        assert first.status_code == 200, first.text
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", refusing)
            patch.setattr(RegistryRunner, "build_check_off_loop", check)
            if bad_config:
                patch.setattr(wiring_runner, "build_check_registry", refuse_connector)
            with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
                r = await c.post("/config/reload", json={"dry_run": dry_run}, headers=headers)
    assert refused, "the control: the check's submit was refused"
    rows = await _failed_reload_rows(engine)
    if bad_config:
        assert r.status_code == 422, r.text
        assert [d["reason"] for d in rows] == ["invalid_config"]
    else:
        assert r.status_code == 200, r.text
        assert rows == []
    assert any(
        "never began a connector build check, so it runs on its own thread" in rec.getMessage()
        and "can't start new thread" in rec.getMessage()
        for rec in caplog.records
    ), [rec.getMessage() for rec in caplog.records]
