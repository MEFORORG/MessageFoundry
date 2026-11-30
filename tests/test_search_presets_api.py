# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Saved / layered Log-Search preset API (BACKLOG #151, ADR 0136).

CRUD + the bounded AND-compose layered query over search_messages. SQLite here; server parity on CI."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.exception_handlers import http_exception_handler
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import Response

from messagefoundry.auth import Role
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store import MessageStore
from messagefoundry.store.cell_tag import PRESET_TAG_FAILED_ACTION
from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherError,
    CipherUnavailableError,
    UnauthenticatedCipherError,
    generate_key,
    make_cipher,
)
from tests._admin_account import create_local_user_chosen

PW = "Correct-Horse-Battery-Staple-9"
ADT = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN999^^^H^MR||DOE^JANE\r"
#: A key id of the in-process shape (16 hex characters), naming no real key (BACKLOG #5523).
_SYNTH_KEY_ID = "f" * 16


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = await Engine.create(
        tmp_path / "p.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    try:
        yield e
    finally:
        await e.stop()


async def _user(engine: Engine, role: Role, name: str) -> AuthService:
    service = AuthService(
        engine.store, AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
    )
    await service.initialize()
    uid = await create_local_user_chosen(
        service,
        username=name,
        password=PW,
        display_name=None,
        email=None,
        roles=[role.value],
        actor="t",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
    user = await service.store.get_user(uid)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid, password_hash=user.password_hash, must_change_password=False, password_generated=False
    )
    return service


async def _login(c: httpx.AsyncClient, name: str) -> dict[str, str]:
    r = await c.post("/auth/login", json={"username": name, "password": PW, "provider": "local"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


async def test_preset_crud_and_owner_scoping(engine: Engine) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    await create_local_user_chosen(
        service,
        username="op2",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="t",
    )
    u2 = await service.store.get_user_by_username("op2")
    assert u2 is not None and u2.password_hash is not None
    await service.store.set_password(
        u2.id, password_hash=u2.password_hash, must_change_password=False, password_generated=False
    )

    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        cr = await c.post(
            "/search/presets",
            json={"name": "acme", "criteria": {"content": "MRN999", "message_type": "ADT^A01"}},
            headers=h,
        )
        assert cr.status_code == 200, cr.text
        assert cr.json()["status"] == "created"
        pid = cr.json()["id"]

        lst = await c.get("/search/presets", headers=h)
        assert lst.status_code == 200 and [p["name"] for p in lst.json()["presets"]] == ["acme"]
        # list carries NO criteria (metadata only)
        assert "criteria" not in lst.json()["presets"][0] and "MRN999" not in lst.text

        # save-by-name replaces
        rep = await c.post(
            "/search/presets",
            json={"name": "acme", "criteria": {"content": "OTHER"}},
            headers=h,
        )
        assert (
            rep.status_code == 200
            and rep.json()["status"] == "replaced"
            and rep.json()["id"] == pid
        )

        # another user cannot see or delete op's preset
        h2 = await _login(c, "op2")
        assert (await c.get("/search/presets", headers=h2)).json()["presets"] == []
        assert (await c.delete(f"/search/presets/{pid}", headers=h2)).status_code == 404

        # op deletes their own
        assert (await c.delete(f"/search/presets/{pid}", headers=h)).status_code == 200
        assert (await c.get("/search/presets", headers=h)).json()["presets"] == []

    # CONTAINMENT ONLY: whatever preset.* rows exist carry the needle SHAPE, never the value.
    # BACKLOG #1643: this comment used to read "create + delete were audited", which this assertion
    # is not evidence for -- it passes with both audit writes deleted, because an empty join
    # contains neither needle. The presence claim lives in
    # test_preset_routes_write_an_audit_row_naming_the_acting_user below, which is the test that
    # reddens when a preset.* record_audit call is removed.
    audits = await engine.store.list_audit()
    detail = " ".join(
        str(a["detail"] or "") for a in audits if str(a["action"]).startswith("preset.")
    )
    assert detail, "nothing decoded -- the containment checks below would be vacuous"
    assert "MRN999" not in detail and "OTHER" not in detail


async def test_preset_routes_write_an_audit_row_naming_the_acting_user(engine: Engine) -> None:
    """BACKLOG #1643: list / create / delete each leave an audit row naming the ACTING user.

    RED when any one of the three ``record_audit`` calls in ``api/app.py`` is deleted, or when one
    stops passing ``actor=identity.username``. That was previously unobservable: no file under
    ``tests/`` or ``packaging/messagefoundry-webconsole/tests/`` named ``preset.create``,
    ``preset.delete`` or ``preset.list`` at all, so deleting the ``preset.create`` write left the
    whole preset suite green.

    The actor is asserted per action rather than over the joined set, so a route that audits under
    the wrong identity -- a fixed string, or another request's user -- fails here too.
    """
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "auditee")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "auditee")
        created = await c.post(
            "/search/presets",
            json={"name": "audited", "criteria": {"content": "MRN999"}},
            headers=h,
        )
        assert created.status_code == 200, created.text
        pid = created.json()["id"]
        assert (await c.get("/search/presets", headers=h)).status_code == 200
        assert (await c.delete(f"/search/presets/{pid}", headers=h)).status_code == 200

    for action in ("preset.create", "preset.list", "preset.delete"):
        rows = await engine.store.list_audit(action=action)
        assert rows, f"{action} left no audit row"
        assert [r["actor"] for r in rows] == ["auditee"], (
            f"{action} must be audited under the acting user"
        )


async def test_layered_compose_and_conflicts(engine: Engine) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    # A message that matches the "MRN999" needle, on channel ch1.
    await engine.store.enqueue_message(
        channel_id="ch1",
        raw=ADT,
        deliveries=[("o", ADT)],
        control_id="MSG1",
        message_type="ADT^A01",
    )
    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")

        async def mk(name: str, criteria: dict[str, object]) -> str:
            r = await c.post(
                "/search/presets", json={"name": name, "criteria": criteria}, headers=h
            )
            assert r.status_code == 200, r.text
            return r.json()["id"]

        a = await mk(
            "needle", {"content": "MRN999", "message_type": "ADT^A01"}
        )  # needle + metadata
        b = await mk("meta_only", {"message_type": "ADT^A01"})  # metadata only, no needle
        cc = await mk("second_needle", {"content": "MRN999"})  # a 2nd content predicate
        e1 = await mk("chan1", {"channel_id": "ch1"})
        e2 = await mk("chan2", {"channel_id": "ch2"})

        # layer needle + metadata-only → composes and matches the seeded message
        r = await c.get("/search/layered", params={"presets": f"{a},{b}"}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["matched"] == 1

        # two content predicates → 400
        assert (
            await c.get("/search/layered", params={"presets": f"{a},{cc}"}, headers=h)
        ).status_code == 400
        # zero content predicates (only metadata) → 400
        assert (await c.get("/search/layered", params={"presets": b}, headers=h)).status_code == 400
        # conflicting metadata (channel_id ch1 vs ch2) around the needle → 400
        assert (
            await c.get("/search/layered", params={"presets": f"{a},{e1},{e2}"}, headers=h)
        ).status_code == 400
        # unknown preset id → 404
        assert (
            await c.get("/search/layered", params={"presets": "nope"}, headers=h)
        ).status_code == 404

    audits = await engine.store.list_audit()
    layered = [a for a in audits if a["action"] == "preset.layered_search"]
    assert layered and "MRN999" not in " ".join(str(a["detail"] or "") for a in layered)


@pytest.mark.parametrize(
    "stored",
    [
        '{"content": "MRN999',
        "[]",
        "5",
        "{}",
        '{"channel_id": null}',
        '{"content": "MRN999", "target": "both"}',
        '{"content": "MRN999", "limit": 50}',
    ],
    ids=["bad", "list", "int", "empty-object", "null-channel", "no-limit", "no-target"],
)
async def test_a_stored_criteria_cell_that_is_not_a_preset_object_is_drift(
    engine: Engine, stored: str, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523 items 1 and 23: every preset write dumps the whole criteria model, so a cell
    that is not a JSON object naming ``target`` and ``limit`` was written outside the store. On
    ``origin/main`` it was a route-level 400 with no integrity row or alert, and a planted ``{}``
    or ``{"channel_id": null}`` read as an empty filter, widening the search. Now the store refuses
    it as drift: a 423, the store's ``integrity.preset_tag_failed`` row naming the whole preset id
    (item 26), the route's refusal row, and, on this keyless store, whose cipher has no alert hook,
    the route's alert. Control: the preset recalls before the plant."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = r.json()["id"]
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 200, r.text  # control
        assert isinstance(engine.store, MessageStore)  # a SQLite engine: the raw write needs _db
        await engine.store._db.execute(
            "UPDATE search_presets SET criteria=? WHERE id=?", (stored, pid)
        )
        await engine.store._db.commit()
        caplog.set_level(logging.WARNING)
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == (
        f"preset {pid} has criteria that are not a preset object, written outside the store, and"
        " cannot be used"
    )
    assert "MRN999" not in r.text
    assert await _refusal_audits(engine) == [
        {"presets": 1, "refused": pid, "status": 423, "cause": "MalformedCriteriaError"}
    ]
    tagged = await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION)
    assert [json.loads(a["detail"]) for a in tagged] == [{"cell": "criteria", "row": pid}]
    # Drift goes under the store's own drift subject, apart from the key-refusal subject.
    assert _refusal_alerts(caplog, "search_presets-tag") == [
        f"the layered search refused preset {pid[:12]}: MalformedCriteriaError"
    ]
    assert _refusal_alerts(caplog) == []
    assert "MRN999" not in caplog.text


def _refusal_alerts(caplog: pytest.LogCaptureFixture, subject: str | None = None) -> list[str]:
    """The reasons of the ``integrity_drift`` alerts the route raised under ``subject``, by default
    its preset-refusal subject (BACKLOG #5523 items 2 and 14), read from the logging fallback sink
    an app with no ``[alerts]`` notifier uses."""
    from messagefoundry.pipeline.alerts import PRESET_REFUSAL_SUBJECT

    return [
        str(rec.args[2])
        for rec in caplog.records
        if rec.name == "messagefoundry.pipeline.alerts"
        and rec.msg.startswith("ALERT integrity_drift")
        and isinstance(rec.args, tuple)
        and rec.args[0] == (subject or PRESET_REFUSAL_SUBJECT)
    ]


def _keep_raised(app: FastAPI) -> list[StarletteHTTPException]:
    """Record each HTTPException ``app`` raises, so a refusal's own chain can be read (#1796)."""
    raised: list[StarletteHTTPException] = []

    async def _keep(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)
        raised.append(exc)
        return await http_exception_handler(request, exc)

    app.add_exception_handler(StarletteHTTPException, _keep)
    return raised


async def _refusal_audits(engine: Engine) -> list[dict[str, Any]]:
    """The details of the route's ``preset.layered_search`` rows that record a refusal (#5523)."""
    rows = await engine.store.list_audit(action="preset.layered_search")
    details = [json.loads(a["detail"] or "{}") for a in rows]
    return [d for d in details if "refused" in d]


def _layered_refusal_log(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """The route's refusal records, each holding only text (BACKLOG #5523). An exception object
    among a record's args would carry its traceback, and through it the route frame's decrypted
    criteria, to any handler that keeps records unformatted."""
    records = [
        rec
        for rec in caplog.records
        if rec.name == "messagefoundry.api.app" and rec.getMessage().startswith("layered search")
    ]
    assert records, "the refusal was not logged"
    for rec in records:
        assert rec.exc_info is None and isinstance(rec.args, tuple)
        assert all(isinstance(arg, str) for arg in rec.args), [type(arg) for arg in rec.args]
    return records


async def test_a_preset_planted_in_the_callers_account_answers_423(tmp_path: Path) -> None:
    """BACKLOG #2593: criteria bind their owner. Another account's preset moved into the caller's
    account outside the store is refused on the layered recall with a 423, audited and alerted once,
    never a 500, and it is not stamped as used. The caller's own preset moved away answers the
    usual 404, so the answer never says it exists. Control: an intact preset recalls."""
    import sqlite3

    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.store.cell_tag import CellTagError

    db = tmp_path / "keyed.db"
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    store = await MessageStore.open(db, cipher=cipher)
    keyed = Engine(store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False))
    side = sqlite3.connect(db, timeout=30)  # a writer with no key, outside the store
    try:
        service = await _user(keyed, Role.OPERATOR, "op")
        await _user(keyed, Role.OPERATOR, "op2")
        me = await service.store.get_user_by_username("op")
        them = await service.store.get_user_by_username("op2")
        assert me is not None and them is not None
        app = create_app(keyed, auth=service)
        raised = _keep_raised(app)
        transport = httpx.ASGITransport(app=app)
        alerts: list[tuple[str, str]] = []
        cipher.set_tag_failure_hook(lambda table, reason: alerts.append((table, reason)))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            h, h2 = await _login(c, "op"), await _login(c, "op2")

            async def mk(headers: dict[str, str], name: str) -> str:
                r = await c.post(
                    "/search/presets",
                    json={"name": name, "criteria": {"content": "MRN999"}},
                    headers=headers,
                )
                assert r.status_code == 200, r.text
                return str(r.json()["id"])

            mine = await mk(h, "mine")
            r = await c.get("/search/layered", params={"presets": mine}, headers=h)
            assert r.status_code == 200, r.text  # control: an intact preset recalls

            planted = await mk(h2, "theirs")
            side.execute("UPDATE search_presets SET owner_user_id=? WHERE id=?", (me.id, planted))
            side.commit()
            r = await c.get("/search/layered", params={"presets": planted}, headers=h)
            assert r.status_code == 423, r.text
            # Raised after the handler, so neither the CellTagError nor the cipher's error rides on it.
            refusal = raised[-1]
            assert refusal.status_code == 423
            assert refusal.__context__ is None and refusal.__cause__ is None

            gone = await mk(h, "moved away")
            side.execute("UPDATE search_presets SET owner_user_id=? WHERE id=?", (them.id, gone))
            side.commit()
            r = await c.get("/search/layered", params={"presets": gone}, headers=h)
            assert r.status_code == 404, r.text
        stamped = side.execute(
            "SELECT last_used_at FROM search_presets WHERE id=?", (planted,)
        ).fetchone()
        assert stamped == (None,)  # the refused recall was not recorded as a use
        ref = CellTagError("search_presets", "criteria", planted, None).row_ref
        audited = [
            a
            for a in await store.list_audit(action=PRESET_TAG_FAILED_ACTION)
            if ref in str(a["detail"])
        ]
        assert len(audited) == 1
        assert [t for t, reason in alerts if ref in reason] == ["search_presets"]
    finally:
        side.close()
        await keyed.stop()


@pytest.mark.parametrize("stored", ["", None], ids=["empty", "null"])
async def test_a_blanked_criteria_cell_answers_423_rather_than_widening(
    engine: Engine, stored: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523: a narrowing preset whose criteria cell is blanked outside the store is refused,
    never read as an empty filter. Read as ``{}``, it dropped out of the compose and the layered
    search matched rows the preset would have excluded. Control: before the blanking, the narrowing
    preset excludes the seeded message."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    await engine.store.enqueue_message(
        channel_id="ch1",
        raw=ADT,
        deliveries=[("o", ADT)],
        control_id="MSG1",
        message_type="ADT^A01",
    )
    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    raised = _keep_raised(app)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        ids = []
        for name, criteria in (
            ("needle", {"content": "MRN999"}),
            ("narrow", {"channel_id": "ch2"}),
        ):
            r = await c.post(
                "/search/presets", json={"name": name, "criteria": criteria}, headers=h
            )
            assert r.status_code == 200, r.text
            ids.append(r.json()["id"])
        needle, narrow = ids
        layered = {"presets": f"{needle},{narrow}"}
        r = await c.get("/search/layered", params=layered, headers=h)
        assert r.status_code == 200 and r.json()["matched"] == 0, r.text  # control: it narrows
        assert isinstance(engine.store, MessageStore)  # a SQLite engine: the raw write needs _db
        await engine.store._db.execute(
            "UPDATE search_presets SET criteria=? WHERE id=?", (stored, narrow)
        )
        await engine.store._db.execute(
            "UPDATE search_presets SET last_used_at=NULL WHERE id=?", (narrow,)
        )
        await engine.store._db.commit()
        caplog.set_level(logging.WARNING, logger="messagefoundry.store.cell_tag")
        r = await c.get("/search/layered", params=layered, headers=h)
    assert r.status_code == 423, r.text
    assert (
        r.json()["detail"]
        == f"preset {narrow} has blank criteria, written outside the store, and cannot be used"
    )
    assert raised[-1].__context__ is None and raised[-1].__cause__ is None
    # BACKLOG #5523: refused at the store, so it is audited and logged there, and the refused
    # recall is not stamped as a use; the route's own row names who asked.
    audited = await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION)
    assert len(audited) == 1 and narrow[:12] in (audited[0]["detail"] or ""), audited
    assert [
        rec.levelno
        for rec in caplog.records
        if rec.name == "messagefoundry.store.cell_tag" and "is blank" in rec.getMessage()
    ] == [logging.WARNING]
    cur = await engine.store._db.execute(
        "SELECT last_used_at FROM search_presets WHERE id=?", (narrow,)
    )
    stamped = await cur.fetchone()
    assert stamped is not None and stamped["last_used_at"] is None  # not recorded as a use
    assert await _refusal_audits(engine) == [
        {"presets": 2, "refused": narrow, "status": 423, "cause": "BlankCellError"}
    ]


async def test_a_planted_unmarked_criteria_cell_is_an_audited_integrity_refusal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5523, then #5650: an unmarked value planted in a keyed store's criteria cell escaped
    as a 500, then answered 423 through the route's plain ``CipherError`` arm, unaudited. Since
    #5650 ``open_tagged_cell`` raises ``UnmarkedCellError`` for it, so it takes the integrity arm:
    a 423 naming no cipher detail, chaining nothing, and the tag-failed audit row. The route's
    plain-refusal ERROR does not fire; the cipher's own refusal is its alert. A blanked cell in the
    same keyed store, which the cipher passes through unopened, is refused too."""

    import sqlite3

    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.store import cell_tag, crypto

    # The unmarked WARNINGs are logged once per cell column per hour, process-wide, so an earlier
    # refusal must not mute the control below (as tests/test_cell_tag.py resets them).
    monkeypatch.setattr(cell_tag, "_reported", {})
    monkeypatch.setattr(crypto, "_unmarked_logged", {})

    db = tmp_path / "keyed.db"
    store = await MessageStore.open(db, cipher=make_cipher(generate_key(), write_v2=True))
    keyed = Engine(store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False))
    side = sqlite3.connect(db, timeout=30)  # a writer with no key, outside the store
    try:
        service = await _user(keyed, Role.OPERATOR, "op")
        app = create_app(keyed, auth=service)
        raised = _keep_raised(app)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t"
        ) as c:
            h = await _login(c, "op")
            r = await c.post(
                "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
            )
            assert r.status_code == 200, r.text
            pid = r.json()["id"]
            side.execute(
                "UPDATE search_presets SET criteria=? WHERE id=?", ('{"content": "MRN999"}', pid)
            )
            side.commit()
            # Every logger at DEBUG, so the MRN999 check below reads every record any module
            # writes on this recall, not only the route's WARNINGs (BACKLOG #5523).
            caplog.set_level(logging.DEBUG)
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
            assert r.status_code == 423, r.text
            assert r.json()["detail"] == (
                f"preset {pid} failed its integrity check and cannot be used"
            )
            assert any("unmarked" in rec.getMessage() for rec in caplog.records)  # control
            assert "unmarked" not in r.text and "MRN999" not in r.text
            assert raised[-1].__context__ is None and raised[-1].__cause__ is None
            logged = [rec for rec in caplog.records if rec.name == "messagefoundry.api.app"]
            assert not [rec for rec in logged if f"refused preset {pid}: " in rec.getMessage()]
            assert all("MRN999" not in rec.getMessage() for rec in caplog.records)
            audits = await store.list_audit(action=PRESET_TAG_FAILED_ACTION)
            assert len(audits) == 1 and pid[:12] in (audits[0]["detail"] or ""), audits

            side.execute("UPDATE search_presets SET criteria='' WHERE id=?", (pid,))
            side.commit()
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
            assert r.status_code == 423, r.text
            assert r.json()["detail"].startswith(f"preset {pid} has blank criteria")

            # BACKLOG #5523: a planted BLOB reached AesGcmCipher.decrypt as bytes and answered 500.
            side.execute("UPDATE search_presets SET criteria=? WHERE id=?", (b"{}", pid))
            side.commit()
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 423, r.text
        assert r.json()["detail"] == (
            f"preset {pid} has non-text criteria, written outside the store, and cannot be used"
        )
        assert sorted(d["cause"] for d in await _refusal_audits(keyed)) == [
            "BlankCellError",
            "NonTextCellError",
            "UnmarkedCellError",
        ]
        # Each is drift, so each also wrote the store's tag-failed row.
        assert len(await store.list_audit(action=PRESET_TAG_FAILED_ACTION)) == 3
    finally:
        side.close()
        await keyed.stop()


async def _layered_with_decrypt_raising(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    exc: CipherError,
    recalls: int = 1,
    audit_raises: bool = False,
) -> tuple[httpx.Response, list[StarletteHTTPException], str]:
    """``recalls`` layered recalls of a fresh preset whose criteria ``decrypt`` raises ``exc``: the
    last response, the HTTP exceptions the app raised, and the preset id. Control: the same preset
    recalls with 200 before ``decrypt`` is patched. With ``audit_raises``, the route's own audit
    write raises ``exc`` too, as a Transit store's audit MAC does in an outage. Vault Transit's
    cipher has no ``holds_key_for``, so ``open_tagged_cell`` keeps its errors as they are, except its
    ``UnauthenticatedCipherError`` and ``UnmarkedCipherError`` (BACKLOG #5650). The keyless store's
    cipher has none either, so its ``decrypt`` stands in for Transit's, and the error takes the
    store's real path."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    raised = _keep_raised(app)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = str(r.json()["id"])
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 200, r.text  # control: unpatched, the preset recalls

        assert isinstance(engine.store, MessageStore)
        cipher = engine.store._cipher
        assert not hasattr(cipher, "holds_key_for")  # Transit's shape: no key it can name

        def _raise(stored: str, **_kw: object) -> str:
            raise exc

        caplog.set_level(logging.WARNING, logger="messagefoundry.api.app")
        with monkeypatch.context() as patched:  # undoes these patches alone
            patched.setattr(cipher, "decrypt", _raise)
            # Transit only ever decrypts a marked value, so the stand-in says the cell is one, for
            # the recall alone: open_tagged_cell then classifies by the error's class, not by a
            # plaintext cell's is_tag_failure short cut (BACKLOG #5650).
            patched.setattr(cipher, "is_encrypted", lambda _stored: True)
            # And it declares, as Transit does, that it cannot name its keys.
            patched.setattr(cipher, "names_no_keys", True, raising=False)
            # And that it encrypts, as Transit does: a keyless store refuses a sealed criteria cell
            # before decrypt is reached (BACKLOG #5523 item 7).
            patched.setattr(cipher, "encrypts", True, raising=False)
            if audit_raises:
                record_audit = engine.store.record_audit

                async def _audit_raise(action: str, *a: Any, **kw: Any) -> None:
                    if action == "preset.layered_search":
                        raise exc
                    await record_audit(action, *a, **kw)  # the sign-in's own rows still land

                patched.setattr(engine.store, "record_audit", _audit_raise)
            for _ in range(recalls):
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
    return r, raised, pid


async def test_a_key_service_outage_on_the_criteria_answers_503_with_retry_after(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523, after #3734: Vault Transit's outage reaches the route as a
    ``CipherUnavailableError``. It is a 503 with Retry-After, not the 423 that would send an
    operator after a preset that is fine, and not a 500. The outage text stays off the response
    and its chain, and is logged at WARNING, as the upload routes log theirs."""
    from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS

    outage = CipherUnavailableError("Transit unreachable for key mf-store-secret")
    r, raised, pid = await _layered_with_decrypt_raising(engine, monkeypatch, caplog, outage)
    assert r.status_code == 503, r.text
    assert r.headers["Retry-After"] == str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)
    assert "Transit" not in r.text and "mf-store-secret" not in r.text
    assert raised[-1].__context__ is None and raised[-1].__cause__ is None
    assert "mf-store-secret" not in repr(raised[-1].args)
    assert [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)] == [
        (
            logging.WARNING,
            f"layered search answered 503 on preset {pid}: Transit unreachable for key"
            " mf-store-secret",
        )
    ]


async def test_an_outage_answers_503_when_the_refusal_audit_cannot_be_written(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523: on a Vault Transit store the audit MAC is Transit's, so the outage that
    answers 503 fails the route's refusal audit too. The refusal still answers 503 with
    Retry-After, not a 500, and the failed write is logged by type name."""
    outage = CipherUnavailableError("Transit unreachable for key mf-store-secret")
    r, _raised, pid = await _layered_with_decrypt_raising(
        engine, monkeypatch, caplog, outage, audit_raises=True
    )
    assert r.status_code == 503, r.text
    assert "Retry-After" in r.headers
    assert (
        logging.ERROR,
        f"layered search could not audit its refusal of preset {pid}"
        " (503 CipherUnavailableError; CipherUnavailableError)",
    ) in [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)]


async def test_a_transit_refusal_on_the_criteria_is_logged_at_error(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523: a Transit refusal that is not the value's AEAD tag, a key-version refusal say,
    stays a plain ``CipherError``, not a ``CellTagError``, so it writes no integrity audit row and
    the store raises no alert; the route raises one, once per interval (items 2 and 14). It is a
    423, and the route writes its own ``preset.layered_search`` row for each refused recall. It is
    logged at ERROR with the type name and the key id alone, once per preset and error class per
    interval: no exception object, cipher text or criteria. The cipher raises the error by hand, so
    this pins the route's arm, not how ``TransitCipher`` classifies a refusal. Transit's AEAD
    refusal takes the integrity arm (BACKLOG #5650; the next test)."""
    refusal = CipherError("Transit decrypt refused (key='mf-store-secret'): MRN999")
    refusal.key_id = "mf-store-secret:vault:v3"
    caplog.set_level(logging.WARNING)
    r, raised, pid = await _layered_with_decrypt_raising(
        engine, monkeypatch, caplog, refusal, recalls=3
    )
    assert r.status_code == 423, r.text
    assert "mf-store-secret" not in r.text and "MRN999" not in r.text
    assert r.json()["detail"].startswith(f"preset {pid} cannot be opened with the store's keys")
    assert raised[-1].__context__ is None and raised[-1].__cause__ is None
    assert "mf-store-secret" not in repr(raised[-1].args) and "MRN999" not in repr(raised[-1].args)
    # _layered_refusal_log also checks no record carries exc_info or a non-str arg. Three refusals,
    # one ERROR: the others fall inside the interval.
    assert [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)] == [
        (
            logging.ERROR,
            f"layered search refused preset {pid}: CipherError (key mf-store-secret:vault:v3)",
        )
    ]
    refused = {
        "presets": 1,
        "refused": pid,
        "status": 423,
        "cause": "CipherError",
        "key_id": "mf-store-secret:vault:v3",
    }
    assert await _refusal_audits(engine) == [refused, refused, refused]
    assert await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION) == []
    assert _refusal_alerts(caplog) == [f"the layered search refused preset {pid[:12]}: CipherError"]
    assert "MRN999" not in caplog.text


def _transit_decrypt_failure(reply: str) -> CipherError:
    """The error ``TransitCipher.decrypt`` raises for a Vault reply of ``reply`` (BACKLOG #5523,
    Lander hold H2): the cipher's own classifier builds it, from the hvac error it chains."""
    hvac_exceptions = pytest.importorskip("hvac.exceptions")
    from messagefoundry.store.crypto_transit import _transit_failure

    hvac_error: Exception = {
        "400-key-version": lambda: hvac_exceptions.InvalidRequest(
            "requested version for decryption is less than the min decryption version",
            errors=["requested version for decryption is less than the min decryption version"],
        ),
        "403": lambda: hvac_exceptions.Forbidden("permission denied", errors=["permission denied"]),
        "404": lambda: hvac_exceptions.InvalidPath("no handler for route"),
        "504": lambda: hvac_exceptions.UnexpectedError("gateway timeout"),
    }[reply]()
    error = _transit_failure("decrypt", "mf-store-secret", hvac_error)
    error.__cause__ = hvac_error  # as decrypt's `raise ... from exc` sets it
    error.key_id = "mf-store-secret:vault:v3"
    return error


@pytest.mark.parametrize("reply", ["403", "404", "504"])
async def test_a_transit_key_service_refusal_on_the_criteria_answers_423_and_raises_no_alert(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, reply: str
) -> None:
    """BACKLOG #5523, Lander hold H2: a Vault 403, 404 or 504 is the key service failing, not the
    value, so ``gave_no_verdict`` reads it as no verdict. It still answers 423, writes the route's
    audit row and logs one ERROR, but it raises no integrity alert: an alert would send an operator
    after a preset that is fine. Only a ``CipherUnavailableError`` answers 503."""
    from messagefoundry.store.crypto import gave_no_verdict

    refusal = _transit_decrypt_failure(reply)
    assert type(refusal) is CipherError and gave_no_verdict(refusal)  # the arm this test pins
    caplog.set_level(logging.WARNING)
    r, _raised, pid = await _layered_with_decrypt_raising(engine, monkeypatch, caplog, refusal)
    assert r.status_code == 423, r.text
    assert [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)] == [
        (
            logging.ERROR,
            f"layered search refused preset {pid}: CipherError (key mf-store-secret:vault:v3)",
        )
    ]
    assert await _refusal_audits(engine) == [
        {
            "presets": 1,
            "refused": pid,
            "status": 423,
            "cause": "CipherError",
            "key_id": "mf-store-secret:vault:v3",
        }
    ]
    assert caplog.records  # the source the absence below is read from holds the refusal's records
    alerts = [
        rec
        for rec in caplog.records
        if rec.name == "messagefoundry.pipeline.alerts"
        and rec.msg.startswith("ALERT integrity_drift")
    ]
    assert alerts == [], [rec.getMessage() for rec in alerts]


async def test_a_transit_key_version_refusal_on_the_criteria_still_alerts(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523, Lander hold H2 control: a Vault 400 key-version refusal is a verdict on the
    value, so ``gave_no_verdict`` is False and the route still raises its alert."""
    from messagefoundry.store.crypto import gave_no_verdict

    refusal = _transit_decrypt_failure("400-key-version")
    assert type(refusal) is CipherError and not gave_no_verdict(refusal)
    caplog.set_level(logging.WARNING)
    r, _raised, pid = await _layered_with_decrypt_raising(engine, monkeypatch, caplog, refusal)
    assert r.status_code == 423, r.text
    assert len(await _refusal_audits(engine)) == 1
    assert _refusal_alerts(caplog) == [f"the layered search refused preset {pid[:12]}: CipherError"]


async def test_a_decrypt_only_transit_refusal_reads_like_a_key_version_one_and_a_re_save_replaces(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523, Lander hold H4: this pins a documented limit, so it passes before the change
    that added it too; it is not a red. It proves what docs/SECURITY.md says under "What clears a
    423". The real ``TransitCipher`` takes real hvac errors from a fake Vault client that refuses
    only to decrypt. A 403, the key service's refusal, and a 400 key-version refusal give the same
    log line and 423 text, ids apart. A re-save during that 403 answers 200 and replaces the good
    sealed criteria, so they do not open again. Controls: each preset recalls with 200 first, the
    refusals themselves change no stored cell, and the preset not re-saved opens again as it was."""
    pytest.importorskip("psutil")
    pytest.importorskip("hvac", reason="the Transit cipher needs the [vault] extra")
    from messagefoundry.api import create_app
    from messagefoundry.store.crypto_transit import TransitCipher
    from tests.test_crypto_transit import _KEY_NAME, _FakeClient, _FakeTransit

    class _DecryptRefusing(_FakeTransit):
        refusal: BaseException | None = None

        def decrypt_data(self, **kw: Any) -> dict[str, Any]:
            if self.refusal is not None:
                raise self.refusal
            return super().decrypt_data(**kw)

    transit = _DecryptRefusing()
    cipher = TransitCipher(_FakeClient(transit), _KEY_NAME)
    store = await MessageStore.open(
        tmp_path / "t.db", cipher=cipher, audit_mac_fn=cipher.audit_mac_fn()
    )
    sealed = Engine(
        store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )

    async def _cells() -> dict[str, str]:
        cur = await store._db.execute("SELECT id, criteria FROM search_presets")
        return {str(row["id"]): str(row["criteria"]) for row in await cur.fetchall()}

    async def _content(pid: str, owner_user_id: str) -> object:
        preset = await store.get_search_preset(preset_id=pid, owner_user_id=owner_user_id)
        assert preset is not None
        return json.loads(preset["criteria"])["content"]

    try:
        service = await _user(sealed, Role.OPERATOR, "op")
        me = await service.store.get_user_by_username("op")
        assert me is not None
        transport = httpx.ASGITransport(app=create_app(sealed, auth=service))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            h = await _login(c, "op")

            async def _save(name: str, content: str) -> dict[str, Any]:
                r = await c.post(
                    "/search/presets",
                    json={"name": name, "criteria": {"content": content}},
                    headers=h,
                )
                assert r.status_code == 200, r.text
                return dict(r.json())

            # One preset for each reply: the route logs a preset's refusal once per interval.
            replies = ("403", "400-key-version")
            pids = {reply: str((await _save(reply, "SYNTH-OLD"))["id"]) for reply in replies}
            caplog.set_level(logging.WARNING)
            answers: dict[str, tuple[str, list[tuple[int, str]]]] = {}
            before = await _cells()
            for reply, pid in pids.items():
                transit.refusal = None
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                assert r.status_code == 200, r.text  # control: it recalls while Vault decrypts
                caplog.clear()
                transit.refusal = _transit_decrypt_failure(reply).__cause__
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                assert r.status_code == 423, r.text
                assert pid in r.json()["detail"]
                logged = [
                    (rec.levelno, rec.getMessage().replace(pid, "<id>"))
                    for rec in _layered_refusal_log(caplog)
                ]
                answers[reply] = (r.json()["detail"].replace(pid, "<id>"), logged)
            assert answers["403"] == answers["400-key-version"]
            assert answers["403"][1] == [
                (
                    logging.ERROR,
                    f"layered search refused preset <id>: CipherError (key {_KEY_NAME}:vault:v1)",
                )
            ]
            assert await _cells() == before  # control: the refusals changed no stored cell

            denied, untouched = pids["403"], pids["400-key-version"]
            assert all(cell.startswith("mfenc:v3:vault:v1:") for cell in before.values())
            transit.refusal = _transit_decrypt_failure("403").__cause__
            r = await c.get("/search/layered", params={"presets": denied}, headers=h)
            assert r.status_code == 423, r.text  # the key service still refuses to decrypt
            replaced = await _save("403", "SYNTH-NEW")
            assert replaced == {"id": denied, "name": "403", "status": "replaced"}
        after = await _cells()
        assert after.keys() == before.keys()
        assert after[denied].startswith("mfenc:v3:vault:v1:")  # sealed by the Vault that denied
        assert before[denied] not in after.values()  # the good sealed cell is gone
        assert after[untouched] == before[untouched]
        transit.refusal = None  # the key service answers again
        assert await _content(denied, me.id) == "SYNTH-NEW"
        assert await _content(untouched, me.id) == "SYNTH-OLD"  # left as it was, it opens again
    finally:
        await sealed.stop()


async def test_with_only_the_old_key_missing_a_re_save_replaces_and_a_delete_removes(
    tmp_path: Path,
) -> None:
    """BACKLOG #5523, Lander holds 7265519145 item 3 and 7266398572 H1: this pins what
    docs/SECURITY.md says under "A missing key", so it passes before that text too; it is not a
    red. The owner signs in once while the new key is active and the old one retired, so the owner's
    record is sealed under the new key and the presets still under the old one. With the old key
    then missing, a recall answers 423, a re-save answers 200 and replaces good criteria, and a
    delete answers 200 and removes the row. Controls: each preset recalls with 200 first, the
    refused recalls change no cell, and once the old key is back the preset nobody touched opens as
    it was."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    db = tmp_path / "rotated.db"
    old, new = generate_key(), generate_key()
    names = ("re-saved", "deleted", "untouched")

    async def _open(key: str, retired: tuple[str, ...] = ()) -> Engine:
        store = await MessageStore.open(db, cipher=make_cipher(key, retired, write_v2=True))
        return Engine(
            store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
        )

    async def _service(e: Engine) -> AuthService:
        service = AuthService(
            e.store, AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
        )
        await service.initialize()
        return service

    def _client(e: Engine, service: AuthService) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=create_app(e, auth=service))
        return httpx.AsyncClient(transport=transport, base_url="http://t")

    async def _save(
        c: httpx.AsyncClient, h: dict[str, str], name: str, content: str
    ) -> dict[str, Any]:
        r = await c.post(
            "/search/presets", json={"name": name, "criteria": {"content": content}}, headers=h
        )
        assert r.status_code == 200, r.text
        return dict(r.json())

    async def _cells(e: Engine) -> dict[str, str]:
        assert isinstance(e.store, MessageStore)  # a SQLite engine: the raw read needs _db
        cur = await e.store._db.execute("SELECT id, criteria FROM search_presets")
        return {str(row["id"]): str(row["criteria"]) for row in await cur.fetchall()}

    first = await _open(old)
    try:
        async with _client(first, await _user(first, Role.OPERATOR, "op")) as c:
            h = await _login(c, "op")
            pids = {name: str((await _save(c, h, name, "SYNTH-OLD"))["id"]) for name in names}
            for pid in pids.values():  # control: each recalls while its key is configured
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                assert r.status_code == 200, r.text
        before = await _cells(first)
    finally:
        await first.stop()
    assert before.keys() == set(pids.values())

    both = await _open(new, (old,))
    try:
        async with _client(both, await _service(both)) as c:
            await _login(c, "op")  # re-seals the owner's record under the new key
        assert await _cells(both) == before  # the presets stay sealed under the old key
    finally:
        await both.stop()

    missing = await _open(new)
    try:
        async with _client(missing, await _service(missing)) as c:
            h = await _login(c, "op")
            for pid in pids.values():
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                assert r.status_code == 423, r.text
            assert await _cells(missing) == before  # the refusals change nothing
            replaced = await _save(c, h, "re-saved", "SYNTH-NEW")
            assert replaced == {"id": pids["re-saved"], "name": "re-saved", "status": "replaced"}
            r = await c.delete(f"/search/presets/{pids['deleted']}", headers=h)
            assert r.status_code == 200, r.text
            assert r.json() == {"id": pids["deleted"], "deleted": True}
        after = await _cells(missing)
    finally:
        await missing.stop()
    assert after.keys() == {pids["re-saved"], pids["untouched"]}
    assert after[pids["untouched"]] == before[pids["untouched"]]
    assert after[pids["re-saved"]] != before[pids["re-saved"]]

    back = await _open(new, (old,))
    try:
        me = await back.store.get_user_by_username("op")
        assert me is not None
        contents: dict[str, object] = {}
        for name, pid in pids.items():
            row = await back.store.get_search_preset(preset_id=pid, owner_user_id=me.id)
            contents[name] = None if row is None else json.loads(row["criteria"])["content"]
        assert contents == {"re-saved": "SYNTH-NEW", "deleted": None, "untouched": "SYNTH-OLD"}
    finally:
        await back.stop()


@pytest.mark.parametrize(
    "reason",
    [
        "ciphertext or signature version is disallowed by policy (too old)",
        "invalid ciphertext: version is too new",
        "no such key version",
        "encryption key not found",
    ],
    ids=["too-old", "too-new", "no-such-version", "key-not-found"],
)
async def test_during_a_vault_400_about_the_key_a_re_save_replaces_and_a_delete_removes(
    tmp_path: Path, reason: str
) -> None:
    """BACKLOG #5523, Lander hold 7266398572 H2: this pins what docs/SECURITY.md says under "A Vault
    400 about the key", so it passes before that text too; it is not a red. The real
    ``TransitCipher`` takes a real hvac 400 from a fake Vault client that refuses only to decrypt,
    in Vault's own words. A recall answers 423, a re-save answers 200 and replaces good criteria,
    and a delete answers 200 and removes the row. Controls: each preset recalls with 200 first, the
    refused recalls change no cell, and once Vault accepts the key again the preset nobody touched
    opens as it was."""
    pytest.importorskip("psutil")
    hvac_exceptions = pytest.importorskip(
        "hvac.exceptions", reason="the Transit cipher needs the [vault] extra"
    )
    from messagefoundry.api import create_app
    from messagefoundry.store.crypto_transit import TransitCipher
    from tests.test_crypto_transit import _KEY_NAME, _FakeClient, _FakeTransit

    class _KeyRefusing(_FakeTransit):
        refusing = False

        def decrypt_data(self, **kw: Any) -> dict[str, Any]:
            if self.refusing:
                raise hvac_exceptions.InvalidRequest(reason, errors=[reason])
            return super().decrypt_data(**kw)

    transit = _KeyRefusing()
    cipher = TransitCipher(_FakeClient(transit), _KEY_NAME)
    store = await MessageStore.open(
        tmp_path / "t.db", cipher=cipher, audit_mac_fn=cipher.audit_mac_fn()
    )
    sealed = Engine(
        store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )

    async def _cells() -> dict[str, str]:
        cur = await store._db.execute("SELECT id, criteria FROM search_presets")
        return {str(row["id"]): str(row["criteria"]) for row in await cur.fetchall()}

    try:
        service = await _user(sealed, Role.OPERATOR, "op")
        me = await service.store.get_user_by_username("op")
        assert me is not None
        transport = httpx.ASGITransport(app=create_app(sealed, auth=service))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            h = await _login(c, "op")

            async def _save(name: str, content: str) -> dict[str, Any]:
                r = await c.post(
                    "/search/presets",
                    json={"name": name, "criteria": {"content": content}},
                    headers=h,
                )
                assert r.status_code == 200, r.text
                return dict(r.json())

            names = ("re-saved", "deleted", "untouched")
            pids = {name: str((await _save(name, "SYNTH-OLD"))["id"]) for name in names}
            before = await _cells()
            assert before.keys() == set(pids.values())
            for refusing, status in ((False, 200), (True, 423)):
                transit.refusing = refusing
                for pid in pids.values():
                    r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                    assert r.status_code == status, r.text
            assert await _cells() == before  # the refusals change nothing
            replaced = await _save("re-saved", "SYNTH-NEW")
            assert replaced == {"id": pids["re-saved"], "name": "re-saved", "status": "replaced"}
            r = await c.delete(f"/search/presets/{pids['deleted']}", headers=h)
            assert r.status_code == 200, r.text
            assert r.json() == {"id": pids["deleted"], "deleted": True}
        after = await _cells()
        assert after.keys() == {pids["re-saved"], pids["untouched"]}
        assert after[pids["untouched"]] == before[pids["untouched"]]
        transit.refusing = False  # Vault accepts the key again
        contents: dict[str, object] = {}
        for name, pid in pids.items():
            row = await store.get_search_preset(preset_id=pid, owner_user_id=me.id)
            contents[name] = None if row is None else json.loads(row["criteria"])["content"]
        assert contents == {"re-saved": "SYNTH-NEW", "deleted": None, "untouched": "SYNTH-OLD"}
    finally:
        await sealed.stop()


async def test_a_transit_tag_refusal_on_the_criteria_is_an_audited_integrity_refusal(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5650: under Vault Transit, a criteria cell planted across owners fails its AEAD tag
    inside Transit, which the cipher now raises as ``UnauthenticatedCipherError``. Before, a cipher
    with no ``holds_key_for`` kept every error as is, so the route answered through its plain arm,
    unaudited and unalerted. Now it is a ``CellTagError``: the integrity 423, chaining nothing, and
    the tag-failed audit row. The decrypt is patched, as above, on a cipher with no
    ``holds_key_for``, which is Transit's shape."""
    refusal = UnauthenticatedCipherError("Transit decrypt failed (key='mf-store-secret'): MRN999")
    r, raised, pid = await _layered_with_decrypt_raising(engine, monkeypatch, caplog, refusal)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == f"preset {pid} failed its integrity check and cannot be used"
    assert "mf-store-secret" not in r.text and "MRN999" not in r.text
    assert raised[-1].__context__ is None and raised[-1].__cause__ is None
    assert not [
        rec
        for rec in caplog.records
        if rec.name == "messagefoundry.api.app" and "refused preset" in rec.getMessage()
    ]
    audits = await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION)
    assert len(audits) == 1 and pid[:12] in (audits[0]["detail"] or ""), audits


async def test_a_repeated_outage_on_the_criteria_logs_one_warning(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523: an outage fails every recall, so its WARNING is logged once per preset per
    interval, as the route's other refusal records are. Each recall still answers 503 and writes
    the route's refusal row."""
    outage = CipherUnavailableError("Transit unreachable")
    r, _raised, pid = await _layered_with_decrypt_raising(
        engine, monkeypatch, caplog, outage, recalls=2
    )
    assert r.status_code == 503, r.text
    assert [rec.levelno for rec in _layered_refusal_log(caplog)] == [logging.WARNING]
    refused = {"presets": 1, "refused": pid, "status": 503, "cause": "CipherUnavailableError"}
    assert await _refusal_audits(engine) == [refused, refused]


async def _layered_with_preset_read(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    read: Any,
    audit_raises: Exception | None = None,
) -> tuple[httpx.Response, str]:
    """A layered recall of a fresh preset whose ``get_search_preset`` is ``read``, an async
    stand-in for a store, with the route's refusal audit write raising ``audit_raises`` when set.
    Control: the preset recalls with 200 before the patch."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = str(r.json()["id"])
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 200, r.text  # control
        caplog.set_level(logging.WARNING, logger="messagefoundry.api.app")
        with monkeypatch.context() as patched:
            patched.setattr(engine.store, "get_search_preset", read)
            if audit_raises is not None:
                record_audit = engine.store.record_audit

                async def _audit(action: str, *a: Any, **kw: Any) -> None:
                    if action == "preset.layered_search":
                        raise audit_raises
                    await record_audit(action, *a, **kw)

                patched.setattr(engine.store, "record_audit", _audit)
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
    return r, pid


@pytest.mark.parametrize("criteria", [None, b"{}"], ids=["null", "bytes"])
async def test_a_store_returning_non_text_criteria_answers_400_not_500(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    criteria: object,
) -> None:
    """BACKLOG #5523: a store that hands back criteria that are not text, against its contract (a
    test double, say), is the malformed 400, logged and audited, not a TypeError's 500."""

    async def _read(**kw: Any) -> dict[str, Any]:
        return {"id": kw["preset_id"], "criteria": criteria}

    r, pid = await _layered_with_preset_read(engine, monkeypatch, caplog, _read)
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == f"preset {pid} has malformed criteria"
    assert await _refusal_audits(engine) == [
        {"presets": 1, "refused": pid, "status": 400, "cause": "malformed"}
    ]
    assert [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)] == [
        (logging.WARNING, f"layered search refused preset {pid}: its criteria are malformed")
    ]


async def test_a_sealed_blank_criteria_cell_answers_423_naming_what_opened(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523: a sealed cell that opens to an empty value takes the blank arm, and its 423
    says what opened, not that the cell is blank: on disk it is ciphertext."""
    from messagefoundry.store.cell_tag import SealedBlankCellError

    async def _read(**kw: Any) -> dict[str, Any]:
        raise SealedBlankCellError("search_presets", "criteria", kw["preset_id"], None)

    r, pid = await _layered_with_preset_read(engine, monkeypatch, caplog, _read)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == (
        f"preset {pid} has criteria that open to an empty value, written outside the store, and"
        " cannot be used"
    )
    assert await _refusal_audits(engine) == [
        {"presets": 1, "refused": pid, "status": 423, "cause": "SealedBlankCellError"}
    ]


@pytest.mark.parametrize("kind", ["CorruptCellError", "CellTagError"])
async def test_a_corrupt_or_tag_failed_criteria_cell_answers_423(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    """BACKLOG #5523: the integrity arm takes every ``CellTagError`` the store raises, a corrupt
    cell under a held key included: a 423 naming no cipher detail, and the route's refusal row
    naming the class and the key id the cipher read. A corrupt cell is not drift, so the store
    raises no alert for it, and the route raises one (item 14). A tag failure is the store's to
    alert, so the route raises none for it (control)."""
    from messagefoundry.store import cell_tag

    async def _read(**kw: Any) -> dict[str, Any]:
        err = getattr(cell_tag, kind)("search_presets", "criteria", kw["preset_id"], None)
        err.key_id = _SYNTH_KEY_ID
        raise err

    caplog.set_level(logging.WARNING)
    r, pid = await _layered_with_preset_read(engine, monkeypatch, caplog, _read)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == f"preset {pid} failed its integrity check and cannot be used"
    assert await _refusal_audits(engine) == [
        {"presets": 1, "refused": pid, "status": 423, "cause": kind, "key_id": _SYNTH_KEY_ID}
    ]
    expected = (
        [f"the layered search refused preset {pid[:12]}: CorruptCellError"]
        if kind == "CorruptCellError"
        else []
    )
    assert _refusal_alerts(caplog) == expected


@pytest.mark.parametrize("kind", ["CorruptCellError", "CipherError"])
async def test_a_churning_marker_key_id_is_throttled(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    """BACKLOG #5523, review finding 2: the throttle keys held the key id read from the stored
    marker, so a planted cell that names another key on each recall got one alert and one ERROR per
    recall past the hourly limit, and churned the throttle's table. They now hold only the preset,
    the cause and the configured key: four recalls naming four keys alert once and log once. Each
    recall still writes the route's own refusal row, naming the key its marker named."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.store import cell_tag

    keys = iter(f"{n:x}" * 16 for n in range(10, 16))

    async def _read(**kw: Any) -> dict[str, Any]:
        if kind == "CorruptCellError":
            err: CipherError = cell_tag.CorruptCellError(
                "search_presets", "criteria", kw["preset_id"], None
            )
        else:
            err = CipherError("planted")
        err.key_id = next(keys)
        raise err

    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "SYNTH"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = str(r.json()["id"])
        caplog.set_level(logging.WARNING)
        with monkeypatch.context() as patched:
            patched.setattr(engine.store, "get_search_preset", _read)
            for _ in range(4):
                r = await c.get("/search/layered", params={"presets": pid}, headers=h)
                assert r.status_code == 423, r.text
    assert _refusal_alerts(caplog) == [f"the layered search refused preset {pid[:12]}: {kind}"]
    named = [d.get("key_id") for d in await _refusal_audits(engine)]
    assert len(set(named)) == 4  # control: each recall's marker named another key
    if kind == "CipherError":
        assert [rec.levelno for rec in _layered_refusal_log(caplog)] == [logging.ERROR]


@pytest.mark.parametrize(
    ("audit_error", "label"),
    [
        (LookupError("no row"), "defect LookupError"),
        (NotImplementedError("no audit"), "defect NotImplementedError"),
        (RuntimeError("acquire timed out"), "RuntimeError"),
    ],
    ids=["backstop", "audit-write-defect", "store-refusal"],
)
async def test_a_refusal_whose_audit_write_fails_is_logged_with_its_failure_class(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    audit_error: Exception,
    label: str,
) -> None:
    """BACKLOG #5523: the refusal is still the answer when its audit row cannot be written, and the
    ERROR names the failure class by type name only. A fault outside the store-refusal set (the
    backstop) and a class in ``AUDIT_WRITE_DEFECTS``, which sits inside that set, are both labelled
    a defect; a store refusal is not."""
    from messagefoundry.store.cell_tag import CellTagError

    async def _tagged(**kw: Any) -> dict[str, Any]:
        raise CellTagError("search_presets", "criteria", kw["preset_id"], None)

    r, pid = await _layered_with_preset_read(
        engine, monkeypatch, caplog, _tagged, audit_raises=audit_error
    )
    assert r.status_code == 423, r.text
    assert [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)] == [
        (
            logging.ERROR,
            f"layered search could not audit its refusal of preset {pid}"
            f" (423 CellTagError; {label})",
        )
    ]
    assert "no row" not in caplog.text and "no audit" not in caplog.text
    assert await _refusal_audits(engine) == []


async def test_a_muted_refusal_whose_audit_write_failed_is_counted_in_the_next_record(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523 item 20: after the first failed audit write in an interval, a repeated refusal
    whose write also failed logged nothing, so it left no trace at all. The next record now names
    how many were muted. The route's throttle runs on a fake clock here."""
    pytest.importorskip("psutil")
    from messagefoundry.api import app as app_module
    from messagefoundry.api import create_app
    from messagefoundry.store.cell_tag import CellTagError
    from messagefoundry.store.row_seal import SealFailureThrottle

    now = [1000.0]

    def _throttle(**kw: Any) -> SealFailureThrottle:
        return SealFailureThrottle(**kw, clock=lambda: now[0])

    monkeypatch.setattr(app_module, "SealFailureThrottle", _throttle)
    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = str(r.json()["id"])
        record_audit = engine.store.record_audit

        async def _read(**kw: Any) -> dict[str, Any]:
            raise CellTagError("search_presets", "criteria", kw["preset_id"], None)

        async def _audit(action: str, *a: Any, **kw: Any) -> None:
            if action == "preset.layered_search":
                raise RuntimeError("acquire timed out")
            await record_audit(action, *a, **kw)

        monkeypatch.setattr(engine.store, "get_search_preset", _read)
        monkeypatch.setattr(engine.store, "record_audit", _audit)
        caplog.set_level(logging.WARNING, logger="messagefoundry.api.app")
        for _ in range(3):
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
            assert r.status_code == 423, r.text
        now[0] += 3600.0
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 423, r.text
    line = f"layered search could not audit its refusal of preset {pid} (423 CellTagError; RuntimeError)"
    assert [rec.getMessage() for rec in _layered_refusal_log(caplog)] == [
        line,
        f"{line}; 2 more since the last record",
    ]


async def test_layered_search_feeds_the_summary_access_audit(engine: Engine) -> None:
    """BACKLOG #5523: a layered recall that returns summaries is coalesced into ``summary_access``
    like ``/messages/search`` (review M-5), so it is no way round the harvest signal. Control: a
    recall that returns no row notes nothing, so the audit cannot be amplified by empty reads."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    await engine.store.enqueue_message(
        channel_id="ch1",
        raw=ADT,
        deliveries=[("o", ADT)],
        control_id="MSG1",
        message_type="ADT^A01",
        summary="DOE^JANE",
    )
    service = await _user(engine, Role.OPERATOR, "op")
    app = create_app(engine, auth=service)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "op")
        ids = []
        for name, needle in (("miss", "NOSUCHNEEDLE"), ("hit", "MRN999")):
            criteria = {"content": needle, "channel_id": "ch1"}
            r = await c.post(
                "/search/presets", json={"name": name, "criteria": criteria}, headers=h
            )
            assert r.status_code == 200, r.text
            ids.append(r.json()["id"])
        miss, hit = ids
        noted: list[object] = []
        note = app.state.summary_auditor.note

        async def _note(*a: Any, **kw: Any) -> None:
            noted.append(a)
            await note(*a, **kw)

        app.state.summary_auditor.note = _note
        r = await c.get("/search/layered", params={"presets": miss}, headers=h)
        assert r.status_code == 200 and r.json()["matched"] == 0, r.text
        # BACKLOG #5523: skipped when nothing is exposed or masked, as the other call sites skip it.
        assert noted == []
        await app.state.summary_auditor.flush(engine.store)
        assert await engine.store.list_audit(action="summary_access") == []  # control
        r = await c.get("/search/layered", params={"presets": hit}, headers=h)
        assert r.status_code == 200 and r.json()["matched"] == 1, r.text
        assert len(noted) == 1  # positive control: the spy sees the route's call
        await app.state.summary_auditor.flush(engine.store)
    rows = await engine.store.list_audit(action="summary_access")
    assert [a["actor"] for a in rows] == ["op"]
    # The one returned summary, under the channel the preset scoped. A list returns it
    # display-masked to a holder (BACKLOG #2346), so it counts as masked, not as read.
    assert rows[0]["channel_id"] == "ch1"
    detail = json.loads(rows[0]["detail"])
    assert (detail["count"], detail["masked"]) == (0, 1), detail


async def test_layered_requires_read_permission(engine: Engine) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    # AUDITOR holds neither messages:read nor a preset surface.
    service = await _user(engine, Role.AUDITOR, "aud")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "aud")
        assert (await c.get("/search/presets", headers=h)).status_code == 403
        assert (
            await c.post(
                "/search/presets", json={"name": "x", "criteria": {"content": "y"}}, headers=h
            )
        ).status_code == 403


async def test_a_recreated_username_does_not_inherit_the_departed_operators_presets(
    engine: Engine,
) -> None:
    """BACKLOG #1225: preset ownership binds to the immutable ``Identity.user_id``.

    The existing owner-scoping test compares two operators who are BOTH live, and it passes on the
    defective code -- so it was never evidence about this. The defect needs an account to go away and
    its name to come back, and the enabling half is that ``delete_user`` deletes user_roles, sessions
    and webauthn_credentials but NEVER preset rows, so a departed operator's presets outlive the
    account under a name that is now free to reissue.

    Copies the uploads model (#1152), which abandoned username-keying for exactly this reason.
    """
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "alice")
    app = create_app(engine, auth=service)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "alice")
        created = await c.post(
            "/search/presets",
            json={"name": "mine", "criteria": {"content": "MRN999", "target": "raw"}},
            headers=h,
        )
        assert created.status_code == 200, created.text
        pid = created.json()["id"]
        assert [
            p["name"] for p in (await c.get("/search/presets", headers=h)).json()["presets"]
        ] == ["mine"]

        # alice leaves.
        alice = await service.store.get_user_by_username("alice")
        assert alice is not None
        assert isinstance(engine.store, MessageStore)  # a SQLite engine: the raw reads need _db
        # Capture the row FIRST. BACKLOG #1233 makes delete_user purge it, and this test needs it
        # back afterwards -- see the two-controls note below.
        raw = await engine.store._db.execute(
            "SELECT * FROM search_presets WHERE owner_user_id=?", (alice.id,)
        )
        captured = [dict(r) for r in await raw.fetchall()]
        assert captured, "precondition: alice's preset exists before she is deleted"

        await service.store.delete_user(alice.id)

        # BACKLOG #1233: delete_user now PURGES preset rows. This assertion replaces a precondition
        # that asserted the exact opposite -- "delete_user does not purge preset rows" -- which was
        # true when written and is the defect #1233 fixes. Retraction recorded rather than the old
        # line quietly deleted.
        assert not await engine.store.list_search_presets(alice.id)
        assert not await engine.store.list_search_presets("alice")

        # TWO INDEPENDENT CONTROLS, AND #1233 WOULD OTHERWISE RETIRE THE OTHER ONE'S ONLY TEST.
        # #1233 purges the row; #1225 keys it to an id that cannot be reissued. With the row purged,
        # the assertions below would pass TRIVIALLY -- nothing to inherit -- and would stop being
        # evidence about the KEY at all. So the captured row is put back, which is not artificial:
        # it is exactly the state of a database upgraded from before #1233, where orphan rows already
        # exist and only the key protects them.
        for row in captured:
            cols = ", ".join(row)
            marks = ", ".join("?" for _ in row)
            await engine.store._db.execute(
                f"INSERT INTO search_presets ({cols}) VALUES ({marks})", tuple(row.values())
            )
        await engine.store._db.commit()
        assert await engine.store.list_search_presets(alice.id), (
            "the orphan row is restored, so what follows tests the KEY and not the purge"
        )

        # A NEW person is given the freed username.
        new_id = await create_local_user_chosen(
            service,
            username="alice",
            password=PW,
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="t",
        )
        # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
        # fixture still stands for an operator who has been provisioned; the channel axis itself
        # is exercised in tests/test_channel_rbac.py.
        await service.set_channel_scope(new_id, [ALL_CHANNELS], actor="test")
        fresh = await service.store.get_user(new_id)
        assert fresh is not None and fresh.password_hash is not None
        await service.store.set_password(
            new_id,
            password_hash=fresh.password_hash,
            must_change_password=False,
            password_generated=False,
        )
        assert new_id != alice.id, "same name, different principal -- that is the whole point"

        h2 = await _login(c, "alice")
        assert (await c.get("/search/presets", headers=h2)).json()["presets"] == [], (
            "the recycled account must not inherit the departed operator's saved searches"
        )
        assert (await c.delete(f"/search/presets/{pid}", headers=h2)).status_code == 404
        # ...and the layered compose, which is the route that returns the PHI-shaped criteria.
        layered = await c.get("/search/layered", params={"presets": pid}, headers=h2)
        assert layered.status_code == 404, layered.text


async def _store_criteria(engine: Engine, pid: str, criteria: dict[str, Any]) -> None:
    """Replace a preset's stored criteria THROUGH the store, so the cell is sealed by the cipher as
    every real write is. A raw ``UPDATE`` of plaintext works only on an engine with no key, so a
    test that planted it would pass for a reason a keyed store does not share (BACKLOG #6700). The
    model's defaults fill ``target`` and ``limit`` unless ``criteria`` names them, as every API
    write's dump carries both (BACKLOG #5523 item 1)."""
    assert isinstance(engine.store, MessageStore)  # a SQLite engine: the owner read needs _db
    cur = await engine.store._db.execute(
        "SELECT owner_user_id, name FROM search_presets WHERE id=?", (pid,)
    )
    row = await cur.fetchone()
    assert row is not None, pid
    effective, replaced = await engine.store.upsert_search_preset(
        preset_id=pid,
        owner_user_id=row["owner_user_id"],
        name=row["name"],
        criteria=json.dumps({"target": "both", "limit": 50, **criteria}),
    )
    assert (effective, replaced) == (pid, True)


async def test_a_lone_field_value_is_refused_not_saved_unread(engine: Engine) -> None:
    """BACKLOG #6700: create_search_preset ran make_spec only beside content or field_path, so a
    criteria holding only field_value was saved and never applied. Control: beside a field path it
    saves, and an all-whitespace content beside a field path audits as a field-path needle."""
    pytest.importorskip("psutil")
    import json

    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        lone = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"field_value": "MRN999"}}, headers=h
        )
        assert lone.status_code == 400, lone.text
        assert "field_value needs an HL7 field path" in lone.json()["detail"]
        ok = await c.post(
            "/search/presets",
            json={
                "name": "p",
                "criteria": {"content": "   ", "field_path": "PID-3", "field_value": "MRN999"},
            },
            headers=h,
        )
        assert ok.status_code == 200, ok.text
        # A blank field_value is not a needle: a metadata-only preset still saves.
        meta_only = await c.post(
            "/search/presets",
            json={"name": "m", "criteria": {"channel_id": "IB_A", "field_value": "   "}},
            headers=h,
        )
        assert meta_only.status_code == 200, meta_only.text
        # A content of only spaces is refused, as on origin/main, not saved as a needle never applied.
        spaces = await c.post(
            "/search/presets", json={"name": "s", "criteria": {"content": "   "}}, headers=h
        )
        assert spaces.status_code == 400, spaces.text
        # A stored lone field_value (saved before the refusal existed) is refused on the layered
        # read rather than dropped by the compose.
        pid = meta_only.json()["id"]
        await _store_criteria(engine, pid, {"field_value": "MRN999"})
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 400, r.text
        assert "field_value needs an HL7 field path" in r.json()["detail"]
    rows = await engine.store.list_audit(action="preset.create")
    shapes = sorted(json.loads(r["detail"])["needle_shape"] or "" for r in rows)
    assert shapes == ["", "field_path"]


async def test_a_non_str_stored_field_value_beside_the_needle_is_not_a_500(engine: Engine) -> None:
    """The compose reads every preset's field_value to find a lone one (BACKLOG #6700). A stored
    non-str field_value on a preset that is NOT the needle was never read on origin/main, so it must
    not become a 500 now. Control: the same layering with an intact second preset also answers 200."""
    pytest.importorskip("psutil")

    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ids = []
        for name, criteria in (("a", {"content": "MRN999"}), ("b", {"channel_id": "ch1"})):
            r = await c.post(
                "/search/presets", json={"name": name, "criteria": criteria}, headers=h
            )
            assert r.status_code == 200, r.text
            ids.append(r.json()["id"])
        control = await c.get("/search/layered", params={"presets": ",".join(ids)}, headers=h)
        assert control.status_code == 200, control.text
        await _store_criteria(engine, ids[1], {"channel_id": "ch1", "field_value": 5})
        r = await c.get("/search/layered", params={"presets": ",".join(ids)}, headers=h)
        assert r.status_code == 200, r.text
        # On the NEEDLE preset the same malformed field_value is read by make_spec, which refuses a
        # non-text needle value: a 400, never an AttributeError's 500.
        await _store_criteria(engine, ids[0], {"content": "MRN999", "field_value": 5})
        r = await c.get("/search/layered", params={"presets": ",".join(ids)}, headers=h)
        assert r.status_code == 400, r.text
        assert "field_value must be text" in r.json()["detail"]


async def test_a_blank_stored_content_on_a_non_needle_preset_is_not_a_second_needle(
    engine: Engine,
) -> None:
    """The compose counts needles on stripped values, as on origin/main: a stored content of only
    spaces beside a channel filter is not a second content predicate, so the layered search runs
    the other preset's DOE search inside IB_A (BACKLOG #6700)."""
    pytest.importorskip("psutil")

    from messagefoundry.api import create_app

    await engine.store.enqueue_message(
        channel_id="IB_A", raw=ADT, deliveries=[("o", ADT)], control_id="MSG1"
    )
    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ids = []
        for name, criteria in (("doe", {"content": "DOE"}), ("ch", {"channel_id": "IB_A"})):
            r = await c.post(
                "/search/presets", json={"name": name, "criteria": criteria}, headers=h
            )
            assert r.status_code == 200, r.text
            ids.append(r.json()["id"])
        await _store_criteria(engine, ids[1], {"content": "   ", "channel_id": "IB_A"})
        r = await c.get("/search/layered", params={"presets": ",".join(ids)}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["matched"] == 1


async def test_a_sealed_criteria_cell_on_a_keyless_store_answers_423_not_malformed(
    engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523 item 7: a keyless open of a store a key wrote handed the sealed criteria back
    unchanged, so the recall answered 400 "malformed criteria", naming the wrong fault. A sealed
    cell on a keyless store is now refused as a cell the store has no key to open: a 423, logged at
    ERROR and audited, as a cell under a key the store does not hold is. Control: a plain JSON
    cell, which a keyless store writes, recalls."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        pid = r.json()["id"]
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
        assert r.status_code == 200, r.text  # control: the keyless store's own cell recalls
        sealed = make_cipher(generate_key(), write_v2=True).encrypt('{"content": "MRN999"}')
        assert isinstance(engine.store, MessageStore)  # a SQLite engine: the raw write needs _db
        await engine.store._db.execute(
            "UPDATE search_presets SET criteria=? WHERE id=?", (sealed, pid)
        )
        await engine.store._db.commit()
        caplog.set_level(logging.WARNING, logger="messagefoundry.api.app")
        r = await c.get("/search/layered", params={"presets": pid}, headers=h)
    assert r.status_code == 423, r.text
    assert r.json()["detail"] == (
        f"preset {pid} is sealed, but this engine's store opened with no encryption key, so it "
        "cannot be used; a store key that is not configured, or a value written outside the "
        "store, can cause this"
    )
    [(level, text)] = [(rec.levelno, rec.getMessage()) for rec in _layered_refusal_log(caplog)]
    assert level == logging.ERROR
    assert text.startswith(f"layered search refused preset {pid}: KeylessSealedCellError; ")
    assert "[store] key" in text  # the remedy, in the log only
    assert await _refusal_audits(engine) == [
        {"presets": 1, "refused": pid, "status": 423, "cause": "KeylessSealedCellError"}
    ]
    # Not drift: the store writes no tag-failed row for it.
    assert await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION) == []


@pytest.mark.parametrize(
    ("planted", "cause"),
    [
        ("{}", "MalformedCriteriaError"),
        (
            make_cipher(generate_key(), write_v2=True).encrypt('{"content": "SYNTH"}'),
            "KeylessSealedCellError",
        ),
    ],
    ids=["drift-alert", "error-log"],
)
async def test_two_planted_preset_ids_stay_apart_in_every_record_but_the_route_alert(
    engine: Engine, caplog: pytest.LogCaptureFixture, planted: str, cause: str
) -> None:
    """BACKLOG #5523, the hold on engine PR 3470: two preset rows planted outside the store with
    ids not of the store's shape read apart, as on origin/main. The route's audit rows and log
    lines name each whole id, and the store's tag-failed rows name each id's 12-character prefix.
    Only the route's own new alert names such an id as the fixed token (``masked_row_ref``).
    Control: a row of the store's shape is named whole, and by its prefix in the alert."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.store.cell_tag import NONCONFORMING_ROW_ID

    plants = ("SYNTH-A^DOE-0001\x1b[31m", "SYNTH-B^ROE-0002")
    assert plants[0][:12] != plants[1][:12]  # control: the prefixes differ
    service = await _user(engine, Role.OPERATOR, "op")
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post(
            "/search/presets", json={"name": "n", "criteria": {"content": "MRN999"}}, headers=h
        )
        assert r.status_code == 200, r.text
        good = r.json()["id"]
        assert isinstance(engine.store, MessageStore)  # a SQLite engine: the raw write needs _db
        for n, bad in enumerate(plants):
            await engine.store._db.execute(
                "INSERT INTO search_presets"
                " (id, owner_user_id, name, criteria, created_at, updated_at)"
                " SELECT ?, owner_user_id, ?, ?, created_at, updated_at"
                " FROM search_presets WHERE id=?",
                (bad, f"planted{n}", planted, good),
            )
        await engine.store._db.execute(
            "UPDATE search_presets SET criteria=? WHERE id=?", (planted, good)
        )
        await engine.store._db.commit()
        caplog.set_level(logging.INFO)
        for pid in (*plants, good):
            r = await c.get("/search/layered", params={"presets": pid}, headers=h)
            assert r.status_code == 423, r.text
    audits = await _refusal_audits(engine)
    assert sorted(a["refused"] for a in audits) == sorted([*plants, good])
    tagged = [
        json.loads(a["detail"] or "{}")["row"]
        for a in await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION)
    ]
    if cause == "MalformedCriteriaError":
        # Drift: the store's tag-failed rows tell the two plants apart, and name the
        # store-shaped id whole.
        assert sorted(tagged) == sorted([plants[0][:12], plants[1][:12], good])
        assert _refusal_alerts(caplog, "search_presets-tag") == [
            f"the layered search refused preset {NONCONFORMING_ROW_ID}: {cause}",
            f"the layered search refused preset {NONCONFORMING_ROW_ID}: {cause}",
            f"the layered search refused preset {good[:12]}: {cause}",
        ]
    else:
        assert (
            await engine.store.list_audit(action=PRESET_TAG_FAILED_ACTION) == []
        )  # not drift: no tag-failed row
        assert [rec.getMessage().split(": ")[0] for rec in _layered_refusal_log(caplog)] == [
            f"layered search refused preset {pid}" for pid in (*plants, good)
        ]
        assert _refusal_alerts(caplog) == [
            f"the layered search refused preset {NONCONFORMING_ROW_ID}: {cause}",
            f"the layered search refused preset {NONCONFORMING_ROW_ID}: {cause}",
            f"the layered search refused preset {good[:12]}: {cause}",
        ]
