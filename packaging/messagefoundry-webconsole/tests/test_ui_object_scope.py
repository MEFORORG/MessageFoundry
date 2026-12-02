# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The console twins of the flag route and the alert-rules view answer by the caller's scope
(BACKLOG #1152, ASVS 8.2.2).

Each /ui route calls the JSON handler in-process, past that route's ``Depends`` gates, so a fix in
the handler reaches the console only if the console passes the caller's identity through. These
tests check that it does. ``tests/test_object_scope_flag_and_alert_rules.py`` covers the JSON side.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from _ui_clients import SAME_ORIGIN, auth_service, cookie_login, provision, ui_client
from fastapi import HTTPException

from messagefoundry.api.message_scope import CONNECTION_DENIED_DETAIL
from messagefoundry.api.models import ConnectionRow
from messagefoundry.auth import Role
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import AlertRule, AlertsSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.pipeline import Engine
from messagefoundry_webconsole.pages import connections as connection_pages


def _row(status: str, *, flagged: bool) -> ConnectionRow:
    return ConnectionRow.model_construct(
        role="destination",
        channel_id="IB_A",
        channel_name="IB_A",
        destination="OB_A",
        name="OB_A",
        status=status,
        flagged=flagged,
    )


def test_a_running_row_offers_the_toggle_and_a_draining_row_only_the_marker() -> None:
    """BACKLOG #2623: any row in the running graph takes the flag, code-first included. A draining
    outbound is no longer in it, so a toggle there could only be refused."""
    assert 'action="/ui/connections/OB_A/flag"' in str(
        connection_pages._flag_cell(_row("running", flagged=False))
    )
    draining = str(connection_pages._flag_cell(_row("draining", flagged=True)))
    assert "<form" not in draining and "flagged" in draining


async def _scoped(service: AuthService, username: str, role: Role, scope: list[str]) -> None:
    uid = await provision(service, username, [role.value])  # provision grants every channel
    await service.set_channel_scope(uid, scope, actor="test")


async def test_ui_flag_refuses_a_connection_outside_the_scope(engine: Engine) -> None:
    """With no graph loaded, a name inside the scope reaches the engine and gets its 409 notice. A
    name outside it gets the audited 403 first, so the answer no longer tells it which names the
    connections file holds."""
    service = await auth_service(engine)
    await _scoped(service, "dep", Role.DEPLOYMENT, ["IB_A"])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        refused = await c.post(
            "/ui/connections/IB_B/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert refused.status_code == 403, refused.text[:300]
        rows = await engine.store.list_audit(actor="dep", action="auth.channel_denied")
        assert [row["channel_id"] for row in rows] == ["IB_B"]
        # The control: the in-scope name passes the check and reaches the engine's own refusal.
        reached = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert reached.status_code == 200, reached.status_code
        assert len(await engine.store.list_audit(actor="dep", action="auth.channel_denied")) == 1


async def test_ui_flag_bad_direction_from_a_scoped_caller_is_the_audited_403(
    engine: Engine,
) -> None:
    """BACKLOG #3378: a direction other than inbound or outbound used to answer 404 before the JSON
    handler's scope check, so a scoped caller's probe wrote no denial row. It now gets the audited
    403 every other target outside its scope gets, naming the probed connection, even one its scope
    lists. An all-channels caller still gets the 404, with no denial row."""
    service = await auth_service(engine)
    await _scoped(service, "dep", Role.DEPLOYMENT, ["IB_A"])
    await provision(service, "wide", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        for name in ("IB_A", "IB_B"):
            r = await c.post(
                f"/ui/connections/{name}/flag",
                data={"direction": "sideways", "flagged": "true"},
                headers=SAME_ORIGIN,
            )
            assert r.status_code == 403, (name, r.status_code, r.text[:300])
            assert CONNECTION_DENIED_DETAIL in r.text, r.text[:300]
        rows = await engine.store.list_audit(actor="dep", action="auth.channel_denied")
        assert sorted(row["channel_id"] for row in rows) == ["IB_A", "IB_B"]
        # ADR 0150: a console denial names the browser's host, as the JSON route's does.
        assert all(row["client"] for row in rows), rows
        # The marker tells the IB_A row, an inbound the scope lists, from a request asked of the
        # wrong engine shard (docs/SECURITY.md).
        assert all(json.loads(row["detail"])["flag_direction_not_inbound"] is True for row in rows)
        # The control: the console's out-of-scope refusal for a good direction carries no marker.
        r = await c.post(
            "/ui/connections/IB_B/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert r.status_code == 403, r.text[:300]
        # An outbound direction reaches the JSON handler, which writes the marker itself.
        r = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "outbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert r.status_code == 403, r.text[:300]
        rows = await engine.store.list_audit(actor="dep", action="auth.channel_denied")
        details = [json.loads(row["detail"]) for row in rows]
        assert details.count({"channel": "IB_B"}) == 1, details
        marked = {"channel": "IB_A", "flag_direction_not_inbound": True}
        assert details.count(marked) == 2, details
    async with ui_client(engine, service) as c:
        await cookie_login(c, "wide")
        r = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "sideways", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert r.status_code == 404, r.text[:300]
        assert await engine.store.list_audit(actor="wide", action="auth.channel_denied") == []
    assert await engine.store.list_connection_flags() == set()


async def test_ui_flag_bad_name_from_a_scoped_caller_is_the_audited_403(engine: Engine) -> None:
    """BACKLOG #6638: the name was annotated, so a bad one answered 422 before the scope refusal and
    a scoped caller's probe wrote no denial row. It now gets the audited 403, whose row names no
    channel (BACKLOG #3031). The control: an all-channels caller still gets the 422, with no row."""
    service = await auth_service(engine)
    await _scoped(service, "dep", Role.DEPLOYMENT, ["IB_A"])
    await provision(service, "wide", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        r = await c.post(
            "/ui/connections/IB A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert r.status_code == 403, r.text[:300]
        assert CONNECTION_DENIED_DETAIL in r.text, r.text[:300]
        rows = await engine.store.list_audit(actor="dep", action="auth.channel_denied")
        assert [(row["channel_id"], json.loads(row["detail"])) for row in rows] == [
            (None, {"channel": None, "malformed_name": True})
        ]
    async with ui_client(engine, service) as c:
        await cookie_login(c, "wide")
        r = await c.post(
            "/ui/connections/IB A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
        assert r.status_code == 422, r.text[:300]
        assert await engine.store.list_audit(actor="wide", action="auth.channel_denied") == []
    assert await engine.store.list_connection_flags() == set()


async def test_ui_alerts_page_lists_only_rules_inside_the_scope(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The page shows each rule's connection, not its id, so the connection names are the markers.
    # A scoped caller sees only rules on names in inbound_names() (BACKLOG #3378), so a
    # stand-in runner declares both; the route reads only these attributes.
    graph = SimpleNamespace(inbound_names=lambda: frozenset({"IB_MINE", "IB_THEIRS"}))
    runner = SimpleNamespace(registry=graph, knows_outbound=lambda _name: False)
    monkeypatch.setattr(engine, "_registry_runner", runner)
    rules = AlertsSettings(
        rules=[AlertRule(connection="IB_MINE"), AlertRule(connection="IB_THEIRS")]
    )
    service = await auth_service(engine)
    await _scoped(service, "op", Role.OPERATOR, ["IB_MINE"])
    await provision(service, "wide", [Role.OPERATOR.value])
    async with ui_client(engine, service, alerts_settings=rules) as c:
        await cookie_login(c, "wide")
        page = (await c.get("/ui/alerts")).text
        assert "IB_MINE" in page and "IB_THEIRS" in page  # the control: both render
    async with ui_client(engine, service, alerts_settings=rules) as c:
        await cookie_login(c, "op")
        r = await c.get("/ui/alerts")
        assert r.status_code == 200
        scoped_page = r.text
        assert "IB_MINE" in scoped_page and "IB_THEIRS" not in scoped_page
    # BACKLOG #3403: the console load writes the JSON handler's count-only row, and only for the
    # caller it withheld a rule from.
    withheld = await engine.store.list_audit(action="alert_rules_withheld")
    assert [(row["actor"], json.loads(str(row["detail"]))) for row in withheld] == [
        ("op", {"shown": 1, "withheld": 1})
    ]
    # docs/SECURITY.md writes one row per load, not coalesced, because this page does not poll. A
    # poll hook here would write a row per tick, so it must coalesce the row first. The scoped
    # caller's page is the one that writes the row, so it is the page read here.
    assert "data-poll" not in scoped_page and "data-mf-fragment" not in scoped_page


async def test_ui_flag_names_the_fix_for_a_toggle_the_store_did_not_confirm(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2623: a toggle the store did not confirm is refused 503. The console names that fix,
    not ``flag_rejected``'s hint, which does not apply. A 503 used to escape the route as an error
    page."""
    from messagefoundry.pipeline.engine import ConnectionFlagNotRecorded

    async def _not_recorded(*_args: object, **_kwargs: object) -> None:
        raise ConnectionFlagNotRecorded("the store did not confirm this toggle")

    monkeypatch.setattr(engine, "set_connection_flag", _not_recorded)
    service = await auth_service(engine)
    await provision(service, "dep", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        r = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
    assert r.status_code == 200, r.text[:300]
    assert "The store did not confirm the change" in r.text
    assert "the store did not confirm this toggle" in r.text
    assert "running graph" not in r.text
    # A lost commit answer lands, and the toggle posts the opposite of what the row then shows, so a
    # bare retry would flip it back. The page sends the operator to read the flag first.
    assert "clicking it again would undo that" in r.text
    assert "Flag not changed" not in r.text
    assert "try again" not in r.text.lower()


def _add_flaggable_inbound(engine: Engine) -> None:
    """``IB_A`` in the running graph, the real flag path's precondition."""
    graph = Registry()
    graph.add_inbound(
        InboundConnection("IB_A", ConnectionSpec(ConnectorType.MLLP, {"port": 2579}), router="r")
    )
    graph.add_router("r", lambda m: [])
    engine.add_registry(graph)


async def test_ui_flag_tells_the_operator_a_stopping_engine_took_no_toggle(engine: Engine) -> None:
    """BACKLOG #2623: once the shutdown's drain has begun, a toggle gets the 409's page, whose hint
    has to fit this refusal as well as an unknown name."""
    _add_flaggable_inbound(engine)
    service = await auth_service(engine)
    await provision(service, "dep", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        await engine.drain_config_writes(0.1)
        r = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
    assert r.status_code == 200, r.text[:300]
    assert "Flag not changed" in r.text
    assert "the engine is stopping" in r.text
    assert "An engine that is stopping takes no toggle" in r.text


async def test_ui_flag_shows_the_not_confirmed_page_for_a_store_that_never_answers(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2623: a flag write the store never answers reaches the operator as the typed page,
    with the real engine path under the route. RED without the bound: the POST sits on the store
    until the request deadline answers JSON in the page's place. A commit cut off at the bound may
    still land, so the page must not read as nothing having happened."""

    async def _hung(*_args: object, **_kwargs: object) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(
        "messagefoundry.pipeline.engine.CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS", 0.05
    )
    monkeypatch.setattr(engine.store, "set_connection_flag", _hung)
    _add_flaggable_inbound(engine)
    service = await auth_service(engine)
    await provision(service, "dep", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        async with asyncio.timeout(5):
            r = await c.post(
                "/ui/connections/IB_A/flag",
                data={"direction": "inbound", "flagged": "true"},
                headers=SAME_ORIGIN,
            )
    assert r.status_code == 200, r.text[:300]
    assert "Flag change not confirmed" in r.text
    assert "the flag may or may not have changed" in r.text
    assert "may still land" in r.text


async def test_ui_flag_gives_another_503_no_not_confirmed_page(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3811: a 503 that is not the store's refusal is not given that refusal's page."""

    async def _other_503(*_args: object, **_kwargs: object) -> None:
        raise HTTPException(503, "some other unavailable")

    monkeypatch.setattr(engine, "set_connection_flag", _other_503)
    service = await auth_service(engine)
    await provision(service, "dep", [Role.DEPLOYMENT.value])
    async with ui_client(engine, service) as c:
        await cookie_login(c, "dep")
        r = await c.post(
            "/ui/connections/IB_A/flag",
            data={"direction": "inbound", "flagged": "true"},
            headers=SAME_ORIGIN,
        )
    assert r.status_code == 503, r.text[:300]
    assert "some other unavailable" in r.text
    assert "The store did not confirm the change" not in r.text
