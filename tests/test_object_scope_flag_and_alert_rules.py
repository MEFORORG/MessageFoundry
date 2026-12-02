# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Two connection-bearing routes answer a channel-scoped caller by its scope (BACKLOG #1152, ASVS 8.2.2).

* ``POST /connections/{name}/flag`` writes the store. Before this, its only gate was
  ``config:deploy``, so a DEPLOYMENT account scoped to one channel could flag any connection, and a
  200 against a 409 told it which names exist. It now gives the one
  refusal the per-name routes give (BACKLOG #2551, #2640) to every target outside the caller's scope.
* ``GET /alerts/rules`` returned every rule's ``connection`` and ``control_target``. It now withholds
  any rule that names a connection outside the caller's scope and, since BACKLOG #3378, any rule
  naming a name not in the loaded config's inbound_names() or that the runner also knows as an
  outbound, every ``restart_outbound`` rule, and every rule of an outbound-only event type.

NOT-DEPLOYED beta: each gap was one a first deployment would have carried, not a live exposure.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
from types import ModuleType, SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from starlette.requests import Request

from messagefoundry.api import app as app_module
from messagefoundry.api import create_app
from messagefoundry.api.message_scope import CONNECTION_DENIED_DETAIL
from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
from messagefoundry.auth import Role
from messagefoundry.auth.identity import ALL_CHANNELS, Identity
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AlertRule, AlertsSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.crypto import CipherError
from tests.test_audit_write import fake_pyodbc  # noqa: F401
from tests.test_channel_rbac import _add, _login, _probe, _service, engine  # noqa: F401
from tests.test_connection_audit_writes import toml_engine  # noqa: F401
from tests.test_dual_control_reload import _settle_unlanded

# The literal pins the client-visible text, which must name no reason (BACKLOG #2551).
_DENIED = {"detail": "not authorized for this connection"}


def test_denied_body_is_the_shared_constant() -> None:
    assert {"detail": CONNECTION_DENIED_DETAIL} == _DENIED


async def _user(service: AuthService, username: str, role: Role, scope: list[str]) -> None:
    await service.set_channel_scope(await _add(service, username, role), scope, actor="test")


async def _flag(
    c: httpx.AsyncClient, eng: Engine, h: dict[str, str], name: str, direction: str
) -> tuple[int, object, list[tuple[str, str | None]]]:
    return await _probe(
        c,
        eng,
        h,
        "POST",
        f"/connections/{name}/flag",
        json={"direction": direction, "flagged": True},
    )


async def test_flag_refuses_every_target_outside_the_callers_scope(
    toml_engine: Engine,  # noqa: F811
) -> None:
    """A scoped caller gets one answer, one body and one audit kind for every target it may not
    reach: an inbound outside its scope, the outbound its scope lists, either name on the other
    side, a name that exists nowhere, and one its scope lists that exists nowhere. None writes a
    flag or a ``connection_flag_set`` row."""
    service = await _service(toml_engine, admin_write_rate_limit=False)
    await _user(service, "scoped", Role.DEPLOYMENT, ["IB_GONE", "OB_TOML"])
    await _user(service, "own", Role.DEPLOYMENT, ["IB_TOML"])
    await _user(service, "wide", Role.DEPLOYMENT, [ALL_CHANNELS])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(toml_engine, auth=service)),
        base_url="http://t",
    ) as c:
        h = await _login(c, "scoped")
        targets = [
            ("IB_TOML", "inbound"),  # exists: a 200 before the fix
            ("OB_TOML", "outbound"),  # listed in the scope, but an outbound spans channels
            ("OB_TOML", "inbound"),
            ("IB_TOML", "outbound"),
            ("IB_NOPE", "inbound"),  # exists nowhere
            ("IB_GONE", "inbound"),  # listed in the scope, exists nowhere
        ]
        answers = set()
        for name, direction in targets:
            status, body, audit = await _flag(c, toml_engine, h, name, direction)
            assert (status, body) == (403, _DENIED), (name, direction, status, body)
            # The denial row names the probed name, so compare the actions across targets.
            assert ("auth.channel_denied", name) in audit, (name, direction, audit)
            answers.add(tuple(sorted(action for action, _ in audit)))
        assert len(answers) == 1, answers
        assert await toml_engine.store.list_connection_flags() == set()
        assert await toml_engine.store.list_audit(action="connection_flag_set") == []

        # The control: a caller scoped to the inbound flags it, and the write lands.
        status, body, audit = await _flag(
            c, toml_engine, await _login(c, "own"), "IB_TOML", "inbound"
        )
        assert status == 200, body
        assert ("connection_flag_set", "IB_TOML") in audit
        assert await toml_engine.store.list_connection_flags() == {("IB_TOML", "inbound")}

        # An all-channels caller is unchanged: 409 for a name the graph lacks, no denial row.
        hw = await _login(c, "wide")
        status, _, audit = await _flag(c, toml_engine, hw, "IB_NOPE", "inbound")
        assert status == 409
        assert not [a for a in audit if a[0] == "auth.channel_denied"], audit
        assert (await _flag(c, toml_engine, hw, "OB_TOML", "outbound"))[0] == 200


async def test_flag_direction_refusal_row_carries_its_marker(
    toml_engine: Engine,  # noqa: F811
) -> None:
    """BACKLOG #3378: a flag request refused for its direction can name an inbound inside the
    actor's own scope, which a wrong-engine-shard request does too. Its denial row carries
    ``flag_direction_not_inbound`` so the two are told apart. The control: an out-of-scope inbound
    refused with the right direction carries no marker. A direction that is neither side is the
    same audited 403, before any validation could answer 422 (BACKLOG #6638)."""
    service = await _service(toml_engine, admin_write_rate_limit=False)
    await _user(service, "own", Role.DEPLOYMENT, ["IB_TOML"])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(toml_engine, auth=service)),
        base_url="http://t",
    ) as c:
        h = await _login(c, "own")
        assert (await _flag(c, toml_engine, h, "IB_TOML", "outbound"))[:2] == (403, _DENIED)
        assert (await _flag(c, toml_engine, h, "IB_NOPE", "inbound"))[:2] == (403, _DENIED)
        assert (await _flag(c, toml_engine, h, "IB_TOML", "sideways"))[:2] == (403, _DENIED)
    rows = await toml_engine.store.list_audit(actor="own", action="auth.channel_denied")
    details = sorted(
        (json.loads(row["detail"]) for row in rows), key=lambda d: json.dumps(d, sort_keys=True)
    )
    marked = {"channel": "IB_TOML", "flag_direction_not_inbound": True}
    assert details == [{"channel": "IB_NOPE"}, marked, marked], details
    assert await toml_engine.store.list_connection_flags() == set()


async def _raw_flag(
    c: httpx.AsyncClient, eng: Engine, h: dict[str, str], name: str, content: bytes
) -> tuple[int, list[tuple[str, str | None]]]:
    """A flag request with a raw body, its status and the audit rows it wrote."""
    latest = await eng.store.list_audit(limit=1)
    last_id = latest[0]["id"] if latest else 0
    r = await c.post(
        f"/connections/{name}/flag",
        headers={**h, "content-type": "application/json"},
        content=content,
    )
    rows = [row for row in await eng.store.list_audit(limit=50) if row["id"] > last_id]
    return r.status_code, [(row["action"], row["channel_id"]) for row in rows]


async def test_flag_scope_refusal_runs_before_request_validation(
    toml_engine: Engine,  # noqa: F811
) -> None:
    """BACKLOG #6638: a channel-scoped caller's malformed request is the audited 403, not an
    unaudited 422. That covers an empty body, a body that is not an object, a direction that is not
    a string, a missing direction, and a name that fails the connection-name rule, whose row names
    no channel. The control: an all-channels caller still gets the 422 for each, with no denial
    row, and a scoped caller's well-formed request on its own inbound with a bad ``flagged`` is a
    422, since nothing there is refused. A body sent as ``application/json`` that does not parse is
    refused by FastAPI before any dependency runs, so it stays an unaudited 422 for every caller;
    pinned here so a change to that is seen. A body sent as any other type is not parsed, so a
    scoped caller gets the audited 403 for it, and its row carries no direction marker, since its
    direction was never read (BACKLOG #6638)."""
    service = await _service(toml_engine, admin_write_rate_limit=False)
    await _user(service, "own", Role.DEPLOYMENT, ["IB_TOML"])
    await _user(service, "wide", Role.DEPLOYMENT, [ALL_CHANNELS])
    cases = [
        ("IB_TOML", b""),
        ("IB_TOML", b'{"direction": 7, "flagged": true}'),
        ("IB_TOML", b'{"flagged": true}'),
        ("IB_TOML", b"[]"),
        ("IB-%20BAD", b'{"direction": "inbound", "flagged": true}'),
    ]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(toml_engine, auth=service)),
        base_url="http://t",
    ) as c:
        h = await _login(c, "own")
        for name, content in cases:
            status, audit = await _raw_flag(c, toml_engine, h, name, content)
            assert status == 403, (name, content)
            assert [a for a in audit if a[0] == "auth.channel_denied"], (name, content, audit)
        status, audit = await _raw_flag(
            c, toml_engine, h, "IB_TOML", b'{"direction": "inbound", "flagged": "maybe"}'
        )
        assert status == 422
        assert not [a for a in audit if a[0] == "auth.channel_denied"], audit
        status, audit = await _raw_flag(c, toml_engine, h, "IB_NOPE", b"{not json")
        assert status == 422
        assert not [a for a in audit if a[0] == "auth.channel_denied"], audit
        # A body not sent as JSON is not parsed, so it names no direction: refused for a scoped
        # caller, and the framework's 422 for an all-channels one.
        good = b'{"direction": "inbound", "flagged": true}'
        plain = {"content-type": "text/plain"}
        r = await c.post("/connections/IB_TOML/flag", headers={**h, **plain}, content=good)
        assert r.status_code == 403, r.text
        # A type that looks like +json but that FastAPI does not read as JSON, with a body that
        # does not parse: the audited 403, never a 500 (BACKLOG #6638).
        odd = {"content-type": "application/x/y+json"}
        r = await c.post("/connections/IB_TOML/flag", headers={**h, **odd}, content=b"{not json")
        assert r.status_code == 403, r.text
        hw = await _login(c, "wide")
        r = await c.post("/connections/IB_TOML/flag", headers={**hw, **plain}, content=good)
        assert r.status_code == 422, r.text
        for name, content in cases:
            status, audit = await _raw_flag(c, toml_engine, hw, name, content)
            assert status == 422, (name, content)
            assert not [a for a in audit if a[0] == "auth.channel_denied"], audit
    # The malformed name's row names no channel (BACKLOG #3031), and its direction is inbound,
    # so it carries no direction marker. The four bad bodies name no inbound direction, so each of
    # those rows carries the marker. The text/plain and application/x/y+json bodies were never
    # read, so their direction is unknown and their rows carry no marker (BACKLOG #6638).
    rows = await toml_engine.store.list_audit(actor="own", action="auth.channel_denied")
    details = [json.loads(row["detail"]) for row in rows]
    assert len(details) == 7, details
    assert [d for d in details if d.get("malformed_name") is True] == [
        {"channel": None, "malformed_name": True}
    ], details
    marked = {"channel": "IB_TOML", "flag_direction_not_inbound": True}
    assert details.count(marked) == 4, details
    assert details.count({"channel": "IB_TOML"}) == 2, details
    assert await toml_engine.store.list_connection_flags() == set()


async def test_flag_with_no_graph_checks_the_scope_first(engine: Engine) -> None:  # noqa: F811
    """With no registry runner the scope still decides first: a name outside it gets the audited
    403, and a name inside it reaches the engine, which refuses it 409 for its own reason."""
    assert engine.registry_runner is None
    service = await _service(engine)
    await _user(service, "scoped", Role.DEPLOYMENT, ["IB_A"])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(engine, auth=service)),
        base_url="http://t",
    ) as c:
        h = await _login(c, "scoped")
        status, body, audit = await _flag(c, engine, h, "IB_B", "inbound")
        assert (status, body) == (403, _DENIED)
        assert ("auth.channel_denied", "IB_B") in audit
        status, _, audit = await _flag(c, engine, h, "IB_A", "inbound")
        assert status == 409
        assert not [a for a in audit if a[0] == "auth.channel_denied"], audit


#: The ``"*"`` rule is of an inbound-only type, so a scoped caller sees it; a ``"*"`` rule of a type
#: an outbound can raise is withheld (BACKLOG #3378, #8390 item 14).
_RULES = AlertsSettings(
    rules=[
        AlertRule(id="all", event_type="sandbox_worker_refused", connection="*"),
        AlertRule(id="mine", connection="IB_A"),
        AlertRule(id="theirs", connection="IB_B"),
        AlertRule(id="glob", connection="IB_*"),
        AlertRule(id="question", connection="IB_?"),
        AlertRule(
            id="mine-targets-out",
            event_type="connection_stopped",
            connection="IB_A",
            control_action="restart_outbound",
            control_target="OB_X",
        ),
        AlertRule(
            id="mine-targets-mine",
            event_type="connection_stopped",
            connection="IB_A",
            control_action="restart_inbound",
            control_target="IB_A",
        ),
    ]
)


#: What the caller scoped to ``IB_A`` reads of ``_RULES``: ``(id, connection, control_target)``.
_SCOPED_SHOWN = [(None, "*", None), (None, "IB_A", None), (None, "IB_A", "IB_A")]

#: The inbounds the stand-in graph below declares, for the tests built on ``_RULES``.
_GRAPH = ("IB_A", "IB_B")


def _attach_graph(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    inbounds: tuple[str, ...] = _GRAPH,
    outbounds: tuple[str, ...] = (),
) -> None:
    """Give ``engine`` a stand-in runner whose graph declares ``inbounds`` and ``outbounds``, since
    ``GET /alerts/rules`` shows a scoped caller only rules on in-scope names in ``inbound_names()``
    that the runner does not also know as outbounds (BACKLOG #3378). Of the runner, that route
    reads only ``registry.inbound_names()`` and ``knows_outbound``. ``monkeypatch`` restores the
    engine's own (None) runner before the engine fixture stops it, as long as the test names
    ``engine`` first."""
    registry = SimpleNamespace(inbound_names=lambda: frozenset(inbounds))
    stub = SimpleNamespace(registry=registry, knows_outbound=lambda name: name in outbounds)
    monkeypatch.setattr(engine, "_registry_runner", stub)


async def test_alert_rules_withhold_any_rule_naming_the_estate_outside_the_scope(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A scoped caller sees a rule only when its ``connection`` is ``*`` or a name in its scope and
    its ``control_target`` is unset or in its scope; the graph declares ``IB_B`` too, so its rule
    is withheld by the scope test, not the inbound one (BACKLOG #3378 adds that test and withholds
    every ``restart_outbound`` rule). An all-channels caller sees every rule."""
    _attach_graph(engine, monkeypatch)
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    await _user(service, "empty", Role.OPERATOR, [])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=_RULES)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:

        async def shown(username: str) -> list[tuple[str | None, str, str | None]]:
            r = await c.get("/alerts/rules", headers=await _login(c, username))
            assert r.status_code == 200, r.text
            return [
                (rule["id"], rule["connection"], rule["control_target"])
                for rule in r.json()["rules"]
            ]

        assert await shown("wide") == [(r.id, r.connection, r.control_target) for r in _RULES.rules]
        # A scoped caller reads no rule's free-text id (BACKLOG #3378), so the rules are told apart
        # by the two fields the filter reads.
        assert await shown("scoped") == _SCOPED_SHOWN
        # An unprovisioned operator still sees the rule that names nobody.
        assert await shown("empty") == [(None, "*", None)]


async def test_alert_rules_id_cannot_name_a_connection_outside_the_scope(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3378: a rule's id is free text, so an in-scope rule can carry an out-of-scope name
    in its label. A scoped caller reads the rule with a null id, and no byte of the answer holds
    that name. The control: an all-channels caller reads the id whole."""
    _attach_graph(engine, monkeypatch)
    rules = AlertsSettings(rules=[AlertRule(id="page OB_SECRET on IB_A", connection="IB_A")])
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        wide = await c.get("/alerts/rules", headers=await _login(c, "wide"))
        assert [r["id"] for r in wide.json()["rules"]] == ["page OB_SECRET on IB_A"]
        # BACKLOG #6638: a null id says whether it was withheld or the rule has none.
        assert [r["id_withheld"] for r in wide.json()["rules"]] == [False]
        scoped = await c.get("/alerts/rules", headers=await _login(c, "scoped"))
        assert scoped.status_code == 200, scoped.text
        assert [(r["id"], r["connection"]) for r in scoped.json()["rules"]] == [(None, "IB_A")]
        assert [r["id_withheld"] for r in scoped.json()["rules"]] == [True]
        assert "OB_SECRET" not in scoped.text
    # The rule itself is shown, so nothing was withheld and no count row is written.
    assert await engine.store.list_audit(action="alert_rules_withheld") == []


async def test_alert_rules_withhold_an_outbound_the_scope_lists(
    toml_engine: Engine,  # noqa: F811
) -> None:
    """BACKLOG #3378 item 4, owner ruling 2026-11-04 ("part 4 stays strict"): a scope that lists an
    outbound by name still sees no rule naming it, as ``connection`` or as ``control_target``, as
    the flag route refuses that outbound. The control: the in-scope inbound's own rule shows, and an
    all-channels caller reads every rule."""
    rules = AlertsSettings(
        rules=[
            AlertRule(id="in", connection="IB_TOML"),
            AlertRule(id="out", connection="OB_TOML"),
            AlertRule(
                id="in-targets-out",
                event_type="connection_stopped",
                connection="IB_TOML",
                control_action="restart_outbound",
                control_target="OB_TOML",
            ),
            # Withheld by the graph's sides alone: the action names the inbound side.
            AlertRule(
                id="in-inbound-action-targets-out",
                event_type="connection_stopped",
                connection="IB_TOML",
                control_action="restart_inbound",
                control_target="OB_TOML",
            ),
        ]
    )
    service = await _service(toml_engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_TOML", "OB_TOML"])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(toml_engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:

        async def shown(username: str) -> list[tuple[str, str | None]]:
            r = await c.get("/alerts/rules", headers=await _login(c, username))
            assert r.status_code == 200, r.text
            return [(rule["connection"], rule["control_target"]) for rule in r.json()["rules"]]

        assert await shown("wide") == [
            ("IB_TOML", None),
            ("OB_TOML", None),
            ("IB_TOML", "OB_TOML"),
            ("IB_TOML", "OB_TOML"),
        ]
        assert await shown("scoped") == [("IB_TOML", None)]
    # The withheld count covers these rules too, so the read that withheld three writes one row.
    rows = await toml_engine.store.list_audit(action="alert_rules_withheld")
    assert len(rows) == 1, rows
    assert json.loads(str(rows[0]["detail"])) == {"shown": 1, "withheld": 3}


async def test_alert_rules_withhold_a_name_on_both_sides(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3378 item 4: a name the graph declares as both an inbound and an outbound is
    withheld from a scope that lists it, as ``connection`` and as ``control_target``, since a rule
    on it can match the outbound's events. A ``restart_outbound`` rule is withheld too, a ``"*"``
    rule with no target included. The control: the same names on an inbound-only graph show, and
    the in-scope inbound's own rule shows on both."""
    _attach_graph(engine, monkeypatch, inbounds=("IB_A", "SHARED"), outbounds=("SHARED",))
    rules = AlertsSettings(
        rules=[
            # A type both sides raise, so only the name decides (an outbound-only type is
            # withheld on its own; see the next tests).
            AlertRule(id="buildup", event_type="queue_buildup", connection="SHARED"),
            *(
                AlertRule(
                    id=f"in-{action}",
                    event_type="connection_stopped",
                    connection="IB_A",
                    control_action=action,
                    control_target="SHARED",
                )
                for action in ("restart_outbound", "restart_inbound")
            ),
            AlertRule(
                id="any-outbound",
                event_type="message_stall",
                connection="*",
                control_action="restart_outbound",
            ),
            AlertRule(id="mine", connection="IB_A"),
        ]
    )
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A", "SHARED"])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "scoped")

        async def shown() -> list[tuple[str, str | None]]:
            r = await c.get("/alerts/rules", headers=h)
            assert r.status_code == 200, r.text
            return [(rule["connection"], rule["control_action"]) for rule in r.json()["rules"]]

        assert await shown() == [("IB_A", None)]
        _attach_graph(engine, monkeypatch, inbounds=("IB_A", "SHARED"))
        assert await shown() == [
            ("SHARED", None),
            ("IB_A", "restart_inbound"),
            ("IB_A", None),
        ]


def test_every_alert_event_type_and_control_action_has_a_side() -> None:
    """BACKLOG #3378: ``GET /alerts/rules`` reads each rule's event type and action through these
    maps, and withholds an unclassified one from a scoped caller. Pinning the key sets to the
    settings' own sets makes a new type or action a red test here, not a silent withhold."""
    from messagefoundry.config import settings

    assert set(app_module._ALERT_EVENT_SIDE) == settings._ALERT_EVENT_TYPES
    assert set(app_module._CONTROL_ACTION_SIDE) == settings._ALERT_CONTROL_ACTIONS
    assert set(app_module._ALERT_EVENT_SIDE.values()) <= {"outbound", "inbound", "both", "none"}


async def test_alert_rules_withhold_an_outbound_only_event_type(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3378 item 4: a rule whose event type only an outbound raises is an outbound rule, so
    a scoped caller does not see it, a ``"*"`` rule or one on its own inbound alike. The controls: a
    ``"*"`` rule of an inbound-only type, and a rule of a type both sides raise on its own inbound,
    show; an all-channels caller reads every rule."""
    _attach_graph(engine, monkeypatch)
    rules = AlertsSettings(
        rules=[
            AlertRule(id="stall", event_type="message_stall", connection="*"),
            AlertRule(id="error", event_type="connection_error", connection="*"),
            AlertRule(id="mine-stall", event_type="message_stall", connection="IB_A"),
            AlertRule(id="sandbox", event_type="sandbox_worker_refused", connection="*"),
            AlertRule(id="mine-buildup", event_type="queue_buildup", connection="IB_A"),
        ]
    )
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        for username, expected in (
            ("scoped", [("sandbox_worker_refused", "*"), ("queue_buildup", "IB_A")]),
            ("wide", [(r.event_type, r.connection) for r in rules.rules]),
        ):
            r = await c.get("/alerts/rules", headers=await _login(c, username))
            assert r.status_code == 200, r.text
            got = [(x["event_type"], x["connection"]) for x in r.json()["rules"]]
            assert got == expected, username


async def test_alert_rules_withhold_a_star_rule_an_outbound_can_raise(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3378 item 4, the ``"*"`` rule (#8390 item 14): a ``"*"`` rule fires for every
    connection, outbounds included, so one of a type both sides raise, or of ``"any"``, matches
    outbound events and is withheld from a scoped caller. The controls: a ``"*"`` rule of an
    inbound-only type, or of a type keyed on no connection, shows, and so does a rule of a type
    both sides raise, or ``"any"``, on the caller's own inbound; an all-channels caller reads every
    rule."""
    _attach_graph(engine, monkeypatch)
    rules = AlertsSettings(
        rules=[
            AlertRule(id="stopped", event_type="connection_stopped", connection="*"),
            AlertRule(id="cert", event_type="cert_expiry", connection="*"),
            AlertRule(id="any", connection="*"),
            AlertRule(
                id="restart",
                event_type="connection_stopped",
                connection="*",
                control_action="restart_inbound",
            ),
            AlertRule(id="sandbox", event_type="sandbox_worker_refused", connection="*"),
            AlertRule(id="storage", event_type="storage_threshold", connection="*"),
            AlertRule(id="mine-stopped", event_type="connection_stopped", connection="IB_A"),
            AlertRule(id="mine-any", connection="IB_A"),
        ]
    )
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        for username, expected in (
            (
                "scoped",
                [
                    ("sandbox_worker_refused", "*"),
                    ("storage_threshold", "*"),
                    ("connection_stopped", "IB_A"),
                    ("any", "IB_A"),
                ],
            ),
            ("wide", [(r.event_type, r.connection) for r in rules.rules]),
        ):
            r = await c.get("/alerts/rules", headers=await _login(c, username))
            assert r.status_code == 200, r.text
            got = [(x["event_type"], x["connection"]) for x in r.json()["rules"]]
            assert got == expected, username


async def test_alert_rules_withhold_an_unclassified_event_type_or_action(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3378: an event type or control action with no side recorded is withheld from a
    scoped caller, so a new one fails closed until it is classified. The control: with both
    classified, the same rules show."""
    _attach_graph(engine, monkeypatch)
    rules = AlertsSettings(
        rules=[
            AlertRule(id="stopped", event_type="connection_stopped", connection="IB_A"),
            AlertRule(
                id="restart",
                event_type="queue_buildup",
                connection="IB_A",
                control_action="restart_inbound",
            ),
        ]
    )
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        h = await _login(c, "scoped")

        async def shown() -> list[str]:
            r = await c.get("/alerts/rules", headers=h)
            assert r.status_code == 200, r.text
            return [x["event_type"] for x in r.json()["rules"]]

        assert await shown() == ["connection_stopped", "queue_buildup"]
        monkeypatch.setattr(app_module, "_ALERT_EVENT_SIDE", {}, raising=False)
        monkeypatch.setattr(app_module, "_CONTROL_ACTION_SIDE", {}, raising=False)
        assert await shown() == []


async def test_alert_rules_with_no_graph_show_a_scoped_caller_no_named_rule(
    engine: Engine,  # noqa: F811
) -> None:
    """BACKLOG #3378 item 4: with no graph loaded no name is known to be an inbound, so a scoped
    caller sees no rule that names a connection, even one on a name its scope lists. A ``"*"`` rule
    of an inbound-only type still shows, and a ``"*"`` rule of ``"any"`` does not (BACKLOG #8390
    item 14). The control: an all-channels caller reads every rule."""
    assert engine.registry_runner is None
    rules = AlertsSettings(
        rules=[
            AlertRule(id="all", event_type="sandbox_worker_refused", connection="*"),
            AlertRule(id="mine", connection="IB_A"),
            AlertRule(id="ob", connection="OB_X"),
            # A "*" rule of "any" is withheld with no graph too (BACKLOG #8390 item 14).
            AlertRule(id="any", connection="*"),
        ]
    )
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A", "OB_X"])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        for username, expected in (("scoped", ["*"]), ("wide", ["*", "IB_A", "OB_X", "*"])):
            r = await c.get("/alerts/rules", headers=await _login(c, username))
            assert r.status_code == 200, r.text
            assert [rule["connection"] for rule in r.json()["rules"]] == expected, username


async def test_alert_rules_withhold_an_in_scope_name_the_graph_lacks(
    toml_engine: Engine,  # noqa: F811
) -> None:
    """BACKLOG #3378 item 4: a name the scope lists but the loaded graph does not declare, here one
    that exists nowhere, is withheld as
    ``connection`` and as ``control_target``, as the flag route refuses it. The control: the
    in-scope inbound's own rule shows."""
    rules = AlertsSettings(
        rules=[
            AlertRule(id="in", connection="IB_TOML"),
            AlertRule(id="gone", connection="IB_GONE"),
            AlertRule(
                id="in-targets-gone",
                event_type="connection_stopped",
                connection="IB_TOML",
                control_action="restart_inbound",
                control_target="IB_GONE",
            ),
        ]
    )
    service = await _service(toml_engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_TOML", "IB_GONE"])
    app = create_app(toml_engine, auth=service, alerts_settings=rules)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.get("/alerts/rules", headers=await _login(c, "scoped"))
        assert r.status_code == 200, r.text
        assert [(x["connection"], x["control_target"]) for x in r.json()["rules"]] == [
            ("IB_TOML", None)
        ]


async def test_alert_rules_read_that_withholds_writes_one_count_only_audit_row(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3403: a read that withholds at least one rule writes ``alert_rules_withheld``, naming
    the counts shown and withheld and no rule's contents. A read that withholds nothing writes none,
    even a channel-scoped one. No read writes ``auth.channel_denied``."""
    _attach_graph(engine, monkeypatch)
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    await _user(service, "empty", Role.OPERATOR, [])
    await _user(service, "wide", Role.OPERATOR, [ALL_CHANNELS])
    app = create_app(engine, auth=service, alerts_settings=_RULES)
    # The same scoped caller against rules its scope fully covers withholds nothing.
    covered = create_app(
        engine,
        auth=service,
        alerts_settings=AlertsSettings(
            rules=[
                AlertRule(id="all", event_type="sandbox_worker_refused", connection="*"),
                AlertRule(id="mine", connection="IB_A"),
            ]
        ),
    )
    async with (
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=covered), base_url="http://t"
        ) as c_covered,
    ):

        async def withheld_rows(username: str, client: httpx.AsyncClient = c) -> list[Any]:
            h = await _login(client, username)
            latest = await engine.store.list_audit(limit=1)
            last_id = latest[0]["id"] if latest else 0
            assert (await client.get("/alerts/rules", headers=h)).status_code == 200
            rows = [r for r in await engine.store.list_audit(limit=50) if r["id"] > last_id]
            assert not [r for r in rows if r["action"] == "auth.channel_denied"], rows
            return [r for r in rows if r["action"] == "alert_rules_withheld"]

        total = len(_RULES.rules)
        for username, shown in (("scoped", 3), ("empty", 1)):
            rows = await withheld_rows(username)
            assert len(rows) == 1, rows
            row = rows[0]
            assert row["actor"] == username
            assert row["channel_id"] is None
            assert json.loads(str(row["detail"])) == {"shown": shown, "withheld": total - shown}
        assert await withheld_rows("wide") == []
        assert await withheld_rows("scoped", c_covered) == []


async def _read_rules_while_the_row_raises(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> httpx.Response:
    """``GET /alerts/rules`` as a scoped caller, with the ``alert_rules_withheld`` write raising
    ``error`` and every other audit write landing."""
    _attach_graph(engine, monkeypatch)
    service = await _service(engine)
    await _user(service, "scoped", Role.OPERATOR, ["IB_A"])
    app = create_app(engine, auth=service, alerts_settings=_RULES)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "scoped")
        real = service.store.record_audit

        async def refuse(action: str, **kwargs: Any) -> None:
            if action == "alert_rules_withheld":
                raise error
            await real(action, **kwargs)

        monkeypatch.setattr(service.store, "record_audit", refuse)
        return await c.get("/alerts/rules", headers=h)


def _assert_answered_and_logged(
    r: httpx.Response, caplog: pytest.LogCaptureFixture, error: type[Exception]
) -> None:
    assert r.status_code == 200, r.text
    assert [
        (rule["id"], rule["connection"], rule["control_target"]) for rule in r.json()["rules"]
    ] == _SCOPED_SHOWN
    [lost] = [rec for rec in caplog.records if "its audit row failed" in rec.getMessage()]
    assert lost.levelno == logging.ERROR
    assert f"showed 3 and withheld {len(_RULES.rules) - 3} rules" in lost.getMessage()
    assert lost.exc_info is not None and isinstance(lost.exc_info[1], error)


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError,
        CipherError,
        sqlite3.InterfaceError,
        sqlite3.OperationalError,
        *AUDIT_WRITE_DEFECTS,
    ],
)
async def test_alert_rules_withheld_row_is_fail_soft(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: type[Exception],
) -> None:
    """BACKLOG #3403: the row is written fail-soft. A store refusal (``RuntimeError``, or a
    sqlite3 error, ``InterfaceError`` among them), a cipher fault and a defect in the write all
    leave the narrowed answer standing and log the loss at ERROR with the row's counts and its
    traceback. A 500 would tell a scoped caller that hidden rules exist."""
    r = await _read_rules_while_the_row_raises(engine, monkeypatch, error("refused"))
    _assert_answered_and_logged(r, caplog, error)


@pytest.mark.parametrize("name", ["Error", "InterfaceError", "DatabaseError"])
async def test_alert_rules_withheld_row_survives_a_pyodbc_fault(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fake_pyodbc: ModuleType,  # noqa: F811
    name: str,
) -> None:
    """BACKLOG #3403: pyodbc raises its ``Error`` root for a SQL Server deadlock victim and its
    ``InterfaceError`` for a failed re-login. Either one during the row's write still leaves the
    narrowed answer standing, as main serves the read. pyodbc is optional, so a stand-in module
    with its error tree takes its place here."""
    error = cast(type[Exception], getattr(fake_pyodbc, name))
    r = await _read_rules_while_the_row_raises(engine, monkeypatch, error("40001"))
    _assert_answered_and_logged(r, caplog, error)


async def test_alert_rules_withheld_row_fault_outside_the_catch_set_is_a_500(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3403: the catch set is not every ``Exception``. A fault no store refusal raises,
    such as a ``TypeError`` from a wrong argument, escapes as a 500 rather than being logged as a
    lost row."""
    r = await _read_rules_while_the_row_raises(engine, monkeypatch, TypeError("PROBE: a bug"))
    assert r.status_code == 500


async def test_alert_rules_withheld_row_cancelled_mid_write_is_logged(
    engine: Engine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3403: a cancel that lands while the row is being written waits a bounded time for
    it. A row that still does not land is logged at ERROR with its counts, actor and client, and
    with no rule's contents."""
    service = await _service(engine)
    app = create_app(engine, auth=service, alerts_settings=_RULES)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def held(action: str, **_kw: Any) -> None:
        entered.set()
        await release.wait()
        raise RuntimeError("PROBE: the store is closed")

    monkeypatch.setattr(service.store, "record_audit", held)
    monkeypatch.setattr(app_module, "_ROW_CANCEL_WAIT_SECONDS", 0.05)
    request = Request({"type": "http", "app": app, "client": ("10.0.0.9", 5), "headers": []})
    identity = cast(Identity, SimpleNamespace(username="scoped"))
    with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
        task = asyncio.create_task(app_module._audit_alert_rules_withheld(request, identity, 3, 2))
        try:
            await asyncio.wait_for(entered.wait(), 5.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            release.set()  # the write left running now meets the closed store
            await _settle_unlanded()
    [lost] = [r for r in caplog.records if "after its operation was cancelled" in r.getMessage()]
    message = lost.getMessage()
    assert "action=alert_rules_withheld actor=scoped" in message
    assert '"shown": 3' in message and '"withheld": 2' in message
    assert "client=10.0.0.9" in message
    assert "IB_" not in message and "OB_X" not in message
