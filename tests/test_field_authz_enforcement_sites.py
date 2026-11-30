# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""End-to-end pin for every field-level redaction site (ASVS 8.1.2).

``docs/SECURITY.md`` states that the same disposition text gates on ``messages:view_summary`` on
**every** surface that returns it, and names eleven. The map-level guards
(``tests/test_field_authz.py``, ``tests/test_security_doc_drift.py``) prove the POLICY is complete and
documented; they cannot prove it is APPLIED — a future PHI-bearing route that forgets the
``redact_unauthorized`` call passes all of them, because ``redact_unauthorized`` fails **open**.

So this hits each of those surfaces over HTTP with a caller who lacks the unlocking permission and
asserts every documented gated property comes back ``null``. Three callers are needed, which is itself
the point:

* **Viewer** (``monitoring:read`` + ``messages:read``) covers the five ``messages:read`` surfaces;
* a **custom role** holding ``messages:view_raw`` *without* ``messages:view_summary`` covers
  ``GET /messages/{id}``. Minting refuses that role since vault BACKLOG #1187, so the fixture
  lifts the rule (see ``tests/_role_pairing.py``) to prove the route redaction holds as a second
  line (``view_raw`` is not a superset of ``view_summary``);
* a **custom role** holding ``monitoring:diagnose`` *without* ``messages:view_summary`` covers
  ``GET /alerts/active`` (BACKLOG #2443), since no built-in role holds that split.

Synthetic HL7 only — the MRN and name below are invented.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.api.field_authz import PHI_FIELDS
from messagefoundry.api.models import MessageDetail
from messagefoundry.auth import Role
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.permissions import Permission
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, Registry, build_outbound_connection, env
from messagefoundry.pipeline import Engine
from messagefoundry.store import MessageStatus
from tests._admin_account import create_local_user_chosen
from tests._role_pairing import bypass_view_raw_pairing_rule

PW = "a-strong-test-passphrase"  # >= 15 chars, satisfies the ASVS password policy


#: Synthetic ADT — invented MRN/name, never real PHI.
ADT = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSGSEED|P|2.5.1\rPID|1||MRN9001^^^H^MR||DOE^JANE\r"

#: The surfaces the doc names, each with the caller that can reach it. ``{mid}`` is the seeded
#: message id and ``{preset}`` that caller's own saved preset (layered search is owner-scoped).
_SURFACES: tuple[tuple[str, str], ...] = (
    ("/dead-letters", "viewer"),
    ("/messages", "viewer"),
    ("/messages/search?field_path=PID-3", "viewer"),
    ("/messages/{mid}", "rawonly"),
    ("/messages/{eid}", "rawonly"),  # the ERROR-disposition row carries MessageDetail.error
    # The DEAD-lettered message. Its detail is the ONLY surface on which OutboxInfo.last_error is
    # non-null, so without this row that (model, property) pair had ZERO coverage: neutering
    # redact_unauthorized for OutboxInfo alone left the whole suite green while a view_raw-without-
    # view_summary caller received outbox[].last_error in full.
    ("/messages/{did}", "rawonly"),
    ("/messages/{mid}/responses", "viewer"),
    ("/search/layered?presets={preset}", "viewer"),
    # BACKLOG #2443: the event log and the alert list. Their routes need only monitoring:*, so the
    # reason is gated on its own. No built-in role holds monitoring:diagnose without view_summary,
    # so the alert list is reached by a custom role, as the detail open is above.
    ("/events", "viewer"),
    ("/connections/IB_SEED/events", "viewer"),
    ("/alerts/active", "diagonly"),
    # BACKLOG #2443 step 4: the connections dashboard. Its route needs only monitoring:read, so a
    # failed connection's error is gated on its own; the seed starts one outbound that cannot build.
    ("/connections", "viewer"),
    # And the same error for one connection on its metadata route.
    ("/connections/OB_BROKEN/metadata", "viewer"),
)

#: Every property the doc's read table gates, flattened — what must be null for a caller without
#: ``messages:view_summary``. Derived from the map so a new gated property is checked automatically.
_GATED_PROPERTIES = {prop for props in PHI_FIELDS.values() for prop in props}

#: The same map keyed on ``(model, property)`` PAIRS. The flattened name set above cannot express
#: coverage: ``last_error`` is "covered" by ``DeadLetterRow.last_error`` on ``/dead-letters`` while
#: ``OutboxInfo.last_error`` is never exercised, which is exactly how the anti-vacuity guard passed
#: over an uncovered row.
_GATED_PAIRS = frozenset(
    (cls.__name__, prop) for cls, props in PHI_FIELDS.items() for prop in props
)

#: ``{frozenset(field names): model name}`` — every mapped model's field set is distinct, so a JSON
#: object can be attributed to its model by signature. Asserted, not assumed.
_MODEL_SIGNATURES: dict[frozenset[str], str] = {
    frozenset(cls.model_fields): cls.__name__ for cls in PHI_FIELDS
}


#: The one top-level ``MessageDetail`` property the PROCESSED seed row cannot carry: it has no error
#: text. The route-tier test expects every other property ``PHI_FIELDS`` gates on that model to be
#: set on both rows it opens. So a property added to the map is checked there: the seed must set
#: it on both rows, or it must be named here.
_UNSET_ON_THE_PROCESSED_ROW = frozenset({"error"})


def _attributed(node: object) -> list[tuple[str, dict[str, object]]]:
    """``(model name, object)`` for every JSON object in ``node`` whose field names match a mapped
    model's signature. The one place a response object is attributed to its model."""
    return [
        (model, obj)
        for obj in _objects(node)
        if (model := _MODEL_SIGNATURES.get(frozenset(obj))) is not None
    ]


def _attributed_pairs(node: object) -> set[tuple[str, str]]:
    """``{(model, property)}`` for every gated property that came back NON-null in ``node``."""
    return {
        (model, prop)
        for model, obj in _attributed(node)
        for cls_name, prop in _GATED_PAIRS
        if cls_name == model and obj.get(prop) is not None
    }


def _present(node: object) -> Counter[str]:
    """Per mapped model, how many of its objects ``node`` holds."""
    return Counter(model for model, _obj in _attributed(node))


def _carrying(node: object) -> Counter[str]:
    """Per mapped model, how many of its objects in ``node`` hold a non-null gated property."""
    return Counter(
        model
        for model, obj in _attributed(node)
        if any(obj.get(prop) is not None for cls_name, prop in _GATED_PAIRS if cls_name == model)
    )


@dataclass(frozen=True)
class _Seed:
    engine: Engine
    service: AuthService
    message_id: str
    error_message_id: str
    dead_message_id: str
    presets: dict[str, str]


def _objects(node: object) -> list[dict[str, object]]:
    """Every JSON object nested anywhere in a decoded response body."""
    found: list[dict[str, object]] = []
    if isinstance(node, dict):
        found.append(node)
        for value in node.values():
            found.extend(_objects(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(_objects(value))
    return found


@pytest.fixture
async def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Seed]:
    """An engine holding one message with a summary, an error, metadata, a captured reply and a
    dead-lettered delivery — so every gated property has a non-null value to withhold."""
    bypass_view_raw_pairing_rule(monkeypatch)
    engine = await Engine.create(
        tmp_path / "field_authz_sites.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        # require_mfa=False: this is a redaction test, not an MFA test — the step-up surfaces
        # (/messages/search, /search/layered) must not be blocked by the secure-by-default MFA gate.
        service = AuthService(engine.store, AuthSettings(require_mfa=False))
        await service.initialize()

        custom = await service.create_custom_role(
            display_name="Raw only",
            description="messages:view_raw WITHOUT messages:view_summary (ADR 0045)",
            permissions=[Permission.MESSAGES_READ.value, Permission.MESSAGES_VIEW_RAW.value],
            actor="test",
        )
        diagnose = await service.create_custom_role(
            display_name="Diagnose only",
            description="monitoring:diagnose WITHOUT messages:view_summary (BACKLOG #2443)",
            permissions=[Permission.MONITORING_READ.value, Permission.MONITORING_DIAGNOSE.value],
            actor="test",
        )
        for username, roles in (
            ("viewer", [Role.VIEWER.value]),
            ("rawonly", [custom.id]),
            ("diagonly", [diagnose.id]),
            ("boss", [Role.ADMINISTRATOR.value]),
        ):
            uid = await create_local_user_chosen(
                service,
                username=username,
                password=PW,
                display_name=None,
                email=None,
                roles=roles,
                actor="test",
            )
            # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
            # fixture still stands for an operator who has been provisioned; the channel axis itself
            # is exercised in tests/test_channel_rbac.py.
            await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
            user = await service.store.get_user(uid)
            assert user is not None and user.password_hash is not None
            # Admin-created accounts force first-login rotation (WP-L3-12); clear it, keep the hash.
            await service.store.set_password(
                uid,
                password_hash=user.password_hash,
                must_change_password=False,
                password_generated=False,
                audits=(),  # a test's direct store write, not an audited flow: no row, as on main
            )

        mid = await engine.store.enqueue_message(
            channel_id="IB_SEED",
            raw=ADT,
            deliveries=[("OB_Q", ADT)],
            message_type="ADT^A01",
            control_id="MSGSEED",
            summary="MRN9001 DOE^JANE",
            metadata=json.dumps({"user": {"note": "attached by a handler"}}),
        )
        # Resolve the delivery with a captured reply, then dead-letter it so /dead-letters has a row.
        items = await engine.store.claim_ready(destination_name="OB_Q")
        await engine.store.complete_with_response(
            items[0].id, body="MSA|AA", outcome="accepted", detail="MSA-1=AA for MRN9001"
        )
        second = await engine.store.enqueue_message(
            channel_id="IB_SEED",
            raw=ADT,
            deliveries=[("OB_DEAD", ADT)],
            message_type="ADT^A01",
            control_id="MSGDEAD",
            summary="MRN9002 ROE^RICHARD",
        )
        assert second
        # A third row whose disposition is ERROR, so MessageSummary/MessageDetail.error is non-null.
        eid = await engine.store.record_received(
            channel_id="IB_SEED",
            raw=ADT,
            status=MessageStatus.ERROR,
            error="strict validation failed on segment PID",
            message_type="ADT^A01",
            control_id="MSGERR",
            summary="MRN9003 POE^PAT",
            metadata=json.dumps({"user": {"note": "attached by a handler"}}),
        )
        dead = await engine.store.claim_ready(destination_name="OB_DEAD")
        assert dead, "the dead-letter seed did not claim its outbox row"
        await engine.store.dead_letter_now(dead[0].id, error="handler blew up on MRN9002")
        # BACKLOG #2443: a scrubbed reason on an event and on an alert, each quoting the MRN.
        await engine.store.record_connection_event(
            connection="IB_SEED",
            transport="mllp",
            direction="inbound",
            kind="handler_error",
            reason="store refused frame for MRN9001",
        )
        await engine.store.upsert_alert_instance(
            event_type="connection_error",
            connection="IB_SEED",
            severity="critical",
            reason="delivery failed for MRN9001",
        )
        # BACKLOG #2443 step 4: an outbound whose env() cannot resolve fails to build (ADR 0031), so
        # GET /connections carries a standalone "failed" row with a non-null error.
        reg = Registry()
        reg.add_outbound(
            build_outbound_connection(
                "OB_BROKEN",
                ConnectionSpec(
                    ConnectorType.FILE,
                    {"directory": env("missing_dir"), "filename": "{MSH-10}.hl7"},
                ),
            )
        )
        engine.add_registry(reg)
        await engine.start()

        # Layered search is OWNER-scoped, so every caller needs a preset of their own. The owner key
        # is the immutable Identity.user_id, never the reassignable username (BACKLOG #1225), so the
        # seed has to resolve the id -- seeding by name writes a row no route can reach.
        presets: dict[str, str] = {}
        for username in ("viewer", "rawonly", "diagonly", "boss"):
            seeded_user = await engine.store.get_user_by_username(username)
            assert seeded_user is not None, f"seed user {username!r} was not created"
            preset_id, _replaced = await engine.store.upsert_search_preset(
                preset_id=f"preset-{username}",
                owner_user_id=seeded_user.id,
                name="jane",
                criteria=json.dumps({"content": "JANE", "target": "both", "limit": 50}),
            )
            presets[username] = preset_id
        yield _Seed(
            engine=engine,
            service=service,
            message_id=mid,
            error_message_id=eid,
            dead_message_id=second,
            presets=presets,
        )
    finally:
        await engine.stop()


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def _login(client: httpx.AsyncClient, username: str) -> dict[str, str]:
    response = await client.post(
        "/auth/login", json={"username": username, "password": PW, "provider": "local"}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _path(template: str, seeded: _Seed, who: str) -> str:
    """One ``_SURFACES`` template filled in for the caller ``who``."""
    return template.format(
        mid=seeded.message_id,
        eid=seeded.error_message_id,
        did=seeded.dead_message_id,
        preset=seeded.presets[who],
    )


async def test_view_summary_is_withheld_on_every_documented_surface(seeded: _Seed) -> None:
    """No caller lacking ``messages:view_summary`` receives ANY gated property, on ANY of the
    surfaces docs/SECURITY.md names.

    RULE: ``redact_unauthorized`` fails OPEN, so a PHI-bearing route that forgets to call it is
    invisible to every map-level test. This is the assertion that catches it.

    An absence proves nothing about a response that holds no object to withhold from. So each
    surface is read as the administrator first. For each model, the restricted response must hold
    at least as many objects as the administrator saw carrying a gated value (vault BACKLOG
    #2727). That is a count per model, not a match of each object, so it does not prove the same
    rows came back.
    """
    async with _client(seeded.engine, seeded.service) as client:
        tokens = {
            "viewer": await _login(client, "viewer"),
            "rawonly": await _login(client, "rawonly"),
            "diagonly": await _login(client, "diagonly"),
        }
        boss = await _login(client, "boss")
        for template, who in _SURFACES:
            path = _path(template, seeded, who)
            # The administrator reads first: a row that arrives between the two reads can then
            # only add to the restricted count.
            control = await client.get(_path(template, seeded, "boss"), headers=boss)
            assert control.status_code == 200, f"{path} as boss: {control.text}"
            carrying = _carrying(control.json())
            assert carrying, (
                f"{path} shows the administrator no gated value, so nothing on it tests withholding"
            )
            response = await client.get(path, headers=tokens[who])
            assert response.status_code == 200, (
                f"{path} as {who}: {response.status_code} {response.text}"
            )
            body = response.json()
            leaked = [
                (prop, obj[prop])
                for obj in _objects(body)
                for prop in _GATED_PROPERTIES
                if obj.get(prop) is not None
            ]
            assert not leaked, (
                f"{path} returned gated propert(ies) {leaked} to a caller without "
                "messages:view_summary — the route is missing its redact_unauthorized call "
                "(ASVS 8.1.2)."
            )
            # Counter subtraction keeps only the models the restricted response is short of.
            short = carrying - _present(body)
            assert not short, (
                f"{path} as {who} is short of these objects, by model: {dict(short)}. The "
                "administrator saw that many more carrying a gated value, so the assertion above "
                "had nothing to withhold from for them."
            )


def test_every_mapped_model_has_a_distinct_field_signature() -> None:
    """The attribution below is sound only while the model signatures are unique — assert it."""
    assert len(_MODEL_SIGNATURES) == len(PHI_FIELDS), (
        "two PHI_FIELDS models now share a field-name signature, so a JSON object cannot be "
        "attributed to its model. Re-key _attributed before trusting it."
    )


async def test_the_seed_actually_carries_every_gated_model_property_pair(seeded: _Seed) -> None:
    """Guard against a vacuous pass, keyed on ``(model, property)`` PAIRS, not property names.

    RULE: the withholding assertion above is meaningful only for a row the seed actually exercises.
    Keyed on names, ``last_error`` looked covered (via ``DeadLetterRow`` on ``/dead-letters``) while
    ``OutboxInfo.last_error`` had ZERO coverage — so neutering redaction for ``OutboxInfo`` alone
    left the whole suite green next to a real leak. Attributing each JSON object to its model by
    field signature closes that.
    """
    async with _client(seeded.engine, seeded.service) as client:
        boss = await _login(client, "boss")
        exposed: set[tuple[str, str]] = set()
        for template, _who in _SURFACES:
            response = await client.get(_path(template, seeded, "boss"), headers=boss)
            assert response.status_code == 200, response.text
            exposed |= _attributed_pairs(response.json())
        assert exposed == set(_GATED_PAIRS), (
            "the seed does not exercise every (model, property) row, so the withholding assertions "
            f"would pass vacuously for: {sorted(set(_GATED_PAIRS) - exposed)}"
        )


async def test_route_tier_withholds_gated_properties_from_a_view_raw_only_identity(
    seeded: _Seed,
) -> None:
    """A ``view_raw``-only identity (see ``tests/_role_pairing.py``) opens two of the three seeded
    rows, the PROCESSED one and the ERROR one, and reads the PROCESSED row's body. It gets none of
    the top-level properties ``PHI_FIELDS`` gates on ``MessageDetail``, on either row. The
    administrator arm shows which of those properties each row carries, so no withholding assertion
    is vacuous. Nested properties, and the dead-lettered row, are the surfaces test's job."""
    # Only the view_summary rows: this caller holds view_raw, so a property gated on that would
    # rightly be returned to it.
    gated = frozenset(
        prop
        for prop, permission in PHI_FIELDS[MessageDetail].items()
        if permission is Permission.MESSAGES_VIEW_SUMMARY
    )
    assert gated, "PHI_FIELDS gates nothing on MessageDetail, so the loop below would check nothing"
    # The exception names only real gated properties and is not the whole set.
    assert gated > _UNSET_ON_THE_PROCESSED_ROW
    async with _client(seeded.engine, seeded.service) as client:
        headers = await _login(client, "rawonly")
        boss = await _login(client, "boss")
        for mid, carried in (
            (seeded.message_id, gated - _UNSET_ON_THE_PROCESSED_ROW),
            (seeded.error_message_id, gated),
        ):
            response = await client.get(f"/messages/{mid}", headers=headers)
            assert response.status_code == 200, response.text
            body = response.json()
            returned = {prop: body[prop] for prop in gated if body[prop] is not None}
            assert not returned, f"{mid}: a view_raw-only caller was returned {returned}"
            # Positive control: the administrator is returned each property the row carries. The
            # value may be a display mask; only its presence is asserted here.
            control = await client.get(f"/messages/{mid}", headers=boss)
            assert control.status_code == 200, control.text
            seen = control.json()
            assert {prop for prop in gated if seen[prop] is not None} == carried, (mid, seen)
        # The body is its own fetch since BACKLOG #2345, on the same messages:view_raw gate.
        raw = await client.get(f"/messages/{seeded.message_id}/raw", headers=headers)
        assert raw.status_code == 200, raw.text
        assert raw.json()["raw"], (
            "the custom role holds messages:view_raw, so the body must be returned"
        )
