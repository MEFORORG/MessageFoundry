# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The opt-in static-credential refusal (BACKLOG #1182, ASVS 13.2.1).

``[security].require_nonstatic_credentials`` ships OFF (owner decision 2026-09-23, "Opt-in, off").
When on, every backend hop that presents an unchanging credential or none must be named in
``[security].static_credential_accepted`` with a reason, or serve refuses. Each direction is pinned:

* OFF: nothing is refused, whatever the hops;
* ON with no opt-out: the hop is refused, at the settings pass and at the graph guard;
* ON with an opt-out: the hop runs, and the opt-out is logged by name with its reason, never a secret;
* a hop that presents a compliant credential is never listed, so it never needs an opt-out.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from messagefoundry.config.settings import (
    AiSettings,
    AlertsSettings,
    ApiSettings,
    ApprovalsSettings,
    AuthSettings,
    BackupSettings,
    CertMonitorSettings,
    EgressSettings,
    SecretRotationSettings,
    SecretsSettings,
    SecuritySettings,
    ServiceSettings,
    StoreSettings,
    security_loosenings,
)
from messagefoundry.config.static_credentials import (
    apply_static_credential_gate,
    make_static_credential_guard,
    static_credential_hops,
)
from messagefoundry.config.wiring import Registry, WiringError, load_config
from messagefoundry.pipeline import Engine

_LOG = logging.getLogger("test_static_credential_gate")

#: A secret value that must never appear in any log line or message.
_SECRET = "hunter2-static-SECRET"

_STATIC_STORE = {
    "backend": "sqlserver",
    "server": "db.example.invalid",
    "database": "mf",
    "username": "svc",
    "password": _SECRET,
}


def _settings(*, gate: bool, accepted: dict[str, str] | None = None) -> ServiceSettings:
    return ServiceSettings.model_validate(
        {
            "store": _STATIC_STORE,
            "security": {
                "require_nonstatic_credentials": gate,
                "static_credential_accepted": accepted or {},
            },
        }
    )


def _run(settings: ServiceSettings) -> str | None:
    return apply_static_credential_gate(settings, registry=None, log=_LOG)


# --- the settings half ----------------------------------------------------------------------------


def test_the_gate_ships_off() -> None:
    assert SecuritySettings().require_nonstatic_credentials is False
    assert SecuritySettings().static_credential_accepted == {}


def test_off_refuses_nothing_even_over_a_static_hop(caplog: pytest.LogCaptureFixture) -> None:
    settings = _settings(gate=False)
    # The control: the hop IS in the inventory, so "nothing refused" is the gate being off.
    assert [h.name for h in static_credential_hops(registry=None, settings=settings)] == [
        "settings:store"
    ]
    with caplog.at_level(logging.WARNING):
        assert _run(settings) is None
    assert caplog.records == []


def test_on_without_an_opt_out_refuses_and_names_the_hop() -> None:
    reason = _run(_settings(gate=True))
    assert reason is not None
    assert "settings:store" in reason
    assert _SECRET not in reason


def test_on_with_an_opt_out_runs_and_logs_the_opt_out(caplog: pytest.LogCaptureFixture) -> None:
    settings = _settings(gate=True, accepted={"settings:store": "DBA has no gMSA yet"})
    with caplog.at_level(logging.WARNING):
        assert _run(settings) is None
    text = caplog.text
    assert "settings:store" in text and "DBA has no gMSA yet" in text
    assert _SECRET not in text


def test_an_opt_out_naming_no_hop_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    settings = _settings(
        gate=True, accepted={"settings:store": "r", "settings:alerts.webhook": "stale"}
    )
    with caplog.at_level(logging.WARNING):
        assert _run(settings) is None
    assert "settings:alerts.webhook" in caplog.text and "does nothing" in caplog.text


def test_a_blank_reason_is_refused_at_load() -> None:
    with pytest.raises(ValidationError, match="needs a reason"):
        SecuritySettings(static_credential_accepted={"OB_X": "  "})


def test_a_compliant_store_needs_no_opt_out() -> None:
    settings = ServiceSettings.model_validate(
        {
            "store": {**_STATIC_STORE, "auth": "integrated", "password": None, "username": None},
            "security": {"require_nonstatic_credentials": True},
        }
    )
    assert static_credential_hops(registry=None, settings=settings) == []
    assert _run(settings) is None


# --- the loosening report -------------------------------------------------------------------------


def _loosening_names(sec: SecuritySettings) -> list[str]:
    return [
        name
        for name, _ in security_loosenings(
            sec,
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    ]


def test_an_honoured_opt_out_is_a_loosening_and_an_inert_one_is_not() -> None:
    accepted = {"OB_X": "partner offers Basic only"}
    on = SecuritySettings(require_nonstatic_credentials=True, static_credential_accepted=accepted)
    off = SecuritySettings(static_credential_accepted=accepted)
    assert "static_credential_accepted" in _loosening_names(on)
    assert "static_credential_accepted" not in _loosening_names(off)
    assert "require_nonstatic_credentials" not in _loosening_names(on)  # it tightens


# --- the graph half: the engine's registry guard --------------------------------------------------


def _write_graph(cfg: Path, *, basic: bool) -> None:
    cfg.mkdir()
    auth = ', basic_user="u", basic_password=env("pw")' if basic else ""
    (cfg / "feed.py").write_text(
        "from messagefoundry import Rest, Send, File, env, handler, inbound, outbound, router\n"
        "from messagefoundry.transports.smart import with_smart_backend\n"
        f"inbound('IB', File(directory={str(cfg.parent / 'in')!r}, pattern='*.hl7'), router='r')\n"
        f"outbound('OB_REST', Rest(url='https://p.example.invalid/x'{auth}))\n"
        "outbound('OB_SMART', with_smart_backend(Rest(url='https://q.example.invalid/x'),\n"
        "    token_url='https://q.example.invalid/t', client_id='c', private_key=env('k')))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('OB_REST', msg)\n",
        encoding="utf-8",
    )


def _guard(settings: ServiceSettings, *, enforcing: bool = True) -> Callable[[Registry], None]:
    """The guard ``serve`` builds, from the same factory."""
    guard = make_static_credential_guard(settings, enforcing=enforcing, log=_LOG)
    assert guard is not None
    return guard


async def test_a_reload_carrying_an_unaccepted_static_hop_is_refused(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=_guard(_settings(gate=True)),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        with pytest.raises(WiringError, match="OB_REST") as exc:
            await eng.reload_detail(cfg, dry_run=True)
        # The SMART hop presents a compliant credential and is never listed.
        assert "OB_SMART" not in str(exc.value)
        assert eng.registry_runner is None  # nothing went live
    finally:
        await eng.stop()


async def test_the_same_graph_passes_the_guard_with_an_opt_out(tmp_path: Path) -> None:
    """The allow direction, through the engine's own guard. Not a full reload: a dry run also
    build-checks every connector, which needs real environment values and key material this test
    is not about."""
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    settings = _settings(gate=True, accepted={"OB_REST": "partner offers HTTP Basic only"})
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=_guard(settings),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        eng.guard_registry(load_config(cfg))
    finally:
        await eng.stop()


async def test_with_the_gate_off_there_is_no_guard_and_the_graph_passes(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    guard = make_static_credential_guard(_settings(gate=False), enforcing=True, log=_LOG)
    assert guard is None
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=guard,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        eng.guard_registry(load_config(cfg))
    finally:
        await eng.stop()


def test_under_warn_enforcement_the_guard_warns_instead_of_refusing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    with caplog.at_level(logging.WARNING):
        _guard(_settings(gate=True), enforcing=False)(load_config(cfg))
    assert "OB_REST" in caplog.text


def test_the_guard_judges_only_graph_hops(tmp_path: Path) -> None:
    """The settings pass has already judged ``settings:store``; the graph guard must not refuse it a
    second time, and must not call its opt-out unmatched."""
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=False)
    reg = load_config(cfg)
    settings = _settings(gate=True, accepted={"OB_REST": "no auth offered by the partner"})
    # OB_REST presents nothing (credential "none") and is opted out; settings:store is not in scope.
    _guard(settings)(reg)


def _env_dialect_graph() -> Registry:
    """A DATABASE hop whose dialect is ``env("db_dialect")``, on Windows Integrated auth with a
    username: delegated on the SQL Server preset, a static username/password on generic."""
    from messagefoundry.config.wiring import Database, build_outbound_connection, env

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV_DB",
            Database(
                server="db.example.invalid",
                database="MFDB",
                dialect=env("db_dialect"),  # type: ignore[arg-type]
                auth="integrated",
                odbc_driver="PostgreSQL Unicode",
                username="svc",
                password=env("pw"),
                statement="INSERT INTO r (a) VALUES (:a)",
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_GENERIC_LOGIN",
            Database(
                server="pg.example.invalid",
                dialect="generic",
                odbc_driver="PostgreSQL Unicode",
                username="svc",
                password=env("pw"),
                statement="INSERT INTO r (a) VALUES (:a)",
            ),
        )
    )
    return reg


async def test_the_guard_resolves_an_env_dialect_against_the_graph_values(tmp_path: Path) -> None:
    """The guard read every ``env()`` dialect as unresolved, listing the hop under either arm, so a
    hop that resolves to sqlserver with integrated auth was refused under enforce: ``serve`` failed
    to start and a reload was refused. It now judges the values the graph resolves against, which
    the engine sets around the guard: its own at the first load, a reload's pending ones on a
    reload. A generic static login is still refused."""
    reg = _env_dialect_graph()
    settings = _settings(gate=True, accepted={"OB_GENERIC_LOGIN": "vendor has no gMSA"})
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=_guard(settings),
        env_values={"db_dialect": "sqlserver"},
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        eng.guard_registry(reg)  # the engine's own values: delegated, so nothing is refused
        # A reload's pending values, which say generic: the username/password is static.
        with pytest.raises(WiringError, match="OB_ENV_DB") as exc:
            eng.guard_registry(reg, {"db_dialect": "generic"})
        assert "OB_GENERIC_LOGIN" not in str(exc.value)  # opted out
    finally:
        await eng.stop()
    # The control: the literal generic static login is still refused with no opt-out.
    with pytest.raises(WiringError, match="OB_GENERIC_LOGIN"):
        eng2 = await Engine.create(
            tmp_path / "e2.db",
            poll_interval=0.02,
            registry_guard=_guard(_settings(gate=True)),
            env_values={"db_dialect": "sqlserver"},
            egress_settings=EgressSettings(deny_by_default=False),
        )
        try:
            eng2.guard_registry(reg)
        finally:
            await eng2.stop()


async def test_a_reload_guards_with_the_values_it_will_apply(tmp_path: Path) -> None:
    """A reload reads the values before it applies them, and the guard judges those, not the ones
    the running graph was built with: a reload that moves the dialect to sqlserver is not refused
    on the old generic value."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "feed.py").write_text(
        "from messagefoundry import Database, File, Send, env, handler, inbound, outbound, router\n"
        f"inbound('IB', File(directory={str(tmp_path / 'in')!r}, pattern='*.hl7'), router='r')\n"
        "outbound('OB_ENV_DB', Database(server='db.example.invalid', database='MFDB',\n"
        "    dialect=env('db_dialect'), auth='integrated', odbc_driver='PostgreSQL Unicode',\n"
        "    username='svc', statement='INSERT INTO r (a) VALUES (:a)'))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('OB_ENV_DB', msg)\n",
        encoding="utf-8",
    )
    values = {"db_dialect": "generic"}
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=_guard(_settings(gate=True)),
        env_values_provider=lambda: dict(values),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        with pytest.raises(WiringError, match="OB_ENV_DB"):
            eng.guard_registry(load_config(cfg))  # control: generic, a static username
        values["db_dialect"] = "sqlserver"
        try:
            await eng.reload_detail(cfg, dry_run=True)
        except WiringError as exc:
            # A later build check may refuse for its own reason; the guard must not.
            assert "require_nonstatic_credentials" not in str(exc)
    finally:
        await eng.stop()


# --- the check and the posture surface ------------------------------------------------------------


def test_the_check_says_when_the_gate_is_on_and_marks_opt_outs(tmp_path: Path) -> None:
    from messagefoundry.checks import run_checks

    cfg = tmp_path / "config"
    _write_graph(cfg, basic=True)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "sqlite"\n\n[ai]\nenvironment = "dev"\n\n'
        "[security]\nblock_unlisted_outbound = true\nallow_unencrypted_phi = true\n"
        "allow_unencrypted_phi_under_strict_enforcement = true\n"
        "require_nonstatic_credentials = true\n"
        'static_credential_accepted = { OB_REST = "partner offers HTTP Basic only" }\n',
        encoding="utf-8",
    )
    result = next(
        r for r in run_checks(cfg, run_lint=False).results if r.name == "static-credentials"
    )
    assert result.ok and not result.required and not result.skipped
    detail = str(result.detail)
    assert "OB_REST" in detail and "[opted out]" in detail
    assert "is ON" in detail
    assert "OB_SMART" not in detail


async def test_the_posture_view_carries_the_inventory_and_its_scope(tmp_path: Path) -> None:
    import httpx

    from messagefoundry.api.app import create_app

    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    eng.add_registry(load_config(cfg))
    app = create_app(eng, allow_no_auth=True)
    app.state.static_credential_settings = _settings(gate=True, accepted={"OB_REST": "r"})
    app.state.security = app.state.static_credential_settings.security
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            body = (await client.get("/security/posture")).json()
    finally:
        await eng.stop()
    hops = {h["name"]: h for h in body["static_credential_hops"]}
    assert hops["OB_REST"]["accepted"] is True
    assert hops["OB_REST"]["credential"] == "static"
    assert hops["settings:store"]["accepted"] is False
    assert "OB_SMART" not in hops
    assert body["static_credential_hops_scope"].startswith("complete:")
    assert _SECRET not in str(body)


def test_the_check_does_not_claim_the_gate_is_off_when_it_read_no_settings(
    tmp_path: Path,
) -> None:
    from messagefoundry.checks import run_checks

    cfg = tmp_path / "config"
    _write_graph(cfg, basic=True)
    result = next(
        r
        for r in run_checks(cfg, run_lint=False, suppress_service_toml_search=True).results
        if r.name == "static-credentials"
    )
    detail = str(result.detail)
    assert "unknown" in detail and "is off" not in detail
    assert "graph only" in detail


async def _get_posture(
    tmp_path: Path,
    *,
    graph: bool = True,
    settings: ServiceSettings | None = None,
    sharded: bool = False,
    security: SecuritySettings | None = None,
) -> dict[str, Any]:
    """GET /security/posture over the basic-auth graph, with the stashes a test chooses.
    ``security`` overrides ``app.state.security`` after ``settings`` is stashed, so the two stashes
    can be made to disagree the way they can off the serve path."""
    import httpx

    from messagefoundry.api.app import create_app

    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    try:
        if graph:
            registry = load_config(cfg)
            if sharded:
                # What filter_registry_for_shard attaches when the config has two or more shards.
                registry.shard_id, registry.all_shard_ids = "a", ("a", "b")
                eng.store.converges_transform_state = True  # engine shards need it (BACKLOG #5984)
            eng.add_registry(registry)
        app = create_app(eng, allow_no_auth=True)
        if settings is not None:
            app.state.static_credential_settings = settings
            app.state.security = settings.security
        if security is not None:
            app.state.security = security
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            body: dict[str, Any] = (await client.get("/security/posture")).json()
    finally:
        await eng.stop()
    return body


async def test_the_posture_does_not_mark_an_inert_opt_out_as_accepted(tmp_path: Path) -> None:
    """With the refusal off an opt-out does nothing, and security_loosenings() says so; the posture
    view's ``accepted`` must agree. Driven through the route, so the route's own rule is under test."""
    body = await _get_posture(
        tmp_path, settings=_settings(gate=False, accepted={"OB_REST": "r", "settings:store": "r"})
    )
    hops = {h["name"]: h for h in body["static_credential_hops"]}
    assert hops["OB_REST"]["accepted"] is False
    assert hops["settings:store"]["accepted"] is False


async def test_the_posture_reads_hops_and_opt_outs_from_one_settings_object(
    tmp_path: Path,
) -> None:
    """Off the serve path ``app.state.security`` and the stashed settings are set independently
    (BACKLOG #1989 part e). The hops come from the stashed settings, so their opt-outs must too:
    here the stashed settings turn the refusal on and opt out both hops, while a disagreeing
    ``app.state.security`` has the refusal off and no opt-outs."""
    stashed = _settings(gate=True, accepted={"OB_REST": "r", "settings:store": "r"})
    body = await _get_posture(tmp_path, settings=stashed, security=SecuritySettings())
    hops = {h["name"]: h for h in body["static_credential_hops"]}
    assert hops["OB_REST"]["accepted"] is True
    assert hops["settings:store"]["accepted"] is True
    # The rest of the response reads the same [security]: the loosening list names the opt-outs the
    # hops are marked with, rather than contradicting them.
    assert body["security"]["require_nonstatic_credentials"] is True
    assert "static_credential_accepted" in [entry["switch"] for entry in body["loosenings"]]
    # The reverse disagreement: the stashed settings have no opt-out, so none is marked accepted
    # although app.state.security carries one.
    loose = _settings(gate=True, accepted={"OB_REST": "r"}).security
    (tmp_path / "rev").mkdir()
    body = await _get_posture(tmp_path / "rev", settings=_settings(gate=True), security=loose)
    hops = {h["name"]: h for h in body["static_credential_hops"]}
    assert hops["OB_REST"]["accepted"] is False


async def test_with_no_stashed_settings_the_posture_reads_opt_outs_from_security(
    tmp_path: Path,
) -> None:
    """The fallback, and the control for the test above: with no settings stashed there is no
    settings half, so ``app.state.security`` is the only source of opt-outs and is still read."""
    loose = _settings(gate=True, accepted={"OB_REST": "r"}).security
    body = await _get_posture(tmp_path, security=loose)
    hops = {h["name"]: h for h in body["static_credential_hops"]}
    assert hops["OB_REST"]["accepted"] is True


async def test_an_engine_shard_does_not_call_its_inventory_complete(tmp_path: Path) -> None:
    """An engine shard's registry holds only its own connections (ADR 0037). A single-shard config
    carries no shard identity and reads as the whole graph, so only a real shard set says partial."""
    body = await _get_posture(tmp_path, settings=_settings(gate=False), sharded=True)
    scope = str(body["static_credential_hops_scope"])
    assert scope.startswith("partial") and "engine shards" in scope


async def test_a_posture_that_read_neither_half_says_not_read(tmp_path: Path) -> None:
    body = await _get_posture(tmp_path, graph=False)
    scope = str(body["static_credential_hops_scope"])
    assert scope.startswith("not read:") and "graph" in scope and "settings" in scope
    assert body["static_credential_hops"] == []


def test_the_check_never_prints_a_configured_value_it_could_not_load(tmp_path: Path) -> None:
    """A pydantic error prints ``input_value=<the value>``. An unquoted numeric password is a type
    error, and its value must not reach check output or a CI log."""
    from messagefoundry.checks import run_checks

    cfg = tmp_path / "config"
    _write_graph(cfg, basic=True)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "sqlserver"\nserver = "db.example.invalid"\ndatabase = "mf"\n'
        'username = "svc"\npassword = 918273645\n',
        encoding="utf-8",
    )
    results = run_checks(cfg, run_lint=False).results
    result = next(r for r in results if r.name == "static-credentials")
    detail = str(result.detail)
    assert not result.ok and "settings did not load" in detail
    assert "store.password" in detail  # the control: the failure is the password's own
    # Every check that reads the same file renders the same failure, so none may print the value.
    assert [r.name for r in results if "918273645" in str(r.detail)] == []


def _spy_store_close(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Record each ``close()`` of the store the managed lifespan opens.

    A thread census cannot answer "did the store close" in-process. An unclosed aiosqlite connection
    stops its own worker thread when it is garbage-collected, so the census passed with the close
    deleted from the teardown (measured, BACKLOG #1989). The spy sees the call itself."""
    import messagefoundry.api.app as app_module

    closed: list[bool] = []
    from messagefoundry.store import open_store as real_open

    async def _open(*args: Any, **kwargs: Any) -> Any:
        store = await real_open(*args, **kwargs)
        real_close = store.close

        async def _close() -> None:
            closed.append(True)
            await real_close()

        monkeypatch.setattr(store, "close", _close)
        return store

    monkeypatch.setattr(app_module, "open_store", _open)
    return closed


async def test_a_first_load_refusal_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first graph load runs after the store is open and before the teardown span, so a refusal
    there must close the store itself. aiosqlite's worker thread is non-daemon: left open, it keeps
    the process from exiting."""
    from messagefoundry.api.app import create_managed_app

    closed = _spy_store_close(monkeypatch)
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    app = create_managed_app(
        db_path=tmp_path / "m.db",
        config_dir=cfg,
        registry_guard=_guard(_settings(gate=True)),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    with pytest.raises(WiringError, match="OB_REST"):
        async with app.router.lifespan_context(app):
            pass
    assert closed == [True]


async def test_a_raise_from_add_registry_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``add_registry`` runs after every first-load check and before the teardown span, so it sits
    inside the first load's own teardown (BACKLOG #1989 part d). A raise there closes the store."""
    from messagefoundry.api.app import create_managed_app

    def _boom(self: Engine, registry: Registry) -> None:
        raise RuntimeError("add_registry failed")

    closed = _spy_store_close(monkeypatch)
    monkeypatch.setattr(Engine, "add_registry", _boom)
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=False)
    app = create_managed_app(
        db_path=tmp_path / "m.db",
        config_dir=cfg,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    with pytest.raises(RuntimeError, match="add_registry failed"):
        async with app.router.lifespan_context(app):
            pass
    assert closed == [True]


# --- the probes, on every surface a detail reaches ------------------------------------------------
#
# A detail reaches GET /security/posture, `messagefoundry check`, the serve refusal (the refusal
# text, raised as a WiringError at the first graph load) and a WARNING log line (the same text under
# enforcement = warn). Each surface is driven over the probe graph, whose addresses carry the
# secrets the earlier label let through.


def _assert_probe_free(text: str) -> None:
    from tests.test_static_credential_hops import PROBE_SECRETS

    for secret in PROBE_SECRETS:
        assert secret not in text, secret
    # The control: the probe hops ARE on this surface, so the absence above is the label's doing.
    assert "proxy.corp.invalid:3128" in text and "OB_PROBE_PATH" in text


def _probe_config(tmp_path: Path) -> Path:
    from tests.test_static_credential_hops import write_probe_graph

    cfg = tmp_path / "cfg"
    write_probe_graph(cfg)
    return cfg


def test_the_probes_do_not_reach_the_serve_refusal(tmp_path: Path) -> None:
    registry = load_config(_probe_config(tmp_path), allow_empty=True)
    with pytest.raises(WiringError) as exc:
        _guard(_settings(gate=True))(registry)
    _assert_probe_free(str(exc.value))


def test_the_probes_do_not_reach_the_warning_log_line(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    registry = load_config(_probe_config(tmp_path), allow_empty=True)
    with caplog.at_level(logging.WARNING):
        _guard(_settings(gate=True), enforcing=False)(registry)
    _assert_probe_free(caplog.text)


def test_the_probes_do_not_reach_the_check_line(tmp_path: Path) -> None:
    from messagefoundry.checks import run_checks

    cfg = _probe_config(tmp_path)
    result = next(
        r
        for r in run_checks(cfg, run_lint=False, suppress_service_toml_search=True).results
        if r.name == "static-credentials"
    )
    _assert_probe_free(str(result.detail))


async def test_the_probes_do_not_reach_the_posture_response(tmp_path: Path) -> None:
    import httpx

    from messagefoundry.api.app import create_app

    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    eng.add_registry(load_config(_probe_config(tmp_path), allow_empty=True))
    app = create_app(eng, allow_no_auth=True)
    app.state.static_credential_settings = _settings(gate=False)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            resp = await client.get("/security/posture")
    finally:
        await eng.stop()
    _assert_probe_free(resp.text)
    assert resp.headers.get("cache-control") == "no-store"


def test_the_check_reports_the_settings_half_on_an_empty_graph(tmp_path: Path) -> None:
    """A connection-less graph still has a settings half, so the leg loads with the empty-graph rule
    dropped, as its siblings do. Run under ``--allow-empty-config``, where ``validate`` stops
    reporting the empty graph: a skip there would be covered by nothing."""
    from messagefoundry.checks import run_checks

    cfg = tmp_path / "config"
    cfg.mkdir()
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "sqlserver"\nserver = "db.example.invalid"\ndatabase = "mf"\n'
        f'username = "svc"\npassword = "{_SECRET}"\n\n[ai]\nenvironment = "dev"\n',
        encoding="utf-8",
    )
    result = next(
        r
        for r in run_checks(cfg, run_lint=False, allow_empty_config=True).results
        if r.name == "static-credentials"
    )
    assert not result.skipped, result.detail
    detail = str(result.detail)
    assert "settings:store" in detail
    assert _SECRET not in detail


# --- serve: the settings half's audit lines reach the configured handlers (BACKLOG #1989 part c) ---

_SAMPLES_CONFIG = Path(__file__).resolve().parents[1] / "samples" / "config"

_SERVE_SECURITY = (
    "[security]\n"
    "block_unlisted_outbound = true\n"  # clears the egress gate, which is not under test
    "require_nonstatic_credentials = true\n"
    "[security.static_credential_accepted]\n"
    '"settings:alerts.webhook" = "the sink has no credential field"\n'
    '"settings:ai.broker" = "stale entry"\n'
)
_SERVE_ALERTS = (
    '[alerts]\nwebhook_url = "https://hook.example.invalid/x"\n'
    "security_notifications_required = false\n"  # clears a gate that is not under test
)


def _serve_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, toml: str
) -> tuple[int, list[tuple[str, bool]]]:
    """Run ``serve`` with the server mocked, recording each record the ``__main__`` logger emits and
    whether ``configure_logging`` had run when it did."""
    import messagefoundry.__main__ as cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # passes the keyless gate
    (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    configured = [False]

    def _configure(*args: Any, **kwargs: Any) -> bool:
        configured[0] = True
        return False

    monkeypatch.setattr(cli, "configure_logging", _configure)
    seen: list[tuple[str, bool]] = []

    class _Recorder(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append((record.getMessage(), configured[0]))

    logger = logging.getLogger(cli.__name__)
    handler = _Recorder(level=logging.WARNING)
    logger.addHandler(handler)
    try:
        rc = cli.main(["serve", "--config", str(_SAMPLES_CONFIG), "--env", "dev"])
    finally:
        logger.removeHandler(handler)
    return rc, seen


# BACKLOG #1966 and #1967: an enforcing PHI start needs verified forwarding and bounded retention.
@pytest.mark.usefixtures("verified_log_forwarding", "bounded_warn_only_retention")
def test_serve_logs_the_opt_out_audit_after_logging_is_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Logged once logging is configured, so the lines reach its handlers; and written to stderr
    when the gate runs, which every earlier exit sees and no ``[logging].level`` can filter."""
    rc, seen = _serve_recording(tmp_path, monkeypatch, _SERVE_ALERTS + _SERVE_SECURITY)
    assert rc == 0
    audit = [(msg, after) for msg, after in seen if "static_credential_accepted" in msg]
    # The control: both lines ARE logged, so "none before configure_logging" is not an empty list.
    assert any("settings:alerts.webhook" in msg for msg, _ in audit)
    assert any("settings:ai.broker" in msg and "does nothing" in msg for msg, _ in audit)
    assert all(after for _, after in audit), audit
    err = capsys.readouterr().err
    assert "warning: [security].static_credential_accepted: hop settings:alerts.webhook" in err


# BACKLOG #1966 and #1967: an enforcing PHI start needs verified forwarding and bounded retention.
@pytest.mark.usefixtures("verified_log_forwarding", "bounded_warn_only_retention")
def test_the_stderr_copy_of_an_opt_out_reason_cannot_forge_a_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The reason is operator free text; a newline in it is escaped on stderr, as in the log."""
    toml = _SERVE_ALERTS + _SERVE_SECURITY.replace(
        '"the sink has no credential field"', '"no field\\nerror: forged line"'
    )
    rc, _ = _serve_recording(tmp_path, monkeypatch, toml)
    err = capsys.readouterr().err
    assert rc == 0, err
    assert "no field" in err  # the control: the reason is on stderr
    assert "\nerror: forged line" not in err


def test_a_serve_refusal_still_prints_the_opt_out_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A refusal exits before configure_logging, so the stderr copy is the audit's only record."""
    toml = (
        _SERVE_ALERTS
        + '[ai]\nmode = "managed_endpoint"\n'
        + _SERVE_SECURITY.replace('"settings:ai.broker" = "stale entry"\n', "")
    )
    rc, _ = _serve_recording(tmp_path, monkeypatch, toml)
    err = capsys.readouterr().err
    assert rc == 2, err
    assert "settings:ai.broker" in err and "refusing to start" in err
    assert "warning: [security].static_credential_accepted: hop settings:alerts.webhook" in err


# --- an opt-out edit needs a restart (BACKLOG #1989 part a) -------------------------------------
#
# Chosen over re-reading [security] at reload: every other [security] switch, the settings half,
# security_loosenings() and GET /security/posture keep the startup values, and a guard reading fresh
# opt-outs would disagree with all of them. So the behavior is pinned and the docs say it.


async def test_a_reload_is_judged_against_the_opt_outs_the_engine_started_with(
    tmp_path: Path,
) -> None:
    """The reload path takes no opt-out argument, so the guard built at start is the one every
    reload runs. A new static hop is refused by name; the opted-out one is not."""
    import dataclasses
    import inspect

    from messagefoundry.pipeline.engine import ApprovedConfig

    assert list(inspect.signature(Engine.reload_detail).parameters) == [
        "self",
        "config_dir",
        "dry_run",
        "propagate",
        "approval",
    ]
    # ``approval`` binds a dual-control reload to a config digest (BACKLOG #2596). It must carry
    # the digest and the keyed value-file binding, a MAC record the release only verifies, and
    # nothing else, or a reload could pass in opt-outs the engine did not start with.
    assert [f.name for f in dataclasses.fields(ApprovedConfig)] == ["fingerprint", "value_file"]
    cfg = tmp_path / "cfg"
    _write_graph(cfg, basic=True)
    with (cfg / "feed.py").open("a", encoding="utf-8") as f:
        f.write(
            "outbound('OB_REST2', Rest(url='https://r.example.invalid/x', basic_user='u',\n"
            "    basic_password=env('pw')))\n"
        )
    settings = _settings(gate=True, accepted={"OB_REST": "partner offers HTTP Basic only"})
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        registry_guard=_guard(settings),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        with pytest.raises(WiringError) as exc:
            await eng.reload_detail(cfg, dry_run=True)
    finally:
        await eng.stop()
    assert "OB_REST2" in str(exc.value)
    assert "OB_REST " not in str(exc.value) and "OB_REST (" not in str(exc.value)


def test_the_docs_say_an_opt_out_edit_needs_a_restart() -> None:
    root = Path(__file__).resolve().parents[1] / "docs"
    connections = (root / "CONNECTIONS.md").read_text(encoding="utf-8")
    section = connections.split("#### Static credentials on every backend hop", 1)[1]
    section = section.split("\n#### ", 1)[0]
    assert "**An edit to either setting needs a restart.**" in section
    configuration = (root / "CONFIGURATION.md").read_text(encoding="utf-8")
    for key in ("require_nonstatic_credentials", "static_credential_accepted"):
        row = next(line for line in configuration.splitlines() if line.startswith(f"| `{key}` |"))
        assert "restart" in row, key


# --- the no-compliant-kind list lives in one place (BACKLOG #1989 part f) --------------------------
#
# Measured before this change: four prose copies of the list (SECURITY.md, SECURITY-LOOSENING.md,
# config/settings.py and the CONNECTIONS.md table), and SECURITY-LOOSENING.md had already dropped the
# File alternate-share credential. The table is the one list; the others link to it.

_ANCHOR = "CONNECTIONS.md#static-credentials-on-every-backend-hop"
#: Connector names only the list itself would carry. A copy of the list would name several of them.
_LIST_MARKERS = ("DICOMweb", "X12", "Tcp", "alternate-share", "Postgres")


def _between(text: str, start: str, end: str) -> str:
    assert start in text, start
    return text.split(start, 1)[1].split(end, 1)[0]


def test_the_no_compliant_kind_list_is_written_once() -> None:
    repo = Path(__file__).resolve().parents[1]
    docs = repo / "docs"
    table = _between(
        (docs / "CONNECTIONS.md").read_text(encoding="utf-8"),
        "#### Static credentials on every backend hop",
        "\n#### ",
    )
    # The control: the one list does carry the markers, so their absence elsewhere means something.
    assert all(marker in table for marker in _LIST_MARKERS)
    copies = {
        "SECURITY.md": _between(
            (docs / "SECURITY.md").read_text(encoding="utf-8"),
            "- **The opt-in static-credential refusal",
            "\n- **",
        ),
        "SECURITY-LOOSENING.md": _between(
            (docs / "SECURITY-LOOSENING.md").read_text(encoding="utf-8"),
            "### `static_credential_accepted`",
            "\n### ",
        ),
    }
    for name, text in copies.items():
        assert _ANCHOR in text, name
        assert [m for m in _LIST_MARKERS if m in text] == [], name
    settings_comment = _between(
        (repo / "messagefoundry" / "config" / "settings.py").read_text(encoding="utf-8"),
        "# ── Backend credentials (ASVS 13.2.1, BACKLOG #1182)",
        "require_nonstatic_credentials: bool",
    )
    assert "docs/CONNECTIONS.md" in settings_comment
    assert [m for m in _LIST_MARKERS if m in settings_comment] == []
