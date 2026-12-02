# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""#200 (ADR 0092) apply-findings coverage: the LIVE serve/reload connector-build sites stamp the derived
posture (so the raw/MLLP/HTTP hop guards actually decide against the real posture on ``serve`` — not the
unstamped default, which the raw/MLLP and HTTP guards both judge as enforcing since BACKLOG #4527), and
the strict verify-off cells (MLLP/anonymous FTPS
``tls_verify=false``, engine<->store TLS) CLAMP the ``MEFOR_ALLOW_INSECURE_TLS`` escape so it can never
relax a production-PHI hop (decision 2). Credentialed plain-ftp was such a cell until vault BACKLOG
#2636 made it absolute.

These guard the exact regressions the review found: ``engine.start()`` never calls ``build_check``, so the
guards would judge every hop as enforcing on the primary serve path unless the build sites stamp the
posture themselves. (Before BACKLOG #4527 the raw guards no-op'd there instead.)
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.api import create_managed_app
from messagefoundry.config.ai_policy import SecurityEnforcement
from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    AiSettings,
    EgressSettings,
    SecuritySettings,
    ServiceSettings,
    SqlAuth,
    StoreBackend,
    StoreSettings,
    hop_posture_from_ai,
)
from messagefoundry.config.tls_policy import HopPosture, active_hop_posture
from messagefoundry.config.wiring import (
    Registry,
    Rest,
    Tcp,
    build_outbound_connection,
)
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from messagefoundry.store.sqlserver import connection_string

PROD_PHI = HopPosture(enforcing=True)
STAGING_PHI = HopPosture(enforcing=False)
SYNTHETIC = HopPosture(enforcing=False)  # dev / synthetic instance (no PHI)
# ADR 0153: an ENFORCING instance that merely carries a synthetic label. Pre-0153 the label alone
# allowed every cleartext hop; now only `enforcing` reaches the authority, so this one refuses.
SYNTHETIC_ENFORCING = HopPosture(enforcing=True)
REMOTE = "10.0.0.5"  # a non-loopback host (never resolves; treated as off-box)


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "hop.db")
    yield s
    await s.close()


# --- Fix A: the LIVE serve path stamps the posture (findings 1 + 6) ----------------------------


async def test_serve_refuses_prod_phi_cleartext_tcp_outbound(store: MessageStore) -> None:
    # Finding 1: a prod-PHI plaintext raw-TCP outbound must be REFUSED at serve. Before the fix the
    # raw guard no-op'd when unstamped, so it shipped PHI in cleartext with no refusal.
    reg = Registry()
    reg.add_outbound(build_outbound_connection("OB_TCP", Tcp(host=REMOTE, port=5000)))
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        hop_posture=PROD_PHI,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        degraded = runner.degraded_outbound()
        assert "OB_TCP" in degraded
        assert "InsecureHopRefused" in degraded["OB_TCP"] or "no verified TLS" in degraded["OB_TCP"]
    finally:
        await runner.stop()


async def test_serve_crosses_a_non_enforcing_cleartext_tcp_outbound(store: MessageStore) -> None:
    """The NEGATIVE CONTROL for the arm above (BACKLOG #4527). An unstamped raw guard judges a hop as
    enforcing now, so a refusal there no longer shows the live build stamped. A non-enforcing
    instance's off-box plaintext raw-TCP lane must come up: that holds only if the live build stamps
    the runner's posture, since an unstamped build would refuse it."""
    reg = Registry()
    reg.add_outbound(build_outbound_connection("OB_TCP", Tcp(host=REMOTE, port=5000)))
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        hop_posture=STAGING_PHI,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert runner.outbound_failed("OB_TCP") is None  # built and live, not refused
        assert "OB_TCP" not in runner.degraded_outbound()
    finally:
        await runner.stop()


#: A connection name of a length a site would use (the CONNECTIONS.md convention), not a short
#: stub: the recorded reason is cut at safe_exc's limit and the name comes first, so the length is
#: part of what the arm below pins.
_LANE = "OB_ACME_LAB_RESULTS"


async def _embedded_engine_lane(
    store: MessageStore, *, hop_posture: HopPosture | None
) -> tuple[str | None, dict[str, str]]:
    """Start an off-box plaintext raw-TCP lane through an embedder's ``Engine`` at
    ``[security].enforcement = warn``, and return the lane's failure and the degraded outbounds."""
    reg = Registry()
    reg.add_outbound(build_outbound_connection(_LANE, Tcp(host=REMOTE, port=5000)))
    engine = Engine(
        store,
        poll_interval=0.02,
        security_enforcement=SecurityEnforcement.WARN,
        egress_settings=EgressSettings(deny_by_default=False),
        hop_posture=hop_posture,
    )
    runner = engine.add_registry(reg)
    await runner.start()
    try:
        return runner.outbound_failed(_LANE), dict(runner.degraded_outbound())
    finally:
        await runner.stop()


async def test_an_embedded_warn_engine_with_no_hop_posture_refuses_a_cleartext_hop(
    store: MessageStore,
) -> None:
    """BACKLOG #4527, the embedder consequence. ``security_enforcement`` is not where the cleartext
    guard reads its level: it reads the ``hop_posture`` the engine passes to its runners. An embedder
    that sets ``[security].enforcement = warn`` and passes no ``hop_posture`` is judged as enforcing,
    so the off-box plaintext lane is refused. The recorded reason, cut at safe_exc's limit, keeps
    the cause and the refused host:port; the remedies after them are the exception's own text."""
    failed, degraded = await _embedded_engine_lane(store, hop_posture=None)
    assert failed is not None
    assert _LANE in degraded
    reason = degraded[_LANE]
    assert "no hop posture was stamped" in reason, reason
    assert f"{REMOTE}:5000" in reason, reason


async def test_control_the_same_warn_engine_with_its_hop_posture_crosses(
    store: MessageStore,
) -> None:
    """THE CONTROL for the arm above: the same engine given the posture ``serve`` derives at warn
    brings the lane up, so the refusal above is the missing posture and not the hop itself."""
    stamped = hop_posture_from_ai(AiSettings(), enforcement=SecurityEnforcement.WARN)
    failed, degraded = await _embedded_engine_lane(store, hop_posture=stamped)
    assert failed is None
    assert _LANE not in degraded


class _FalsyAiSettings(AiSettings):
    """An ``[ai]`` section that tests false. No real ``AiSettings`` does (it defines no ``__bool__``
    or ``__len__``); this arm is the one that discriminates: it pins that ``create_managed_app``
    tests ``ai_settings`` against None, not its truthiness, before it skips stamping."""

    def __bool__(self) -> bool:
        return False


@pytest.mark.parametrize("ai_settings", [AiSettings(), _FalsyAiSettings()], ids=["ai", "falsy_ai"])
async def test_the_managed_app_stamps_its_engine_whenever_ai_settings_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ai_settings: AiSettings
) -> None:
    """BACKLOG #4527: ``serve`` always stamps. ``serve`` passes ``settings.ai``, which its
    ``ai: AiSettings`` annotation keeps from being None (the assert checks only the default), and
    ``create_managed_app`` gives its engine the posture derived from ``[security].enforcement``
    whenever ``ai_settings`` is not None, so ``serve``'s runners are never built unstamped. The
    ``ai`` arm passed before this change too; ``falsy_ai`` is the one that failed. The probe
    records the engine's posture at ``engine.start`` and fails startup."""
    assert ServiceSettings().ai is not None
    seen: list[HopPosture | None] = []

    async def _probe(self: Engine) -> None:
        seen.append(self._hop_posture)
        raise RuntimeError("PROBE: engine.start reached")

    monkeypatch.setattr(Engine, "start", _probe)
    app = create_managed_app(
        store_settings=StoreSettings(path=str(tmp_path / "stamp.db"), allow_unencrypted_phi=True),
        poll_interval=0.05,
        ai_settings=ai_settings,
        security_settings=SecuritySettings(
            enforcement=SecurityEnforcement.WARN, allow_unencrypted_phi=True
        ),
        allow_no_auth=True,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    with pytest.raises(RuntimeError, match="PROBE: engine.start reached"):
        async with app.router.lifespan_context(app):
            pass  # pragma: no cover -- the probe fails startup
    assert seen == [HopPosture(enforcing=False)]


async def test_serve_allows_declared_cleartext_http_outbound(store: MessageStore) -> None:
    # Finding 6: a cleartext http egress that PASSES build_check must also come up at serve. Before the
    # fix the HTTP cell fail-closed to prod-PHI when unstamped and wrongly degraded the lane at serve.
    #
    # The lane used to qualify via the synthetic data label; since ADR 0153 it qualifies via the
    # per-destination declaration instead. The finding under test — that the LIVE build reads the
    # stamped posture rather than fail-closing — is unchanged, and the declaration is a sharper probe
    # of it: it must survive the trip through build_outbound_connection into the live rebuild.
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_REST",
            Rest(url="http://partner.example.com/ingest"),
            cleartext_accepted=True,
            cleartext_reason="legacy partner endpoint has no TLS",
        )
    )
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        hop_posture=PROD_PHI,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert runner.outbound_failed("OB_REST") is None  # lane built + live, not refused
        assert "OB_REST" not in runner.degraded_outbound()
    finally:
        await runner.stop()


async def test_serve_degrades_synthetic_cleartext_http_outbound(store: MessageStore) -> None:
    """ADR 0153 at serve: the synthetic label no longer keeps an undeclared cleartext lane alive."""
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection("OB_REST", Rest(url="http://partner.example.com/ingest"))
    )
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        hop_posture=SYNTHETIC_ENFORCING,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert "OB_REST" in runner.degraded_outbound()
    finally:
        await runner.stop()


async def test_serve_prod_phi_still_refuses_cleartext_http(store: MessageStore) -> None:
    # The prod-PHI HTTP refusal is preserved by the stamped posture (not loosened by Fix A).
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection("OB_REST", Rest(url="http://partner.example.com/ingest"))
    )
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        hop_posture=PROD_PHI,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert "OB_REST" in runner.degraded_outbound()
    finally:
        await runner.stop()


async def test_reload_rebuild_stamps_posture_no_spurious_refusal(store: MessageStore) -> None:
    # Finding 6 reload path: _reconcile_outbounds rebuilds outside the build_check scope. Without
    # stamping, adding a synthetic-OK cleartext http lane on reload would raise InsecureHopRefused AFTER
    # intake is quiesced ("connector builds here cannot fail"). With stamping the reload swaps cleanly.
    reg0 = Registry()
    reg0.add_outbound(build_outbound_connection("OB_TCP", Tcp(host="127.0.0.1", port=5000)))
    runner = RegistryRunner(
        reg0,
        store,
        poll_interval=0.02,
        hop_posture=SYNTHETIC,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        reg1 = Registry()
        reg1.add_outbound(build_outbound_connection("OB_TCP", Tcp(host="127.0.0.1", port=5000)))
        reg1.add_outbound(
            build_outbound_connection(
                "OB_REST",
                Rest(url="http://partner.example.com/ingest"),
                cleartext_accepted=True,
                cleartext_reason="legacy partner endpoint has no TLS",
            )
        )
        await runner.reload(reg1)  # must not raise InsecureHopRefused
        assert runner.outbound_failed("OB_REST") is None
    finally:
        await runner.stop()


# --- Fix B: verify-off / credentialed cells clamp the escape to non production-PHI (findings 4,5) ---


def test_mllp_verify_off_refuses_prod_phi_even_with_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.transports.mllp import MLLPDestination

    monkeypatch.setenv(INSECURE_TLS_ESCAPE_ENV, "1")
    cfg = Destination(
        name="OB",
        type=ConnectorType.MLLP,
        settings={"host": REMOTE, "port": 5000, "tls": True, "tls_verify": False},
    )
    # Finding 5: the escape must NOT silence a production-PHI verify-off hop.
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="tls_verify=false"):
        MLLPDestination(cfg)
    # Non-production PHI + escape still crosses (escape clamp only bites production-PHI).
    with active_hop_posture(STAGING_PHI):
        MLLPDestination(cfg)


def test_ftps_verify_off_refuses_prod_phi_even_with_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.transports.remotefile import RemoteFileDestination

    monkeypatch.setenv(INSECURE_TLS_ESCAPE_ENV, "1")
    cfg = Destination(
        name="OB",
        type=ConnectorType.REMOTEFILE,
        settings={
            "host": REMOTE,
            "remote_dir": "/in",
            "protocol": "ftps",
            "tls_verify": False,
        },
    )
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="tls_verify=false"):
        RemoteFileDestination(cfg)
    with active_hop_posture(STAGING_PHI):
        RemoteFileDestination(cfg)  # crosses with the escape on non-prod


def test_credentialed_ftp_refuses_every_posture_even_with_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.transports.remotefile import RemoteFileDestination

    monkeypatch.setenv(INSECURE_TLS_ESCAPE_ENV, "1")
    cfg = Destination(
        name="OB",
        type=ConnectorType.REMOTEFILE,
        settings={
            "host": REMOTE,
            "remote_dir": "/in",
            "protocol": "ftp",
            "username": "u",
            "password": "p",
        },
    )
    # Finding 4 clamped the strictly-worse credential-on-the-wire hop on production-PHI. Vault
    # BACKLOG #2636 made it absolute, as SMTP's cleartext-credential arm is: the escape crosses it
    # on no posture, non-prod included.
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="CLEARTEXT"):
        RemoteFileDestination(cfg)
    with active_hop_posture(STAGING_PHI), pytest.raises(ValueError, match="CLEARTEXT"):
        RemoteFileDestination(cfg)


# --- Fix C: engine<->store weakened-TLS clamp (finding 3) --------------------------------------


def _weakened_store() -> StoreSettings:
    return StoreSettings(
        backend=StoreBackend.SQLSERVER,
        server="db",
        database="mf",
        username="svc",
        password="pw",
        auth=SqlAuth.SQL,
        trust_server_certificate=True,  # the weakened (MITM-able) TLS posture
    )


@pytest.mark.parametrize("escape", [True, False], ids=["escape", "no-escape"])
def test_store_tls_refuses_weakened_at_every_posture(
    monkeypatch: pytest.MonkeyPatch, escape: bool
) -> None:
    # Owner ruling 2026-11-14 (vault BACKLOG #3533 item 2): the store login never crosses a weakened
    # hop, so the escape on a warn (STAGING_PHI) posture, which used to build the string, refuses too.
    if escape:
        monkeypatch.setenv(INSECURE_TLS_ESCAPE_ENV, "1")
    else:
        monkeypatch.delenv(INSECURE_TLS_ESCAPE_ENV, raising=False)
    s = _weakened_store()
    for posture in (PROD_PHI, STAGING_PHI, SYNTHETIC, None):
        with active_hop_posture(posture), pytest.raises(ValueError, match="MITM-able"):
            connection_string(s)


def test_postgres_build_ssl_refuses_weakened_at_every_posture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The Postgres engine<->store twin is keyed identically to the SQL Server one. The warn posture
    # with the escape used to return a CERT_NONE context here (vault BACKLOG #3533 item 2).
    from messagefoundry.store.postgres import _build_ssl

    monkeypatch.setenv(INSECURE_TLS_ESCAPE_ENV, "1")
    for weak in ({"trust_server_certificate": True}, {"encrypt": False}):
        pg = StoreSettings(
            backend=StoreBackend.POSTGRES,
            server="db.example",
            database="mefor",
            username="mefor",
            **weak,  # type: ignore[arg-type]
        )
        for posture in (PROD_PHI, STAGING_PHI, None):
            with pytest.raises(ValueError, match="MITM-able"):
                _build_ssl(pg, posture=posture)
