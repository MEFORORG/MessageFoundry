# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Posture-keyed transport-hop refusal — the ``db-inbound-cli`` cell group (#200, ADR 0092).

Covers three cells that consume the shared authority in ``config/tls_policy.py``:

* **DB egress/lookup** (``transports/database.py``, plus the reference-sync twin in
  ``pipeline/reference_sync.py``): the customer-DB weakened-TLS (verify-off) refusal — a STRICT
  verify-off cell refused at every posture, which the global escape does not reach (vault BACKLOG
  #3533 item 2), plus the per-connection ``tls_hop_attested`` opt-in and the zero-I/O send-time
  byte-crossing re-assertion.
* **Inbound listeners** (``pipeline/wiring_runner.py``): the four exposed-gate checks
  (MLLP/HTTP/DIMSE/TCP) with ``--allow-insecure-bind`` CLAMPED so a production-PHI listener refuses
  cleartext even with the flag.
* **CLI** (``__main__.py``): the ``[api]`` cleartext-bind ``--allow-insecure-bind`` clamp on a prod-PHI
  instance.

Store Postgres/SQL Server engine<->store TLS is exercised by the CI store legs; this file gates on
SQLite + pure logic only (no optional extras).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import (
    HopPosture,
    InsecureHopRefused,
    active_hop_posture,
)
from messagefoundry.config.wiring import WiringError
from messagefoundry.pipeline.wiring_runner import (
    _inbound_insecure_bind_permitted,
    check_dimse_tls_exposure,
    check_http_tls_exposure,
    check_mllp_tls_exposure,
    check_tcp_tls_exposure,
)
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from messagefoundry.transports.database import (
    DatabaseDestination,
    DatabaseLookupExecutor,
    DatabaseSource,
    _assert_send_hop,
    _build_dsn,
    _weakened_tls_permitted,
    generic_cleartext_hop_guard,
)
from messagefoundry.transports.db_endpoint import generic_hop_endpoint
from tests.test_database_transport import _NO_MODE_REASON, _TLS_KEYWORDS_WITH_NO_MODE

SAMPLES_CONFIG = Path(__file__).resolve().parents[1] / "samples" / "config"

PROD_PHI = HopPosture(enforcing=True)
STAGING_PHI = HopPosture(enforcing=False)
DEV = HopPosture(enforcing=False)

_WEAK_DB = {"server": "s", "database": "d", "encrypt": False}


def _db_dest(**overrides: object) -> Destination:
    settings: dict[str, object] = {
        "server": "s",
        "database": "d",
        "statement": "INSERT INTO t (x) VALUES (:x)",
        "encrypt": False,
    }
    attested = bool(overrides.pop("tls_hop_attested", False))
    reason = overrides.pop("tls_hop_attested_reason", None)
    settings.update(overrides)
    return Destination(
        name="OB_DB",
        type=ConnectorType.DATABASE,
        settings=settings,
        tls_hop_attested=attested,
        tls_hop_attested_reason=reason,  # type: ignore[arg-type]
    )


# --- DB: the weakened-TLS permission predicate (_weakened_tls_permitted) --------------------------
#
# Owner ruling 2026-11-14 (vault BACKLOG #3533 item 2): a SQL Server DATABASE connection's login
# never crosses a weakened hop on the escape. Only the per-connection attestation permits one. The
# tests below that set the escape on a `warn` posture and expect a refusal failed before the ruling
# was built: that shape used to permit the hop.
def test_db_attestation_always_permits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    assert _weakened_tls_permitted(attested=True) is True


def test_db_escape_on_a_warn_instance_does_not_permit(monkeypatch: pytest.MonkeyPatch) -> None:
    # The shape the escape used to open. The shared predicate still says yes here, so the refusal is
    # the DATABASE cell's own and not a side effect of the clamp.
    from messagefoundry.config.settings import weakened_tls_escape_permitted

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    assert weakened_tls_escape_permitted(STAGING_PHI) is True
    with active_hop_posture(STAGING_PHI):
        assert _weakened_tls_permitted(attested=False) is False


@pytest.mark.parametrize("posture", [PROD_PHI, STAGING_PHI, None], ids=["enforce", "warn", "none"])
@pytest.mark.parametrize("escape", [True, False], ids=["escape", "no-escape"])
def test_db_unattested_is_refused_at_every_posture(
    monkeypatch: pytest.MonkeyPatch, posture: HopPosture | None, escape: bool
) -> None:
    if escape:
        monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    else:
        monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with active_hop_posture(posture):
        assert _weakened_tls_permitted(attested=False) is False


def test_db_shared_predicate_fails_closed_with_no_posture(monkeypatch: pytest.MonkeyPatch) -> None:
    # The shared escape predicate. An explicit warn posture is the control arm.
    from messagefoundry.config.settings import (
        weakened_tls_escape_permitted,
        weakened_tls_escape_permitted_here,
    )

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    assert weakened_tls_escape_permitted(None) is False
    with active_hop_posture(None):  # nothing stamped
        assert weakened_tls_escape_permitted_here() is False
    assert weakened_tls_escape_permitted(STAGING_PHI) is True
    assert weakened_tls_escape_permitted(PROD_PHI) is False
    with active_hop_posture(STAGING_PHI):
        assert weakened_tls_escape_permitted_here() is True
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    assert weakened_tls_escape_permitted(STAGING_PHI) is False


# --- DB: _build_dsn refuses a weakened hop unless it is attested -----------------------------------
def test_build_dsn_prod_phi_weak_tls_refused_with_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="weakened"):
        _build_dsn(dict(_WEAK_DB))


def test_build_dsn_prod_phi_weak_tls_allowed_by_attestation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with active_hop_posture(PROD_PHI):
        dsn = _build_dsn(dict(_WEAK_DB), attested=True)
    assert "Encrypt=no" in dsn


@pytest.mark.parametrize("posture", [PROD_PHI, STAGING_PHI, None], ids=["enforce", "warn", "none"])
def test_build_dsn_audits_an_attested_weak_hop_at_every_posture(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    posture: HopPosture | None,
) -> None:
    # The attestation suppresses a refusal that holds at every posture (vault BACKLOG #3533 item 2),
    # so the audit line fires at every posture. Before this change it fired only while enforcing.
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    caplog.set_level("WARNING", logger="messagefoundry.transports.database")
    with active_hop_posture(posture):
        _build_dsn(dict(_WEAK_DB), attested=True)
    assert "weakened TLS permitted by per-connection tls_hop_attested" in caplog.text


def test_build_dsn_does_not_audit_a_verified_hop(caplog: pytest.LogCaptureFixture) -> None:
    # Control: a verifying hop, attested or not, suppressed nothing, so nothing is audited.
    caplog.set_level("WARNING", logger="messagefoundry.transports.database")
    with active_hop_posture(STAGING_PHI):
        _build_dsn({"server": "s", "database": "d"}, attested=True)
    assert "tls_hop_attested" not in caplog.text


def test_build_dsn_staging_phi_trust_cert_refused_without_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with active_hop_posture(STAGING_PHI), pytest.raises(ValueError, match="weakened"):
        _build_dsn({"server": "s", "database": "d", "trust_server_certificate": True})


@pytest.mark.parametrize(
    "weak",
    [{"encrypt": False}, {"trust_server_certificate": True}],
    ids=["encrypt-false", "trust-server-certificate"],
)
def test_build_dsn_refuses_the_escape_on_a_warn_instance(
    monkeypatch: pytest.MonkeyPatch, weak: dict[str, object]
) -> None:
    # Vault BACKLOG #3533 item 2. Before the ruling this built the weakened string.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with active_hop_posture(DEV), pytest.raises(ValueError, match="weakened") as refused:
        _build_dsn({"server": "s", "database": "d", **weak})
    # The refusal says the escape does not reach the hop, and offers the attestation.
    assert "MEFOR_ALLOW_INSECURE_TLS=1 does not permit it" in str(refused.value)
    assert "tls_hop_attested" in str(refused.value)


# --- DB: DatabaseDestination construction + send-time byte-crossing re-assertion -----------------
def test_database_destination_prod_phi_weak_tls_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")  # inert on prod-PHI (the clamp)
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="weakened"):
        DatabaseDestination(_db_dest())


def test_database_destination_warn_escape_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # Vault BACKLOG #3533 item 2: the shape that used to construct, and then dial at every send.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with active_hop_posture(STAGING_PHI), pytest.raises(ValueError, match="weakened"):
        DatabaseDestination(_db_dest())


def test_database_destination_prod_phi_attested_constructs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    cfg = _db_dest(tls_hop_attested=True, tls_hop_attested_reason="mesh sidecar mTLS")
    with active_hop_posture(PROD_PHI):
        dest = DatabaseDestination(cfg)
    assert dest._weakened_tls is True
    assert dest._hop_attested is True


def test_assert_send_hop_refuses_weak_unpermitted(monkeypatch: pytest.MonkeyPatch) -> None:
    # The escape on a warn posture is the arm that used to pass (vault BACKLOG #3533 item 2).
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with active_hop_posture(STAGING_PHI), pytest.raises(InsecureHopRefused):
        _assert_send_hop(weakened=True, attested=False)


def test_attested_destination_sends_outside_its_build_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A delivery worker runs outside the scope that stamped the build. The tripwire reads no posture,
    # so an attested hop built under enforce reaches the pool from a send with none stamped.
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    cfg = _db_dest(tls_hop_attested=True, tls_hop_attested_reason="mesh sidecar mTLS")
    with active_hop_posture(PROD_PHI):
        dest = DatabaseDestination(cfg)

    async def _no_pool() -> object:
        raise _StopBeforeDial

    # A connect failure with no SQLSTATE comes back as a transient DeliveryError (BACKLOG #5713),
    # so the stop is read from its cause.
    monkeypatch.setattr(dest, "_get_pool", _no_pool)
    with active_hop_posture(None), pytest.raises(DeliveryError) as reached:
        asyncio.run(dest.send('{"x": 1}'))
    assert isinstance(reached.value.__cause__, _StopBeforeDial)


def test_assert_send_hop_noop_when_not_weakened() -> None:
    _assert_send_hop(weakened=False, attested=False)  # verifying TLS: nothing to do


def test_assert_send_hop_permitted_when_attested() -> None:
    _assert_send_hop(weakened=True, attested=True)  # attested secure by other means


# --- DB: the live-lookup executor and the reference-sync twin honour the attestation (#1666) -----
#
# Both cells build their DSN through `_build_dsn` and both dropped the per-connection attestation, so
# a weakened-TLS hop the operator HAD attested was refused on the live-read and reference-sync paths
# while the destination and the poll source crossed it. Since the owner's 2026-09-24 ruling both
# factories take the parameter and write it into this mapping; these tests drive the mapping directly.

_ATTESTED_DB = {
    **_WEAK_DB,
    "tls_hop_attested": True,
    "tls_hop_attested_reason": "proxy-terminated TLS on a dedicated segment",
}


class _StopBeforeDial(RuntimeError):
    """Raised by the faked pool factory once the DSN exists — the dial itself is out of scope here."""


def test_lookup_executor_prod_phi_attested_constructs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with active_hop_posture(PROD_PHI):
        executor = DatabaseLookupExecutor(
            {"clarity": dict(_ATTESTED_DB)}, egress=EgressSettings(deny_by_default=False)
        )
    dsn = executor._dsn["clarity"]
    assert "Encrypt=no" in dsn
    assert "ApplicationIntent=ReadOnly" in dsn  # the ADR 0010 read-only intent is unchanged


def test_lookup_executor_prod_phi_unattested_still_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No-loosen control: with no attestation the clamp still refuses, escape variable set or not.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="weakened"):
        DatabaseLookupExecutor(
            {"clarity": dict(_WEAK_DB)}, egress=EgressSettings(deny_by_default=False)
        )


def test_lookup_executor_reason_without_flag_fails_loud() -> None:
    settings = {**_ATTESTED_DB, "tls_hop_attested": False}
    with pytest.raises(ValueError, match="tls_hop_attested_reason is set without"):
        DatabaseLookupExecutor({"clarity": settings}, egress=EgressSettings(deny_by_default=False))


def test_lookup_executor_flag_without_reason_fails_loud() -> None:
    settings = {k: v for k, v in _ATTESTED_DB.items() if k != "tls_hop_attested_reason"}
    with pytest.raises(ValueError, match="requires tls_hop_attested_reason"):
        DatabaseLookupExecutor({"clarity": settings}, egress=EgressSettings(deny_by_default=False))


def _fail_at_dial(monkeypatch: pytest.MonkeyPatch, seen: list[str]) -> None:
    """Capture the DSN the reference source builds and stop before any socket is opened."""

    async def _fake_make_pool(
        dsn: str, pool_max: int, *, autocommit: bool, login_timeout: int | None
    ) -> object:
        seen.append(dsn)
        raise _StopBeforeDial

    monkeypatch.setattr("messagefoundry.transports.database._make_pool", _fake_make_pool)


def test_reference_source_prod_phi_attested_builds_dsn(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    settings = {**_ATTESTED_DB, "statement": "SELECT code, label FROM t", "key_column": "code"}
    with active_hop_posture(PROD_PHI), pytest.raises(_StopBeforeDial):
        asyncio.run(_load_database_source(settings, EgressSettings(deny_by_default=False)))
    assert "Encrypt=no" in seen[0]


def test_reference_source_prod_phi_unattested_still_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    settings = {**_WEAK_DB, "statement": "SELECT code FROM t", "key_column": "code"}
    with active_hop_posture(PROD_PHI), pytest.raises(ValueError, match="weakened"):
        asyncio.run(_load_database_source(settings, EgressSettings(deny_by_default=False)))
    assert seen == []  # refused BEFORE the pool was ever built


# --- DB: the reference sync carries the posture itself (vault BACKLOG #2354) ----------------------
#
# The two tests above stamp the posture AROUND the call, which no production path does: a sync runs
# after start, outside every active_hop_posture scope. So the refusal read no posture and fell back to
# the unclamped escape, and under `enforce` a DatabaseRef with encrypt=false crossed in the clear. The
# runner now passes the instance posture in. None of the tests below open an ambient scope. Since vault
# BACKLOG #3533 item 2 the weakened-TLS refusal reads no posture at all, so the tests below pin that a
# weakened set refuses whichever posture is handed in.

_WEAK_REF = {**_WEAK_DB, "statement": "SELECT code FROM t", "key_column": "code"}


def test_reference_source_with_no_posture_refuses_even_with_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The defect's own shape. Before #2354 this built the weakened DSN; no posture now fails closed.
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    with active_hop_posture(None), pytest.raises(ValueError, match="weakened"):
        asyncio.run(_load_database_source(dict(_WEAK_REF), EgressSettings(deny_by_default=False)))
    assert seen == []


def test_reference_source_enforcing_posture_clamps_the_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    with pytest.raises(ValueError, match="weakened"):
        asyncio.run(
            _load_database_source(
                dict(_WEAK_REF), EgressSettings(deny_by_default=False), posture=PROD_PHI
            )
        )
    assert seen == []


def test_reference_source_verifying_tls_passes_under_enforce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control: the shipped default (encrypt=true, verification on) is not what the gate refuses.
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    settings = {
        "server": "s",
        "database": "d",
        "statement": "SELECT code FROM t",
        "key_column": "code",
    }
    with pytest.raises(_StopBeforeDial):
        asyncio.run(
            _load_database_source(settings, EgressSettings(deny_by_default=False), posture=PROD_PHI)
        )
    assert "Encrypt=yes" in seen[0]
    assert "TrustServerCertificate=no" in seen[0]


def test_reference_source_non_enforcing_posture_refuses_the_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Vault BACKLOG #3533 item 2: a `warn` instance used to keep its escape here, and the set's
    # login crossed the weakened hop.
    from messagefoundry.pipeline.reference_sync import _load_database_source

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    with pytest.raises(ValueError, match="weakened"):
        asyncio.run(
            _load_database_source(
                dict(_WEAK_REF), EgressSettings(deny_by_default=False), posture=STAGING_PHI
            )
        )
    assert seen == []


def test_reference_runner_refuses_a_weakened_set_at_every_posture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The wiring, not just the helper: a runner refuses the hop whatever posture it was built with.
    from messagefoundry.config.settings import ReferenceSettings
    from messagefoundry.config.wiring import ReferenceSourceSpec, ReferenceSpec
    from messagefoundry.pipeline.reference_sync import ReferenceSyncRunner

    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    seen: list[str] = []
    _fail_at_dial(monkeypatch, seen)
    weak = ReferenceSpec(name="codes", source=ReferenceSourceSpec("database", dict(_WEAK_REF)))
    attested = ReferenceSpec(
        name="codes",
        source=ReferenceSourceSpec("database", {**_ATTESTED_DB, **_WEAK_REF}),
    )
    store: Any = object()  # never reached: the refusal comes before the snapshot write

    def runner(spec: Any, posture: HopPosture | None) -> ReferenceSyncRunner:
        return ReferenceSyncRunner(
            store,
            lambda: [spec],
            ReferenceSettings(),
            hop_posture=posture,
            egress=EgressSettings(deny_by_default=False),
        )

    for posture in (PROD_PHI, STAGING_PHI):
        with pytest.raises(ValueError, match="weakened"):
            asyncio.run(runner(weak, posture)._sync_one(weak))
    assert seen == []
    # Control arm: the same runner on the same warn posture dials an attested set.
    with pytest.raises(_StopBeforeDial):
        asyncio.run(runner(attested, STAGING_PHI)._sync_one(attested))
    assert "Encrypt=no" in seen[0]


def _ref_registry(**ref_kwargs: Any) -> Any:
    from messagefoundry.config.wiring import DatabaseRef, ReferenceSpec, Registry

    reg = Registry()
    source = DatabaseRef(
        server="db.example.org",
        database="d",
        statement="SELECT code FROM t",
        key_column="code",
        **ref_kwargs,
    )
    reg.add_reference(ReferenceSpec(name="codes", source=source))
    return reg


def _build_check(reg: Any, posture: HopPosture | None) -> None:
    from messagefoundry.config.settings import EgressSettings
    from messagefoundry.pipeline.wiring_runner import build_check_registry

    build_check_registry(
        reg,
        inbound_bind_host="127.0.0.1",
        env_values={},
        egress=EgressSettings(deny_by_default=False),
        posture=posture,
    )


def test_build_check_refuses_a_weakened_reference_source(monkeypatch: pytest.MonkeyPatch) -> None:
    # A source every sync would refuse fails `check`, dry-run and reload, and names the set.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with pytest.raises(WiringError, match="weakened") as exc:
        _build_check(_ref_registry(encrypt=False), PROD_PHI)
    assert "'reference:codes'" in str(exc.value)


def test_build_check_passes_a_verifying_reference_source(monkeypatch: pytest.MonkeyPatch) -> None:
    # Control: the shipped default passes the same check under the same posture.
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    _build_check(_ref_registry(), PROD_PHI)


def test_build_check_passes_an_attested_reference_source(monkeypatch: pytest.MonkeyPatch) -> None:
    # Control: the per-connection attestation is the audited way across, as on every other DB hop.
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    _build_check(
        _ref_registry(
            encrypt=False,
            tls_hop_attested=True,
            tls_hop_attested_reason="proxy-terminated TLS on a dedicated segment",
        ),
        PROD_PHI,
    )


def test_build_check_leaves_an_unresolved_reference_source_to_its_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A set staged before its env() value exists must not refuse the whole graph; its sync reports
    # it, as before. The weakened-source test above is the arm that shows the check does run.
    from messagefoundry.config.wiring import env

    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    _build_check(_ref_registry(encrypt=False, password=env("REF_PW_NOT_PROVISIONED")), PROD_PHI)


def test_build_check_refuses_the_escape_on_a_warn_instance(monkeypatch: pytest.MonkeyPatch) -> None:
    # Vault BACKLOG #3533 item 2: this used to pass, and every sync would then have dialled.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with pytest.raises(WiringError, match="weakened"):
        _build_check(_ref_registry(encrypt=False), STAGING_PHI)


async def test_engine_hands_its_posture_to_the_reference_runner(tmp_path: Path) -> None:
    # The last link: the engine builds the runner, so a runner that CAN carry a posture but is never
    # given one would leave the clamp inert on every real serve.
    from messagefoundry.pipeline.engine import Engine
    from messagefoundry.store.store import MessageStore

    store = await MessageStore.open(tmp_path / "ref.db")
    try:
        for posture in (PROD_PHI, None):
            assert (
                Engine(
                    store,
                    hop_posture=posture,
                    egress_settings=EgressSettings(deny_by_default=False),
                )
                ._make_reference_runner()
                ._hop_posture
                is posture
            )
    finally:
        await store.close()


# --- DB: the generic-ODBC dialect's cleartext hop, gated (BACKLOG #1178) -------------------------
#
# The arm the #200 machinery above never reached. `_build_connection` reports the generic dialect
# non-weakened unconditionally, which also disarms `_assert_send_hop`, and `_build_dsn`'s refusal never
# runs on this path -- so before this gate a deploying site would put a generic DB hop on the wire in
# the clear with no refusal and no per-connection declaration behind it. These pin the gradient the arm
# now goes through, and the two ways it correctly stays quiet.

_GENERIC = {
    "server": "db.example",
    "dialect": "generic",
    "odbc_driver": "PostgreSQL Unicode",
    "statement": "INSERT INTO t (x) VALUES (:x)",
}


def _generic_dest(**overrides: object) -> Destination:
    settings: dict[str, object] = dict(_GENERIC)
    attested = bool(overrides.pop("tls_hop_attested", False))
    reason = overrides.pop("tls_hop_attested_reason", None)
    accepted = bool(overrides.pop("cleartext_accepted", False))
    accepted_reason = overrides.pop("cleartext_reason", None)
    settings.update(overrides)
    return Destination(
        name="OB_DB_GEN",
        type=ConnectorType.DATABASE,
        settings=settings,
        tls_hop_attested=attested,
        tls_hop_attested_reason=reason,  # type: ignore[arg-type]
        cleartext_accepted=accepted,
        cleartext_reason=accepted_reason,  # type: ignore[arg-type]
    )


def _generic_source(**overrides: object) -> Source:
    settings: dict[str, object] = dict(_GENERIC)
    del settings["statement"]
    settings["poll_statement"] = "SELECT 1"
    attested = bool(overrides.pop("tls_hop_attested", False))
    reason = overrides.pop("tls_hop_attested_reason", None)
    settings.update(overrides)
    return Source(
        name="IB_DB_GEN",
        type=ConnectorType.DATABASE,
        settings=settings,
        tls_hop_attested=attested,
        tls_hop_attested_reason=reason,  # type: ignore[arg-type]
    )


def test_generic_no_tls_keyword_refused_when_enforcing() -> None:
    # THE DEFECT: no ssl/tls/encrypt keyword at all -> cleartext by absence, and nothing refused it.
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused, match="no TLS keyword"):
        DatabaseDestination(_generic_dest())


def test_generic_disabling_tls_value_refused_when_enforcing() -> None:
    # The other half of the classifier: a TLS keyword pinned to a value that means "not required".
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused, match="SSLmode=disable"):
        DatabaseDestination(_generic_dest(odbc_params={"SSLmode": "disable"}))


_GENERIC_CONNECTORS = [(DatabaseDestination, _generic_dest), (DatabaseSource, _generic_source)]


@pytest.mark.parametrize("keyword", _TLS_KEYWORDS_WITH_NO_MODE)
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_lone_tls_keyword_refused_when_enforcing(
    keyword: str,
    connector: Callable[[Any], object],
    config: Callable[..., Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #2483: a key or certificate path does not count as a mode. The name is relative to an
    # empty directory, so no file can turn this into a key or certificate refusal, and it stays
    # printable ASCII whatever the host's temp path holds.
    monkeypatch.chdir(tmp_path)
    with (
        active_hop_posture(PROD_PHI),
        pytest.raises(InsecureHopRefused, match=_NO_MODE_REASON),
    ):
        connector(config(odbc_params={keyword: "absent"}))


@pytest.mark.parametrize("keyword", _TLS_KEYWORDS_WITH_NO_MODE)
@pytest.mark.parametrize("mode", ["require", "verify-full"])
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_tls_keyword_beside_an_enforcing_mode_is_not_gated(
    keyword: str,
    mode: str,
    connector: Callable[[Any], object],
    config: Callable[..., Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control for the test above: the same keyword crosses once a mode is set beside it.
    monkeypatch.chdir(tmp_path)
    with active_hop_posture(PROD_PHI):
        built = connector(config(odbc_params={keyword: "absent", "sslmode": mode}))
    assert built._cleartext_guard is None  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "params",
    [
        {"sslmode": ""},
        {"sslmode": "  "},
        {"Encrypt": ""},
        {"sslmode": ["disable"]},
        {"sslmode": " require"},
        {"Encrypt": "yes "},
    ],
)
@pytest.mark.parametrize("posture", [PROD_PHI, STAGING_PHI])
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_blank_padded_or_list_mode_refused_at_build(
    params: dict[str, object],
    connector: Callable[[Any], object],
    config: Callable[..., Any],
    posture: HopPosture,
) -> None:
    # Such a value is no evidence of a mode, and a padded one would reach a driver that does not trim
    # as another word. Since BACKLOG #2705 the DSN builder refuses every one of these values on any
    # posture, before the cleartext-hop guard is reached, so the build fails whether or not the
    # instance enforces. The list is refused because its str() holds a quote character; a non-string
    # scalar such as an int is not refused at build and reaches the cleartext-hop guard instead. The
    # classifier still flags all of these (no usable mode) for the posture readers, which judge specs
    # that were never built.
    with active_hop_posture(posture), pytest.raises(ValueError, match="odbc_params value for"):
        connector(config(odbc_params=params))


def test_generic_inbound_poll_refused_when_enforcing() -> None:
    # The poll link dials out on the same hop with the same credential in the same DSN.
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused):
        DatabaseSource(_generic_source())


def test_generic_inbound_poll_unstamped_fails_closed() -> None:
    # The inbound cell shares InsecureHopGuard, so an unstamped build is judged as enforcing there
    # too (BACKLOG #4527), naming the missing posture; a stamped non-enforcing one is the control.
    with pytest.raises(InsecureHopRefused, match="no hop posture was stamped"):
        DatabaseSource(_generic_source())
    with active_hop_posture(STAGING_PHI):
        assert DatabaseSource(_generic_source())


def test_generic_refused_on_an_enforcing_synthetic_instance() -> None:
    # ADR 0153 removed is_phi from the authority, so the refusal keys on the enforcement dial alone --
    # an enforcing instance refuses this hop whether or not it declares itself PHI-carrying.
    with (
        active_hop_posture(HopPosture(enforcing=True)),
        pytest.raises(InsecureHopRefused),
    ):
        DatabaseDestination(_generic_dest())


def test_generic_verifying_keyword_is_not_gated() -> None:
    # The residual the engine genuinely cannot judge stays DELEGATED, not refused: a keyword IS set, and
    # nothing here can tell whether its value verifies the certificate.
    with active_hop_posture(PROD_PHI):
        assert DatabaseDestination(_generic_dest(odbc_params={"SSLmode": "verify-full"}))


@pytest.mark.parametrize(
    ("driver", "params"),
    [
        # BACKLOG #5053: psqlODBC has no Encrypt keyword, so this set no TLS at all.
        ("PostgreSQL Unicode", {"Encrypt": "yes"}),
        ("MySQL ODBC 8.0 Unicode Driver", {"Encrypt": "yes"}),
        # A name the engine cannot place is refused at build since BACKLOG #5041, attested or
        # not: tests/test_generic_odbc_driver_allowlist.py holds those cases.
    ],
)
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_mode_the_driver_family_does_not_read_is_refused(
    driver: str,
    params: dict[str, str],
    connector: Callable[[Any], object],
    config: Callable[..., Any],
) -> None:
    """Red on the previous head, which cleared each of these on any driver name. The engine counts
    a mode only on the keyword and spelling the named family reads. The attestation is the control:
    it still allows the hop, so the refusal is the classifier's and nothing else."""
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused):
        connector(config(odbc_driver=driver, odbc_params=params))
    attested = config(
        odbc_driver=driver,
        odbc_params=params,
        tls_hop_attested=True,
        tls_hop_attested_reason="mesh sidecar mTLS",
    )
    with active_hop_posture(PROD_PHI):
        assert connector(attested)


@pytest.mark.parametrize(
    ("driver", "params"),
    [
        ("MySQL ODBC 8.0 Unicode Driver", {"SSLMODE": "VERIFY_IDENTITY"}),
        ("ODBC Driver 18 for SQL Server", {"Encrypt": "yes"}),
        ("PostgreSQL", {"SSLmode": "verify-full"}),
    ],
)
def test_generic_mode_the_driver_family_reads_is_not_gated(
    driver: str, params: dict[str, str]
) -> None:
    # The control for the test above: each family's own keyword and spelling stays delegated.
    with active_hop_posture(PROD_PHI):
        assert DatabaseDestination(_generic_dest(odbc_driver=driver, odbc_params=params))


def test_sqlserver_preset_is_untouched_by_the_generic_gate() -> None:
    # Scope: the preset keeps its own weakened-TLS refusal and gains none of this gradient's arms.
    with active_hop_posture(PROD_PHI):
        assert DatabaseDestination(
            Destination(
                name="OB_DB",
                type=ConnectorType.DATABASE,
                settings={"server": "s", "database": "d", "statement": "INSERT INTO t VALUES (:x)"},
            )
        )


@pytest.mark.parametrize("server", ["localhost", "127.0.0.1", "127.0.0.1:5432", "[::1]:5432"])
def test_generic_loopback_hop_allowed(server: str) -> None:
    # An on-box hop puts no byte on a network. Every port-suffix spelling is here because
    # is_loopback_hop_host never resolves DNS: a suffix left on the host reads as a name, is treated
    # as remote, and would refuse a genuinely on-box dev hop.
    with active_hop_posture(PROD_PHI):
        assert DatabaseDestination(_generic_dest(server=server))


@pytest.mark.parametrize(
    "server",
    [
        "127.0.0.1,remote.example",
        "localhost,remote.example",
        "[::1],remote.example",
        "[::1]:5432,remote.example",
        "127.0.0.1,5432,remote.example",
        "127.0.0.1,5432",
        "::1,remote.example",
    ],
)
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_server_with_a_comma_is_not_on_box(
    server: str, connector: Callable[[Any], object], config: Callable[..., Any]
) -> None:
    """BACKLOG #4874. libpq reads a comma in a host as a list of hosts, so a ``server`` that starts
    with a loopback address can still name a remote host after the comma. The guard read loopback
    from the first comma element, so each of these crossed with no TLS keyword on an enforcing
    instance. Red on the previous head. The control is the first element alone, which is on-box."""
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused):
        connector(config(server=server))
    first = server.split(",")[0]
    with active_hop_posture(PROD_PHI):
        assert connector(config(server=first))


_MS_DRIVER = "ODBC Driver 18 for SQL Server"


@pytest.mark.parametrize("server", ["127.0.0.1,1433", "localhost,1433", "[::1],1433"])
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_sql_server_comma_port_is_on_box(
    server: str, connector: Callable[[Any], object], config: Callable[..., Any]
) -> None:
    """BACKLOG #4874. ``host,port`` is Microsoft's own spelling of a SQL Server ``server``, and
    its driver ignores ``PORT``, so a loopback host with a comma port is on-box on that driver.
    Red on the previous head, which read every comma ``server`` whole. The control is the same
    text on psqlODBC, which reads the comma as a host list and is refused."""
    with active_hop_posture(PROD_PHI):
        assert connector(config(server=server, odbc_driver=_MS_DRIVER))
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused):
        connector(config(server=server))


@pytest.mark.parametrize(
    "server",
    ["127.0.0.1,remote.example", "127.0.0.1,1433,x", "127.0.0.1,1433,remote.example", ",1433"],
)
@pytest.mark.parametrize(("connector", "config"), _GENERIC_CONNECTORS)
def test_generic_sql_server_other_comma_is_not_on_box(
    server: str, connector: Callable[[Any], object], config: Callable[..., Any]
) -> None:
    # BACKLOG #4874: on Microsoft's driver only `host,<port>` is split; anything else holding a
    # comma is read whole, as a remote host. The control is a plain loopback host on that driver.
    with active_hop_posture(PROD_PHI), pytest.raises(InsecureHopRefused):
        connector(config(server=server, odbc_driver=_MS_DRIVER))
    with active_hop_posture(PROD_PHI):
        assert connector(config(server="127.0.0.1", odbc_driver=_MS_DRIVER))


def test_generic_attestation_allows_and_is_audited(caplog: pytest.LogCaptureFixture) -> None:
    cfg = _generic_dest(tls_hop_attested=True, tls_hop_attested_reason="mesh sidecar mTLS")
    with caplog.at_level("WARNING"), active_hop_posture(PROD_PHI):
        assert DatabaseDestination(cfg)
    assert any("operator attestation" in r.getMessage() for r in caplog.records), caplog.records


def test_generic_acceptance_warns_and_crosses(caplog: pytest.LogCaptureFixture) -> None:
    cfg = _generic_dest(cleartext_accepted=True, cleartext_reason="isolated lab VLAN, no PHI")
    with caplog.at_level("WARNING"), active_hop_posture(PROD_PHI):
        assert DatabaseDestination(cfg)
    assert any("cleartext hop crossed" in r.getMessage() for r in caplog.records), caplog.records


def test_generic_non_enforcing_instance_warns() -> None:
    with active_hop_posture(STAGING_PHI):
        assert DatabaseDestination(_generic_dest())


def test_generic_unstamped_posture_fails_closed() -> None:
    # Identical semantics to every other InsecureHopGuard cell: an unstamped build (a direct test or
    # embedding; serve's live builds stamp) is judged as enforcing since BACKLOG #4527, so the
    # off-box generic hop with no TLS keyword is refused, naming the missing posture. It used to no-op.
    with pytest.raises(InsecureHopRefused, match="no hop posture was stamped"):
        DatabaseDestination(_generic_dest())


def test_generic_send_reasserts_at_the_byte_crossing() -> None:
    """The generic twin of ``_assert_send_hop``. Construction already refuses a REFUSE-disposition hop,
    so this backstop can only ever fire as a tripwire -- what it has to prove is that ``send()``
    consults the guard BEFORE any I/O, not that a normally-built destination raises. So the guard is
    swapped for a refusing one and the send must not reach the pool (no aioodbc import, no bind)."""
    with active_hop_posture(STAGING_PHI):  # a non-enforcing posture -> the construction gate warns
        dest = DatabaseDestination(_generic_dest())
    assert dest._cleartext_guard is not None
    with active_hop_posture(PROD_PHI):
        refusing = generic_cleartext_hop_guard(
            dict(_GENERIC),
            cell="DATABASE outbound",
            attested=False,
            attested_reason=None,
            connection=None,
        )
    assert refusing is not None
    dest._cleartext_guard = refusing
    # Raised classified, as the lane-stopping configuration fault (BACKLOG #8214 item 22).
    with pytest.raises(NegativeAckError) as refused:
        asyncio.run(dest.send('{"x": 1}'))
    _assert_hop_config_fault(refused.value)
    assert dest._pool is None  # refused before anything was opened


def _assert_hop_config_fault(err: NegativeAckError) -> None:
    assert err.code == "insecure-hop-refused"
    assert (err.permanent, err.config_fault, err.credential_fault) == (True, True, False)
    assert isinstance(err.__cause__, InsecureHopRefused)
    assert str(err).startswith("DATABASE send refused: ")


def test_weakened_send_refusal_is_classified(monkeypatch: pytest.MonkeyPatch) -> None:
    """The weakened-TLS tripwire at send (``_assert_send_hop``) raises the refusal as the same
    lane-stopping configuration fault, before the pool is touched (BACKLOG #8214 item 22). The
    destination is built attested, then loses the attestation, standing in for a build that
    reached send() around the construction gate."""
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    cfg = _db_dest(tls_hop_attested=True, tls_hop_attested_reason="mesh sidecar mTLS")
    with active_hop_posture(PROD_PHI):
        dest = DatabaseDestination(cfg)
    dest._hop_attested = False
    with pytest.raises(NegativeAckError) as refused:
        asyncio.run(dest.send('{"x": 1}'))
    _assert_hop_config_fault(refused.value)
    assert dest._pool is None  # refused before anything was opened


def test_generic_guard_is_none_off_the_arm() -> None:
    # None means two different things, and neither is "gated". A non-generic dialect is not this arm;
    # a generic hop whose keyword was addressed is the delegated residual.
    assert (
        generic_cleartext_hop_guard(
            {"server": "s", "database": "d"},
            cell="DATABASE outbound",
            attested=False,
            attested_reason=None,
            connection=None,
        )
        is None
    )
    assert (
        generic_cleartext_hop_guard(
            dict(_GENERIC) | {"odbc_params": {"SSLmode": "verify-full"}},
            cell="DATABASE outbound",
            attested=False,
            attested_reason=None,
            connection=None,
        )
        is None
    )


@pytest.mark.parametrize(
    ("server", "params", "expected"),
    [
        ("db.example", {}, ("db.example", 0)),
        ("db.example", {"PORT": "5432"}, ("db.example", 5432)),
        # BACKLOG #4874: a comma can name a second host, so the whole text is the host.
        ("db.example,1521", {"PORT": "5432"}, ("db.example,1521", 5432)),
        ("127.0.0.1,remote.example", {}, ("127.0.0.1,remote.example", 0)),
        ("[::1]:5432,remote.example", {}, ("[::1]:5432,remote.example", 0)),
        ("127.0.0.1:5432", {}, ("127.0.0.1", 5432)),
        ("[::1]:5432", {}, ("::1", 5432)),
        ("[fe80::1]", {}, ("fe80::1", 0)),
        ("fe80::1", {}, ("fe80::1", 0)),  # a bare v6 literal keeps all its colons
        ("db.example", {"PORT": "not-a-port"}, ("db.example", 0)),
        ("db.example", {"PORT": "9" * 4400}, ("db.example", 0)),  # no int() digit-limit crash
        # ONE definition of "is this a port": an unusable suffix falls through to the keyword rather
        # than swallowing the question, so both lookups agree on what counts.
        # An unusable suffix is not a port, so the text is read whole and the keyword gives the port.
        ("db.example:notaport", {"PORT": "5432"}, ("db.example:notaport", 5432)),
        ("db.example:999999", {"PORT": "5432"}, ("db.example:999999", 5432)),
        # BACKLOG #4874: text the split would drop is never left behind a loopback host.
        ("[::1]remote.example", {}, ("[::1]remote.example", 0)),
        ("[::1]:5432x", {}, ("[::1]:5432x", 0)),
        ("127.0.0.1 : 5432", {}, ("127.0.0.1 : 5432", 0)),
        # An empty bracketed host is read whole, so a refusal names the text the driver is handed.
        ("[]", {}, ("[]", 0)),
        ("[]:5432", {}, ("[]:5432", 0)),
    ],
)
def test_generic_hop_endpoint_splits(
    server: str, params: dict[str, str], expected: tuple[str, int]
) -> None:
    assert generic_hop_endpoint(server, params, reads_comma_port=False) == expected


@pytest.mark.parametrize(
    ("server", "params", "comma_port", "expected"),
    [
        # BACKLOG #4874: Microsoft's driver reads `host,port` as one host and its port.
        ("127.0.0.1,1433", {}, True, ("127.0.0.1", 1433)),
        ("[::1],1433", {}, True, ("::1", 1433)),
        ("db.example,1433", {"PORT": "5432"}, True, ("db.example", 1433)),
        # Microsoft's driver ignores PORT, so it is never read as that driver's port.
        ("127.0.0.1", {"PORT": "5432"}, True, ("127.0.0.1", 0)),
        ("127.0.0.1,remote.example", {"PORT": "5432"}, True, ("127.0.0.1,remote.example", 0)),
        # Anything else holding a comma is read whole on that driver too.
        ("127.0.0.1,remote.example", {}, True, ("127.0.0.1,remote.example", 0)),
        ("127.0.0.1,1433,x", {}, True, ("127.0.0.1,1433,x", 0)),
        ("127.0.0.1,1433,1433", {}, True, ("127.0.0.1,1433,1433", 0)),
        ("127.0.0.1,99999", {}, True, ("127.0.0.1,99999", 0)),
        ("127.0.0.1,0", {}, True, ("127.0.0.1,0", 0)),
        # A leading zero is refused, as the egress reading refuses it in PORT.
        ("127.0.0.1,01433", {}, True, ("127.0.0.1,01433", 0)),
        ("[],1433", {}, True, ("[],1433", 0)),
        ("127.0.0.1, 1433", {}, True, ("127.0.0.1, 1433", 0)),
        ("127.0.0.1 ,1433", {}, True, ("127.0.0.1 ,1433", 0)),
        ("127.0.0.1,\u00b9433", {}, True, ("127.0.0.1,\u00b9433", 0)),
        ("127.0.0.1,", {}, True, ("127.0.0.1,", 0)),
        (",1433", {}, True, (",1433", 0)),
        ("127.0.0.1:5432,1433", {}, True, ("127.0.0.1:5432,1433", 0)),
        ("tcp:127.0.0.1,1433", {}, True, ("tcp:127.0.0.1,1433", 0)),
        ("[::1]x,1433", {}, True, ("[::1]x,1433", 0)),
        # The same spelling on every other driver stays whole.
        ("127.0.0.1,1433", {}, False, ("127.0.0.1,1433", 0)),
        ("127.0.0.1,1433", {"PORT": "5432"}, False, ("127.0.0.1,1433", 5432)),
    ],
)
def test_generic_hop_endpoint_comma_port(
    server: str, params: dict[str, str], comma_port: bool, expected: tuple[str, int]
) -> None:
    assert generic_hop_endpoint(server, params, reads_comma_port=comma_port) == expected


# --- INBOUND: the --allow-insecure-bind clamp predicate -----------------------------------------
@pytest.mark.parametrize(
    ("allow_flag", "attested", "posture", "expected"),
    [
        (False, True, PROD_PHI, True),  # attestation permits regardless of the flag
        (False, False, DEV, False),  # no flag -> refused (byte-identical to the shipped gate)
        (True, False, PROD_PHI, False),  # CLAMP: prod-PHI refuses cleartext even WITH the flag
        (True, False, STAGING_PHI, True),  # non-prod PHI: the flag is honored (warn)
        (True, False, DEV, True),  # synthetic: the flag is honored (warn)
        (True, False, None, True),  # unstamped (direct/embedding): shipped warn preserved
    ],
)
def test_inbound_insecure_bind_permitted(
    allow_flag: bool, attested: bool, posture: HopPosture | None, expected: bool
) -> None:
    assert (
        _inbound_insecure_bind_permitted(
            allow_insecure_bind=allow_flag, attested=attested, posture=posture
        )
        is expected
    )


# --- INBOUND: the four exposed-gate checks, posture-keyed ----------------------------------------
def _src(conn: ConnectorType, *, host: str = "0.0.0.0", tls: bool = False, attested: bool = False):
    settings: dict[str, object] = {"host": host}
    if tls:
        settings["tls"] = True
    return Source(
        type=conn,
        settings=settings,
        tls_hop_attested=attested,
        # ADR 0153 retro-fitted flag-implies-reason onto the attestation pair.
        tls_hop_attested_reason="dedicated management VLAN" if attested else None,
    )


_INBOUND_CHECKS = {
    ConnectorType.MLLP: check_mllp_tls_exposure,
    ConnectorType.HTTP: check_http_tls_exposure,
    ConnectorType.DIMSE: check_dimse_tls_exposure,
    ConnectorType.TCP: check_tcp_tls_exposure,
    ConnectorType.X12: check_tcp_tls_exposure,
}


@pytest.mark.parametrize("conn", list(_INBOUND_CHECKS))
def test_inbound_no_flag_refuses(conn: ConnectorType) -> None:
    check = _INBOUND_CHECKS[conn]
    with pytest.raises(WiringError):
        check(_src(conn), "IB", allow_insecure_bind=False, posture=DEV)


@pytest.mark.parametrize("conn", list(_INBOUND_CHECKS))
def test_inbound_flag_clamped_on_prod_phi(conn: ConnectorType) -> None:
    check = _INBOUND_CHECKS[conn]
    with pytest.raises(WiringError):
        check(_src(conn), "IB", allow_insecure_bind=True, posture=PROD_PHI)


@pytest.mark.parametrize("conn", list(_INBOUND_CHECKS))
def test_inbound_flag_honored_on_staging(conn: ConnectorType) -> None:
    check = _INBOUND_CHECKS[conn]
    check(_src(conn), "IB", allow_insecure_bind=True, posture=STAGING_PHI)  # warns, no raise


@pytest.mark.parametrize("conn", list(_INBOUND_CHECKS))
def test_inbound_attestation_crosses_prod_phi(conn: ConnectorType) -> None:
    check = _INBOUND_CHECKS[conn]
    check(
        _src(conn, attested=True), "IB", allow_insecure_bind=False, posture=PROD_PHI
    )  # attested, no raise


@pytest.mark.parametrize("conn", list(_INBOUND_CHECKS))
def test_inbound_loopback_passes(conn: ConnectorType) -> None:
    check = _INBOUND_CHECKS[conn]
    check(_src(conn, host="127.0.0.1"), "IB", allow_insecure_bind=False, posture=PROD_PHI)


def test_inbound_mllp_tls_on_passes() -> None:
    # A TLS-on MLLP listener passes unconditionally even on prod-PHI without the flag.
    check_mllp_tls_exposure(
        _src(ConnectorType.MLLP, tls=True), "IB", allow_insecure_bind=False, posture=PROD_PHI
    )


def test_inbound_unstamped_flag_honored() -> None:
    # An unstamped posture (a direct/embedding call outside the enforced serve/reload gate, which always
    # stamps a real posture) preserves the shipped --allow-insecure-bind warn (no raise).
    check_mllp_tls_exposure(_src(ConnectorType.MLLP), "IB", allow_insecure_bind=True, posture=None)


# --- CLI: the [api] cleartext-bind --allow-insecure-bind clamp (full serve, uvicorn mocked) ------
def test_serve_prod_phi_refuses_cleartext_even_with_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip(
        "psutil"
    )  # the serve path pulls api.metrics; psutil is a CI-installed extra
    from messagefoundry.__main__ import main
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())  # pass the keyless-PHI gate
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    (tmp_path / "messagefoundry.toml").write_text(
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n",
        encoding="utf-8",
    )
    rc = main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod", "--allow-insecure-bind"])
    assert rc == 2
    err = capsys.readouterr().err
    # The bind clamp keys on [security].enforcement (default enforce), not the production tier — so the
    # refuse message references the enforcement level (a staging PHI instance at enforce refuses too;
    # see test_cli.test_serve_insecure_bind_clamp_keys_on_enforcement_not_tier).
    assert "enforcement=enforce" in err and "--allow-insecure-bind cannot relax" in err


def test_serve_dev_honors_flag_under_warn_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip(
        "psutil"
    )  # the serve path pulls api.metrics; psutil is a CI-installed extra
    from messagefoundry.__main__ import main
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    # The flag is CLAMPED INERT while enforcing. That clamp used to need enforcing AND PHI, and
    # this test escaped it by declaring the box synthetic; BACKLOG #1279 left the dial as the only
    # key. This proves the flag is HONORED where it can be -- the clamp itself is tested elsewhere.
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n',
        encoding="utf-8",
    )
    rc = main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev", "--allow-insecure-bind"])
    assert rc == 0
    err = capsys.readouterr().err
    # The flag is honored (loud warning), not refused. BACKLOG #1672: the warning names the minted
    # placeholder the engine then serves on, not a cleartext hop.
    assert "self-signed placeholder" in err
    assert "PRODUCTION PHI" not in err


# BACKLOG #1966: the serve fixtures here test the inbound DB hop gate, which now runs after the
# forwarding gate, so they carry verified off-box forwarding (tests/conftest.py).
pytestmark = pytest.mark.usefixtures("verified_log_forwarding")
