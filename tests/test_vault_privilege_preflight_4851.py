# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Vault BACKLOG #4851: the open findings on the Vault token preflight (ADR 0216, #2903 slice A).

In the conditional this repo requires (a not-deployed beta): an enforcing first deployment would
have started on a Vault token able to turn off an audit device, seal Vault, read its storage raw,
start a root-token generation or a rekey, delete or restore the store key, trim it or export one
version of it, and on a connector-secret token able to export the store key. ``GET
/security/posture`` would not have said what the preflight read, and a probe that hung would have
held the start for as long as hvac let it.

Every Vault answer is MOCKED by the fake client the ``check-privileges`` tests use, and every token
is a synthetic string. No test opens a socket.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest

from messagefoundry import vault_preflight
from messagefoundry.config.settings import SecuritySettings
from messagefoundry.privilege_check import (
    VAULT_REFUSING_CLASS,
    HopState,
    VaultConsumer,
    serve_verdict,
    vault_admin_paths,
    vault_hop,
    vault_preflight_outcome,
)
from messagefoundry.privilege_probes import VaultTokenReading, probe_vault, read_vault_token
from messagefoundry.store.privilege import PreflightOutcome
from messagefoundry.vault_preflight import VaultPrivilegeError, run_vault_privilege_preflight
from tests.test_vault_ldap_privilege_probes import (
    _KEK,
    _TOKEN,
    _VAULT_ADDR,
    Forbidden,
    _FakeVault,
    _least_caps,
    _reading,
)
from tests.test_vault_privilege_preflight import (
    _KV,
    _KV_PATH,
    _STORE,
    _VAULT_SETTINGS,
    _AuditStore,
    _hop,
    _managed_app,
    _probe,
    _sqlite_report,
    _vault_env,
)

# --- refusal gaps: sys paths and Transit key paths ---------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "sys/audit/messagefoundry-check-privileges",
        "sys/seal",
        "sys/raw/messagefoundry-check-privileges",
        "sys/generate-root/attempt",
        "sys/rekey/init",
        f"transit/keys/{_KEK}/trim",
        f"transit/keys/{_KEK}/import",
        f"transit/keys/{_KEK}/import_version",
        f"transit/export/encryption-key/{_KEK}/latest",
        f"transit/export/hmac-key/{_KEK}/latest",
        f"transit/restore/{_KEK}",
    ],
)
def test_each_newly_asked_path_is_in_the_refusing_class(path: str) -> None:
    hop = _hop(caps=_least_caps() | {path: ["update"]})
    assert hop.state is HopState.OVER_GRANTED
    assert any(r.startswith(f"{path} grants update") for r in hop.refusing)
    assert vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.REFUSE
    )


@pytest.mark.parametrize("cap", ["delete", "update", "create"])
def test_a_grant_that_deletes_or_rewrites_the_store_key_refuses(cap: str) -> None:
    hop = _hop(caps=_least_caps() | {f"transit/keys/{_KEK}": ["read", cap]})
    assert hop.state is HopState.OVER_GRANTED
    assert any(f"transit/keys/{_KEK} grants {cap}" in r for r in hop.refusing)
    assert vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.REFUSE
    )


def test_list_beside_delete_on_the_key_splits_into_the_two_classes() -> None:
    hop = _hop(caps=_least_caps() | {f"transit/keys/{_KEK}": ["delete", "list", "read"]})
    assert [r for r in hop.refusing if "list" in r] == []
    assert f"transit/keys/{_KEK} also grants list" in hop.detail


def test_a_kv_path_holding_delete_is_not_read_as_a_transit_key() -> None:
    """The control: only a path whose config path was asked about is a Transit key."""
    vault = _FakeVault(caps={_KV_PATH: ["delete", "read"]})
    reading = read_vault_token(
        lambda: _TOKEN,
        lambda: _VAULT_ADDR,
        lambda a, t: vault,
        lambda: {_KV_PATH: frozenset({"read"})},
    )
    hop = vault_hop(_KV, reading)
    assert hop.refusing == ()
    assert f"{_KV_PATH} also grants delete" in hop.detail


# --- a connector-secret token holding export on the store key ----------------------------------


def _kv_reading(vault: _FakeVault, other_keys: Any = None) -> VaultTokenReading:
    return read_vault_token(
        lambda: _TOKEN,
        lambda: _VAULT_ADDR,
        lambda a, t: vault,
        lambda: {_KV_PATH: frozenset({"read"})},
        other_keys=other_keys,
    )


def test_a_secrets_token_that_can_export_the_store_key_refuses() -> None:
    export = f"transit/export/encryption-key/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], export: ["read"]})
    hop = vault_hop(_KV, _kv_reading(vault, other_keys=lambda: [f"transit/keys/{_KEK}"]))
    assert any(r.startswith(f"{export} grants read") for r in hop.refusing)
    # The control: without the store's key named, the same grant is never asked about.
    alone = vault_hop(_KV, _kv_reading(_FakeVault(caps={_KV_PATH: ["read"], export: ["read"]})))
    assert alone.refusing == ()


def test_a_failure_naming_the_other_hops_keys_still_reads_the_token() -> None:
    def unset() -> list[str]:
        raise ValueError("no key name")

    reading = _kv_reading(_FakeVault(caps={_KV_PATH: ["read"]}), other_keys=unset)
    assert reading.capabilities and reading.problems == ()


def test_probe_vault_hands_the_store_keys_to_the_secrets_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", _KEK)
    seen: dict[str, Any] = {}

    def fake(*args: Any, other_keys: Any = None) -> VaultTokenReading:
        seen["keys"] = other_keys() if other_keys is not None else None
        return VaultTokenReading()

    monkeypatch.setattr("messagefoundry.privilege_probes.read_vault_token", fake)
    probe_vault(_KV, _VAULT_SETTINGS)
    assert f"transit/keys/{_KEK}" in seen["keys"]
    assert set(vault_admin_paths({}, (), transit_mount="transit", other_keys=seen["keys"])) >= {
        f"transit/export/encryption-key/{_KEK}"
    }


# --- a denied lookup-self ----------------------------------------------------------------------


def test_a_denied_lookup_self_says_the_policy_write_check_did_not_run() -> None:
    caps = _least_caps() | {f"transit/keys/{_KEK}": ["list", "read"]}
    hop = _hop(caps=caps, lookup_error=Forbidden("denied"))
    assert hop.partial
    assert "whether it can rewrite them was not asked" in hop.detail
    verdict = serve_verdict(_sqlite_report(), _VAULT_SETTINGS, [hop])
    assert "part of the token on vault.store could not be read here" in verdict
    # The control: the same grant read whole says nothing of the kind.
    whole = _hop(caps=caps)
    assert not whole.partial
    assert "could not be read" not in serve_verdict(_sqlite_report(), _VAULT_SETTINGS, [whole])


# --- the refusal names the whole class ---------------------------------------------------------


async def test_the_refusal_names_the_transit_export_class() -> None:
    caps = _least_caps() | {f"transit/export/encryption-key/{_KEK}": ["read"]}
    with pytest.raises(VaultPrivilegeError) as refused:
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS,
            _AuditStore(),
            enforcing=True,
            over_grant_accepted=False,
            probe=_probe(_FakeVault(caps=caps)),
        )
    assert VAULT_REFUSING_CLASS in str(refused.value)
    assert "export" in VAULT_REFUSING_CLASS


# --- length caps -------------------------------------------------------------------------------


async def test_the_audit_row_caps_the_refusing_reasons() -> None:
    required = {p: frozenset(c) for p, c in _least_caps().items()}
    every = vault_admin_paths(required, ("default", "x" * 500), transit_mount="transit")
    caps = _least_caps() | {p: ["update"] for p in every}
    store = _AuditStore()
    with pytest.raises(VaultPrivilegeError):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS,
            store,
            enforcing=True,
            over_grant_accepted=False,
            probe=_probe(_FakeVault(caps=caps, policies=("default", "x" * 500))),
        )
    [(_, detail)] = store.audits
    assert detail["refusing_count"] > 20
    assert len(detail["refusing"]) == 20
    assert all(len(r) <= 300 for r in detail["refusing"])


# --- the probes are bounded and run side by side -----------------------------------------------


async def test_a_probe_that_hangs_is_cut_off_and_only_warns() -> None:
    release = threading.Event()

    def hang(consumer: VaultConsumer) -> VaultTokenReading:
        release.wait(10)
        return VaultTokenReading()

    store = _AuditStore()
    started = time.monotonic()
    try:
        hops = await run_vault_privilege_preflight(
            _VAULT_SETTINGS,
            store,
            enforcing=True,
            over_grant_accepted=False,
            probe=hang,
            probe_timeout=0.2,
        )
    finally:
        release.set()
    assert time.monotonic() - started < 5
    [hop] = hops
    assert hop.state is HopState.UNOBSERVABLE and hop.unexcused == ()
    assert "did not finish within 0.2s" in hop.detail
    assert store.audits[0][1]["refused"] is False


async def test_the_probes_run_side_by_side(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two probes that each wait for the other finish only if they run at once."""
    monkeypatch.setattr(vault_preflight, "vault_consumers", lambda settings: [_STORE, _KV])
    barrier = threading.Barrier(2, timeout=5)

    def meet(consumer: VaultConsumer) -> VaultTokenReading:
        barrier.wait()
        return _reading(_FakeVault(caps=_least_caps()))

    hops = await run_vault_privilege_preflight(
        _VAULT_SETTINGS,
        _AuditStore(),
        enforcing=True,
        over_grant_accepted=False,
        probe=meet,
    )
    assert [h.hop for h in hops] == ["vault.store", "vault.secrets"]
    assert all("did not finish" not in h.detail for h in hops)


def test_the_default_bound_is_finite() -> None:
    assert 0 < vault_preflight.VAULT_PROBE_TIMEOUT_S < 600


# --- the result reaches GET /security/posture --------------------------------------------------


def test_posture_reports_each_vault_token_the_preflight_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.testclient import TestClient

    caps = _least_caps() | {f"transit/keys/{_KEK}": ["list", "read"]}
    _vault_env(monkeypatch, _FakeVault(caps=caps))
    with TestClient(_managed_app(tmp_path, SecuritySettings())) as client:
        resp = client.get("/security/posture")
        assert resp.status_code == 200, resp.text
        view = resp.json()["vault_privilege"]
    assert view["status"] == "probed"
    [hop] = view["hops"]
    assert hop["hop"] == "vault.store" and hop["state"] == "over_granted"
    assert hop["refusing"] == [] and "also grants list" in hop["detail"]
    assert _TOKEN not in resp.text


async def test_posture_without_a_preflight_says_not_probed() -> None:
    from messagefoundry.api.models import SecurityPosture

    fields = SecurityPosture.model_fields
    default = fields["vault_privilege"].get_default(call_default_factory=True)
    assert default.status == "not_probed" and default.hops == []
