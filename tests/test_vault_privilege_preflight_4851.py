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

import json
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
    vault_hops,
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
        f"transit/byok-export/messagefoundry-check-privileges/{_KEK}",
        f"transit/restore/{_KEK}",
        "transit/restore",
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


def _kv_reading(vault: _FakeVault, other_required: Any = None) -> VaultTokenReading:
    return read_vault_token(
        lambda: _TOKEN,
        lambda: _VAULT_ADDR,
        lambda a, t: vault,
        lambda: {_KV_PATH: frozenset({"read"})},
        other_required=other_required,
    )


def test_a_secrets_token_that_can_export_the_store_key_refuses() -> None:
    export = f"transit/export/encryption-key/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], export: ["read"]})
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: [f"transit/keys/{_KEK}"]))
    assert any(r.startswith(f"{export} grants read") for r in hop.refusing)
    # The control: without the store's key named, the same grant is never asked about.
    alone = vault_hop(_KV, _kv_reading(_FakeVault(caps={_KV_PATH: ["read"], export: ["read"]})))
    assert alone.refusing == ()


@pytest.mark.parametrize("cap", ["delete", "update"])
def test_a_secrets_token_that_can_delete_or_rewrite_the_store_key_refuses(cap: str) -> None:
    key = f"transit/keys/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], key: [cap]})
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: [key]))
    assert any(r.startswith(f"{key} grants {cap}, which creates") for r in hop.refusing)


def test_a_secrets_token_reading_the_store_key_only_warns() -> None:
    key = f"transit/keys/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], key: ["read"]})
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: [key]))
    assert hop.state is HopState.OVER_GRANTED and hop.refusing == ()
    assert f"{key} grants read; the engine calls it only with another hop's token" in hop.detail


def test_a_secrets_token_that_can_decrypt_with_the_store_key_refuses() -> None:
    decrypt = f"transit/decrypt/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], decrypt: ["update"]})
    paths = [f"transit/keys/{_KEK}", decrypt]
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: paths))
    assert any(r.startswith(f"{decrypt} grants update, which uses another") for r in hop.refusing)


def test_one_token_on_both_hops_reports_the_store_grants_once_and_only_warns() -> None:
    """The owner ruling's shared-token case stays in the warning class with the store's paths
    asked of the secrets token too: they are the same token's own grants."""
    caps = _least_caps() | {_KV_PATH: ["read"]}
    store = _reading(_FakeVault(caps=caps))
    secrets = _kv_reading(_FakeVault(caps=caps), other_required=lambda: list(_least_caps()))
    hops = vault_hops([_STORE, _KV], [store, secrets])
    assert [h.refusing for h in hops] == [(), ()]
    assert hops[1].detail.count(f"transit/decrypt/{_KEK}") == 1


def test_a_failure_naming_the_store_paths_is_a_problem_not_a_clean_read() -> None:
    from messagefoundry.store.keyprovider import KeyProviderError

    def unset() -> list[str]:
        raise KeyProviderError("the store key name is not set")

    reading = _kv_reading(_FakeVault(caps={_KV_PATH: ["read"]}), other_required=unset)
    assert reading.capabilities
    assert any("store hop's Vault paths could not be named" in p for p in reading.problems)
    assert reading.unexcused == ()
    hop = vault_hop(_KV, reading)
    assert hop.state is HopState.UNOBSERVABLE and hop.partial


def test_a_code_defect_naming_the_store_paths_is_unexcused() -> None:
    def broken() -> list[str]:
        raise AttributeError("renamed")

    reading = _kv_reading(_FakeVault(caps={_KV_PATH: ["read"]}), other_required=broken)
    assert reading.unexcused == ("AttributeError",)
    hop = vault_hop(_KV, reading)
    assert vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.REFUSE
    )


@pytest.mark.parametrize(
    ("a", "b", "same"),
    [
        ("https://Vault.Example:8200", "https://vault.example:8200/", True),
        ("https://vault.example:8200/Proxy", "https://vault.example:8200/proxy", False),
        ("https://vault.example:8200", "https://other.example:8200", False),
    ],
)
def test_same_vault_reads_addresses_as_written(a: str, b: str, same: bool) -> None:
    from messagefoundry.privilege_probes import _same_vault

    assert _same_vault(a, b) is same


def _probe_kv_keys(monkeypatch: pytest.MonkeyPatch) -> Any:
    seen: dict[str, Any] = {}

    def fake(*args: Any, other_required: Any = None) -> VaultTokenReading:
        seen["keys"] = other_required() if other_required is not None else None
        return VaultTokenReading()

    monkeypatch.setattr("messagefoundry.privilege_probes.read_vault_token", fake)
    probe_vault(_KV, _VAULT_SETTINGS)
    return seen["keys"]


def test_probe_vault_hands_the_store_keys_to_the_secrets_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", _KEK)
    monkeypatch.setenv("MEFOR_STORE_VAULT_ADDR", _VAULT_ADDR)
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_ADDR", _VAULT_ADDR + "/")
    keys = _probe_kv_keys(monkeypatch)
    assert f"transit/keys/{_KEK}" in keys
    assert set(vault_admin_paths({}, (), transit_mount="transit", other_required=keys)) >= {
        f"transit/keys/{_KEK}",
        f"transit/export/encryption-key/{_KEK}",
    }


def test_the_store_keys_are_not_asked_of_a_token_on_another_vault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", _KEK)
    monkeypatch.setenv("MEFOR_STORE_VAULT_ADDR", _VAULT_ADDR)
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_ADDR", "https://other-vault.mefor.invalid:8200")
    assert _probe_kv_keys(monkeypatch) == ()


# --- a denied lookup-self ----------------------------------------------------------------------


def test_a_denied_lookup_self_says_the_policy_write_check_did_not_run() -> None:
    caps = _least_caps() | {f"transit/keys/{_KEK}": ["list", "read"]}
    hop = _hop(caps=caps, lookup_error=Forbidden("denied"))
    assert hop.partial
    assert "whether it can rewrite them was not asked" in hop.detail
    assert hop.as_dict()["partial"] is True
    # What was not read comes before the warning-class text, so a length cap keeps it.
    assert hop.detail.index("could not observe") < hop.detail.index("over-granted:")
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
    assert detail["partial"] is False
    assert detail["refusing_count"] > 20
    assert len(detail["refusing"]) == 20
    assert all(len(r) <= 300 for r in detail["refusing"])


# --- the probes are bounded and run side by side -----------------------------------------------


async def test_a_probe_raising_a_base_exception_refuses_rather_than_timing_out() -> None:
    class Stop(BaseException):
        pass

    def stop(consumer: VaultConsumer) -> VaultTokenReading:
        raise Stop

    started = time.monotonic()
    with pytest.raises(VaultPrivilegeError, match="Stop"):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS,
            _AuditStore(),
            enforcing=True,
            over_grant_accepted=False,
            probe=stop,
            probe_timeout=30,
        )
    assert time.monotonic() - started < 10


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
    # Run one after the other, the first would break the barrier and read as a probe that raised.
    assert [h.state for h in hops] == [HopState.CLEAN, HopState.CLEAN]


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


async def test_a_channel_scoped_reader_sees_no_vault_hop_text(tmp_path: Path) -> None:
    """The secrets hop's detail names KV paths, which can name another channel's connection."""
    import httpx

    from messagefoundry.api import create_app
    from messagefoundry.api.models import POSTURE_NARROWED_TO_SCOPE
    from messagefoundry.auth import Role
    from messagefoundry.auth.identity import ALL_CHANNELS
    from messagefoundry.config.settings import EgressSettings
    from messagefoundry.pipeline import Engine
    from tests._bound_proof import reproving_transport
    from tests.test_channel_scope_posture_users_reload import MINE, PW, _login, _service, _user

    engine = await Engine.create(
        tmp_path / "scope4851.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = await _service(engine)
        await _user(service, "scoped", [Role.VIEWER.value], [MINE])
        await _user(service, "wide", [Role.VIEWER.value], [ALL_CHANNELS])
        app = create_app(engine, auth=service)
        caps = {_KV_PATH: ["list", "read"], "auth/token/create": ["update"]}
        reading = read_vault_token(
            lambda: _TOKEN,
            lambda: _VAULT_ADDR,
            lambda a, t: _FakeVault(caps=caps),
            lambda: {_KV_PATH: frozenset({"read"})},
        )
        app.state.vault_privilege = [vault_hop(_KV, reading)]
        transport = reproving_transport(PW, app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            scoped = (await c.get("/security/posture", headers=await _login(c, "scoped"))).json()
            wide = (await c.get("/security/posture", headers=await _login(c, "wide"))).json()
    finally:
        await engine.stop()
    assert _KV_PATH in json.dumps(wide["vault_privilege"])
    assert wide["vault_privilege"]["scope"] is None
    view = scoped["vault_privilege"]
    assert _KV_PATH not in json.dumps(view)
    assert view["scope"] == POSTURE_NARROWED_TO_SCOPE
    [hop] = view["hops"]
    assert hop["state"] == "over_granted"
    assert hop["refusing_count"] == 1 and hop["refusing"] == []
