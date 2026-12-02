# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Vault BACKLOG #4851: the open findings on the Vault token preflight (ADR 0216, #2903 slice A).

In the conditional this repo requires (a not-deployed beta): an enforcing first deployment would
have started on a Vault token able to turn off an audit device, seal Vault, read its storage raw,
start a root-token generation or a rekey, delete or restore the store key, trim it or export one
version of it, and on a connector-secret token able to export the store key. ``GET
/security/posture`` would not have said what the preflight read. The preflight still waits for each
probe, as it did before (decision d20261202T202356290-48e563), and runs them side by side.

Every Vault answer is MOCKED by the fake client the ``check-privileges`` tests use, and every token
is a synthetic string. No test opens a socket.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from pathlib import Path
from types import SimpleNamespace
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
    assert any(
        r.startswith(f"{decrypt} grants update; that path uses another hop's key")
        for r in hop.refusing
    )


@pytest.mark.parametrize("cap", ["read", "list"])
def test_read_or_list_on_another_hops_non_key_path_only_warns(cap: str) -> None:
    """Only a grant that uses or controls the key refuses there; read and list do neither."""
    decrypt = f"transit/decrypt/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], decrypt: [cap]})
    paths = [f"transit/keys/{_KEK}", decrypt]
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: paths))
    assert hop.state is HopState.OVER_GRANTED and hop.refusing == ()
    assert f"{decrypt} grants {cap}; the engine calls it only with another hop's token" in (
        hop.detail
    )
    assert "uses another hop's key" not in hop.detail
    assert vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.WARN
    )


@pytest.mark.parametrize("cap", ["subscribe", "Update", "update" + chr(0x200B)])
def test_a_capability_nobody_recognises_on_another_hops_path_refuses(cap: str) -> None:
    """Fail closed: a string that is not read or list may call the path that uses the key."""
    decrypt = f"transit/decrypt/{_KEK}"
    vault = _FakeVault(caps={_KV_PATH: ["read"], decrypt: [cap]})
    paths = [f"transit/keys/{_KEK}", decrypt]
    hop = vault_hop(_KV, _kv_reading(vault, other_required=lambda: paths))
    assert len(hop.refusing) == 1
    assert vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.REFUSE
    )


def _unread_store_and_secrets(store_token: str | None) -> list[Any]:
    """The store's reading with ``store_token`` as its token reference, and a secrets reading on
    another token that can decrypt with the store key."""
    decrypt = f"transit/decrypt/{_KEK}"
    store = VaultTokenReading(problems=("the token could not be read",), token_ref=store_token)
    vault = _FakeVault(caps={_KV_PATH: ["read"], decrypt: ["update"]})
    secrets = _kv_reading(vault, other_required=lambda: [f"transit/keys/{_KEK}", decrypt])
    return vault_hops([_STORE, _KV], [store, secrets])


def test_a_store_probe_with_no_token_leaves_the_decrypt_grant_warning() -> None:
    """Whether the two hops share a token is unknown, and shared it would only warn, so the
    outcome must not turn on whether the store's probe named its token."""
    _, secrets = _unread_store_and_secrets(None)
    assert secrets.refusing == ()
    assert "whether vault.store holds this same token is unknown" in secrets.detail
    # Partial, so a verdict on it says it covers only what was read.
    assert secrets.partial
    assert vault_preflight_outcome(secrets, enforcing=True, over_grant_accepted=False) is (
        PreflightOutcome.WARN
    )
    # The control: a store reading that names another token refuses the same grant.
    _, apart = _unread_store_and_secrets("another-token-ref")
    assert any(f"transit/decrypt/{_KEK} grants update" in r for r in apart.refusing)


def test_a_store_probe_with_no_token_still_refuses_a_grant_on_its_key() -> None:
    """Control on the key itself refuses either way: shared, the store hop would refuse it."""
    key = f"transit/keys/{_KEK}"
    store = VaultTokenReading(problems=("the token could not be read",))
    vault = _FakeVault(caps={_KV_PATH: ["read"], key: ["delete"]})
    secrets = _kv_reading(vault, other_required=lambda: [key])
    _, hop = vault_hops([_STORE, _KV], [store, secrets])
    assert any(r.startswith(f"{key} grants delete") for r in hop.refusing)


# --- a slow probe is waited for: elapsed time alone never makes a reading ----------------------
#
# The preflight waits for each probe as it did before vault BACKLOG #4851, so a slow probe is
# judged on what it read (decision d20261202T202356290-48e563). "Slow" here is a lookup-self held
# on an event a timer sets: the probe has named its token and waits on Vault's first answer.


def _released_soon() -> threading.Event:
    """An event a timer sets half a second on, so a probe waiting on it is slow, never stuck."""
    release = threading.Event()
    timer = threading.Timer(0.5, release.set)
    timer.daemon = True
    timer.start()
    return release


def _slow(vault: _FakeVault, release: threading.Event) -> Any:
    """``vault`` with its lookup-self held until ``release`` is set."""

    def lookup_self() -> dict[str, Any]:
        assert release.wait(10)
        return vault.auth.token.lookup_self()

    token = SimpleNamespace(lookup_self=lookup_self)
    return SimpleNamespace(auth=SimpleNamespace(token=token), sys=vault.sys)


def _shared_caps() -> dict[str, list[str]]:
    """One token's grants, enough for both hops."""
    return _least_caps() | {_KV_PATH: ["read"]}


def _two_hops(
    monkeypatch: pytest.MonkeyPatch,
    *,
    slow_hop: str,
    store_vault: _FakeVault,
    secrets_vault: _FakeVault,
    store_token: str = _TOKEN,
) -> Any:
    """A probe for the store and secrets hops, the one named ``slow_hop`` slow. The secrets token is
    asked about the store's paths, as :func:`~messagefoundry.privilege_probes.probe_vault` asks it
    when both hops name one Vault."""
    monkeypatch.setattr(vault_preflight, "vault_consumers", lambda settings: [_STORE, _KV])
    release = _released_soon()

    def probe(consumer: VaultConsumer) -> VaultTokenReading:
        store = consumer.hop == "vault.store"
        vault: Any = store_vault if store else secrets_vault
        if consumer.hop == slow_hop:
            vault = _slow(vault, release)
        if store:
            return _reading(vault, token=store_token)
        return _kv_reading(vault, other_required=lambda: list(_least_caps()))

    return probe


def test_a_slow_store_probe_holding_root_refuses_under_enforce() -> None:
    """While the probe is held, the loop's clock is moved far ahead, so every timer on the loop is
    due: a limit on the wait timed by the event loop's clock, of any length, would end it there and
    read it as a timeout, which warns. A private loop, so no other test's timers see the jump."""
    started, release = threading.Event(), threading.Event()
    vault = _FakeVault(caps=_least_caps(), policies=("root",))

    def probe(consumer: VaultConsumer) -> VaultTokenReading:
        started.set()
        assert release.wait(10)
        return _reading(vault)

    store = _AuditStore()

    async def start() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        task = asyncio.create_task(
            run_vault_privilege_preflight(
                _VAULT_SETTINGS, store, enforcing=True, over_grant_accepted=False, probe=probe
            )
        )
        try:
            assert await asyncio.to_thread(started.wait, 5)
            loop.time = lambda: real_time() + 10**9  # type: ignore[method-assign]
            for _ in range(10):
                await asyncio.sleep(0)
            assert not task.done()
        finally:
            loop.time = real_time  # type: ignore[method-assign]
            release.set()
        await asyncio.wait_for(task, 10)

    with pytest.raises(VaultPrivilegeError, match="vault.store"):
        asyncio.run(start())
    [(_, row)] = store.audits
    assert row["state"] == "over_granted" and row["refused"] is True


async def test_one_token_with_a_slow_store_probe_starts_with_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The shared-token case the owner ruling lets only warn, the store's paths being that same
    token's own: no refusal on either hop, and no text says the store calls them with another."""
    probe = _two_hops(
        monkeypatch,
        slow_hop="vault.store",
        store_vault=_FakeVault(caps=_shared_caps()),
        secrets_vault=_FakeVault(caps=_shared_caps()),
    )
    store = _AuditStore()
    hops = await run_vault_privilege_preflight(
        _VAULT_SETTINGS, store, enforcing=True, over_grant_accepted=False, probe=probe
    )
    assert [h.refusing for h in hops] == [(), ()]
    assert [h.state for h in hops] == [HopState.OVER_GRANTED, HopState.OVER_GRANTED]
    assert [row["refused"] for _, row in store.audits] == [False, False]
    for hop in hops:
        assert "only with another hop's token" not in hop.detail
        assert "only with that hop's token" not in hop.detail
    assert "the same token serves vault.store" in hops[1].detail


async def test_one_token_with_a_slow_secrets_probe_never_reads_the_store_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The secrets hop's grants are the same token's, so the store hop carries them as a warning
    and never fires ``vault_privilege_clean``, which could resolve an open warning."""
    from tests.test_vault_privilege_preflight import _RecordingSink

    probe = _two_hops(
        monkeypatch,
        slow_hop="vault.secrets",
        store_vault=_FakeVault(caps=_shared_caps()),
        secrets_vault=_FakeVault(caps=_shared_caps()),
    )
    sink = _RecordingSink()
    hops = await run_vault_privilege_preflight(
        _VAULT_SETTINGS,
        _AuditStore(),
        enforcing=True,
        over_grant_accepted=False,
        probe=probe,
        alert_sink=sink,
    )
    assert hops[0].hop == "vault.store" and hops[0].state is HopState.OVER_GRANTED
    assert "vault:store" not in sink.cleared
    assert "vault:store" in [e["name"] for e in sink.events]


async def test_distinct_tokens_refuse_the_decrypt_grant_after_a_slow_store_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decrypt = f"transit/decrypt/{_KEK}"
    probe = _two_hops(
        monkeypatch,
        slow_hop="vault.store",
        store_vault=_FakeVault(caps=_least_caps()),
        secrets_vault=_FakeVault(caps={_KV_PATH: ["read"], decrypt: ["update"]}),
        store_token="synthetic-store-token",
    )
    store = _AuditStore()
    with pytest.raises(VaultPrivilegeError, match="vault.secrets"):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS, store, enforcing=True, over_grant_accepted=False, probe=probe
        )
    rows = {detail["hop"]: detail for _, detail in store.audits}
    assert rows["vault.store"]["state"] == "clean" and rows["vault.store"]["refused"] is False
    assert any(r.startswith(f"{decrypt} grants update") for r in rows["vault.secrets"]["refusing"])


async def test_one_token_with_delete_on_the_kek_refuses_after_a_slow_store_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = f"transit/keys/{_KEK}"
    caps = _shared_caps() | {key: ["delete", "read"]}
    probe = _two_hops(
        monkeypatch,
        slow_hop="vault.store",
        store_vault=_FakeVault(caps=caps),
        secrets_vault=_FakeVault(caps=caps),
    )
    store = _AuditStore()
    with pytest.raises(VaultPrivilegeError, match="vault.store"):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS, store, enforcing=True, over_grant_accepted=False, probe=probe
        )
    rows = {detail["hop"]: detail for _, detail in store.audits}
    assert any(r.startswith(f"{key} grants delete") for r in rows["vault.store"]["refusing"])


async def test_distinct_tokens_refuse_when_the_slow_store_probe_ends_in_a_network_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The store probe named its token before the network failed, so the secrets token is still
    compared with it, and the decrypt grant refuses; the network failure itself only warns."""
    decrypt = f"transit/decrypt/{_KEK}"
    down = ConnectionError("vault.invalid")
    probe = _two_hops(
        monkeypatch,
        slow_hop="vault.store",
        store_vault=_FakeVault(lookup_error=down, caps_error=down),
        secrets_vault=_FakeVault(caps={_KV_PATH: ["read"], decrypt: ["update"]}),
        store_token="synthetic-store-token",
    )
    store = _AuditStore()
    with pytest.raises(VaultPrivilegeError, match="vault.secrets"):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS, store, enforcing=True, over_grant_accepted=False, probe=probe
        )
    rows = {detail["hop"]: detail for _, detail in store.audits}
    assert rows["vault.store"]["state"] == "unobservable"
    assert rows["vault.store"]["unexcused"] == [] and rows["vault.store"]["refused"] is False
    assert any(r.startswith(f"{decrypt} grants update") for r in rows["vault.secrets"]["refusing"])


def test_a_shared_token_whose_store_read_failed_reports_the_skipped_grant() -> None:
    """Report only: the grant is named as a warning, never a refusal."""
    decrypt = f"transit/decrypt/{_KEK}"
    required = {decrypt: frozenset({"update"})}
    store = VaultTokenReading(
        required=required, problems=("capabilities read failed",), token_ref="same"
    )
    secrets = VaultTokenReading(
        required={_KV_PATH: frozenset({"read"})},
        admin_paths=(decrypt,),
        capabilities={_KV_PATH: ("read",), decrypt: ("update",)},
        other_paths=(decrypt,),
        token_ref="same",
    )
    _, hop = vault_hops([_STORE, _KV], [store, secrets])
    assert hop.refusing == ()
    assert f"also holds update on {decrypt} (read on this hop" in hop.detail
    # Read on neither hop: said, not dropped.
    unread = VaultTokenReading(
        required={_KV_PATH: frozenset({"read"})},
        capabilities={_KV_PATH: ("read",)},
        token_ref="same",
    )
    _, blind = vault_hops([_STORE, _KV], [store, unread])
    assert blind.refusing == ()
    assert f"whose read of {decrypt} failed, so the grant there was not judged" in blind.detail
    # Nothing was seen there, so the hop is not observed in part, never over-granted.
    assert blind.state is HopState.UNOBSERVABLE and blind.partial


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


# --- the probes run side by side, off the event loop -------------------------------------------


async def test_a_probe_raising_a_base_exception_refuses() -> None:
    """Delivered rather than lost: a lost reading would leave the start waiting, which the
    ``wait_for`` here turns into a failure instead of a hung test."""

    class Stop(BaseException):
        pass

    def stop(consumer: VaultConsumer) -> VaultTokenReading:
        raise Stop

    with pytest.raises(VaultPrivilegeError, match="Stop"):
        await asyncio.wait_for(
            run_vault_privilege_preflight(
                _VAULT_SETTINGS,
                _AuditStore(),
                enforcing=True,
                over_grant_accepted=False,
                probe=stop,
            ),
            10,
        )


async def test_a_probe_thread_whose_logging_raises_still_refuses() -> None:
    """Delivered whatever raises, logging included: every call on the preflight's logger from a
    probe thread raises, one inside the probe included, and the start must still get a reading,
    which refuses under enforce naming the logging failure, rather than being left waiting. Other
    loggers, and log calls on the loop, are not made to raise here. Before the fix the thread's own
    warnings raised too and the thread died undelivered, which the ``wait_for`` turns into a
    failure instead of a hung test."""
    fired: list[str] = []

    class RaiseOnProbeThreads(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            name = threading.current_thread().name
            if name.startswith("vault-privilege-probe-"):
                fired.append(name)
                raise RuntimeError("synthetic logging failure")
            return True

    def fail(consumer: VaultConsumer) -> VaultTokenReading:
        vault_preflight.log.warning("synthetic probe log line")
        raise ValueError("synthetic probe failure")

    raising = RaiseOnProbeThreads()
    vault_preflight.log.addFilter(raising)
    try:
        with pytest.raises(VaultPrivilegeError, match=r"vault\.store: RuntimeError"):
            await asyncio.wait_for(
                run_vault_privilege_preflight(
                    _VAULT_SETTINGS,
                    _AuditStore(),
                    enforcing=True,
                    over_grant_accepted=False,
                    probe=fail,
                ),
                10,
            )
    finally:
        vault_preflight.log.removeFilter(raising)
    # The positive control: the raising filter fired, so a logger left disabled cannot pass this.
    assert fired


async def test_a_cancelled_start_does_not_wait_on_a_probe_thread() -> None:
    """The probe thread cannot be stopped, so a cancelled start returns while it runs on, and the
    thread is a daemon of its own, so the interpreter's exit does not wait on it."""
    started = threading.Event()
    release = threading.Event()
    ran_on: list[threading.Thread] = []

    def hang(consumer: VaultConsumer) -> VaultTokenReading:
        ran_on.append(threading.current_thread())
        started.set()
        release.wait(10)
        return VaultTokenReading()

    task = asyncio.create_task(
        run_vault_privilege_preflight(
            _VAULT_SETTINGS, _AuditStore(), enforcing=True, over_grant_accepted=False, probe=hang
        )
    )
    try:
        assert await asyncio.to_thread(started.wait, 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        [thread] = ran_on
        assert thread.is_alive() and thread.daemon
    finally:
        task.cancel()
        release.set()


async def test_a_raise_delivered_just_before_a_cancel_is_still_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A raise handed over, and then the start cancelled before it read it: nobody reads it, so it
    is logged, by its type, with none of its text. The loop is held while the probe thread hands
    over, so the hand-over runs before the cancel and the cancel before the start reads it."""
    started = threading.Event()
    release = threading.Event()
    ran_on: list[threading.Thread] = []

    def late(consumer: VaultConsumer) -> VaultTokenReading:
        ran_on.append(threading.current_thread())
        started.set()
        release.wait(10)
        raise ValueError("synthetic secret text")

    loop = asyncio.get_running_loop()
    task = asyncio.create_task(
        run_vault_privilege_preflight(
            _VAULT_SETTINGS, _AuditStore(), enforcing=True, over_grant_accepted=False, probe=late
        )
    )
    try:
        assert await asyncio.to_thread(started.wait, 5)
        with caplog.at_level(logging.DEBUG, logger=vault_preflight.log.name):
            release.set()
            [thread] = ran_on
            # Held on purpose: the thread queues its hand-over while the loop cannot run it.
            thread.join(10)
            assert not thread.is_alive()
            loop.call_soon(task.cancel)
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 5)
    finally:
        task.cancel()
        release.set()
    late_lines = [
        r.getMessage()
        for r in caplog.records
        if r.name == vault_preflight.log.name and r.levelno == logging.WARNING
    ]
    assert [("ValueError" in m, "stopped waiting" in m) for m in late_lines] == [(True, True)]
    assert "synthetic secret text" not in caplog.text


class _ReadOnlyTraceback(ValueError):
    """A raise whose traceback cannot be set, as a library's exception class might define it."""

    @property
    def __traceback__(self) -> None:  # type: ignore[override]
        return None


async def test_a_raise_whose_traceback_cannot_be_cleared_still_starts_under_warn() -> None:
    """Freeing early is best effort: a raise that refuses it is still a reading, and warn starts."""

    def fail(consumer: VaultConsumer) -> VaultTokenReading:
        raise _ReadOnlyTraceback("synthetic probe failure")

    [hop] = await asyncio.wait_for(
        run_vault_privilege_preflight(
            _VAULT_SETTINGS, _AuditStore(), enforcing=False, over_grant_accepted=False, probe=fail
        ),
        10,
    )
    assert hop.unexcused == ("_ReadOnlyTraceback",)


class _Held:
    """Something a probe holds while it runs, as it would hold the token and its client."""


@pytest.mark.parametrize("chained", [False, True], ids=["a lone raise", "a chained raise"])
async def test_a_failed_probes_frames_are_freed_without_the_collector(chained: bool) -> None:
    """A delivered raise's traceback holds the probe's frames, the token among them: once the
    preflight returns, none is reachable, with no collector pass to break a cycle. A raise inside
    an ``except`` block carries the first raise, whose traceback reaches the same frames."""
    import gc
    import weakref

    refs: list[weakref.ref[_Held]] = []

    def fail(consumer: VaultConsumer) -> VaultTokenReading:
        held = _Held()
        refs.append(weakref.ref(held))
        if not chained:
            raise ValueError("synthetic probe failure")
        try:
            raise KeyError("synthetic first failure")
        except KeyError:
            raise ValueError("synthetic probe failure")  # noqa: B904 - the implicit chain is the case

    was_enabled = gc.isenabled()
    gc.disable()
    try:
        [hop] = await run_vault_privilege_preflight(
            _VAULT_SETTINGS, _AuditStore(), enforcing=False, over_grant_accepted=False, probe=fail
        )
        assert hop.unexcused == ("ValueError",)
        [ref] = refs
        assert ref() is None
    finally:
        if was_enabled:
            gc.enable()


def test_a_raise_after_the_loop_closed_is_a_warning_naming_only_its_type(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Nobody reads a raise that lands after a cancelled start's loop closed, so it is logged: at
    WARNING, by its type, with none of its text."""
    started = threading.Event()
    release = threading.Event()
    ran_on: list[threading.Thread] = []

    def late(consumer: VaultConsumer) -> VaultTokenReading:
        ran_on.append(threading.current_thread())
        started.set()
        release.wait(10)
        raise ValueError("synthetic secret text")

    async def cancel_the_start() -> None:
        task = asyncio.create_task(
            run_vault_privilege_preflight(
                _VAULT_SETTINGS,
                _AuditStore(),
                enforcing=True,
                over_grant_accepted=False,
                probe=late,
            )
        )
        for _ in range(500):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        assert started.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    loop = asyncio.new_event_loop()
    try:
        try:
            loop.run_until_complete(cancel_the_start())
        finally:
            loop.close()
        with caplog.at_level(logging.DEBUG, logger=vault_preflight.log.name):
            release.set()
            [thread] = ran_on
            thread.join(10)
            assert not thread.is_alive()
    finally:
        release.set()
    late_lines = [r for r in caplog.records if r.name == vault_preflight.log.name]
    assert [(r.levelno, "ValueError" in r.getMessage()) for r in late_lines] == [
        (logging.WARNING, True)
    ]
    assert "synthetic secret text" not in caplog.text


def test_no_probe_raise_text_reaches_any_log_in_asyncio_debug_mode(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Debug mode logs a callback's arguments when it runs slow; a slow-callback bound of zero
    makes every callback slow, so a raise handed to the loop as an argument would be logged."""

    def fail(consumer: VaultConsumer) -> VaultTokenReading:
        raise ValueError("synthetic secret text")

    async def start() -> None:
        loop = asyncio.get_running_loop()
        loop.slow_callback_duration = 0
        # The negative control, kept apart from the preflight's text: a raise handed over as an
        # argument does reach the log, so the searches below would see one.
        handed = asyncio.Event()
        loop.call_soon(lambda exc: handed.set(), ValueError("synthetic control text"))
        await handed.wait()
        with pytest.raises(VaultPrivilegeError):
            await run_vault_privilege_preflight(
                _VAULT_SETTINGS,
                _AuditStore(),
                enforcing=True,
                over_grant_accepted=False,
                probe=fail,
            )

    with caplog.at_level(logging.DEBUG):
        asyncio.run(start(), debug=True)
    # The positive control: debug mode logged the slow callbacks, so a quiet logger cannot pass.
    assert any(r.name == "asyncio" and "Executing" in r.getMessage() for r in caplog.records)
    # The asyncio log shortens a long argument to its two ends, so look for each end; the control
    # shows the tail end survives the shortening.
    assert "control text" in caplog.text
    assert "synthetic secret" not in caplog.text
    assert "secret text" not in caplog.text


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


class _NoThread(threading.Thread):
    def start(self) -> None:
        raise RuntimeError("can't start new thread")


async def test_a_probe_thread_that_cannot_start_only_warns_under_warn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Only the module under test loses its threads; asyncio and the rest keep theirs.
    monkeypatch.setattr(vault_preflight, "threading", SimpleNamespace(Thread=_NoThread))
    store = _AuditStore()
    [hop] = await run_vault_privilege_preflight(
        _VAULT_SETTINGS,
        store,
        enforcing=False,
        over_grant_accepted=False,
        probe=_probe(_FakeVault(caps=_least_caps())),
    )
    assert hop.state is HopState.UNOBSERVABLE
    assert hop.refusing == () and hop.unexcused == ("RuntimeError",)
    assert "could not start a thread (RuntimeError)" in hop.detail
    assert store.audits[0][1]["refused"] is False


async def test_a_probe_thread_that_cannot_start_refuses_under_enforce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token nobody read is never a pass; the refusal is the preflight's own, not a raise."""
    # Only the module under test loses its threads; asyncio and the rest keep theirs.
    monkeypatch.setattr(vault_preflight, "threading", SimpleNamespace(Thread=_NoThread))
    with pytest.raises(VaultPrivilegeError, match="RuntimeError"):
        await run_vault_privilege_preflight(
            _VAULT_SETTINGS,
            _AuditStore(),
            enforcing=True,
            over_grant_accepted=False,
            probe=_probe(_FakeVault(caps=_least_caps())),
        )


async def test_the_lazy_imports_run_before_any_probe_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    monkeypatch.setattr(
        vault_preflight, "preload_vault_probe_imports", lambda: events.append("preload")
    )

    def probe(consumer: VaultConsumer) -> VaultTokenReading:
        events.append("probe")
        return _reading(_FakeVault(caps=_least_caps()))

    await run_vault_privilege_preflight(
        _VAULT_SETTINGS, _AuditStore(), enforcing=True, over_grant_accepted=False, probe=probe
    )
    assert events == ["preload", "probe"]


def test_the_preload_imports_what_it_can_and_never_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    from messagefoundry import privilege_probes

    # A module taken out of sys.modules first, so only the preload can put it back.
    monkeypatch.delitem(sys.modules, "colorsys", raising=False)
    monkeypatch.setattr(
        privilege_probes,
        "_VAULT_PROBE_IMPORTS",
        ("messagefoundry_no_such_module_4851", "colorsys"),
    )
    assert "colorsys" not in sys.modules
    privilege_probes.preload_vault_probe_imports()
    assert "colorsys" in sys.modules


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


def test_posture_caps_the_refusing_reasons_and_the_detail_as_the_audit_row_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.testclient import TestClient

    from messagefoundry.config.settings import SecurityEnforcement

    policies = ("default", "x" * 500)
    required = {p: frozenset(c) for p, c in _least_caps().items()}
    every = vault_admin_paths(required, policies, transit_mount="transit")
    caps = _least_caps() | {p: ["update"] for p in every}
    _vault_env(monkeypatch, _FakeVault(caps=caps, policies=policies))
    security = SecuritySettings(enforcement=SecurityEnforcement.WARN)
    with TestClient(_managed_app(tmp_path, security)) as client:
        resp = client.get("/security/posture")
        assert resp.status_code == 200, resp.text
        [hop] = resp.json()["vault_privilege"]["hops"]
    assert hop["refusing_count"] > 20
    assert len(hop["refusing"]) == 20
    assert all(len(r) <= 300 for r in hop["refusing"])
    assert len(hop["detail"]) <= 2000
    # The control: the uncapped text is longer than the caps on both counts.
    [judged] = client.app.state.vault_privilege  # type: ignore[attr-defined]
    assert len(judged.detail) > 2000
    assert any(len(r) > 300 for r in judged.refusing)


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
