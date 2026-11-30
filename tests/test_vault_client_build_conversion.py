# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failed Vault client build leaves each provider as its own fail-closed type (BACKLOG #4881).

``VaultKeyProvider.active_key`` converted a ``ValueError``, ``OSError`` or ``re.error`` from
``_build_client`` since BACKLOG #3471. ``build_transit_cipher`` and ``VaultSecretProvider.resolve``
called the same build outside any conversion, so each of those escaped as itself. Each site now
raises ``KeyProviderError`` or ``SecretProviderError``, with no chain, and a build failure of the
provider's own type passes through untouched. No Vault is dialled: the build is a stub.
"""

from __future__ import annotations

import re

import pytest

from messagefoundry.config import secretprovider_vault
from messagefoundry.config.secretprovider import SecretProviderError
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.config.tls_policy import InsecureHopRefused
from messagefoundry.store import crypto_transit
from messagefoundry.store.base import build_store_cipher
from messagefoundry.store.keyprovider import KeyProviderError
from tests._vault_hop_env import SECRETS, STORE, supply_vault_hop

_TEXT = "synthetic client-build refusal"

_RAISED = [
    pytest.param(lambda: ValueError(_TEXT), id="bare-value-error"),
    pytest.param(lambda: OSError(_TEXT), id="os-error"),
    pytest.param(lambda: re.error(_TEXT), id="re-error"),
]


def _refusing(make: object) -> object:
    def build(addr: str, token: str, **_: object) -> object:
        raise make()  # type: ignore[operator]

    return build


@pytest.mark.parametrize("make", _RAISED)
def test_transit_cipher_client_build_failure_is_a_key_provider_error(
    monkeypatch: pytest.MonkeyPatch, make: object
) -> None:
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "mefor-store")
    monkeypatch.setattr(crypto_transit, "_build_client", _refusing(make))
    with pytest.raises(KeyProviderError) as excinfo:
        crypto_transit.build_transit_cipher(StoreSettings())
    msg = str(excinfo.value)
    assert msg.startswith("[store].cipher_provider='vault_transit': the Vault client could not be")
    # Raised outside the handler: the build's error is neither cause nor context.
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_transit_cipher_ca_anchor_refusal_is_a_key_provider_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CA anchor is resolved once, for every client; a ValueError there converts too."""
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "mefor-store")

    def refuse(addr: str | None) -> dict[str, str]:
        raise ValueError(_TEXT)

    monkeypatch.setattr(crypto_transit, "_vault_ca_kwargs", refuse)
    monkeypatch.setattr(crypto_transit, "_build_client", _refusing(lambda: AssertionError()))
    with pytest.raises(KeyProviderError, match="could not be built") as excinfo:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert excinfo.value.__context__ is None


def test_store_open_seam_reports_a_transit_client_build_failure_as_a_key_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Through ``build_store_cipher`` the refusal is a ``KeyProviderError`` with the seam's fixed
    Transit text, which every command's key arm reports as a key that could not be resolved."""
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "mefor-store")
    monkeypatch.setattr(crypto_transit, "_build_client", _refusing(lambda: ValueError(_TEXT)))
    with pytest.raises(KeyProviderError, match="Vault Transit cipher could not be built"):
        build_store_cipher(StoreSettings(cipher_provider="vault_transit"))


def test_a_hop_refusal_from_the_build_passes_through_both_sites(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A hop refusal is a ``ValueError`` too, but its readers key on its class, so neither site
    converts it."""
    supply_vault_hop(monkeypatch, STORE, SECRETS)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "mefor-store")
    hop = InsecureHopRefused("synthetic hop refusal")
    monkeypatch.setattr(crypto_transit, "_build_client", _refusing(lambda: hop))
    monkeypatch.setattr(secretprovider_vault, "_build_client", _refusing(lambda: hop))
    with pytest.raises(InsecureHopRefused) as transit:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert transit.value is hop
    with pytest.raises(InsecureHopRefused) as kv:
        secretprovider_vault.build_provider(SecretsSettings()).resolve("mefor/ad")
    assert kv.value is hop


def test_transit_cipher_own_type_from_the_build_passes_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "mefor-store")
    raised = KeyProviderError("the [vault] extra is not installed")
    monkeypatch.setattr(crypto_transit, "_build_client", _refusing(lambda: raised))
    with pytest.raises(KeyProviderError) as excinfo:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert excinfo.value is raised


@pytest.mark.parametrize("make", _RAISED)
def test_vault_secret_provider_client_build_failure_is_a_secret_provider_error(
    monkeypatch: pytest.MonkeyPatch, make: object
) -> None:
    supply_vault_hop(monkeypatch, SECRETS)
    monkeypatch.setattr(secretprovider_vault, "_build_client", _refusing(make))
    provider = secretprovider_vault.build_provider(SecretsSettings())
    with pytest.raises(SecretProviderError) as excinfo:
        provider.resolve("mefor/ad")
    msg = str(excinfo.value)
    assert msg.startswith("[secrets].provider='vault': the Vault client could not be built")
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_vault_secret_provider_own_type_from_the_build_passes_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, SECRETS)
    raised = SecretProviderError("the [vault] extra is not installed")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _refusing(lambda: raised))
    provider = secretprovider_vault.build_provider(SecretsSettings())
    with pytest.raises(SecretProviderError) as excinfo:
        provider.resolve("mefor/ad")
    assert excinfo.value is raised
