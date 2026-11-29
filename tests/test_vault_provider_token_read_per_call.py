# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The two Vault providers read their token again on each call (measured for BACKLOG #5609).

Measured at engine ``origin/main`` ``89172b5d9f1``:
:class:`~messagefoundry.store.keyprovider_vault.VaultKeyProvider` and
:class:`~messagefoundry.config.secretprovider_vault.VaultSecretProvider` hand ``_build_client`` the
token read at each ``active_key`` or ``resolve``, and send that call's request through the client it
returned. So a token reissued as a new string between two calls is the one the second call is
built with.

**This is not token renewal.** Neither provider renews anything, so a periodic or TTL token
still expires at Vault unless something outside the engine renews or reissues it, and the next call
then fails. These tests do not cover the Transit store cipher in ``store/crypto_transit.py``,
which reads its token once at store open. Nor do they cover a client cached inside
``_build_client`` itself, which they replace, or a token reissued through the secrets directory
rather than the environment.

Synthetic values only: the tokens are made up and no Vault is contacted.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

from messagefoundry.config import secretprovider_vault
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.engine_secrets import SECRETS_DIRECTORY_VARIABLE
from messagefoundry.store import keyprovider_vault
from tests._vault_hop_env import SECRETS, STORE, supply_vault_hop

_FIRST = "hvs.synthetic-first-token"  # nosec B105 - a made-up test value
_SECOND = "hvs.synthetic-second-token"  # nosec B105 - a made-up test value
_DEK = base64.b64encode(b"\x00" * 32).decode("ascii")


@pytest.fixture(autouse=True)
def _no_secrets_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    """The token accessors prefer a secrets-directory file over the environment, so a runner that
    names one would otherwise read a real token here."""
    monkeypatch.delenv(SECRETS_DIRECTORY_VARIABLE, raising=False)


class _Transit:
    def __init__(self, token: str, served: list[str]) -> None:
        self._token, self._served = token, served

    def read_key(self, *, name: str) -> dict[str, Any]:
        return {"data": {"name": name, "type": "aes256-gcm96"}}

    def decrypt_data(self, *, name: str, ciphertext: str) -> dict[str, Any]:
        self._served.append(self._token)
        return {"data": {"plaintext": _DEK}}


class _TransitClient:
    """The store hop's client: Transit only, so a provider reaching for KV fails on it."""

    def __init__(self, token: str, served: list[str]) -> None:
        self.secrets = type("_Secrets", (), {})()
        self.secrets.transit = _Transit(token, served)


class _KvV2:
    def __init__(self, token: str, served: list[str]) -> None:
        self._token, self._served = token, served

    def read_secret_version(self, *, path: str, mount_point: str) -> dict[str, Any]:
        self._served.append(self._token)
        return {"data": {"data": {"value": "synthetic-value"}, "metadata": {"version": 1}}}


class _KvClient:
    """The secrets hop's client: KV v2 only, so a provider reaching for Transit fails on it."""

    def __init__(self, token: str, served: list[str]) -> None:
        self.secrets = type("_Secrets", (), {})()
        self.secrets.kv = type("_Kv", (), {})()
        self.secrets.kv.v2 = _KvV2(token, served)


def test_the_key_provider_sends_each_call_with_the_token_read_at_that_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "mefor-store-kek")
    monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:c3ludGhldGlj")
    served: list[str] = []
    monkeypatch.setattr(
        keyprovider_vault,
        "_build_client",
        lambda addr, token, **_: _TransitClient(token, served),
    )
    provider = keyprovider_vault.build_provider(StoreSettings())

    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", _FIRST)
    assert provider.active_key() == _DEK
    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", _SECOND)
    assert provider.active_key() == _DEK

    # Each decrypt went through the client built with the token read for that call.
    assert served == [_FIRST, _SECOND]


def test_the_secret_provider_sends_each_call_with_the_token_read_at_that_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, SECRETS)
    served: list[str] = []
    monkeypatch.setattr(
        secretprovider_vault,
        "_build_client",
        lambda addr, token, **_: _KvClient(token, served),
    )
    provider = secretprovider_vault.build_provider(SecretsSettings())

    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", _FIRST)
    assert provider.resolve("mefor/ad") == "synthetic-value"
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", _SECOND)
    assert provider.resolve("mefor/ad") == "synthetic-value"

    # Each KV read went through the client built with the token read for that call.
    assert served == [_FIRST, _SECOND]
