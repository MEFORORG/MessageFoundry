# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The two Vault providers hold no token between calls (BACKLOG #5609, measurement pin).

BACKLOG #5609 says a store Vault client holding one token with no renewal would fail once a
periodic or TTL token lapses in a long-running process. Measured at engine ``origin/main``
``89172b5d9f1``: :class:`~messagefoundry.store.keyprovider_vault.VaultKeyProvider` and
:class:`~messagefoundry.config.secretprovider_vault.VaultSecretProvider` build a fresh client on
each ``active_key`` or ``resolve``, with the token read at that call. Neither keeps a client or a
token, so a token the operator replaces, for example one renewed or re-issued outside the engine,
is the one the next call sends. These tests pin that, so a change that starts caching a client in
either provider fails here rather than reintroducing the lapse. They say nothing about the Transit
store cipher in ``store/crypto_transit.py``, which reads its token once at store open.

Synthetic values only: the tokens are made up and no Vault is contacted.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

from messagefoundry.config import secretprovider_vault
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.store import keyprovider_vault
from tests._vault_hop_env import SECRETS, STORE, supply_vault_hop

_FIRST = "hvs.synthetic-first-token"  # nosec B105 - a made-up test value
_SECOND = "hvs.synthetic-second-token"  # nosec B105 - a made-up test value
_DEK = base64.b64encode(b"\x00" * 32).decode("ascii")


class _Transit:
    def read_key(self, *, name: str) -> dict[str, Any]:
        return {"data": {"name": name, "type": "aes256-gcm96"}}

    def decrypt_data(self, *, name: str, ciphertext: str) -> dict[str, Any]:
        return {"data": {"plaintext": _DEK}}


class _KvV2:
    def read_secret_version(self, *, path: str, mount_point: str) -> dict[str, Any]:
        return {"data": {"data": {"value": "synthetic-value"}, "metadata": {"version": 1}}}


class _Client:
    def __init__(self) -> None:
        self.secrets = self
        self.transit = _Transit()
        self.kv = self
        self.v2 = _KvV2()


def _recording_builder(seen: list[str]) -> Any:
    def build(addr: str, token: str, **_: Any) -> _Client:
        seen.append(token)
        return _Client()

    return build


def test_the_key_provider_sends_the_token_current_at_each_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "mefor-store-kek")
    monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:c3ludGhldGlj")
    seen: list[str] = []
    monkeypatch.setattr(keyprovider_vault, "_build_client", _recording_builder(seen))
    provider = keyprovider_vault.build_provider(StoreSettings())

    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", _FIRST)
    assert provider.active_key() == _DEK
    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", _SECOND)
    assert provider.active_key() == _DEK

    assert seen == [_FIRST, _SECOND]


def test_the_secret_provider_sends_the_token_current_at_each_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supply_vault_hop(monkeypatch, SECRETS)
    seen: list[str] = []
    monkeypatch.setattr(secretprovider_vault, "_build_client", _recording_builder(seen))
    provider = secretprovider_vault.build_provider(SecretsSettings())

    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", _FIRST)
    assert provider.resolve("mefor/ad") == "synthetic-value"
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", _SECOND)
    assert provider.resolve("mefor/ad") == "synthetic-value"

    assert seen == [_FIRST, _SECOND]
