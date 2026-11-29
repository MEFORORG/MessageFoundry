# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A Vault provider's request carries the token file's current content (BACKLOG #5609 reading).

The Vault key provider and the Vault secret provider are each driven twice, with the token file
in the secrets directory replaced between the calls, and every request the fake Vault sees records
the token its client held when the request was made. The second call's requests must carry the
new token. The per-call read this checks is stated in ``store_vault_token``'s docstring and in
the comment in ``VaultSecretProvider.resolve``.

**This is not token renewal.** Neither provider renews a token, so a periodic or TTL token still
expires at Vault unless something outside the engine renews it or writes a new token file, and the
next call then fails. At least these are not covered: the Transit store cipher in
``store/crypto_transit.py``, which reads its token once at store open; a client or token cached
inside ``_build_client`` itself, because the test replaces that function; and whether hvac sends
the token it is given, since the fake replaces hvac's client.

Synthetic values only: the tokens are made up and no Vault is contacted.
"""

from __future__ import annotations

import base64
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from messagefoundry.config import secretprovider_vault
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.engine_secrets import SECRETS_DIRECTORY_VARIABLE
from messagefoundry.restricted_file import broad_access_problem, write_restricted_file
from messagefoundry.store import keyprovider_vault
from tests._vault_hop_env import SECRETS, STORE, supply_vault_hop

_FIRST = "hvs.synthetic-first-token"  # nosec B105 - a made-up test value
_SECOND = "hvs.synthetic-second-token"  # nosec B105 - a made-up test value
_DEK = base64.b64encode(b"\x00" * 32).decode("ascii")


def _secrets_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An owner-only secrets directory this process reads, so no runner's own directory is read."""
    directory = tmp_path / "secrets"
    directory.mkdir()
    if sys.platform != "win32":
        directory.chmod(0o700)
    assert broad_access_problem(directory, directory=True) is None
    monkeypatch.setenv(SECRETS_DIRECTORY_VARIABLE, str(directory))
    return directory


def _put_token(directory: Path, variable: str, token: str) -> None:
    path = directory / variable
    path.unlink(missing_ok=True)
    write_restricted_file(path, token.encode("utf-8"))


def _store_client(token: str, sent: list[tuple[str, str]]) -> SimpleNamespace:
    """The store hop's client: Transit only, recording each request with the token held then."""
    client = SimpleNamespace(token=token)

    def read_key(*, name: str) -> dict[str, Any]:
        sent.append(("read_key", client.token))
        return {"data": {"name": name, "type": "aes256-gcm96"}}

    def decrypt_data(*, name: str, ciphertext: str) -> dict[str, Any]:
        sent.append(("decrypt_data", client.token))
        return {"data": {"plaintext": _DEK}}

    client.secrets = SimpleNamespace(
        transit=SimpleNamespace(read_key=read_key, decrypt_data=decrypt_data)
    )
    return client


def _secrets_client(token: str, sent: list[tuple[str, str]]) -> SimpleNamespace:
    """The secrets hop's client: KV v2 only, recording each request with the token held then."""
    client = SimpleNamespace(token=token)

    def read_secret_version(*, path: str, mount_point: str) -> dict[str, Any]:
        sent.append(("read_secret_version", client.token))
        return {"data": {"data": {"value": "synthetic-value"}, "metadata": {"version": 1}}}

    client.secrets = SimpleNamespace(
        kv=SimpleNamespace(v2=SimpleNamespace(read_secret_version=read_secret_version))
    )
    return client


#: What the key provider needs besides its address and token.
_KEY_ENV = {
    "MEFOR_STORE_VAULT_TRANSIT_KEY": "mefor-store-kek",
    "MEFOR_STORE_VAULT_WRAPPED_DEK": "vault:v1:c3ludGhldGlj",
}


def _key_call() -> Callable[[], object]:
    return keyprovider_vault.build_provider(StoreSettings()).active_key


def _secret_call() -> Callable[[], object]:
    provider = secretprovider_vault.build_provider(SecretsSettings())
    return lambda: provider.resolve("mefor/ad")


@pytest.mark.parametrize(
    ("module", "hop", "env", "make_client", "make_call", "expected", "requests"),
    [
        (
            keyprovider_vault,
            STORE,
            _KEY_ENV,
            _store_client,
            _key_call,
            _DEK,
            ("read_key", "decrypt_data"),
        ),
        (
            secretprovider_vault,
            SECRETS,
            {},
            _secrets_client,
            _secret_call,
            "synthetic-value",
            ("read_secret_version",),
        ),
    ],
    ids=["key-provider", "secret-provider"],
)
def test_each_call_sends_the_token_file_content_current_at_that_call(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module: ModuleType,
    hop: str,
    env: dict[str, str],
    make_client: Callable[[str, list[tuple[str, str]]], SimpleNamespace],
    make_call: Callable[[], Callable[[], object]],
    expected: str,
    requests: tuple[str, ...],
) -> None:
    supply_vault_hop(monkeypatch, hop)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    directory = _secrets_directory(tmp_path, monkeypatch)
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(module, "_build_client", lambda addr, token, **_: make_client(token, sent))
    call = make_call()

    _put_token(directory, f"{hop}_VAULT_TOKEN", _FIRST)
    assert call() == expected
    _put_token(directory, f"{hop}_VAULT_TOKEN", _SECOND)
    assert call() == expected

    assert sent == [(r, _FIRST) for r in requests] + [(r, _SECOND) for r in requests]
