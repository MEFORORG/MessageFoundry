# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4881 -- the two Vault client builds outside the provider error conversion.

``VaultKeyProvider.active_key`` turns a ``ValueError``, ``OSError`` or ``re.error`` from its client
build into a ``KeyProviderError`` (BACKLOG #3471). ``crypto_transit.build_transit_cipher`` and
``VaultSecretProvider.resolve`` called the same kind of build with no such conversion, so those
three error classes left each of them raw: a caller with an arm for the provider's own fail-closed
type and none for them would reach its last-resort floor.

Each site now converts as ``active_key`` does: the provider's own error type, a text that says the
client could not be built, and not the text of a Vault-side failure. The build's own fail-closed
type still passes through unwrapped.

All hosts, tokens and key names here are synthetic. Severity is conditional (CLAUDE.md section 0).
"""

from __future__ import annotations

import re
import traceback
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry.config.secretprovider import SecretProviderError
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.config.tls_policy import InsecureHopRefused
from messagefoundry.store.base import StoreCipherConfigError, build_store_cipher
from messagefoundry.store.keyprovider import KeyProviderError

_HOST = "vault-host.synthetic.test"

#: What a codec error raised by the build would quote: a byte of whatever it failed to decode.
_BYTES = b"synthetic-\xd7-bytes"
_BYTE_SPELLINGS = ("0xd7", "\\xd7", "\xd7")

_ERRORS = [
    ValueError("synthetic TLS suite refusal"),
    OSError("synthetic CA load failure"),
    re.error("synthetic pattern error"),
]
_IDS = ["ValueError", "OSError", "re.error"]


def _raising(error: BaseException) -> Callable[..., Any]:
    """A stand-in for a client build that raises ``error``."""

    def _raise(*args: object, **kwargs: object) -> Any:
        raise error

    return _raise


def _decode_error() -> UnicodeDecodeError:
    try:
        _BYTES.decode("ascii")
    except UnicodeDecodeError as exc:
        return exc
    raise AssertionError("the synthetic bytes decoded as ASCII")


def _whole(exc: BaseException) -> str:
    """The text and the traceback a handler or a last-resort hook could print, chain included."""
    return str(exc) + "".join(traceback.format_exception(exc))


# --- crypto_transit.build_transit_cipher ---------------------------------------------------------


@pytest.fixture
def transit_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """What ``build_transit_cipher`` reads before it builds its first client."""
    monkeypatch.setenv("MEFOR_STORE_VAULT_ADDR", f"https://{_HOST}:8200")
    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", "s.synthetic-token")
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "synthetic-dek")
    monkeypatch.delenv("MEFOR_STORE_TRANSIT_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MEFOR_STORE_VAULT_CA_FILE", raising=False)


@pytest.mark.parametrize("error", _ERRORS, ids=_IDS)
def test_a_transit_client_that_cannot_be_built_is_a_key_provider_error(
    error: Exception, transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    text = str(caught.value)
    assert "the Vault client could not be built" in text, text
    assert "[store].cipher_provider='vault_transit'" in text, text
    assert "could not reach a Vault transit key" not in text, (
        "a configuration refusal read as a connectivity failure"
    )
    # Raised outside the handler, as active_key raises it: nothing rides along on the chain.
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_transit_build_value_error_is_still_a_value_error(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one caller, ``build_store_cipher``, judges by class: a ValueError keeps that class."""
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(ValueError("synthetic")))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert isinstance(caught.value, ValueError)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ValueError("synthetic TLS suite refusal"), StoreCipherConfigError),
        (OSError("synthetic CA load failure"), KeyProviderError),
    ],
    ids=["ValueError", "OSError"],
)
def test_the_store_cipher_seam_judges_a_transit_build_error_by_the_same_class(
    error: Exception,
    expected: type[Exception],
    transit_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Through ``build_store_cipher``, every store open's cipher build: a ValueError still reads as
    a cipher configuration refusal, and an OSError as a key source refusal, as each did before the
    conversion."""
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
    with pytest.raises(expected) as caught:
        build_store_cipher(StoreSettings(cipher_provider="vault_transit"))
    assert expected is KeyProviderError or isinstance(caught.value, ValueError)
    if expected is KeyProviderError:
        assert not isinstance(caught.value, StoreCipherConfigError)


def test_a_transit_hop_refusal_from_the_build_passes_through(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store seam names a hop refusal by its own class, so it is not converted."""
    from messagefoundry.store import crypto_transit

    hop = InsecureHopRefused("synthetic hop refusal")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(hop))
    with pytest.raises(InsecureHopRefused) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert caught.value is hop


def test_a_transit_ca_anchor_refusal_is_converted_too(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The anchor is read once, before the first client, and the KEK provider reads it inside its
    build, so it is converted with the build."""
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_vault_ca_kwargs", _raising(ValueError("synthetic CRL")))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert "the Vault client could not be built" in str(caught.value)


def test_the_build_wrapper_does_not_wrap_its_own_value_refusal_again() -> None:
    """``KeyProviderValueError`` is a ValueError, and the wrapper catches ValueError, so it passes
    its own type through first."""
    from messagefoundry.store.keyprovider_vault import (
        KeyProviderValueError,
        build_client_or_refuse,
    )

    own = KeyProviderValueError("synthetic: an inner refusal")
    with pytest.raises(KeyProviderValueError) as caught:
        build_client_or_refuse(_raising(own), "[store].synthetic", keep_value_class=True)
    assert caught.value is own


def test_a_transit_build_library_error_keeps_no_raw_text(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OSError is rendered by safe_exc, which keeps the type and bounds the text."""
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(OSError("x" * 500)))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert "OSError" in str(caught.value) and "x" * 500 not in str(caught.value)


def test_a_codec_error_from_the_transit_build_names_no_byte(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(_decode_error()))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    for spelling in _BYTE_SPELLINGS:
        assert spelling not in _whole(caught.value)


def test_a_key_provider_error_from_the_transit_build_passes_through(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the build's own fail-closed type is not wrapped a second time."""
    from messagefoundry.store import crypto_transit

    own = KeyProviderError("synthetic: the build's own refusal")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(own))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert caught.value is own


# --- VaultSecretProvider.resolve -----------------------------------------------------------------


@pytest.fixture
def secrets_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """What ``VaultSecretProvider.resolve`` reads before it builds its client."""
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_ADDR", f"https://{_HOST}:8200")
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", "s.synthetic-token")
    monkeypatch.delenv("MEFOR_SECRETS_VAULT_CA_FILE", raising=False)


@pytest.mark.parametrize("error", _ERRORS, ids=_IDS)
def test_a_kv_client_that_cannot_be_built_is_a_secret_provider_error(
    error: Exception, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.config import secretprovider_vault

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
    with pytest.raises(SecretProviderError) as caught:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad#password")
    text = str(caught.value)
    assert text == (
        f"[secrets].provider='vault': the Vault client could not be built ({type(error).__name__})"
    ), text
    assert str(error) not in text, "the library's own text was printed"
    assert "could not read secret" not in text, (
        "a configuration refusal read as a Vault-side failure"
    )
    assert caught.value.__cause__ is None and caught.value.__context__ is None


#: What a library's ValueError can quote: urllib.parse's names a whole proxy URL (vault BACKLOG
#: #3454), userinfo included.
_PROXY_USERINFO = "synthetic-user:synthetic-pass@proxy.synthetic.test"


@pytest.mark.parametrize(
    "error",
    [ValueError(f"bad proxy http://{_PROXY_USERINFO}:3128"), OSError("x" * 500)],
    ids=["ValueError", "OSError"],
)
def test_a_kv_build_library_error_keeps_no_raw_text(
    error: Exception, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lander hold item 1: check-privileges prints this text whole, so it carries the type and
    fixed text only, as main printed the raw ValueError's type alone.

    Mutation: build the text from the library's text again. Red: the userinfo is in it."""
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.privilege_probes import _why

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
    with pytest.raises(SecretProviderError) as caught:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")
    assert type(error).__name__ in str(caught.value)
    for text in (str(caught.value), _why(caught.value)):
        assert "synthetic-pass" not in text and "x" * 500 not in text, text


def test_provision_admin_names_the_kv_build_failure_as_main_did(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lander hold item 3. Before the conversion a KV build ValueError reached the dispatch floor,
    which printed it as ``safe_exc`` renders it: type and redacted, bounded text. provision-admin
    still prints that rendering, after the converted refusal, rather than only the fixed
    "reference" text.

    Mutation: drop the ``SecretProviderBuildError`` arm. Red: the cause is not named."""
    import messagefoundry.__main__ as cli
    import messagefoundry.auth.service as service
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.redaction import safe_exc

    error = ValueError("synthetic TLS suite refusal")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))

    def _resolving(*args: object, **kwargs: object) -> None:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")

    monkeypatch.setattr(service, "AuthService", _resolving)
    with pytest.raises(cli._ProvisionAuthRefused) as caught:
        cli._build_provision_auth_service(
            ServiceSettings(),
            object(),  # type: ignore[arg-type]
            posture=HopPosture(enforcing=True),
        )
    text = str(caught.value)
    assert safe_exc(error) in text, text
    assert "the Vault client could not be built (ValueError)" in text, text
    assert text != cli._PROVISION_AUTH_REFUSALS["reference"]


def test_a_codec_error_from_the_kv_build_names_no_byte(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.config.secretprovider import SecretProviderBuildError

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(_decode_error()))
    with pytest.raises(SecretProviderBuildError) as caught:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")
    for spelling in _BYTE_SPELLINGS:
        assert spelling not in _whole(caught.value)
        assert spelling not in caught.value.detail


def test_a_kv_hop_refusal_from_the_build_passes_through(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Callers name a hop refusal by its own class (provision-admin keeps a marked one's text)."""
    from messagefoundry.config import secretprovider_vault

    hop = InsecureHopRefused("synthetic hop refusal")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(hop))
    with pytest.raises(InsecureHopRefused) as caught:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")
    assert caught.value is hop


def test_a_secret_provider_error_from_the_kv_build_passes_through(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the build's own fail-closed type is not wrapped a second time."""
    from messagefoundry.config import secretprovider_vault

    own = SecretProviderError("synthetic: the build's own refusal")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(own))
    with pytest.raises(SecretProviderError) as caught:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")
    assert caught.value is own


# --- the second Lander hold: Transit text, engine text, FileNotFoundError -----------------------

_ENGINE_LABEL = "synthetic engine label"


def _raising_in_the_engine(*args: object, **kwargs: object) -> Any:
    """A build that fails with a ValueError the engine itself raises and words, as the TLS suite
    and CRL checks do, so its innermost frame is the engine's."""
    from messagefoundry.config.tls_policy import _refuse_crl_count

    _refuse_crl_count(1, [], label=_ENGINE_LABEL)
    raise AssertionError("the engine check did not refuse")


def test_a_transit_build_library_value_error_keeps_no_raw_text(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 1: the Transit conversion's text is printed whole by check-privileges, so a
    library ValueError, which can quote a proxy URL's userinfo, is named by its type alone.

    Mutation: word it from the library's text again. Red: the userinfo is in it."""
    from messagefoundry.privilege_probes import _why
    from messagefoundry.store import crypto_transit

    error = ValueError(f"bad proxy http://{_PROXY_USERINFO}:3128")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        crypto_transit.build_transit_cipher(StoreSettings())
    assert "ValueError" in str(caught.value)
    for text in (str(caught.value), _why(caught.value)):
        assert "synthetic-pass" not in text, text


def test_an_engine_value_error_keeps_its_text_on_both_hops(
    transit_env: None, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 4: a ValueError the engine raised and worded keeps its text, as main printed it,
    on the Transit and the KV build alike, and through check-privileges.

    Mutation: name every build ValueError by its type alone. Red: the engine's text is gone."""
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.privilege_probes import _why
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising_in_the_engine)
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising_in_the_engine)
    with pytest.raises(KeyProviderError) as transit:
        crypto_transit.build_transit_cipher(StoreSettings())
    with pytest.raises(SecretProviderError) as kv:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")
    for caught in (transit.value, kv.value):
        assert _ENGINE_LABEL in str(caught), str(caught)
        assert _ENGINE_LABEL in _why(caught), _why(caught)


def test_provision_admin_keeps_the_fixed_file_text_for_a_missing_file(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 3: a FileNotFoundError from the KV build prints main's fixed "file" text, so no
    path is printed, --json included.

    Mutation: give it the build error's detail. Red: the path is printed."""
    import messagefoundry.__main__ as cli
    import messagefoundry.auth.service as service
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture

    path = "C:/synthetic-dir/synthetic-ca.pem"
    error = FileNotFoundError(2, "No such file or directory", path)
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))

    def _resolving(*args: object, **kwargs: object) -> None:
        secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad")

    monkeypatch.setattr(service, "AuthService", _resolving)
    with pytest.raises(cli._ProvisionAuthRefused) as caught:
        cli._build_provision_auth_service(
            ServiceSettings(),
            object(),  # type: ignore[arg-type]
            posture=HopPosture(enforcing=True),
        )
    assert str(caught.value) == cli._PROVISION_AUTH_REFUSALS["file"]
    assert "synthetic-ca" not in str(caught.value)
