# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4881 -- the Transit cipher's startup client build and the Vault secret provider's
client build convert a ``ValueError``, ``OSError`` or ``re.error`` into their own fail-closed
type, as ``VaultKeyProvider.active_key`` does (BACKLOG #3471).

Before, each called ``_build_client`` outside any conversion, so such an error left raw. For the
secret provider that reached its callers as a ValueError, OSError or re.error. For the Transit
cipher, ``build_store_cipher`` already turned such an error into ``StoreCipherConfigError`` with
its generic fixed text, so every store-opening command refused it either way; what changes there
is that a direct caller of ``build_transit_cipher`` sees the provider's type, and the store open
now names the Transit settings in its fixed text. Hosts and tokens here are synthetic.
"""

from __future__ import annotations

import logging
import re
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.secretprovider import SecretProviderError
from messagefoundry.config.settings import SecretsSettings, StoreSettings
from messagefoundry.config.tls_policy import InsecureHopRefused
from messagefoundry.store.keyprovider import KeyProviderError

_HOST = "vault-host.synthetic.test"

_ERRORS = [
    ValueError("synthetic TLS suite refusal"),
    OSError("synthetic CA load failure"),
    re.error("synthetic pattern error"),
]
_IDS = ["ValueError", "OSError", "re.error"]


def _raising(error: BaseException) -> Callable[..., Any]:
    def _raise(*args: object, **kwargs: object) -> Any:
        raise error

    return _raise


def _decode_error() -> UnicodeDecodeError:
    try:
        b"synthetic\xd7".decode("ascii")
    except UnicodeDecodeError as exc:
        return exc
    raise AssertionError("the synthetic bytes decoded as ASCII")


def _whole(exc: BaseException) -> str:
    return str(exc) + "".join(traceback.format_exception(exc))


@pytest.fixture
def transit_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """What `build_transit_cipher` reads before it builds its first client."""
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", "synthetic-data-key")
    monkeypatch.delenv("MEFOR_STORE_TRANSIT_AUDIT_KEY", raising=False)
    monkeypatch.delenv("MEFOR_STORE_VAULT_CA_FILE", raising=False)
    monkeypatch.setenv("MEFOR_STORE_VAULT_ADDR", f"https://{_HOST}:8200")
    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", "s.synthetic-token")


@pytest.fixture
def secrets_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """What `VaultSecretProvider.resolve` reads before it builds its client."""
    monkeypatch.delenv("MEFOR_SECRETS_DIRECTORY", raising=False)
    monkeypatch.delenv("MEFOR_SECRETS_VAULT_CA_FILE", raising=False)
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_ADDR", f"https://{_HOST}:8200")
    monkeypatch.setenv("MEFOR_SECRETS_VAULT_TOKEN", "s.synthetic-token")


def _build_cipher() -> object:
    from messagefoundry.store import crypto_transit

    return crypto_transit.build_transit_cipher(StoreSettings())


def _resolve() -> str:
    from messagefoundry.config import secretprovider_vault

    return secretprovider_vault.VaultSecretProvider(SecretsSettings()).resolve("mefor/ad#password")


# --- the Transit cipher's startup build --------------------------------------------------------


@pytest.mark.parametrize("error", _ERRORS, ids=_IDS)
def test_a_transit_client_that_cannot_be_built_is_a_key_provider_error(
    error: Exception, transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    text = str(caught.value)
    assert text.startswith("[store].cipher_provider='vault_transit'"), text
    # Raised by the test, not the engine, so named by its type alone (vault BACKLOG #3454).
    assert "the Vault client could not be built" in text, text
    assert text.endswith(type(error).__name__) and str(error) not in text, text
    assert "could not reach" not in text, "a configuration refusal read as a connectivity failure"
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_a_transit_ca_anchor_error_converts_as_the_build_does(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round two of the review: the CA anchor was read before the try, so a ValueError from it
    still left raw, where the key provider's build converts the same read."""
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(
        crypto_transit, "_vault_ca_kwargs", _raising(ValueError("synthetic anchor refusal"))
    )
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    assert str(caught.value).startswith("[store].cipher_provider='vault_transit'")
    assert str(caught.value).endswith("ValueError"), str(caught.value)


_LIBRARY_TEXT = "synthetic proxy http://user:s3cret@proxy.synthetic.test:8080 refused"


@pytest.mark.parametrize("site", ["transit", "secrets", "key-provider"])
def test_a_library_value_error_shows_its_type_only_and_is_logged_at_debug(
    site: str,
    transit_env: None,
    secrets_env: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The Manager's repair of review finding 4: a library ValueError's text can quote what it was
    given, and ``privilege_probes._why`` prints a provider error's text whole, so the refusal names
    the type alone (vault BACKLOG #3454). The error stays available at DEBUG, through safe_exc."""
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.store import crypto_transit, keyprovider_vault

    caplog.set_level(logging.DEBUG, logger="messagefoundry.config.tls_policy")
    error = ValueError(_LIBRARY_TEXT)
    run: Callable[[], object]
    expected: type[Exception]
    if site == "transit":
        monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
        run, expected = _build_cipher, KeyProviderError
    elif site == "secrets":
        monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
        run, expected = _resolve, SecretProviderError
    else:
        monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "synthetic-kek")
        monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:synthetic")
        monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(error))

        def run() -> object:
            return keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()

        expected = KeyProviderError
    with pytest.raises(expected) as caught:
        run()
    assert "s3cret" not in _whole(caught.value) and "proxy.synthetic" not in str(caught.value)
    assert str(caught.value).endswith("ValueError"), str(caught.value)
    debug = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any("the Vault client build raised" in line for line in debug), debug


def _engine_raised_ca_refusal() -> Callable[..., Any]:
    """A client build stand-in whose refusal the ENGINE raises: the real ``CaFileUnreadable``
    wrapper in ``tls_policy`` turns an unreadable file into it, so its innermost frame is engine
    code, with no monkeypatch of the origin check."""
    from types import SimpleNamespace

    from messagefoundry.config import tls_policy

    def _build(*args: object, **kwargs: object) -> Any:
        anchor: Any = SimpleNamespace(cafile_setting="MEFOR_SECRETS_VAULT_CA_FILE")
        with tls_policy._naming_the_ca_setting(anchor):
            raise FileNotFoundError(2, "No such file or directory")

    return _build


def test_an_engine_raised_os_error_subclass_keeps_its_text(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Manager's last pass, Q1: ``CaFileUnreadable`` (an OSError and a ValueError) raised by
    the engine keeps its setting-naming text, where the exact-ValueError rule stripped it."""
    from messagefoundry.config import secretprovider_vault

    monkeypatch.setattr(secretprovider_vault, "_build_client", _engine_raised_ca_refusal())
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    text = str(caught.value)
    assert text.endswith(
        "MEFOR_SECRETS_VAULT_CA_FILE names a CA file that cannot be read: No such file or directory"
    ), text


def test_an_engine_raised_value_error_subclass_keeps_its_text(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``EngineTlsListRefused``, a ValueError subclass, keeps its text when the engine raised it.
    Forced by marking the test's raise as the engine's; a test-raised one is the library case."""
    from messagefoundry import exception_origin
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.config.tls_policy import EngineTlsListRefused

    error = EngineTlsListRefused("Vault KV secret provider: synthetic suites cannot be narrowed")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert str(caught.value).endswith("EngineTlsListRefused"), "a library-raised one is named only"
    monkeypatch.setattr(exception_origin, "worded_by_the_engine", lambda exc: True)
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert str(caught.value).endswith("synthetic suites cannot be narrowed"), str(caught.value)


def _engine_module_function(source: str, name: str) -> Callable[..., Any]:
    """``name`` from ``source`` compiled as if it were an engine module: its file is under the
    package directory and its ``__name__`` is under ``messagefoundry``, which is what
    ``exception_origin`` reads. No file is written."""
    import messagefoundry

    path = str(Path(messagefoundry.__file__).parent / "_synthetic_b4881_probe.py")
    scope: dict[str, Any] = {"__name__": "messagefoundry._synthetic_b4881_probe"}
    exec(compile(source, path, "exec"), scope)  # noqa: S102 -- a fixed test source, no input
    function: Callable[..., Any] = scope[name]
    return function


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("def build(*a, **k):\n    return open('/no/such/synthetic/ca.pem')\n", FileNotFoundError),
        ("def build(*a, **k):\n    return int('synthetic-not-a-number')\n", ValueError),
    ],
    ids=["open", "int"],
)
def test_a_builtin_failure_inside_engine_code_is_named_by_type_only(
    source: str, kind: type[Exception], secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Manager's follow-up brief, item 2: ``open()`` or ``int()`` failing inside engine code
    leaves an engine frame innermost, but no engine ``raise`` wrote the text, which quotes a path
    or a value; it is named by its type alone."""
    from messagefoundry.config import secretprovider_vault

    build = _engine_module_function(source, "build")
    monkeypatch.setattr(secretprovider_vault, "_build_client", build)
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    text = str(caught.value)
    assert text.endswith(kind.__name__), text
    assert "synthetic" not in text.partition("could not be built")[2], text


def test_an_engine_raise_keeps_its_text_cut_to_200_characters(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the case above: a ``raise`` statement in engine code keeps its text, cut
    to the 200 characters ``privilege_probes._why`` keeps."""
    from messagefoundry.config import secretprovider_vault

    source = "def build(*a, **k):\n    raise ValueError('synthetic engine refusal ' + 'x' * 400)\n"
    monkeypatch.setattr(
        secretprovider_vault, "_build_client", _engine_module_function(source, "build")
    )
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    kept = str(caught.value).partition("could not be built: ")[2]
    assert kept.startswith("synthetic engine refusal x") and len(kept) == 200, kept


def test_a_failed_build_logs_its_class_at_warning_and_no_text(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Review finding 4: the store open replaces the refusal with fixed text, so the build logs
    the root class, by type alone, at WARNING."""
    from messagefoundry.config import secretprovider_vault

    caplog.set_level(logging.WARNING, logger="messagefoundry.config.tls_policy")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(ValueError(_LIBRARY_TEXT)))
    with pytest.raises(SecretProviderError):
        _resolve()
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(line.endswith("could not be built (ValueError)") for line in warnings), warnings
    assert "s3cret" not in caplog.text


@pytest.mark.parametrize("site", ["transit", "secrets", "key-provider"])
def test_a_log_call_that_fails_carries_no_library_error_as_context(
    site: str, transit_env: None, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding 3: the refusal is worded outside the handler, so an error from its log call
    has no context, and the library's text cannot reach a traceback through it."""
    from messagefoundry.config import secretprovider_vault, tls_policy
    from messagefoundry.store import crypto_transit, keyprovider_vault

    def _failing_log(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic log handler failure")

    monkeypatch.setattr(tls_policy.logger, "warning", _failing_log)
    error = ValueError(_LIBRARY_TEXT)
    run: Callable[[], object]
    if site == "transit":
        monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
        run = _build_cipher
    elif site == "secrets":
        monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
        run = _resolve
    else:
        monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "synthetic-kek")
        monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:synthetic")
        monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(error))

        def run() -> object:
            return keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()

    with pytest.raises(RuntimeError, match="synthetic log handler failure") as caught:
        run()
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    assert "s3cret" not in _whole(caught.value)


@pytest.mark.parametrize("site", ["transit", "secrets", "key-provider"])
def test_the_refusals_traceback_frames_hold_no_reference_to_the_build_error(
    site: str, transit_env: None, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding 3 of the follow-up round: each site kept the caught build error in a frame
    local, and the refusal's traceback holds that frame, so a renderer that prints locals would
    print the library's text. No engine frame on the traceback may hold the error now."""
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.store import crypto_transit, keyprovider_vault

    error = ValueError(_LIBRARY_TEXT)
    run: Callable[[], object]
    expected: type[Exception]
    if site == "transit":
        monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
        run, expected = _build_cipher, KeyProviderError
    elif site == "secrets":
        monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
        run, expected = _resolve, SecretProviderError
    else:
        monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "synthetic-kek")
        monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:synthetic")
        monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(error))

        def run() -> object:
            return keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()

        expected = KeyProviderError
    with pytest.raises(expected) as caught:
        run()
    # The first entry is this test's own frame, which holds `error` itself; every later one is
    # the code that raised the refusal.
    tb = caught.value.__traceback__
    assert tb is not None and tb.tb_next is not None
    tb = tb.tb_next
    frames = 0
    while tb is not None:
        frames += 1
        held = list(tb.tb_frame.f_locals.values())
        assert not any(value is error for value in held), tb.tb_frame.f_code.co_name
        tb = tb.tb_next
    assert frames > 0


def test_an_engine_raised_value_error_keeps_its_text_through_the_secret_provider(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine's own refusals are exact ValueErrors it raised, and keep their text. Forced by
    marking the test's raise as the engine's."""
    from messagefoundry import exception_origin
    from messagefoundry.config import secretprovider_vault

    monkeypatch.setattr(exception_origin, "worded_by_the_engine", lambda exc: True)
    error = ValueError("synthetic TLS suite refusal")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert str(caught.value).endswith("synthetic TLS suite refusal"), str(caught.value)


def test_a_transit_build_hop_refusal_or_long_library_error_keeps_no_raw_text(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import crypto_transit

    hop = InsecureHopRefused(f"synthetic hop to {_HOST}: refused")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(hop))
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    assert _HOST not in str(caught.value) and "InsecureHopRefused" in str(caught.value)

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(OSError("x" * 500)))
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    assert "OSError" in str(caught.value) and "x" * 500 not in str(caught.value)


def test_a_codec_error_from_the_transit_build_names_no_byte(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import crypto_transit

    monkeypatch.setattr(crypto_transit, "_build_client", _raising(_decode_error()))
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    assert "\\xd7" not in _whole(caught.value) and "0xd7" not in _whole(caught.value)


def test_the_store_open_names_the_transit_settings_for_a_build_that_raised(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through ``build_store_cipher``, as every store open builds the cipher: the refusal is the
    seam's fixed Transit text, with no chain, and quotes nothing from the error."""
    from messagefoundry.store import base as store_base
    from messagefoundry.store import crypto_transit

    error = ValueError(f"synthetic TLS suite refusal naming {_HOST}")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        store_base.build_store_cipher(StoreSettings(cipher_provider="vault_transit"))
    assert str(caught.value) == store_base._TRANSIT_BUILD_TEXTS[4], str(caught.value)
    assert _HOST not in _whole(caught.value)
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_a_key_provider_error_from_the_transit_build_passes_through(
    transit_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the build's own fail-closed type is not wrapped a second time."""
    from messagefoundry.store import crypto_transit

    own = KeyProviderError("synthetic: the build's own refusal")
    monkeypatch.setattr(crypto_transit, "_build_client", _raising(own))
    with pytest.raises(KeyProviderError) as caught:
        _build_cipher()
    assert caught.value is own


# --- the Vault secret provider -------------------------------------------------------------------


@pytest.mark.parametrize("error", _ERRORS, ids=_IDS)
def test_a_secrets_client_that_cannot_be_built_is_a_secret_provider_error(
    error: Exception, secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.config import secretprovider_vault

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(error))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    text = str(caught.value)
    assert text.startswith("[secrets].provider='vault'"), text
    assert "the Vault client could not be built" in text, text
    assert text.endswith(type(error).__name__) and str(error) not in text, text
    assert "could not read secret" not in text, "a configuration refusal read as a KV failure"
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_a_secrets_build_hop_refusal_or_long_library_error_keeps_no_raw_text(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.config import secretprovider_vault

    hop = InsecureHopRefused(f"synthetic hop to {_HOST}: refused")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(hop))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert _HOST not in str(caught.value) and "InsecureHopRefused" in str(caught.value)

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(OSError("x" * 500)))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert "OSError" in str(caught.value) and "x" * 500 not in str(caught.value)


def test_a_codec_error_from_the_secrets_build_names_no_byte(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.config import secretprovider_vault

    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(_decode_error()))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert "\\xd7" not in _whole(caught.value) and "0xd7" not in _whole(caught.value)


def test_a_secret_provider_error_from_the_build_passes_through(
    secrets_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the build's own fail-closed type is not wrapped a second time."""
    from messagefoundry.config import secretprovider_vault

    own = SecretProviderError("synthetic: the build's own refusal")
    monkeypatch.setattr(secretprovider_vault, "_build_client", _raising(own))
    with pytest.raises(SecretProviderError) as caught:
        _resolve()
    assert caught.value is own
