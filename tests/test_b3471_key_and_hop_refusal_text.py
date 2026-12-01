# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3471 -- refusal text on the store key and the Vault hop, from the reviews of engine
PR 2293.

Item 4: a DPAPI key file that unprotects to bytes that are not ASCII made ``load_protected_key``
raise a ``UnicodeDecodeError``, and ``build_store_cipher`` printed its text, which names a byte of
the key. ``audit-verify``, ``audit-anchor``, ``admin-unlock`` and ``admin-set-notify-email`` would
have printed it. The key file now refuses with fixed text, and ``build_store_cipher`` renders any
codec error without its bytes and without a chain that holds them.

Item 3: ``VaultKeyProvider.active_key`` lets a ``ValueError``, ``OSError`` or ``re.error`` from the
client build leave as ``KeyProviderError``, and ``backup``, ``restore-verify`` and ``restore`` have
a key arm, so none of them reaches the dispatch floor.

Item 2: a hop refusal keeps its text only when it is exactly the Vault hop's marked
``VaultHopRefused``: in ``provision-admin``'s secret-provider arm, in both Vault client builds and
in the Vault probe's ``_why``.

BACKLOG #4882, the routes engine PR 2662 left open: a codec error on any link of a build error,
whatever the error's class, leaves no byte in the refusal; and the store open and
``provision-admin`` print such a refusal with no byte. BACKLOG #4883, its ``_ad_why`` item: the AD
probe keeps only the LDAPS revocation guard's own refusal whole.

All key bytes, hosts and tokens here are synthetic. Severity is conditional (CLAUDE.md section 0).
"""

from __future__ import annotations

import logging
import re
import sys
import traceback
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import messagefoundry.secrets_dpapi as secrets_dpapi
from messagefoundry.__main__ import main
from messagefoundry.config.settings import StoreSettings
from messagefoundry.config.tls_policy import InsecureHopRefused, is_vault_hop_refusal
from messagefoundry.secrets_dpapi import DpapiError, load_protected_key
from messagefoundry.store import base as store_base
from messagefoundry.store.base import StoreCipherConfigError, build_store_cipher
from messagefoundry.store.crypto import generate_key
from messagefoundry.store.keyprovider import KeyProviderError
from tests._extras_probe import OPTIONAL_EXTRAS, extra_is_installed
from tests.test_keyless_chain_every_command import (
    _KEY_REFUSING_COMMANDS,
    _argv,
    _keyed_chain,
)
from tests.test_keyless_chain_every_command import shell as shell  # noqa: F401  (the fixture)

#: What a DPAPI key file unprotects to here: base64-looking text with one byte that is not ASCII.
_KEY_BYTES = b"c3ludGhldGljLWtleQ\xd7=="
#: A store key with one character that is not ASCII, the same code point as that byte.
_NON_ASCII_KEY = "c3ludGhl×dGljLWtleQ=="
#: Every spelling of that byte a decode error's text, its repr or a print could carry.
_BYTE_SPELLINGS = ("0xd7", "\\xd7", "\xd7")

_HOST = "vault-host.synthetic.test"
_vault = pytest.mark.skipif(
    not extra_is_installed(OPTIONAL_EXTRAS["vault"]),
    reason="the [vault] extra (hvac + requests + urllib3) is not installed in this interpreter",
)


def _assert_no_key_byte(text: str) -> None:
    for spelling in _BYTE_SPELLINGS:
        assert spelling not in text, text


def _whole(exc: BaseException) -> str:
    """The text and the traceback a handler or a last-resort hook could print, chain included."""
    return str(exc) + "".join(traceback.format_exception(exc))


@pytest.fixture
def key_file(shell: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A key file whose unprotect returns :data:`_KEY_BYTES`, on any platform, in a shell with no
    other at-rest variable set."""
    path = shell / "store.key"
    path.write_bytes(b"synthetic protected blob")
    monkeypatch.setattr(secrets_dpapi, "dpapi_unprotect", lambda blob: _KEY_BYTES)
    return path


# --- item 4: no key byte in the refusal --------------------------------------------------------


def test_a_key_file_that_is_not_ascii_refuses_with_fixed_text(key_file: Path) -> None:
    with pytest.raises(DpapiError) as caught:
        load_protected_key(key_file)
    assert "not ASCII" in str(caught.value) and str(key_file) in str(caught.value)
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_the_cipher_build_names_no_byte_of_the_key_file(key_file: Path) -> None:
    """Through the key provider seam, as every store open builds it."""
    with pytest.raises(DpapiError) as caught:
        build_store_cipher(StoreSettings(encryption_key_file=str(key_file)))
    _assert_no_key_byte(_whole(caught.value))


class _CodecErrorProvider:
    """A key provider whose key source hands back bytes that do not decode."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    def active_key(self) -> str | None:
        raise self._error

    def retired_keys(self) -> list[str]:
        return []


def _decode_error() -> UnicodeDecodeError:
    try:
        _KEY_BYTES.decode("ascii")
    except UnicodeDecodeError as exc:
        return exc
    raise AssertionError("the synthetic key bytes decoded as ASCII")


@pytest.fixture(autouse=True)
def _no_held_log_line() -> Iterator[None]:
    """A test that calls the judgement directly leaves its log line held for the next site on the
    thread; start and end every test with none, so a count of log calls is this test's own and no
    line reaches a later module."""
    store_base._UNLOGGED.lines = []
    yield
    store_base._UNLOGGED.lines = []


def _with_provider(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    """Every store key resolution raises ``error``."""
    monkeypatch.setattr(
        store_base,
        "resolve_key_provider",
        lambda settings, posture=None: _CodecErrorProvider(error),
    )


@pytest.mark.parametrize(
    "error",
    [_decode_error(), ValueError("wrapped", _decode_error())],
    ids=["codec-error", "holds-a-codec-error"],
)
def test_build_store_cipher_renders_a_codec_error_without_its_bytes(
    error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any key source, not only DPAPI: the build renders the codec error and does not chain it."""
    _with_provider(monkeypatch, error)
    with pytest.raises(StoreCipherConfigError) as caught:
        build_store_cipher(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_any_other_build_error_gets_the_fixed_text_and_no_chain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ValueError that holds no codec error gets the fixed text, and since the eighth hold on
    engine PR 2818 no chain: nothing is passed through."""
    error = ValueError("[store].synthetic_setting is not valid")
    _with_provider(monkeypatch, error)
    with pytest.raises(StoreCipherConfigError) as caught:
        build_store_cipher(StoreSettings())
    assert str(caught.value) == store_base._KEY_SEAM_TEXTS[3]
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_key_with_a_character_that_is_not_ascii_leaves_no_codec_error_on_the_chain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The base64 decode of such a key failed with a UnicodeEncodeError as its context, which
    names the character and holds the whole key; the refusal carried it on its chain."""
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY_FILE", raising=False)
    with pytest.raises(StoreCipherConfigError) as caught:
        build_store_cipher(StoreSettings(encryption_key=_NON_ASCII_KEY))
    assert "must be valid base64" in str(caught.value)
    _assert_no_key_byte(_whole(caught.value))
    link: BaseException | None = caught.value
    while link is not None:
        assert not isinstance(link, UnicodeError), "a codec error is on the refusal's chain"
        link = link.__cause__ or link.__context__


@pytest.mark.parametrize("command", _KEY_REFUSING_COMMANDS)
def test_the_four_commands_print_no_byte_of_the_key(
    command: str,
    key_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The commands the row names: exit 2, could not start, and no byte of the key printed."""
    db = key_file.parent / "keyed.db"
    _keyed_chain(db, generate_key())
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY_FILE", str(key_file))
    rc = main(_argv(command, db, key_file.parent))
    captured = capsys.readouterr()
    _assert_no_key_byte(captured.out + captured.err)
    assert rc == 2, (captured.out, captured.err)
    assert "[store].encryption_key_file" in captured.out + captured.err  # the site's fixed text


# --- item 3: a key arm on backup, restore-verify and restore -----------------------------------


def _backup_argv(tmp: Path) -> list[str]:
    return _argv("backup", tmp / "keyed.db", tmp)


def _archive(tmp: Path) -> str:
    """An archive file the commands never read: the key is resolved first."""
    archive = tmp / "synthetic.mfbak"
    archive.write_bytes(b"not read: the key is resolved first")
    return str(archive)


def _restore_verify_argv(tmp: Path) -> list[str]:
    return ["restore-verify", _archive(tmp), "--db", str(tmp / "keyed.db"), "--json"]


def _restore_argv(tmp: Path) -> list[str]:
    return ["restore", _archive(tmp), "--to", str(tmp / "restored.db"), "--json"]


@pytest.mark.parametrize(
    "argv",
    [_backup_argv, _restore_verify_argv, _restore_argv],
    ids=["backup", "restore-verify", "restore"],
)
def test_a_key_that_does_not_resolve_is_could_not_start(
    argv: Callable[[Path], list[str]],
    key_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Each reached the dispatch floor and exited 1, which restore-verify gives a FAIL."""
    _keyed_chain(key_file.parent / "keyed.db", generate_key())
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY_FILE", str(key_file))
    rc = main(argv(key_file.parent))
    captured = capsys.readouterr()
    assert rc == 2, (captured.out, captured.err)
    assert "the store key or cipher could not be resolved" in captured.out, captured.out
    _assert_no_key_byte(captured.out + captured.err)


def _raising(error: BaseException) -> Callable[..., Any]:
    """A stand-in for a client build or a mount that raises ``error``."""

    def _raise(*args: object, **kwargs: object) -> Any:
        raise error

    return _raise


@pytest.fixture
def vault_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The variables `VaultKeyProvider.active_key` reads before it builds the client."""
    monkeypatch.setenv("MEFOR_STORE_VAULT_TRANSIT_KEY", "synthetic-kek")
    monkeypatch.setenv("MEFOR_STORE_VAULT_WRAPPED_DEK", "vault:v1:synthetic")
    monkeypatch.setenv("MEFOR_STORE_VAULT_ADDR", f"https://{_HOST}:8200")
    monkeypatch.setenv("MEFOR_STORE_VAULT_TOKEN", "s.synthetic-token")


@pytest.mark.parametrize(
    "error",
    [
        ValueError("synthetic TLS suite refusal"),
        OSError("synthetic CA load failure"),
        re.error("synthetic pattern error"),
    ],
    ids=["ValueError", "OSError", "re.error"],
)
def test_a_vault_client_that_cannot_be_built_is_a_key_provider_error(
    error: Exception, vault_key_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import keyprovider_vault

    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    text = str(caught.value)
    # Raised here by the test, not by the engine, so since vault BACKLOG #3454's rule reached the
    # client build (BACKLOG #4881) it is named by its type alone.
    assert "the Vault client could not be built" in text and type(error).__name__ in text, text
    assert str(error) not in text, text
    assert "envelope-decrypt" not in text, "a configuration refusal read as a Vault-side failure"


def test_an_engine_raised_value_error_from_the_build_keeps_its_text(
    vault_key_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine's own refusals (the TLS suite assertion, the length bound) are exact ValueErrors
    the engine raised, and keep their text. Forced by marking the test's raise as the engine's."""
    from messagefoundry import exception_origin
    from messagefoundry.store import keyprovider_vault

    monkeypatch.setattr(exception_origin, "raised_by_the_engine", lambda exc: True)
    error = ValueError("synthetic TLS suite refusal")
    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(error))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    assert "synthetic TLS suite refusal" in str(caught.value)


def test_a_client_build_hop_refusal_or_library_error_keeps_no_raw_text(
    vault_key_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unmarked hop refusal is named by its type, and an OSError is rendered by safe_exc, which
    keeps the type and bounds the text; neither is printed as it was raised."""
    from messagefoundry.store import keyprovider_vault

    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(_host_echoing()))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    assert _HOST not in str(caught.value) and "InsecureHopRefused" in str(caught.value)

    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(OSError("x" * 500)))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    assert "OSError" in str(caught.value) and "x" * 500 not in str(caught.value)


def test_a_codec_error_from_the_vault_client_build_names_no_byte(
    vault_key_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store import keyprovider_vault

    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(_decode_error()))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    _assert_no_key_byte(_whole(caught.value))


def test_a_key_provider_error_from_the_build_passes_through(
    vault_key_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the build's own fail-closed type is not wrapped a second time."""
    from messagefoundry.store import keyprovider_vault

    own = KeyProviderError("synthetic: the build's own refusal")

    monkeypatch.setattr(keyprovider_vault, "_build_client", _raising(own))
    with pytest.raises(KeyProviderError) as caught:
        keyprovider_vault.VaultKeyProvider(StoreSettings()).active_key()
    assert caught.value is own


# --- item 2: only the marked refusal keeps its text ----------------------------------------------


def _host_echoing() -> InsecureHopRefused:
    return InsecureHopRefused(f"synthetic hop to {_HOST}: refused")


@_vault
def test_the_marker_check_takes_exactly_the_marked_type() -> None:
    from messagefoundry.transports.strict_requests import VaultHopRefused

    class _Elsewhere(VaultHopRefused):
        pass

    assert is_vault_hop_refusal(VaultHopRefused("Vault test hop: fixed text"))
    assert not is_vault_hop_refusal(_host_echoing())
    assert not is_vault_hop_refusal(_Elsewhere("Vault test hop: fixed text"))
    assert not is_vault_hop_refusal(None)


@_vault
@pytest.mark.parametrize("marked", [True, False], ids=["marked", "base-type"])
@pytest.mark.parametrize("hop", ["store", "secrets"])
def test_a_vault_client_build_keeps_only_the_marked_refusal_text(
    hop: str, marked: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    import messagefoundry.transports.strict_requests as strict_requests
    from messagefoundry.config import secretprovider_vault
    from messagefoundry.config.secretprovider import SecretProviderError
    from messagefoundry.store import keyprovider_vault

    refusal = (
        strict_requests.VaultHopRefused("Vault test hop: fixed text") if marked else _host_echoing()
    )
    monkeypatch.setattr(strict_requests, "mount_strict_reply_adapter", _raising(refusal))
    module: Any = keyprovider_vault if hop == "store" else secretprovider_vault
    expected: type[Exception] = KeyProviderError if hop == "store" else SecretProviderError
    with pytest.raises(expected) as caught:
        module._build_client(f"https://{_HOST}:8200", "s.synthetic-token", revocation_attested=True)
    text = str(caught.value)
    if marked:
        assert text == "Vault test hop: fixed text"
    else:
        assert _HOST not in text and "InsecureHopRefused" in text, text
    assert caught.value.__cause__ is refusal


@_vault
@pytest.mark.parametrize("marked", [True, False], ids=["marked", "base-type"])
def test_provision_admin_shows_only_a_marked_cause(
    marked: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    import messagefoundry.__main__ as cli
    import messagefoundry.auth.service as service
    from messagefoundry.config.secretprovider import SecretProviderError
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.transports.strict_requests import VaultHopRefused

    cause = VaultHopRefused("Vault test hop: fixed text") if marked else _host_echoing()

    def _raise(*args: object, **kwargs: object) -> None:
        raise SecretProviderError("synthetic") from cause

    monkeypatch.setattr(service, "AuthService", _raise)
    with pytest.raises(cli._ProvisionAuthRefused) as caught:
        cli._build_provision_auth_service(
            ServiceSettings(),
            object(),  # type: ignore[arg-type]
            posture=HopPosture(enforcing=True),
        )
    if marked:
        assert "Vault test hop: fixed text" in str(caught.value)
    else:
        assert _HOST not in str(caught.value) and "InsecureHopRefused" in str(caught.value)


@_vault
def test_the_vault_probe_keeps_only_the_marked_refusal_text() -> None:
    from messagefoundry.privilege_probes import _ad_why, _why
    from messagefoundry.transports.strict_requests import VaultHopRefused

    assert _why(VaultHopRefused("Vault test hop: fixed text")) == "Vault test hop: fixed text"
    assert _why(_host_echoing()) == "InsecureHopRefused"
    # BACKLOG #4883: the AD probe keeps only the LDAPS guard's own refusal whole, so a hop refusal
    # it did not raise reads by its type, as on the Vault probe.
    assert _ad_why(_host_echoing()) == "InsecureHopRefused"


# --- BACKLOG #4883, the `_ad_why` item: only the LDAPS guard's refusal keeps its text -----------


def test_the_ad_probe_names_the_real_ldaps_guard_refusal_with_fixed_text() -> None:
    """The guard's own refusal, worded and raised by the engine under an enforcing posture for a
    domain controller off the box, reads as the fixed text too (the seventh hold on engine PR 2818):
    nothing is read from it."""
    import ssl

    from messagefoundry.auth import ldap
    from messagefoundry.config.settings import AuthSettings
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.privilege_probes import _AD_GUARD_REFUSAL, _ad_why

    tls: Any = SimpleNamespace(handshake_context=ssl.create_default_context)
    settings = AuthSettings(ad_server="ldaps://dc.synthetic.test:636")
    refusal = _escaping(lambda: ldap._refuse_ad_revocation(settings, tls, HopPosture(True)))
    assert type(refusal) is InsecureHopRefused, type(refusal)
    assert _ad_why(refusal) == _AD_GUARD_REFUSAL
    assert "[auth].ad_tls_crl_file" in _AD_GUARD_REFUSAL


def test_the_ad_probe_names_a_guard_refusal_it_did_not_word_with_fixed_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal raised in the guard's place by code outside the engine, here the test's, reads as
    the fixed text naming the guard (the sixth hold on engine PR 2818), not as its type alone."""
    from messagefoundry.auth import ldap
    from messagefoundry.config.settings import AuthSettings
    from messagefoundry.config.tls_policy import RevocationHopGuard
    from messagefoundry.privilege_probes import _AD_GUARD_REFUSAL, _ad_why

    monkeypatch.setattr(RevocationHopGuard, "capture", _raising(_host_echoing()))
    tls: Any = SimpleNamespace(handshake_context=lambda: None)
    with pytest.raises(InsecureHopRefused) as caught:
        ldap._refuse_ad_revocation(
            AuthSettings(ad_server="ldaps://dc.synthetic.test:636"), tls, None
        )
    assert _ad_why(caught.value) == _AD_GUARD_REFUSAL
    assert "revocation" in _AD_GUARD_REFUSAL


def test_a_hop_refusal_from_the_bind_password_resolution_keeps_no_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A hop refusal the AD probe meets past the guard, here from resolving a Vault-held bind
    password, is named by its type, so the Vault host it names is not printed."""
    from messagefoundry.auth import ldap
    from messagefoundry.privilege_probes import read_ldap_bind
    from tests.test_vault_ldap_privilege_probes import _ad_service_settings

    monkeypatch.setattr(ldap, "resolve_connector_secret", _raising(_host_echoing()))
    reading = read_ldap_bind(_ad_service_settings(), None)
    assert reading.bound is False
    assert reading.problem is not None and "InsecureHopRefused" in reading.problem, reading
    assert _HOST not in reading.problem, reading.problem


# --- BACKLOG #4882: build_store_cipher routes PR 2662 left open ---------------------------------


def _built_from[E: Exception](error: UnicodeDecodeError, kind: type[E]) -> E:
    """A ``kind`` whose text quotes ``error``, raised from it."""
    try:
        raise kind(f"synthetic key source refused: {error}") from error
    except kind as exc:
        return exc


def _context_beside_cause(error: UnicodeDecodeError) -> ValueError:
    """A ValueError whose text quotes ``error``, which is its context; its cause is plain."""
    try:
        try:
            raise error
        except UnicodeDecodeError as inner:
            raise ValueError(f"synthetic: {inner}") from ValueError("synthetic plain cause")
    except ValueError as exc:
        return exc


def _group_holding(error: UnicodeDecodeError) -> ValueError:
    """A ValueError whose context is a group with the codec error as a member."""
    try:
        try:
            raise ExceptionGroup("synthetic", [error])
        except ExceptionGroup:
            raise ValueError("synthetic: the key source failed")  # noqa: B904 -- the context is the point
    except ValueError as exc:
        return exc


#: The refusal's words for an error whose chain, not its own text, holds the codec error.
_CHAINED = "whose chain holds a codec error"


@pytest.mark.parametrize(
    "error",
    [
        _built_from(_decode_error(), ValueError),
        _context_beside_cause(_decode_error()),
        _group_holding(_decode_error()),
    ],
    ids=["text-built-from-a-chained-codec-error", "context-beside-a-cause", "group-member"],
)
def test_a_value_error_with_a_codec_error_on_any_link_prints_no_byte(
    error: ValueError, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each held the byte in its own text or on a link the old walk did not read, and kept it."""
    assert any(spelling in _whole(error) for spelling in _BYTE_SPELLINGS), "the fixture holds none"
    _with_provider(monkeypatch, error)
    with pytest.raises(StoreCipherConfigError) as caught:
        build_store_cipher(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert _CHAINED in str(caught.value), str(caught.value)
    assert "ValueError" not in str(caught.value), str(caught.value)  # no class name (seventh hold)


@pytest.mark.parametrize("kind", [RuntimeError, KeyProviderError, DpapiError])
def test_a_runtime_error_that_chains_a_codec_error_prints_no_byte(
    kind: type[RuntimeError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """It passed through untouched; it is raised as KeyProviderError, which every store open's
    caller already reports as a key that could not be resolved."""
    _with_provider(monkeypatch, _built_from(_decode_error(), kind))
    with pytest.raises(KeyProviderError) as caught:
        build_store_cipher(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert _CHAINED in str(caught.value), str(caught.value)
    assert kind.__name__ not in str(caught.value), str(caught.value)  # no class name (seventh hold)


def test_a_runtime_error_with_no_codec_error_is_replaced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Since the eighth hold on engine PR 2818 nothing passes through: a new KeyProviderError with
    the site's fixed text, and no chain."""
    own = KeyProviderError("synthetic: the provider's own refusal")
    _with_provider(monkeypatch, own)
    with pytest.raises(KeyProviderError) as caught:
        build_store_cipher(StoreSettings())
    assert caught.value is not own
    assert str(caught.value) == store_base._BUILD_TEXTS[4]
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_holder_of_another_class_reads_as_the_fixed_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """A DpapiError that holds the codec error is refused with the key site's fixed text, which
    names the settings and reads no class name (the seventh hold on engine PR 2818)."""
    _with_provider(monkeypatch, DpapiError(_decode_error()))
    with pytest.raises(KeyProviderError) as caught:
        build_store_cipher(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert str(caught.value).startswith(store_base._KEY_SOURCE), str(caught.value)
    assert "DpapiError" not in str(caught.value), str(caught.value)


class _UnreadableReason(ValueError):
    """An error whose ``reason``, which the chain walk reads, raises."""

    @property
    def reason(self) -> object:
        raise KeyError("synthetic: reason cannot be read")


def test_a_chain_that_raises_as_it_is_read_is_refused_without_its_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The walk runs a link's own code; an error from it must not leave with the original as its
    context, which would carry the byte."""
    try:
        raise _UnreadableReason(f"synthetic: {_decode_error()}")
    except _UnreadableReason as exc:
        error = exc
    _with_provider(monkeypatch, error)
    with pytest.raises(StoreCipherConfigError) as caught:
        build_store_cipher(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert "cannot be read whole" in str(caught.value), str(caught.value)


@pytest.mark.parametrize("resolve", ["resolve_active_key", "resolve_decrypt_keys"])
def test_the_key_seam_refuses_a_chained_codec_error_without_its_byte(
    resolve: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The callers that resolve the key without building the cipher: ``rotate-key`` through the
    first, ``restore`` and ``restore-verify`` through the second."""
    _with_provider(monkeypatch, _built_from(_decode_error(), KeyProviderError))
    with pytest.raises(KeyProviderError) as caught:
        getattr(store_base, resolve)(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert _CHAINED in str(caught.value), str(caught.value)


def test_rotate_key_prints_no_byte_of_a_chained_codec_error(
    shell: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = shell / "keyed.db"
    key = generate_key()
    _keyed_chain(db, key)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key)
    _with_provider(monkeypatch, _built_from(_decode_error(), KeyProviderError))
    rc = main(_argv("rotate-key", db, shell))
    captured = capsys.readouterr()
    _assert_no_key_byte(captured.out + captured.err)
    assert rc == 2, (captured.out, captured.err)
    assert _CHAINED in captured.out + captured.err


def test_the_postgres_tls_wrap_reads_a_context_beside_a_cause() -> None:
    """``_codec_chain_reading`` is the PostgreSQL TLS wrap's test (BACKLOG #2532)."""
    reading = store_base._codec_chain_reading
    assert reading(_context_beside_cause(_decode_error())) == "from a codec error"
    assert reading(ValueError("synthetic plain")) is None


def _unreadable_reason() -> _UnreadableReason:
    """A raised ValueError whose own text names no codec error and whose chain cannot be read."""
    try:
        raise _UnreadableReason("synthetic: the CA file could not be judged")
    except _UnreadableReason as exc:
        return exc


def test_the_postgres_tls_wrap_says_a_chain_it_cannot_read_is_not_a_codec_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round two of the review: a chain that cannot be read whole was refused as one "from a
    codec error", which no codec error made true. It keeps no text, and says what is true."""
    from messagefoundry.config.tls_policy import StoreTlsRefused
    from messagefoundry.store import postgres

    assert store_base._codec_chain_reading(_unreadable_reason()) == (
        "whose chain cannot be read whole"
    )
    monkeypatch.setattr(postgres, "_verifying_context", _raising(_unreadable_reason()))
    with pytest.raises(StoreTlsRefused) as caught:
        postgres._verifying_context_at_open(StoreSettings())
    text = str(caught.value)
    assert "an error whose chain cannot be read whole" in text, text
    assert "_UnreadableReason" not in text, text  # no class name in the text (third hold)
    assert "codec" not in text and "could not be judged" not in text, text
    assert caught.value.__cause__ is None and caught.value.__context__ is None


class _LazyRetiredKeys(Sequence[str]):
    """A retired keyring that decodes as it is read, so the codec error rises on iteration."""

    def __len__(self) -> int:
        return 1

    def __getitem__(self, index: Any) -> Any:
        if index:
            raise IndexError(index)
        raise _built_from(_decode_error(), KeyProviderError)


class _RetiredCodecProvider:
    def __init__(self, retired: Callable[[], Sequence[str]]) -> None:
        self._retired = retired

    def active_key(self) -> str | None:
        return generate_key()

    def retired_keys(self) -> Sequence[str]:
        return self._retired()


@pytest.mark.parametrize(
    "retired",
    [_raising(_built_from(_decode_error(), KeyProviderError)), _LazyRetiredKeys],
    ids=["retired-keys-raises", "retired-keys-decode-as-read"],
)
def test_the_keyring_refuses_a_codec_error_from_the_retired_keys(
    retired: Callable[[], Sequence[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round two of the review: the retired keys were iterated outside the refusing try."""
    monkeypatch.setattr(
        store_base,
        "resolve_key_provider",
        lambda settings, posture=None: _RetiredCodecProvider(retired),
    )
    with pytest.raises(KeyProviderError) as caught:
        store_base.resolve_decrypt_keys(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert _CHAINED in str(caught.value), str(caught.value)


@pytest.mark.parametrize("command", _KEY_REFUSING_COMMANDS)
def test_the_store_open_refusal_prints_no_byte_of_a_chained_codec_error(
    command: str,
    shell: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``_open_store_or_refuse``, the route PR 2662 named as ``_open_store_or_refuse_the_key``:
    exit 2, and no byte, for a key source whose own text quotes the codec error."""
    db = shell / "keyed.db"
    key = generate_key()
    _keyed_chain(db, key)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key)
    _with_provider(monkeypatch, _built_from(_decode_error(), KeyProviderError))
    rc = main(_argv(command, db, shell))
    captured = capsys.readouterr()
    _assert_no_key_byte(captured.out + captured.err)
    assert rc == 2, (captured.out, captured.err)
    assert _CHAINED in captured.out + captured.err


def test_provision_admin_prints_no_byte_of_a_chained_codec_error(
    shell: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``provision-admin``'s key arm, at its pre-check of an absent SQLite store: exit 2."""
    from tests.test_keyless_chain_every_command import _PASSWORD
    from tests.test_provision_first_administrator import _tty

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    _with_provider(monkeypatch, _built_from(_decode_error(), KeyProviderError))
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    db = shell / "absent.db"
    rc = main(
        [
            "provision-admin",
            "--username",
            "site-admin",
            "--email",
            "ops@example.invalid",
            "--db",
            str(db),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    _assert_no_key_byte(captured.out + captured.err)
    assert rc == 2, (captured.out, captured.err)
    assert _CHAINED in captured.out, captured.out
    assert not db.exists()


# --- The hold on engine PR 2818, item 2: a BaseException from the chain walk -------------------


class _InterruptingReason(ValueError):
    """An error whose ``reason``, which the chain walk reads, raises ``interrupt``, a
    BaseException that ``except Exception`` does not catch."""

    interrupt: BaseException

    @property
    def reason(self) -> object:
        raise self.interrupt


def _interrupting(interrupt: BaseException) -> _InterruptingReason:
    """A raised error whose own text quotes the codec error, and whose walk raises ``interrupt``."""
    try:
        raise _InterruptingReason(f"synthetic key source refused: {_decode_error()}")
    except _InterruptingReason as exc:
        exc.interrupt = interrupt
        return exc


def _every_link(exc: BaseException) -> list[BaseException]:
    """``exc`` and every exception its cause, context, args and group members reach. It reads no
    ``reason`` attribute, so the fixture's own property does not fire here."""
    seen: list[BaseException] = []
    todo: list[BaseException] = [exc]
    while todo:
        link = todo.pop()
        if any(link is s for s in seen):
            continue
        seen.append(link)
        inner: list[object] = [link.__cause__, link.__context__, *link.args]
        if isinstance(link, BaseExceptionGroup):
            inner += link.exceptions
        todo += [i for i in inner if isinstance(i, BaseException)]
    return seen


def _call_the_postgres_wrap(error: Exception, monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.store import postgres

    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    postgres._verifying_context_at_open(StoreSettings())


class _StubbornInterrupt(KeyboardInterrupt):
    """An interrupt whose own ``__setattr__`` raises, so clearing its links by assignment raises
    in the handler, with the judged error as context (the third hold on engine PR 2818)."""

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"synthetic: {name} cannot be set")


@pytest.mark.parametrize(
    "make_interrupt",
    [KeyboardInterrupt, lambda: SystemExit(3), _StubbornInterrupt],
    ids=["keyboard-interrupt", "system-exit", "setattr-raises"],
)
@pytest.mark.parametrize(
    "entry",
    ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys", "postgres-tls-wrap"],
)
def test_a_base_exception_from_the_walk_leaves_without_the_codec_error_on_its_chain(
    entry: str, make_interrupt: Callable[[], BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    """``except Exception`` in the walk does not catch it, so it left the refusing handler with
    the error it was judging as its context, and that error's text quotes the byte. It still
    propagates, as itself, with nothing of that error on its chain."""
    interrupt = make_interrupt()
    error = _interrupting(interrupt)
    assert any(spelling in _whole(error) for spelling in _BYTE_SPELLINGS), "the fixture holds none"
    with pytest.raises(type(interrupt)) as caught:
        if entry == "postgres-tls-wrap":
            _call_the_postgres_wrap(error, monkeypatch)
        else:
            _with_provider(monkeypatch, error)
            getattr(store_base, entry)(StoreSettings())
    _assert_left_unchained(caught.value, interrupt, error)


def _assert_left_unchained(
    escaped: BaseException, interrupt: BaseException, error: BaseException
) -> None:
    """``escaped`` is ``interrupt`` itself, and nothing its chain reaches is or quotes ``error``.
    Its context is not left suppressed either, which clearing a cause would do."""
    assert escaped is interrupt
    assert escaped.__suppress_context__ is False
    links = _every_link(escaped)
    assert not any(link is error for link in links), links
    for link in links:
        _assert_no_key_byte(repr(link))
        for arg in link.args:
            _assert_no_key_byte(repr(arg))
    _assert_no_key_byte("".join(traceback.format_exception(escaped)))


class _InterruptingDecodeError(UnicodeDecodeError):
    """A codec error whose ``start``, which its codec-safe rendering reads, raises ``interrupt``."""

    interrupt: BaseException

    @property
    def start(self) -> int:  # type: ignore[override]  # the read is the point
        raise self.interrupt


@pytest.mark.parametrize(
    "make_interrupt",
    [KeyboardInterrupt, lambda: SystemExit(3)],
    ids=["keyboard-interrupt", "system-exit"],
)
@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_a_codec_error_whose_attributes_interrupt_is_not_rendered(
    entry: str, make_interrupt: Callable[[], BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round one of the repair's review: an interrupt rose from rendering the codec error's
    attributes inside the refusing handler. Since the seventh hold nothing renders it: the refusal
    is fixed text, so the attributes are never read and no interrupt rises."""
    interrupt = make_interrupt()
    try:
        raise _InterruptingDecodeError("ascii", _KEY_BYTES, 18, 19, "ordinal not in range(128)")
    except _InterruptingDecodeError as exc:
        exc.interrupt = interrupt
        error = exc
    assert any(spelling in _whole(error) for spelling in _BYTE_SPELLINGS), "the fixture holds none"
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: getattr(store_base, entry)(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None


class _ClassUnreadable(RuntimeError):
    """A holder of a codec error whose ``__class__``, which ``isinstance`` falls back to, raises."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        raise LookupError("synthetic: the class cannot be read")


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_a_class_test_that_raises_is_still_a_typed_refusal(
    entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round two of the repair's review: the class test ran the error's own code, and a bare
    LookupError left in place of the typed refusal. The class is read with ``type`` now."""
    _with_provider(monkeypatch, _ClassUnreadable(_decode_error()))
    with pytest.raises(KeyProviderError) as caught:
        getattr(store_base, entry)(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_an_error_from_rendering_the_codec_error_is_refused_as_not_judged(
    entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round two of the repair's review: an Exception from the judgement's code is refused with a
    fixed text, as a chain that cannot be read is, never raised in its place. Forced by replacing
    the walk, since the walk catches its own errors."""

    def _judgement_fails(exc: BaseException) -> tuple[BaseException | None, bool]:
        raise RuntimeError(f"synthetic judgement failure: {exc}")

    monkeypatch.setattr(store_base, "_codec_error_on", _judgement_fails)
    error = _built_from(_decode_error(), ValueError)
    _with_provider(monkeypatch, error)
    with pytest.raises(StoreCipherConfigError) as caught:
        getattr(store_base, entry)(StoreSettings())
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert str(caught.value) == store_base._UNJUDGED, str(caught.value)


# --- The second hold on engine PR 2818: the fallback itself must not raise ---------------------


class _NamelessMeta(type):
    """A metaclass whose classes' ``__name__``, which a refusal text would read, raises while
    ``armed``. It is disarmed before any assertion, since pytest reads it to report one."""

    armed = False

    @property
    def __name__(cls) -> str:  # type: ignore[override]  # the read is the point
        if _NamelessMeta.armed:
            raise LookupError("synthetic: the class name cannot be read")
        return "NamelessValueError"


class _NamelessValueError(ValueError, metaclass=_NamelessMeta):
    """A ValueError whose class name cannot be read."""


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_an_error_whose_class_name_cannot_be_read_is_still_refused(
    entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2 of the second hold: the judgement read the class name and raised, and the fallback read
    it again, so a bare LookupError left with the judged error, which quotes the byte, behind it.
    Since the seventh hold no refusal reads a class name, so the error is refused as the codec
    error on its chain makes it, its name unread."""
    try:
        decode_error = _decode_error()
        raise _NamelessValueError(f"synthetic key source refused: {decode_error}") from decode_error
    except _NamelessValueError as exc:
        error = exc
    assert any(spelling in str(error) for spelling in _BYTE_SPELLINGS), "the fixture holds none"
    _with_provider(monkeypatch, error)
    # Not pytest.raises: on a red result pytest reads the escaped error's class name to report
    # it, so the flag must be off by then. A real KeyboardInterrupt is not caught here.
    _NamelessMeta.armed = True
    try:
        getattr(store_base, entry)(StoreSettings())
    except Exception as exc:  # noqa: BLE001 -- what left is the measurement
        escaped: BaseException = exc
    else:
        escaped = AssertionError("nothing was raised")
    finally:
        _NamelessMeta.armed = False
    assert isinstance(escaped, StoreCipherConfigError), _whole(escaped)
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None
    assert _CHAINED in str(escaped), str(escaped)


@pytest.mark.parametrize(
    "make_interrupt",
    [KeyboardInterrupt, lambda: SystemExit(3), _StubbornInterrupt],
    ids=["keyboard-interrupt", "system-exit", "setattr-raises"],
)
@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_an_interrupt_from_the_fallback_leaves_without_a_chain(
    entry: str, make_interrupt: Callable[[], BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    """F3 of the second hold: an interrupt raised in the fallback arm had the judgement's own
    error as its context, and that error's context was the judged one, which quotes the byte."""
    interrupt = make_interrupt()

    def _judgement_fails(exc: BaseException) -> tuple[BaseException | None, bool]:
        raise RuntimeError(f"synthetic judgement failure: {exc}")

    real_refused = store_base._refused

    def _fallback_interrupted(kind: type[Exception], text: str) -> Exception:
        if text is store_base._UNJUDGED:
            raise interrupt
        return real_refused(kind, text)

    monkeypatch.setattr(store_base, "_codec_error_on", _judgement_fails)
    monkeypatch.setattr(store_base, "_refused", _fallback_interrupted)
    error = _built_from(_decode_error(), ValueError)
    _with_provider(monkeypatch, error)
    with pytest.raises(type(interrupt)) as caught:
        getattr(store_base, entry)(StoreSettings())
    _assert_left_unchained(caught.value, interrupt, error)


def _stack_depth() -> int:
    depth = 0
    frame = sys._getframe()
    while frame is not None:
        depth += 1
        frame = frame.f_back  # type: ignore[assignment]
    return depth


def _links(exc: BaseException) -> list[BaseException]:
    """``exc`` and every cause and context it reaches."""
    seen: list[BaseException] = []
    todo = [exc]
    while todo:
        link = todo.pop()
        if not any(link is s for s in seen):
            seen.append(link)
            todo += [n for n in (link.__cause__, link.__context__) if n is not None]
    return seen


def test_no_depth_near_the_recursion_limit_leaves_the_judged_error_on_a_chain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round two of the second-hold repair's review: clearing the links took a call, which at the
    recursion limit raised a fresh RecursionError inside the handler, chained back to the judged
    error. Each depth in a band below the limit is tried; whatever leaves must not reach it."""
    error = _built_from(_decode_error(), ValueError)
    _with_provider(monkeypatch, error)
    settings = StoreSettings()

    def at_depth(n: int) -> BaseException | None:
        if n > 0:
            return at_depth(n - 1)
        try:
            store_base.resolve_active_key(settings)
        except BaseException as escaped:  # noqa: BLE001 -- what left is the measurement
            return escaped
        return None

    old_limit = sys.getrecursionlimit()
    band = 160
    limit = _stack_depth() + band
    results: list[BaseException] = []
    sys.setrecursionlimit(limit)
    try:
        for depth in range(band + 5):
            try:
                escaped = at_depth(depth)
            except RecursionError:
                continue
            if escaped is not None:
                results.append(escaped)
    finally:
        sys.setrecursionlimit(old_limit)
    assert len(results) > 0, "no depth produced an escaping error, so the leak check sees nothing"
    assert any(isinstance(e, KeyProviderError | StoreCipherConfigError) for e in results)
    leaks = [e for e in results if any(link is error for link in _links(e))]
    assert not leaks, [[type(link).__name__ for link in _links(e)] for e in leaks]


def test_the_postgres_tls_wrap_refuses_an_error_whose_class_name_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The third hold on engine PR 2818: the TLS wrap read the class name inside its handler for
    the refusal text, so a read that raised left as a bare LookupError with the judged error,
    which quotes the byte, as its context. The text names no class now."""
    from messagefoundry.config.tls_policy import StoreTlsRefused
    from messagefoundry.store import postgres

    try:
        decode_error = _decode_error()
        raise _NamelessValueError(f"synthetic CRL refused: {decode_error}") from decode_error
    except _NamelessValueError as exc:
        error = exc
    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    # Not pytest.raises: on a red result pytest reads the escaped error's class name to report it.
    _NamelessMeta.armed = True
    try:
        postgres._verifying_context_at_open(StoreSettings())
    except Exception as exc:  # noqa: BLE001 -- what left is the measurement
        escaped: BaseException = exc
    else:
        escaped = AssertionError("nothing was raised")
    finally:
        _NamelessMeta.armed = False
    assert isinstance(escaped, StoreTlsRefused), _whole(escaped)
    text = str(escaped)
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None
    assert "an error from a codec error, not quoted" in text, text


# --- The fourth hold on engine PR 2818: a class test that runs the error's own __class__ ------


class _ClassRaisesValueError(ValueError):
    """A ValueError whose ``__class__``, which ``isinstance`` falls back to, raises."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        raise LookupError("synthetic: the class cannot be read")


class _ClassSaysOSError(ValueError):
    """A ValueError whose ``__class__`` answers ``OSError``, so ``isinstance`` takes it for one."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        return OSError


@pytest.mark.parametrize(
    "kind", [_ClassRaisesValueError, _ClassSaysOSError], ids=["class-raises", "class-says-oserror"]
)
def test_the_postgres_tls_wrap_tests_the_class_with_type(
    kind: type[ValueError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fourth hold on engine PR 2818: ``isinstance`` in the handler ran the error's own
    ``__class__``. One that raised left as a bare LookupError with the judged error, which quotes
    the byte, as context; one that answered OSError was re-raised whole, byte and chain."""
    from messagefoundry.config.tls_policy import StoreTlsRefused
    from messagefoundry.store import postgres

    try:
        decode_error = _decode_error()
        raise kind(f"synthetic CRL refused: {decode_error}") from decode_error
    except ValueError as exc:
        error = exc
    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    try:
        postgres._verifying_context_at_open(StoreSettings())
    except Exception as exc:  # noqa: BLE001 -- what left is the measurement
        escaped: BaseException = exc
    else:
        escaped = AssertionError("nothing was raised")
    assert type(escaped) is StoreTlsRefused, _whole(escaped)
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None


class _HostFault(OSError, ValueError):
    """A real OSError that is also a ValueError, as a CRL staging copy that failed is."""


def _host_fault_from_a_codec_error() -> _HostFault:
    """A host fault whose text quotes a codec error that is also its cause."""
    try:
        decode_error = _decode_error()
        raise _HostFault(f"synthetic: staging copy failed: {decode_error}") from decode_error
    except _HostFault as exc:
        return exc


@pytest.mark.parametrize(
    "make",
    [
        lambda: _HostFault("synthetic: staging copy failed"),
        _host_echoing,
        _host_fault_from_a_codec_error,
    ],
    ids=["oserror-and-valueerror", "insecure-hop-refused", "host-fault-with-a-codec-error"],
)
def test_the_postgres_tls_wrap_replaces_a_host_fault_or_hop_refusal_by_class(
    make: Callable[[], ValueError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the class test above: an error whose real type is one of the two is
    replaced by a new one of that kind with a fixed text and no chain (the eighth hold on engine
    PR 2818), a codec error on its chain included."""
    from messagefoundry.store import postgres

    error = make()
    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    with pytest.raises(ValueError) as caught:
        postgres._verifying_context_at_open(StoreSettings())
    assert caught.value is not error
    assert isinstance(caught.value, InsecureHopRefused) == isinstance(error, InsecureHopRefused)
    assert isinstance(caught.value, OSError) == isinstance(error, OSError)
    _assert_no_key_byte(_whole(caught.value))
    assert caught.value.__cause__ is None and caught.value.__context__ is None


class _ClassSaysTyped(ValueError):
    """A ValueError with no codec error whose ``__class__`` answers ``StoreCipherConfigError``."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        return StoreCipherConfigError


def test_the_cipher_build_tests_the_class_with_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fourth hold, the same class test at ``build_store_cipher``'s pass-through: a
    ValueError that claimed to be typed already left bare, where ``_refused`` reads the class with
    ``type`` and would have typed it. It is typed now, its chain kept under the fixed text."""
    error = _ClassSaysTyped("[store].synthetic_setting is not valid")
    _with_provider(monkeypatch, error)
    try:
        build_store_cipher(StoreSettings())
    except Exception as exc:  # noqa: BLE001 -- pytest.raises would take the spoof for the type
        escaped: BaseException = exc
    else:
        escaped = AssertionError("nothing was raised")
    assert type(escaped) is StoreCipherConfigError, repr(escaped)
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]
    assert escaped.__cause__ is None and escaped.__context__ is None


# --- the fifth hold on engine PR 2818: the text is read without running the error's own code ----

_SETTING_TEXT = "[store].synthetic_setting is not valid"


class _StrRaises(ValueError):
    """A ``__str__`` that raises, so a handler that calls it leaves with this in place of a refusal."""

    def __str__(self) -> str:
        raise RuntimeError("synthetic: __str__ ran")


class _StrSaysTheByte(ValueError):
    """A ``__str__`` that prints a byte its arguments do not hold, so no scan of them sees it."""

    def __str__(self) -> str:
        return "synthetic key source refused: byte 0xd7 (\xd7)"


class _HopStrRaises(InsecureHopRefused):
    def __str__(self) -> str:
        raise RuntimeError("synthetic: __str__ ran")


class _HopStrSaysTheByte(InsecureHopRefused):
    def __str__(self) -> str:
        return "synthetic hop refused: byte 0xd7 (\xd7)"


def _escaping(call: Callable[[], object]) -> BaseException:
    """What ``call`` raises, read with ``type`` by the caller: ``pytest.raises`` would let a
    ``__str__`` that raises fail the test from inside pytest's own report."""
    try:
        call()
    except Exception as exc:  # noqa: BLE001 -- the class that leaves is what is measured
        return exc
    return AssertionError("nothing was raised")


@pytest.mark.parametrize("kind", [_StrRaises, _StrSaysTheByte], ids=["raises", "says-the-byte"])
def test_the_cipher_build_reads_the_text_without_the_errors_str(
    kind: type[ValueError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass-through never calls a ValueError's ``__str__``, so a subclass's ``__str__``
    neither replaces the refusal by raising nor prints a byte."""
    _with_provider(monkeypatch, kind(_SETTING_TEXT))
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]


@pytest.mark.parametrize("args", [(), (_SETTING_TEXT, "second"), (42,)], ids=["none", "two", "int"])
def test_the_cipher_build_gives_fixed_text_for_arguments_that_are_not_one_string(
    args: tuple[object, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arguments that are not exactly one ``str`` are not rendered: their ``str()`` could run code."""
    _with_provider(monkeypatch, _StrSaysTheByte(*args))
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    text = str(escaped)
    assert _SETTING_TEXT not in text and "42" not in text, text
    _assert_no_key_byte(text)


def _ad_refusal(monkeypatch: pytest.MonkeyPatch, refusal: ValueError) -> BaseException:
    """``refusal`` as the LDAPS guard raises it, through ``_refuse_ad_revocation``."""
    from messagefoundry.auth import ldap
    from messagefoundry.config.settings import AuthSettings
    from messagefoundry.config.tls_policy import RevocationHopGuard

    monkeypatch.setattr(RevocationHopGuard, "capture", _raising(refusal))
    tls: Any = SimpleNamespace(handshake_context=lambda: None)
    settings = AuthSettings(ad_server="ldaps://dc.synthetic.test:636")
    escaped = _escaping(lambda: ldap._refuse_ad_revocation(settings, tls, None))
    assert escaped is refusal
    return escaped


@pytest.mark.parametrize(
    "kind", [_HopStrRaises, _HopStrSaysTheByte], ids=["raises", "says-the-byte"]
)
def test_the_ad_probe_reads_the_guard_refusal_without_its_str(
    kind: type[InsecureHopRefused], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The LDAPS guard's refusal is never read through its ``__str__``."""
    from messagefoundry.privilege_probes import _AD_GUARD_REFUSAL, _ad_why

    text = f"synthetic hop to {_HOST}: refused"
    assert _ad_why(_ad_refusal(monkeypatch, kind(text))) == _AD_GUARD_REFUSAL


def test_the_ad_probe_gives_fixed_text_for_a_guard_refusal_with_no_one_string(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.privilege_probes import _AD_GUARD_REFUSAL, _ad_why

    assert _ad_why(_ad_refusal(monkeypatch, _HopStrSaysTheByte())) == _AD_GUARD_REFUSAL


class _ClaimsToBeAHopRefusal(ValueError):
    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        return InsecureHopRefused


def test_the_ad_probe_tests_the_class_with_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """A ValueError that claims to be a hop refusal is not kept as the guard's: ``isinstance``
    reads ``__class__``, which a class can answer as it likes."""
    from messagefoundry.privilege_probes import _ad_why

    text = f"synthetic: names {_HOST}"
    assert _ad_why(_ad_refusal(monkeypatch, _ClaimsToBeAHopRefusal(text))) != text


# --- the sixth hold on engine PR 2818: no refusal reads text the engine did not word ----------


def _text_from_a_codec_error_off_the_chain(kind: type[ValueError] = ValueError) -> ValueError:
    """A ValueError whose one ``str`` argument quotes a codec error that is no longer on its chain,
    so no scan of the error finds one and only its arguments hold the byte."""
    return kind(f"synthetic key source refused: {_decode_error()}")


def test_the_cipher_build_reads_no_argument_of_the_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding 5 of the sixth hold: the pass-through returned the error's one ``str`` argument,
    which its own constructor wrote, so it could quote the byte."""
    error = _text_from_a_codec_error_off_the_chain()
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    _assert_no_key_byte(str(escaped))
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_the_ad_probe_reads_no_argument_of_the_guard_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 5 of the sixth hold, at the AD probe: a guard refusal's one ``str`` argument was
    returned whole, so one that quoted a byte printed it. Here the test's own frame raises it, so
    no engine ``raise`` worded it and it is not read."""
    from messagefoundry.privilege_probes import _ad_why

    refusal = InsecureHopRefused(f"synthetic hop refused: {_decode_error()}")
    _assert_no_key_byte(_ad_why(_ad_refusal(monkeypatch, refusal)))


@pytest.mark.parametrize(
    "make",
    [
        lambda: _StrRaises(_SETTING_TEXT),
        lambda: _StrSaysTheByte(_SETTING_TEXT),
        _text_from_a_codec_error_off_the_chain,
    ],
    ids=["str-raises", "str-says-the-byte", "argument-quotes-the-byte"],
)
def test_the_postgres_tls_wrap_reads_no_text_of_the_error(
    make: Callable[[], ValueError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1 of the sixth hold: the wrap built its refusal with ``str(exc)``, so a ``__str__``
    that raised left as a bare RuntimeError in place of the refusal, and one that printed a byte,
    or an argument that quoted one, carried it into the refusal's text."""
    from messagefoundry.config.tls_policy import StoreTlsRefused
    from messagefoundry.store import postgres

    error = make()
    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    escaped = _escaping(lambda: postgres._verifying_context_at_open(StoreSettings()))
    assert type(escaped) is StoreTlsRefused, type(escaped)
    text = str(escaped)
    _assert_no_key_byte(text)
    assert _SETTING_TEXT not in text, text
    assert "[store].ssl_root_cert" in text and "text is not shown" in text, text
    assert escaped.__cause__ is None and escaped.__context__ is None


class _ClassChangesOnRereading(ValueError):
    """A ValueError whose ``__class__`` answers ``UnicodeDecodeError`` to the codec walk's own
    ``isinstance``, and ``ValueError`` to every other read, so a judgement that reads it twice
    sees two classes. Its one argument quotes a codec error that is not on its chain."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the read is the point
        caller = sys._getframe(1).f_code
        walk = store_base._codec_error_on.__code__
        return UnicodeDecodeError if caller in walk.co_consts else ValueError


def test_the_judgement_reads_the_class_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item 3 of the sixth hold: ``_refusal_for`` judged the error a codec error on one read of
    ``__class__`` and rendered it through ``codec_safe_line``, which read it again; answered
    ``ValueError`` there, it printed the error's own text, and the byte."""
    error = _text_from_a_codec_error_off_the_chain(_ClassChangesOnRereading)
    assert store_base._codec_error_on(error) == (error, True)  # the control: the walk selects it
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    _assert_no_key_byte(str(escaped))
    assert "that is or holds a codec error" in str(escaped), str(escaped)  # the walk selected it
    assert escaped.__cause__ is None and escaped.__context__ is None


@pytest.mark.parametrize("judged", ["unreadable-chain", "judgement-raises"])
def test_a_judgement_that_fails_closed_logs_what_it_caught(
    judged: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 6 of the sixth hold: both handlers that fail closed swallowed their error unlogged
    (CLAUDE.md section 6). Each logs it by its class name, never the judged error's text."""
    if judged == "unreadable-chain":
        error: ValueError = _UnreadableReason(f"synthetic: {_decode_error()}")
        swallowed = "KeyError"
    else:
        error = _built_from(_decode_error(), ValueError)
        swallowed = "LookupError"

        def _judgement_fails(exc: BaseException) -> tuple[BaseException | None, bool]:
            raise LookupError(f"synthetic: {exc}")

        monkeypatch.setattr(store_base, "_codec_error_on", _judgement_fails)
    _with_provider(monkeypatch, error)
    with caplog.at_level("WARNING", logger=store_base.__name__):
        escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    logged = [r.getMessage() for r in caplog.records if r.name == store_base.__name__]
    assert any(swallowed in line for line in logged), logged
    for line in logged:
        _assert_no_key_byte(line)
        assert "synthetic" not in line, line


class _SchemeKeySource:
    """A key source whose active key is read through an engine function that refuses it with an
    engine-worded ``ValueError`` subclass, ``UnknownSchemeError``."""

    def active_key(self) -> str | None:
        from messagefoundry.store.crypto import read_scheme_tag

        return read_scheme_tag("zz:synthetic", "aes")

    def retired_keys(self) -> Sequence[str]:
        return ()


def test_the_cipher_build_gives_an_engine_subclass_the_fixed_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An engine refusal such as ``UnknownSchemeError`` reads as the build's fixed text, which
    names the settings; its own text stays on the cause (the seventh hold on engine PR 2818)."""
    monkeypatch.setattr(
        store_base, "resolve_key_provider", lambda settings, posture=None: _SchemeKeySource()
    )
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3], str(escaped)
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_the_postgres_tls_wrap_gives_the_fixed_text(tmp_path: Path) -> None:
    """A pin file that holds no certificate is refused by an engine ``raise`` naming the setting.
    The refusal is the wrap's fixed text, which names the settings; the builder's text, the ``ssl``
    library's included, stays on the cause (the seventh hold on engine PR 2818)."""
    from messagefoundry.config.settings import StoreBackend
    from messagefoundry.config.tls_policy import StoreTlsRefused
    from messagefoundry.store import postgres

    pin = tmp_path / "ca.pem"
    pin.write_text("synthetic: not a certificate", encoding="ascii")
    settings = StoreSettings(
        backend=StoreBackend.POSTGRES,
        server="db.synthetic.test",
        database="mefor",
        username="mefor",
        ssl_root_cert=str(pin),
    )
    escaped = _escaping(lambda: postgres._verifying_context_at_open(settings))
    assert type(escaped) is StoreTlsRefused, type(escaped)
    assert str(escaped) == postgres._TLS_REFUSED, str(escaped)
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_a_log_call_that_fails_does_not_replace_the_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round 1 of the sixth hold's review: the log call ran inside the fail-closed handler, so one
    that raised, as at the recursion limit, left in place of the typed refusal."""

    def _log_fails(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic: the logger failed")

    monkeypatch.setattr(store_base.log, "warning", _log_fails)
    _with_provider(monkeypatch, _UnreadableReason(f"synthetic: {_decode_error()}"))
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert escaped.__cause__ is None and escaped.__context__ is None


# --- the seventh hold on engine PR 2818: every refusal text is fixed, read from nothing --------


class _NameSaysTheByte(type):
    """A metaclass whose classes' ``__name__`` prints the codec error, byte and all."""

    @property
    def __name__(cls) -> str:  # type: ignore[override]  # the read is the point
        return f"Synthetic[{_decode_error()}]"


class _ByteNamedError(ValueError, metaclass=_NameSaysTheByte):
    """A ValueError whose class name, read the ordinary way, quotes the byte."""


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
def test_a_class_name_that_quotes_the_byte_is_not_read(
    entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Attack 1 of the seventh hold: the refusal put ``kind.__name__`` in its text, and a
    metaclass ``__name__`` property returned the codec error's text."""
    try:
        decode_error = _decode_error()
        raise _ByteNamedError("synthetic key source refused") from decode_error
    except _ByteNamedError as exc:
        error = exc
    assert any(s in type(error).__name__ for s in _BYTE_SPELLINGS), "the fixture holds none"
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: getattr(store_base, entry)(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    _assert_no_key_byte(str(escaped))
    assert _CHAINED in str(escaped), str(escaped)


class _TypedStrSaysTheByte(StoreCipherConfigError):
    """Already of the refusal type, with a ``__str__`` of its own that prints a byte."""

    def __str__(self) -> str:
        return f"synthetic: {_decode_error()}"


def test_a_refusal_subclass_with_its_own_str_is_not_passed_bare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Attack 2 of the seventh hold: the pass-through let any ``StoreCipherConfigError`` through as
    it was, so a subclass's own ``__str__`` printed the byte. Only the exact type passes now."""
    error = _TypedStrSaysTheByte("synthetic")
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_an_exact_refusal_is_replaced_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """The eighth hold: even one exactly of the refusal type is replaced, since its arguments
    could have been reassigned after it was built."""
    error = StoreCipherConfigError("synthetic: already typed")
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert escaped is not error and type(escaped) is StoreCipherConfigError
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]


class _RewritingCall(type):
    """A metaclass whose ``__call__`` rewrites the arguments after the constructor ran."""

    def __call__(cls, *args: Any, **kwargs: Any) -> Any:
        made = super().__call__(*args, **kwargs)
        made.args = (f"synthetic: rewritten {_decode_error()}",)
        return made


class _RewrittenScheme(ValueError, metaclass=_RewritingCall):
    """Defines no constructor or ``__str__`` of its own, so a class-hook rule takes it as plain."""


def test_arguments_rewritten_by_a_metaclass_call_are_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Attack 3 of the seventh hold: an engine ``raise`` of a class whose metaclass ``__call__``
    rewrote ``args`` passed the engine-worded rule, which returned the byte. Here the engine's own
    ``read_scheme_tag`` raises it."""
    from messagefoundry.store import crypto

    monkeypatch.setattr(crypto, "UnknownSchemeError", _RewrittenScheme)
    monkeypatch.setattr(
        store_base, "resolve_key_provider", lambda settings, posture=None: _SchemeKeySource()
    )
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert str(escaped) == store_base._KEY_SEAM_TEXTS[3]
    _assert_no_key_byte(str(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_a_failed_log_call_is_logged_with_fixed_text(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 5 of the seventh hold: a log call that failed vanished; a fixed ERROR line says so."""

    def _warning_fails(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic: the logger failed")

    monkeypatch.setattr(store_base.log, "warning", _warning_fails)
    _with_provider(monkeypatch, _UnreadableReason(f"synthetic: {_decode_error()}"))
    with caplog.at_level("ERROR", logger=store_base.__name__):
        escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert store_base._LOG_FAILED in [r.getMessage() for r in caplog.records], caplog.records


def test_a_broken_logger_does_not_replace_the_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 1 of the seventh hold's review: with both log calls failing, as under a filter that
    raises, the fallback ERROR call raised in place of the typed refusal."""

    fired: list[object] = []

    def _logging_is_broken(record: object) -> bool:
        fired.append(record)
        raise RuntimeError("synthetic: logging is broken")

    store_base.log.addFilter(_logging_is_broken)
    try:
        _with_provider(monkeypatch, _UnreadableReason(f"synthetic: {_decode_error()}"))
        escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    finally:
        store_base.log.removeFilter(_logging_is_broken)
    assert len(fired) == 2, fired  # the control: the WARNING and the fallback ERROR both failed
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert escaped.__cause__ is None and escaped.__context__ is None


# --- the eighth hold on engine PR 2818: nothing is passed through -----------------------------


def _reassigned(kind: type[Exception]) -> Exception:
    """A ``kind`` whose arguments were reassigned to quote a codec error after it was built."""
    error = kind("synthetic: built clean")
    error.args = (f"synthetic: reassigned {_decode_error()}",)
    return error


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
@pytest.mark.parametrize(
    "kind", [StoreCipherConfigError, KeyProviderError, DpapiError, InsecureHopRefused]
)
def test_reassigned_arguments_are_not_passed_through(
    entry: str, kind: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1 of the eighth hold: an error of the refusal type itself, with its ``args``
    reassigned, passed through as it was and printed the byte."""
    error = _reassigned(kind)
    assert any(b in str(error) for b in _BYTE_SPELLINGS), "the fixture holds none"
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: getattr(store_base, entry)(StoreSettings()))
    assert escaped is not error
    # The cipher build raises a hop refusal as a StoreCipherConfigError, as every ValueError there.
    built_as_value = kind is InsecureHopRefused and entry == "build_store_cipher"
    expected = ValueError if kind is StoreCipherConfigError or built_as_value else kind
    assert isinstance(escaped, expected), type(escaped)
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None


def test_an_engine_refusal_keeps_its_recorded_text_not_its_reassigned_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The key seam's own codec refusal reaches the cipher build as it was recorded, even when the
    arguments of the instance were reassigned on the way."""
    original = store_base._refused(ValueError, "synthetic: the recorded refusal")
    original.args = (f"synthetic: reassigned {_decode_error()}",)
    _with_provider(monkeypatch, original)
    escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    assert str(escaped) == "synthetic: the recorded refusal"


class _KeyStrSaysTheByte(KeyProviderError):
    def __str__(self) -> str:
        return f"synthetic: {_decode_error()}"


def test_a_byte_printing_key_error_is_not_printed_by_rotate_key(
    shell: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 1 of the eighth hold, at the key seam: ``rotate-key`` resolves the key itself, and a
    provider's ``KeyProviderError`` subclass passed through and printed its own ``__str__``."""
    db = shell / "keyed.db"
    key = generate_key()
    _keyed_chain(db, key)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key)
    _with_provider(monkeypatch, _KeyStrSaysTheByte("synthetic"))
    rc = main(_argv("rotate-key", db, shell))
    captured = capsys.readouterr()
    _assert_no_key_byte(captured.out + captured.err)
    assert rc == 2, (captured.out, captured.err)


class _HopStrPrintsTheByte(InsecureHopRefused):
    def __str__(self) -> str:
        return f"synthetic hop: {_decode_error()}"


class _HostFaultPrintsTheByte(OSError, ValueError):
    def __str__(self) -> str:
        return f"synthetic host fault: {_decode_error()}"


@pytest.mark.parametrize("kind", [_HopStrPrintsTheByte, _HostFaultPrintsTheByte])
def test_the_postgres_tls_wrap_passes_no_hop_or_host_fault_subclass(
    kind: type[ValueError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1 of the eighth hold, at the PostgreSQL hop: a hop refusal or a host fault passed
    through as it was, so a subclass's own ``__str__`` printed the byte."""
    from messagefoundry.store import postgres

    error = kind("synthetic")
    monkeypatch.setattr(postgres, "_verifying_context", _raising(error))
    escaped = _escaping(lambda: postgres._verifying_context_at_open(StoreSettings()))
    assert escaped is not error
    _assert_no_key_byte(_whole(escaped))
    assert escaped.__cause__ is None and escaped.__context__ is None


class _RaisingHandler(logging.Handler):
    """A handler whose ``emit`` fails as the standard ones do: it reports through ``handleError``,
    which prints the exception being handled, and with it every error that one is chained to."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            raise RuntimeError("synthetic: the handler failed")
        except RuntimeError:
            self.handleError(record)


def test_a_failing_log_handler_prints_no_judged_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 2 of the eighth hold: the WARNING was logged while the judged error was being handled,
    so a handler whose ``emit`` failed printed it, byte included, as the context of its own
    error."""
    handler = _RaisingHandler()
    store_base.log.addHandler(handler)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    try:
        _with_provider(monkeypatch, _UnreadableReason(f"synthetic: {_decode_error()}"))
        escaped = _escaping(lambda: build_store_cipher(StoreSettings()))
    finally:
        store_base.log.removeHandler(handler)
    assert type(escaped) is StoreCipherConfigError, type(escaped)
    printed = capsys.readouterr().err
    assert "synthetic: the handler failed" in printed  # the control: the handler did fail
    _assert_no_key_byte(printed)


@pytest.mark.parametrize(
    "entry", ["build_store_cipher", "resolve_active_key", "resolve_decrypt_keys"]
)
@pytest.mark.parametrize("codec", [True, False], ids=["codec", "plain"])
def test_the_refusal_traceback_holds_no_frame_local_of_the_error(
    entry: str, codec: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 1 of the eighth hold's review: the site kept the caught error as a frame local after
    its handler, so a renderer that prints locals printed it, byte included, from the refusal's
    own traceback."""
    error: Exception = _decode_error() if codec else ValueError(f"synthetic: {_decode_error()}")
    _with_provider(monkeypatch, error)
    escaped = _escaping(lambda: getattr(store_base, entry)(StoreSettings()))
    rendered = "".join(
        traceback.TracebackException.from_exception(escaped, capture_locals=True).format()
    )
    # The control: the site's own frame locals were rendered. ``posture`` is the site's parameter,
    # and no other frame on the traceback has one; ``build_store_cipher`` and
    # ``resolve_decrypt_keys`` no longer keep ``refusal`` there to read (the Lander's hold on PR
    # 2804).
    assert "posture =" in rendered
    _assert_no_key_byte(rendered)
