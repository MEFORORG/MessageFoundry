# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``vault`` KeyProvider — HashiCorp Vault **Transit** envelope-decrypt of the store DEK (ADR 0019 §3).

The seam designed in [ADR 0019](../../docs/adr/0019-pluggable-keyprovider-hsm-kms-vault.md): a per-
provider follow-on that the base ``keyprovider.py`` dispatch picks up **by name** (``_load_external_
provider`` imports ``messagefoundry.store.keyprovider_<name>`` and calls its ``build_provider``), with
**no edit to keyprovider.py**. This module supplies the ``vault`` provider.

**Two-tier model (ADR 0019 §3):** a root **Key-Encryption-Key (KEK)** is held *non-extractable* inside
Vault's Transit engine; only the **wrapped DEK** (KEK-encrypted ciphertext, ``vault:v1:…``) sits at rest.
At startup we ask Transit to ``decrypt`` the wrapped DEK — the unwrap runs **inside** Vault against the
non-extractable KEK — and Vault returns the plaintext as **base64**. Because the canonical sealed form is
the **raw 32 DEK bytes** (ADR 0019 §3 "avoid double-base64"), ``response['data']['plaintext']`` is
already ``base64(raw32)`` — exactly the ``active_key()`` contract ``make_cipher`` consumes, with **no
re-encoding here**.

**Fail-closed (ADR 0019 §4):** a missing ``hvac`` extra, missing config, or any Transit/transport failure
raises :class:`~messagefoundry.store.keyprovider.KeyProviderError` — ``open_store`` propagates it so
``serve`` refuses to start rather than degrading to the identity (plaintext) cipher. **Key material is
NEVER logged or placed in an exception message** (neither the wrapped nor the plaintext DEK), consistent
with the opaque-``CipherError`` no-oracle contract and PHI.md never-log-key rules.

``hvac`` (the official HashiCorp client, Apache-2.0) is **lazy-imported** inside :func:`_import_hvac`, so
the base install pulls zero Vault SDK; it lives behind the optional ``[vault]`` extra. It ships **no type
stubs**, so the client is contained as a typed ``Any`` local here — never a repo-wide ignore.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from messagefoundry.config.secretprovider import log_import_failure
from messagefoundry.config.tls_policy import (
    VAULT_CLIENT_BUILD_ERRORS,
    InsecureHopRefused,
    assert_hvac_tls_suites,
    vault_client_build_name,
    vault_client_build_text,
    vault_client_verify_kwargs,
    vault_hop_refusal_text,
)
from messagefoundry.engine_secrets import SecretsDirectoryError, secret_setting
from messagefoundry.store.keyprovider import KeyProviderError, _split_retired

if TYPE_CHECKING:
    from messagefoundry.config.settings import StoreSettings
    from messagefoundry.config.tls_policy import HopPosture

_log = logging.getLogger(__name__)

#: The optional extra that carries ``hvac`` — named in every fail-closed message so the operator knows
#: exactly what to install.
_EXTRA = "vault"

#: Operator-recognisable label for this hop, carried into the TLS suite assertion's error. Distinct
#: from the KV secret provider's label so a refusal names which Vault client refused.
_VAULT_TRANSIT_CONNECTOR = "Vault transit key provider"

# Vault connection + envelope config comes from the environment (never the config file): the Vault
# address/token are secrets/host-specific and the wrapped DEK + Transit KEK name are per-deployment
# provisioning outputs. The token may come from the secrets directory instead (ADR 0214).
#
# BACKLOG #2851: the address and the token are REQUIRED, and both are always handed to hvac. Given
# None, hvac reads VAULT_ADDR, VAULT_TOKEN and then ~/.vault-token. In an operator's shell those
# are the operator's own Vault and token, usually with wider rights than the engine needs, and a
# stray VAULT_ADDR on a service account would receive the engine's token. So an unset or empty
# variable refuses, with the fixed text below, rather than fall back.
_ENV_ADDR = "MEFOR_STORE_VAULT_ADDR"
_ENV_TOKEN = "MEFOR_STORE_VAULT_TOKEN"  # nosec B105 — this is the env-var NAME, not a token value
#: The Transit key name (the KEK) the wrapped DEK was sealed under.
_ENV_TRANSIT_KEY = "MEFOR_STORE_VAULT_TRANSIT_KEY"
#: The wrapped DEK ciphertext (``vault:v1:…``). Not itself a secret (it is KEK-encrypted), but supplied
#: via env alongside the token so a deployment keeps all Vault wiring in one place.
_ENV_WRAPPED_DEK = "MEFOR_STORE_VAULT_WRAPPED_DEK"
#: PEM path to the CA that issued the Vault server's certificate (#1180, ASVS 12.3.4). A PATH, not a
#: secret — the same status as ``[tls].internal_ca_file`` and ``tls_cert_file``. Env-fed, beside the
#: address and token it belongs with; ``[tls].internal_ca_file`` cannot reach this hop yet, and
#: :func:`~messagefoundry.config.tls_policy.vault_client_verify_kwargs` records what that would take.
#: Unset = hvac and ``requests`` choose the CA from the process environment: at least hvac's
#: ``VAULT_CACERT`` or ``VAULT_CAPATH``, then ``requests``' ``REQUESTS_CA_BUNDLE`` or
#: ``CURL_CA_BUNDLE``, and only when none is set ``requests``' PUBLIC certifi bundle.
_ENV_CA_FILE = "MEFOR_STORE_VAULT_CA_FILE"

#: The refusals for an unset address or token: fixed text naming the variable, never a value. One
#: text each, for the providers and ``check-privileges`` alike (BACKLOG #2851).
_ADDR_UNSET = (
    f"{_ENV_ADDR} is not set or is empty, so the store Vault is not known. The engine sends its "
    f"token only to the address named there, never to VAULT_ADDR. Set it in the service's "
    f"environment, and run check-privileges with that environment"
)
_TOKEN_UNSET = (
    f"{_ENV_TOKEN} is not set or is empty, in the secrets directory or the environment, so the "
    f"store token is not known. The engine reads only the token named there, never VAULT_TOKEN "
    f"or ~/.vault-token. Supply it to the service in one of those two places, and run "
    f"check-privileges with the service's environment"
)
#: The Windows twin. On Windows the token goes in the secrets directory only, never in the
#: service's environment (owner ruling 2026-10-01; ``serviceenv`` refuses it in the service's own
#: environment lists), so the refusal never points a Windows operator there.
_TOKEN_UNSET_WINDOWS = (
    f"{_ENV_TOKEN} is not set or is empty, so the store token is not known. On Windows, supply "
    f"it only as the file named {_ENV_TOKEN} in the secrets directory MEFOR_SECRETS_DIRECTORY "
    f"names, never in the service's environment. The engine never reads VAULT_TOKEN or "
    f"~/.vault-token in its place. Run check-privileges with MEFOR_SECRETS_DIRECTORY set as the "
    f"service has it"
)


def _token_unset(platform: str | None = None) -> str:
    """The unset-token refusal for ``platform``, this process's when ``None``. Fixed text."""
    return _TOKEN_UNSET_WINDOWS if (platform or sys.platform) == "win32" else _TOKEN_UNSET


def _import_hvac() -> Any:
    """Lazily import ``hvac`` (the optional ``[vault]`` extra), failing closed with a
    :class:`KeyProviderError` that names the extra, as ``secretprovider_vault._import_hvac`` does
    (vault BACKLOG #6709), except that here a ``MemoryError`` or ``RecursionError`` propagates,
    where that twin refuses it. Any other ``Exception`` is caught,
    not only ``ImportError``: importing runs hvac's and its dependencies' top-level code, which can
    raise an ``OSError`` or another class. Only a ``ModuleNotFoundError`` for ``hvac`` itself reads
    as a missing extra; anything else is a broken install, refused by class with "reinstall" and
    logged at WARNING by class. The refusal is raised outside the handler with no chain: an import
    error's text can carry a filesystem path. The key provider and the Transit cipher both build
    their client through here, so the text names the store's Vault client, not one setting."""
    try:
        # hvac ships no type stubs; the targeted ignore contains that here (never a repo-wide ignore).
        import hvac  # type: ignore[import-untyped]  # noqa: PLC0415  (lazy — base install pulls no SDK)
    except (MemoryError, RecursionError):
        raise  # the process's own limits, not a broken install (vault BACKLOG #6709 item 11)
    except Exception as exc:  # noqa: BLE001 -- an import runs top-level code that may raise any class; refused below, logged by class
        if isinstance(exc, ModuleNotFoundError) and exc.name == "hvac":
            failed = None
        else:
            failed = type(exc).__name__
            log_import_failure(_HVAC_CLIENT, exc, logger=_log)
    else:
        return hvac
    # Recorded (:func:`_recorded_refusal`), so a seam that replaces a provider error with fixed
    # text keeps these. Each is built from constants and a class name alone.
    if failed is None:
        raise _recorded_refusal(
            f"{_HVAC_CLIENT} requires the optional {_EXTRA!r} extra (hvac not importable): "
            f"install 'messagefoundry[{_EXTRA}]'."
        )
    raise _recorded_refusal(
        f"{_HVAC_CLIENT}: hvac is installed but did not import "
        f"({failed if failed.isidentifier() else 'an error'}): "
        f"reinstall 'messagefoundry[{_EXTRA}]'."
    )


#: Who :func:`_import_hvac`'s refusals and WARNING name: the store's Vault client, which
#: ``[store].key_provider = "vault"`` and ``[store].cipher_provider = "vault_transit"`` both build.
_HVAC_CLIENT = "the store's Vault client ([store].key_provider or [store].cipher_provider)"


def _vault_ca_kwargs(addr: str | None) -> dict[str, str]:
    """This Vault hop's ``verify=`` keyword arguments — ``{}`` when no anchor is configured.

    #1180 (ASVS 12.3.4): the client that hands out the store's data-encryption key took no CA argument
    at all, so an operator running Vault behind their own PKI could not say so. The env-supplied CA is
    this hop's own anchor and so wins verbatim — trust ONLY it, no public bundle — exactly as a
    connection's ``tls_ca_file`` does; see
    :func:`~messagefoundry.config.tls_policy.vault_client_verify_kwargs` for the shared resolution and
    for what still has to be threaded before ``[tls].internal_ca_file`` can reach this hop.

    Fails closed here rather than there, because the error type and cell name are this module's:
    ``requests`` would otherwise raise deep inside the first Transit call, surfacing as an opaque
    store-open failure that names no cause."""
    ca = os.environ.get(_ENV_CA_FILE) or None
    if ca is not None and not os.path.isfile(ca):
        raise KeyProviderError(
            f"[store].key_provider={_EXTRA!r}: {_ENV_CA_FILE} names {ca!r}, which is not a readable "
            f"file — point it at the PEM of the CA that issued the Vault server certificate."
        )
    return vault_client_verify_kwargs(
        ca_file=ca, addr=addr, cell=f"[store].key_provider={_EXTRA!r}"
    )


def _build_client(
    addr: str,
    token: str,
    *,
    revocation_attested: bool,
    posture: HopPosture | None = None,
    revocation_reason: str | None = None,
    timeout: float | tuple[float, float] | None = None,
    ca_kwargs: Mapping[str, str] | None = None,
) -> Any:
    """Construct an ``hvac.Client``. Factored out so tests can substitute a fake Transit backend without
    a live Vault. ``addr`` and ``token`` are REQUIRED and always passed to hvac (BACKLOG #2851):
    take them from :func:`store_vault_address` and :func:`store_vault_token`. An empty one is
    refused here too, with the same text, because hvac reads ``VAULT_ADDR`` for an empty address.

    ``revocation_attested`` is ``[store].vault_revocation_attested`` (vault BACKLOG #2983). It is
    REQUIRED, so no caller builds a store Vault client without saying whether the hop is attested.
    Pass the setting, or ``False`` where no settings are in scope, which fails closed.

    ``posture`` is the instance posture the caller was handed, or ``None``. ``None`` counts as
    enforcing, so leaving it out is the strict answer. ``revocation_reason`` is the attestation's
    reason, for the one line an attested crossing logs. ``timeout`` is the requests timeout every
    request takes; ``None`` leaves hvac's own default (BACKLOG #5983). ``ca_kwargs`` is what
    :func:`_vault_ca_kwargs` returned for ``addr`` when the caller read it once to build several
    clients alike (BACKLOG #5963); ``None`` reads it here."""
    # The backstop for a caller that did not read through those two functions.
    if not addr:
        raise KeyProviderError(_ADDR_UNSET)
    if not token:
        raise KeyProviderError(_token_unset())
    hvac = _import_hvac()
    # ASVS 4.2.5: ``token`` ships as an ``X-Vault-Token`` request header on EVERY Transit
    # encrypt/decrypt/HMAC call, and ``addr`` becomes the request URL -- both from MEFOR_* env, and
    # neither was ever measured (the outbound length gate lived only in transports/). An env value
    # that resolved to an unexpected blob is exactly the misconfiguration the bound exists to surface
    # early, and here it would otherwise surface as an opaque Vault-side failure on the first
    # store read. Imported lazily so store/ does not take a transports/ import at module scope.
    from messagefoundry.transports.rest import enforce_outbound_length_limits

    enforce_outbound_length_limits(addr, {"X-Vault-Token": token})
    # Both are passed and neither is empty, so hvac.Client() reads none of VAULT_ADDR, VAULT_TOKEN
    # and ~/.vault-token (BACKLOG #2851), and the #2317 cleartext refusal below judges the address
    # named in MEFOR_STORE_VAULT_ADDR, which is the one the client dials.
    #
    # allow_redirects=False (BACKLOG #1042, ASVS 15.3.2/1.3.6): every other shipped HTTP egress
    # refuses redirects (transports/rest.py's shared no-redirect opener, auth/oidc_http.py's local twin),
    # and this client was the exception -- hvac's default is True. `token` rides as an
    # `X-Vault-Token` header on EVERY Transit call, so a 3xx from an on-path attacker (absent TLS
    # integrity) or a spoofed Vault would otherwise relocate the request, and requests re-sends the
    # header on a same-host redirect. Measured against hvac 2.4.0: the kwarg lands on the adapter,
    # which passes it to requests.Session.request. Shared with crypto_transit.py, so the Transit
    # cipher inherits the policy from this one construction point.
    #
    # ONE dict feeds both the assertion and the construction, deliberately. The LDAPS site had to
    # grow a second test to prove its asserted arguments were the ones its bind used, because the two
    # lived in different methods; here they cannot drift, because they are the same object.
    #
    # #1180 (ASVS 12.3.4) rides in the SAME dict: narrow the trust anchor when the operator named
    # one, omitting the keyword when they did not so the stock construction is unchanged. Putting it
    # here rather than at the call means the operator's CA is inside what the assertion below sees.
    #
    # A caller's ``ca_kwargs`` may carry ``verify`` alone, which is all _vault_ca_kwargs returns. Any
    # other key is refused, and the mapping is spread BEFORE the fixed keys, so it can never replace
    # the address, the token or the no-redirect policy (BACKLOG #5963).
    if ca_kwargs is None:
        ca_kwargs = _vault_ca_kwargs(addr)
    elif not set(ca_kwargs) <= {"verify"}:
        raise ValueError(
            "a Vault client's ca_kwargs may carry only 'verify'; refused keys: "
            + ", ".join(sorted(repr(key) for key in set(ca_kwargs) - {"verify"}))
        )
    kwargs: dict[str, object] = {
        **ca_kwargs,
        "url": addr,
        "token": token,
        "allow_redirects": False,
    }
    if timeout is not None:
        # Omitted when unset, so the stock construction is unchanged (BACKLOG #5983).
        kwargs["timeout"] = timeout
    # ASVS 12.1.2 (BACKLOG #1317, ADR 0180; BACKLOG #300): hvac exposes no SSLContext, so the
    # assertion returns a factory that BUILDS this hop's context, narrows it to the approved suites
    # and asserts it, once per connection. It runs it once here, so a bad list raises ValueError at
    # construction. Shared with crypto_transit.py, so the Transit cipher's client inherits the
    # assertion from here too; the two construction points cover all THREE hvac clients the engine
    # builds.
    context_factory = assert_hvac_tls_suites(kwargs, connector=_VAULT_TRANSIT_CONNECTOR)
    client: Any = hvac.Client(**kwargs)
    _record_reply_status(client)
    # BACKLOG #2053 (ASVS 4.2.1): read every Transit reply through bounded_read rather than
    # urllib3's lenient body reader. Mounted AFTER construction, so the arguments asserted above
    # are still the ones the hop uses. The adapter also gives every connection a context from the
    # factory (BACKLOG #300). crypto_transit.py shares this function, so its per-cell client gets
    # the strict reader and the narrowing too, and so this client takes the larger Transit ceiling.
    # The mount also refuses an address that would send the token in cleartext (BACKLOG #2317), so
    # both clients built here are checked before any I/O. It refuses an off-box https:// Vault
    # whose revocation nothing checks and nobody attested, too (vault BACKLOG #2983).
    from messagefoundry.transports.strict_requests import (
        MAX_VAULT_REPLY_BYTES,
        mount_strict_reply_adapter,
    )

    try:
        mount_strict_reply_adapter(
            client,
            connector=_VAULT_TRANSIT_CONNECTOR,
            ssl_context_factory=context_factory,
            revocation_attested=revocation_attested,
            attestation_section="store",
            posture=posture,
            revocation_reason=revocation_reason,
            limit=MAX_VAULT_REPLY_BYTES,
        )
    except InsecureHopRefused as exc:
        # Raised as this module's own fail-closed type, which every caller handles (rotate-key,
        # DR backups, open_store). Only the hop's own marked refusal keeps its fixed text whole;
        # any other hop refusal keeps its type name (BACKLOG #3471).
        raise KeyProviderError(vault_hop_refusal_text(exc, _VAULT_TRANSIT_CONNECTOR)) from exc
    return client


class KeyProviderValueError(KeyProviderError, ValueError):
    """A :class:`KeyProviderError` for a ``ValueError`` a Vault client build raised (BACKLOG #4881).

    A ``ValueError`` too, so a seam that judges by class, ``base.build_store_cipher`` among them,
    still reads it as the configuration refusal it read the bare ``ValueError`` as, while a caller
    with an arm for this module's type now catches it."""


def build_client_or_refuse[T](
    build: Callable[[], T],
    cell: str,
    *,
    keep_value_class: bool = False,
    name_only: bool = False,
) -> T:
    """``build()``, a store Vault client, with any of ``VAULT_CLIENT_BUILD_ERRORS`` from it raised
    as :class:`KeyProviderError` headed by ``cell``, the setting that selected the build (BACKLOG
    #3471, #4881).

    Each of those would otherwise leave the provider as itself, so a command with a key arm for
    this module's type and none for those reached the dispatch floor. Raised as
    :class:`KeyProviderError`, so it still reads as a configuration refusal and not as a Vault-side
    failure. A :class:`KeyProviderError` from the build is not caught. The wording is
    ``vault_client_build_text``'s, shared with the connector-secret provider.

    ``keep_value_class`` is for a build whose caller judges the error by its class
    (``crypto_transit.build_transit_cipher``, whose one caller is ``base.build_store_cipher``). A
    ``ValueError`` is then raised as :class:`KeyProviderValueError`, still a ``ValueError``, and an
    ``InsecureHopRefused`` is not converted at all, since that seam names a hop refusal by its own
    class. Without it, as :meth:`VaultKeyProvider.active_key` calls it, every one is a plain
    :class:`KeyProviderError`, as BACKLOG #3471 made it.

    ``name_only`` words the failure with ``vault_client_build_name`` instead, which keeps no
    library's text, for a build whose refusal ``check-privileges`` prints whole (the Transit
    cipher's)."""
    try:
        return build()
    except KeyProviderError:
        raise  # this module's own refusal, KeyProviderValueError included, is not wrapped again
    except VAULT_CLIENT_BUILD_ERRORS as exc:
        if keep_value_class and isinstance(exc, InsecureHopRefused):
            raise
        made = (
            KeyProviderValueError
            if keep_value_class and isinstance(exc, ValueError)
            else KeyProviderError
        )
        word = vault_client_build_name if name_only else vault_client_build_text
        text = word(exc, _VAULT_TRANSIT_CONNECTOR)
    # Raised outside the handler, so a codec error's bytes do not ride along as context.
    raise made(f"{cell}: the Vault client could not be built: {text}")


def vault_failure_text(exc: BaseException) -> str:
    """What a catch-all handler on this hop may say about ``exc``: the refusal's own fixed text for
    a refusal of the hop or its reply, else the type name only (BACKLOG #2318). Shared with
    ``crypto_transit.py``. The import is lazy so ``store/`` takes no ``transports/`` import at module
    scope; see :func:`messagefoundry.transports.strict_requests.vault_failure_text`.

    A fault while rendering, the lazy import's included, gives ``exc``'s type name instead
    (BACKLOG #6707)."""
    try:
        from messagefoundry.transports.strict_requests import vault_failure_text as text

        return text(exc)
    except Exception:  # noqa: BLE001 -- see the docstring; the type name is the fallback
        try:
            return type(exc).__name__
        except Exception:  # noqa: BLE001 -- a class whose name cannot be read
            return "an exception whose text could not be rendered"


def is_vault_bad_request(exc: BaseException) -> bool:
    """Whether ``exc`` is Vault's HTTP 400, which hvac raises as ``InvalidRequest``. Shared with
    ``crypto_transit.py`` so ``hvac`` stays imported here only (BACKLOG #2337). ``False`` without the
    ``[vault]`` extra, since then no hvac client raised it."""
    try:
        from hvac.exceptions import InvalidRequest  # type: ignore[import-untyped]  # noqa: PLC0415
    except ImportError:
        return False
    return isinstance(exc, InvalidRequest)


#: The attribute :func:`_record_reply_status` sets on an hvac error: the HTTP status of the reply.
_REPLY_STATUS_ATTR = "mefor_reply_status"

#: The statuses hvac raises as ``UnexpectedError`` that the audit chain walk, on both asks of one
#: row's verify, reads as the service timing out, not as Transit refusing that row (BACKLOG #8222).
#: A 413 is not here: Vault answers it to a planted oversize row, which is evidence about the row.
_TIMEOUT_STATUSES = frozenset({408, 504})


def _record_reply_status(client: Any) -> None:
    """Make every hvac error ``client`` raises for a reply carry that reply's HTTP status, as
    :data:`_REPLY_STATUS_ATTR` (BACKLOG #8222). hvac raises one ``UnexpectedError`` for every status
    it does not name, a 413 and a 504 alike, and keeps no status on it. Wraps the adapter's
    ``_raise_for_error``, which hvac 2.4.0 calls with the reply; where a client has none, no
    status is recorded, and :func:`is_vault_timeout_reply` is ``False`` for every error, which
    keeps the louder reading (``tests/test_transit_bound_attestation.py`` pins that the store's
    real client records it)."""
    adapter: Any = getattr(client, "adapter", None)
    raise_for_error = getattr(adapter, "_raise_for_error", None)
    if raise_for_error is None:
        return

    def recording(method: str, url: str, response: Any) -> None:
        try:
            raise_for_error(method, url, response)
        except Exception as exc:  # re-raised as is; only the status is added
            status = getattr(response, "status_code", None)
            if type(status) is int:
                setattr(exc, _REPLY_STATUS_ATTR, status)
            raise

    adapter._raise_for_error = recording


def is_vault_timeout_reply(exc: BaseException) -> bool:
    """Whether ``exc`` was raised for a reply of HTTP 408 or 504, a gateway or server that timed
    out, by the status :func:`_record_reply_status` recorded (BACKLOG #8222). Any class: hvac
    raises ``UnexpectedError`` for those statuses, or ``TypeError`` or ``AttributeError`` where it
    cannot read a JSON body's ``errors``, and the status is recorded on whichever it raised.
    ``False`` for an error with no recorded status."""
    return getattr(exc, _REPLY_STATUS_ATTR, None) in _TIMEOUT_STATUSES


def is_vault_forbidden(exc: BaseException) -> bool:
    """Whether ``exc`` is Vault's HTTP 403, which hvac raises as ``Forbidden`` (ADR 0217: a token
    may hold no capability on a retired Transit key). ``False`` without the ``[vault]`` extra."""
    try:
        from hvac.exceptions import Forbidden  # noqa: PLC0415
    except ImportError:
        return False
    return isinstance(exc, Forbidden)


#: The ``ssl`` errors that are a TLS session the peer closed, not a refusal of the hop (BACKLOG
#: #3734). Named rather than imported, so this module adds no ``ssl`` use to the crypto inventory.
_TLS_SESSION_DROPS = ("SSLEOFError", "SSLZeroReturnError")

#: urllib3's text for a CONNECT the proxy answered with a status other than 200. A 4xx there (a 407
#: or a 403) is the proxy refusing the engine; a 5xx is the proxy unable to reach Vault.
_TUNNEL_STATUS = re.compile(r"Tunnel connection failed: (\d{3})")


def is_vault_unavailable(exc: BaseException) -> bool:
    """Whether ``exc`` says Vault could not serve the request, so a later try may succeed (BACKLOG
    #3734). Shared with ``crypto_transit.py`` for the same reason as :func:`is_vault_bad_request`.

    True for a connection that failed, timed out or was dropped (a TLS session closed mid-handshake,
    or a reply cut off mid-body), and for Vault's HTTP 429, 500, 502 and 503, which hvac raises as
    ``RateLimitExceeded``, ``InternalServerError``, ``BadGateway`` and ``VaultDown`` (a sealed or
    standby node answers 503). False for everything else, at least a 400 (a value whose tag Transit
    refused), a 403, a 404, any other status hvac raises as ``UnexpectedError`` (a 504 among them),
    any other TLS failure (a certificate the hop refuses) wherever it sits in the chain, a proxy
    that answered the tunnel with a 4xx (a 407 among them), and a refusal of the hop or of its
    reply.
    A connection error that carries such a refusal anywhere in its chain is a refusal too: the
    strict reply adapter wraps a reply head it would not read in one. A refusal keeps the 423 it
    had before this split, which is the safe side of a wrong guess."""
    try:
        import requests  # noqa: PLC0415
        from hvac.exceptions import (  # noqa: PLC0415
            BadGateway,
            InternalServerError,
            RateLimitExceeded,
            VaultDown,
        )
    except ImportError:  # no [vault] extra, so no hvac client raised it
        return False
    from messagefoundry.exception_origin import (  # noqa: PLC0415
        ExceptionChainTooLong,
        exception_chain,
        is_ssl_error,
    )
    from messagefoundry.transports.bounded_read import (  # noqa: PLC0415
        EgressReplyError,
        TruncatedResponseError,
    )

    if isinstance(exc, (BadGateway, InternalServerError, RateLimitExceeded, VaultDown)):
        return True
    if isinstance(exc, TruncatedResponseError):
        return True  # bounded_read documents it as a connection cut mid-body, transient
    if not isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
        return False
    try:
        chain = list(exception_chain(exc))
    except ExceptionChainTooLong:
        return False
    if isinstance(exc, requests.exceptions.ProxyError) and any(
        (status := _TUNNEL_STATUS.search(str(link))) is not None and status[1].startswith("4")
        for link in chain
    ):
        return False  # the proxy refused the engine (a 407 or a 403), and will again

    def dropped(link: BaseException) -> bool:
        return any(is_ssl_error(link, name) for name in _TLS_SESSION_DROPS)

    def refuses(link: BaseException) -> bool:
        if isinstance(link, TruncatedResponseError):
            return False  # a cut-off reply is the one EgressReplyError that is not a refusal
        if is_ssl_error(link, "SSLError") and not dropped(link):
            return True  # a certificate or protocol the hop refuses, wherever requests wrapped it
        return isinstance(link, (EgressReplyError, InsecureHopRefused))

    if isinstance(exc, requests.exceptions.SSLError) and not any(dropped(link) for link in chain):
        return False  # a TLS failure that names no dropped session is read as a refusal
    return not any(refuses(link) for link in chain)


# --- Transit key-TYPE validation (BACKLOG #1166, owner ruling 2026-08-22, ASVS 11.2.3) -------------
#
# Every Vault Transit key this product uses is OPERATOR-CHOSEN by name, and the product read its type
# and threw the answer away. Measured at engine commit 2b8bccb43 with a fake Transit backend: the
# data-key path ACCEPTED `ecdsa-p256` (a signing-only key that cannot encrypt at all), `aes128-cmac`
# (MAC-only) and `rsa-2048` (112 bits of security, and no `associated_data` support), while a positive
# control in the same run -- an unreachable key -- DID refuse. The KEK path read the type ZERO times.
# The ruling: check the type against what each use requires and refuse to start on a mismatch.
#
# There is NO counterparty on any of these three keys. The operator provisions their own Vault, so a
# refusal here breaks no handshake with anybody -- the same profile that made the signing-key floor
# safe to land, and the reason this limb does not need the interop ruling the peer-chain floor does.

#: The store DATA key (``vault_transit`` cipher), and the base of the other two sets: Transit key
#: types whose ``encrypt``/``decrypt`` is an AEAD accepting ``associated_data``, at or above the 128
#: bits ASVS 11.2.3 names.
#:
#: The ``associated_data`` clause is load-bearing, not decoration: the store passes
#: ``cell_aad(table, column, *pk)`` on every Transit call and the cell-binding property (ASVS 11.3.3)
#: depends on Transit binding it. A key type that silently ignores or rejects the parameter would
#: leave a blob cut-and-pasted between cells decrypting cleanly.
#:
#: ``aes128-gcm96`` is ABSENT by owner ruling R4 of 2026-09-26 (BACKLOG #2042, this row #2043), which
#: withdrew AES-128 here and on SFTP. The KEK and audit sets below are built from this one, so all
#: three refuse it. :data:`_WITHDRAWN_TRANSIT_KEY_TYPES` gives that refusal its own message.
TRANSIT_KEY_TYPES_DATA = frozenset(
    {
        "aes256-gcm96",
        "chacha20-poly1305",
        "xchacha20-poly1305",
    }
)

#: The audit-chain MAC key (``vault_transit`` cipher): Transit ``generate_hmac``. The data set,
#: because that key DEFAULTS to the data key and must stay usable for both, plus Vault's dedicated
#: ``hmac`` key type -- which is the correct type for this use and would be perverse to refuse.
TRANSIT_KEY_TYPES_AUDIT = TRANSIT_KEY_TYPES_DATA | {"hmac"}

#: The Key-Encryption Key (``vault`` KeyProvider): Transit ``decrypt`` of the wrapped DEK, no AAD.
#: Adds the RSA key-transport types AT OR ABOVE the floor. ``rsa-2048`` is deliberately ABSENT: it
#: provides roughly 112 bits, which is the exact shortfall this requirement is about, and the operator
#: generates this KEK themselves so refusing it costs no counterparty anything.
TRANSIT_KEY_TYPES_KEK = TRANSIT_KEY_TYPES_DATA | {"rsa-3072", "rsa-4096"}

#: Types refused by ruling rather than by the ASVS 11.2.3 floor, which they meet: ``aes128-gcm96``
#: is a 128-bit AEAD, withdrawn by owner ruling R4 of 2026-09-26 (BACKLOG #2043). The refusal for
#: one of these must not read as a shortfall against that floor.
_WITHDRAWN_TRANSIT_KEY_TYPES = frozenset({"aes128-gcm96"})


def require_transit_key_type(
    client: Any,
    key_name: str,
    *,
    allowed: frozenset[str],
    use: str,
    selector: str,
    after_switch: str = "",
) -> None:
    """Read ``key_name``'s Transit type and REFUSE unless it is one ``use`` can be run under.

    ``selector`` names the setting or environment variable the operator used to choose the key, so
    the refusal says which knob to change.

    **The allow-list is positive and an unrecognised type refuses**, as does a response whose type
    we cannot read at all. A deny-list would admit every key type Vault adds after this line was
    written, and a validator that cannot see the type and returns anyway is a control reporting
    success forever -- worse than the absence it replaces, because the record would then claim a
    check that never runs. Widening a set for a new Transit type is a deliberate edit with the
    requirement in view, not a configuration override.

    The refusal says how to fix it: Vault cannot change a key's type and a rotate keeps it, so the
    fix is a new key under ``selector``. ``after_switch`` is appended when that alone is not enough
    for this use, such as a KEK whose wrapped DEK has to move with it.

    ``key_name`` goes into the request path, so it is checked here with
    :func:`checked_transit_key_name` before the read, whatever the caller already checked (BACKLOG
    #6010 item 9).

    Raises :class:`KeyProviderError` so ``open_store`` propagates it and ``serve`` refuses to start
    (ADR 0019 §4 / ADR 0138 fail-closed), never a degrade to a weaker path."""
    checked_transit_key_name(key_name, selector=selector)
    response: Any = client.secrets.transit.read_key(name=key_name)
    data = response.get("data") if isinstance(response, Mapping) else None
    raw = data.get("type") if isinstance(data, Mapping) else None
    key_type = raw.strip() if isinstance(raw, str) else ""
    if not key_type:
        raise KeyProviderError(
            f"Vault transit did not report a key type for {key_name!r} (expected "
            f"response['data']['type']); refusing to start rather than using a key of unknown type."
        )
    if key_type not in allowed:
        if key_type in _WITHDRAWN_TRANSIT_KEY_TYPES:
            why = f"is no longer accepted for {use}, although it meets the 128-bit floor of ASVS 11.2.3"
            floor = ""
        else:
            why = f"cannot be used for {use}"
            floor = (
                " (ASVS 11.2.3 -- at least 128 bits of security, and the key must support the "
                "operation the engine performs on it)"
            )
        raise KeyProviderError(
            f"Vault transit key {key_name!r} (from {selector}) is of type {key_type!r}, which "
            f"{why}. Supported types: {', '.join(sorted(allowed))}{floor}. "
            f"Vault cannot change a key's type, and "
            f"rotating the key keeps its type, so create a key of a supported type (for example "
            f"vault write transit/keys/<new-name> type=aes256-gcm96) and set {selector} to its "
            f"name. {after_switch}".rstrip()
        )


class VaultKeyProvider:
    """``vault`` — envelope-decrypt the wrapped store DEK via Vault Transit (ADR 0019 §3).

    ``active_key()`` returns the base64 32-byte DEK Vault Transit hands back; ``retired_keys()`` surfaces
    the built-in ``[store].encryption_keys_retired`` decrypt-only window (operator-supplied plaintext
    retired keys), so a rotation still bridges old ``mfenc:v1`` rows exactly as the built-in providers do.
    """

    def __init__(self, settings: StoreSettings, *, posture: HopPosture | None = None) -> None:
        self._settings = settings
        # The instance posture the caller holds, for the revocation guard on this hop (vault
        # BACKLOG #2983). `None` counts as enforcing.
        self._posture = posture
        # BACKLOG #6010: a malformed KEK name refuses here, at construction. The shipped dispatch
        # calls `active_key` straight after, which reads and checks the name again, so this adds
        # nothing there (item 4); it is kept so a provider built and not yet asked refuses too.
        _kek_name()

    def active_key(self) -> str | None:
        transit_key = _kek_name()
        wrapped_dek = os.environ.get(_ENV_WRAPPED_DEK)
        if not transit_key or not wrapped_dek:
            # Fail closed: selecting `vault` without the KEK name + wrapped DEK is a misconfiguration, not
            # a "no key" (identity-cipher) degrade. The message names the missing env vars — no secrets.
            missing = [
                name
                for name, value in (
                    (_ENV_TRANSIT_KEY, transit_key),
                    (_ENV_WRAPPED_DEK, wrapped_dek),
                )
                if not value
            ]
            raise KeyProviderError(
                f"[store].key_provider={_EXTRA!r} is selected but {', '.join(missing)} is not set — "
                f"supply the Transit KEK name and the wrapped DEK via the environment."
            )
        # BACKLOG #2851: an unset address or token refuses here, rather than let hvac fall back.
        addr, token = store_vault_hop()
        # OUTSIDE the try below on purpose. The TLS suite assertion inside `_build_client` raises
        # ValueError, and the `except Exception` below would relabel it "could not envelope-decrypt
        # the store DEK" — turning a configuration refusal into what reads as a Vault-side failure,
        # the same mistake ADR 0180 records for the LDAPS site. Converted by its own wrapper
        # instead (BACKLOG #3471); `build_client_or_refuse` says what it converts.
        client = build_client_or_refuse(
            lambda: _build_client(
                addr,
                token,
                revocation_attested=self._settings.vault_revocation_attested,
                posture=self._posture,
                revocation_reason=self._settings.vault_revocation_attested_reason,
            ),
            f"[store].key_provider={_EXTRA!r}",
        )
        try:
            # BACKLOG #1166. Check the KEK's TYPE before unwrapping under it. Unlike the Transit
            # cipher, this path paid for NO metadata round trip -- measured zero read_key calls at
            # engine commit 2b8bccb43 -- so this ADDS one, to turn an operator-chosen key of an
            # unsuitable or sub-128-bit type into a refusal to start. The cost is one Vault round
            # trip everywhere active_key() is already called, which is at least every store open
            # (once per `serve` process and once per key-resolving CLI command) and every DR-backup
            # pass; it is nowhere near a per-message path -- the store's per-cell crypto uses the
            # already-built Cipher and never re-enters the provider.
            require_transit_key_type(
                client,
                transit_key,
                allowed=TRANSIT_KEY_TYPES_KEK,
                use="envelope-decrypting the store DEK (Transit decrypt)",
                # The wrapped DEK is configuration sealed under THIS key, so a new key alone
                # cannot unwrap it: without this step the next start fails on the decrypt instead.
                after_switch=(
                    f"Then re-wrap the DEK: Transit-decrypt {_ENV_WRAPPED_DEK} under the old key, "
                    f"encrypt the result under the new key, and set {_ENV_WRAPPED_DEK} to that. "
                    f"The unwrapped DEK is key material: keep it out of shell history and logs."
                ),
                selector=_ENV_TRANSIT_KEY,
            )
            # transit.decrypt_data unwraps the DEK inside Vault against the non-extractable KEK and
            # returns response['data']['plaintext'] — already base64 of the sealed raw-32 DEK bytes, so
            # it IS the active_key() contract with no re-encoding (ADR 0019 §3, no double-base64).
            response: Any = client.secrets.transit.decrypt_data(
                name=transit_key, ciphertext=wrapped_dek
            )
            plaintext = response["data"]["plaintext"]
        except KeyProviderError:
            raise
        except Exception as exc:
            # Fail closed on ANY Transit/transport/shape failure. Include ONLY the exception TYPE, never
            # its value — a Transit error can echo ciphertext, and we must never surface key material.
            # The hop's own fixed-text refusals are kept whole (BACKLOG #2318).
            raise KeyProviderError(
                f"[store].key_provider={_EXTRA!r} could not envelope-decrypt the store DEK via Vault "
                f"transit (key {transit_key!r}): {vault_failure_text(exc)}."
            ) from exc
        if not isinstance(plaintext, str) or not plaintext:
            raise KeyProviderError(
                f"[store].key_provider={_EXTRA!r} got an empty/non-string plaintext from Vault transit "
                f"(key {transit_key!r}); expected a base64 32-byte DEK."
            )
        # BACKLOG #6710: the active_key() contract is base64 of exactly 32 bytes, so a DEK of the
        # wrong size, or one wrapped as its own base64, refuses here, naming this provider, rather
        # than wherever a caller first decodes it. Matched as text rather than decoded, so the
        # check makes no extra copy of the key. Fixed text: no key material.
        # Recorded (:func:`_recorded_refusal`), so the key seam's fixed-text replacement keeps this
        # text rather than "the key source failed" (BACKLOG #6710 item 3). The name in it has
        # passed :func:`checked_transit_key_name`.
        if _B64_32_BYTES.fullmatch(plaintext) is None:
            raise _recorded_refusal(
                f"[store].key_provider={_EXTRA!r} got a plaintext from Vault transit (key "
                f"{transit_key!r}) that is not base64 of 32 bytes; {_ENV_WRAPPED_DEK} must wrap "
                f"exactly the raw 32 DEK bytes, not a key of another length and not its base64."
            )
        return plaintext

    def retired_keys(self) -> Sequence[str]:
        return _split_retired(self._settings.encryption_keys_retired)


def build_provider(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> VaultKeyProvider:
    """The dispatch entrypoint ``keyprovider._load_external_provider`` imports and calls by name."""
    return VaultKeyProvider(settings, posture=posture)


# --- what this hop's token must be able to do (BACKLOG #305, ASVS 13.2.2) ---------------------------

#: hvac's default Transit mount. No Transit call in this module or in ``crypto_transit.py`` passes
#: ``mount_point``, so this is the mount they reach; the path pins in
#: ``tests/test_vault_ldap_privilege_probes.py`` fail if that stops being true.
TRANSIT_MOUNT = "transit"


def store_token_setting() -> str | None:
    """``MEFOR_STORE_VAULT_TOKEN`` through the one accessor: its file in the secrets directory, else
    the environment (vault BACKLOG #2595). A directory that cannot be used raises
    :class:`KeyProviderError`, so the store refuses to open as it does for any other bad Vault
    setting. Shared with ``crypto_transit``, which reads the same token."""
    # The refusal is raised outside the handler and carries only the message, so nothing the
    # directory read held rides along on its chain (BACKLOG #2307 states the rule).
    try:
        return secret_setting(_ENV_TOKEN)
    except SecretsDirectoryError as exc:
        refusal = str(exc)
    raise KeyProviderError(refusal)


#: A Transit key name in the shape Vault's ``transit/keys/<name>`` route takes
#: (``framework.GenericNameRegex``): a word character at each end, with word characters, dots and
#: hyphens between, ASCII as Go's ``\w`` is. No ``/`` and no segment that is ``.`` or ``..``.
_TRANSIT_KEY_NAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?")


#: Exactly the strings ``base64.b64decode(..., validate=True)`` decodes to 32 bytes: 43 alphabet
#: characters and one pad, so the same keys :func:`~messagefoundry.store.crypto._decode_key`
#: accepts. A pattern rather than that decode, which would leave an unwipeable copy of the key; see
#: :meth:`VaultKeyProvider.active_key`.
_B64_32_BYTES = re.compile(r"[A-Za-z0-9+/]{43}=")


def _recorded_refusal(text: str) -> KeyProviderError:
    """A :class:`KeyProviderError` with ``text``, recorded as built by the engine, so a seam that
    replaces a provider error with fixed text (``base.resolve_active_key``, ``build_store_cipher``)
    keeps ``text``, read from the record and never from the instance. Only for a text built from
    configuration this module has checked, never from a reply or key material."""
    from messagefoundry.store.base import _recorded

    refusal = KeyProviderError(text)
    _recorded(refusal, text)
    return refusal


def is_transit_key_name(name: str) -> bool:
    """Whether ``name`` is in the shape :func:`checked_transit_key_name` admits, for a caller that
    refuses with its own error class."""
    return _TRANSIT_KEY_NAME.fullmatch(name) is not None


def checked_transit_key_name(name: str, *, selector: str) -> str:
    """``name``, refused unless it is a Transit key name (BACKLOG #6010).

    hvac quotes a name into the request path with ``/`` left unescaped, and requests drops ``..``
    segments, so ``a/../../../sys/x`` would reach ``/v1/sys/x`` with the store token, and the
    capability probe would ask about a path the request never takes. ``selector`` names the
    variable the name came from. The refusal is fixed text and does not echo the name; it is
    recorded, so the store's fixed-text seams keep it (BACKLOG #6010 item 3)."""
    if not is_transit_key_name(name):
        raise _recorded_refusal(
            f"{selector} is not a Vault transit key name: use ASCII letters, digits and "
            f"underscores, with dots or hyphens only between them. A slash, or a name of dots "
            f"alone, could change which Vault path a request reaches, and a name outside the "
            f"shape Vault gives its key names is refused with it."
        )
    return name


def transit_key_name_setting(selector: str) -> str | None:
    """The Transit key name in the environment variable ``selector``, ``None`` when it is unset
    or empty, refused by :func:`checked_transit_key_name` when it is malformed. The one read for
    the KEK name here and for the Transit cipher's data and audit key names."""
    name = os.environ.get(selector) or None
    return None if name is None else checked_transit_key_name(name, selector=selector)


def _kek_name() -> str | None:
    """The KEK's Transit key name, ``None`` when unset, read by :func:`transit_key_name_setting`.
    :meth:`VaultKeyProvider.active_key` and :func:`kek_required_capabilities` both read it here, so
    the probe asks about the key the provider unwraps under."""
    return transit_key_name_setting(_ENV_TRANSIT_KEY)


def store_vault_token() -> str:
    """The store token named in ``MEFOR_STORE_VAULT_TOKEN``: its file in the secrets directory,
    else the environment, for ``check-privileges``. The providers read it with the address, through
    :func:`store_vault_hop`, with the same refusal.

    **It refuses when that setting is unset or empty** (BACKLOG #2851). Given no token, hvac reads
    ``VAULT_TOKEN`` and then ``~/.vault-token``: in an operator's shell that is the operator's own
    token, which the engine would use, and the check would judge, as the engine's. Raises
    :class:`KeyProviderError`, which the probe reports as not observed. Every read goes to the
    secrets directory again, so a token file replaced there is what the next client built gets."""
    token = store_token_setting()
    if not token:
        raise KeyProviderError(_token_unset())
    return token


def store_vault_hop() -> tuple[str, str]:
    """The store Vault's address and token, for the key provider and the Transit cipher. Each is
    read as :func:`store_vault_address` and :func:`store_vault_token` read it, but both are read
    before either refuses, so one refusal names every unset variable, or the secrets directory's
    own refusal beside an unset address (BACKLOG #2851)."""
    refusals: list[str] = []
    addr: str | None = None
    token: str | None = None
    try:
        addr = store_vault_address()
    except KeyProviderError as exc:
        refusals.append(str(exc))
    try:
        token = store_vault_token()
    except KeyProviderError as exc:
        refusals.append(str(exc))
    # Raised outside the handlers, so nothing a read held rides along on the chain (BACKLOG #2307).
    # Either is None exactly when its read refused.
    if addr is None or token is None:
        raise KeyProviderError(". ".join(refusals))
    return addr, token


def store_vault_address() -> str:
    """The store Vault named in ``MEFOR_STORE_VAULT_ADDR``, for ``check-privileges``. The providers
    read it with the token, through :func:`store_vault_hop`, with the same refusal.

    **It refuses when that variable is unset or empty** (BACKLOG #2851). Given no address, hvac
    reads ``VAULT_ADDR``: in an operator's shell that may be another Vault, which would then
    receive the engine's token. Raises :class:`KeyProviderError`, which the probe reports as not
    observed."""
    addr = os.environ.get(_ENV_ADDR)
    if not addr:
        raise KeyProviderError(_ADDR_UNSET)
    return addr


def store_vault_client(
    address: str,
    token: str,
    *,
    revocation_attested: bool,
    posture: HopPosture | None = None,
    revocation_reason: str | None = None,
) -> Any:
    """The store hop's Vault client, built by the same :func:`_build_client` the providers use:
    same TLS narrowing, same anchor, no redirects, and the same cleartext-address refusal (BACKLOG
    #2317). For ``check-privileges``, which reads the token's own grants through it and changes
    nothing. Take ``address`` from :func:`store_vault_address` and ``token`` from
    :func:`store_vault_token`; both refuse an unset variable, and the client uses exactly the
    values they returned.

    **The same revocation rule too** (vault BACKLOG #2983). ``revocation_attested`` is
    ``[store].vault_revocation_attested`` and is REQUIRED, with ``revocation_reason`` beside it
    and the caller's ``posture``. So this client crosses an off-box ``https://`` Vault where
    the provider's own client would, and its refusal names the pair this path reads."""
    return _build_client(
        address,
        token,
        revocation_attested=revocation_attested,
        posture=posture,
        revocation_reason=revocation_reason,
    )


def kek_required_capabilities() -> dict[str, frozenset[str]]:
    """Every Vault path :meth:`VaultKeyProvider.active_key` calls, with the capability each call needs.

    Kept beside the calls so the two cannot drift: ``read_key`` is a read of ``transit/keys/<KEK>``
    and ``decrypt_data`` an update of ``transit/decrypt/<KEK>``. Raises :class:`KeyProviderError`
    when the KEK name is not set or is malformed, as the provider itself would."""
    kek = _kek_name()
    if not kek:
        raise KeyProviderError(
            f"[store].key_provider={_EXTRA!r} is selected but {_ENV_TRANSIT_KEY} is not set, so the "
            f"Transit paths the engine reads are not known."
        )
    return {
        f"{TRANSIT_MOUNT}/keys/{kek}": frozenset({"read"}),
        f"{TRANSIT_MOUNT}/decrypt/{kek}": frozenset({"update"}),
    }
