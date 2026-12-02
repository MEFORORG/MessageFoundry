# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The read-only Vault and LDAP probes behind ``messagefoundry check-privileges`` (BACKLOG #305,
ASVS 13.2.2).

:mod:`messagefoundry.privilege_check` is pure and judges what these return; this module is the half
that touches the network. Each probe goes through the client the engine already builds for that hop,
so it carries the same TLS narrowing, trust anchor, redirect refusal and cleartext refusal, and adds
no client of its own. A Vault probe is also held to that hop's revocation rule, with the hop's own
attestation and the command's posture (vault BACKLOG #2983):

* **Vault**, per token: ``GET /v1/auth/token/lookup-self`` for the token's policies, TTL and
  renewability, then one ``POST /v1/sys/capabilities-self`` for the exact paths the engine calls
  plus the paths it never needs (:func:`~messagefoundry.privilege_check.vault_admin_paths`). Both
  are calls a token's ``default`` policy allows, and both only read. Only the token named in the
  hop's own ``MEFOR_*_VAULT_TOKEN`` is read, never one hvac would fall back to.
* **LDAP**: the RFC 4532 "Who am I?" extended operation on the service-account bind, then a read of
  that account's own groups (:meth:`~messagefoundry.auth.ldap.LdapAuthenticator.read_bind_account`).

**A probe never raises.** Anything that stops it -- no extra, no address, a refused cleartext
address, an unreachable server, a 403 on the lookup -- comes back as a problem string, which the
read-out reports as ``unobservable``. Only a network failure, a timeout or a 403 is excused
(:func:`excused_failure`, ADR 0216); a Vault reading also names every other failure, so the
startup preflight can refuse on one under ``enforce``. **Nothing secret is kept:** never the
token, its accessor or its id, and never a bind password. A problem names the exception type, or
the engine's own fixed refusal text, or the first 200 characters of a plain ``ValueError`` raised
from engine code (the probe's own shape checks and the TLS-suite assertion raise those). It never
carries a server's error body: a subclass of ``ValueError``, such as a JSON decode error, keeps
its type name alone, and so does a plain ``ValueError`` a library raised, such as a URL parser's
(vault BACKLOG #3454).
"""

from __future__ import annotations

import functools
import hashlib
import importlib
import logging
import socket
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from messagefoundry.controlchars import scrub_log_argument, strip_control_chars
from messagefoundry.exception_origin import (
    ExceptionChainTooLong,
    exception_chain,
    is_ssl_error,
    raised_by_the_engine,
    raised_through,
)
from messagefoundry.privilege_check import transit_key_paths, vault_admin_paths
from messagefoundry.transports.bounded_read import TruncatedResponseError

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from messagefoundry.auth.ldap import BindAccountReading
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.privilege_check import VaultConsumer

__all__ = [
    "VAULT_TOKEN_REF_SINK",
    "VaultTokenReading",
    "excused_failure",
    "preload_vault_probe_imports",
    "probe_vault",
    "read_ldap_bind",
    "read_vault_token",
    "unexcused_cause",
]


@dataclass(frozen=True, slots=True)
class VaultTokenReading:
    """What one Vault token said about itself. Holds no part of the token.

    ``required`` is each path the engine calls with the capabilities that call needs; it is empty
    when the paths could not be named. ``admin_paths`` is every path asked about that the engine
    never calls (:func:`~messagefoundry.privilege_check.vault_admin_paths`). ``capabilities`` is
    Vault's answer for both sets. ``problems`` names every part that could not be read.
    ``unexcused`` names each failure behind a problem that :func:`excused_failure` does not
    excuse, by the exception's type name, or in words for an answer that named no capabilities for
    a path; the startup preflight refuses on one under ``enforce``.

    ``token_ref`` is a SHA-256 digest of the token, kept only so :meth:`same_token_as` can tell
    when two hops hold one token, whatever the token type and whether or not lookup-self answered.
    It is never printed: it is out of ``repr`` and out of every hop's text. A digest of a
    high-entropy token gives nothing back to a reader, but it is still not shown."""

    looked_up: bool = False
    policies: tuple[str, ...] = ()
    ttl: int | None = None
    renewable: bool | None = None
    required: Mapping[str, frozenset[str]] = field(default_factory=dict)
    admin_paths: tuple[str, ...] = ()
    capabilities: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    problems: tuple[str, ...] = ()
    unexcused: tuple[str, ...] = ()
    token_ref: str | None = field(default=None, repr=False, compare=False)
    #: The Transit key paths among the paths asked about, this hop's and another's, named by the
    #: probe rather than guessed from a path's shape (vault BACKLOG #4851).
    transit_keys: tuple[str, ...] = ()
    #: The paths another hop calls that this token was asked about (vault BACKLOG #4851).
    other_paths: tuple[str, ...] = ()

    def same_token_as(self, other: VaultTokenReading) -> bool:
        """Whether both readings were taken with the same token. ``False`` when either has no
        token to compare, because its token variable was unset."""
        return self.token_ref is not None and self.token_ref == other.token_ref


#: Where :func:`read_vault_token` hands a token's reference once it has built the hop's client,
#: before any network call (vault BACKLOG #4851). The startup preflight sets it for each probe it bounds, so a
#: probe the bound ends still names its token, and another hop's grant is judged against it rather
#: than as a sharing nobody could tell.
VAULT_TOKEN_REF_SINK: ContextVar[Callable[[str], None] | None] = ContextVar(
    "vault_token_ref_sink", default=None
)


def _problem(text: str) -> str:
    """Log one probe problem and return it. The text is already secret-free (:func:`_why`), and
    is logged with every character in ``CONTROL_CATEGORIES`` escaped visibly, by the log's own
    rule, as the terminal escapes them (``privilege_check.render_text``), so neither deletes a
    character the server sent (BACKLOG #2891)."""
    # Not "check-privileges:": serve runs these probes at every start too (BACKLOG #2903).
    logger.warning("privilege probe: %s", scrub_log_argument(text))
    return text


def _is_forbidden(exc: BaseException) -> bool:
    """Whether ``exc`` is Vault's 403. hvac maps a 403 to ``Forbidden``; it is read by name so this
    module never imports hvac."""
    return type(exc).__name__ == "Forbidden"


def excused_failure(exc: BaseException) -> bool:
    """Whether a Vault probe failure is one the owner ruling of 2026-10-04 lets only warn (ADR
    0216): a network failure, a timeout, or a 403 (:func:`_is_forbidden`).

    A network failure or a timeout is a refused, reset or dropped connection, a name that did not
    resolve, a connect or read timeout, a TLS handshake the peer cut off, or a reply cut short of
    its declared length. That is the builtin ``ConnectionError`` and ``TimeoutError``,
    ``socket.gaierror``, requests' ``ConnectionError``, ``Timeout`` and ``ChunkedEncodingError``,
    and the strict reply adapter's ``TruncatedResponseError``. It is not every ``OSError``:
    requests' ``InvalidHeader`` and ``InvalidURL``, a missing CA file and a TLS failure other than
    a cut-off handshake are configuration. A TLS failure is looked for in the whole chain, because
    requests reports one on the proxy leg as a ``ProxyError``, and on either leg the wrapped
    ``ssl.SSLError`` is what tells a verification failure from a dropped handshake.

    Any other failure left the token unjudged for a reason the ruling does not excuse. At least
    these are in that class: a ``TypeError`` or ``AttributeError`` after an hvac rename or a
    signature drift, an engine refusal such as an unset token variable, and any other Vault error
    status. The startup preflight refuses on one under ``enforce``
    (:func:`~messagefoundry.privilege_check.vault_preflight_outcome`)."""
    if _is_forbidden(exc):
        return True
    try:
        chain = list(exception_chain(exc))
    except ExceptionChainTooLong:  # a chain not read to its end excuses nothing
        return False
    if any(is_ssl_error(e, "SSLError") and not is_ssl_error(e, "SSLEOFError") for e in chain):
        return False
    if isinstance(exc, (ConnectionError, TimeoutError, socket.gaierror, TruncatedResponseError)):
        return True
    try:
        from requests import exceptions as rex
    except ImportError:  # no requests, so none of its errors can be the one raised
        return False
    if isinstance(exc, rex.SSLError):
        # Excused only where the chain shows a handshake the peer cut off.
        return any(is_ssl_error(e, "SSLEOFError") for e in chain)
    return isinstance(exc, (rex.ConnectionError, rex.Timeout, rex.ChunkedEncodingError))


def unexcused_cause(exc: BaseException) -> str | None:
    """How a reading names ``exc`` in ``unexcused``: its type name, or ``None`` when
    :func:`excused_failure` excuses it. The one spelling for a failure the probe caught and one
    the preflight caught."""
    return None if excused_failure(exc) else type(exc).__name__


def _why(exc: BaseException) -> str:
    """A problem text that cannot carry a secret or a server's error body."""
    from messagefoundry.auth.ldap import LdapError
    from messagefoundry.config.secretprovider import SecretProviderError
    from messagefoundry.config.tls_policy import is_vault_hop_refusal
    from messagefoundry.store.keyprovider import KeyProviderError

    # The engine's own fail-closed types carry fixed, secret-free text by contract; the cleartext
    # refusal (BACKLOG #2317) arrives wrapped in one of them. An LdapError from a failed bind
    # names the result code or ldap3's error type (BACKLOG #3017), never a password. Control
    # characters are stripped from every one of these texts all the same.
    #
    # A hop refusal keeps its text only when it is exactly the Vault hop's marked one, built from
    # fixed text (BACKLOG #3471), as `vault_failure_text` reads it, or when it is also one of the
    # fail-closed types. Any other `InsecureHopRefused` falls through to its type name: the base
    # type promises no fixed text.
    # `_ad_why` gives the LDAPS guard's a fixed text for the AD probe, read from nothing in it.
    #
    # Each text is read by `_own_text`, which runs none of the error's code (vault BACKLOG #8163
    # items 5 and 6): a `__str__` of the class's own could raise out of the probe's handler or
    # print a byte, and one that holds a codec error would print its byte. Those name the type.
    name = type(exc).__name__
    fail_closed = (KeyProviderError, SecretProviderError, LdapError)
    if isinstance(exc, fail_closed) or is_vault_hop_refusal(exc):
        text = _own_text(exc)
        return name if text is None else text
    if _is_forbidden(exc):
        return f"permission denied ({name})"
    # Exactly ValueError, not a subclass: the probe's own shape refusals and the TLS-suite
    # assertion raise it with engine-written text. A subclass, such as a JSON decode error, can
    # quote what the server sent, so it keeps the type name alone. So does a ValueError a library
    # raised (vault BACKLOG #3454): urllib.parse's quotes a whole proxy URL. The rule reads the
    # innermost frame, not who wrote the text, so it does not catch a ValueError a C builtin such
    # as int() raises inside engine code, nor engine code that copies a library's text. An
    # exception never raised has no frame, and keeps its type name alone.
    if type(exc) is ValueError and raised_by_the_engine(exc):
        text = _own_text(exc)
        return name if text is None else f"{name}: {text[:200]}"
    return name


def _own_text(exc: BaseException) -> str | None:
    """``exc``'s text with control characters stripped, read with
    :func:`~messagefoundry.redaction.own_message`, or ``None`` where that gives none. A codec
    error, or an error whose one argument is one, gives none there, since its argument is no
    ``str``."""
    from messagefoundry.redaction import own_message

    text = own_message(exc)
    return None if text is None else strip_control_chars(text)


def _ad_why(exc: BaseException) -> str:
    """:func:`_why` for the AD bind probe, which names the LDAPS revocation guard's refusal.

    That guard (BACKLOG #2193) refuses with an ``InsecureHopRefused`` whose text names the hop,
    the domain controller's host and the setting that clears it, and reads no password.
    ``provision-admin`` and ``serve`` print the same refusal whole. Here it reads as
    :data:`_AD_GUARD_REFUSAL`, a fixed text naming the guard and its setting, which reads nothing
    from the error (the seventh hold on engine PR 2818): the class is tested with ``type``, never
    ``isinstance``, which reads ``__class__``, and neither its text, arguments nor class name is
    read. The traceback test runs guarded: if it raises, the refusal reads as the fixed text
    ``InsecureHopRefused``, whatever its subclass.

    The test is an ``InsecureHopRefused`` whose traceback passes through
    ``auth.ldap._enforce_ad_revocation_guard`` (:func:`raised_through`), the guard's own call,
    which ``_refuse_ad_revocation`` makes after it has read the TLS context. So it accepts one
    raised by the guard's capture or its enforcement, or by what they call, and not one from the
    TLS context factory (vault BACKLOG #8163 item 2). Any other ``InsecureHopRefused`` on this
    probe, at least one from resolving a Vault-held bind password, takes :func:`_why`'s rule, as on
    the Vault probe (BACKLOG #3471, #4883)."""
    from messagefoundry.auth.ldap import _enforce_ad_revocation_guard
    from messagefoundry.config.tls_policy import InsecureHopRefused

    if not issubclass(type(exc), InsecureHopRefused):
        return _why(exc)
    try:
        through_the_guard = raised_through(exc, _enforce_ad_revocation_guard.__code__)
    except Exception:  # noqa: BLE001 -- a traceback that cannot be read is not the guard's
        logger.warning("AD probe: a hop refusal's traceback could not be read; named by its type")
        return "InsecureHopRefused"
    return _AD_GUARD_REFUSAL if through_the_guard else _why(exc)


#: What the AD probe says of a hop refusal raised through the LDAPS revocation guard
#: (:func:`_ad_why`). Fixed: it reads nothing from the refusal.
_AD_GUARD_REFUSAL = (
    "InsecureHopRefused: the LDAPS bind to AD checks no certificate revocation and the posture "
    "refuses it; set [auth].ad_tls_crl_file to a CRL from the CA that issues the domain "
    "controller's certificate (the refusal serve prints names the host)"
)


def _strings(value: object) -> tuple[str, ...]:
    """The string members of a Vault list, kept EXACTLY as Vault sent them. A policy name is also
    a path the probe asks about, so altering it here would ask about a different policy. A
    printed line is escaped at ``privilege_check.render_text``, and a logged one by
    ``scrub_log_argument``, each at its output boundary instead."""
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(v for v in value if isinstance(v, str))


def _unset(*sources: Callable[[], object], why: Callable[[BaseException], str] = _why) -> list[str]:
    """Ask each source, and return why each one that refused did. Asking all of them before
    returning means one run names every missing variable, not the first."""
    out: list[str] = []
    for source in sources:
        try:
            source()
        except Exception as exc:  # a refusal is this hop's finding, reported, never raised
            out.append(why(exc))
    return out


def read_vault_token(
    token: Callable[[], str],
    address: Callable[[], str],
    build_client: Callable[[str, str], Any],
    required: Callable[[], Mapping[str, frozenset[str]]],
    other_required: Callable[[], Iterable[str]] | None = None,
) -> VaultTokenReading:
    """Read one token's own policies and capabilities through the engine's client for that hop.

    ``token`` returns the token named in the hop's own variable and refuses when it is unset, so
    hvac never substitutes ``VAULT_TOKEN``; ``address`` does the same for ``VAULT_ADDR``, and the
    client is built from exactly the two values they returned. ``build_client`` is the hop's own
    constructor, and ``required`` names the paths the engine calls on it; all of them live beside
    the calls they describe (``store/keyprovider_vault.py``, ``store/crypto_transit.py``,
    ``config/secretprovider_vault.py``). The variables and the paths are all read before anything
    is returned, so one run names every one that is missing.

    ``other_required`` returns the paths another hop calls, so this token is asked about them, and
    about their Transit keys' control and export paths, too (vault BACKLOG #4851). A failure to
    name them is a problem; it is also unexcused unless it is the engine's own refusal of an unset
    name, which the other hop's reading names. The token is then asked about its own paths alone.

    Every failure is recorded as a problem. One that :func:`excused_failure` does not excuse is
    also named in ``unexcused``, so a code defect swallowed here still refuses an enforcing start."""
    problems: list[str] = []
    unexcused: list[str] = []

    def unjudged(cause: str) -> None:
        if cause not in unexcused:
            unexcused.append(cause)

    def why(exc: BaseException) -> str:
        if (cause := unexcused_cause(exc)) is not None:
            unjudged(cause)
        return _why(exc)

    needed: dict[str, frozenset[str]] = {}
    try:
        needed = dict(required())
    except Exception as exc:  # an unset key name or a malformed reference
        problems.append(why(exc))
    unset = _unset(token, address, why=why)
    if unset:
        return VaultTokenReading(
            required=needed,
            problems=tuple(
                _problem(p) for p in [*(f"no Vault client: {u}" for u in unset), *problems]
            ),
            unexcused=tuple(unexcused),
        )
    named = token()
    try:
        client = build_client(address(), named)
    except Exception as exc:  # a refused client: reported, never raised
        return VaultTokenReading(
            required=needed,
            problems=tuple(_problem(p) for p in [f"no Vault client: {why(exc)}", *problems]),
            unexcused=tuple(unexcused),
        )
    for p in problems:
        _problem(p)
    token_ref = hashlib.sha256(named.encode("utf-8")).hexdigest()
    if (sink := VAULT_TOKEN_REF_SINK.get()) is not None:
        sink(token_ref)

    from messagefoundry.config.tls_policy import InsecureHopRefused

    looked_up = False
    policies: tuple[str, ...] = ()
    ttl: int | None = None
    renewable: bool | None = None
    try:
        response: Any = client.auth.token.lookup_self()
        data = response.get("data") if isinstance(response, Mapping) else None
        if not isinstance(data, Mapping):
            raise ValueError("lookup-self returned no data")
        looked_up = True
        # Policies attached to the token and those reaching it through an identity entity or group.
        policies = tuple(
            sorted({*_strings(data.get("policies")), *_strings(data.get("identity_policies"))})
        )
        raw_ttl = data.get("ttl")
        ttl = raw_ttl if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) else None
        raw_renewable = data.get("renewable")
        renewable = raw_renewable if isinstance(raw_renewable, bool) else None
    except (OSError, InsecureHopRefused) as exc:
        # A transport failure (requests' errors are OSErrors): the capabilities read would wait out
        # the same timeout against the same server, so it is not sent. A refusal of the hop itself,
        # such as a proxy-leg CA the TLS library would not load (BACKLOG #3090), would refuse that
        # read the same way, so it is not sent either.
        problems.append(_problem(f"token lookup-self failed: {why(exc)}"))
        return VaultTokenReading(
            required=needed,
            problems=tuple(problems),
            unexcused=tuple(unexcused),
            token_ref=token_ref,
        )
    except Exception as exc:  # Vault answered and refused, or answered in an unexpected shape
        problems.append(_problem(f"token lookup-self failed: {why(exc)}"))

    from messagefoundry.config.secretprovider import SecretProviderError
    from messagefoundry.store.keyprovider import KeyProviderError
    from messagefoundry.store.keyprovider_vault import TRANSIT_MOUNT

    foreign: tuple[str, ...] = ()
    if other_required is not None:
        try:
            foreign = tuple(dict.fromkeys(other_required()))
        except Exception as exc:  # recorded: this token was then not asked about those paths
            # The engine's own refusal of an unset key name or address is the other hop's cause,
            # which that hop's own reading names, so it is a problem here and not unexcused. Any
            # other failure, a code defect included, is unexcused, as everywhere in this probe.
            # Either way this hop never reads clean on a read that skipped the store's paths.
            fail_closed = isinstance(exc, (KeyProviderError, SecretProviderError))
            text = _why(exc) if fail_closed else why(exc)
            problems.append(
                _problem(
                    "the store hop's Vault paths could not be named, so this token was not asked "
                    f"whether it can use, export or delete the store key: {text}"
                )
            )
    admin = vault_admin_paths(needed, policies, transit_mount=TRANSIT_MOUNT, other_required=foreign)
    other_paths = tuple(p for p in foreign if p not in needed)
    transit_keys = transit_key_paths([*needed, *other_paths], transit_mount=TRANSIT_MOUNT)
    capabilities: dict[str, tuple[str, ...]] = {}
    paths = [*needed, *admin]
    try:
        answer: Any = client.sys.get_capabilities(paths=paths)
        # Vault answers each path at the top level and again under "data"; read the "data" copy.
        body = answer.get("data") if isinstance(answer, Mapping) else None
        if not isinstance(body, Mapping):
            body = answer if isinstance(answer, Mapping) else {}
        for path in paths:
            caps = body.get(path)
            if isinstance(caps, list):
                # Kept exactly as sent: a value that is not exactly a capability the engine needs,
                # or exactly "deny", counts as excess. Normalising would let "deny" plus an
                # invisible character read as deny, and so err toward a clean result.
                capabilities[path] = _strings(caps)
            else:
                # Not a network, timeout or 403 failure either: this path went unjudged.
                unjudged("an answer naming no capabilities for a path")
                problems.append(_problem(f"capabilities-self returned nothing for {path}"))
    except Exception as exc:  # Vault refused or could not be reached: reported, never raised
        problems.append(_problem(f"capabilities-self failed: {why(exc)}"))

    return VaultTokenReading(
        looked_up=looked_up,
        policies=policies,
        ttl=ttl,
        renewable=renewable,
        required=needed,
        admin_paths=admin,
        capabilities=capabilities,
        problems=tuple(problems),
        unexcused=tuple(unexcused),
        token_ref=token_ref,
        transit_keys=transit_keys,
        other_paths=other_paths,
    )


#: Modules the Vault probe imports lazily, on its own thread: at least those :func:`probe_vault`,
#: :func:`read_vault_token` and their failure classifiers import, and those the Vault clients they
#: build import. :func:`preload_vault_probe_imports` imports them.
_VAULT_PROBE_IMPORTS = (
    "messagefoundry.auth.ldap",
    "messagefoundry.config.secretprovider",
    "messagefoundry.config.secretprovider_vault",
    "messagefoundry.config.tls_policy",
    "messagefoundry.redaction",
    "messagefoundry.store.crypto_transit",
    "messagefoundry.store.keyprovider",
    "messagefoundry.store.keyprovider_vault",
    "messagefoundry.transports.rest",
    "messagefoundry.transports.strict_requests",
    "requests",
    "hvac",
    "hvac.exceptions",
)


def preload_vault_probe_imports() -> None:
    """Import, on the calling thread, every module the Vault probe imports lazily, so the startup
    preflight can do it before any probe thread starts (vault BACKLOG #4851). One that cannot be
    imported, hvac on an install without the Vault extra at least, is left for the probe, which
    meets the same failure in its own import and reports it as it always has; so a failure here
    never raises, and never aborts a start the probe would only warn on."""
    for name in _VAULT_PROBE_IMPORTS:
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001 - the probe's own import reports it
            logger.debug(
                "privilege probe: importing %s raised %s; the probe reports it",
                name,
                type(exc).__name__,
            )


def probe_vault(
    consumer: VaultConsumer, settings: ServiceSettings, *, posture: HopPosture | None = None
) -> VaultTokenReading:
    """Read the token behind one Vault consumer, with the client and paths of the provider that
    uses it. Imports lazily, as the providers do, so the command stays light without Vault.

    Each client is held to its hop's revocation rule, as the provider's own client is (vault
    BACKLOG #2983). ``settings`` supplies the hop's own attestation: the ``[secrets]`` pair for
    the connector-secret client and the ``[store]`` pair for the store client. ``posture`` is
    the instance posture, and ``None`` counts as enforcing. So the probe reaches an off-box
    ``https://`` Vault exactly where ``serve`` would, and a refusal names a setting this path
    reads."""
    kind = consumer.kind
    if kind == "kv":
        from messagefoundry.config.secretprovider_vault import (
            kv_required_capabilities,
            secrets_vault_address,
            secrets_vault_client,
            secrets_vault_token,
        )

        return read_vault_token(
            secrets_vault_token,
            secrets_vault_address,
            functools.partial(
                secrets_vault_client,
                revocation_attested=settings.secrets.vault_revocation_attested,
                revocation_reason=settings.secrets.vault_revocation_attested_reason,
                posture=posture,
            ),
            lambda: kv_required_capabilities(consumer.refs),
            other_required=functools.partial(_store_paths, settings),
        )
    from messagefoundry.store.keyprovider_vault import (
        store_vault_address,
        store_vault_client,
        store_vault_token,
    )

    store_client = functools.partial(
        store_vault_client,
        revocation_attested=settings.store.vault_revocation_attested,
        revocation_reason=settings.store.vault_revocation_attested_reason,
        posture=posture,
    )
    if kind in ("transit", "kek"):
        return read_vault_token(
            store_vault_token,
            store_vault_address,
            store_client,
            functools.partial(_store_required, kind),
        )
    # Unreachable while VaultKind has three members; a fourth must be routed here, not defaulted.
    raise ValueError(f"no Vault probe for consumer kind {kind!r}")


def _store_required(kind: str) -> Mapping[str, frozenset[str]]:
    """The paths the store consumer of ``kind`` calls, from the provider's own helper. One map for
    :func:`probe_vault` and :func:`_store_paths`, so the two cannot disagree."""
    if kind == "transit":
        from messagefoundry.store.crypto_transit import transit_cipher_required_capabilities

        return transit_cipher_required_capabilities()
    if kind == "kek":
        from messagefoundry.store.keyprovider_vault import kek_required_capabilities

        return kek_required_capabilities()
    # A new store kind must be routed here, not defaulted to the KEK's paths.
    raise ValueError(f"no store Vault paths for consumer kind {kind!r}")


def _same_vault(a: str, b: str) -> bool:
    """Whether two configured Vault addresses name one server, read as written: the scheme and
    host are compared without case, the port and path as written, a trailing slash ignored, and
    nothing is resolved. Two spellings of one server read as two, and the store's paths then go
    unasked of the other token: a residual, never a false refusal."""
    sa, sb = urlsplit(a.rstrip("/")), urlsplit(b.rstrip("/"))
    return (sa.scheme.casefold(), sa.netloc.casefold(), sa.path) == (
        sb.scheme.casefold(),
        sb.netloc.casefold(),
        sb.path,
    )


def _store_paths(settings: ServiceSettings) -> tuple[str, ...]:
    """The paths the store hop calls, when the connector-secret token talks to the same Vault;
    otherwise none. The connector-secret token is asked about them, and about their keys' control
    and export paths, so a token that never calls the store key still reads over-granted when it
    can decrypt with, export or delete it (vault BACKLOG #4851). The store consumer is the one
    :func:`~messagefoundry.privilege_check.vault_consumers` names, so the dispatch is that
    function's. Raises as the store's helpers do, for an unset address or key name."""
    from messagefoundry.privilege_check import vault_consumers

    store = next((c for c in vault_consumers(settings) if c.kind in ("kek", "transit")), None)
    if store is None:
        return ()
    from messagefoundry.config.secretprovider_vault import secrets_vault_address
    from messagefoundry.store.keyprovider_vault import store_vault_address

    # A key of the same name on another Vault is another key: asking this token about it would
    # refuse a start for a grant that reaches nothing of the store's.
    if not _same_vault(store_vault_address(), secrets_vault_address()):
        return ()
    return tuple(_store_required(store.kind))


def read_ldap_bind(settings: ServiceSettings, posture: HopPosture | None) -> BindAccountReading:
    """Build the AD authenticator with the arguments ``AuthService`` gives it and read its bind
    account. The bind password resolves through ``[secrets]`` as it does under ``serve``, except
    that a Vault-held password is read only with the token in ``MEFOR_SECRETS_VAULT_TOKEN`` from the
    Vault in ``MEFOR_SECRETS_VAULT_ADDR``, never ones hvac would substitute. Any failure comes back in ``problem``; this never raises."""
    from messagefoundry.auth.ldap import BindAccountReading, LdapAuthenticator
    from messagefoundry.config.secretprovider import resolve_secret_provider
    from messagefoundry.config.settings import SecurityEnforcement

    try:
        if settings.auth.ad_bind_password_secret and settings.secrets.provider == "vault":
            from messagefoundry.config.secretprovider_vault import (
                secrets_vault_address,
                secrets_vault_token,
            )

            # Refuse before any read when the engine's token or address is unset, so hvac never
            # substitutes VAULT_TOKEN, or sends the engine's token to VAULT_ADDR. No bind is made
            # either way; asking both names both in one run.
            unset = _unset(secrets_vault_token, secrets_vault_address)
            if unset:
                return BindAccountReading(
                    None,
                    problem=_problem("AD bind probe not run: " + "; ".join(unset)),
                    bound=False,
                )
        authenticator = LdapAuthenticator(
            settings.auth,
            secret_provider=resolve_secret_provider(settings.secrets, posture=posture),
            enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
            hop_posture=posture,  # BACKLOG #2193: the LDAPS revocation guard, as AuthService passes
        )
    except Exception as exc:  # no extra, no CA file, an unset token: reported, never raised
        return BindAccountReading(
            None, problem=_problem(f"AD bind probe not run: {_ad_why(exc)}"), bound=False
        )
    try:
        return authenticator.read_bind_account()
    except Exception as exc:  # the bind itself failed: reported, never raised
        return BindAccountReading(
            None, problem=_problem(f"AD bind probe: {_ad_why(exc)}"), bound=False
        )
