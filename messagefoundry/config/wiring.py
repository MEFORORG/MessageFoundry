# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Code-first wiring: declare **Connections** and decorate **Router**/**Handler** functions.

A config module (loaded from a directory via :func:`load_config`) declares named inbound/outbound
**Connections** and registers Router/Handler scripts — wired by name, with no enclosing "channel"
object::

    from messagefoundry import inbound, outbound, router, handler, Send, MLLP, File

    inbound("IB_Test_ADT", MLLP(port=2575), router="adt_router")
    outbound("FILE-OUT_Test_ADT", File(directory="./out/adt"))

    @router("adt_router")
    def route(msg):
        return ["archive"] if msg["MSH-9.1"] == "ADT" else []   # [] -> logged UNROUTED

    @handler("archive")
    def handle(msg):
        if msg["MSH-9.2"] not in ("A01", "A04", "A08"):
            return None                                          # None -> logged FILTERED
        msg["MSH-3"] = "FOUNDRY"
        return Send("FILE-OUT_Test_ADT", msg)

This module only **declares** the graph (the registry); running it (inbound → router → handlers →
outbox → ACK) is the engine's job. Routers/Handlers are pure: they return where a message goes,
they never do network I/O (the outbox worker delivers, preserving at-least-once).
"""

from __future__ import annotations

import ast
import base64
import binascii
import builtins
import decimal
import dis
import errno
import fractions
import functools
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import inspect
import io
import ipaddress
import itertools
import json
import logging
import math
import ntpath
import numbers
import operator
import os
import re
import stat
import sys
import threading
import tokenize
import traceback
import urllib.parse
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from signal import SIGINT, default_int_handler, getsignal
from types import (
    CodeType,
    FunctionType,
    MappingProxyType,
    MemberDescriptorType,
    MethodType,
    ModuleType,
)
from typing import TYPE_CHECKING, Any, Final, Literal, NamedTuple, NoReturn, TypeIs, cast

from pydantic import TypeAdapter, ValidationError

from messagefoundry import win32_sid
from messagefoundry.author_output import author_code_stdout
from messagefoundry.config.code_sets import (
    CODESETS_DIR_NAME,
    CodeSet,
    CodeSetError,
    code_sets_from_files,
    is_code_set_name,
)
from messagefoundry.config.code_sets import (
    activated as _code_sets_activated,
)
from messagefoundry.config.code_sets import (
    code_set as _resolve_code_set,
)
from messagefoundry.config.models import (
    DEFAULT_DB_CONNECT_TIMEOUT,
    AckAfter,
    AckMode,
    BatchConfig,
    BuildupThreshold,
    ConnectorType,
    ContentType,
    InternalErrorPolicy,
    OrderingMode,
    Priority,
    RetryPolicy,
    Schedule,
    StallThreshold,
    Validation,
    _check_cleartext_acceptance,
    _check_hop_attestation,
    _check_revocation_attestation,
    bool_setting,
    check_attested_and_accepted,
    check_db_connect_timeout,
    flag_from_settings,
    refuse_listener_tls,
    remote_file_protocol,
    require_flag,
    require_hop_reason,
)
from messagefoundry.config.send_snapshot import snapshot_on_send_active
from messagefoundry.config.snapshot import (
    _UNREACHABLE_WINERRORS,
    ConfigDirMissing,
    ConfigSnapshot,
    _is_module_rel,
    config_py_files,
    is_missing_directory,
    read_config_snapshot,
    unreadable_text,
)
from messagefoundry.connection_names import (
    CONNECTION_NAME_PATTERN,
    db_lookup_record_name,
    fhir_lookup_record_name,
    inbound_record_name,
    is_connection_name,
    reference_record_name,
)
from messagefoundry.controlchars import (
    has_lone_surrogate,
    scrub_control_chars,
    scrub_log_argument,
)
from messagefoundry.credential import QUALIFIED_CERT_NAME, unmatchable_san_reason
from messagefoundry.exception_origin import (
    exception_chain,
    raise_statement_file,
    raised_only_by_the_engine,
    worded_by_the_engine,
)
from messagefoundry.hostlist import bracketed_host_refusal, host_is_bracketed
from messagefoundry.parsing.message import Message, RawMessage, snapshot_payload
from messagefoundry.redaction import (
    _BUILTIN_EXC_RENDERS,
    REFUSAL_LOG_LIMIT,
    _class_attribute,
    safe_exc,
    safe_name,
)
from messagefoundry.secretscrub import (
    _QUERY_NAME_SEPARATORS,
    _QUERY_NOT_CREDENTIAL_TAILS,
    _SEGMENT_SEPARATORS,
    CREDENTIAL_PLACEHOLDER,
    _base_name,
    _is_credential_param,
    credential_query_params,
    has_credential_like_segment,
    scrub_credentials,
)
from messagefoundry.urlscreen import HTTP_DEFAULT_PORTS

if TYPE_CHECKING:
    from messagefoundry.auth.anchor_path import WinSecurity

__all__ = [
    "ConnectionSpec",
    "MLLP",
    "Tcp",
    "X12",
    "Http",
    "File",
    "Timer",
    "Loopback",
    "PassThrough",
    "Rest",
    "Direct",
    "FHIR",
    "DICOM",
    "DICOMweb",
    "Database",
    "DatabasePoll",
    "Soap",
    "Sftp",
    "Ftp",
    "Send",
    "SetState",
    "SetMeta",
    "EnvRef",
    "env",
    "CodeSet",
    "code_set",
    "Reference",
    "FileRef",
    "DatabaseRef",
    "ReferenceSpec",
    "ReferenceSourceSpec",
    "resolve_env_settings",
    "unprovisioned_env_settings",
    "guarding_with_env_values",
    "guarded_env_values",
    "referenced_env_keys",
    "connector_secret_env_values",
    "display_settings",
    "redacted_settings",
    "InboundConnection",
    "OutboundConnection",
    "Registry",
    "WiringError",
    "ConfigDirUnlistable",
    "PortConflictError",
    "StateKeyError",
    "API_LISTENER_LABEL",
    "inbound_binding_conflicts",
    "resolved_encoding_problems",
    "resolve_listener_binding",
    "bindings_overlap",
    "Diagnostic",
    "inbound",
    "outbound",
    "build_inbound_connection",
    "build_outbound_connection",
    "parse_env_setting",
    "router",
    "handler",
    "HandlerAccepts",
    "message_type_of",
    "MessageTypeError",
    "config_py_files",
    "config_source_trust_paths",
    "assert_trusted_start_paths",
    "install_trust_paths",
    "untrusted_install_paths",
    "load_config",
    "validate_config",
    "accepted_cleartext_hops",
    "ech_cleartext_sidecar_hops",
    "UNRESOLVED_ECH_SIDECAR",
    "listener_trusted_proxy_hops",
    "UNRESOLVED_LISTENER_PROXIES",
    "expiry_relaxed_hops",
    "hostname_unchecked_hops",
    "path_form_fhir_updates",
    "UNRESOLVED_UPDATE_URL_FORM",
    "path_form_fhir_updates_without_if_match",
    "query_credential_hops",
    "revocation_attested_hops",
    "odbc_hops",
    "unverified_generic_db_hops",
    "refused_generic_db_drivers",
    "POSSIBLY_GENERIC_DB_HOP",
    "UNRESOLVED_DRIVER_REASON",
    "REFUSED_DRIVER_REASON",
    "UNRESOLVED_REFUSED_DRIVER_REASON",
    "overbroad_smart_scopes",
    "OAuthRequestAdvisories",
    "oauth_request_advisories",
    "static_credential_db_hops",
]

_logger = logging.getLogger(__name__)


class WiringError(ValueError):
    """A connection/router/handler was declared wrong, or references something missing."""


class ConfigDirUnlistable(WiringError):
    """A load refused because the config directory itself could not be read, for a reason other
    than its being missing: at least a share Windows cannot reach, a folder this account cannot
    list, and one that lists while ``Path.is_dir`` says no. Its own type, so a reload audits it as
    ``unreadable``, as it audits the engine's own check of the target, not as a config to fix
    (vault BACKLOG #5248). Still a ``WiringError``, so every caller that refuses a bad config
    refuses this one the same way."""


class PortConflictError(WiringError):
    """Two inbound listeners — or a listener and a reserved service binding (the API listener) — want
    the same ``(host, port)``.

    A subclass of :class:`WiringError`, so every existing handler keeps working: the API still maps it
    to 422, ``messagefoundry check`` still reports it, and the runner's ADR 0031 per-connection
    isolation still records the offending inbound as failed (the engine comes up DEGRADED rather than
    aborting). Callers that care can still catch the conflict specifically."""


class StateKeyError(WiringError):
    """A :class:`SetState` ``namespace`` or ``key`` that some store backend could not hold exactly.

    A subclass of :class:`WiringError`, so a Handler fault still reaches every existing handler of
    that error unchanged. The message names the field and the rule, never the text: a state key is
    often an MRN."""


@dataclass(frozen=True)
class Diagnostic:
    """One config problem, for tools (e.g. the IDE Problems panel) that want all errors at once."""

    message: str
    file: str | None = None
    severity: str = "error"


@dataclass(frozen=True)
class ConnectionSpec:
    """The transport bits of a Connection (type + settings); the logic lives in Router/Handler."""

    type: ConnectorType
    settings: dict[str, Any]


# --- environment-specific values (DEV/PROD) ----------------------------------

#: Sentinel for "no default" so ``env("k", default=None)`` (a deliberate None) is distinguishable
#: from "unset" (which makes a missing value a hard load error).
_UNSET: Any = object()


@dataclass(frozen=True)
class EnvRef:
    """A reference to an environment-specific value (e.g. a downstream host that differs DEV vs PROD).

    The graph carries the *reference*; the engine resolves it against the running instance's
    environment values when it builds the connector. One graph therefore runs in every environment,
    and a referenced-but-undefined value fails **loud** at load/promote rather than silently
    becoming a blank host (the classic Mirth ``${key}`` footgun). Authored via :func:`env`."""

    key: str
    default: Any = _UNSET
    cast: Callable[[Any], Any] | None = None

    def __post_init__(self) -> None:
        # By type where it is not text: built directly, a table here can carry a default=.
        name = repr(self.key) if isinstance(self.key, str) else f"<{type(self.key).__name__}>"
        # vault BACKLOG #2519: resolve_env_settings resolves one link and hands a default over
        # unchanged, so a reference inside a default is never resolved, even with its key set, and
        # the connector would get it with its own default= inside. Refused here because at least
        # env(), parse_env_setting and _ftp_protocol construct through this, and ahead of the bool
        # read so a chain with a bool cast gets this message. The scan stops at
        # _MAX_ENVREF_SCAN_DEPTH, so a reference nested deeper is not seen here; on a list setting
        # _reject_envref_in_lists reads one level further.
        if _contains_envref(self.default):
            raise WiringError(
                f"env reference {name} has an env() reference inside its default= (value "
                "withheld) - only one link is resolved, so that inner reference would reach the "
                "connector unresolved, with any default= of its own. Give the outer env() a static "
                "default. A table with an env key and no other key but default or cast counts as a "
                "reference here, even as a real header table, because connections.toml spells the "
                "two alike."
            )
        # vault BACKLOG #3138: the builtin ``bool`` is the wrong cast for an environment value. Every
        # ``MEFOR_VALUE_*`` variable is text, and ``bool("false")``/``bool("0")`` are True, so
        # ``env("x", cast=bool)`` used to turn "false" into True on a ``tls_allow_expired`` or a
        # ``trust_server_certificate``, silently. Swap in the strict spelling cast here rather than
        # only in :func:`env`, so an ``EnvRef`` built directly is held to the same reading. Frozen, so
        # ``object.__setattr__``; ``_cast_bool`` is defined below and only looked up at call time.
        if self.cast is bool:
            object.__setattr__(self, "cast", _cast_bool)
        # vault BACKLOG #1650: the builtin ``int`` reads a TOML ``true`` in ``environments/<env>.toml``
        # as 1 and ``2575.9`` as 2575, so ``env("p", cast=int)`` built a port nobody wrote, and the
        # connector's own check saw only the cast's result. The same swap, for the same reason.
        elif self.cast is int:
            object.__setattr__(self, "cast", _cast_int)
        # The builtin ``float`` reads a TOML ``true`` as 1.0 the same way.
        elif self.cast is float:
            object.__setattr__(self, "cast", _cast_float)
        # Some other numeric builtins and number types (``abs``, ``round``, ``decimal.Decimal``) read
        # a TOML ``true`` as 1 the same way, so those named in _NUMERIC_BUILTIN_FUNCTIONS, and
        # classes with one of _NUMBER_TYPES in their MRO, get a bool refused ahead of them. Both
        # lists are partial.
        elif self.cast is not None and _is_numeric_builtin_cast(self.cast):
            object.__setattr__(self, "cast", _bool_refusing_cast(self.cast))
        # A default is never cast at resolve time, so ``default="false"`` would reach the connector
        # as text and read True there. Read it strictly here, once, on both routes: ``connections.toml``
        # hands in ``_cast_bool`` itself. ``None`` stays a deliberate None. The value is withheld for
        # the reason ``_cast_bool`` gives.
        if self.cast is _cast_bool and self.default is not _UNSET and self.default is not None:
            object.__setattr__(
                self,
                "default",
                _strict_bool_default(self.default, f"env reference {name} with a bool cast"),
            )

    def __repr__(self) -> str:
        # The generated repr printed the ``_UNSET`` sentinel and a function cast by address, which
        # changes every run (vault BACKLOG #3234 item 3). Name both instead, so the text is stable.
        default = "<unset>" if self.default is _UNSET else repr(self.default)
        cast = None if self.cast is None else _cast_name(self.cast)
        return f"EnvRef(key={self.key!r}, default={default}, cast={cast})"


def _strict_bool_default(default: Any, subject: str) -> bool:
    """An ``env()`` ``default=`` read with the strict spelling cast, or a :class:`WiringError` naming
    ``subject`` with the value withheld, for the reason ``_cast_bool`` gives. A default is never cast
    at resolve time, so each place that needs one read strictly reads it here, once, when the
    reference is made."""
    try:
        return _cast_bool(default)
    except ValueError:
        raise WiringError(
            f"{subject}: default= is not a boolean "
            f"({', '.join(sorted(_BOOL_SPELLINGS))}, or True/False; value withheld)"
        ) from None


def _cast_name(cast: Callable[[Any], Any]) -> str:
    """How a cast is named to an operator: its ``__name__``, else its type's. Never its address."""
    return getattr(cast, "__name__", None) or type(cast).__name__


def env(key: str, *, default: Any = _UNSET, cast: Callable[[Any], Any] | None = None) -> EnvRef:
    """Reference an environment-specific value, resolved per running instance (DEV/PROD).

    Use it inside a connection spec for anything that differs by environment — a downstream peer,
    a path, a credential::

        outbound("OB_EPIC_ADT", MLLP(host=env("epic_host"), port=env("epic_port", cast=int)))

    Values come from the instance's environment: ``environments/<env>.toml`` (non-secrets, versioned)
    overlaid with ``MEFOR_VALUE_<KEY>`` env vars (secrets). A referenced key with no value and no
    ``default`` makes the engine refuse to load/promote that graph — never a silent blank.

    The key is matched case-insensitively (lower-cased here, as it is on the value side), so
    ``env("EPIC_HOST")``, the file key ``epic_host``, and ``MEFOR_VALUE_EPIC_HOST`` all line up.

    ``cast=bool`` means the strict boolean reading, the same one ``connections.toml``'s
    ``cast = "bool"`` gets (vault BACKLOG #3138): ``true``/``1``/``yes``/``on`` read True,
    ``false``/``0``/``no``/``off`` read False, case-insensitively, and any other value is refused at
    resolve time naming the setting and the key. A TOML ``true``/``false`` (or ``1``/``0``) from
    ``environments/<env>.toml`` passes through. The builtin ``bool`` would read every non-empty
    string as True. A ``default=`` with ``cast=bool`` is read the same way when the reference is
    made, and an unreadable one is refused then. ``cast=int`` means a strict whole-number reading
    (vault BACKLOG #1650, :func:`_cast_int`), and ``cast=float`` a strict finite-number reading
    (:func:`_cast_float`). At least ``abs`` and ``round`` among the numeric builtins, and a number
    type such as ``decimal.Decimal``, refuse a TOML bool read from the environment
    (:func:`_is_numeric_builtin_cast` says which). A ``default=`` is neither cast nor checked by
    that refusal, so ``env("p", cast=Decimal, default=True)`` with the key unset returns ``True``,
    and a number subclass such as ``class Port(int)`` is refused only a bool, so it still cuts
    ``2575.9`` to 2575. The builtin list is partial, so at least
    ``math.sqrt`` and ``operator.neg`` still read ``true`` as 1. Any other callable runs as given, on the
    environment value as it arrives, a TOML bool included, so ``cast=lambda v: int(v)`` still
    reads ``true`` as 1; the connector's own check sees only what the cast returned. On a boolean
    setting (a factory parameter annotated ``bool``, a composer's ``enabled``, or ``Ftp``'s ``tls``),
    the result is then read the same strict way, so an uncast or ``str``-cast ``env()`` there cannot
    hand the connector the text ``"false"`` (vault BACKLOG #3234). A cast that itself returns a ``bool`` is trusted:
    ``cast=lambda s: bool(s)`` still keeps the builtin's trap.

    A ``default=`` may not hold another reference, directly or inside a table or list: only one link
    is resolved, so :class:`EnvRef` refuses it when the reference is made, down to its scan's depth
    (vault BACKLOG #2519)."""
    return EnvRef(key=key.lower(), default=default, cast=cast)


#: The spellings a ``cast = "bool"`` environment value may carry, case-folded. An operator writes a
#: boolean into ``environments/<env>.toml`` or a ``MEFOR_VALUE_*`` variable as TEXT, and each of these
#: reads unambiguously as one side or the other in a config file.
_BOOL_SPELLINGS: dict[str, bool] = {
    "true": True,
    "1": True,
    "yes": True,
    "on": True,
    "false": False,
    "0": False,
    "no": False,
    "off": False,
}


def _cast_bool(raw: Any) -> bool:
    """Parse an environment value's boolean spelling — the ``cast = "bool"`` named cast (ADR 0007).

    It is also what a code-first ``env(..., cast=bool)`` runs: :class:`EnvRef` swaps the builtin
    ``bool`` for it (vault BACKLOG #3138), so the two authoring routes read one value one way.

    The builtin ``bool`` cannot do this job. An environment value arrives as a **string**, and
    ``bool(str)`` is true for every non-empty one, so ``MEFOR_VALUE_X=false`` (and ``0``/``no``/``off``)
    would resolve to ``True`` — the inverse of what the operator wrote, silently, with only an unset or
    empty value ever reading as ``False``. Recognize the spellings instead, and refuse an unrecognized
    one rather than guessing a side.

    A value that is already a ``bool`` passes through: ``environments/<env>.toml`` is TOML, so a native
    ``flag = true`` reaches here typed, and re-parsing it would be the same mistake in reverse. The
    integers ``0``/``1`` are taken for the same reason — TOML types ``flag = 1`` as an ``int`` and the
    strings ``"0"``/``"1"`` are already accepted, so refusing only the typed form would be an arbitrary
    seam. Any other int (``2``, ``-1``) has no unambiguous reading and raises.

    Raises ``ValueError`` — what every cast call site catches, so the failure is batched and
    redacted by :func:`resolve_env_settings` rather than propagating raw. See the raise below for why
    the message must not name the value."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        spelled = _BOOL_SPELLINGS.get(raw.strip().lower())
        if spelled is not None:
            return spelled
    if isinstance(raw, int) and raw in (0, 1):
        return raw == 1
    # NEVER put ``raw`` in this message, and do not rely on the caller to strip it. The value can be a
    # store password or a connector key, and ``resolve_env_settings`` renders only ``type(exc).__name__``
    # -- so a value included here would be dropped TODAY, but by that handler's choice rather than by
    # anything here. That is one edit away from being false: the same value used to leak twice from that
    # block, once from its own f-string and once from inside ``int``'s "invalid literal for int() with
    # base 10: '<value>'", and BACKLOG #1183 had to remove both halves. Keeping the value out at the
    # source makes the invariant hold whatever the handler renders later.
    raise ValueError(f"not one of {', '.join(sorted(_BOOL_SPELLINGS))} (value withheld)")


# ``resolve_env_settings`` builds its operator diagnostic from the cast's ``__name__`` ("value is not a
# valid <name>"), so this has to read as the cast the operator actually wrote in ``connections.toml`` —
# "not a valid bool" — rather than naming this private helper.
_cast_bool.__name__ = "bool"


def _cast_int(raw: Any) -> int:
    """Read an environment value as a whole number: the ``cast = "int"`` named cast, and what a
    code-first ``env(..., cast=int)`` runs, since :class:`EnvRef` swaps the builtin ``int`` for it
    (vault BACKLOG #1650).

    The builtin turns ``True`` into 1 and ``2575.9`` into 2575. ``environments/<env>.toml`` is TOML,
    so either one reaches a cast typed, and a port read that way would have dialled a port nobody
    named. So a bool is refused, ``False`` as well as ``True``, and so is a number that is not whole
    or not finite. Text is read by ``int()``, as before. An integer passes, and so does another
    number that is whole, such as ``2575.0`` or ``Decimal("2575")``. Anything else is refused.

    Raises ``ValueError`` with the value withheld, by the rule :func:`_cast_bool` states, outside the
    handler, so ``int()``'s own message, which quotes the value, is not left on ``__context__``."""
    reason: str
    if isinstance(raw, bool):
        reason = "a bool is not a whole number"
    elif isinstance(raw, str):
        try:
            return int(raw)
        except ValueError:
            reason = "text must be a whole number in digits"
    elif isinstance(raw, numbers.Integral):
        return operator.index(raw)
    elif isinstance(raw, numbers.Number):
        number: Any = raw  # numbers.Number promises no int(); a complex makes it raise TypeError
        try:
            whole: int = int(number)
        except (TypeError, ValueError, OverflowError):
            reason = "not a finite real number"
        else:
            if whole == number:
                return whole
            reason = "not a whole number, and int() would truncate it"
    else:
        reason = f"a {type(raw).__name__} is not a number or text"
    raise ValueError(f"{reason} (value withheld)")


# Named "int" for the reason ``_cast_bool`` is named "bool": the resolver's message names the cast.
_cast_int.__name__ = "int"


def _cast_float(raw: Any) -> float:
    """Read an environment value as a number: the ``cast = "float"`` named cast, and what a
    code-first ``env(..., cast=float)`` runs, since :class:`EnvRef` swaps the builtin ``float`` for
    it (vault BACKLOG #1650).

    The builtin turns ``True`` into 1.0, and a TOML ``true`` in ``environments/<env>.toml`` reaches
    the cast typed. It also takes ``"nan"`` and ``"inf"``, and rounds ``"1e-400"`` to 0.0, so a
    float cap read through the cast could turn off from a value nobody wrote as zero. So the value
    is read by the rule ``transports.base.float_setting`` holds, which refuses each of those with a
    ``ValueError`` that withholds the value, by the rule :func:`_cast_bool` states."""
    from messagefoundry.transports.base import float_setting

    return float_setting(raw, knob="value", transport="env()")


# Named "float" for the reason ``_cast_bool`` is named "bool".
_cast_float.__name__ = "float"


#: Numeric builtins that read a bool as the number 1 or 0. A number TYPE is matched by
#: :func:`_is_numeric_builtin_cast` against :data:`_NUMBER_TYPES` instead.
_NUMERIC_BUILTIN_FUNCTIONS: Final = (
    abs,
    round,
    math.floor,
    math.ceil,
    math.trunc,
    math.fabs,
    operator.index,
)

#: Number types that read a bool as the number 1 or 0. A cast class with one of these in its MRO
#: counts, so ``class Port(int)`` and ``enum.IntEnum`` are refused a bool. ``numbers.Number`` is
#: here for a class that inherits it; a type only REGISTERED with it, such as ``numpy.int64``, is
#: not in its MRO and is not matched.
_NUMBER_TYPES: Final = (int, float, complex, decimal.Decimal, fractions.Fraction, numbers.Number)

#: ``type``'s own MRO reader. A metaclass cannot replace it, and reading it runs no author code.
_READ_MRO: Final = type.__dict__["__mro__"].__get__


def _is_numeric_builtin_cast(cast: Callable[[Any], Any] | None) -> bool:
    """Whether ``cast`` is a numeric builtin or a number type, other than the ``int``, ``float`` and
    ``bool`` that :class:`EnvRef` swaps for its own reads. Each reads a TOML ``true`` as 1 (vault
    BACKLOG #1650).

    No author code runs here and nothing is hashed, since an author's cast need not be hashable.
    ``type(cast)`` reads the object's own type, never an author ``__class__``, and
    ``issubclass(..., type)`` against the exact ``type`` compares MROs without a hook. Every
    comparison is by identity, since an equality test would run a metaclass ``__eq__``. Returns
    ``bool``, not ``TypeIs``: a False result says nothing about whether ``cast`` is None."""
    if issubclass(type(cast), type):
        if any(cast is own for own in (bool, int, float)):
            return False
        return any(base is known for base in _READ_MRO(cast) for known in _NUMBER_TYPES)
    return any(cast is known for known in _NUMERIC_BUILTIN_FUNCTIONS)


class _bool_refusing_cast:  # noqa: N801 -- read as the function it stands in for
    """``cast`` with a bool refused ahead of it, by the rule :func:`_cast_int` holds, value
    withheld. Equal when the casts are, so two references written with one cast still compare
    equal; no cache, which would keep a config module's own number class alive past a reload."""

    def __init__(self, cast: Callable[[Any], Any]) -> None:
        self.cast = cast
        # Named as the cast the author wrote, for the reason ``_cast_bool`` is named "bool".
        self.__name__ = _cast_name(cast)

    def __call__(self, raw: Any) -> Any:
        if isinstance(raw, bool):
            raise ValueError("a bool is not a number (value withheld)")
        return self.cast(raw)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _bool_refusing_cast) and other.cast is self.cast

    def __hash__(self) -> int:
        return id(self.cast)


#: Named casts a ``connections.toml`` env-ref may request (ADR 0007). A data file/GUI can't author an
#: arbitrary Python callable the way :func:`env` can, so the file form is restricted to these — and
#: ``int`` is the only cast used across the migration estate today.
_NAMED_CASTS: dict[str, Callable[[Any], Any]] = {
    "int": _cast_int,
    "float": _cast_float,
    "bool": _cast_bool,
    "str": str,
}

#: The only keys an env-ref inline table may carry (the inverse of :func:`display_settings`).
_ENVREF_KEYS = frozenset({"env", "default", "cast"})


def _is_env_marker(value: Any) -> TypeIs[dict[str, Any]]:
    """Is ``value`` a ``connections.toml`` env-ref inline table -- ``{env = "k", default = "..."}``?

    Factored out of :func:`parse_env_setting` so the nested-reference refusals test the SAME predicate
    the decoder does. The two used to be one expression in one place; once other callers needed it
    (:func:`_is_nested_envref`, :func:`_redact_header_value`), a copy would have been free to drift,
    and a drifted copy fails open -- it stops recognizing a marker the decoder still recognizes, and
    the refusal goes quiet.

    It returns ``TypeIs`` rather than ``bool`` so a caller holding an ``object`` can index the marker
    it just recognized. The alternative was a second ``isinstance(value, dict)`` at each such call --
    redundant to this predicate, and a standing invitation for a reader to treat it as a real second
    condition and widen this one to match."""
    return isinstance(value, dict) and "env" in value and set(value) <= _ENVREF_KEYS


def _is_nested_envref(value: Any) -> bool:
    """Either shape a nested ``env()`` reference arrives in, since both have to be refused.

    Code-first authoring gives an :class:`EnvRef` instance. ``connections.toml`` gives a RAW
    ``{"env": ..., "default": ...}`` dict, because :func:`parse_env_setting` decodes only top-level
    values and does not descend into a nested table -- so an ``isinstance(..., EnvRef)`` test alone
    would refuse the code-first surface while the TOML one still shipped the default to the partner."""
    return isinstance(value, EnvRef) or _is_env_marker(value)


def _envref_label(value: Any) -> str:
    """Name a nested reference in an operator message WITHOUT echoing its ``default``.

    ``str()`` on an :class:`EnvRef` renders the whole dataclass, ``default=`` and all, and on the raw
    marker the whole dict. So a refusal that builds its text by stringifying the offender MOVES the
    leak into the operator log, ``messagefoundry check`` output and the support bundle rather than
    closing it -- the shape BACKLOG #1183 is about. Only the env KEY is ever named."""
    key = value.key if isinstance(value, EnvRef) else value.get("env")
    # A raw marker can hold a table in this slot, and that table can carry a default=.
    return f"env({key!r})" if isinstance(key, str) else f"env(<{type(key).__name__}>)"


#: How far into a value :func:`_contains_envref` looks, for a header value or an ``env()`` default.
#: The cap exists so a self-referential structure ends, not because a legitimate table is ever
#: deep. The walk keeps no visited set, so its cost on such a structure still grows with fan-out.
_MAX_ENVREF_SCAN_DEPTH = 6


def _contains_envref(value: Any, depth: int = 0) -> bool:
    """Does ``value`` hold an ``env()`` reference anywhere a ``str()`` of it would expose?

    A TOP-LEVEL scan is not enough. ``str(v)`` renders a container whole, so a marker one level down
    lands on the wire with its ``default`` inside it exactly as a bare one does. Measured before this
    scan existed: ``X-Partner-Key = [ { env = "partner_key", default = "..." } ]`` in a
    ``connections.toml`` headers table built clean and sent
    ``[{'env': 'partner_key', 'default': '...'}]`` to the partner; a sub-table did the same.

    Non-reference structure is left alone -- this looks for references, not for nesting, so an
    ordinary list or table under a header value is still the author's business."""
    if _is_nested_envref(value):
        return True
    if depth >= _MAX_ENVREF_SCAN_DEPTH:
        return False
    if isinstance(value, Mapping):
        return any(
            _contains_envref(k, depth + 1) or _contains_envref(v, depth + 1)
            for k, v in value.items()
        )
    # str/bytes are Sequences and must not be walked -- they contain no references and recursing a
    # string yields its characters forever.
    if isinstance(value, list | tuple | set | frozenset):
        return any(_contains_envref(item, depth + 1) for item in value)
    return False


def _check_tls_ca_file(factory: str, value: Any, *, unread: str | None = None) -> None:
    """Refuse a ``tls_ca_file`` that reads as a pin but pins nothing (BACKLOG #1180).

    Every connector that reads the key treats a blank value as unset, so a blank literal would look
    pinned in review while the hop falls back to the instance ``[tls]`` anchor or the OS store. An
    ``env()`` reference resolves later, so :func:`resolve_env_settings` refuses a blank RESOLVED
    value (vault BACKLOG #2370). ``unread`` names
    why this connection would never read the CA at all, such as plain FTP.

    Raises ``ValueError`` rather than :class:`WiringError`, so ``connections_file._build_spec`` adds
    the connection and file to the message; it re-raises a ``WiringError`` verbatim."""
    if value is None:
        return
    if isinstance(value, str) and not value.strip():
        raise ValueError(
            f"{factory} tls_ca_file is blank. A blank value pins nothing, so the hop would trust "
            "what it trusts with the setting unset; omit it, or name the CA's PEM file."
        )
    if unread is not None:
        raise ValueError(f"{factory} tls_ca_file would never be read: {unread}.")


def _check_tls_ca_pin(factory: str, pin: Any, ca: Any) -> None:
    """Refuse a ``tls_ca_pin`` that is malformed or that nothing would check (vault BACKLOG #2371).

    The pin is the SHA-256 of ``tls_ca_file``; ``auth/trust_anchors.py``, module item 9, says when
    the engine checks it. A literal is refused here if it is blank or ``parse_anchor_pin`` refuses
    it (a malformed digest, or a digest prefix the release does not support, BACKLOG #3425), so
    ``messagefoundry check`` and a dry run catch it; an ``env()`` value is checked once it resolves.
    With no ``tls_ca_file`` there is nothing to check, so the config would read as pinned while
    nothing is. :meth:`Registry.dialling_pin_problems` refuses a pin whose hop never reads the CA,
    once a token hop can no longer be composed on. Raises ``ValueError`` for the reason
    :func:`_check_tls_ca_file` does."""
    if pin is None:
        return
    if isinstance(pin, str):
        from messagefoundry.auth.trust_anchors import TrustAnchorError, parse_anchor_pin
        from messagefoundry.config.settings import refuse_a_blank_anchor_pin

        refuse_a_blank_anchor_pin(pin, f"{factory} tls_ca_pin")
        try:
            parse_anchor_pin(pin)
        except TrustAnchorError as exc:
            raise ValueError(f"{factory} tls_ca_pin: {exc}") from exc
    if ca is None or (isinstance(ca, str) and not ca.strip()):
        raise ValueError(
            f"{factory} tls_ca_pin is set without a tls_ca_file, so nothing would check it. It "
            "pins the connection's tls_ca_file. Remove it, or set tls_ca_file"
        )


def _reject_envref_headers(factory: str, headers: Any) -> None:
    """Refuse an ``env()`` reference inside a ``headers`` table (BACKLOG #1649).

    Nested settings are NOT env-resolved: :func:`resolve_env_settings` walks only the TOP level, which
    is the same ruling :func:`_hoist_body_secrets` and :func:`_reject_envref_odbc_params` are built on.
    So an ``env()`` inside ``headers`` reaches the connector unresolved and every ``_build_headers``
    does ``str(v)`` on it -- putting the reference's ``repr``, ``default=`` and all, on the wire to the
    partner. Fail loud at authoring instead, pointing at the typed credential fields, which ARE
    env-resolved and secret-redacted. Measured on ``Rest`` before this guard existed:
    ``{'env': 'acme_key', 'default': 'FALLBACK-SECRET'}`` arrived as the header value, stringified.

    BOTH AXES OF THE TABLE ARE SCANNED, because every ``_build_headers`` does ``str(k)`` as well as
    ``str(v)`` -- names land on the wire exactly as values do. A value-shaped scan alone left
    ``headers={env("hdr_name", default=...): "static"}`` building clean and sent the dataclass repr as
    the header NAME. Only an :class:`EnvRef` can sit in the key position (the raw marker is a dict and
    a dict is unhashable), but the predicate is asked rather than assumed, so the two axes cannot drift.

    A REFERENCE STANDING FOR THE WHOLE TABLE IS NOT NESTED AND STAYS SUPPORTED.
    ``Rest(headers=env("all_headers"))`` -- and the ``connections.toml`` spelling
    ``headers = { env = "all_headers" }``, which :func:`parse_env_setting` decodes into an
    :class:`EnvRef` because it IS a top-level settings value -- put the reference where
    :func:`resolve_env_settings` does reach it, and it resolves to the real table before the connector
    runs. Measured: ``resolve_env_settings({"headers": env("all_headers")}, ...)`` returns the table.
    Only a reference INSIDE the table is unresolvable, so only that is refused. Such a reference's
    own ``default=`` is what an unset key resolves to, handed to the connector unchanged, so it is
    held to this function's table rule: a default that is not a table is refused, and one that is
    is checked as a literal table would be (BACKLOG #5328). An ``env()`` inside a default is also
    refused when the reference is made, in :class:`EnvRef`.

    A non-mapping ``headers`` is refused here too, not merely skipped. ``connections.toml`` is untyped
    input, so ``headers = "not-a-table"`` reaches this function; iterating it raises ``AttributeError``,
    which :func:`~messagefoundry.config.connections_file._build_spec` does not catch (it catches
    :class:`WiringError` and ``TypeError``/``ValueError``), so the operator would get an internal
    traceback where every other malformed setting in that loader gives a configuration error.
    :func:`_hoist_body_secrets` raises :class:`WiringError` on the same input and this matches it.
    Neither error names the connection or the file: ``_build_spec`` re-raises a ``WiringError``
    verbatim rather than prefixing its ``where``, which is true of every factory-level refusal here
    and is not fixed by this function.

    This refuses rather than resolves, which is the row's other option. Recursive resolution would have
    to reach into every nested settings shape and would undercut the top-level-only ruling the two
    functions named above already depend on."""
    if headers is None:
        return
    if isinstance(headers, EnvRef):
        # The default is held to the table rule (BACKLOG #5328); None is no headers, as a literal is.
        default = headers.default
        if default is _UNSET or default is None:
            return
        # A dict, the one table type every connector's header builder sends.
        if not isinstance(default, dict):
            raise WiringError(
                f"{factory} headers is an env() reference whose default= is not a table but "
                f"{type(default).__name__} (value withheld). The default is sent as the headers "
                "wherever the key is unset, so give it a table of header name to value, or none."
            )
        _reject_envref_headers(f"{factory} (the env() default= of its headers)", default)
        return
    if not isinstance(headers, Mapping):
        raise WiringError(
            f"{factory} headers must be a table of header name to value, or a single env() reference "
            f"standing for the whole table -- not {type(headers).__name__}."
        )
    offenders: list[str] = []
    for name, value in headers.items():
        if _is_nested_envref(name):
            # The NAME is the reference. Label it by its env key -- str(name) here would print the
            # repr that carries the default, which is the leak this refusal exists to stop.
            offenders.append(f"{_envref_label(name)} used as a header name")
        elif _contains_envref(value):
            offenders.append(str(name))
    if offenders:
        raise WiringError(
            f"{factory} headers may not use env() ({', '.join(sorted(offenders))}) - nested settings "
            "are not env-resolved, so the reference reaches the partner as its repr with any default= "
            "inside it. Put a credential in the top-level bearer_token / basic_user / basic_password "
            "fields (env-resolved and secret-redacted); headers carries only static, non-secret "
            "names and values."
        )


def _resolved_headers_problem(value: object) -> str | None:
    """Why the environment value a whole-table ``headers`` reference resolved to cannot be sent,
    or ``None``: the table rule :func:`_reject_envref_headers` holds its ``default=`` to (BACKLOG
    #5328).

    The text names only the kind of problem. It does not reuse :func:`_reject_envref_headers`'
    message, because that one lists the offending header names and env keys, and here every one of
    them comes from the environment value, which :func:`resolve_env_settings` never shows any part
    of (BACKLOG #1183). The scan is the same one, entry by entry over both axes, so a table whose
    header names happen to be ``env`` is not read as a marker, and each value is scanned to the
    same depth."""
    if not isinstance(value, dict):
        return f"value is not a table but {type(value).__name__} (value withheld)"
    if any(_is_nested_envref(name) or _contains_envref(item) for name, item in value.items()):
        return (
            "the table holds an env() reference, which is never resolved inside a table and would "
            "reach the partner as its repr (names and value withheld)"
        )
    return None


def _reject_envref_in_lists(factory: str, **settings: Any) -> None:
    """Refuse an ``env()`` reference written as an ITEM of a list-valued setting (BACKLOG #1820).

    This is the one statement of the rule; the factories that call it do not restate it. A list
    setting takes ``env()`` only as its WHOLE value -- ``recipients=env("to")``, or
    ``recipients = { env = "to" }`` in ``connections.toml`` -- because only a top-level value is
    resolved by :func:`resolve_env_settings`, the ruling :func:`_reject_envref_headers` is built on.
    A reference one item down is never resolved, and a connector that ``str()``s its items (at least
    Email's ``recipients`` and DICOM's ``calling_ae_allowlist`` do) receives its repr, ``default=``
    included. Both spellings are refused: an :class:`EnvRef` from code-first, and the raw marker dict
    ``connections.toml`` leaves behind (see :func:`_is_nested_envref`).

    Each factory calls this FIRST, ahead of its own validators, because a validator may quote the
    offending items in its message and would print the default this refusal withholds. ``Http``'s
    ``intake_client_subjects`` prefix check does, and since that setting became a table of lists
    (BACKLOG #2287) ``_intake_subjects_by_issuer`` calls this once per issuer's list, before it.
    Offenders are named by setting and index only.

    A whole-setting reference is scanned through its ``default``, because
    :func:`resolve_env_settings` hands that default over unchanged: a list default holding a reference
    would otherwise arrive at the connector exactly as a list item written directly does.
    :class:`EnvRef` refuses a reference inside a default when it is made (vault BACKLOG #2519). This
    walk still runs: it starts one level further in, at each item, and it reads the default as it is
    now, so it also sees a default changed after the reference was made.

    A list that comes from the ENVIRONMENT exists only at resolve time and is not seen here. At
    least a value file answers for it when it is read; ``environment_values_from_bytes`` states
    that check and its limit."""
    offenders: list[str] = []
    for name, value in settings.items():
        label = name
        if isinstance(value, EnvRef):
            label, value = f"{name} env() default", value.default
            if _is_nested_envref(value):
                offenders.append(label)
                continue
        if isinstance(value, list | tuple | set | frozenset):
            offenders += [
                f"{label} item {index}"
                for index, item in enumerate(value)
                if _contains_envref(item)
            ]
    if offenders:
        raise WiringError(
            f"{factory} {', '.join(offenders)} may not be an env() reference - nested settings are "
            "not env-resolved, so it would reach the connector unresolved, where a str() of it "
            "carries any default= inside it. Write the items as static values, or let one env() "
            "reference with a static default stand for the whole setting."
        )


def parse_env_setting(value: Any) -> Any:
    """Decode one ``connections.toml`` settings value into a literal or an :class:`EnvRef` (ADR 0007).

    An inline table carrying the reserved key ``env`` (and only ``env``/``default``/``cast``) becomes an
    :class:`EnvRef` — the inverse of :func:`display_settings`'s ``{"env": key[, "default"]}`` encoding;
    ``cast`` is a **named** cast (``"int"``/``"float"``/``"bool"``/``"str"``) since a file can't carry a
    Python callable. Any other value (a scalar, list, or a plain dict like a REST ``headers`` map) is
    returned verbatim. Raises :class:`WiringError` on a malformed env marker, an unknown cast name, a
    ``cast = "bool"`` default that is not a boolean spelling (vault BACKLOG #3138), or a default that
    holds another reference (vault BACKLOG #2519); :class:`EnvRef` reads the default when it is made.
    The message names neither the connection nor the setting; ``connections_file._build_spec`` adds
    both."""
    if not _is_env_marker(value):
        return value
    key = value["env"]
    if not isinstance(key, str) or not key:
        # Named by type where it is not text: a table here can be a reference carrying a default=.
        got = repr(key) if isinstance(key, str) else type(key).__name__
        raise WiringError(f"env reference must name a non-empty string key, got {got}")
    cast_name = value.get("cast")
    # Ahead of the lookup: a TOML array or table is unhashable, so the dict lookup would raise a raw
    # TypeError that no caller turns into a message naming the connection. By type, as the key is.
    if cast_name is not None and not isinstance(cast_name, str):
        raise WiringError(
            f"env reference {key!r}: unknown cast - it must be a string, got "
            f"{type(cast_name).__name__} "
            f"(use one of {', '.join(sorted(_NAMED_CASTS))})"
        )
    if cast_name is not None and cast_name not in _NAMED_CASTS:
        raise WiringError(
            f"env reference {key!r}: unknown cast {cast_name!r} "
            f"(use one of {', '.join(sorted(_NAMED_CASTS))})"
        )
    cast = _NAMED_CASTS[cast_name] if cast_name is not None else None
    default = value["default"] if "default" in value else _UNSET  # noqa: SIM401
    return EnvRef(key=key.lower(), default=default, cast=cast)


# --- code sets (reference lookup tables) -------------------------------------


def code_set(name: str) -> CodeSet:
    """Reference a managed reference table from ``codesets/<name>.{csv,toml}`` (next to ``--config``).

    The code-first alternative to a hand-maintained dict: capture it once at a module's top level
    (``DIET = code_set("epic_diets")``) or look it up at call time inside a handler
    (``code_set("epic_diets").get(x)``) — both resolve against the active set the loader/runner has
    published. Returns a frozen, read-only :class:`CodeSet` (a mapping: ``cs[k]`` / ``cs.get(k, d)`` /
    ``k in cs`` / ``len(cs)`` / iteration); it is shared across transforms, so it must not be mutated.

    A missing or malformed code set fails **loud** as a :class:`WiringError`, surfaced by ``validate`` /
    ``check`` / reload exactly like a missing ``env()`` value — never a silent empty table. The
    reference data is read-only, so the lookup stays pure (re-run-safe); see
    :mod:`messagefoundry.config.code_sets` for the one reload-vs-re-run caveat."""
    try:
        return _resolve_code_set(name)
    except CodeSetError as exc:
        raise WiringError(str(exc)) from exc


# --- the per-connection hop attestation (ADR 0092, owner ruling 2026-09-24) -----
# `tls_hop_attested` and its mandatory reason are authored on the declaration that owns the hop:
# inbound()/outbound() (and their connections.toml tables), FhirLookup(), DatabaseLookup() and
# DatabaseRef(). Never as a transport setting. The loosening report reads the same place each gate
# reads, so no hop can be crossed on an attestation the report does not name.

#: The two settings keys a hop attestation lands in. An inbound/outbound carries the pair as typed
#: fields and refuses these keys in its transport settings (see :func:`refuse_raw_declarations`).
HOP_ATTESTATION_KEYS = ("tls_hop_attested", "tls_hop_attested_reason")


def _flag_hint(value: object) -> str:
    """The remedy appended to a hop-policy flag refusal. It names ``env()`` only when the value IS
    an ``env()`` reference, so a plain string such as ``"false"`` is not told about a reference it
    never held (vault BACKLOG #3139). One spelling for the factory path and the raw-settings path."""
    if _is_nested_envref(value):
        return " (an env() reference is not accepted on a hop-policy flag; write True or False)"
    return " (write a literal True or False)"


def _hop_attestation_entries(where: str, attested: bool, reason: str | None) -> dict[str, Any]:
    """Validate a declared attestation pair and return the settings entries it writes.

    Empty when not attested, so an undeclared carrier's settings stay byte-identical. The flag must be a
    real ``bool``: an ``env()`` reference is always truthy, so accepting one would attest the hop in
    every environment whatever the value said. The reason is written into WARNING lines, so a control
    character in it is refused rather than allowed to forge a log line; :func:`require_hop_reason`
    holds that rule for both readers of the pair (vault BACKLOG #3139)."""
    if not isinstance(attested, bool):
        raise WiringError(
            f"{where}: tls_hop_attested must be true or false, not {type(attested).__name__}"
            f"{_flag_hint(attested)}"
        )
    try:
        _check_hop_attestation(attested, require_hop_reason(reason))
    except ValueError as exc:
        raise WiringError(f"{where}: {exc}") from exc
    return {"tls_hop_attested": True, "tls_hop_attested_reason": reason} if attested else {}


def settings_hop_attestation(settings: Mapping[str, Any], where: str) -> bool:
    """Validate the attestation pair a settings carrier holds, by the factory's own rule.

    For ``FhirLookupSpec`` and :func:`refuse_unresolved_hop_flags`, since a carrier's ``settings``
    stay mutable after the factory ran. The pair is checked together, with the same string-type and
    control-character rules as :func:`_hop_attestation_entries`, because it IS that function, and
    the same reason rule as ``models.hop_attestation_from_settings``, through
    :func:`require_hop_reason` (vault BACKLOG #3139). Absent or ``None`` reads as not attested."""
    attested = settings.get("tls_hop_attested")
    attested = False if attested is None else attested
    _hop_attestation_entries(where, attested, settings.get("tls_hop_attested_reason"))
    return attested is True


#: The hop-policy flags a settings carrier may hold (vault BACKLOG #2232). A ``FhirLookup``,
#: ``DatabaseLookup`` or ``DatabaseRef`` keeps its settings in a mutable dict, so a config module
#: can write any of these past the factory.
HOP_POLICY_FLAGS = ("tls_hop_attested", "cleartext_accepted", "tls_revocation_attested")


def refuse_unresolved_hop_flags(settings: Mapping[str, Any], where: str) -> bool:
    """Refuse a hop-policy flag in a settings carrier that is not ``None`` or a real ``bool``, and an
    attestation pair the factory would refuse. Returns whether the carrier attests its hop; resolving
    ``env()`` cannot change that, since the flag it read is already a literal.

    Runs on the RAW settings, before ``env()`` resolves (vault BACKLOG #2232). The factories already
    refuse an ``env()`` flag. A reference written into the dict after them would resolve through its
    own cast, and when this was written ``env(..., cast=bool)`` turned the string ``"false"`` into
    ``True``. Vault BACKLOG #3138 made ``cast=bool`` strict, but any other callable still runs as
    given, and the factories refuse ``env()`` on these flags outright. So the flag is still refused
    while it is an :class:`EnvRef`. The attestation pair then goes through
    :func:`settings_hop_attestation`, so a ``DatabaseLookup`` or ``DatabaseRef`` reason is held to
    the same type and control-character rules as a ``FhirLookup`` one.

    It runs at least where check, start, reload and each reference sync read a carrier: the
    ``FhirLookup`` settings builder, the ``db_lookup`` executor build, ``build_check_registry`` and
    the reference sync. ``load_config`` alone does not run it."""
    for key in HOP_POLICY_FLAGS:
        try:
            flag_from_settings(settings, key)
        except ValueError as exc:
            raise WiringError(f"{where}: {exc}{_flag_hint(settings.get(key))}") from exc
    return settings_hop_attestation(settings, where)


#: The connection types whose ``tls`` off builds no TLS context in either direction, so a
#: ``tls_ca_file`` beside it is never read, by the factory name a refusal gives.
_UNREAD_CA_ON_TLS_OFF: Final = MappingProxyType(
    {
        ConnectorType.MLLP: "MLLP",
        ConnectorType.HTTP: "Http",
        ConnectorType.DIMSE: "DICOM",
        ConnectorType.TCP: "Tcp",  # outbound only (BACKLOG #311)
        ConnectorType.X12: "X12",  # outbound only (BACKLOG #311)
    }
)


def _tls_off_reason(tls: object) -> str | None:
    """Why a CA beside this ``tls`` is never read, or ``None``: the one predicate the factories and
    :func:`refuse_resolved_verify_off` share (``unread_ca_reason``'s ``tls`` arm). An ``env()``
    ``tls`` reads as on until it resolves, by ``unread_ca_reason``'s own rule, since
    ``bool_setting`` refuses one."""
    from messagefoundry.auth.trust_anchors import unread_ca_reason

    return unread_ca_reason({"tls": tls})


def _check_listener_ca(type_: ConnectorType, tls: object, ca: object, pin: object) -> None:
    """The ``tls_ca_file`` and ``tls_ca_pin`` checks of a factory in :data:`_UNREAD_CA_ON_TLS_OFF`
    (BACKLOG #5329, #5331). A non-bool ``tls`` beside a CA is refused first, so the refusal names
    the factory: the unread reason reads ``tls`` strictly and would raise a bare ``ValueError``
    that does not (vault BACKLOG #3234)."""
    factory = _UNREAD_CA_ON_TLS_OFF[type_]
    if ca is not None:
        refuse_bool_literals({"tls": tls}, factory)
    _check_tls_ca_file(factory, ca, unread=None if ca is None else _tls_off_reason(tls))
    _check_tls_ca_pin(factory, pin, ca)


def refuse_resolved_verify_off(
    type_: ConnectorType, settings: Mapping[str, Any], where: str
) -> None:
    """Re-run a factory's unread-CA refusal on RESOLVED settings: DICOMweb's, Ftp's, and the
    ``tls``-off one of the factories in :data:`_UNREAD_CA_ON_TLS_OFF`.

    The factory refuses ``tls_ca_file`` with a falsy literal ``verify_tls``, because nothing would
    read the CA. An ``env()`` reference is truthy there, so it passes. Once it resolves, it can be
    falsy, and more often since vault BACKLOG #3138 made ``cast=bool`` read ``false`` as False. So
    the same test runs here, on the value the connector will read. SOAP needs no copy: its
    connector refuses a client cert with verification off when it is built.

    ``Ftp()`` has such a refusal too: a CA beside a literal ``tls=False``. An ``env()`` ``tls``
    resolves into ``protocol`` (vault BACKLOG #3234), so a resolved plain ``ftp`` with a CA is
    refused here, in either direction, with or without a pin. So do ``MLLP()``, ``Http()`` and
    ``DICOM()`` (BACKLOG #5329, #5331): with ``tls`` off they build no TLS context, so a CA beside
    a ``tls`` that resolved off is refused here."""
    label = _UNREAD_CA_ON_TLS_OFF.get(type_)
    if label is not None:
        reason = _tls_off_reason(settings.get("tls"))
        if settings.get("tls_ca_file") and reason is not None:
            raise WiringError(f"{where}: {label} tls_ca_file would never be read: {reason}.")
        return
    if type_ is ConnectorType.REMOTEFILE:
        if remote_file_protocol(settings) == "ftp" and settings.get("tls_ca_file"):
            raise WiringError(
                f"{where}: Ftp tls_ca_file would never be read: the protocol resolved to plain "
                "ftp (tls off), which builds no TLS context."
            )
        return
    if type_ is not ConnectorType.DICOMWEB or "verify_tls" not in settings:
        return
    # Read as the connector reads it: an explicit None is the default, on (vault BACKLOG #3230).
    if not bool_setting(settings, "verify_tls", default=True) and settings.get("tls_ca_file"):
        raise WiringError(
            f"{where}: DICOMweb tls_ca_file would never be read: verify_tls resolved to a false "
            "value, which verifies nothing, and DICOMweb has no token hop."
        )


def refuse_capture_conflicts(
    type_: ConnectorType, settings: Mapping[str, Any], where: str, *, batched: bool
) -> None:
    """Refuse a capture or ``no_ack`` declaration that can never do what it asks (ADR 0013, ADR 0124),
    before its connector is built.

    It runs twice. ``build_outbound_connection``, the choke point for BOTH the code-first factories
    and the ``connections.toml`` desugar, passes the spec's literals, and an :func:`env` flag is
    undecided there: a reference is truthy whatever it resolves to, so reading one as on would refuse
    a graph whose flag resolves False, and reading one as satisfying ``expect_reply`` would pass a
    capture with no reply to capture (BACKLOG #3724). A ``statement`` behind ``env()`` is different:
    this pass judges its repr, which holds the key and any default and never the resolved value. So
    ``capture_response=True`` is refused beside ``env("sql")`` and passes beside
    ``env("output_sql")``, and ``capture_out_params=True`` is refused beside ``env("proc")``.

    The resolved settings come through here once more when the connector is built. At least
    ``messagefoundry check`` and a reload refuse there, ``check`` for the one environment it runs
    under. At start the refusal fails that connection's lane (ADR 0031) rather than stopping the
    engine, and a lane that start skips, such as ``auto_start=False``, is judged when it is started.
    At least these never reach this second pass: a ``deployed=False`` connection, a config dir that
    declares no instance, which ``check``'s ``build-check`` leg skips, and ``messagefoundry dryrun``,
    which builds no connector."""

    def on(key: str) -> bool:
        value = settings.get(key)
        return bool(value) and not isinstance(value, EnvRef)

    def off(key: str) -> bool:
        return not settings.get(key)

    # A resolved out-params flag never forced capture_response on, and the connector reads either
    # flag as capture, so this does too.
    capturing = on("capture_response") or on("capture_out_params")
    # BACKLOG #117 (ADR 0124): fire-and-forward MLLP outbound. no_ack skips the ACK read entirely, so
    # there is nothing to capture, and it is MLLP-only (the generic Tcp()/X12() fire-and-forget is
    # expect_reply=false). Runs AFTER the reingress→capture desugar, so no_ack+reingress_to is
    # rejected via the capture_response check too.
    if on("no_ack"):
        if type_ is not ConnectorType.MLLP:
            raise WiringError(
                f"{where}: no_ack is an MLLP-only fire-and-forward knob "
                f"(got {type_.value.upper()}) — the generic Tcp()/X12() fire-and-forget is "
                "expect_reply=false (BACKLOG #117)."
            )
        if capturing:
            raise WiringError(
                f"{where}: MLLP no_ack=True skips the ACK read, so there is no "
                "ACK to capture — capture_response/reingress_to is incompatible with no_ack "
                "(ADR 0124 / BACKLOG #117)."
            )
        if on("verify_ack_control_id"):
            raise WiringError(
                f"{where}: MLLP no_ack=True skips the ACK read, so there is no "
                "MSA-2 to match against the sent MSH-10 — verify_ack_control_id is incompatible with "
                "no_ack (BACKLOG #117 + #82)."
            )
    # ADR 0013: response capture must be wiring-valid with no store needed.
    if capturing:
        if type_ in (ConnectorType.FILE, ConnectorType.REMOTEFILE):
            raise WiringError(
                f"{where}: {type_.value.upper()} has no synchronous response, "
                "so capture_response=True is invalid (ADR 0013)."
            )
        if type_ is ConnectorType.TCP and off("expect_reply"):
            raise WiringError(
                f"{where}: TCP capture_response=True requires expect_reply=True "
                "(there is no reply to capture otherwise) (ADR 0013)."
            )
        if type_ is ConnectorType.X12 and off("expect_reply"):
            raise WiringError(
                f"{where}: X12 capture_response=True requires expect_reply=True "
                "(there is no returned interchange to capture otherwise) (ADR 0016)."
            )
        if batched:
            # One batch-level ACK covers the whole envelope; there is no per-row reply to capture or
            # re-ingress (ADR 0013). Reject the combination rather than silently drop N-1 captures.
            reason = "reingress_to" if settings.get("reingress_to") else "capture_response"
            raise WiringError(
                f"{where}: batch aggregation is incompatible with {reason} "
                "— one batch ACK cannot fan out to N per-message captured replies (ADR 0082/0013)."
            )
        if type_ is ConnectorType.DATABASE:
            stmt = str(settings.get("statement") or "").lower()
            if settings.get("capture_out_params"):
                # #67 (ADR 0013 amendment): a stored-proc CALL captures its OUT params / scalar RETURN
                # value via a pre-commit readback SELECT in the SAME batch, which may carry NEITHER a
                # RETURNING nor an OUTPUT token (a scalar `EXEC @rv = proc; SELECT @rv` batch). The
                # EXPLICIT opt-in flag — NOT a loosening of the substring test — authorizes capture, but
                # only for an actual stored-proc call, so the flag can't silently mask a plain
                # INSERT/UPDATE whose result-set would re-run non-idempotently. An undecided flag
                # takes this arm too: the other one would refuse a proc call it may yet authorize.
                if on("capture_out_params") and not _is_db_proc_call(stmt):
                    raise WiringError(
                        f"{where}: DATABASE capture_out_params=True requires the "
                        "statement to be a stored-procedure call (an ODBC '{ ... CALL ... }' escape or a "
                        "leading EXEC/EXECUTE), not a plain write (ADR 0013 amendment, #67)."
                    )
            elif "returning" not in stmt and "output" not in stmt:
                raise WiringError(
                    f"{where}: DATABASE capture_response=True requires a "
                    "RETURNING/OUTPUT clause in the statement (it is fetched from the same cursor "
                    "before commit), not a separate SELECT (ADR 0013)."
                )


def _refuse_attested_and_accepted(where: str, attested: bool, accepted: bool) -> None:
    """:func:`~messagefoundry.config.models.check_attested_and_accepted`, raised as a
    :class:`WiringError` that names the connection."""
    try:
        check_attested_and_accepted(attested, accepted)
    except ValueError as exc:
        raise WiringError(f"{where}: {exc}") from exc


#: The cleartext (ADR 0153) and revocation (ADR 0173) declaration keys. A connection carries them
#: as typed fields; an outbound's build mirrors the declared ones into its resolved settings
#: (``wiring_runner._DECLARATION_MIRROR_KEYS`` is built from this).
CLEARTEXT_REVOCATION_KEYS = (
    "cleartext_accepted",
    "cleartext_reason",
    "tls_revocation_attested",
    "tls_revocation_attested_reason",
)

#: Every hop-policy declaration key a connection carries as a typed field (ADR 0092, ADR 0153,
#: ADR 0173), so none may stand in its transport settings.
CONNECTION_DECLARATION_KEYS = (*HOP_ATTESTATION_KEYS, *CLEARTEXT_REVOCATION_KEYS)


def refuse_raw_declarations(
    settings: Mapping[str, Any], where: str, keys: tuple[str, ...] = CONNECTION_DECLARATION_KEYS
) -> None:
    """Refuse any of ``keys``, by default every :data:`CONNECTION_DECLARATION_KEYS` key, in an
    inbound's or outbound's transport settings, whatever its value.

    The typed fields on the connection are the only carriers the gates read there. Before the
    owner's 2026-09-24 ruling the gate read the hop attestation straight out of the settings dict,
    so a config module could write it past every factory and cross an enforcing refusal unreported.
    The cleartext and revocation keys used to load clean and be stripped at an outbound's build, so
    the author's declaration did nothing and nothing said so (vault BACKLOG #8253 item 2). Run on
    the declared settings, at the declaration and at the build."""
    raw = [key for key in keys if key in settings]
    if raw:
        verb = "is not a transport setting" if len(raw) == 1 else "are not transport settings"
        raise WiringError(
            f"{where}: {', '.join(raw)} {verb}. Declare tls_hop_attested with "
            "tls_hop_attested_reason, or tls_revocation_attested with "
            "tls_revocation_attested_reason, on inbound() or outbound(), and cleartext_accepted "
            "with cleartext_reason on outbound() only, or as top-level keys on the "
            "connections.toml table, so the declaration is validated and reported"
        )


def apply_hop_attestation(
    settings: dict[str, Any], where: str, attested: bool, reason: str | None
) -> None:
    """Refuse a raw attestation pair in a connection's resolved settings
    (:func:`refuse_raw_declarations`), then mirror its declared pair there.

    The mirror is for the settings-driven seams (the SMART, OAuth2, Digest and FTP guards), which
    receive only a settings mapping. Written only when declared. Only the attestation keys are
    refused here, so an outbound's cleartext and revocation mirror may run either side of it."""
    refuse_raw_declarations(settings, where, HOP_ATTESTATION_KEYS)
    settings.update(_hop_attestation_entries(where, attested, reason))


# --- reference sets (external-data enrichment, ADR 0006 Tier 1) ---------------
# A reference set is declared in a wiring module with Reference(name, source=…); the engine's
# ReferenceSyncRunner materializes the source OFF the message path into a versioned, encrypted store
# snapshot, and a Handler reads it PURELY at run time via reference("name").get(key) (the read accessor
# lives in messagefoundry.config.reference). The DECLARATION here is the source + cadence only.


@dataclass(frozen=True)
class ReferenceSourceSpec:
    """Where a reference set's data is materialized from (the analog of :class:`ConnectionSpec`).

    ``kind`` selects the source connector (``"file"`` today; ``"database"`` is ADR-0006 increment 2);
    ``settings`` carries its options (may hold :class:`EnvRef` values, resolved per environment)."""

    kind: str
    settings: dict[str, Any]


def FileRef(
    *,
    path: str | EnvRef,
    encoding: str = "utf-8",
) -> ReferenceSourceSpec:
    """A reference **source** backed by a local CSV/TOML file (ADR 0006 Tier 1).

    The file has the same shape as a code set (``code_set`` format: header row, first column the key;
    one value column → scalar, several → ``{header: cell}``; or a flat/nested TOML). It is the path for
    an externally-produced export (e.g. a nightly job dumps a provider directory to a share): the engine
    re-reads it on the set's refresh cadence and materializes it into a versioned, encrypted snapshot,
    so an updated export is picked up without a config reload. ``path`` may be an :func:`env` ref."""
    return ReferenceSourceSpec("file", {"path": path, "encoding": encoding})


#: Row ceiling for one ``DatabaseRef`` sync when the declaration sets no ``max_rows`` (BACKLOG #2617).
#: Far above the ``db_lookup`` default, because a reference set is the place a large table belongs:
#: a provider directory or a code map runs to thousands or tens of thousands of rows. It is a memory
#: bound on one sync, not a business limit. A sync past it is REFUSED and the last-good snapshot
#: stays. ``DatabaseRef(max_rows=...)`` moves it; ``0`` removes it.
DEFAULT_REFERENCE_MAX_ROWS = 100_000


def DatabaseRef(
    *,
    server: str | EnvRef,
    database: str | EnvRef,
    statement: str | EnvRef,
    key_column: str,
    value_column: str | None = None,
    auth: str = "sql",
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,
    port: int | EnvRef = 1433,
    encrypt: bool = True,
    trust_server_certificate: bool = False,
    connect_timeout: int = DEFAULT_DB_CONNECT_TIMEOUT,
    app_name: str = "messagefoundry",
    odbc_driver: str = "ODBC Driver 18 for SQL Server",
    pool_max: int = 5,
    acquire_timeout: float = 30.0,  # cap this source's pooled-connection borrow (s) — BACKLOG #1052
    max_rows: int | EnvRef = DEFAULT_REFERENCE_MAX_ROWS,  # refuse a larger result; 0 = off (#2617)
    statement_timeout: int | EnvRef | None = None,  # whole s, 0 = no limit, unset = 30 (#5891)
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
) -> ReferenceSourceSpec:
    """A reference **source** backed by a SQL query (ADR 0006 increment 2; SQL Server via the
    ``[sqlserver]`` extra + ODBC Driver 18 — **production / supported**, like the DATABASE connector).

    The engine runs ``statement`` (a read-only ``SELECT``/``WITH`` query) on the set's refresh
    cadence and builds the snapshot from the rows. The statement passes the same read-only statement
    test as a ``db_lookup`` (BACKLOG #2617): it must open with ``SELECT`` or ``WITH``, carry no write,
    ``EXEC`` or DDL keyword outside a literal or comment, and chain no second statement. So a stored
    procedure is refused. A literal statement is tested here, when the set is declared, so every path
    that loads the config refuses it. An ``env()`` statement has no value here; the build check
    (``messagefoundry check``'s build leg, reload) tests it once resolved. Every sync tests the
    statement again. It is a shape test on text, not read-only authority: give the login only
    ``SELECT`` (docs/CONNECTIONS.md). The connection also advertises ``ApplicationIntent=ReadOnly``;
    ``transports.database._build_dsn`` says which servers act on it, at least by sending it to a
    lagging read-only replica or, on a ``READ_WRITE`` availability-group primary, refusing it.
    ``key_column`` is the lookup key; ``value_column`` (if given) is that
    column's value, else the value is a dict of the remaining columns (the multi-column ``code_set``
    shape). Put secrets (``password``) in :func:`env`. TLS is on by default. Weakening it is
    refused at ``messagefoundry check`` and at every sync unless ``tls_hop_attested`` below is
    set; ``MEFOR_ALLOW_INSECURE_TLS`` does not permit it, even at
    ``[security].enforcement = warn``. The dial-out is gated by the **fail-closed**
    ``[egress].allowed_db`` allowlist, exactly like a DATABASE poll source — point the engine only at allowed hosts.

    ``acquire_timeout`` bounds the borrow from this source's throwaway pool (default 30 s, matching
    the DATABASE connector and ``[store].acquire_timeout``). On expiry the set's sync fails, the
    last-good snapshot stays active and the AlertSink fires — the runner syncs sets sequentially, so
    the bound is what stops one unresponsive server from stalling every other set's refresh.

    ``max_rows`` (default :data:`DEFAULT_REFERENCE_MAX_ROWS`) bounds one sync's result. The engine
    reads at most one row past it from the driver, then refuses the sync: the last-good snapshot
    stays, the AlertSink fires, and a set never synced stays unloaded. The result is never
    truncated, since a partial set would answer ``get`` wrongly with nothing to say so. ``0``
    removes the ceiling. Checked when declared, like ``acquire_timeout``; an ``env()`` value is
    checked by the build check (``messagefoundry check``'s build leg, reload) and at each sync, once
    resolved.

    ``statement_timeout`` (whole seconds, ``0`` for no limit), read by the DATABASE connector's rule
    (unset is :data:`~messagefoundry.config.models.DEFAULT_DB_STATEMENT_TIMEOUT`), bounds the sync's
    statement; docs/CONNECTIONS.md, *The statement timeout*, says how, and names at least the
    cases it does not. A call the driver cuts with ``HYT00``, or a statement still running when
    the wall-clock bound (the value plus 1 s) fires, fails that sync as
    ``ReferenceStatementTimedOut``: the last-good snapshot stays, and a set never synced stays
    unloaded. A statement that had already fetched its rows, or failed, before its cursor close
    overran the bound keeps that outcome. Checked when declared, like ``max_rows``.

    A result that does not fit ``key_column`` and ``value_column`` fails the sync too, rather than
    replacing the last-good snapshot. At least these do: a named column the result lacks or holds
    twice, a column name held twice with no ``value_column``, a NULL key, or two rows with one key.

    ``tls_hop_attested`` with its mandatory ``tls_hop_attested_reason`` attests that this source's
    database hop is secure by means the engine cannot see, so a weakened-TLS refusal ALLOWs it (ADR
    0092). It is reported as a loosening; see docs/SECURITY-LOOSENING.md."""
    attestation = _hop_attestation_entries("DatabaseRef", tls_hop_attested, tls_hop_attested_reason)
    # BACKLOG #2617: a literal statement is tested here, so every load path refuses it, not only the
    # build check, which `messagefoundry check` runs only with a messagefoundry.toml. Imported here:
    # messagefoundry.transports imports this module at its top level.
    from messagefoundry.config.db_lookup import DbLookupError
    from messagefoundry.transports.database import _require_read_only

    statement_refusal: str | None = None
    # A statement that is not a literal (an env() ref) waits for the build check and the sync, which
    # test it once resolved.
    if isinstance(statement, str):
        try:
            _require_read_only(statement, subject="DatabaseRef statement")
        except DbLookupError as exc:
            statement_refusal = str(exc)
    if statement_refusal is not None:
        raise WiringError(statement_refusal)
    # Refused here, at declaration, because a reference set is first dialled at sync time, after
    # start (BACKLOG #2089). The other DATABASE declarations are checked when their connector is built.
    # An env() ref has no value yet; the sync checks it once resolved.
    if not isinstance(connect_timeout, EnvRef):
        try:
            check_db_connect_timeout(connect_timeout, "DatabaseRef")
        except ValueError as exc:
            raise WiringError(str(exc)) from None
    # The same holds for acquire_timeout: a bool or a NaN would otherwise be refused only at the first
    # sync, after start, so `messagefoundry check` passed it (BACKLOG #3432). The sync reads it again,
    # by the same rule, because an env() ref is resolved only then.
    if not isinstance(acquire_timeout, EnvRef):
        # Imported here: messagefoundry.transports imports this module at its top level.
        from messagefoundry.transports.base import float_setting

        # The refusal is raised outside the handler, so it carries no exception chain.
        refusal: str | None = None
        try:
            float_setting(
                acquire_timeout, knob="acquire_timeout", transport="DATABASE reference source"
            )
        except ValueError as exc:
            refusal = str(exc)
        if refusal is not None:
            raise WiringError(refusal)
    # max_rows by the same rule and for the same reason (BACKLOG #2617). An env() ref waits for the
    # sync and for the build check, which read it once resolved.
    if not isinstance(max_rows, EnvRef):
        from messagefoundry.transports.database import max_rows_setting

        rows_refusal: str | None = None
        try:
            max_rows_setting(
                max_rows, label="DATABASE reference source", default=DEFAULT_REFERENCE_MAX_ROWS
            )
        except ValueError as exc:
            rows_refusal = str(exc)
        if rows_refusal is not None:
            raise WiringError(rows_refusal)
    # statement_timeout by the same rule and for the same reason (BACKLOG #5891; the rule is #5756).
    if statement_timeout is not None and not isinstance(statement_timeout, EnvRef):
        from messagefoundry.transports.database import _statement_timeout

        # Raised outside the handler, as the two above are, so it carries no exception chain.
        timeout_refusal: str | None = None
        try:
            _statement_timeout(
                {"statement_timeout": statement_timeout}, "DATABASE reference source"
            )
        except ValueError as exc:
            timeout_refusal = str(exc)
        if timeout_refusal is not None:
            raise WiringError(timeout_refusal)
    return ReferenceSourceSpec(
        "database",
        {
            "server": server,
            "database": database,
            "statement": statement,
            "key_column": key_column,
            "value_column": value_column,
            "auth": auth,
            "username": username,
            "password": password,
            "port": port,
            "encrypt": encrypt,
            "trust_server_certificate": trust_server_certificate,
            "connect_timeout": connect_timeout,
            "app_name": app_name,
            "odbc_driver": odbc_driver,
            "pool_max": pool_max,
            "acquire_timeout": acquire_timeout,
            "max_rows": max_rows,
            "statement_timeout": statement_timeout,
            **attestation,
        },
    )


@dataclass(frozen=True)
class ReferenceSpec:
    """A declared reference set: ``name`` + its :class:`ReferenceSourceSpec` + sync cadence.

    Held in :class:`Registry` and consumed by the engine's ``ReferenceSyncRunner``; the data lives in
    the store, read via ``reference(name)``. ``refresh_seconds`` is the materialization cadence (the
    runner also syncs once on startup); ``max_staleness_seconds`` (0 = off) is a reserved freshness
    knob for a follow-up."""

    name: str
    source: ReferenceSourceSpec
    refresh_seconds: float = 3600.0
    max_staleness_seconds: float = 0.0


def Reference(
    name: str,
    *,
    source: ReferenceSourceSpec,
    refresh_seconds: float = 3600.0,
    max_staleness_seconds: float = 0.0,
) -> None:
    """Declare a reference set into the graph being loaded (side-effecting, like :func:`inbound`).

    The engine materializes ``source`` into a versioned snapshot every ``refresh_seconds`` (and once at
    startup); a Handler reads it purely with ``reference(name).get(key)``. Example::

        Reference("provider_npi", source=FileRef(path=env("provider_npi_csv")), refresh_seconds=3600)
    """
    if refresh_seconds < 0:
        raise WiringError(f"Reference({name!r}): refresh_seconds must be >= 0")
    _active_registry().add_reference(
        ReferenceSpec(
            name=name,
            source=source,
            refresh_seconds=refresh_seconds,
            max_staleness_seconds=max_staleness_seconds,
        )
    )


# --- live lookup connections (handler-callable db_lookup, ADR 0010) -----------
# A DatabaseLookup declares a NAMED database connection for read-only use that a Handler queries LIVE via
# db_lookup(name, statement, params) (the read accessor lives in messagefoundry.config.db_lookup). Unlike
# a reference set (a synced snapshot read purely), there is no statement or cadence here — only the
# connection; each call supplies its own statement. The engine builds one pooled executor from these.


@dataclass(frozen=True)
class DatabaseLookupSpec:
    """A declared live-lookup database connection: ``name`` + connection ``settings`` (no statement — the
    statement is supplied per :func:`~messagefoundry.config.db_lookup.db_lookup` call). ``settings`` may
    hold :class:`EnvRef` values (put secrets like ``password`` in :func:`env`)."""

    name: str
    settings: dict[str, Any]


def DatabaseLookup(
    name: str,
    *,
    server: str | EnvRef,
    database: str | EnvRef,
    auth: str = "sql",
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,
    port: int | EnvRef = 1433,
    encrypt: bool = True,
    trust_server_certificate: bool = False,
    connect_timeout: int = DEFAULT_DB_CONNECT_TIMEOUT,
    app_name: str = "messagefoundry",
    odbc_driver: str = "ODBC Driver 18 for SQL Server",
    max_rows: int = 500,  # refuse a result larger than this; 0 = no ceiling (BACKLOG #1730)
    pool_max: int = 5,
    acquire_timeout: float = 30.0,  # cap a pooled-connection borrow (s) — fail transiently, not forever
    statement_timeout: int | None = None,  # cap each statement (s); 0 none, None per dialect
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
) -> None:
    """Declare a named live-lookup database connection (SQL Server via the ``[sqlserver]`` extra + ODBC
    Driver 18 — **production / supported**, like the DATABASE connector). A Handler queries it at run time with
    ``db_lookup(name, statement, params)`` (a ``SELECT``/``WITH`` read; ``EXEC`` is refused); the rows
    come back as ``{column: value}`` dicts. Side-effecting, like :func:`Reference`/:func:`inbound`.

    ``max_rows`` mirrors transports.database.DEFAULT_DB_LOOKUP_MAX_ROWS (500) and **ships on**. A call
    whose statement selects more rows than this raises ``DbLookupError`` and the message goes to
    ``ERROR``; the result is never truncated. The ceiling is charged at the fetch, so an over-broad
    statement does not buffer its whole result in the transform worker first. ``0`` removes it.

    Put secrets (``password``) in :func:`env`. TLS is on by default. Weakening it is refused unless
    ``tls_hop_attested`` below is set; ``MEFOR_ALLOW_INSECURE_TLS`` does not permit it, even at
    ``[security].enforcement = warn``. The dial-out is gated by the **fail-closed**
    ``[egress].allowed_db`` allowlist, like a DATABASE source — point the engine only at allowed
    hosts. Example::

        DatabaseLookup("clarity", server=env("clarity_host"), database="Clarity",
                       username=env("clarity_user"), password=env("clarity_pw"))

    ``tls_hop_attested`` with its mandatory ``tls_hop_attested_reason`` attests that this lookup's
    database hop is secure by means the engine cannot see (ADR 0092). It is reported as a loosening.
    """
    attestation = _hop_attestation_entries(
        f"database lookup {name!r}", tls_hop_attested, tls_hop_attested_reason
    )
    _active_registry().add_lookup(
        DatabaseLookupSpec(
            name,
            {
                "server": server,
                "database": database,
                "auth": auth,
                "username": username,
                "password": password,
                "port": port,
                "encrypt": encrypt,
                "trust_server_certificate": trust_server_certificate,
                "connect_timeout": connect_timeout,
                "app_name": app_name,
                "odbc_driver": odbc_driver,
                "max_rows": max_rows,
                "pool_max": pool_max,
                "acquire_timeout": acquire_timeout,
                "statement_timeout": statement_timeout,
                **attestation,
            },
        )
    )


# A FhirLookup declares a NAMED, read-only FHIR connection a Handler reads LIVE at run time via
# fhir_lookup(name, query) (the read accessor lives in messagefoundry.config.fhir_lookup, ADR 0043). It
# is the FHIR mirror of DatabaseLookup: only the connection (the FHIR service base URL + the SMART auth
# seam the FHIR outbound uses); each call supplies its own read-by-id / search query. Unlike DatabaseLookup
# it returns the spec so with_smart_backend(FhirLookup(...)) can compose SMART auth onto it (the registry
# holds the same object), AND it self-registers — so the flat FhirLookup("epic", ...) form also lands in
# the graph. The engine builds one read executor from these.


@dataclass(frozen=True)
class FhirLookupSpec:
    """A declared live FHIR-lookup connection: ``name`` + connection ``settings`` (no query — the query is
    supplied per :func:`~messagefoundry.config.fhir_lookup.fhir_lookup` call). ``settings`` may hold
    :class:`EnvRef` values (put secrets like ``bearer_token`` / ``smart_private_key`` in :func:`env`).

    Mutable ``settings`` dict so :func:`~messagefoundry.transports.smart.with_smart_backend` can compose
    SMART auth onto it (the dataclass stays frozen — only the dict is mutated).

    ``cleartext_accepted`` / ``cleartext_reason`` (ADR 0153) and ``tls_revocation_attested`` /
    ``tls_revocation_attested_reason`` (ADR 0173) are the declarations, held outside the mutable
    ``settings``; why is in ``wiring_runner._fhir_lookup_settings``. They are coherence-checked here
    too, so a spec built directly cannot declare either without a reason (BACKLOG #2050)."""

    name: str
    settings: dict[str, Any]
    tls_revocation_attested: bool = False
    tls_revocation_attested_reason: str | None = None
    cleartext_accepted: bool = False
    cleartext_reason: str | None = None

    def __post_init__(self) -> None:
        try:
            _check_cleartext_acceptance(self.cleartext_accepted, self.cleartext_reason)
            _check_revocation_attestation(
                self.tls_revocation_attested, self.tls_revocation_attested_reason
            )
        except ValueError as exc:
            raise WiringError(f"fhir lookup {self.name!r}: {exc}") from exc
        # The pair, by the factory's own rule, so a spec built directly cannot attest without a
        # reason or with one that would forge a WARNING line.
        attested = settings_hop_attestation(self.settings, f"fhir lookup {self.name!r}")
        # The factory refuses both claims at once, and a spec built directly must not hold them either.
        # `wiring_runner._fhir_lookup_settings` checks again, since `settings` is mutable (ADR 0092).
        _refuse_attested_and_accepted(
            f"fhir lookup {self.name!r}", attested, self.cleartext_accepted
        )


def FhirLookup(
    name: str,
    *,
    url: str | EnvRef,  # the FHIR service BASE url, e.g. https://host/fhir (may be env())
    fhir_version: str = "R4B",  # "R4B" (default) | "R5" | "STU3" — explicit, no autodetect
    headers: dict[str, str]
    | None = None,  # static extra headers (no secrets; a nested env() is refused)
    bearer_token: str
    | EnvRef
    | None = None,  # Authorization: Bearer … (static; or compose with_smart_backend)
    basic_user: str
    | EnvRef
    | None = None,  # HTTP Basic (with basic_password); use env() for secrets
    basic_password: str | EnvRef | None = None,
    timeout_seconds: float = 30.0,
    verify_tls: bool = True,  # False (dev only) is refused off-box unless tls_hop_attested is declared, and in every case with a credential or a static header off the allowlist; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_ca_file: str | EnvRef | None = None,  # PEM: trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    encoding: str = "utf-8",
    # ADR 0153 decision 2 — the same per-connection cleartext declaration an outbound carries. It must
    # be authorable HERE: the read executor honours the pair, so leaving it to a hand-mutated
    # `spec.settings` would be an escape with no load validation and nothing for the loosening registry
    # to name — a deviation the registry cannot see is a second posture by the back door.
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    # Owner ruling 2026-09-24: the opposite claim, "this read hop IS secure by means the engine cannot
    # see". Authorable here for the same reason as the pair above.
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
    # ADR 0173: the per-connection revocation attestation for this lookup's two verifying hops, the
    # https read itself (BACKLOG #2193) and its SMART token hop. Each refusal names this lever, so
    # it must be authorable here too.
    tls_revocation_attested: bool = False,
    tls_revocation_attested_reason: str | None = None,
) -> FhirLookupSpec:
    """Declare a named live-lookup FHIR connection (ADR 0043). A Handler reads it at run time with
    ``fhir_lookup(name, query, params)`` — a **read-only** read-by-id (``fhir_lookup(name,
    "Patient/123")``) or a search whose path is ``query`` and whose fields are the structured ``params``
    mapping (``fhir_lookup(name, "Patient", {"identifier": FhirToken("MRN", mrn)})``). ``params`` is the
    **only** search form — each value is percent-encoded by the engine, so a value cannot inject an extra
    search parameter, and a ``?``-query inside ``query`` is refused (BACKLOG #1243). Percent-encoding is
    a URL-layer control only, so each value also states its **kind** at the FHIR value layer: a plain
    ``str`` is data and is refused if it carries ``,`` ``|`` or ``$``, a ``FhirToken`` is a
    ``system|code`` pair, and a ``FhirRaw`` is author-written search syntax — see
    :mod:`messagefoundry.fhirsearch`. The parsed resource / searchset ``Bundle`` comes back as a dict.
    Side-effecting (it self-registers), like :func:`Reference` / :func:`inbound`, **and** returns the spec
    so SMART auth can be composed onto it::

        FhirLookup("epic", url=env("epic_fhir_base"))                  # static / no auth
        with_smart_backend(                                           # SMART Backend Services bearer
            FhirLookup("epic", url=env("epic_fhir_base")),
            token_url=env("epic_token_url"), client_id=env("epic_client_id"),
            private_key=env("epic_smart_key"), scope="system/Patient.rs",  # read+search only
        )

    The read is **GET-only** (structurally read-only — a Handler cannot mutate the FHIR server through it;
    FHIR writes stay on the :func:`FHIR` outbound). The dial-out is gated by the **fail-closed**
    ``[egress].allowed_http`` allowlist (the same arm the FHIR outbound + SMART token endpoint use) — point
    the engine only at allowed hosts. Put secrets (``bearer_token`` / ``basic_*`` / SMART keys) in
    :func:`env`. TLS is on by default. ``verify_tls=False`` to an off-box host is refused unless
    ``tls_hop_attested`` below is set; ``MEFOR_ALLOW_INSECURE_TLS`` works only at
    ``[security].enforcement = warn``, and never crosses a cleartext ``http`` url (that takes
    ``tls_hop_attested`` or ``cleartext_accepted``, below). Neither declaration lifts a refusal of a
    lookup that sends a credential, over ``verify_tls=False`` or over cleartext ``http`` off this
    machine (vault BACKLOG #3230, #3533 item 4). The pure
    ``parsing/fhir/`` codec parses the reply, so a ``FhirLookup``-declaring graph needs the optional
    ``messagefoundry[fhir]`` extra.

    ``cleartext_accepted`` / ``cleartext_reason`` (ADR 0153) declare that this lookup's read hop is
    cleartext, is not secure, and the operator accepts that — a mandatory written reason, a loud WARN
    plus an audit record at every construction, and an entry in ``security_loosenings()`` /
    ``GET /security/posture`` naming this connection. Same flag/reason coherence rules as an
    ``outbound()``: the flag without a reason, a blank reason, or a reason without the flag all fail
    loud at load.

    ``tls_hop_attested`` / ``tls_hop_attested_reason`` (ADR 0092) make the opposite claim: this read hop
    is secure by means the engine cannot see, so an enforcing refusal ALLOWs it. Same coherence rules,
    and the same loosening report.

    ``tls_revocation_attested`` / ``tls_revocation_attested_reason`` (ADR 0173) attest that a
    revocation-checking PKI covers BOTH verifying hops of this lookup: the https read to the FHIR
    server (BACKLOG #2193) and the SMART token endpoint it signs in to, which is often a different
    host. One declaration crosses both, as an outbound's does, so the reason must hold for both.
    Same coherence rules, and the reason is recorded in the WARNING each hop logs when the
    attestation suppresses its refusal.

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""
    _reject_envref_headers("FhirLookup", headers)
    # ADR 0153: coherence-checked at the ONE authoring surface, exactly as build_outbound_connection
    # does for an outbound, so the declaration cannot reach the read executor unvalidated.
    try:
        _check_tls_ca_file("FhirLookup", tls_ca_file)
        _check_tls_ca_pin("FhirLookup", tls_ca_pin, tls_ca_file)
        _check_cleartext_acceptance(cleartext_accepted, cleartext_reason)
        _check_revocation_attestation(tls_revocation_attested, tls_revocation_attested_reason)
    except ValueError as exc:
        raise WiringError(f"fhir lookup {name!r}: {exc}") from exc
    settings: dict[str, Any] = {
        "url": url,  # stored under "url" (NOT base_url) so the egress gate reads the same key as FHIR()
        "fhir_version": fhir_version,
        "headers": headers or {},
        "bearer_token": bearer_token,
        "basic_user": basic_user,
        "basic_password": basic_password,
        "timeout_seconds": timeout_seconds,
        "verify_tls": verify_tls,
        "tls_ca_file": tls_ca_file,
        "tls_ca_pin": tls_ca_pin,
        "encoding": encoding,
    }
    # The cleartext and revocation declarations are NOT written into `settings`: they are the spec's
    # typed fields, and `wiring_runner._fhir_lookup_settings` mirrors them for the executor. A copy here
    # was a second source of truth that nothing but tests read.
    settings.update(
        _hop_attestation_entries(f"fhir lookup {name!r}", tls_hop_attested, tls_hop_attested_reason)
    )
    _refuse_attested_and_accepted(f"fhir lookup {name!r}", tls_hop_attested, cleartext_accepted)
    spec = FhirLookupSpec(
        name,
        settings,
        tls_revocation_attested=tls_revocation_attested,
        tls_revocation_attested_reason=tls_revocation_attested_reason,
        cleartext_accepted=cleartext_accepted,
        cleartext_reason=cleartext_reason,
    )
    _active_registry().add_fhir_lookup(spec)
    return spec


#: Settings an ``env()`` reference must not resolve blank (vault BACKLOG #2370). A blank
#: ``tls_ca_file`` reads as unset, so the hop would quietly trust what it trusts with no pin. A blank
#: literal is refused at load by ``_check_tls_ca_file``; this is the same refusal once the value is in.
_NON_BLANK_ENV_SETTINGS = frozenset({"tls_ca_file"})


#: The return annotations, as TEXT (``from __future__ import annotations``), that mark a factory whose
#: keyword parameters are settings :func:`resolve_env_settings` sees. Matched before anything is
#: evaluated, so a helper with an annotation that will not resolve is never touched.
#: ``DatabaseLookup`` registers rather than returns, so it is named.
_SETTINGS_FACTORY_RETURNS: Final = frozenset(
    {"ConnectionSpec", "FhirLookupSpec", "ReferenceSourceSpec"}
)
_SETTINGS_FACTORY_NAMES: Final = frozenset({"DatabaseLookup"})

#: The boolean settings a ``with_*`` composer in another module writes under a key that is not its
#: parameter's name (``with_smart_backend(enabled=)`` stores ``smart_enabled``), so the annotation
#: scan cannot find them (vault BACKLOG #3234), each with what a resolved ``None`` reads as. SMART
#: and OAuth2 read it as off, not the composer's default of on: reading a ``None`` as on would start
#: a token hop the author did not ask for. ``smart_auth_configured`` takes any falsy flag as off;
#: ``oauth2_auth_configured`` reads a non-bool flag as off and the build refuses it (vault BACKLOG
#: #5362), so this resolve is what lets an ``env()`` that resolves to ``None`` build as off. ``sign_enabled`` keeps
#: ``None``: its reader, ``OutboundSigning``, refuses it, and off would silently stop signing.
#: Listed rather than imported, so the first resolve does not load the composers' modules and
#: ``cryptography``. ``tests/test_env_uncast_bool_setting.py`` pins the key set against the source.
_COMPOSER_BOOL_SETTINGS: Final[Mapping[str, bool | None]] = MappingProxyType(
    {"smart_enabled": False, "oauth2_enabled": False, "sign_enabled": None}
)

#: The composer that writes each :data:`_COMPOSER_BOOL_SETTINGS` key, so a refusal names the call
#: the author wrote and not only the key it stored. ``tests/test_env_uncast_bool_setting.py`` pins
#: it against what each composer writes.
_COMPOSER_OF_BOOL_SETTING: Final[Mapping[str, str]] = MappingProxyType(
    {
        "smart_enabled": "with_smart_backend",
        "oauth2_enabled": "with_oauth2_client_credentials",
        "sign_enabled": "with_signing",
    }
)


class _BoolSettings(NamedTuple):
    """What :func:`_bool_settings` found. ``defaults`` maps each strict setting to the default its
    factories give it, or ``None`` where they disagree; ``dropped`` names any setting that is ``bool``
    on one factory and anything else on another, and ``split_defaults`` any whose factories give it
    different defaults. ``factories`` names each factory the scan read: one it misses reads its flags
    as text again and reports nothing (BACKLOG #3724). ``tests/test_env_uncast_bool_setting.py`` pins
    ``dropped`` and ``split_defaults`` empty, and ``factories`` against the source."""

    defaults: Mapping[str, bool | None]
    dropped: frozenset[str]
    split_defaults: frozenset[str]
    factories: frozenset[str]


@cache
def _bool_settings() -> _BoolSettings:
    """Every setting name a factory in this module annotates ``bool``, and every composer flag
    :data:`_COMPOSER_BOOL_SETTINGS` lists (vault BACKLOG #3234).

    :func:`resolve_env_settings` reads these strictly. It sees a settings mapping and not the factory
    that built it, and its callers include lookups, reference sources and trust anchors as well as
    connections, so it keys on the NAME. That is sound only while a name means one thing, so a name
    that is ``bool`` on one factory and anything else on another is dropped.

    The factories are found by their return annotation rather than listed: ``_TRANSPORTS`` names only
    the connection factories ``connections.toml`` offers, and this needs the lookup and reference
    factories too. The annotation is read the way the ``connections.toml`` type check reads it, through
    the same resolver and classifier, so the two cannot disagree on which settings are boolean.
    A composer in another module writes its flag under a key that is not its parameter's name
    (``with_smart_backend(enabled=)`` stores ``smart_enabled``), so those are listed in
    :data:`_COMPOSER_BOOL_SETTINGS`, with what a ``None`` reads as.
    Cached: the key set is closed, and the annotations are fixed once the module is imported."""
    from messagefoundry.config.connections_file import _classify, _factory_signature

    defaults: dict[str, set[object]] = {}
    other_names: set[str] = set()
    factories: set[str] = set()
    # A copy, so a global bound or removed mid-scan cannot raise "dictionary changed size during
    # iteration". Writers include at least another thread, a test patch, and a warning attributed to
    # a frame of this module, which adds __warningregistry__ here even when the warning is ignored.
    # list(), not tuple(): on a free-threaded build only list() copies a dict view under the dict's
    # lock; on a GIL build both are one uninterrupted copy.
    for obj in list(globals().values()):
        if not inspect.isfunction(obj) or obj.__module__ != __name__:
            continue
        if (
            obj.__annotations__.get("return") not in _SETTINGS_FACTORY_RETURNS
            and obj.__name__ not in _SETTINGS_FACTORY_NAMES
        ):
            continue
        signature = _factory_signature(obj)
        if signature is None:
            # Raised, not skipped: a skip would quietly read one factory's flags as text again.
            # A WiringError, so every caller's existing handling of a bad config applies.
            raise WiringError(f"factory {obj.__name__} has annotations that do not resolve")
        factories.add(obj.__name__)
        for param in signature.parameters.values():
            if param.kind is not inspect.Parameter.KEYWORD_ONLY:
                continue
            accepted = _classify(param.annotation)
            if (
                accepted is not None
                and accepted.scalars == {bool}
                and not accepted.mapping_values
                and not accepted.sequence_items
            ):
                defaults.setdefault(param.name, set()).add(param.default)
            else:
                other_names.add(param.name)
    for key, default in _COMPOSER_BOOL_SETTINGS.items():
        defaults.setdefault(key, set()).add(default)
    strict: dict[str, bool | None] = {}
    for name, seen in defaults.items():
        if name in other_names:
            continue
        only = next(iter(seen)) if len(seen) == 1 else None
        strict[name] = only if isinstance(only, bool) else None
    return _BoolSettings(
        defaults=MappingProxyType(strict),
        dropped=frozenset(defaults) & frozenset(other_names),
        split_defaults=frozenset(name for name, seen in defaults.items() if len(seen) != 1),
        factories=frozenset(factories),
    )


def _read_bool_setting(value: Any, default: bool | None) -> bool | None:
    """One boolean setting, read strictly: ``None`` takes the setting's own ``default``, so a
    connector that reads the flag with plain ``bool()`` cannot turn a default-on check off on a
    ``None``. Anything else is :func:`_cast_bool`, which raises ``ValueError``, with the value
    withheld, on a spelling it does not know, an empty string included."""
    return default if value is None else _cast_bool(value)


def _bool_literal_problem(key: str, value: Any) -> str | None:
    """Why the literal ``value`` may not stand on the boolean setting ``key``, or ``None`` when it
    may (vault BACKLOG #3234). :meth:`Registry.bool_literal_problems` says what is refused and why;
    :func:`refuse_bool_literals` asks it too, before a connection's own checks read a flag. The
    value is withheld.

    Raises :class:`WiringError` when a factory's annotations do not resolve (:func:`_bool_settings`)."""
    strict = _bool_settings().defaults
    if key not in strict or isinstance(value, EnvRef):
        return None
    if value is None and strict[key] is not None and key not in _COMPOSER_BOOL_SETTINGS:
        return None
    try:
        require_flag(value, f"setting {key!r}")
    except ValueError as exc:  # names the key and the type, never the value
        composer = _COMPOSER_OF_BOOL_SETTING.get(key)
        named = f" (the key {composer}(enabled=) writes)" if composer is not None else ""
        return f"{exc}{named}{_bool_remedy(key, value)}"
    return None


def _quoted_false_hint(value: object) -> str:
    """A hint for a false spelling in quotes, which every lax read takes as true. It says the value
    is a false spelling, never which."""
    if isinstance(value, str) and _BOOL_SPELLINGS.get(value.strip().lower()) is False:
        return " (a false spelling in quotes reads as true)"
    return ""


def _bool_remedy(key: str, value: object) -> str:
    """The remedy every refusal of a non-bool literal ends with, :func:`_quoted_false_hint` first.
    A hop-policy flag refuses ``env()`` (:func:`refuse_unresolved_hop_flags`), so it gets that
    flag's own remedy, :func:`_flag_hint`, rather than advice to write a reference. It gets no
    quoted-false hint either, since at least ``flag_from_settings`` refuses a string rather than
    reading a quoted false as true."""
    if key in HOP_POLICY_FLAGS:
        return _flag_hint(value)
    return f"{_quoted_false_hint(value)}; write True, False or an env() reference"


def _bool_literal_problems_in(settings: Mapping[str, Any]) -> Iterator[str]:
    """:func:`_bool_literal_problem` for every setting in ``settings``, in order. The one loop
    behind :func:`refuse_bool_literals` and :meth:`Registry.bool_literal_problems`."""
    for key, value in settings.items():
        if (bad := _bool_literal_problem(key, value)) is not None:
            yield bad


#: The setting each connection direction names another connection in: (setting, kind it names,
#: ADR). Build-check, the static graph and rename all read it as a name, so it must be a literal.
#: Keyed by direction because a factory shared by both directions carries both keys, and the other
#: direction's key is inert there (an MLLP inbound's reingress_to is never read).
_CONNECTION_NAME_SETTINGS: dict[str, tuple[str, str, str]] = {
    "outbound": ("reingress_to", "inbound", "ADR 0013"),
    "inbound": ("reply_from", "outbound", "ADR 0154"),
}


def _unnamed_connection_ref_problem(
    settings: Mapping[str, Any], direction: Literal["inbound", "outbound"]
) -> str | None:
    """The refusal :func:`refuse_unnamed_connection_refs` raises, without its location, or None."""
    setting, kind, adr = _CONNECTION_NAME_SETTINGS[direction]
    value = settings.get(setting)
    # A blank string is off to every build-time reader, as on origin/main, so only a non-string
    # (an env() reference) is refused here.
    if value is not None and not isinstance(value, str):
        return (
            f"{setting} must be a non-empty {kind} name, written as a literal string "
            f"(value withheld); env() is not accepted here ({adr})"
        )
    return None


def refuse_unnamed_connection_refs(
    settings: Mapping[str, Any], where: str, *, direction: Literal["inbound", "outbound"]
) -> None:
    """Refuse an outbound's ``reingress_to``, or an inbound's ``reply_from``, set to a non-string,
    such as an ``env()`` reference. A blank string is not refused here.

    Run at declaration, again by :meth:`Registry.graph_problems` on the loaded graph (which sees a
    ``deployed=False`` connection, as build-check does not), and again at build, because the
    settings dict stays mutable after the declaration returns. The message withholds the value: an
    ``env()`` reference's repr carries its key and default (BACKLOG #5966)."""
    problem = _unnamed_connection_ref_problem(settings, direction)
    if problem is not None:
        raise WiringError(f"{where}: {problem}")


def refuse_bool_literals(settings: Mapping[str, Any], where: str) -> None:
    """Refuse every non-bool literal on a boolean setting, in one error, before a connection's own
    checks or desugars read one (vault BACKLOG #3234). Those read flags by truthiness, so a quoted
    false would otherwise be refused as if it were set, or overwritten (``reingress_to`` sets
    ``capture_response``) before the load's :meth:`Registry.bool_literal_problems` could see it.
    Raising stops the config module, so a later declaration in it is not reached, as with every
    other refusal a declaration raises.

    A factory calls it too, on one of its own arguments, where a check inside the factory reads
    that argument by truthiness before ``inbound()`` or ``outbound()`` can refuse it, and names
    itself as ``where``, since it runs before the declaration has a name.

    It runs again at least where these build, on the declared settings before ``env()`` resolves,
    because the dict stays mutable and a Registry built in code was never loaded (vault BACKLOG
    #3234 added step 8): an inbound or outbound connection (``_source_config``, ``_dest_config``),
    a database lookup (the executor build and the build check), a FHIR lookup
    (``_fhir_lookup_settings``) and a reference set (the build check, ``refuse_reference_hop_flags``
    at start, and the sync). This is the one place that list is kept.

    Problems are joined with `` | ``, because a problem can hold a ``;`` before its remedy."""
    if problems := list(_bool_literal_problems_in(settings)):
        raise WiringError(f"{where}: " + " | ".join(problems))


def _refuse_non_bool_flags(
    where: str, flags: Mapping[str, object], *, none_inherits: tuple[str, ...] = ()
) -> None:
    """Refuse a flag ``inbound()`` or ``outbound()`` takes itself that is not a real ``bool``
    (vault BACKLOG #3234). The engine reads most of these by truthiness and resolves no ``env()``
    on them, so ``simulate="false"``, a non-zero number or a reference would read True. ``0`` and
    ``1`` are refused too, as :func:`~messagefoundry.config.models.require_flag` refuses them.
    ``None`` passes only on a flag in ``none_inherits``, where it means inherit the service
    default. The hop-policy flags are not passed here: their own checks refuse a non-bool first."""
    for key, value in flags.items():
        inherits = key in none_inherits
        if value is None and inherits:
            continue
        try:
            require_flag(value, key)
        except ValueError as exc:  # names the key and the type, never the value
            problem = str(exc)
        else:
            continue
        # Raised outside the handler, so the chain stays empty (tests/test_from_none_is_not_redaction.py).
        # Validation, a pydantic model, stores strict="false" as False, so the quoted-false hint
        # would be untrue there.
        hint = "" if key == "strict" else _quoted_false_hint(value)
        env_hint = " (no env() is resolved on this flag)" if _is_nested_envref(value) else ""
        tail = "; write True or False, or None to inherit" if inherits else "; write True or False"
        raise WiringError(f"{where}: {problem}{hint}{env_hint}{tail}")


def resolve_env_settings(
    settings: Mapping[str, Any], values: Mapping[str, Any], *, connection: str | None = None
) -> dict[str, Any]:
    """Return a copy of ``settings`` with every :class:`EnvRef` resolved against ``values``.

    A setting in :data:`_NON_BLANK_ENV_SETTINGS` whose reference resolves to a blank string is
    refused in the same error, naming the setting, the key and ``connection`` when given.

    Resolution order per ref: the environment value (cast if a ``cast`` was given), else its
    ``default``, else it's *missing*. A setting :func:`_bool_settings` names is then read with the
    strict spelling cast, from either source (vault BACKLOG #3234). Raises a single
    :class:`WiringError` listing **all** problems
    at once — both missing keys and values that fail their ``cast`` (naming the setting and the key,
    NEVER the value — BACKLOG #1183) — so
    the failure is loud and actionable, not a raw traceback that names nothing and aborts on the
    first bad value (fail loud, never blank; review M-22). A cast is an arbitrary callable, so
    **every** exception it raises is caught and redacted, not just ``ValueError``/``TypeError``
    (BACKLOG #1656), and so is a ``SystemExit`` from ``sys.exit()`` in it (vault BACKLOG #5105; see
    the handler)."""
    resolved: dict[str, Any] = {}
    missing: list[str] = []
    bad: list[str] = []
    blank: list[str] = []
    bool_defaults = _bool_settings().defaults
    bad_defaults: list[str] = []
    owner = f" of connection {connection!r}" if connection else ""
    for name, value in settings.items():
        if isinstance(value, EnvRef):
            if value.key in values:
                got, source, cast = values[value.key], "value", value.cast
            elif value.default is not _UNSET:
                # A default is never cast: env() reads a bool-cast default when the ref is made.
                got, source, cast = value.default, "default", None
            else:
                missing.append(value.key)
                continue
            # Vault BACKLOG #3234: a setting a factory annotates bool is read with the strict spelling
            # cast AFTER the ref's own cast, whatever that was. An uncast or str-cast ref would
            # otherwise hand the connector the text "false", which its bool()/truthiness read takes
            # as True. One read here rather than in each connector, so no reader can be missed.
            # None becomes the setting's own default (_read_bool_setting says why).
            want = "bool"
            try:
                if cast is not None:
                    want = _cast_name(cast)
                    got = cast(got)
                if name in bool_defaults:
                    want = "bool"
                    got = _read_bool_setting(got, bool_defaults[name])
            except (Exception, SystemExit) as exc:
                # BACKLOG #1656 limb 2: `Exception`, not `(ValueError, TypeError)`. A cast is
                # an arbitrary callable, so it can raise anything -- a `KeyError` from a
                # lookup-table cast was the measured case -- and a non-(ValueError, TypeError)
                # escaped this handler RAW, carrying the secret value in its own exception
                # text. That re-opened, for every other exception type, exactly the leak
                # BACKLOG #1183 closed for the ValueError arm. The redaction below is the
                # whole point of catching it, so it has to cover every way a cast can fail.
                #
                # `SystemExit` too (vault BACKLOG #5105): a cast that calls `sys.exit()` is a
                # script habit in a setting reader, not a request to stop. Uncaught, it left a
                # reload, and `messagefoundry check` ended with the cast's code, 0 included,
                # which reads as a pass; `sys.exit("...")` can also carry the value it was
                # handed. It is refused here like any other cast failure, its code and text
                # withheld. NEVER `BaseException`: a KeyboardInterrupt is an operator stopping
                # the work, not a cast failure, and must keep propagating.
                #
                # NEVER the raw value: a MEFOR_VALUE_* env() setting carries store passwords
                # and connector keys, and this string is raised at startup into the operator
                # log, the support bundle and GET /logs/tail (BACKLOG #1183). The value used to
                # appear TWICE here -- once from this f-string and once inside the cast's own
                # ValueError text ("invalid literal for int() with base 10: '<value>'") -- so
                # dropping only the f-string half would still have leaked it. Name the setting,
                # the key and the expected TYPE, which is the whole diagnostic an operator
                # needs to go fix the value they already hold.
                #
                # The WiringError below is raised OUTSIDE this block ON PURPOSE, so it
                # carries neither `__cause__` nor `__context__`. Chaining it (`raise ... from
                # exc`) would put the redacted-away text back within reach: a rendered
                # traceback prints the chained exception in full, and that traceback goes to
                # the same operator log, support bundle and GET /logs/tail this handler
                # exists to keep the value out of. Do not "improve" the diagnostic by
                # chaining -- it re-opens BACKLOG #1183 through the traceback.
                problem = (
                    f"setting {name!r} (env {value.key!r}): {source} is not a valid {want} "
                    f"({type(exc).__name__}; value withheld)"
                )
                # A default is written in the config, so it is reported apart from the
                # environment values, whose advice would send the author to the wrong place.
                if source == "default":
                    bad_defaults.append(problem.replace(" (env ", f"{owner} (env ", 1))
                else:
                    bad.append(problem)
                continue
            resolved[name] = got
            # A whole-table headers reference's environment value is held to the rule its
            # default= is held to at the factory (BACKLOG #5328): every connector's header builder
            # sends only a dict, and silently drops anything else.
            if (
                name == "headers"
                and source == "value"
                and got is not None
                and (problem_text := _resolved_headers_problem(got))
            ):
                bad.append(f"setting {name!r}{owner} (env {value.key!r}): {problem_text}")
                continue
            if name in _NON_BLANK_ENV_SETTINGS and isinstance(got, str) and not got.strip():
                # No ":" or "=" after the name: the log scrubber reads "LABEL: value" as a secret.
                blank.append(f"setting {name!r}{owner} (env {value.key!r}) pins nothing")
        else:
            # A literal is NOT read here, even on a bool setting: every pre-resolve reader (the
            # loosening registers, the build-time capture checks) reads spec.settings, so changing
            # a literal only in this copy would split one setting into two readings. Nothing here
            # refuses a non-bool literal either, so a caller must not assume one was refused before
            # it got here; refuse_bool_literals says which builds refuse one first.
            resolved[name] = value
    problems: list[str] = []
    if missing:
        problems.append("missing: " + ", ".join(sorted(set(missing))))
    if bad:
        problems.append("uncastable: " + "; ".join(bad))
    if blank:
        problems.append("blank: " + "; ".join(blank))
    parts: list[str] = []
    if bad_defaults:
        # Still one error, batched with any environment problems.
        parts.append(
            "env() default(s) unusable, fix them in the config — " + "; ".join(bad_defaults)
        )
    if problems:
        parts.append(
            "environment value(s) unusable — "
            + "; ".join(problems)
            + " — set/fix them in this environment's values (environments/<env>.toml or MEFOR_VALUE_*)"
        )
    if parts:
        raise WiringError("; ".join(parts))
    return resolved


def unprovisioned_env_settings(
    settings: Mapping[str, Any], values: Mapping[str, Any]
) -> frozenset[str]:
    """The names of the settings whose ``env()`` reference :func:`resolve_env_settings` would
    report *missing*: a key ``values`` does not hold, with no ``default``. A value that fails its
    cast, a blank pin and an unusable default are not missing, so they are not named here."""
    return frozenset(
        name
        for name, value in settings.items()
        if isinstance(value, EnvRef) and value.key not in values and value.default is _UNSET
    )


#: What :func:`_resolved_setting` returns for an ``env()`` reference it cannot resolve.
_UNRESOLVED = object()


def _resolved_setting(
    settings: Mapping[str, Any], key: str, default: object, env_values: Mapping[str, Any] | None
) -> object:
    """A connection's ``key`` setting, an ``env()`` reference resolved as the build
    resolves it with :func:`resolve_env_settings`, or :data:`_UNRESOLVED` when it cannot be: no
    values, a key the values do not hold and no default, or a value the resolution refuses, such
    as one whose cast fails, with no fall back to the default. The graph readers share it, at least
    the DATABASE, ECH, FHIR path-form and query-credential ones (vault BACKLOG #3766 item 32)."""
    value = settings.get(key, default)
    if not isinstance(value, EnvRef):
        return value
    if env_values is None:
        return _UNRESOLVED
    try:
        return resolve_env_settings({key: value}, env_values)[key]
    except WiringError:
        return _UNRESOLVED


#: The ``env()`` values the graph a registry guard is judging resolves against, set only while
#: :meth:`~messagefoundry.pipeline.engine.Engine.guard_registry` runs the guard. A guard takes the
#: graph alone, and several are chained into one, so this carries the values to the one that reads
#: them without changing what every other guard takes. ``None`` outside such a call.
_GUARDED_ENV_VALUES: ContextVar[Mapping[str, Any] | None] = ContextVar(
    "_GUARDED_ENV_VALUES", default=None
)


@contextmanager
def guarding_with_env_values(values: Mapping[str, Any]) -> Iterator[None]:
    """Make ``values`` what :func:`guarded_env_values` returns for the duration of the block."""
    token = _GUARDED_ENV_VALUES.set(values)
    try:
        yield
    finally:
        _GUARDED_ENV_VALUES.reset(token)


def guarded_env_values() -> Mapping[str, Any] | None:
    """The values the graph being guarded resolves against, or ``None`` when the caller is not
    inside :func:`guarding_with_env_values`, such as a guard called directly."""
    return _GUARDED_ENV_VALUES.get()


def referenced_env_keys(settings: Mapping[str, Any]) -> list[str]:
    """The environment keys a settings dict references (sorted, de-duplicated) — for tooling."""
    return sorted({v.key for v in settings.values() if isinstance(v, EnvRef)})


#: Settings keys whose values are credentials — redacted in the API metadata view. Secrets are
#: required to be ``env()`` refs (so they already render as ``{"env": ...}``); this is defence in
#: depth against an inline value, and it suppresses an ``env()`` *default* for a secret field. Covers
#: every credential-bearing connector setting (HTTP auth, DB user/password, SFTP key + passphrase).
_SECRET_SETTING_KEYS = frozenset(
    {
        "password",
        "username",
        "bearer_token",
        "basic_password",
        "basic_user",
        "key_password",
        "tls_key_password",  # MLLP-over-TLS encrypted-key passphrase (WP-13b)
        "private_key",
        "api_key",
        "token",
        # ADR 0024 — SMART Backend Services signing-key material (the minted access token / assertion
        # are runtime-only and never persisted, so only the key inputs need redacting in /metadata).
        "smart_private_key",
        "smart_private_key_password",
        # BACKLOG #65 — generic outbound HTTP auth secrets (OAuth2 client-credentials symmetric secret;
        # HTTP Digest / NTLM password). The minted bearer / digest response are runtime-only.
        "oauth2_client_secret",
        "http_auth_password",
        # BACKLOG #1106 follow-up — the HTTP Digest USERNAME, redacted defence-in-depth alongside
        # `basic_user`/`proxy_user`/`ws_username`/`credential_username`/`username` on the ground stated
        # there: a username names a principal and can leak directory structure. It was the sixth member
        # of a five-member class and the only one unclassified, because `with_http_digest` renames
        # parameter `user` into setting `http_auth_user` — the SAME parameter-to-setting boundary
        # `with_signing` crosses (`private_key` -> `sign_private_key`), which is the whole of #1106.
        # Measured before the fix: served verbatim by /metadata and printed by `graph --json`, with its
        # env() FALLBACK DEFAULT intact, beside a `proxy_user` that masked on the same object.
        "http_auth_user",
        # ADR 0126 (#127) — the forward/egress web-proxy credential. The Basic Proxy-Authorization header /
        # Digest response are runtime-only; the password + username inputs are redacted in /metadata (the
        # username alongside `basic_user`/`ws_username`, defence-in-depth).
        "proxy_password",
        "proxy_user",
        # ADR 0015 — WS-* SOAP outbound: the WS-Security UsernameToken credentials and the mTLS
        # client-key passphrase; credentials in their own right (no basic_* fallback since #5526).
        "ws_username",
        "ws_password",
        "client_key_password",
        # ADR 0085 — Direct S/MIME-over-SMTP: the signing-key passphrase. (``signing_key`` itself is a
        # *path* to the key file, like ``tls_key_file``/``client_key_file``, so it is not listed here.)
        "signing_key_password",
        # ADR 0132 (#111) — File-endpoint alternate Windows/UNC-share credential. The password is the
        # secret (env() only, enforced by the File() factory); the username is redacted defence-in-depth
        # alongside ``basic_user``/``ws_username``. ``credential_domain`` is non-secret (an AD domain
        # name), so it is intentionally not listed.
        "credential_username",
        "credential_password",
        # ADR 0154 (D6) — the inbound HTTP listener's intake-auth peer credential and its rotation
        # partner. Both are env()-only (enforced by the Http() factory) and rotatable, so they are
        # deliberately NOT in _NON_ROTATABLE_SECRET_SETTING_KEYS: that enrols them in the ASVS 13.3.4
        # fingerprinter and the 13.1.4 registration gate, which is the point. ``intake_api_key_header``
        # is a header NAME, not a credential, and is classified non-secret in tests/test_connection_api.
        "intake_api_key",
        "intake_api_key_next",
    }
)

#: Header names whose value is a credential — redacted inside a REST/SOAP ``headers`` table (the
#: project requires secrets via ``env()`` bearer/basic settings, not inline headers; this is defence
#: in depth for an operator who hard-codes one anyway). Compared case-insensitively.
_SECRET_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie"}
)

#: Substrings that make a header name credential-bearing. BACKLOG #1201.
#:
#: The five names above were the WHOLE test, by exact membership. That is the same defect as #1106 and
#: strictly worse, because header names are OPERATOR-AUTHORED FREE TEXT -- there is no factory, no
#: signature and no registry to enumerate, so an exhaustive list cannot exist even in principle.
#: Measured 2026-08-09 against the shipped list: ``X-Auth-Token``, ``X-Amz-Security-Token`` (an AWS
#: SigV4 session credential) and ``Private-Token`` (GitLab's standard auth header) were all returned
#: VERBATIM by ``/metadata`` and printed by ``graph --json``.
#:
#: So the test is by SHAPE, with the explicit set kept as a floor rather than deleted -- ``cookie``
#: matches no substring rule and must stay named.
_SECRET_HEADER_SUBSTRINGS = (
    "auth",
    "token",
    "secret",
    "credential",
    "password",
    "passphrase",
    "key",
)

#: Header names that CONTAIN a secret-ish substring and are not credentials. Each is here because
#: redacting it would destroy operator-visible routing or tracing information that is public by nature.
#: Suffix-matched, because the convention is consistent: an ``-id`` names something, it is not the thing.
_NOT_SECRET_HEADER_SUFFIXES = (
    "-id",
    "-url",
    "-uri",
    "-name",
    "-type",
    "-version",
    "-agent",
    "-for",
)

#: Exact non-credential headers whose name defeats the suffix rule. ``Idempotency-Key`` is the live one:
#: it carries "key" and is a client-generated REQUEST identifier, published in the API docs of every
#: service that uses it.
_NOT_SECRET_HEADERS = frozenset({"idempotency-key", "x-idempotency-key"})


#: Value shapes that are credentials whatever the header is called. The NAME rule below is a heuristic
#: over free text and therefore has a permanent blind spot -- a vendor picks ``X-Shared-Signature`` or an
#: opaque internal name and no substring matches. This is the second arm, and it closes that blind spot
#: from the other side: it does not matter what the header is called if the VALUE is recognisably a
#: credential. Deliberately narrow, because a false positive here masks a value an operator may need:
#:   - an RFC 7235 auth scheme prefix (``Bearer``/``Basic``/``Digest``/``Negotiate``/``AWS4-HMAC-...``),
#:     except a scheme word followed by prose, such as ``Basic metabolic panel`` (vault BACKLOG #4740)
#:   - a JWT, which is unmistakable and is what most opaque bearer headers actually carry
_JWT_SHAPE = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+$")

#: An RFC 7235 scheme word, then white space, then the rest of the value (vault BACKLOG #4740).
_SCHEME_THEN_REST = re.compile(r"^(?:bearer|basic|digest|negotiate)\s+(.*)$", re.I | re.S)

#: One prose word after a scheme, for :func:`_reads_as_prose_after_scheme`: at most 20 ASCII
#: letters, with at most one of ``,``, ``;``, ``.`` or ``:`` after them. A token, a base64 blob, a
#: SPNEGO blob or a JWT is longer, or holds a digit or other punctuation.
_PROSE_WORD = re.compile(r"[A-Za-z]{1,20}[,;.:]?")


def _decodes_to_a_basic_pair(word: str) -> bool:
    """Whether ``word`` is base64 for a ``user:password`` pair, padded or with its ``=`` padding
    stripped, as a short all-letter one can be (``dXNlcjpwYXNz``)."""
    try:
        return b":" in base64.b64decode(word + "=" * (-len(word) % 4), validate=True)
    except binascii.Error:  # not base64 at all, such as a length that leaves one spare character
        return False


def _is_prose_word(word: str) -> bool:
    """One word of prose after a scheme word: a :data:`_PROSE_WORD` in one letter case, all lower,
    all upper or capitalized (a random token of letters is almost always mixed case), that does
    not decode as base64 to a ``user:password`` pair."""
    letters = word.rstrip(",;.:")
    return (
        _PROSE_WORD.fullmatch(word) is not None
        and (letters.islower() or letters.isupper() or letters.istitle())
        and not _decodes_to_a_basic_pair(letters)
    )


def _reads_as_prose_after_scheme(rest: str) -> bool:
    """Whether the text after a scheme word is prose, such as ``metabolic panel`` in
    ``Basic metabolic panel``, rather than a credential (vault BACKLOG #4740).

    Every credential RFC 7235 defines is the scheme, white space, then ONE token68 word or an
    auth-param list, and every auth-param holds ``=``. So prose here is at least two words, each
    :func:`_is_prose_word`. A digit, an ``=`` or any other token68 punctuation anywhere, a word
    longer than 20 letters, a word in mixed letter case, or one that decodes to a Basic pair keeps
    the value a credential. What it cannot tell from prose: a token of at most 20 letters in one
    letter case that does not decode to such a pair, after another word, as in
    ``Bearer token abcdefghij``; ``docs/SECURITY-LOOSENING.md`` records that limit."""
    words = rest.split()
    return len(words) >= 2 and all(_is_prose_word(w) for w in words)


def _looks_like_a_credential_value(value: object) -> bool:
    """Is this VALUE a credential regardless of what the header is called?

    An auth-scheme prefix counts unless the rest is prose (:func:`_reads_as_prose_after_scheme`,
    vault BACKLOG #4740), so a clinical value such as ``Basic metabolic panel`` is not one."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if _JWT_SHAPE.match(v) or v.lower().startswith("aws4-hmac"):
        return True
    scheme = _SCHEME_THEN_REST.match(v)
    return scheme is not None and not _reads_as_prose_after_scheme(scheme[1])


#: Credential-bearing ODBC/libpq driver keywords, by SHAPE and case-insensitively (BACKLOG #1206).
#:
#: A THIRD predicate rather than reuse, and the first attempt at this fix proves why. I reached for
#: :func:`_is_secret_setting` -- and it returned False for every one of ``PWD``, ``Password`` and
#: ``sslpassword``, because it matches a fixed frozenset of MessageFoundry SETTINGS names and these are
#: ODBC DRIVER keywords with different spellings and different case. A fix that shipped on that
#: predicate would have masked nothing while reading as a fix, in the change closing a defect whose
#: whole shape is a control whose domain is narrower than its surface.
#:
#: ``pwd`` is listed explicitly because it is an ABBREVIATION and matches no substring rule -- it is
#: also the single most common spelling in a SQL Server DSN.
_SECRET_ODBC_SUBSTRINGS = (
    "pwd",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "passphrase",
)

#: ODBC keywords that carry a credential-ish substring and are PATHS, not material. Masking a path
#: hides configuration an operator needs to see and protects nothing: the file's contents never enter
#: settings. ``sslkey`` and ``sslcert`` are libpq file paths.
_NOT_SECRET_ODBC_KEYS = frozenset({"sslkey", "sslcert", "sslrootcert", "sslcrl"})


def _is_secret_odbc_key(name: str) -> bool:
    """Would printing this ODBC keyword's VALUE disclose a credential?"""
    low = str(name).strip().lower()
    if low in _NOT_SECRET_ODBC_KEYS or low.endswith(("_file", "_path")):
        return False
    return any(tok in low for tok in _SECRET_ODBC_SUBSTRINGS)


def _is_secret_header(name: str, value: object = None) -> bool:
    """Would printing this header's VALUE disclose a credential?

    TWO ARMS, because either alone has a gap. The NAME arm (see :data:`_SECRET_HEADER_SUBSTRINGS`) is a
    heuristic over operator-authored free text, so an opaque vendor header name defeats it. The VALUE
    arm catches those, and cannot be defeated by naming, but only recognises shapes it knows. Together
    they cover a name that looks like a credential OR a value that is one; neither is a proof.

    A false positive costs an operator one redacted value in a diagnostic view and one line in
    :data:`_NOT_SECRET_HEADERS`; a false negative serves a bearer credential to anyone holding
    ``MONITORING_READ``. The asymmetry is not close, so this errs toward redacting -- but the VALUE arm
    is kept narrow (auth-scheme prefixes and JWTs only) rather than "long and high-entropy", because
    masking every long header value would quietly destroy the view rather than protect it.

    **It is also a security control, not only a mask.** ``transports.rest.http_credentials_sent``
    reads it to decide whether a ``verify_tls=false`` hop carries a credential (vault BACKLOG
    #3230). Since vault BACKLOG #3533 that refusal also takes any name off its own allowlist. For
    that refusal, narrowing the NAME arm here changes only how a refused header is labelled, and
    narrowing the VALUE arm narrows it for the allowlisted names. Either still narrows the masking.
    **Over cleartext http off this machine there is no allowlist** (vault BACKLOG #3533 item 4):
    this function alone decides whether a static or per-message header is a credential the hop
    refuses, so narrowing EITHER arm lets that header cross there in the clear.
    """
    if _looks_like_a_credential_value(value):
        return True
    low = str(name).strip().lower()
    if low in _SECRET_HEADER_NAMES:
        return True
    if low in _NOT_SECRET_HEADERS or low.endswith(_NOT_SECRET_HEADER_SUFFIXES):
        return False
    return any(tok in low for tok in _SECRET_HEADER_SUBSTRINGS)


def _is_secret_setting(name: str) -> bool:
    """Is ``name`` a credential-bearing settings key?

    The single source of truth for **both** settings serializers — ``redacted_settings`` (the API
    ``/metadata`` view) and ``display_settings`` (``graph --json`` → stdout, CI logs, the IDE graph
    view). They must never disagree: a key masked on one surface and printed on the other is a
    disclosure wearing a false sense of cover, which is exactly how ``ws_password`` was served in
    plaintext while ``basic_password`` — the same credential — was masked.

    The ``body_secret_value_*`` prefix covers the SOAP body-secret values (ADR 0015 amendment /
    BACKLOG #236): the factory already forbids an inline literal and an ``env()`` default on them, so
    each renders as a bare ``{"env": key}`` regardless — but the prefix is belt-and-suspenders in case
    a value ever reaches a serializer resolved. The paired ``body_secret_tokens`` are **not** secret:
    a placeholder is public by nature (it sits in the committed Handler source).

    ``sign_private_key`` / ``sign_private_key_password`` are named EXPLICITLY (BACKLOG #1106), and the
    reason they were missing is the point. ``with_signing`` takes parameters ``private_key`` and
    ``private_key_password`` — both of which this function already classified — and RENAMES them on the
    way into the settings map (``transports/signing.py``). The parameter was covered and the setting it
    became was not, so both were served verbatim by ``/metadata`` behind ``MONITORING_READ`` alone and
    printed by ``graph --json``. Measured 2026-08-09; the leak predated the cell that scored it, so no
    change-detector was ever in play.

    NOT a ``sign_`` prefix rule: ``sign_key_id`` is an identifier, ``sign_algorithm`` and ``sign_header``
    are configuration, and a prefix would redact all three while reading as more thorough. The domain is
    guarded instead by ``tests/test_connection_factory_redaction_domain.py``, which calls every
    spec-returning factory and asserts nothing credential-shaped survives this function — at the level
    of EMITTED settings rather than parameters, which is the boundary the rename crosses."""
    return (
        name in _SECRET_SETTING_KEYS
        or name.startswith("body_secret_value_")
        or name in ("sign_private_key", "sign_private_key_password")
    )


#: Connector secret-setting keys that are IDENTIFIERS (usernames), not rotatable credentials — a
#: username names a principal, it is not itself cycled on a cadence (you rotate its paired *password*).
#: They live in :data:`_SECRET_SETTING_KEYS` only so ``/metadata`` redacts them defence-in-depth (a
#: username can leak directory structure). The **single source of truth** for "which secret settings are
#: rotatable": imported by ``tests/test_secret_rotation_inventory.py`` (the ASVS-13.1.4 registration gate)
#: and read by :func:`connector_secret_env_values` (the ASVS-13.3.4 rotation fingerprinter). That the
#: redaction list, the doc registration gate, and the runtime fingerprint set agree about which members
#: are credentials you rotate is **enforced by two gates, not assumed**: the forward gate
#: (``test_secret_setting_keys_are_registered``) proves every rotatable key is registered, and the
#: reverse gate (``test_registered_connector_secrets_are_reachable_by_the_fingerprinter``, BACKLOG #1009)
#: proves every registered connector secret is reachable by the fingerprinter — the direction a
#: hand-added registry entry (the SOAP ``body_secret_value`` class) had slipped through.
_NON_ROTATABLE_SECRET_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "username",
        "basic_user",
        "proxy_user",
        "ws_username",
        "credential_username",
        "http_auth_user",  # BACKLOG #1106 follow-up — the HTTP Digest principal; you rotate its password
    }
)


def connector_secret_env_values(
    registry: Registry, env_values: Mapping[str, Any]
) -> dict[str, str]:
    """The per-Connection ``env()``-sourced credential VALUES the wired graph references right now, keyed
    by their environment-value key (a NON-SECRET identifier) — the input to the ASVS-13.3.4 rotation
    watcher's ``extra_values`` (``pipeline/secret_rotation.reconcile_rotation_meta``), which fingerprints
    each with the sealed keyed MAC so a per-Connection connector credential is monitored for rotation
    exactly like the fixed ``MEFOR_*`` classes.

    It reads every declaration :meth:`Registry.settings_carriers` yields: each deployed inbound and
    outbound connection, ``DatabaseLookup``, ``FhirLookup`` and reference source (BACKLOG #5513), since
    each opens a hop with its own credential. A ``deployed=False`` connection is skipped, because it
    is never built and its values are never resolved (ADR 0111 AC-1), so the engine holds no
    credential of its to track.

    A top-level ``env()`` ref is included when the setting is one of three shapes
    (:func:`_env_secret_material`):

    * a **rotatable** credential setting, recognised by :func:`_is_secret_setting` (so the SOAP
      ``body_secret_value_<i>`` prefix class is covered, not only the fixed :data:`_SECRET_SETTING_KEYS`
      names) and not a non-rotatable identifier in :data:`_NON_ROTATABLE_SECRET_SETTING_KEYS`, whose
      environment value is a non-empty string, read raw as before;
    * a ``headers`` reference standing for the whole table, whose table holds a header
      :func:`_is_secret_header` reads as a credential;
    * a URL setting (:func:`_is_url_setting`) whose value carries userinfo or a query parameter
      ``secretscrub`` reads as a credential.

    The last two are resolved as the build resolves them (:func:`_resolved_setting`, so the reference's
    ``cast`` runs and a missing key falls back to its ``default=``), and only the credential VALUES
    are MAC'd, in a fixed encoding, so a renamed header or parameter, a harmless header or a new host
    is not read as a rotation. Values are returned **transiently** to be MAC'd — never persisted or
    logged; the map key is the operator-chosen env name, never the value. Settings sharing an env key
    collapse to one entry (one secret → one rotation clock).

    Inline (non-``env()``) credentials are skipped: they carry no stable per-environment identity to
    fingerprint. The factories forbid an inline value for a secret setting, but not a literal
    credential in a ``headers`` table or a ``url`` query, so such a credential gets no rotation clock
    here; the static-credential inventory lists it (BACKLOG #5510). A header ``env()`` nested inside a
    table is refused at load (:func:`_reject_envref_headers`), so it never reaches here."""
    out: dict[str, str] = {}
    for _kind, _name, settings, deployed in registry.settings_carriers():
        if not deployed:
            continue
        for name, value in settings.items():
            if not isinstance(value, EnvRef) or name in _NON_ROTATABLE_SECRET_SETTING_KEYS:
                continue
            if _is_secret_setting(name):
                raw = env_values.get(value.key)
                material = raw if isinstance(raw, str) and raw else None
            elif name == "headers" or _is_url_setting(name):
                # Resolved only for these two, so no other setting's cast runs here.
                material = _env_secret_material(
                    name, _resolved_setting(settings, name, None, env_values)
                )
            else:
                continue
            if material:
                out[value.key] = material
    return out


def _env_secret_material(name: str, resolved: object) -> str | None:
    """The credential values a resolved ``headers`` table or URL setting holds, as the string
    :func:`connector_secret_env_values` hands the rotation watcher, or ``None`` when it holds none.
    A table counts only as a ``dict``, the one type every connector's header builder sends."""
    if name == "headers":
        if not isinstance(resolved, dict):
            return None
        held = sorted(
            str(value) for key, value in resolved.items() if _is_secret_header(str(key), value)
        )
        return json.dumps(held) if held else None
    urls = [resolved] if isinstance(resolved, str) else resolved
    if not isinstance(urls, (list, tuple)):
        return None
    parts = [part for url in urls if isinstance(url, str) and (part := _url_credential_part(url))]
    return json.dumps(parts) if parts else None


def _url_credential_part(url: str) -> list[object] | None:
    """The userinfo and the credential query parameters' values of ``url``, or ``None`` when it
    has neither. A value that does not parse holds nothing this can read; the build refuses such a
    URL."""
    try:
        split = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    except ValueError:
        # Never the value or the parser's text, which can quote it: the setting holds a credential.
        _logger.debug("rotation watcher: a URL setting does not parse, so it is not fingerprinted")
        return None
    userinfo = split.netloc.rpartition("@")[0]
    query = sorted(value for key, value in pairs if _is_credential_param(key))
    return [userinfo, query] if userinfo or query else None


#: Settings whose value is a URL that may carry `user:password@` userinfo, by name suffix.
#: CORRECTED (review of a87fcb2932): this comment said a NAME set covered `proxy`, and no set
#: existed, so a `proxy` key was not a URL setting at all.
#: Review of 0c6b32e5c4: a bare ``uri`` and ``http_proxy``-style names were missed, so the suffix
#: rule now covers ``uri`` and ``proxy`` too (which also covers a bare ``proxy``).
#: BACKLOG #2721: the plurals too, so a list-valued ``fallback_urls`` is read as URLs.
_URL_SETTING_SUFFIXES = ("url", "uri", "endpoint", "proxy", "urls", "uris", "endpoints", "proxies")

#: Names that end in a URL word and hold no URL: a proxy EXCLUSION host list and an on/off flag
#: (BACKLOG #2721 shape 6), and the HTTP listener's list of proxy addresses, which an operator
#: needs to read in the settings view (BACKLOG #5525). Matched as the whole name or after a ``_``, so ``proxy_no_proxy`` is one
#: of them and ``proxy_url`` is not. The cost of a miss here is only over-masking.
_NOT_URL_SETTING_TAILS = ("no_proxy", "use_proxy", "trusted_proxies")


def _is_url_setting(name: str) -> bool:
    low = name.lower()
    if any(low == tail or low.endswith(f"_{tail}") for tail in _NOT_URL_SETTING_TAILS):
        return False
    return low.endswith(_URL_SETTING_SUFFIXES)


#: A URL scheme at the very start of a value, ``https://`` and the like. Shown in a withheld URL so
#: the view still says what kind of hop it is; a scheme holds none of the characters a secret needs.
_URL_SCHEME_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")

#: The placeholder a withheld URL renders as, after its scheme when it has one: the engine's one
#: spelling of "a credential was here", imported rather than restated.
_WITHHELD_URL = CREDENTIAL_PLACEHOLDER

#: Percent-escapes that withhold a URL setting whatever surrounds them: ``@`` and ``:`` (userinfo),
#: and ``&``, ``;``, ``?`` and ``#`` (BACKLOG #2721 shape 5), which a reader that decodes twice takes
#: as a separator, so ``a=1%26api_key=SECRET`` hides a credential name from a single decode. And
#: ``%25``, an escaped ``%``, for the same reader: ``api%255Fkey`` is ``api_key`` after two decodes.
_WITHHELD_URL_ESCAPES = ("%40", "%3a", "%26", "%3b", "%3f", "%23", "%25")

#: Credential words a DISPLAY name may hold ANYWHERE, compared casefolded with ``_``, ``-``, ``.``
#: and spaces removed (BACKLOG #2721 shape 3: ``sslpassword``, ``user[password]``,
#: ``x_api_key_v2``). Only words too specific to turn up inside an ordinary name: ``key``,
#: ``auth``, ``pass``, ``sig`` and ``session`` are left out, as ``keyword``, ``author``,
#: ``compass``, ``design`` and ``sessionCount`` show. Display only: the warning detector in
#: ``secretscrub`` keeps its narrower tail rule, so ``check`` and the egress warning are unchanged.
_DISPLAY_CREDENTIAL_WORDS = (
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "credential",
    "token",
    "apikey",
    "accesskey",
    "bearer",
    "authorization",
    "signature",
    "jwt",
)

#: Short credential words a PATH segment may BE, whole, after a trailing ``s`` is dropped. Too
#: short for the anywhere rule above, but a whole segment that is ``key`` or ``session`` names what
#: the next segment holds. ``auth`` is left out on purpose: an older Keycloak puts every endpoint
#: under ``/auth/realms/``, and withholding all of them would hide the OAuth endpoints the shape-4
#: ruling keeps readable. The ruling still withholds an endpoint BELOW a credential word, such as
#: ``/token/introspect`` or ``/sessions/123/messages``: over-masking is its safe direction.
_DISPLAY_CREDENTIAL_SEGMENTS = frozenset({"key", "pass", "session", "sig"})

#: What splits a decoded path into segments for the shape-4 rule: ``/``, and ``\``, which a WHATWG
#: reader of an ``http`` URL takes for ``/``.
_PATH_SEPARATORS = re.compile(r"[/\\]")


def _squash_name(name: str) -> str:
    """``name`` casefolded, without the separators the warning detector splits a name on."""
    return "".join(ch for ch in name.casefold() if ch not in _QUERY_NAME_SEPARATORS)


def _names_a_credential(name: str) -> bool:
    """Whether a decoded query or path NAME holds a credential word anywhere in it.

    A name that ends in a known non-secret (:data:`~messagefoundry.secretscrub._QUERY_NOT_CREDENTIAL_TAILS`,
    such as ``pageToken``) is not one, unless a credential word also sits outside that ending. The
    ending is judged without one trailing index or digits, by :func:`_base_name`, so
    ``pageToken[0]`` is a cursor, while ``user[password]`` and ``pageToken[password]`` are not.
    The warning detector reads more (:func:`~messagefoundry.secretscrub._base_names`: every
    trailing index, and bracket keys as segments), so it may call a name such as
    ``pageToken[0][0]`` a cursor while this withholds it. That only over-masks."""
    squashed = _squash_name(name)
    if not any(word in squashed for word in _DISPLAY_CREDENTIAL_WORDS):
        return False
    base = _squash_name(_base_name(name))
    for tail in _QUERY_NOT_CREDENTIAL_TAILS:
        if base.endswith(tail):
            before, _tail, after = squashed.rpartition(tail)
            return any(word in before + after for word in _DISPLAY_CREDENTIAL_WORDS)
    return True


def _has_credential_named_segment(value: str) -> bool:
    """Whether any ``name=value`` segment, split at every ``?``, ``&``, ``#`` and ``;``, has a name
    :func:`_names_a_credential` matches. The same walk as
    :func:`~messagefoundry.secretscrub.has_credential_like_segment`, with the wider name rule: a name
    drops tab, CR and LF before it is percent-decoded, as ``urlsplit`` drops them first."""
    for segment in _SEGMENT_SEPARATORS.split(value):
        name, equals, _value = segment.partition("=")
        if equals:
            name = name.replace("\t", "").replace("\r", "").replace("\n", "")
            if _names_a_credential(urllib.parse.unquote_plus(name)):
                return True
    return False


def _has_credential_path_segment(path: str) -> bool:
    """Whether a path has a credential word as a whole segment with another segment after it, as
    ``/token/SECRET`` and ``/api_key/SECRET/x`` do (BACKLOG #2721 shape 4).

    MANAGER RULING (batch 255): the LAST segment is not read, so ``/oauth2/token`` stays readable;
    a credential word with nothing after it names an endpoint rather than introducing a value. The
    path is percent-decoded before it is split, so an escaped ``/`` splits too. A ``\\`` splits as
    well, as a WHATWG reader of an ``http`` URL takes it for ``/``. Empty segments are skipped, so
    ``/token/`` ends in ``token``, and a segment is judged without its ``;`` parameters. A segment
    is a credential word by the short whole-word set, by the anywhere rule, or by the warning
    detector's own name test (``private_key``, ``sessionid``)."""
    segments = [s for s in _PATH_SEPARATORS.split(urllib.parse.unquote(path)) if s]
    for segment in segments[:-1]:
        bare = segment.partition(";")[0]
        word = _squash_name(bare)
        if {word, word.removesuffix("s")} & _DISPLAY_CREDENTIAL_SEGMENTS:
            return True
        if _names_a_credential(bare):
            return True
        # The detector reads a bare ``auth`` as a credential name; as a path segment it is the
        # Keycloak prefix the comment on _DISPLAY_CREDENTIAL_SEGMENTS keeps readable.
        if word != "auth" and _is_credential_param(bare):
            return True
    return False


def _url_may_carry_a_credential(value: str) -> bool:
    """Whether a URL setting must be withheld from a settings view, by a COARSE rule. This is the
    one statement of the rule; the docs point here.

    Any of these withholds it: an ``@`` anywhere in it; a ``%40``, ``%3A``, ``%26``, ``%3B``,
    ``%3F``, ``%23`` or ``%25`` anywhere in it, any case (:data:`_WITHHELD_URL_ESCAPES`); a value
    ``urlsplit`` refuses; a credential-looking query name by the credential refusals' reading of
    the warning detector (:func:`~messagefoundry.secretscrub.credential_query_params` with
    ``refusal=True``, so ``?code=`` too); a credential-looking name in any
    ``name=value`` segment after a ``?``, ``&``, ``#`` or ``;``
    (:func:`~messagefoundry.secretscrub.has_credential_like_segment`), or a credential word anywhere
    in such a name (:func:`_has_credential_named_segment`); or a path segment that is a credential
    word with another segment after it, in the path or a hash-route fragment
    (:func:`_has_credential_path_segment`). It does not try to
    find WHERE a secret is: three review rounds on PR 1912 each found a URL reader that disagreed
    with a mask that did. The cost is the view: a URL with an ``@`` in its path or query, such as an
    email address, is withheld too, and so is ``/v1/secret/data/app``, which names a secret's path.

    The ``@`` and escape tests read the value with tab, CR and LF removed, as ``urlsplit`` removes
    them before any reader decodes the host: ``%<TAB>40`` is ``%40`` to that reader.

    It covers at least the shapes above, not every place a URL can hold a secret: a secret that is a
    bare path segment with no credential word before it (``/services/T000/B000/SECRET``) has no name
    to find, and is shown. Each step is one scan of the value, so the rule is linear in its length."""
    cleaned = value.replace("\t", "").replace("\r", "").replace("\n", "")
    if "@" in cleaned:
        return True
    folded = cleaned.casefold()
    if any(escape in folded for escape in _WITHHELD_URL_ESCAPES):
        return True
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return True
    return (
        has_credential_like_segment(value)
        or bool(credential_query_params(value, refusal=True))
        or _has_credential_named_segment(value)
        or _has_credential_path_segment(parts.path)
        # A hash route, ``#/token/SECRET/x``, is a path to the page that reads it.
        or _has_credential_path_segment(parts.fragment)
    )


def _mask_url(value: str) -> str:
    """A URL setting as ``redacted_settings`` shows it: unchanged, or ``<scheme>://<redacted>`` when
    :func:`_url_may_carry_a_credential` says it may carry one (just ``<redacted>`` when the value
    does not start with a scheme and ``//``).

    BACKLOG #1207. ``url="https://user:SECRET@host/path"`` was returned verbatim by both serializers
    while ``proxy_password`` on the SAME object masked -- the credential was safe in the typed field
    and disclosed in the URL beside it.

    CORRECTED (Manager decision on PR 1912, 2026-10-01): #1207 masked only the password and kept the
    user, host and path, and later rounds tried to mask exactly what each URL reader reads. Each
    round of review found a reader that disagreed with the mask. This rule withholds the whole URL
    instead, failing closed, and gives up the user, host and path in the view for such a URL."""
    if not _url_may_carry_a_credential(value):
        return value
    scheme = _URL_SCHEME_PREFIX.match(value)
    return f"{scheme.group(0)}{_WITHHELD_URL}" if scheme else _WITHHELD_URL


def _redact_header_name(name: object) -> str:
    """One header's NAME, rendered JSON-safe and secret-free (BACKLOG #1649).

    A name is normally a string, and the factories refuse a reference in this slot -- but this is a
    DISPLAY control over settings that reach it from elsewhere too, and an :class:`EnvRef` key was
    handled by neither axis. It kept its ``default`` under ``str()``/``repr()`` AND left the key a
    non-str object, so ``json.dumps`` refused the whole map: measured, ``GET /metadata`` and
    ``graph --json`` raised rather than rendering. Name it by its env key, as the refusal does."""
    if _is_nested_envref(name):
        return _envref_label(name)
    return str(name)


#: How deep a settings view walks a nested value (BACKLOG #2721). Settings nest a level or two; the
#: cap exists so a structure that holds itself, built in Python, cannot recurse without end. A value
#: past it renders as ``"***"``, failing closed.
_MAX_VIEW_DEPTH = 8


def _marker_key(marker: Mapping[str, Any]) -> str:
    """A raw marker's env KEY for a view. A key that is not text is no key anyone set on purpose,
    and rendering it could carry a nested default, so it renders as ``"***"``. So does a key that
    looks like a credential: a code-first ``headers`` table whose one header is named ``env`` has
    the marker's shape, and its value is the header's (review of the #2721 build)."""
    key = marker["env"]
    if not isinstance(key, str) or _looks_like_a_credential_value(key):
        return "***"
    return key


def _view_stop(value: object, depth: int) -> object | None:
    """Where a nested walk stops, shared by :func:`_view_value` and :func:`_redact_header_value`:
    ``"***"`` past :data:`_MAX_VIEW_DEPTH`, ``{"env": key}`` for a nested reference in either shape
    (its default dropped), and ``None`` to go on."""
    if depth > _MAX_VIEW_DEPTH:
        return "***"
    if isinstance(value, EnvRef):
        return {"env": value.key}
    if _is_env_marker(value):
        return {"env": _marker_key(value)}
    return None


def _view_items(value: object, render: Callable[[object], object]) -> object:
    """``value`` with ``render`` applied to each item when it is a container, else ``value``.

    A key is named by :func:`_redact_header_name`, so an :class:`EnvRef` key is not a raw object.
    A set comes back as a list and any other sequence keeps its kind, so ``json.dumps`` takes all
    of them (BACKLOG #2721 shape 7: a list was never walked)."""
    if isinstance(value, Mapping):
        return {_redact_header_name(k): render(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return tuple(render(v) for v in value)
    if isinstance(value, list | set | frozenset):
        return [render(v) for v in value]
    return value


def _redact_header_value(name: str, value: object, depth: int = 0) -> object:
    """One header's value, scrubbed. Handles the ``EnvRef`` case the headers branch used to miss.

    BACKLOG #1207. The headers branch had no ``EnvRef`` arm, so an ``env()`` ref inside a headers
    table came back as the RAW OBJECT -- not JSON-safe, and carrying its ``default`` intact. The same
    ``env()`` on a top-level credential correctly emits ``{"env": key}`` with the default dropped, so
    the hole was INSIDE the one container this control claims to handle.

    THE DEFAULT IS DROPPED FOR EVERY HEADER, not only credential-shaped ones. A header value sourced
    from ``env()`` is a credential by intent -- nobody env-refs a ``Content-Type`` -- so the name
    heuristic is the wrong gate here, and it is exactly the gate that failed: the measured instance
    used ``X-Vendor-Thing``, which matches no substring rule.

    BOTH NESTED SHAPES ARE DROPPED, not just the ``EnvRef`` one (BACKLOG #1649). The factory now
    refuses either shape, but this is a DISPLAY control over settings that reach it from more places
    than one factory call -- a hand-built ``ConnectionSpec``, a stored graph, a settings map built
    before that refusal existed -- so it must drop the default wherever the value came from. The raw
    ``connections.toml`` marker was served verbatim here, fallback secret included, because
    ``parse_env_setting`` never descends into a nested table and so the ``EnvRef`` arm never saw it.

    A CONTAINER value is walked item by item with these same rules (BACKLOG #2721), so
    ``["Bearer ..."]`` under an opaque name is caught by the value arm."""
    if (stop := _view_stop(value, depth)) is not None:
        return stop
    if _is_secret_header(name, value):
        return "***"
    return _view_items(value, lambda item: _redact_header_value(name, item, depth + 1))


def _view_value(name: str, value: object, depth: int = 0) -> object:
    """A value under setting ``name``, below the setting's own reference layer: a default, an item
    of a container, or a plain top-level value. BACKLOG #2721 shapes 1, 2 and 7.

    A nested reference renders as ``{"env": key}`` with ITS default dropped. A default inside a
    default has no reading anyone needs in a view, and showing it is how
    ``env("a", default=env("b", default=SECRET))`` printed the secret and how the raw
    :class:`EnvRef` it left behind made ``json.dumps`` refuse the whole view. A string under a URL
    setting is withheld by :func:`_mask_url`, in a list as at the top, and a credential-shaped
    string under ``headers`` is masked. A ``headers`` table and an ``odbc_params`` bag get their own
    key rules, so a whole-table ``env()`` default is scrubbed like a literal table. Inside any other
    mapping, a key with a rule of its own takes that rule (:func:`_view_entry`)."""
    if (stop := _view_stop(value, depth)) is not None:
        return stop
    if isinstance(value, str):
        if name == "headers" and _looks_like_a_credential_value(value):
            # A header value reached outside a table: an env() default or a list item.
            return "***"
        # BACKLOG #1207 and ASVS 14.2.1: withheld whole when it may carry a credential; the
        # rule is stated once, on _url_may_carry_a_credential.
        return _mask_url(value) if _is_url_setting(name) else value
    if name == "headers" and isinstance(value, Mapping):
        # Both axes: a header NAME is rendered through _redact_header_name before it is used as
        # the output key AND before it is handed to the value rule, so a reference in the name
        # slot neither survives nor reaches _is_secret_header as a repr carrying its default.
        return {
            (safe := _redact_header_name(k)): _redact_header_value(safe, v, depth + 1)
            for k, v in value.items()
        }
    if name == "odbc_params" and isinstance(value, Mapping):
        # BACKLOG #1206. This bag is documented as carrying "only static driver keywords", and the
        # redactor honoured that by not descending -- so a credential inside it was served verbatim
        # by /metadata behind MONITORING_READ and printed by graph --json, on the SAME object whose
        # top-level `password` masked correctly.
        #
        # It is not merely operator misuse, which is why this masks rather than warns. The typed
        # fields carry exactly ONE credential (`username`/`password`, key names configurable via
        # `odbc_user_key`/`odbc_password_key`), and `_reject_envref_odbc_params` refuses `env()`
        # here. So a connection needing a SECOND driver credential -- libpq `sslpassword` beside
        # `PWD` -- has no typed home and no env() form, and the inline literal is the only
        # expressible shape. A refusal that removes the SAFE expression while leaving the UNSAFE
        # one is not a mitigation.
        #
        # Keys only, by a predicate of their own: real static driver keywords (`Encrypt`,
        # `TrustServerCertificate`, `ApplicationIntent`) are not credential-shaped, and the ones
        # that are -- `PWD`, `Password`, `sslpassword` -- are credentials. Values are NOT
        # shape-tested here: a driver keyword's value is opaque and masking on its content would
        # hide ordinary configuration with nothing to say so. A nested reference still renders
        # by its key only (BACKLOG #2721).
        #
        # THIS IS A DISPLAY FIX, NOT A STORAGE FIX. The credential remains an inline literal in
        # the config file. Keeping it out of the file needs `env()` to work here, which needs
        # nested settings to be env-resolved -- filed as #1206's route-onward, deliberately not
        # folded in, because it changes the resolution path and what the refusal above means.
        return {
            _redact_header_name(k): (
                "***" if _is_secret_odbc_key(k) else _view_value(_rule_name(name, k), v, depth + 1)
            )
            for k, v in value.items()
        }
    if (
        name == "headers"
        and isinstance(value, list | tuple)
        and len(value) == 2
        and isinstance(value[0], str)
    ):
        # A (name, value) pair, the list form httpx takes: the header rule, judged by its name.
        # The name is value-tested too, so two bare values are not read as name and value.
        header = "***" if _looks_like_a_credential_value(value[0]) else value[0]
        pair = [header, _redact_header_value(value[0], value[1], depth + 1)]
        return tuple(pair) if isinstance(value, tuple) else pair
    if isinstance(value, Mapping):
        return {
            _redact_header_name(k): _view_entry(name, k, v, depth + 1) for k, v in value.items()
        }
    return _view_items(value, lambda item: _view_value(name, item, depth + 1))


def _view_entry(parent: str, key: object, value: object, depth: int) -> object:
    """One entry of a nested mapping under setting ``parent``. A key that is a URL setting,
    ``headers`` or ``odbc_params`` takes that rule. Otherwise a key that is a credential setting
    name, or holds a credential word (:func:`_names_a_credential`, so ``client_secret``), masks
    its value, as does a credential-shaped value (``Bearer ...``). Any other key keeps the
    parent's rule, so a URL under ``fallback_url`` is still a URL."""
    if _has_own_rule(key):
        return _view_value(str(key), value, depth)
    if isinstance(key, str) and (
        _is_secret_setting(key) or _names_a_credential(key) or _looks_like_a_credential_value(value)
    ):
        return "***"
    return _view_value(parent, value, depth)


def _has_own_rule(key: object) -> bool:
    """Whether a nested key is a setting name with a rule of its own: a URL setting, ``headers`` or
    ``odbc_params``."""
    return isinstance(key, str) and (key in ("headers", "odbc_params") or _is_url_setting(key))


def _rule_name(parent: str, key: object) -> str:
    """The setting name whose rule a nested entry under ``parent`` takes."""
    return str(key) if _has_own_rule(key) else parent


def _view_setting(name: str, value: object) -> object:
    """One top-level setting as :func:`redacted_settings` shows it.

    An ``env()`` reference shows its key, and its default by :func:`_view_value` unless the setting
    is a credential, when the default is dropped so a fallback secret can't leak. The RAW
    ``connections.toml`` marker, ``{"env": ..., "default": ...}``, gets the same treatment when it
    reaches this view undecoded (a hand-built spec, a stored graph): review of 0c6b32e5c4 found its
    default served verbatim, and BACKLOG #2721 found the same for a non-URL setting such as
    ``headers``."""
    is_secret = _is_secret_setting(name)
    if isinstance(value, EnvRef):
        key, default = value.key, value.default
    elif is_secret:
        return "***"
    elif _is_env_marker(value):
        key, default = _marker_key(value), value.get("default", _UNSET)
    else:
        return _view_value(name, value)
    ref: dict[str, Any] = {"env": key}
    if default is not _UNSET and not is_secret:
        ref["default"] = _view_value(name, default, 1)
    cast = value.get("cast") if _is_env_marker(value) else None
    if isinstance(cast, str) and cast in _NAMED_CASTS:
        ref["cast"] = cast  # a named cast is public, and the IDE graph view shows it
    return ref


def redacted_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    """A JSON-safe, secret-scrubbed view of a connection's settings for the API ``/metadata`` endpoint:
    each EnvRef becomes ``{"env": key}`` (the value is never resolved — only the key is shown), a
    credential field rendered inline is replaced with ``"***"`` (an ``env()`` *default* is dropped for
    a credential field so a fallback secret can't leak), a credential header inside a ``headers``
    table is redacted too, and a URL setting that may carry a credential is withheld whole as
    ``<scheme>://<redacted>`` (:func:`_mask_url`). Every default and every container is walked by
    the same rules (:func:`_view_value`), and ``json.dumps`` takes what comes back."""
    return {name: _view_setting(name, value) for name, value in settings.items()}


def display_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    """A JSON-safe view of settings for introspection (``messagefoundry graph --json`` and the IDE
    graph view): each EnvRef becomes ``{"env": key[, default]}``.

    Credentials are scrubbed exactly as the API ``/metadata`` view scrubs them. This output reaches a
    terminal, a CI log and the IDE, so it earns the *same* treatment, not a weaker one — it used to
    apply none at all, printing an inline credential verbatim and an ``env()`` *default* (a fallback
    secret) for every connection in the graph."""
    return redacted_settings(settings)


def MLLP(
    *,
    host: str | EnvRef | None = None,  # OUTBOUND: the downstream peer (required; may be env()).
    # INBOUND: omit — the bind interface is a service setting ([inbound].bind_host), not authored.
    port: int | EnvRef,
    encoding: str = "utf-8",
    # Inbound DoS guards (defaults mirror transports.mllp.DEFAULT_*; pass None/0 to disable):
    max_connections: int | None = 256,  # cap concurrent clients (connection-flood guard)
    max_connections_per_host: int | None = 32,  # cap concurrent clients from ONE peer address
    receive_timeout: float | None = 60.0,  # close a client idle this many seconds (slowloris)
    max_frame_bytes: int | None = 16 * 1024 * 1024,  # cap one frame's bytes (OOM guard); both dirs
    max_frame_seconds: float | None = 60.0,  # cap one frame's life, from its first byte of any kind
    max_inflight_frames: int
    | None = 32,  # inbound: cap frames in the pre-ACK handling path at once, per listener
    # INBOUND message-RATE pacing. Unlike the caps above these default to OFF, and that is ruled
    # rather than accidental: a rate on a clinical interface is only safe at a number taken from a
    # real feed profile. Both are parameters of this factory, and a connections.toml inbound entry
    # desugars through it, so either surface sets them. Over budget the listener PAUSES READING so TCP
    # back-pressures the sender: nothing is dropped, refused, NAK'd or reordered, which the
    # count-and-log invariant requires (a discarding limiter was never an option here).
    max_messages_per_second: float | None = None,  # None/0 = no rate bound (the shipped default)
    message_burst: float
    | None = None,  # allowance over the sustained rate; None = one second's worth
    connect_timeout: float = 10.0,  # outbound: TCP connect timeout (seconds)
    timeout_seconds: float = 30.0,  # outbound: wait this long for the ACK
    no_ack: bool = False,  # OUTBOUND (MLLP-only): fire-and-forward — skip the ACK read, deliver on the TCP write (at-most-once-confirmation; ADR 0124). Incompatible with capture_response/reingress_to.
    # Persistent outbound connection (ADR 0067) — outbound-only (inbound ignores them, like
    # timeout_seconds); pass None/0 on the two freshness knobs to disable that check:
    persistent: bool = False,  # outbound default (this release): connect-per-send; True = reuse ONE connection (opt-in, ADR 0067)
    idle_timeout_seconds: float
    | None = 60.0,  # outbound: don't reuse a connection idle longer than this
    max_connection_age_seconds: float
    | None = None,  # outbound: recycle by age (LB/firewall hygiene)
    encoding_characters: str | None = None,  # OUTBOUND: re-encode MSH-1/MSH-2 delimiters per dest
    hl7_raw_separators: bool = False,  # OUTBOUND: emit reserved separators as RAW bytes, not \F\..\T\ escapes (BACKLOG #107)
    capture_response: bool = False,  # outbound: capture the application ACK (MSA/ERR) as a reply (ADR 0013)
    verify_ack_control_id: bool = False,  # outbound: require the ACK's MSA-2 to echo the sent MSH-10 (BACKLOG #82)
    send_min_interval_seconds: float
    | None = None,  # outbound: min seconds between sends on this lane (rate pacing; BACKLOG #82)
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    # --- TLS (WP-13b, ADR 0002) — per-connection MLLP-over-TLS ---
    tls: bool = False,  # turn TLS on (inbound: present a server cert; outbound: verify the peer)
    tls_cert_file: str
    | None = None,  # inbound: SERVER cert (required when tls); outbound: CLIENT cert (mTLS)
    tls_key_file: str | None = None,  # private key for tls_cert_file
    tls_key_password: str
    | EnvRef
    | None = None,  # passphrase for an ENCRYPTED tls_key_file (put the secret in env())
    tls_ca_file: str
    | None = None,  # trust anchor — inbound: verify client certs (mTLS); outbound: verify server
    tls_ca_pin: str
    | None = None,  # BOTH: SHA-256 of tls_ca_file; a mismatch refuses (BACKLOG #1142, #2371)
    tls_crl_file: str
    | None = None,  # INBOUND: opt-in CRL for mTLS client certs (#1005): a bare PEM CRL (#1890)
    tls_client_subjects: Mapping[str, Sequence[str]]
    | None = None,  # INBOUND: expected senders: issuing CA's DN -> QUALIFIED "SAN:DNS:<v>" / "CN:<v>"
    tls_verify: bool = True,  # OUTBOUND: verify the server cert (false is MITM-able, and is refused unless MEFOR_ALLOW_INSECURE_TLS is set at [security].enforcement = warn)
    tls_check_hostname: bool = True,  # OUTBOUND: require the server cert to match `host`
    # OUTBOUND: honour an EXPIRED server cert (#129). The chain's signatures are still verified, and
    # the hostname too unless tls_check_hostname=False; at least the other chain certificates' and a
    # CRL's validity windows are not (relax_verify_expiry).
    tls_allow_expired: bool = False,
    tls_ciphers: str
    | None = None,  # BOTH: opt-in OpenSSL cipher string for THIS hop; unset = the inherited default (ADR 0188)
) -> ConnectionSpec:
    """An MLLP endpoint. Inbound uses port plus the inbound resource caps described below (the bind
    interface comes from the service's ``[inbound].bind_host``, so ``host`` is rejected on an
    inbound); outbound uses host/port/connect_timeout/timeout_seconds/max_frame_bytes. ``encoding``
    applies to framing in both directions. ``capture_response`` (outbound, ADR 0013) records the
    application ACK as a captured reply (a negative ACK still dead-letters/retries unchanged).

    **Inbound resource caps (BACKLOG #1725).** ``max_connections`` (256) bounds concurrent sockets on
    the listener and ``max_connections_per_host`` (32) bounds concurrent sockets from ONE peer
    address, which is the term ``max_connections`` does not carry since it counts sockets rather than
    hosts. ``receive_timeout`` (60 s) bounds SILENCE between reads and **resets on every byte
    received**, so ``max_frame_seconds`` (60 s) bounds one frame's life from the first byte of any
    kind after the last completed frame — that is what reaches a peer trickling a byte at a time,
    which is never idle (vault BACKLOG #2847 moved the start off the start byte).
    ``max_frame_bytes`` (16 MiB) bounds the same frame's size. ``max_inflight_frames`` (32, inbound
    only) bounds how many complete frames the listener hands to its handler at once; a frame over
    it waits for a slot and is never refused. Each is disabled by ``None``/``0``.

    What the #1725 caps do NOT cover, and when to change one, is stated **once** on
    ``DEFAULT_MAX_CONNECTIONS_PER_HOST``, ``DEFAULT_MAX_FRAME_SECONDS`` and
    ``DEFAULT_MAX_INFLIGHT_FRAMES`` in ``messagefoundry.transports.mllp`` — including the two cases an operator is most likely to meet:
    a listener behind a source-NAT proxy, and a feed carrying large embedded documents. Read those rather than a summary here; ``docs/CONNECTIONS.md`` carries the same two in
    operator form.

    **Inbound message-rate pacing (BACKLOG #1249).** ``max_messages_per_second`` bounds how fast one
    accepted inbound connection may feed messages in; ``None``/``0`` (the default) is no bound.
    ``message_burst`` sizes the allowance above that sustained rate; ``None`` **and** ``0`` both mean
    one second's worth of it -- **not** an unbounded burst, and **not** a burst of zero. ``None`` or
    ``0`` in any spelling, including the text ``"0"``, takes the rate, and a negative is refused at
    build (BACKLOG #1872). Both keys reach the
    connector from here or from a ``connections.toml`` inbound entry, which desugars through this same
    factory.

    The history behind that last sentence -- the connector read both keys before either was a
    parameter here, so text written in that window described the setting as reachable through no
    surface at all, and some of it outlived the window -- is stated HERE, and cited from
    ``tests/test_connection_schema.py`` and ``tests/test_security_doc_rate_limits.py``. Treat it as
    the CANONICAL statement, not the only one: at least ``docs/SECURITY.md``'s ingest row and the two
    pacing test modules say it independently. Why the ledger number sits in this paragraph and not in
    the parameter comment above it -- that comment becomes an operator-facing GUI heading; see
    :mod:`messagefoundry.config.connection_schema`.

    **Persistent outbound connection (ADR 0067).** Ships **opt-in** this release: ``persistent=False``
    is the default (connect-per-message — today's proven posture, dial a fresh connection per delivery).
    ``persistent=True`` (the opt-in — the MLLP-standard posture) makes the outbound reuse **one**
    lazily-established connection across deliveries instead of dialing per message, eliminating the
    per-message TCP/TLS handshake and its ``TIME_WAIT`` port pressure. A stale cached connection is
    detected **before any payload byte is written** and transparently redialed once (uncharged); any
    failure after the payload was written discards the connection, is charged, and retries per policy —
    the documented at-least-once duplicate window, unchanged in kind (receivers must stay idempotent).
    ``idle_timeout_seconds`` (default 60) refuses to reuse a connection idle longer than that;
    ``max_connection_age_seconds`` (off by default) recycles by age. The default flips to
    ``persistent=True`` in a subsequent release once the ADR 0067 §8 trigger is met; enable it now on
    sustained high-rate lanes. ``persistent=False`` also stays the compat mode for partners that
    require connection-per-message.

    ``no_ack`` (**outbound only**, BACKLOG #117 / ADR 0124) is fire-and-forward: when ``True`` the
    connector writes + drains and confirms delivery **on the TCP write** — it reads **no** ACK and
    validates **no** MSA-1, so there is **no NAK-driven and no ACK-timeout-driven retry**
    (*at-most-once-confirmation*; a connect/drain failure is still charged + retried, so receivers must
    stay idempotent). ``False`` (the default) is **byte-identical** (read + validate one ACK). It
    composes with ``persistent=True`` (no handshake *and* no ACK wait) and is **incompatible** with
    ``capture_response``/``reingress_to`` (there is no ACK to capture) — both rejected at ``check``,
    a flag behind ``env()`` only once it resolves (:func:`refuse_capture_conflicts`).

    ``encoding_characters`` (**outbound only**, Corepoint ``MsgSend -override component`` parity) makes
    this destination re-encode each outgoing message with a different set of HL7 delimiters before
    framing. Give the **5 MSH delimiter characters in MSH order** — MSH-1 (field separator) followed by
    the four MSH-2 characters (component, repetition, escape, subcomponent) — e.g. the HL7 default is
    ``"|^~\\\\&"``. The connector parses the payload with its *current* (MSH-derived) delimiters,
    rewrites MSH-1/MSH-2, and re-serializes the whole body with the new ones, so a downstream re-parse
    yields the same logical fields under the new delimiters. ``None`` (the default) leaves the payload
    **byte-identical** — fully backward compatible. The string is validated at connector build (exactly
    five characters, all distinct). A non-HL7 payload that can't be parsed, or a value the new delimiters
    cannot carry as data, fails the delivery permanently (a ``NegativeAckError`` with code ``reencode``,
    ADR 0204 and ADR 0206), so the row is dead-lettered at once rather than silently corrupted. On a
    batched outbound the whole envelope is rewritten, so the refusal takes the whole batch with it
    (ADR 0206 records this gap).

    ``hl7_raw_separators`` (**outbound only**, BACKLOG #107) is a deliberate escape-hatch for a partner
    that **cannot decode HL7 escape sequences**: when ``True`` the connector emits the four reserved
    **structural** separators as RAW bytes (``\\F\\ \\S\\ \\R\\ \\T\\`` → the message's own
    field/component/repetition/subcomponent character) instead of their escape sequences, reading the
    reserved chars from the payload's own MSH and re-serializing via the parsed model (never string
    slicing). ``False`` (the default) leaves the payload **byte-identical** — fully backward compatible.
    Enabling it can produce **non-conformant** output (a formerly-escaped ``^`` now reads as a component
    separator) — that is the point; use it only for such a broken partner. A non-HL7 payload that can't be
    parsed fails the delivery permanently, as above. It composes with ``encoding_characters`` (the
    delimiter rewrite runs first, then the raw-separator emit).

    **TLS (WP-13b).** ``tls=True`` wraps the connection: inbound presents ``tls_cert_file``/``tls_key_file``
    (a server identity; ``tls_ca_file`` adds opt-in mTLS — require + verify a client cert); outbound
    verifies the server cert against ``tls_ca_file`` (or the system trust store) with hostname checking,
    and may present ``tls_cert_file`` for mTLS.

    **The inbound CA is checked before it is trusted** (BACKLOG #1142). ``tls_ca_pin`` is its
    optional SHA-256. A pin that does not match refuses. Under ``[security].enforcement = enforce``
    the engine also refuses a CA another account can replace, or one whose permissions it cannot
    read; a matching pin lets the second case load. The Http and DICOM listeners take the same key.

    ``verify_ack_control_id`` (**outbound only**, BACKLOG #82) tightens the *accept* decision: when
    ``True``, a **positive** ACK (MSA-1 AA/CA) is accepted only if its MSA-2 (message control id)
    equals the sent message's MSH-10 — a reply carrying a different control id is treated as a
    correlation failure (retryable ``DeliveryError`` → the pipeline retries per the at-least-once
    path). Both control ids are read separator-aware from the message (never hardcoded ``|^~\\&``).
    ``False`` (the default) leaves delivery **byte-identical** — no correlation is performed. If the
    outgoing message's own MSH-10 is absent/unreadable there is nothing to correlate, so the check is
    skipped and the message delivers as before. A reject (AR/CR) that names a
    different, non-empty MSA-2 is the same retryable correlation failure (BACKLOG #5681); a reject
    with a matching or empty MSA-2 stays final, and AE/CE is not correlated.

    ``send_min_interval_seconds`` (**outbound only**, BACKLOG #82) paces this lane's egress: the engine
    holds each ``send`` until at least this many seconds have elapsed since the previous send on the
    **same** outbound started, so a partner that cannot absorb bursts sees a bounded send rate. Pacing is
    **per-envelope** — one interval per ``send()`` call — so a batching outbound (ADR 0082) counts a whole
    ``BHS``…``BTS`` batch as ONE interval (it throttles the send RATE, not a per-message rate; a strict
    per-message cap is a future refinement). The delay is a pure **wait**, enforced at the pipeline's
    delivery seam: it never reorders (strict per-lane FIFO holds — the row is already claimed) and is
    cancellable by the connection's stop signal. Independent outbounds pace independently (a per-lane
    clock, not a shared bucket). ``None``/``0`` (the default) = **no pacing**, delivery byte-identical.
    A negative value is rejected at wiring. ``tls_key_password`` decrypts a passphrase-encrypted
    ``tls_key_file`` (supply it via ``env()`` so the secret stays out of config — mirrors the API
    listener's ``MEFOR_API_TLS_KEY_PASSWORD``); omit it for an unencrypted key. ``tls_verify=False``
    (outbound) is MITM-able and refused unless ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at
    ``[security].enforcement = warn`` (loud warning) —
    exactly like LDAPS / SQL Server. TLS is TLS 1.2+ and composes with the ``[egress].allowed_mllp``
    allowlist (both enforced). ``tls_allow_expired=True`` (outbound, #129 / ADR 0094) is the **granular**
    alternative to ``tls_verify=False`` for the narrow real-world case of a partner whose server
    certificate has lapsed: it honours an **expired** cert while STILL verifying the chain's signatures
    and, unless ``tls_check_hostname=False``, the hostname (a wrong-host / untrusted-chain cert is
    still rejected). At least the intermediates' and the trust anchor's validity periods, and a CRL's
    own window, go unchecked too (``relax_verify_expiry``). It logs a WARN, and — because verification
    stays ON — is NOT an insecure hop the #200 posture gate refuses. Default ``False`` = byte-identical.

    ``tls_ciphers`` (**both directions**, ADR 0188) is the opt-in OpenSSL cipher string for **this
    hop**, the per-connection sibling of ``[api].tls_ciphers``. Unset (the default) the listener and
    the destination offer the approved AEAD suites, the default on every hop the engine builds
    (BACKLOG #300). A legacy peer that speaks only CBC cannot negotiate TLS 1.2 with them, nor, since
    BACKLOG #2042, one that speaks only AES-128-GCM. This setting cannot reopen either: the fix is a
    reviewed change to ``_APPROVED_TLS_SUITES``. Set, the
    string is validated by the **same** strict allow-list that guards ``[api].tls_ciphers`` (AEAD-only,
    forward-secret, encrypting, peer-authenticating, 128-bit floor) and then applied, so opting in
    NARROWS this one hop. A rejected string fails loud at construction, surfaced by
    ``messagefoundry check`` / dry-run. Any OpenSSL ``@`` directive is refused too, for being one:
    ``@SECLEVEL=0`` lowers the security level without naming a suite (BACKLOG #2106).

    ``tls_client_subjects`` (**inbound only**, BACKLOG #4907) names the senders this listener
    expects. ``tls_ca_file`` alone admits any certificate its CAs ever signed; this binds each
    sender to a name under the CA that issued it, in the same table ``Http``'s
    ``intake_client_subjects`` takes: ``{"CN=Acme CA,O=Acme": ["SAN:DNS:partner.example"]}``. A
    verified certificate with no listed name under the loaded CA whose key signed it is refused:
    each message its first read completes is recorded as ``ERROR``, then answered ``AR`` where the
    inbound replies in HL7, and the connection closes. ``docs/CONNECTIONS.md`` states which names count
    and how they match. It needs ``tls=True`` and ``tls_ca_file``; unset, nothing changes."""
    if tls_client_subjects is not None:
        # The subjects check reads tls by truthiness, so 0 would be refused as "needs tls=True".
        refuse_bool_literals({"tls": tls}, "MLLP")
    client_subjects = _mllp_client_subjects(tls_client_subjects, tls=tls, tls_ca_file=tls_ca_file)
    _check_listener_ca(ConnectorType.MLLP, tls, tls_ca_file, tls_ca_pin)
    return ConnectionSpec(
        ConnectorType.MLLP,
        {
            "host": host,
            "port": port,
            "encoding": encoding,
            "max_connections": max_connections,
            "max_connections_per_host": max_connections_per_host,
            "receive_timeout": receive_timeout,
            "max_frame_bytes": max_frame_bytes,
            "max_frame_seconds": max_frame_seconds,
            "max_inflight_frames": max_inflight_frames,
            "max_messages_per_second": max_messages_per_second,
            "message_burst": message_burst,
            "connect_timeout": connect_timeout,
            "timeout_seconds": timeout_seconds,
            "no_ack": no_ack,
            "persistent": persistent,
            "idle_timeout_seconds": idle_timeout_seconds,
            "max_connection_age_seconds": max_connection_age_seconds,
            "encoding_characters": encoding_characters,
            "hl7_raw_separators": hl7_raw_separators,
            "capture_response": capture_response,
            "verify_ack_control_id": verify_ack_control_id,
            "send_min_interval_seconds": send_min_interval_seconds,
            "reingress_to": reingress_to,
            "tls": tls,
            "tls_cert_file": tls_cert_file,
            "tls_key_file": tls_key_file,
            "tls_key_password": tls_key_password,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "tls_crl_file": tls_crl_file,
            "tls_client_subjects": client_subjects,
            "tls_verify": tls_verify,
            "tls_check_hostname": tls_check_hostname,
            "tls_allow_expired": tls_allow_expired,
            "tls_ciphers": tls_ciphers,
        },
    )


def _mllp_client_subjects(value: Any, *, tls: Any, tls_ca_file: Any) -> dict[str, list[str]] | None:
    """``MLLP``'s ``tls_client_subjects`` checked at factory time, or ``None`` when unset (#4907).

    The table's shape is ``Http``'s ``intake_client_subjects``, checked by the same function. Then
    each rule refuses a setting that would be inert, refuse everyone with no start-time error, or
    admit a class of certificates: an empty table, a listener with no client CA (no certificate is
    requested, so none is listed), a name that is not ``CN:<value>`` / ``SAN:<type>:<value>``, and
    a ``SAN:`` name :func:`~messagefoundry.credential.unmatchable_san_reason` says
    ``cert_name_candidates`` can never yield: at least a type ``ssl`` never reports or spells
    otherwise (``SAN:IP:...`` for ``SAN:IP Address:...``, ``SAN:dns:`` for ``SAN:DNS:``), a
    placeholder ``ssl`` reports for a name it cannot render (``SAN:othername:<unsupported>``, the
    X400Name and EdiPartyName forms), a value ``ssl`` may have cut short, and an IP address,
    DirName or othername in a form ``ssl`` never writes. A placeholder or a cut-short value is
    refused because it stands for every certificate carrying such a name, not one sender.
    ``Http``'s ``intake_client_subjects`` checks shape only."""
    if value is None:
        return None
    setting = "MLLP tls_client_subjects"
    subjects = _intake_subjects_by_issuer(value, factory="MLLP", key="tls_client_subjects")
    if not subjects:
        raise WiringError(
            f"{setting} names no issuing CA; omit the setting to leave the allowlist off, since an "
            "empty one would read as a control that admits no one"
        )
    if not tls or not tls_ca_file:
        raise WiringError(
            f"{setting} needs tls=True and tls_ca_file: without a client CA the listener requests "
            "no certificate, so no sender could be listed. It is an inbound setting; an outbound "
            "connection refuses it whatever else is set"
        )
    unqualified = [
        n for names in subjects.values() for n in names if not QUALIFIED_CERT_NAME.fullmatch(n)
    ]
    if unqualified:
        raise WiringError(
            f"{setting} entries must be qualified: {len(unqualified)} are not "
            "'SAN:<type>:<value>' / 'CN:<value>', each part non-empty. A certificate's names are "
            "matched as 'SAN:DNS:<value>' and 'CN:<value>', so any other name matches nothing and "
            "would refuse the sender it names"
        )
    reasons = [
        reason
        for names in subjects.values()
        for n in names
        if (reason := unmatchable_san_reason(n)) is not None
    ]
    if reasons:
        raise WiringError(
            f"{setting} has {len(reasons)} SAN entr{'y' if len(reasons) == 1 else 'ies'} a "
            f"certificate's names can never match as written; the first is {reasons[0]}"
        )
    return subjects


def Tcp(
    *,
    host: str | EnvRef | None = None,  # OUTBOUND: the downstream peer (required; may be env()).
    # INBOUND: omit — the bind interface is a service setting ([inbound].bind_host), not authored.
    port: int | EnvRef,
    # Framing: a preset name ("stx_etx" | "vt_fs" | "mllp") OR explicit start/end[/trailer] byte ints.
    framing: Literal["stx_etx", "vt_fs", "mllp"] | None = "stx_etx",
    start: int | None = None,  # explicit start delimiter byte (use instead of `framing`)
    end: int | None = None,  # explicit end delimiter byte
    trailer: int | None = None,  # explicit optional trailer byte
    encoding: str = "utf-8",
    # Inbound DoS guards (defaults mirror MLLP; pass None/0 to disable):
    max_connections: int | None = 256,  # cap concurrent clients (connection-flood guard)
    receive_timeout: float | None = 60.0,  # close a client idle this many seconds (slowloris)
    max_frame_bytes: int | None = 16 * 1024 * 1024,  # cap one frame's bytes (OOM guard); both dirs
    max_connections_per_host: int
    | None = 32,  # inbound: cap concurrent clients from ONE peer address
    max_frame_seconds: float | None = 60.0,  # inbound: cap one frame's life, from its first byte
    # INBOUND message-RATE pacing (BACKLOG #1114) — the MLLP pacer, ported. Unlike the caps above
    # these default to OFF, and that is ruled rather than accidental: a rate on a clinical interface
    # is only safe at a number taken from a real feed profile. Over budget the listener PAUSES
    # READING so TCP back-pressures the sender: nothing is dropped, refused or reordered, which the
    # count-and-log invariant requires. One bucket per connection, as on MLLP.
    max_messages_per_second: float | None = None,  # None/0 = no rate bound (the shipped default)
    message_burst: float
    | None = None,  # allowance over the sustained rate; None = one second's worth
    connect_timeout: float = 10.0,  # outbound: TCP connect timeout (seconds)
    timeout_seconds: float = 30.0,  # outbound: send/await-reply timeout
    # Persistent outbound connection (ADR 0067 §9 / BACKLOG #97) — outbound-only; None/0 on a freshness knob disables it:
    persistent: bool = False,  # outbound: reuse ONE connection across deliveries (opt-in; default connect-per-send)
    idle_timeout_seconds: float
    | None = 60.0,  # outbound: don't reuse a connection idle longer than this
    max_connection_age_seconds: float
    | None = None,  # outbound: recycle by age (LB/firewall hygiene)
    expect_reply: bool = False,  # outbound: read one framed reply and treat it as confirmation
    capture_response: bool = False,  # outbound: capture the framed reply (requires expect_reply, ADR 0013)
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    # --- OUTBOUND TLS (BACKLOG #311): MLLP's client settings; an inbound refuses every one ---
    tls: bool = False,  # outbound: TLS to the peer, verifying its cert (an inbound has no TLS listener)
    tls_cert_file: str | None = None,  # outbound: CLIENT cert presented for mTLS
    tls_key_file: str | None = None,  # outbound: private key for tls_cert_file
    tls_key_password: str
    | EnvRef
    | None = None,  # outbound: passphrase for an ENCRYPTED tls_key_file (put the secret in env())
    tls_ca_file: str | None = None,  # outbound: trust anchor that verifies the peer's cert
    tls_ca_pin: str | EnvRef | None = None,  # outbound: SHA-256 of tls_ca_file; a mismatch refuses
    tls_verify: bool = True,  # outbound: verify the peer cert (false is MITM-able and refused while enforcing)
    tls_check_hostname: bool = True,  # outbound: require the peer cert to match `host`
    tls_allow_expired: bool = False,  # outbound: honour an EXPIRED peer cert, chain still verified (#129)
    tls_ciphers: str
    | None = None,  # outbound: opt-in OpenSSL cipher string for THIS hop (ADR 0188)
) -> ConnectionSpec:
    """A raw-TCP endpoint with **configurable delimiter framing**, relaying the payload **opaquely**
    (no structured parse) — built for X12-over-TCP feeds. Set ``framing`` to a preset
    (``"stx_etx"`` = ``0x02``/``0x03``, the default; ``"vt_fs"``/``"mllp"`` = ``0x0B``/``0x1C``/``0x0D``)
    **or** give explicit ``start``/``end`` (with optional ``trailer``) delimiter byte ints — not both.

    Inbound takes no ``host`` (the bind interface is ``[inbound].bind_host``); pair it with
    ``content_type="x12"`` on ``inbound(...)`` so the body routes as a ``RawMessage`` (ADR 0004).
    There is **no HL7 ACK**, and no reply of any kind: the engine writes nothing back on the inbound
    socket, because routing runs after the ingress commit rather than inside the accept. Reply to a
    partner by returning ``Send("<outbound>", payload)``; returning the payload BARE is an authoring
    error and raises (BACKLOG #1687). Outbound dials ``host``/``port``, frames + sends; with ``expect_reply`` it waits for one
    framed reply and treats receiving it as confirmation (the reply is **not** parsed — X12 997/TA1
    acks are a deferred follow-up). Delivery is at-least-once → the receiver **must be idempotent**.

    **Inbound connection bounds (vault BACKLOG #2606)** are MLLP's, at MLLP's defaults:
    ``max_connections_per_host`` (32) caps concurrent sockets from ONE peer address, so set it to
    ``None``/``0`` behind a source-NAT proxy where every partner shares one address; and
    ``max_frame_seconds`` (60 s) bounds one frame from the first byte of any kind after the last
    completed frame, which is what reaches a peer that trickles bytes and so is never idle. Raise it with ``max_frame_bytes``.

    **Inbound message-rate pacing (BACKLOG #1114).** ``max_messages_per_second`` bounds how fast one
    accepted connection may feed messages in; ``message_burst`` is how large a burst passes before the
    sustained rate applies (default: one second's worth). Over budget the listener **pauses reading**
    before its next read, so TCP back-pressures the sender — **no message is dropped, refused or
    reordered**. Both ship **off**, which is a deliberate exception to this connector's usual
    secure-default rule: a guessed rate on a clinical interface throttles real traffic, so the number
    has to come from your own feed profile.

    ``persistent=true`` (ADR 0067 §9 / BACKLOG #97) reuses one lazily-established connection across
    deliveries (default ``false`` = connect-per-send, byte-identical); a stale socket is redialed once
    **before any byte is written** (uncharged), and any post-write failure is charged + retried.
    ``idle_timeout_seconds``/``max_connection_age_seconds`` bound reuse (``None``/``0`` = off).

    **Outbound TLS (BACKLOG #311).** ``tls=True`` wraps the outbound connection as ``MLLP()``'s
    outbound is wrapped, with the same settings and the same rules: the peer's certificate is
    verified against ``tls_ca_file`` (or the system trust store) with its hostname, and
    ``tls_cert_file`` presents a client certificate. A verified hop is no cleartext hop, so it needs
    no ``cleartext_accepted``; off-loopback under ``[security].enforcement = enforce`` it owes what
    every verifying outbound owes: a CRL reaching its context (``[tls].crl_file`` through the resolved
    anchor) or ``tls_revocation_attested`` with its reason. **An inbound has no TLS listener**, and
    a TLS setting on one is refused: terminate TLS in front of it and declare ``tls_hop_attested``."""
    _check_listener_ca(ConnectorType.TCP, tls, tls_ca_file, tls_ca_pin)
    return ConnectionSpec(
        ConnectorType.TCP,
        {
            "host": host,
            "port": port,
            "framing": framing,
            "start": start,
            "end": end,
            "trailer": trailer,
            "encoding": encoding,
            "max_connections": max_connections,
            "receive_timeout": receive_timeout,
            "max_frame_bytes": max_frame_bytes,
            "max_connections_per_host": max_connections_per_host,
            "max_frame_seconds": max_frame_seconds,
            "max_messages_per_second": max_messages_per_second,
            "message_burst": message_burst,
            "connect_timeout": connect_timeout,
            "timeout_seconds": timeout_seconds,
            "persistent": persistent,
            "idle_timeout_seconds": idle_timeout_seconds,
            "max_connection_age_seconds": max_connection_age_seconds,
            "expect_reply": expect_reply,
            "capture_response": capture_response,
            "reingress_to": reingress_to,
            # BACKLOG #311: RAW_CLIENT_TLS_DEFAULTS's keys, which the inbound refusal reads;
            # tests/test_rawtcp_tls_outbound.py holds the two sets equal.
            "tls": tls,
            "tls_cert_file": tls_cert_file,
            "tls_key_file": tls_key_file,
            "tls_key_password": tls_key_password,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "tls_verify": tls_verify,
            "tls_check_hostname": tls_check_hostname,
            "tls_allow_expired": tls_allow_expired,
            "tls_ciphers": tls_ciphers,
        },
    )


def X12(
    *,
    host: str | EnvRef | None = None,  # OUTBOUND: the downstream peer (required; may be env()).
    # INBOUND: omit — the bind interface is a service setting ([inbound].bind_host), not authored.
    port: int | EnvRef,
    encoding: str = "utf-8",
    # Inbound DoS guards (defaults mirror MLLP/TCP; pass None/0 to disable):
    max_connections: int | None = 256,  # cap concurrent clients (connection-flood guard)
    receive_timeout: float | None = 60.0,  # close a client idle this many seconds (slowloris)
    max_interchange_bytes: int | None = 16
    * 1024
    * 1024,  # cap one interchange's bytes (OOM); both dirs
    max_connections_per_host: int
    | None = 32,  # inbound: cap concurrent clients from ONE peer address
    max_frame_seconds: float | None = 60.0,  # inbound: cap one interchange's life, ISA to IEA
    # INBOUND interchange-RATE pacing (BACKLOG #1114) — the MLLP pacer, ported; one token per ISA/IEA
    # interchange, which is this connector's frame. Defaults to OFF for the ruled reason in MLLP().
    max_messages_per_second: float | None = None,  # None/0 = no rate bound (the shipped default)
    message_burst: float
    | None = None,  # allowance over the sustained rate; None = one second's worth
    connect_timeout: float = 10.0,  # outbound: TCP connect timeout (seconds)
    timeout_seconds: float = 30.0,  # outbound: send/await-reply timeout
    # Persistent outbound connection (ADR 0067 §9 / BACKLOG #97) — outbound-only; None/0 on a freshness knob disables it:
    persistent: bool = False,  # outbound: reuse ONE connection across deliveries (opt-in; default connect-per-send)
    idle_timeout_seconds: float
    | None = 60.0,  # outbound: don't reuse a connection idle longer than this
    max_connection_age_seconds: float
    | None = None,  # outbound: recycle by age (LB/firewall hygiene)
    expect_reply: bool = False,  # outbound: read one returned interchange and treat it as confirmation
    # --- ADR 0016: synchronous request/response (real-time eligibility 270/271, 278N, 277) ---
    capture_response: bool = False,  # capture the returned interchange (271/TA1) as a reply (ADR 0013)
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    ta1_required: bool = False,  # outbound: a delivery that reads no TA1/business reply is a retry
    # --- OUTBOUND TLS (BACKLOG #311): MLLP's client settings; an inbound refuses every one ---
    tls: bool = False,  # outbound: TLS to the peer, verifying its cert (an inbound has no TLS listener)
    tls_cert_file: str | None = None,  # outbound: CLIENT cert presented for mTLS
    tls_key_file: str | None = None,  # outbound: private key for tls_cert_file
    tls_key_password: str
    | EnvRef
    | None = None,  # outbound: passphrase for an ENCRYPTED tls_key_file (put the secret in env())
    tls_ca_file: str | None = None,  # outbound: trust anchor that verifies the peer's cert
    tls_ca_pin: str | EnvRef | None = None,  # outbound: SHA-256 of tls_ca_file; a mismatch refuses
    tls_verify: bool = True,  # outbound: verify the peer cert (false is MITM-able and refused while enforcing)
    tls_check_hostname: bool = True,  # outbound: require the peer cert to match `host`
    tls_allow_expired: bool = False,  # outbound: honour an EXPIRED peer cert, chain still verified (#129)
    tls_ciphers: str
    | None = None,  # outbound: opt-in OpenSSL cipher string for THIS hop (ADR 0188)
) -> ConnectionSpec:
    """A raw-TCP **ASC X12 EDI** endpoint (ADR 0012), framed by the interchange itself (``ISA…IEA``) —
    there are **no delimiter-framing knobs**: the segment terminator is discovered from each ISA header.
    Use this when the interchange is the frame; for partners who wrap each interchange in a fixed
    sentinel (STX/ETX, VT/FS) use ``Tcp(framing=...)`` instead.

    Inbound takes no ``host`` (the bind interface is ``[inbound].bind_host``); pair it with
    ``content_type="x12"`` on ``inbound(...)`` so the body routes as a ``RawMessage`` (ADR 0004) that a
    Router/Handler parses on demand via ``messagefoundry.parsing.x12``. The inbound is an opaque relay
    (no TA1/997/999). Outbound dials ``host``/``port`` and writes the interchange verbatim; with
    ``expect_reply`` it waits for one returned interchange as confirmation (not parsed). **Synchronous
    request/response** (ADR 0016): set ``capture_response`` (or ``reingress_to=`` a ``Loopback()``
    inbound) to capture the returned **271/TA1** as a reply — a **TA1** interchange acknowledgement is
    classified (TA1*A → accepted; TA1*R → permanent reject/dead-letter; TA1*E → accepted-with-warning,
    *not* retried) when its TA1-01 names the interchange sent (docs/CONNECTIONS.md), a business
    271/277/278 returned instead is itself the confirmation; ``ta1_required``
    makes a no-reply a retry. Egress is gated by ``[egress].allowed_tcp`` (X12 shares the raw-TCP
    allowlist). Delivery is at-least-once → the receiver **must be idempotent** (a crash-re-send of a
    non-idempotent 270 yields a fresh 271 captured at the next ``response_seq``).

    **Inbound connection bounds (vault BACKLOG #2606)** are MLLP's, at MLLP's defaults:
    ``max_connections_per_host`` (32) caps concurrent sockets from ONE peer address (``None``/``0``
    behind a source-NAT proxy), and ``max_frame_seconds`` (60 s) bounds one interchange from its
    ``ISA`` to its ``IEA``. Raise it with ``max_interchange_bytes``.

    **Inbound interchange-rate pacing (BACKLOG #1114).** ``max_messages_per_second`` bounds how fast
    one accepted connection may feed **interchanges** in (one token per ``ISA…IEA``);
    ``message_burst`` is how large a burst passes before the sustained rate applies (default: one
    second's worth). Over budget the listener **pauses reading** before its next read, so TCP
    back-pressures the sender — **no interchange is dropped, refused or reordered**. Both ship
    **off**: a guessed rate throttles real traffic, so the number has to come from your feed profile.

    ``persistent=true`` (ADR 0067 §9 / BACKLOG #97) reuses one lazily-established connection across
    deliveries (default ``false`` = connect-per-send, byte-identical); a stale socket is redialed once
    **before any byte is written** (uncharged). A returned TA1/business interchange is a complete
    transaction on a healthy transport, so the connection **stays cached** across a captured reply (and a
    TA1*R reject); ``idle_timeout_seconds``/``max_connection_age_seconds`` bound reuse (``None``/``0`` = off).

    **Outbound TLS (BACKLOG #311)** is ``Tcp()``'s: ``tls=True`` and the same settings as
    ``MLLP()``'s outbound, a verified hop needing no ``cleartext_accepted``. An inbound has no TLS
    listener and refuses every TLS setting."""
    _check_listener_ca(ConnectorType.X12, tls, tls_ca_file, tls_ca_pin)
    return ConnectionSpec(
        ConnectorType.X12,
        {
            "host": host,
            "port": port,
            "encoding": encoding,
            "max_connections": max_connections,
            "receive_timeout": receive_timeout,
            "max_interchange_bytes": max_interchange_bytes,
            "max_connections_per_host": max_connections_per_host,
            "max_frame_seconds": max_frame_seconds,
            "max_messages_per_second": max_messages_per_second,
            "message_burst": message_burst,
            "connect_timeout": connect_timeout,
            "timeout_seconds": timeout_seconds,
            "persistent": persistent,
            "idle_timeout_seconds": idle_timeout_seconds,
            "max_connection_age_seconds": max_connection_age_seconds,
            "expect_reply": expect_reply,
            "capture_response": capture_response,
            "reingress_to": reingress_to,
            "ta1_required": ta1_required,
            # BACKLOG #311: as Tcp()'s, RAW_CLIENT_TLS_DEFAULTS's keys.
            "tls": tls,
            "tls_cert_file": tls_cert_file,
            "tls_key_file": tls_key_file,
            "tls_key_password": tls_key_password,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "tls_verify": tls_verify,
            "tls_check_hostname": tls_check_hostname,
            "tls_allow_expired": tls_allow_expired,
            "tls_ciphers": tls_ciphers,
        },
    )


#: ``Http()``'s failed-attempt budget defaults, per minute (ADR 0154 D6): per peer, and across all
#: peers. The MLLP listener's ``tls_client_subjects`` refusals are charged to the same budget at
#: these figures (BACKLOG #4907), so the two read one pair of numbers.
INTAKE_AUTH_RATE_LIMIT_DEFAULT = 10
INTAKE_AUTH_RATE_LIMIT_GLOBAL_DEFAULT = 60

#: The only text an intake-auth budget may be: plain ASCII digits, nothing around them.
_INTAKE_BUDGET_TEXT = re.compile(r"[0-9]+")


def read_intake_budget(value: Any, knob: str, transport: str) -> int:
    """One intake-auth failed-attempt budget as a count, ``0`` meaning that budget is off (BACKLOG #5677).

    The one rule for a budget, however it arrived: written in config, an env() ``default=``, or
    the value the environment resolved. Off is ``None``, an integer ``0``, or plain-digit text that
    spells zero, such as an uncast env() ``"0"``. Any other text is refused, at least ``""``,
    whitespace, ``"0.0"``, ``" 0 "``, ``"+5"``, ``"1_000"`` and non-ASCII digits, so text cannot
    turn a budget off the way :func:`~messagefoundry.transports.base.cap_setting` alone would read
    ``""`` or ``"0.0"``. A bool, a fraction, a negative and a zero that is not the integer ``0``
    (such as ``0.0``) are refused too; a negative budget would refuse every request. Raises ``ValueError`` naming the setting, with the value withheld."""
    from messagefoundry.transports.base import cap_setting

    if isinstance(value, str) and not _INTAKE_BUDGET_TEXT.fullmatch(value):
        raise ValueError(f"{transport} {knob} is text other than plain digits (value withheld)")
    read = cap_setting(value, int, knob=knob, transport=transport)
    if read is None and value is not None and not isinstance(value, (int, str)):
        # A float or other numeric zero is not the documented integer 0, so it does not disable.
        raise ValueError(
            f"{transport} {knob} is a zero that is not the integer 0 (value withheld); write 0 "
            "or None to disable it"
        )
    if read is not None and read < 0:
        raise ValueError(f"{transport} {knob} is negative (value withheld)")
    return read or 0


def Http(
    *,
    port: int | EnvRef,
    # INBOUND only — the bind interface is a service setting ([inbound].bind_host), so there is no host.
    encoding: str = "utf-8",  # charset the POSTed body is decoded with (non-binary content types)
    # DoS guards (HTTP analogs of the MLLP frame/connection/idle caps; pass None/0 to disable, except
    # max_header_bytes, which cannot be disabled: None takes its default and 0 is refused):
    max_connections: int | None = 256,  # cap concurrent clients (connection-flood guard)
    receive_timeout: float
    | None = 60.0,  # bound the whole-request read (slow-loris guard), seconds
    max_body_bytes: int | None = 16 * 1024 * 1024,  # cap one request body's bytes (OOM guard)
    max_header_bytes: int | None = 64 * 1024,  # cap the request line + headers (header-flood guard)
    max_inflight_body_bytes: int | None = 256 * 1024 * 1024,  # cap body bytes held by ALL requests
    max_connections_per_host: int
    | None = None,  # cap clients from ONE peer address; OFF by default
    max_handshakes_per_host: int
    | None = 32,  # cap ONE peer address's sockets still in their TLS handshake (on by default)
    # Message-RATE pacing (BACKLOG #1114) — the MLLP pacer, ported. Defaults to OFF for the ruled
    # reason in MLLP(). Scoped to the LISTENER, not the connection: this connector answers one
    # request per connection, so a per-connection bucket would pace nothing at all.
    max_messages_per_second: float | None = None,  # None/0 = no rate bound (the shipped default)
    message_burst: float
    | None = None,  # allowance over the sustained rate; None = one second's worth
    # --- TLS (WP-13b, ADR 0002 §0 / ADR 0023 D4) — per-connection HTTPS ---
    tls: bool = False,  # turn TLS on (present a server cert; off-loopback without it is refused at start)
    tls_cert_file: str | None = None,  # SERVER cert (required when tls)
    tls_key_file: str | None = None,  # private key for tls_cert_file
    tls_key_password: str
    | EnvRef
    | None = None,  # passphrase for an ENCRYPTED tls_key_file (put the secret in env())
    tls_ca_file: str | None = None,  # trust anchor — opt-in mTLS (require + verify a client cert)
    tls_ca_pin: str | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (BACKLOG #1142)
    tls_crl_file: str
    | None = None,  # opt-in CRL for mTLS client certs (#1005): a bare PEM CRL (#1890)
    # --- Intake authentication (ADR 0154 D6) — a PEER control on this connector, not admin RBAC ---
    intake_auth: Literal[
        "none", "api_key", "bearer", "mtls_subject"
    ] = "none",  # credential a peer must present to POST
    intake_api_key: EnvRef
    | None = None,  # the api_key/bearer credential (env() only — never inline)
    intake_api_key_next: EnvRef
    | None = None,  # rotation: accepted alongside intake_api_key, so a partner key rotates without an outage
    intake_api_key_header: str = "x-api-key",  # header carrying the api_key credential (a header NAME, not a secret)
    intake_client_subjects: Mapping[str, Sequence[str]]
    | None = None,  # mtls_subject allow-list: issuing CA's DN -> QUALIFIED "CN:<v>" / "SAN:DNS:<v>"
    intake_auth_health: Literal[
        "require", "allow"
    ] = "require",  # whether GET/HEAD probes need the credential too ('allow' refused under mtls_subject)
    intake_auth_rate_limit: int
    | None = INTAKE_AUTH_RATE_LIMIT_DEFAULT,  # FAILED intake-auth attempts per minute per peer (0/None disables)
    intake_auth_rate_limit_global: int
    | None = INTAKE_AUTH_RATE_LIMIT_GLOBAL_DEFAULT,  # FAILED intake-auth attempts per minute across all peers
    trusted_proxies: Sequence[str]
    | EnvRef = (),  # api_key/bearer: proxies whose X-Forwarded-For is read
    # --- Synchronous captured-downstream reply (ADR 0154 D4) — reply_from's presence is the switch ---
    reply_from: str
    | None = None,  # names the outbound whose CAPTURED reply becomes this request's HTTP body
    reply_timeout: float = 30.0,  # seconds the HTTP turn may block waiting for that reply
    reply_on_timeout: Literal["504", "202"] = "504",  # what to answer when the wait expires
    reply_content_type: str = "passthrough",  # "passthrough" (echo the captured one) or a literal MIME
    reply_on_empty: Literal[
        "204", "200"
    ] = "204",  # answer for a captured but deliberately empty reply
    reply_write_timeout: float = 30.0,  # seconds to drain the (partner-sized) response to the caller
) -> ConnectionSpec:
    """An **inbound HTTP/1.1 web-service listener** (ADR 0023) — a connector-owned bound socket that a
    partner ``POST``s a body to (REST / SOAP-body / FHIR / webhook). Source-only: it never delivers. The
    bind interface is the service's ``[inbound].bind_host`` (so it takes **no** ``host``, like MLLP/X12);
    declare it ``Http(port=...)``. Pair it with ``inbound(..., content_type=...)`` (ADR 0004): ``hl7v2``
    (the default) runs the HL7 peek/validate path and routes a :class:`Message`; ``json``/``xml``/``text``/
    ``fhir`` route a :class:`~messagefoundry.parsing.message.RawMessage` parsed on demand in the Handler.

    **Respond-with-receipt (first slice).** A ``POST`` is committed to the ingress stage and answered with
    a ``202 Accepted`` carrying the engine ``message_id`` the instant it is durably committed — mirroring
    MLLP's AA-on-receipt (ACK-on-receipt, ADR 0001). A post-ingress routing/transform/delivery failure
    happens *after* the ``202`` and is **not** reflected in the HTTP status (it surfaces as the message's
    ``ERROR``/dead-letter + the AlertSink). A pre-ingress refusal (oversize/malformed/allowlist) returns a
    synchronous ``4xx`` + an ADR 0021 ``connection_event``. A body the engine refuses after reading it
    is recorded with status ``ERROR`` and answered, in either mode, ``503`` with ``Retry-After`` for a
    temporary refusal, ``503`` with no ``Retry-After`` for a configuration refusal such as an unusable
    inbound ``encoding``, ``413`` over a size ceiling, and ``422`` otherwise; the body names that
    ``ERROR`` row as ``refused_message_id``. Which refusal gets which code is in ADR 0154's
    amendments of 2026-10-30 and 2026-11-04. ``GET``/``HEAD`` are static health probes (no ingress
    row). This is the behaviour of an inbound **without** ``reply_from``; naming it switches to the synchronous captured-downstream
    reply described below.

    **DoS guards** are HTTP twins of MLLP's: ``max_connections`` (flood), ``receive_timeout`` (slow-loris
    — bounds the whole-request read), ``max_body_bytes`` (the frame-cap twin — refused on the declared
    ``Content-Length`` before a byte is buffered), and ``max_header_bytes`` (header flood).
    ``max_inflight_body_bytes`` (256 MiB) bounds the body bytes of every request being read
    or handed to the engine at once, so the bodies in flight are not bounded only by
    ``max_connections`` times ``max_body_bytes``; a body that does not fit is refused ``503`` with
    ``Retry-After`` (BACKLOG #6978).
    ``max_connections_per_host`` caps concurrent sockets from one peer address and **ships off** here
    (vault BACKLOG #2606): behind a reverse proxy every partner arrives from one address, so a cap
    would become the listener's whole capacity. Set one only where the listener sees real client
    addresses. ``max_handshakes_per_host`` (32) **ships on**: it caps only the sockets one address
    holds a connection slot with while still in their TLS handshake, which happens with
    ``tls=True`` on every event loop (vault BACKLOG #4888, BACKLOG #2479). See ``docs/DEPLOYMENT.md``
    for the L4 load-balancer case.

    **Message-rate pacing (BACKLOG #1114).** ``max_messages_per_second`` bounds how fast this listener
    takes messages in; ``message_burst`` is how large a burst passes before the sustained rate applies
    (default: one second's worth). Over budget the connector **waits before reading the request**, so
    the partner is back-pressured and its request is then served in full — nothing is dropped, refused
    or answered differently, and the wait sits outside ``receive_timeout`` so a paced partner is never
    handed a ``408`` for a delay the engine imposed. The bucket is **listener-wide, not
    per-connection**: this connector answers one request per connection, so a per-connection bucket
    would pace nothing. A ``GET``/``HEAD`` health probe waits behind an outstanding debt but charges
    nothing. A request refused before its body reaches the engine charges nothing either. Only a body
    the engine reads and records spends the budget, including one it then refuses. Both
    keys ship **off**, for the same reason as MLLP's: the number has to come from your feed profile.

    **TLS (WP-13b).** ``tls=True`` presents ``tls_cert_file``/``tls_key_file`` as the HTTPS server
    identity (``tls_ca_file`` adds opt-in mTLS); ``tls_key_password`` decrypts an encrypted key (supply via
    ``env()``). The runner's exposed-gate refuses a **non-loopback** HTTP listener **without** TLS at start
    (cleartext PHI can't cross an off-loopback socket by accident) — set ``tls=True`` or pass
    ``serve --allow-insecure-bind`` on a trusted, firewalled segment.

    **Intake authentication (ADR 0154 D6).** ``intake_auth`` requires a peer to prove who it is before it
    may submit a message. It is a sibling of ``source_ip_allowlist`` — a **peer control on this
    connector** — not admin RBAC: it mints no identity, opens no session, and authorises *submitting*,
    never *reading*. ``api_key`` reads the credential from ``intake_api_key_header``, ``bearer`` from
    ``Authorization: Bearer``, and ``mtls_subject`` maps the verified client certificate's subject/SAN
    against ``intake_client_subjects``. Set ``intake_api_key_next`` to rotate a partner key without an
    outage: both are accepted while the partner cuts over.

    ``intake_client_subjects`` is keyed by the DN of the CA that issues each partner's certificate,
    as ``rfc4514_string()`` renders that CA's subject, and each key names that CA's subjects:
    ``{"CN=Acme CA,O=Acme": ["CN:partner.example"]}``. A subject counts only when the loaded CA under
    its key signed the leaf, so a listed subject from a CA it is not listed under is refused ``403``
    (vault BACKLOG #2287). Only a CA loaded from ``tls_ca_file`` counts as an issuer: a leaf signed by
    an intermediate the client sends is refused unless that intermediate is itself loaded there, so
    load it beside its root and name it.

    **TLS is confidentiality; intake auth is authentication.** Enabling one is never an argument for
    relaxing the other. In particular a bare ``tls`` + ``tls_ca_file`` means "any certificate this CA ever
    signed", with no subject binding at all — which is why ``mtls_subject`` additionally requires
    ``intake_client_subjects``.

    Health probes are **inside** the gate by default; ``intake_auth_health="allow"`` exempts ``GET``/
    ``HEAD`` for a load-balancer check, at the cost of an unauthenticated "is MessageFoundry up, and
    where" oracle on a PHI intake socket. Under ``api_key`` and ``bearer`` only: under
    ``mtls_subject`` it is refused, since the certificate is checked before the method is read
    (BACKLOG #6979).

    ``trusted_proxies`` (BACKLOG #5525) names the HTTP reverse proxies in front of the listener
    that append the client's address to ``X-Forwarded-For``, under ``api_key`` and ``bearer``
    only. The failed-attempt budget keys on the socket peer, so behind a proxy every partner
    shares one budget and one client's failures would ``429`` the rest. From a listed peer the
    budget keys instead on the client address in ``X-Forwarded-For``, walked right to left as
    uvicorn walks it. Each entry is an address or a network, read by the rules
    ``[api].trusted_proxies`` follows, but this list is the connection's own. At least the
    allowlist, the connection caps and the peer recorded in the audit row and the connection event
    stay the socket peer; a refusal records the forwarded address beside it.
    ``docs/CONNECTIONS.md`` has the walk and what it does not cover.

    **Synchronous captured-downstream reply (ADR 0154 D4).** Naming ``reply_from`` turns this inbound
    from fire-and-forget into a **proxy**: the HTTP turn blocks until the named outbound's reply has
    been captured and **committed**, then returns that reply as the response body. One knob, not two —
    a separate ``sync_reply: bool`` would admit a half-configured state (mode on, no target) that
    could only fail at runtime.

    The returned bytes always come from a **committed** ``response`` row, never from an in-flight
    delivery, so a reply is returned only once it is durable and replayable. ``reply_timeout`` bounds
    the block and ``reply_write_timeout`` bounds the drain of the (partner-sized) response back to the
    caller, so a sync-reply turn has three independent clocks with ``receive_timeout`` still bounding
    the read. A timeout answers ``reply_on_timeout`` and **leaves the message flowing** — the HTTP
    status is never a second disposition channel, and the finalizer remains the only authority on
    that.

    ``reply_content_type="passthrough"`` echoes the partner's own captured ``content-type``; a literal
    MIME type pins it instead. ``reply_on_empty`` chooses how a deliberately empty partner reply is
    answered — ``204`` is correct, ``200`` is the escape hatch for toolchains that mishandle a
    bodyless response.

    **The reply body is PHI**: the partner's response, decrypted out of the store. It is returned to
    the caller and *nowhere else* — never logged, and never placed in an exception, a
    ``connection_event.reason`` or a ``message_events.detail``.

    An inbound **without** ``reply_from`` keeps the receipt behaviour above (``202`` for a committed
    body, ``503``, ``413`` or ``422`` for a refused one); every knob above is inert without it, and setting one alone is
    refused rather than silently ignored."""
    subjects = _intake_subjects_by_issuer(intake_client_subjects)
    _check_listener_ca(ConnectorType.HTTP, tls, tls_ca_file, tls_ca_pin)
    settings: dict[str, Any] = {
        "port": port,
        "encoding": encoding,
        "max_connections": max_connections,
        "receive_timeout": receive_timeout,
        "max_body_bytes": max_body_bytes,
        "max_header_bytes": max_header_bytes,
        "max_inflight_body_bytes": max_inflight_body_bytes,
        "max_connections_per_host": max_connections_per_host,
        "max_handshakes_per_host": max_handshakes_per_host,
        "max_messages_per_second": max_messages_per_second,
        "message_burst": message_burst,
        "tls": tls,
        "tls_cert_file": tls_cert_file,
        "tls_key_file": tls_key_file,
        "tls_key_password": tls_key_password,
        "tls_ca_file": tls_ca_file,
        "tls_ca_pin": tls_ca_pin,
        "tls_crl_file": tls_crl_file,
        "intake_auth": intake_auth,
        "intake_api_key": intake_api_key,
        "intake_api_key_next": intake_api_key_next,
        "intake_api_key_header": intake_api_key_header,
        "intake_client_subjects": subjects,
        "intake_auth_health": intake_auth_health,
        "intake_auth_rate_limit": intake_auth_rate_limit,
        "intake_auth_rate_limit_global": intake_auth_rate_limit_global,
        "reply_from": reply_from,
        "reply_timeout": reply_timeout,
        "reply_on_timeout": reply_on_timeout,
        "reply_content_type": reply_content_type,
        "reply_on_empty": reply_on_empty,
        "reply_write_timeout": reply_write_timeout,
    }
    _validate_intake_auth(settings)
    _validate_sync_reply(settings)
    # BACKLOG #6978: a body max_body_bytes admits must fit an idle in-flight budget. Checked here
    # for two plain numbers, so `validate` and the IDE refuse what the listener would refuse at
    # build; an env() value or another spelling is left to the listener's own check.
    inflight = max_inflight_body_bytes
    if (
        type(inflight) is int
        and type(max_body_bytes) is int
        and inflight > 0
        and max_body_bytes > inflight
    ):
        raise WiringError(
            "Http max_inflight_body_bytes must be at least max_body_bytes (values withheld)"
        )
    # BACKLOG #5525, owner ruling 2026-11-10 ("Per-connection proxies"). Read by the listener's own
    # reader, so the factory and the listener cannot disagree on an entry; never [api].trusted_proxies.
    # The list refusal runs first, as its rule requires. A whole-setting env() is read through the
    # same reader twice more: its default= here, since the config holds it and `check` loads it,
    # and its environment value by the listener once resolved, at the build `check` and serve run.
    _reject_envref_in_lists("Http", trusted_proxies=trusted_proxies)
    from_default = isinstance(trusted_proxies, EnvRef)
    written: Any = trusted_proxies
    if isinstance(trusted_proxies, EnvRef):
        written = None if trusted_proxies.default is _UNSET else trusted_proxies.default
    from messagefoundry.config.listener_proxies import trusted_proxy_networks

    refusal: str | None = None
    try:
        trusted_proxy_networks(written)
    except ValueError as exc:
        refusal = str(exc)  # withholds every value; raised below, outside this handler
    if refusal is not None:
        if from_default:
            refusal = f"Http trusted_proxies env() default= is refused: {refusal}"
        raise WiringError(refusal)
    if trusted_proxies and intake_auth not in _INTAKE_KEY_MODES:
        raise WiringError(
            f"Http sets trusted_proxies but intake_auth={intake_auth!r}; it keys the failed-attempt "
            "budget only under 'api_key' or 'bearer'. Under 'mtls_subject' the certificate is "
            "checked at accept, before any header is read, and under 'none' nothing is budgeted. "
            "Remove the setting; a control that is configured but never consulted reads as "
            "protection that does not exist"
        )
    # Neither budget may be off once trusted_proxies is set. The global one: each forwarded client
    # keys its own per-peer budget, so only it bounds guessing across the clients behind the
    # proxy. The per-peer one: the global budget exempts a key that authenticated in the window,
    # so a listed proxy that writes such a partner's address is bounded there by it alone.
    budget_reasons = (
        (
            "intake_auth_rate_limit_global",
            intake_auth_rate_limit_global,
            "Each client behind a listed proxy keys its own per-peer budget, so without the "
            "global budget nothing bounds guessing across them",
        ),
        (
            "intake_auth_rate_limit",
            intake_auth_rate_limit,
            "The global budget exempts an address that authenticated recently, so a request a "
            "listed proxy keys on such a partner's address is bounded by the per-peer budget "
            "alone, and without it nothing bounds guessing there",
        ),
    )
    for knob, budget, reason in budget_reasons if trusted_proxies else ():
        if not budget:
            raise WiringError(
                f"Http sets trusted_proxies but {knob} is off. {reason}. Set {knob}, or remove "
                "the setting"
            )
        # A budget this rule cannot see at load is no checked budget: an env() could resolve to
        # 0, which turns the arm off. A fraction, a negative or a bool is no count at all.
        if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
            raise WiringError(
                f"Http sets trusted_proxies but {knob} is not an integer of at least 1 (value "
                "withheld). With trusted_proxies set it must be a whole number written here, not "
                "an env() reference, a fraction or a negative. Set it to an integer number of "
                "failed attempts per minute, or remove the setting"
            )
    # BACKLOG #5677: each budget is read by read_intake_budget, the rule the runner applies too, so
    # a bool, a fraction, text other than plain digits or a negative (which would refuse every
    # intake request) is refused here, where `check` sees it, after the stricter trusted_proxies
    # rule above. An env() is checked on its default= here and on its resolved value by the
    # runner's check_intake_budgets, which refuses one that resolves to no value; a default= of
    # None or "" is refused here for that reason, so check does not pass what serve refuses
    # wherever the variable is unset.
    for knob in ("intake_auth_rate_limit", "intake_auth_rate_limit_global"):
        written = settings[knob]
        from_default = isinstance(written, EnvRef)
        no_value_default = False
        if isinstance(written, EnvRef):
            no_value_default = written.default is None or written.default == ""
            written = None if written.default is _UNSET else written.default
        budget_refusal: str | None = None
        if no_value_default:
            budget_refusal = f"Http {knob} has no value, which the listener refuses whenever the variable is unset"
        else:
            try:
                read_intake_budget(written, knob, "Http")
            except ValueError as exc:
                budget_refusal = str(exc)  # withholds the value; raised below, outside this handler
        if budget_refusal is not None:
            # An env() budget is refused here only on its default=, so say so: the environment
            # variable itself is not read until the listener starts.
            where = f"the env() default= of {knob} is refused: " if from_default else ""
            fix = f"Set the default= of {knob}" if from_default else "Set it"
            raise WiringError(
                f"{where}{budget_refusal}. {fix} to a whole number of failed attempts per minute, "
                "or 0 to disable that budget"
            )
    settings["trusted_proxies"] = (
        trusted_proxies if isinstance(trusted_proxies, EnvRef) else list(trusted_proxies or ())
    )
    return ConnectionSpec(ConnectorType.HTTP, settings)


#: The synchronous-reply knobs. Every one is inert without ``reply_from``, so setting any of them
#: alone is a configuration that silently does nothing — refused, for the same reason a credential
#: configured with ``intake_auth="none"`` is.
_SYNC_REPLY_KNOBS = (
    "reply_timeout",
    "reply_on_timeout",
    "reply_content_type",
    "reply_on_empty",
    "reply_write_timeout",
)


def _sync_reply_defaults() -> dict[str, Any]:
    """The knobs' default values, read off :func:`Http`'s own signature.

    Derived rather than duplicated on purpose: a hand-copied table would go stale the first time a
    default changed, and the failure would be silent — the "configured but never read" refusal below
    would simply stop firing for that knob, which is the opposite of what a guard should do when it
    drifts. Cheap: this runs once per ``Http()`` call, and only on the path that is already about to
    raise or return."""
    params = inspect.signature(Http).parameters
    return {name: params[name].default for name in _SYNC_REPLY_KNOBS}


def apply_sync_reply_capture_implication(registry: Registry) -> None:
    """Make ``reply_from`` imply capturing the partner's ``content-type`` (ADR 0154 D4, owner ruling).

    **Resolves a contradiction in the ADR itself.** ``reply_content_type`` defaults to
    ``"passthrough"``, and D4 then requires ``"content-type"`` to be in the named outbound's
    ``capture_response_headers`` — which defaults to ``None`` on all three capable factories, and
    ``normalize_header_allowlist(None)`` is the empty set. So the ADR's own headline shape,
    ``Http(reply_from="X")`` + ``Rest(capture_response=True)``, would raise at ``check`` until the
    operator *also* wrote ``capture_response_headers=["content-type"]``. Asking for a reply to be
    echoed back verbatim **is** asking for its content type; requiring both is a papercut with no
    decision behind it.

    Applied as an explicit, **idempotent** normalisation of the resolved graph rather than a hidden
    runtime fallback, so the implied header appears in ``/metadata`` and ``graph --json`` like any
    other captured header. An operator reading the outbound's configuration sees what is actually
    captured — which is the point: an implication nobody can observe is indistinguishable from a bug.

    Only touches outbounds that are the ``reply_from`` target of an inbound using ``passthrough``,
    and only those whose factory has the setting at all (it exists on 3 of the 8 outbound factories).
    A capturing outbound with no allow-list is left alone and refused explicitly by
    :func:`~messagefoundry.pipeline.wiring_runner.check_http_sync_reply`.
    """
    targets: set[str] = set()
    for ic in registry.inbound.values():
        if ic.spec.type is not ConnectorType.HTTP:
            continue
        reply_from = ic.spec.settings.get("reply_from")
        if reply_from and ic.spec.settings.get("reply_content_type") == "passthrough":
            targets.add(str(reply_from))

    for name in sorted(targets):
        oc = registry.outbound.get(name)
        if oc is None or "capture_response_headers" not in oc.spec.settings:
            continue  # unknown target, or a factory with no allow-list — both refused elsewhere
        current = oc.spec.settings.get("capture_response_headers") or []
        if any(str(h).strip().lower() == "content-type" for h in current):
            continue  # already asked for — idempotent
        oc.spec.settings["capture_response_headers"] = [*current, "content-type"]


def _validate_sync_reply(settings: Mapping[str, Any]) -> None:
    """Refuse a synchronous-reply configuration that cannot work, at **factory** time (ADR 0154 D4).

    Factory-local checks only — everything decidable from this one ``Http()`` call, with no store, no
    posture and no registry, so it fires identically in ``messagefoundry check``, in dry-run, and
    through the ``connections.toml`` desugar.

    The **cross-registry** half lives in ``build_check_registry``: that ``reply_from`` names a
    deployed outbound, that the outbound captures responses, the ``passthrough`` content-type
    requirement, and the effective ``ordering``/``max_attempts`` refusals. None of those are knowable
    from here, and pretending otherwise would mean validating against a registry this function
    cannot see.
    """
    reply_from = settings["reply_from"]
    if reply_from is not None and not str(reply_from).strip():
        raise WiringError("Http reply_from must name an outbound connection, not an empty string")

    if reply_from is None:
        defaults = _sync_reply_defaults()
        configured = [name for name in _SYNC_REPLY_KNOBS if settings[name] != defaults[name]]
        if configured:
            raise WiringError(
                f"Http sets {', '.join(configured)} but no reply_from, so the synchronous-reply path "
                "is off and none of them is ever read — name the outbound whose captured reply should "
                "become the HTTP body, or remove the setting"
            )
        return

    for name in ("reply_timeout", "reply_write_timeout"):
        value = settings[name]
        # A bool is an int, and NaN and inf pass `<= 0`, so each is refused by name (BACKLOG #3432).
        # The connector reads the same keys by the rule in transports/base.py float_setting.
        # math.isfinite() raises OverflowError on an int too large for a float, such as 10**400 or a
        # long TOML integer, so that int is refused by name here instead, outside the handler.
        too_large = False
        if isinstance(value, int) and not isinstance(value, bool):
            try:
                float(value)
            except OverflowError:
                too_large = True
        if too_large:
            raise WiringError(
                f"Http {name} is not a valid float value (value withheld): it is too large for a float"
            )
        if (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not math.isfinite(value)
            or value <= 0
        ):
            raise WiringError(
                f"Http {name} must be a finite positive number of seconds (value withheld). It "
                "bounds a blocked HTTP turn; an unbounded or zero budget is not a timeout"
            )

    if settings["reply_on_timeout"] not in ("504", "202"):
        raise WiringError("Http reply_on_timeout must be '504' or '202' (value withheld)")
    if settings["reply_on_empty"] not in ("204", "200"):
        raise WiringError("Http reply_on_empty must be '204' or '200' (value withheld)")

    content_type = settings["reply_content_type"]
    if not content_type or not str(content_type).strip():
        raise WiringError(
            "Http reply_content_type must be 'passthrough' or a literal MIME type, not empty"
        )
    if content_type != "passthrough" and "/" not in str(content_type):
        raise WiringError(
            "Http reply_content_type must be 'passthrough' or a MIME type (value withheld; a MIME "
            "type contains a '/', e.g. 'application/json')"
        )


#: The intake-auth modes that carry a shared-secret credential (as opposed to a client certificate).
_INTAKE_KEY_MODES = ("api_key", "bearer")
#: Every intake-auth mode ``Http()`` accepts. The HTTP listener keeps its own copy, the modes it
#: enforces, and refuses any other value too; a test pins the two equal (BACKLOG #6979).
INTAKE_AUTH_MODES = ("none", *_INTAKE_KEY_MODES, "mtls_subject")


def _validate_intake_auth(settings: Mapping[str, Any]) -> None:
    """Refuse an intake-auth configuration that cannot work, at **factory** time (ADR 0154 D4).

    Runs with no store and no posture, so it fires identically in ``messagefoundry check``, in dry-run,
    and through the ``connections.toml`` desugar (which calls this same factory). Every rule here
    catches a configuration whose failure mode is otherwise silent or total:

    * a mode that needs a credential, with none configured — the listener would refuse 100 % of traffic;
    * ``mtls_subject`` without ``tls`` + ``tls_ca_file`` — the ``SSLContext`` never requests a client
      certificate, so ``getpeercert()`` comes back empty and deny-by-default ``403``s everything, with
      no start-time error to explain it;
    * ``mtls_subject`` with no subjects — "any certificate this CA ever signed" is not a peer control;
    * an unqualified subject entry — ``cert_name_candidates`` yields ``"CN:<v>"`` / ``"SAN:DNS:<v>"``, so
      a bare ``partner.example`` matches nothing and 403s every request from the very partner it names;
    * a credential configured while ``intake_auth="none"`` — nothing would ever check it, and an
      operator reading that config would reasonably believe the listener was protected;
    * ``intake_client_subjects`` under ``api_key`` or ``bearer`` — the same reason: only
      ``mtls_subject`` reads a client certificate (vault BACKLOG #2287);
    * ``intake_auth_health="allow"`` under ``mtls_subject`` — the certificate is checked before the
      method is read, so the exemption would exempt nothing (BACKLOG #6979);
    * an ``intake_auth`` that is not a plain ``str``, such as an enum member equal to a mode: the
      listener refuses it at build, so this refuses it at load (BACKLOG #6979).

    The secret itself must be an ``env()`` reference with no default and no cast, mirroring
    ``File(credential_password=...)`` (ADR 0132): a fallback credential is a silent credential.
    """
    mode = settings["intake_auth"]
    # A plain str only, as the listener requires (BACKLOG #6979): a str subclass, such as a
    # (str, Enum) member equal to "api_key", passes membership yet str() may render it as another
    # string, so refusing it here reports at load what the listener would refuse at build.
    if type(mode) is not str or mode not in INTAKE_AUTH_MODES:
        hint = (
            ", as a plain str: pass the string itself, such as an enum member's .value"
            if isinstance(mode, str) and type(mode) is not str
            else ""
        )
        raise WiringError(
            f"Http intake_auth must be one of {'/'.join(INTAKE_AUTH_MODES)}{hint} (value withheld)"
        )
    if settings["intake_auth_health"] not in ("require", "allow"):
        raise WiringError("Http intake_auth_health must be 'require' or 'allow' (value withheld)")

    for name in ("intake_api_key", "intake_api_key_next"):
        value = settings[name]
        if value is None:
            continue
        if not isinstance(value, EnvRef):
            raise WiringError(
                f"Http {name} must be an env() reference — an intake credential is a secret and is "
                f"never inline (CLAUDE.md §5); e.g. {name}=env('acme_intake_key')"
            )
        if value.default is not _UNSET:
            raise WiringError(
                f"Http {name} env() must not carry a default= — a fallback intake credential would "
                "be a silent credential"
            )
        if value.cast is not None:
            raise WiringError(f"Http {name} env() must not carry a cast= (a credential is text)")

    if mode == "none":
        configured = [
            n
            for n in ("intake_api_key", "intake_api_key_next", "intake_client_subjects")
            if settings[n]
        ]
        if configured:
            raise WiringError(
                f"Http sets {', '.join(configured)} but intake_auth='none', so no credential is ever "
                "checked — set intake_auth, or remove the setting; a control that is configured but "
                "never consulted reads as protection that does not exist"
            )
        return

    if mode in _INTAKE_KEY_MODES:
        if settings["intake_client_subjects"]:
            # The same rule as under "none": the listener reads the table only under mtls_subject.
            raise WiringError(
                f"Http sets intake_client_subjects but intake_auth={mode!r}, which never reads a "
                "client certificate — set intake_auth='mtls_subject', or remove the setting; a "
                "control that is configured but never consulted reads as protection that does not "
                "exist"
            )
        if settings["intake_api_key"] is None:
            raise WiringError(
                f"Http intake_auth={mode!r} needs intake_api_key — supply it via env() "
                "(intake_api_key=env('acme_intake_key')); an unset value is not an env-resolution "
                "failure, so nothing else would catch it"
            )
        if not settings["intake_api_key_header"]:
            raise WiringError("Http intake_api_key_header must be a non-empty header name")
        return

    # mtls_subject. The check below reads tls by truthiness, so 0 would be refused as "needs tls=True".
    refuse_bool_literals({"tls": settings["tls"]}, "Http")
    if not settings["tls"] or not settings["tls_ca_file"]:
        raise WiringError(
            "Http intake_auth='mtls_subject' needs tls=True and tls_ca_file — without a CA the "
            "SSLContext never requests a client certificate, so getpeercert() is empty and every "
            "request is refused 403 with no start-time error to explain it"
        )
    subjects = settings["intake_client_subjects"]
    if not subjects:
        raise WiringError(
            "Http intake_auth='mtls_subject' needs a non-empty intake_client_subjects — tls_ca_file "
            "alone means 'any certificate this CA ever signed', which binds no subject and "
            "authenticates no one in particular"
        )
    unqualified = [
        s for names in subjects.values() for s in names if not QUALIFIED_CERT_NAME.fullmatch(str(s))
    ]
    if unqualified:
        raise WiringError(
            f"Http intake_client_subjects entries must be qualified — {len(unqualified)} are not "
            "'CN:<value>' / 'SAN:<type>:<value>', each part non-empty. A certificate's names are "
            "matched as 'CN:<value>' and 'SAN:DNS:<value>' so a spoofed commonName cannot collide "
            "with a pinned SAN; any other name matches nothing and would 403 every request from the "
            "partner it names"
        )
    # Last, so a configuration missing TLS or its subjects hears that first, and the reason
    # given below, a certificate checked at accept, is then always true.
    if settings["intake_auth_health"] == "allow":
        # BACKLOG #6979: the certificate is required at the handshake and checked at accept, before
        # the method is read, so no probe could be exempted; honouring it would mean an optional
        # certificate at the handshake for every request, which is not done.
        raise WiringError(
            "Http intake_auth_health='allow' cannot apply under intake_auth='mtls_subject': the "
            "client certificate is checked before the request method is read, so a GET/HEAD probe "
            "still needs a listed certificate; remove intake_auth_health"
        )


def _intake_subjects_by_issuer(
    value: Any, *, factory: str = "Http", key: str = "intake_client_subjects"
) -> dict[str, list[str]] | None:
    """``Http``'s ``intake_client_subjects`` checked for shape, or ``None`` when unset (#2287).

    ``MLLP``'s ``tls_client_subjects`` (BACKLOG #4907) has the same shape and is checked here too;
    ``factory`` and ``key`` name the setting in every refusal.

    The setting is a table: the DN of each issuing CA, as ``cryptography``'s ``rfc4514_string()``
    renders that CA's subject, mapped to a list of qualified subject names. This mirrors
    ``[api].tls_client_cert_identities``, and an issuer key is held to the same canonical-form
    round trip, so a key that could never equal a loaded CA's subject is refused here.

    Every check is made here because neither the ``connections.toml`` type check nor
    :func:`_reject_envref_in_lists` reaches it. The type check stops one level in, at its depth cap,
    so it never looks inside a subject list. The list refusal scans only list-valued settings, and
    this one is a table. So this function refuses ``env()`` at each level itself: as the whole
    table, as an issuer's list and as a list item. A whole-table ``env()`` would resolve to a string.
    No refusal repeats a reference's ``default``. The flat list this setting used to be is refused
    with the shape to write, and there is no compatibility shim, because nothing is deployed."""
    if value is None:
        return None
    setting = f"{factory} {key}"
    # An EnvRef only. In connections.toml, parse_env_setting has already turned any top-level table
    # whose keys fit {env, default, cast} into an EnvRef (refused here) or refused it itself, so no
    # raw marker arrives from a file. A code-first dict keyed "env" is not decoded; it reaches the
    # issuer-key check below and is refused there as a key that is not a DN.
    if isinstance(value, EnvRef):
        raise WiringError(
            f"{setting} may not be an env() reference - it is a table of issuer DN to subject "
            "names, written in code or connections.toml, and an environment value is a string"
        )
    if not isinstance(value, Mapping):
        raise WiringError(
            f"{setting} must be a table keyed by the DN of the CA that issues each partner's "
            "certificate, each naming that CA's subjects, e.g. "
            "{'CN=Acme CA,O=Acme': ['CN:partner.example']}; a flat list of subjects is not "
            "read, because it would let any CA in tls_ca_file issue a listed subject (BACKLOG "
            "#2287)"
        )
    if not value:
        return None
    from messagefoundry.config.settings import refuse_a_non_canonical_issuer

    checked: dict[str, list[str]] = {}
    for position, (issuer, names) in enumerate(value.items()):
        if not isinstance(issuer, str):
            label = _envref_label(issuer) if _is_nested_envref(issuer) else type(issuer).__name__
            raise WiringError(
                f"{setting} issuer key {position} must be the issuing CA's DN as a string, not "
                f"{label}"
            )
        try:
            refuse_a_non_canonical_issuer(issuer, f"{setting} key {position}")
        except ValueError as exc:
            raise WiringError(str(exc)) from exc
        if _is_nested_envref(names):
            raise WiringError(
                f"{setting} issuer {issuer!r} may not name its subjects with an env() reference - "
                "a nested setting is not env-resolved; write the subjects as a static list"
            )
        if not isinstance(names, list | tuple):
            raise WiringError(
                f"{setting} issuer {issuer!r} must name a list of subjects, e.g. "
                "['CN:partner.example'], not a single value"
            )
        # The item scan first, so no message below can quote an item that is a reference.
        _reject_envref_in_lists(factory, **{f"{key} {issuer!r}": names})
        if not names:
            raise WiringError(f"{setting} issuer {issuer!r} names no subjects")
        for index, name in enumerate(names):
            if not isinstance(name, str) or not name:
                raise WiringError(
                    f"{setting} issuer {issuer!r} item {index} must be a non-empty subject name, "
                    'such as "CN:partner.example"'
                )
        checked[issuer] = list(names)
    return checked


def File(
    *,
    directory: str | EnvRef,
    filename: str | EnvRef = "{MSH-10}.hl7",
    pattern: str = "*.hl7",
    poll_seconds: float = 1.0,
    encoding: str = "utf-8",
    min_age_seconds: float = 0.0,  # inbound: skip files modified within this window (partial writes)
    after_read: Literal[
        "move", "delete", "leave"
    ] = "move",  # inbound: "move" (to processed_subdir) | "delete" | "leave" (process in place, #142)
    sort: Literal["name", "mtime"] = "name",  # inbound: process order
    recursive: bool = False,  # inbound: also scan subdirectories
    max_file_bytes: int | None = 16 * 1024 * 1024,  # inbound: skip files over this (OOM guard)
    poll_max_files: int
    | None = 500,  # inbound: files ONE scan may take; the rest wait for the next scan (0/None = unlimited)
    validate_directory: bool = False,  # both directions (#114): fail-fast at start on a missing/unusable dir, and never create it; default defers to run time
    overwrite: bool = False,  # outbound: overwrite vs. uniquify a name collision
    processed_subdir: str = ".processed",
    error_subdir: str = ".error",
    # Per-endpoint alternate Windows/network-share credential (UNC/SMB — ADR 0132, #111). Unset (the
    # default) => the engine uses its own service-account identity, byte-identical. When set, the
    # File connector authenticates to the share under this identity (win32-only; a non-Windows host
    # raises a clear error at build). The password is a SECRET — env() ONLY (enforced below).
    credential_username: str | EnvRef | None = None,
    credential_domain: str | EnvRef | None = None,  # optional; omit for DOMAIN\\user or user@domain
    credential_password: EnvRef | None = None,  # secret — env() only, never inline
    compress: Literal["gzip"]
    | None = None,  # outbound: "gzip" gzips the drop and appends `.gz` (ADR 0123)
    decompress: Literal["gzip"]
    | None = None,  # inbound: "gzip" gunzips each drop before the sniff/scan/split
    max_decompressed_bytes: int | None = 64 * 1024 * 1024,  # inbound: decompression-bomb ceiling
    max_decompressed_members: int
    | None = 1024,  # inbound: gzip members one drop may hold; None = the default, never off
) -> ConnectionSpec:
    """A File endpoint. Inbound polls ``directory`` for ``pattern``; outbound writes ``filename``
    (atomically). ``encoding`` is the file charset (outbound). ``max_file_bytes`` mirrors
    transports.file.DEFAULT_MAX_FILE_BYTES (pass None/0 to disable).

    ``poll_max_files`` (inbound) mirrors transports.base.DEFAULT_MAX_ITEMS_PER_POLL and **ships on**: one
    scan takes at most this many files and the rest wait in the drop directory for the next scan. A
    deferral, not a drop — nothing is quarantined, errored or unaccounted for. Raise it (or pass None/0
    for unlimited) if a site's periodic drop is larger than the ceiling and its ``poll_seconds`` is long
    enough that the backlog would take too many scans to clear.

    ``after_read`` (inbound) chooses the source-file disposition: ``move`` (→ ``processed_subdir``,
    the default), ``delete``, or ``leave`` — **process in place** for a read-only share / a directory
    another system owns (#142; a HASHED per-file ledger dedups so a left file is ingested once).
    ``validate_directory`` (#114, **both directions**) makes a missing/unusable directory **fail
    startup** (the connection is reported ``failed``) instead of the default deferral to run time. On an
    **inbound** a ``leave`` source validates read-only (a read-only share passes) while ``move``/
    ``delete`` also need write. On an **outbound** the target must already exist and accept a write, and
    the directory is then **never created** — not at start, not on write, and not by the on-demand
    ``POST /connections/{name}/test`` probe. Leaving it off keeps the default: the outbound target is
    created on first write (now logged as a WARNING when it actually had to be created).

    ``credential_username`` / ``credential_domain`` / ``credential_password`` (ADR 0132, #111) give the
    endpoint an **alternate Windows identity** for a UNC/SMB share, distinct from the engine service
    account (both inbound poll and outbound write). ``credential_username`` may be ``user`` (+ separate
    ``credential_domain``), ``DOMAIN\\user``, or a ``user@domain`` UPN. ``credential_password`` is a
    secret and **must be an** :func:`env` **reference** — an inline literal is refused. Win32-only: on a
    non-Windows host the connector refuses to build (a clear error, never a silent no-op).

    **Compression** (ADR 0123, single-stream gzip only). Outbound ``compress="gzip"`` gzips the encoded
    body and appends ``.gz`` to the rendered name. Inbound ``decompress="gzip"`` gunzips each dropped
    file **before** the HL7 sniff, the pre-ingest AV scan, and the batch split; ``max_decompressed_bytes``
    (default 64 MiB, None/0 disables) caps the *decompressed* size — a decompression-bomb guard the
    compressed-only ``max_file_bytes`` cannot provide. ``max_decompressed_members`` (default 1024)
    caps how many gzip members one drop may hold, and cannot be turned off; raise it for a BGZF feed,
    which is one member per 64 KiB block. A corrupt/oversized archive is moved to
    ``.error`` (never accept-and-dropped). Multi-entry zip / raw deflate stay Handler-composed via
    ``messagefoundry.parsing.compression``."""
    settings: dict[str, Any] = {
        "directory": directory,
        "filename": filename,
        "pattern": pattern,
        "poll_seconds": poll_seconds,
        "encoding": encoding,
        "min_age_seconds": min_age_seconds,
        "after_read": after_read,
        "sort": sort,
        "recursive": recursive,
        "max_file_bytes": max_file_bytes,
        "poll_max_files": poll_max_files,
        "validate_directory": validate_directory,
        "overwrite": overwrite,
        "processed_subdir": processed_subdir,
        "error_subdir": error_subdir,
        "compress": compress,
        "decompress": decompress,
        "max_decompressed_bytes": max_decompressed_bytes,
        "max_decompressed_members": max_decompressed_members,
    }
    if credential_username is not None or credential_password is not None:
        # A share credential is being configured — the password is a secret and must never be inline
        # (CLAUDE.md §5). Mirror the SOAP body_secrets rule (_hoist_body_secrets): reject a literal /
        # a defaulted / cast env(), so a fallback secret can't slip in and the value renders as a bare
        # {"env": key} in every settings view (belt-and-suspenders atop _SECRET_SETTING_KEYS).
        if credential_username is None:
            raise WiringError(
                "File credential_password is set without credential_username — supply the share "
                "identity (credential_username) too"
            )
        if credential_password is None:
            raise WiringError(
                "File credential_username is set without credential_password — a Windows/UNC share "
                "credential needs a password; supply it via env() (credential_password=env('...'))"
            )
        if not isinstance(credential_password, EnvRef):
            raise WiringError(
                "File credential_password must be an env() reference — a share password is a secret "
                "and is never inline (CLAUDE.md §5); e.g. credential_password=env('acme_share_pw')"
            )
        if credential_password.default is not _UNSET:
            raise WiringError(
                "File credential_password env() must not carry a default= — a fallback share password "
                "would be a silent secret"
            )
        if credential_password.cast is not None:
            raise WiringError(
                "File credential_password env() must not carry a cast= (a password is text)"
            )
        settings["credential_username"] = credential_username
        settings["credential_password"] = credential_password
        if credential_domain is not None:
            settings["credential_domain"] = credential_domain
    return ConnectionSpec(ConnectorType.FILE, settings)


def Timer(
    *,
    body: str,
    interval_seconds: float | None = None,
    run_once: bool = False,
    encoding: str = "utf-8",
    cron_expression: str | None = None,
    timezone: str | None = None,
) -> ConnectionSpec:
    """A Timer **source** (inbound): emit ``body`` on a schedule (ADR 0011).

    Set ``interval_seconds`` to fire every N seconds (heartbeat starts at t=0), ``run_once=True`` to fire
    a single time, or ``cron_expression`` for a calendar schedule (ADR 0011 amendment, BACKLOG #160) — the
    three are mutually exclusive. ``body`` is emitted verbatim — declare its format with
    ``inbound(..., content_type=...)``: the default ``hl7v2`` runs the HL7 peek/validate/ACK path, while
    ``text``/``json`` route a :class:`RawMessage` (ADR 0004). In a cluster the schedule is leader-gated,
    so exactly one node fires it (single-node fires as normal).

    **Cron** is a standard 5-field expression (``minute hour day-of-month month day-of-week``) with
    ``*``, lists, ranges, and steps; day-of-week is ``0-6`` (Sunday = 0, or 7). Unlike the interval
    heartbeat, cron does **not** fire at ``t=0`` — the first fire is the next scheduled minute. Optional
    ``timezone`` is an IANA name (e.g. ``"America/New_York"``) the schedule matches against (DST-aware);
    omitted, it matches the **system-local** wall clock. E.g. ``cron_expression="0 8 * * 1-5"`` fires at
    08:00 on weekdays."""
    return ConnectionSpec(
        ConnectorType.TIMER,
        {
            "body": body,
            "interval_seconds": interval_seconds,
            "run_once": run_once,
            "encoding": encoding,
            "cron_expression": cron_expression,
            "timezone": timezone,
        },
    )


def Loopback() -> ConnectionSpec:
    """A Loopback **inbound** (ADR 0013 Increment 2): an inert inbound with **no source**. Messages
    arrive *only* via the engine-internal ``ingress_handoff`` — a captured reply re-ingressed as a new
    inbound message (a capturing outbound names this inbound with ``reingress_to=...``).

    It is an ordinary ``inbound(...)`` otherwise: declare its ``router`` (which routes the answer) and
    ``content_type`` (``hl7v2`` → :class:`Message`; ``x12``/``text``/``json`` → :class:`RawMessage`). It
    takes **no** ``ack_mode`` (no external peer to ACK — forced to ``NONE``), no ``bind_address``/
    ``source_ip_allowlist`` (no socket), and no ``strict`` validation (no untrusted intake)."""
    return ConnectionSpec(ConnectorType.LOOPBACK, {})


def PassThrough() -> ConnectionSpec:
    """A pass-through (PT) **inbound** (ADR 0013, generalized): an inert *internal* inbound with **no
    source**. Messages arrive *only* via the engine-internal pass-through handoff — a Handler ``Send``\\ s
    its transformed message into this inbound (naming it like an outbound), and the engine re-ingresses
    that body as a **new, independent inbound message** on this channel, routed by this inbound's own
    Router. This is the Corepoint ``PT_*`` pattern: one logical feed fans out across internal connectors
    and re-routes deeper (e.g. ``PT_<site>_ADT_2``, where ``<site>`` is the estate's site code) without
    an external hop.

    It is an ordinary ``inbound(...)`` otherwise: declare its ``router`` (which re-routes the message)
    and ``content_type`` (``hl7v2`` → :class:`~messagefoundry.parsing.message.Message`; ``x12``/``text``/
    ``json`` → :class:`~messagefoundry.parsing.message.RawMessage`). It takes **no** ``ack_mode`` (no
    external peer to ACK — forced to ``NONE``), no ``bind_address``/``source_ip_allowlist`` (no socket),
    and no ``strict`` validation (no untrusted intake — the body is engine-internal, already-stored
    state). Unlike :func:`Loopback`, which captures a 1:1 partner *reply*, a PT inbound is the 1:N
    internal *routing* sibling: any Handler may target it, and the body is the transformed message."""
    return ConnectionSpec(ConnectorType.PT, {})


def Rest(
    *,
    url: str | EnvRef,  # the endpoint; may be env() for DEV/PROD-specific hosts
    method: str = "POST",
    content_type: str = "application/json",
    headers: dict[str, str]
    | None = None,  # static extra headers (no secrets; a nested env() is refused)
    bearer_token: str | EnvRef | None = None,  # Authorization: Bearer … (use env() for the secret)
    basic_user: str
    | EnvRef
    | None = None,  # HTTP Basic (with basic_password); use env() for secrets
    basic_password: str | EnvRef | None = None,
    timeout_seconds: float = 30.0,
    verify_tls: bool = True,  # False (dev only) is refused off-box unless tls_hop_attested is declared (never beside ech_egress, which refuses it whatever is attested), and in every case with a credential or a static header off the allowlist; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_allow_expired: bool = False,  # honour an EXPIRED server cert (chain signatures+hostname still verified, not validity windows; #129)
    tls_ca_file: str | EnvRef | None = None,  # PEM: trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    encoding: str = "utf-8",
    capture_response: bool = False,  # capture the HTTP response body as a reply (ADR 0013)
    capture_response_headers: list[str]
    | None = None,  # #154: allow-list of response header names to capture (e.g. ["Location", "ETag"])
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    dynamic_headers: bool = False,  # #68: apply a Handler's per-message http.header.* SetMeta as headers
    # --- ADR 0126: outbound forward/egress web proxy (#112/#127/#128) ---
    proxy: str
    | None = None,  # #112: None = inherit [egress].proxy_url / off; "default" = system default web proxy; or an http(s):// address
    proxy_user: str | EnvRef | None = None,  # #127: forward-proxy auth username (use env())
    proxy_password: str
    | EnvRef
    | None = None,  # #127: forward-proxy auth password — secret, use env()
    proxy_auth_type: Literal["basic", "digest", "ntlm", "windows"]
    | None = None,  # #127: "basic" (default) | "digest" (http targets only); ntlm/windows deferred
    proxy_no_proxy: list[str]
    | None = None,  # #128: hosts that skip this proxy; an env/system proxy may still apply
) -> ConnectionSpec:
    """An HTTP(S) endpoint (**outbound only** today — there is no REST source yet, ADR 0003). The
    Handler produces the request body; this delivers it to ``url`` via ``method`` with ``content_type``
    + ``headers`` and optional bearer/basic auth. A 2xx is delivered; 5xx/408/429/connection errors
    retry; other 4xx dead-letter (a permanent rejection). Redirects are refused and the egress host is
    gated by ``[egress].allowed_http``. Put secrets in ``env()`` (``bearer_token``/``basic_*``), never
    in ``headers``. The receiving endpoint **must be idempotent** (delivery is at-least-once).

    ``proxy`` routes egress through a corporate **forward proxy** (ADR 0126): ``"default"`` uses the OS
    default web proxy, an ``http(s)://`` address is explicit, unset inherits ``[egress].proxy_url``.
    ``proxy_user``/``proxy_password`` (secret → ``env()``) authenticate to it (``proxy_auth_type``
    Basic/Digest); ``proxy_no_proxy`` lists hosts that skip this proxy. Such a host gets no proxy
    handler and no proxy credential from this connection, but it is not proven direct: the opener
    still follows a proxy from the environment or the system settings, and with
    ``proxy = "default"`` the system proxy itself still applies (``ProxyConfig.for_host``).

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""
    _reject_envref_headers("Rest", headers)
    _check_tls_ca_file("Rest", tls_ca_file)
    _check_tls_ca_pin("Rest", tls_ca_pin, tls_ca_file)
    _reject_envref_in_lists(
        "Rest",
        capture_response_headers=capture_response_headers,
        proxy_no_proxy=proxy_no_proxy,
    )
    return ConnectionSpec(
        ConnectorType.REST,
        {
            "url": url,
            "method": method,
            "content_type": content_type,
            "headers": headers or {},
            "bearer_token": bearer_token,
            "basic_user": basic_user,
            "basic_password": basic_password,
            "timeout_seconds": timeout_seconds,
            "verify_tls": verify_tls,
            "tls_allow_expired": tls_allow_expired,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "encoding": encoding,
            "capture_response": capture_response,
            "capture_response_headers": capture_response_headers,
            "reingress_to": reingress_to,
            "dynamic_headers": dynamic_headers,
            "proxy_url": proxy,
            "proxy_user": proxy_user,
            "proxy_password": proxy_password,
            "proxy_auth_type": proxy_auth_type,
            "proxy_no_proxy": proxy_no_proxy,
        },
    )


def _path_form_ruled_out(interaction: object, conditional: object, entry_lists_set: bool) -> bool:
    """Whether a ``FHIR()`` connection's writes are known not to be updates, so the build refuses
    the path form there. A value that is :data:`_UNRESOLVED` rules nothing out, but a resolved
    ``conditional`` other than ``if-match`` decides it alone, whatever the interaction, and so does a
    resolved ``transaction`` or ``batch`` interaction, whatever the conditional: the build refuses a
    conditional beside a Bundle interaction, and a Bundle without one is not an update. So do Bundle
    entry lists that are set (``entry_lists_set``): the build refuses them on any other interaction.

    The rule is the build's own ``transports.fhir.takes_update``, imported lazily for the one-way
    rule, so the factory, :func:`path_form_fhir_updates` and the build agree on which writes are
    updates. The build refuses other combinations too, which neither caller models."""
    from messagefoundry.transports.fhir import _BUNDLE_INTERACTIONS, takes_update

    if entry_lists_set:
        return True
    if conditional is not _UNRESOLVED and conditional and str(conditional) != "if-match":
        return True
    if interaction is not _UNRESOLVED and str(interaction) in _BUNDLE_INTERACTIONS:
        return True
    if interaction is _UNRESOLVED or conditional is _UNRESOLVED:
        return False
    return not takes_update(interaction, conditional)


def FHIR(
    *,
    url: str | EnvRef,  # the FHIR service BASE url, e.g. https://host/fhir (may be env())
    fhir_version: Literal[
        "R4B", "R5", "STU3"
    ] = "R4B",  # "R4B" (default) | "R5" | "STU3" — explicit, no autodetect
    format: Literal["json"] = "json",  # "json" (MVP); "xml" is deferred (ADR 0022 Options #5)
    interaction: Literal["create", "update", "transaction", "batch"]
    | EnvRef = "create",  # "create" (POST) | "update" (PUT in a transaction) | "transaction" | "batch"
    conditional: Literal["if-none-exist", "conditional-update", "if-match"]
    | EnvRef
    | None = None,  # None | "if-none-exist" | "conditional-update" | "if-match"
    conditional_query: str
    | None = None,  # search params for if-none-exist / conditional-update (e.g. "identifier=sys|val")
    update_url_form: Literal["transaction", "path"]
    | EnvRef = "transaction",  # how an update/if-match is sent; "path" puts the id in the URL (a listed loosening)
    allowed_entry_methods: list[str]
    | None = None,  # transaction/batch only, and no default there: the entry verbs a Bundle may carry (#2804)
    allowed_entry_types: list[str]
    | None = None,  # transaction/batch only: the entry resource types it may name; unset = any (#2804)
    headers: dict[str, str]
    | None = None,  # static extra headers (no secrets; a nested env() is refused)
    bearer_token: str | EnvRef | None = None,  # Authorization: Bearer … (SMART/OAuth; use env())
    basic_user: str
    | EnvRef
    | None = None,  # HTTP Basic (with basic_password); use env() for secrets
    basic_password: str | EnvRef | None = None,
    timeout_seconds: float = 30.0,
    verify_tls: bool = True,  # False (dev only) is refused off-box unless tls_hop_attested is declared, and in every case with a credential or a static header off the allowlist; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_allow_expired: bool = False,  # honour an EXPIRED server cert (chain signatures+hostname still verified, not validity windows; #129)
    tls_ca_file: str | EnvRef | None = None,  # PEM: trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    encoding: str = "utf-8",
    capture_response: bool = False,  # capture the server reply / OperationOutcome (ADR 0013)
    capture_response_headers: list[str]
    | None = None,  # #154: allow-list of response header names to capture (Location/ETag of a create)
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    dynamic_headers: bool = False,  # #68: apply a Handler's per-message http.header.* SetMeta as headers
    # --- ADR 0126: outbound forward/egress web proxy (#112/#127/#128) ---
    proxy: str
    | None = None,  # #112: None = inherit [egress].proxy_url / off; "default" = system default web proxy; or an http(s):// address
    proxy_user: str | EnvRef | None = None,  # #127: forward-proxy auth username (use env())
    proxy_password: str
    | EnvRef
    | None = None,  # #127: forward-proxy auth password — secret, use env()
    proxy_auth_type: Literal["basic", "digest", "ntlm", "windows"]
    | None = None,  # #127: "basic" (default) | "digest" (http targets only); ntlm/windows deferred
    proxy_no_proxy: list[str]
    | None = None,  # #128: hosts that skip this proxy; an env/system proxy may still apply
) -> ConnectionSpec:
    """A FHIR REST endpoint (**outbound destination only** — the inbound FHIR server facade is ADR 0023).
    The Handler produces a FHIR-JSON resource (or transaction/batch ``Bundle``) body; this delivers it to
    the FHIR service ``url`` (the **base**, e.g. ``https://host/fhir``) using the FHIR HTTP interaction:
    ``create`` → ``POST {base}/{ResourceType}``, ``update`` → ``POST {base}`` with a one-entry
    ``transaction`` Bundle whose entry is ``PUT {ResourceType}/{id}`` (so the message-derived id never
    appears in the request URL; vault BACKLOG #1965), ``transaction``/``batch`` → ``POST {base}`` with the
    Bundle, whose every entry must fit ``allowed_entry_methods`` (required there, no default) and the
    optional ``allowed_entry_types``, or the message is dead-lettered unsent (vault BACKLOG #2804).
    ``application/fhir+json`` media type (JSON-only MVP). The three opt-in conditional knobs are the
    idempotency/concurrency levers: ``if-none-exist`` (conditional create, ``If-None-Exist`` header),
    ``conditional-update`` (search-based ``PUT`` with ``conditional_query`` in the URL), ``if-match``
    (version-aware update, sent like ``update``, whose ETag is derived from the resource's
    ``meta.versionId`` and carried in the entry's ``request.ifMatch``). An ``update`` or ``if-match``
    connection needs a server that supports the ``transaction`` interaction, unless it sets
    ``update_url_form="path"``, the plain ``PUT {base}/{ResourceType}/{id}`` with the ETag in an
    ``If-Match`` header. That opt-in puts the message-derived id back in the URL, so it is a listed
    loosening, warned at every construction and named by ``messagefoundry check`` (vault BACKLOG
    #2550; docs/SECURITY-LOOSENING.md). A 2xx is delivered;
    5xx / a transient OperationOutcome / 408 / 429 / connection errors retry; other 4xx dead-letter.
    Redirects are refused and the egress host is gated by ``[egress].allowed_http``. Put secrets in ``env()``
    (``bearer_token``/``basic_*``), never in ``headers``. The FHIR server operation **must be idempotent**
    (delivery is at-least-once) — the conditional knobs are the native lever. ADR 0022.

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""

    def at_load(value: object) -> object:
        # An env() is known only at build, where FhirDestination checks it: even a default may be
        # overridden by a set key, so reading it here could refuse what the build accepts (vault
        # BACKLOG #2571).
        return _UNRESOLVED if isinstance(value, EnvRef) else value

    form, kind, cond = at_load(update_url_form), at_load(interaction), at_load(conditional)
    _reject_envref_headers("FHIR", headers)
    _check_tls_ca_file("FHIR", tls_ca_file)
    _check_tls_ca_pin("FHIR", tls_ca_pin, tls_ca_file)
    _reject_envref_in_lists(
        "FHIR",
        capture_response_headers=capture_response_headers,
        proxy_no_proxy=proxy_no_proxy,
        allowed_entry_methods=allowed_entry_methods,
        allowed_entry_types=allowed_entry_types,
    )
    # vault BACKLOG #2804: checked here as well as in FhirDestination, so the loaded graph cannot
    # hold a transaction/batch connection with no entry allow-list. Lazy, as the smart-scope
    # advisory's import of the same module is.
    from messagefoundry.transports.fhir import (
        _BUNDLE_INTERACTIONS,
        DEFERRED_ENTRY_LIST,
        entry_screen_settings,
    )

    def load_time(value: object) -> object:
        # An env() standing for the whole list: its default is what an unset key resolves to, so
        # that is checked now. With no default its items are known only at build, where
        # FhirDestination checks them; it still counts as set.
        if isinstance(value, EnvRef):
            return DEFERRED_ENTRY_LIST if value.default is _UNSET else value.default
        return value

    methods, types = load_time(allowed_entry_methods), load_time(allowed_entry_types)
    lists_set = methods is not None or types is not None
    has_cond = cond is not _UNRESOLVED and bool(cond)
    # Refused here as well as in FhirDestination, so the loaded graph cannot hold a connection whose
    # literal settings would never build (#2550, #2804). An env() is the build's, unless the literal
    # settings beside it refuse every value it could take. Each check names a cause the build also
    # refuses, though where several apply the build may name another one first.
    if has_cond and kind is not _UNRESOLVED and str(kind) in _BUNDLE_INTERACTIONS:
        raise ValueError(
            f"FHIR conditional={cond!r} is incompatible with interaction={kind!r}; set per-entry "
            "Bundle.entry.request fields instead"
        )
    if kind is _UNRESOLVED and lists_set and (has_cond or form == "path"):
        # The entry lists apply only to a Bundle interaction, which takes neither a conditional nor
        # the path form, so no value of the env() interaction builds.
        raise ValueError(
            "FHIR allowed_entry_methods and allowed_entry_types apply only to "
            "interaction='transaction' or 'batch', which take neither a conditional nor "
            "update_url_form='path'"
        )
    # Lists beside a known interaction are entry_screen_settings' below, which names that cause.
    if form == "path" and _path_form_ruled_out(kind, cond, False):
        raise ValueError(
            "FHIR update_url_form='path' applies only to interaction='update' or "
            "conditional='if-match'"
        )
    if kind is not _UNRESOLVED:
        entry_screen_settings(str(kind), methods, types)
    elif lists_set:
        if allowed_entry_methods is None:
            # A Bundle requires the methods and any other interaction refuses the types, so no value
            # of the env() interaction builds with the types alone.
            raise ValueError(
                "FHIR allowed_entry_types applies only to interaction='transaction' or 'batch', "
                "which also require allowed_entry_methods"
            )
        # The interaction is known only at build, which checks whether the lists apply to it. Their
        # items are checked now, as on a Bundle interaction.
        entry_screen_settings(
            "transaction", DEFERRED_ENTRY_LIST if methods is None else methods, types
        )
    return ConnectionSpec(
        ConnectorType.FHIR,
        {
            "url": url,  # stored under "url" (NOT base_url) so the §3.4 egress gate reads the same key
            "fhir_version": fhir_version,
            "format": format,
            "interaction": interaction,
            "conditional": conditional,
            "conditional_query": conditional_query,
            "update_url_form": update_url_form,
            "allowed_entry_methods": allowed_entry_methods,
            "allowed_entry_types": allowed_entry_types,
            "headers": headers or {},
            "bearer_token": bearer_token,
            "basic_user": basic_user,
            "basic_password": basic_password,
            "timeout_seconds": timeout_seconds,
            "verify_tls": verify_tls,
            "tls_allow_expired": tls_allow_expired,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "encoding": encoding,
            "capture_response": capture_response,
            "capture_response_headers": capture_response_headers,
            "reingress_to": reingress_to,
            "dynamic_headers": dynamic_headers,
            "proxy_url": proxy,
            "proxy_user": proxy_user,
            "proxy_password": proxy_password,
            "proxy_auth_type": proxy_auth_type,
            "proxy_no_proxy": proxy_no_proxy,
        },
    )


def Email(
    *,
    host: str | EnvRef,  # the SMTP server host (required; may be env())
    sender: str | EnvRef,  # the From: address (required; may be env())
    recipients: list[str] | str | EnvRef,  # To: address(es) — a list or a single string (required)
    port: int | EnvRef = 587,  # 587 STARTTLS submission (default); 465 → implicit TLS (SMTP_SSL)
    subject: str | EnvRef = "",  # static Subject (a per-message subject is a Phase-2 follow-up)
    username: str | EnvRef | None = None,  # optional SMTP AUTH user (use env() for the secret)
    password: str | EnvRef | None = None,  # optional SMTP AUTH password (use env() for the secret)
    use_tls: bool = True,  # STARTTLS by default; False (dev only) is refused unless tls_hop_attested or cleartext_accepted is declared; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_verify: bool = True,  # verify the server cert (#323); False (dev only) is refused unless MEFOR_ALLOW_INSECURE_TLS is set at [security].enforcement = warn
    tls_ca_file: str | EnvRef | None = None,  # PEM to verify the SMTP server against (not a secret)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    tls_check_hostname: bool = True,  # match the cert against `host` (leave on)
    timeout_seconds: float = 30.0,
    encoding: str = "utf-8",
) -> ConnectionSpec:
    """An SMTP email endpoint (**outbound destination only** — IMAP/POP read is Phase 2, ADR 0029).
    The Handler produces the email **body** (content-agnostic — an HL7 string, a JSON/XML report, plain
    text); this delivers it as a plain-text SMTP message to ``host:port`` from ``sender`` to
    ``recipients`` with a static ``subject``. STARTTLS by default (``use_tls=True``) on the ``587``
    submission port; port ``465`` is implicit TLS (``SMTP_SSL``). Optional ``username``/``password`` do
    SMTP ``AUTH`` (over a **verified** TLS session only — a cleartext- or unverified-credential config
    is refused). Disabling TLS (``use_tls=False``) sends the message in cleartext. It is refused
    unless the connection declares ``tls_hop_attested`` or ``cleartext_accepted``, each with its
    reason, or ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at
    ``[security].enforcement = warn`` (loud warning).

    **The server certificate is verified** (``tls_verify=True``, #323) — chain, hostname and strict RFC
    5280 flags, anchored to the OS roots, a per-connection ``tls_ca_file``, or the instance-wide
    ``[tls].internal_ca_file`` (ADR 0093). ``smtplib``'s own default context verifies **nothing**
    (``CERT_NONE``/``check_hostname=False``), so before #323 ``use_tls=True`` bought encryption without
    authentication. Point ``tls_ca_file`` at your relay's CA PEM for a private-CA server;
    ``tls_verify=False`` is a trusted-network dev/test setting, refused unless
    ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at ``[security].enforcement = warn``, and it
    also refuses SMTP ``AUTH``.
    The egress host is gated by ``[egress].allowed_smtp``, and every recipient's domain and the
    sender's domain by the deny-by-default ``[egress].allowed_recipient_domains`` (an empty list
    refuses the destination; the sender is listed because bounces go to it). Put
    secrets in ``env()`` (``username``/``password``), never inline. Delivery is at-least-once, so a retry
    re-sends the email — a mailbox has no idempotency key, so a rare duplicate is possible and accepted
    (a duplicate beats a drop). ADR 0029."""
    _reject_envref_in_lists("Email", recipients=recipients)
    _check_tls_ca_file("Email", tls_ca_file)
    _check_tls_ca_pin("Email", tls_ca_pin, tls_ca_file)
    return ConnectionSpec(
        ConnectorType.EMAIL,
        {
            "host": host,
            "sender": sender,
            "recipients": recipients,
            "port": port,
            "subject": subject,
            "username": username,
            "password": password,
            "use_tls": use_tls,
            "tls_verify": tls_verify,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "tls_check_hostname": tls_check_hostname,
            "timeout_seconds": timeout_seconds,
            "encoding": encoding,
        },
    )


#: Alias — ``SMTP`` reads naturally for the protocol-minded; ``Email`` for the use-case-minded.
SMTP = Email


def Direct(
    *,
    host: str | EnvRef,  # the SMTP/HISP relay host (required; may be env())
    sender: str | EnvRef,  # the Direct From: address (required; may be env())
    recipients: list[str] | str | EnvRef,  # Direct To: address(es) — a list or a single string
    signing_cert: str | EnvRef,  # path to the sender's PEM/DER signing certificate (required)
    signing_key: str | EnvRef,  # path to the sender's PEM/DER signing private key (required)
    recipient_cert: str | EnvRef,  # path to the partner's PEM/DER encryption certificate (required)
    trust_anchor: str
    | EnvRef,  # path to the PEM/DER CA the recipient_cert must chain to (required)
    signing_key_password: str | EnvRef | None = None,  # passphrase for signing_key (use env())
    signature_padding: str = "pkcs1v15",  # RSA signature padding: "pkcs1v15" (default) or "pss"
    port: int | EnvRef = 587,  # 587 STARTTLS submission (default); 465 → implicit TLS (SMTP_SSL)
    subject: str | EnvRef = "",  # static Subject
    username: str | EnvRef | None = None,  # optional SMTP AUTH user (use env() for the secret)
    password: str | EnvRef | None = None,  # optional SMTP AUTH password (use env() for the secret)
    use_tls: bool = True,  # STARTTLS by default; False (dev only) is refused unless MEFOR_ALLOW_INSECURE_TLS is set at [security].enforcement = warn
    tls_verify: bool = True,  # verify the relay's cert (#323); False (dev only) is refused unless MEFOR_ALLOW_INSECURE_TLS is set at [security].enforcement = warn
    tls_ca_file: str | EnvRef | None = None,  # PEM to verify the SMTP/HISP relay against
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    tls_check_hostname: bool = True,  # match the cert against `host` (leave on)
    timeout_seconds: float = 30.0,
    encoding: str = "utf-8",
) -> ConnectionSpec:
    """A Direct-Project **S/MIME-over-SMTP** endpoint (**outbound destination only** — inbound Direct
    mail, MDN, and DNS-CERT discovery are deferred, ADR 0085 PR1). The Handler produces the clinical
    **body** (content-agnostic — an HL7 string, a CDA/XML document, plain text); this **signs** it with
    ``signing_key``/``signing_cert``, **encrypts** the signed blob to the partner's ``recipient_cert``
    (which must chain to ``trust_anchor`` and carry an RSA key), and submits the S/MIME message to
    ``host:port`` over STARTTLS. Cert/key material is loaded + validated at construction (fail loud),
    except the certificates' validity window: construction only warns on it, and each send refuses
    a recipient cert, issuing anchor or signing cert outside it (code ``direct-cert-validity``,
    BACKLOG #5631). Construction also checks the recipient cert well beyond issuance by
    ``trust_anchor``, including that it names every address in ``recipients``: what it refuses,
    and which anchors it skips rather than refuses, is stated once, under *Recipient trust* in
    ``docs/CONNECTIONS.md``.

    **The relay's TLS certificate is verified** (``tls_verify=True``, #323 — ``smtplib``'s own default
    verifies nothing). Note the two trust settings are unrelated and easy to confuse: ``trust_anchor``
    is the CA the **partner's S/MIME certificate** must chain to (message-layer), while ``tls_ca_file``
    is the CA the **SMTP relay's TLS certificate** must chain to (transport-layer). The S/MIME body
    protects the clinical payload either way, but the SMTP session still carries envelope metadata and
    any ``AUTH`` credential, which is why the transport hop is verified too. The egress host
    is gated by ``[egress].allowed_direct``. Put secrets in ``env()`` (``signing_key_password``,
    ``username``/``password``), never inline. Delivery is at-least-once, so a retry re-sends — a Direct
    mailbox has no idempotency key, so a rare duplicate is possible and accepted (a duplicate beats a
    drop). Crypto is core ``cryptography`` (``serialization.pkcs7``) — no new dependency. ADR 0085.

    **``signature_padding`` selects the RSA signature padding** on the CMS SignerInfo (ASVS 11.3.1,
    #1168): ``"pkcs1v15"`` (the default) or ``"pss"`` for RSASSA-PSS. The default is an
    interoperability position, not a preference — a HISP peer whose S/MIME stack implements only
    PKCS#1 v1.5 cannot verify a PSS signature, and the counterparty chose the verifier. Set ``"pss"``
    once the partner is known to support it, or supply an **EC signing key**, which reaches an
    approved signature with no padding parameter at all. The setting is refused at construction on a
    non-RSA key. It governs the SIGNATURE only: the ENVELOPE's key transport is RSAES-PKCS1-v1_5 and
    the pinned ``cryptography`` exposes no OAEP alternative on ``PKCS7EnvelopeBuilder``, so this
    setting does not make the whole message OAEP-clean."""
    _reject_envref_in_lists("Direct", recipients=recipients)
    _check_tls_ca_file("Direct", tls_ca_file)
    _check_tls_ca_pin("Direct", tls_ca_pin, tls_ca_file)
    return ConnectionSpec(
        ConnectorType.DIRECT,
        {
            "host": host,
            "sender": sender,
            "recipients": recipients,
            "signing_cert": signing_cert,
            "signing_key": signing_key,
            "signing_key_password": signing_key_password,
            "signature_padding": signature_padding,
            "recipient_cert": recipient_cert,
            "trust_anchor": trust_anchor,
            "port": port,
            "subject": subject,
            "username": username,
            "password": password,
            "use_tls": use_tls,
            "tls_verify": tls_verify,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "tls_check_hostname": tls_check_hostname,
            "timeout_seconds": timeout_seconds,
            "encoding": encoding,
        },
    )


class _RoleDefault:
    """The type of :data:`_ROLE_DEFAULT`, so ``help(DICOM)`` and a signature show what it means."""

    def __repr__(self) -> str:
        return "<each role's default>"


#: ``DICOM(max_object_bytes=...)`` or ``min_message_bytes_per_second`` left unset. One factory builds
#: both roles and the transport holds each default (``transports/dicom.py``; vault BACKLOG #4908,
#: #6637), so the factory writes no value it was not given. Typed ``Any`` so that the parameter's
#: annotation stays what an author may pass. DICOM is not a connections.toml transport today, so no file reads this default.
#: Not ``_UNSET``, which is ``env()``'s.
_ROLE_DEFAULT: Any = _RoleDefault()


def DICOM(
    *,
    ae_title: str
    | EnvRef,  # this engine's AE Title (the SCP's, or the SCU's calling AE in Phase 2)
    host: str | EnvRef | None = None,  # OUTBOUND SCU peer (Phase 2). INBOUND SCP: omit (bind is
    # [inbound].bind_host, like MLLP/X12 — not authored here).
    port: int | EnvRef = 104,  # standard DICOM port
    called_ae_title: str | EnvRef | None = None,  # the peer's AE Title (Phase-2 SCU destination)
    presentation_contexts: list[str] | None = None,  # SOP class UIDs to negotiate (None → SR + the
    # common image storage classes + Verification); transfer syntaxes default to the standard set
    calling_ae_allowlist: list[str]
    | None = None,  # SCP: only these calling AE Titles may associate
    # (None → any AE the peer-IP allowlist admits — this call's source_ip_allowlist is the IP gate)
    require_called_ae_title: bool = True,  # SCP: a peer must address THIS engine's ae_title as called AE
    tls: bool = False,  # DICOM-over-TLS off-loopback (§9); a non-loopback cleartext SCP is refused
    # fail-closed unless `serve --allow-insecure-bind` (the generalized bind-guard)
    tls_cert_file: str | EnvRef | None = None,  # SCP server identity (required when tls=True)
    tls_key_file: str | EnvRef | None = None,  # the cert's private key (PEM)
    tls_key_password: str | EnvRef | None = None,  # passphrase for a PKCS#8-encrypted tls_key_file
    # (env()-sourced, mirroring MLLP); None → unencrypted key. A no/wrong passphrase fails fast at
    # construction rather than hanging on an interactive TTY prompt (no TTY under a service/container).
    tls_ca_file: str
    | EnvRef
    | None = None,  # opt-in mTLS: require + verify a calling peer's client cert
    tls_ca_pin: str
    | EnvRef
    | None = None,  # SCP and SCU: SHA-256 of tls_ca_file; a mismatch refuses (#1142, #2371)
    tls_crl_file: str
    | EnvRef
    | None = None,  # opt-in CRL for mTLS client certs (#1005): a bare PEM CRL (#1890)
    tls_allow_expired: bool = False,  # OUTBOUND SCU: honour an EXPIRED PACS cert (chain signatures+hostname still verified, not validity windows; #129)
    tls_ciphers: str
    | EnvRef
    | None = None,  # BOTH: opt-in OpenSSL cipher string for THIS hop; unset = the inherited default (ADR 0188)
    max_object_bytes: int | None = _ROLE_DEFAULT,  # per-C-STORE-object cap; unset → each role's
    # default (SCP: 16 MiB, never above it; outbound SCU: 32 MiB). SCP: over-cap → DIMSE failure
    # BEFORE the object is decoded, and so before the durable commit (the X12
    # max_interchange_bytes analog; OOM/DoS guard, §9). SCU: over-cap → refused before dialing
    max_associations: int = 10,  # cap concurrent associations
    max_associations_per_second: float | None = None,  # SCP: sustained association-ACCEPTANCE rate
    # (ASVS 2.4.1 / #1114). None = no bound, the shipped default — deliberately, like the listen
    # intakes' max_messages_per_second: this one makes a real modality wait.
    association_burst: float | None = None,  # SCP: tokens the bucket holds (default = the rate)
    max_pdu_size: int = 16384,  # largest PDU offered; the SCP aborts a longer one (SCP: 4096 to 1 MiB)
    timeout_seconds: float = 30.0,  # ACSE/DIMSE/network timeout; SCP: deadline per read and send, >= 1 s
    connect_timeout: float = 10.0,  # outbound SCU: association-request timeout (Phase 2)
    min_message_bytes_per_second: int = _ROLE_DEFAULT,  # SCP: the rate in each message's deadline;
    # unset = 64 KiB a second. Lower it for a slower link. At least 16 KiB a second: it cannot be
    # off. Refused on an outbound.
) -> ConnectionSpec:
    """A **DICOM DIMSE** endpoint (ADR 0025). **Phase 1 (built): the inbound C-STORE SCP** — pair it
    with ``content_type="dicom"`` on ``inbound(...)`` so a received object is base64-carried (ADR 0028)
    and routed as a ``RawMessage`` a Router/Handler parses on demand via ``messagefoundry.parsing.dicom``.
    A text ``content_type``, the default ``hl7v2`` included, is refused at load (BACKLOG #5102).
    Like ``X12``, the inbound takes **no** ``host`` (the bind interface is ``[inbound].bind_host``); it
    runs a ``pynetdicom`` AE C-STORE SCP **off the event loop**, commits each object durably to the
    ingress stage **before** returning C-STORE Success (commit-before-SUCCESS), accepts only the
    ``calling_ae_allowlist`` AE Titles (when set) from the peers allowed by the ``inbound(...)``
    ``source_ip_allowlist`` keyword (there is no ``[inbound].source_ip_allowlist`` service key), and
    rejects an object over ``max_object_bytes`` with a DIMSE failure before it is decoded, and so before
    the commit. On the SCP that cap never exceeds the engine's 16 MiB binary ingress ceiling, whatever is
    set here: the engine records a larger object ``ERROR``, so accepting it would answer Success for an
    object that is never processed (BACKLOG #1910). A non-loopback
    cleartext SCP (no ``tls``) is refused at startup unless ``serve --allow-insecure-bind`` (PHI on the
    wire, §9).

    **Phase 2 (built): the outbound C-STORE SCU + C-ECHO destination.** Pair the same ``DICOM(...)`` with
    ``outbound(...)`` to **forward** a DICOM object to a downstream PACS over a C-STORE association —
    ``host``/``called_ae_title``/``connect_timeout`` configure dialing the peer; egress is gated by
    ``[egress].allowed_tcp`` (a raw socket, like X12). The destination recovers the outgoing object's
    bytes from the base64 carriage (ADR 0028), runs the blocking association **off the event loop**, and
    classifies the C-STORE status onto the retry model (out-of-resources → retry; a hard refusal →
    dead-letter). Its ``max_object_bytes`` defaults to 32 MiB, the most an engine SCP holds of one
    object before it aborts the association, and a raised or removed cap re-sends an object over that
    which ends with no response a bounded number of times before it dead-letters (vault BACKLOG
    #4908). ``test_connection`` issues a **C-ECHO** (the DIMSE reachability ping). The modern HTTP
    imaging lane is the sibling :func:`DICOMweb` STOW-RS destination.

    **Association-rate pacing (SCP, ASVS 2.4.1 / 15.2.2, BACKLOG #1114).**
    ``max_associations_per_second`` bounds how fast this SCP ACCEPTS new associations;
    ``association_burst`` is how large a burst passes before the sustained rate applies (default: one
    second's worth). Over budget the SCP **waits before reading the association request**, so the peer
    is back-pressured by TCP and then served in full — the wait itself drops, refuses and answers
    nothing differently, and a rejected association charges nothing. **The unit is an association, not a
    message**, and that is a property of DIMSE rather than a shortcut: ``pynetdicom`` owns the read
    loop, so by the time a C-STORE reaches this engine the object has already been read and decoded,
    and pacing there would delay a message the count-and-log invariant has already obliged us to
    account for. So an established association is NOT bounded in the objects it may push — those are
    bounded by ``max_object_bytes`` and ``timeout_seconds`` instead. Unset = no bound, deliberately: a
    guessed rate throttles a real modality, so the number has to come from your own feed profile.
    Choose a rate that keeps few peers waiting: a waiting peer holds one of the SCP's slots for
    connections with no association yet, and a connection over those fixed caps is closed.

    **Per-connection suite list (``tls_ciphers``, both directions, ADR 0188).** The opt-in OpenSSL
    cipher string for **this** hop, the per-connection sibling of ``[api].tls_ciphers``. Unset (the
    default) the SCP and the SCU offer the approved AEAD suites, the default on every hop the engine
    builds (BACKLOG #300). An older modality or PACS that speaks only CBC cannot negotiate TLS 1.2 with
    them, nor, since BACKLOG #2042, one that speaks only AES-128-GCM. This setting cannot reopen
    either: the fix is a reviewed change to ``_APPROVED_TLS_SUITES``. Set, the string is validated
    by the **same** strict allow-list that guards
    ``[api].tls_ciphers`` (AEAD-only, forward-secret, encrypting, peer-authenticating, 128-bit floor)
    and then applied, so opting in NARROWS this one hop. A rejected string fails loud at construction,
    surfaced by ``messagefoundry check`` / dry-run. Any OpenSSL ``@`` directive is refused too, for
    being one: ``@SECLEVEL=0`` lowers the security level without naming a suite (BACKLOG #2106)."""
    _reject_envref_in_lists(
        "DICOM",
        presentation_contexts=presentation_contexts,
        calling_ae_allowlist=calling_ae_allowlist,
    )
    _check_listener_ca(ConnectorType.DIMSE, tls, tls_ca_file, tls_ca_pin)
    settings: dict[str, Any] = {
        "ae_title": ae_title,
        "host": host,
        "port": port,
        "called_ae_title": called_ae_title,
        "presentation_contexts": presentation_contexts,
        "calling_ae_allowlist": calling_ae_allowlist,
        "require_called_ae_title": require_called_ae_title,
        "tls": tls,
        "tls_cert_file": tls_cert_file,
        "tls_key_file": tls_key_file,
        "tls_key_password": tls_key_password,
        "tls_ca_file": tls_ca_file,
        "tls_ca_pin": tls_ca_pin,
        "tls_crl_file": tls_crl_file,
        "tls_allow_expired": tls_allow_expired,
        "tls_ciphers": tls_ciphers,
        "max_associations": max_associations,
        "max_associations_per_second": max_associations_per_second,
        "association_burst": association_burst,
        "max_pdu_size": max_pdu_size,
        "timeout_seconds": timeout_seconds,
        "connect_timeout": connect_timeout,
    }
    if max_object_bytes is not _ROLE_DEFAULT:
        settings["max_object_bytes"] = max_object_bytes
    if min_message_bytes_per_second is not _ROLE_DEFAULT:
        settings["min_message_bytes_per_second"] = min_message_bytes_per_second
    return ConnectionSpec(ConnectorType.DIMSE, settings)


def DICOMweb(
    *,
    url: str | EnvRef,  # the DICOMweb STOW-RS BASE url, e.g. https://host/dicom-web (may be env())
    study_uid: str | EnvRef | None = None,  # POST to {base}/studies (server assigns) or, when set,
    # {base}/studies/{study_uid} (store into a known study)
    headers: dict[str, str]
    | None = None,  # static extra headers (no secrets; a nested env() is refused)
    bearer_token: str
    | EnvRef
    | None = None,  # Authorization: Bearer … (OAuth; use env() for the secret)
    basic_user: str
    | EnvRef
    | None = None,  # HTTP Basic (with basic_password); use env() for secrets
    basic_password: str | EnvRef | None = None,
    timeout_seconds: float = 30.0,
    verify_tls: bool = True,  # False (dev only) is refused off-box unless tls_hop_attested is declared, and in every case with a credential or a static header off the allowlist; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_ca_file: str | EnvRef | None = None,  # PEM: trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    encoding: str = "utf-8",
    capture_response: bool = False,  # capture the STOW-RS dicom+json response as a reply (ADR 0013)
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    # --- ADR 0126: outbound forward/egress web proxy (#112/#127/#128) ---
    proxy: str
    | None = None,  # #112: None = inherit [egress].proxy_url / off; "default" = system default web proxy; or an http(s):// address
    proxy_user: str | EnvRef | None = None,  # #127: forward-proxy auth username (use env())
    proxy_password: str
    | EnvRef
    | None = None,  # #127: forward-proxy auth password — secret, use env()
    proxy_auth_type: Literal["basic", "digest", "ntlm", "windows"]
    | None = None,  # #127: "basic" (default) | "digest" (http targets only); ntlm/windows deferred
    proxy_no_proxy: list[str]
    | None = None,  # #128: hosts that skip this proxy; an env/system proxy may still apply
) -> ConnectionSpec:
    """A **DICOMweb STOW-RS** endpoint (ADR 0025 Phase 2 — **outbound destination only**; an inbound
    STOW-RS receiver awaits the HTTP listener, ADR 0023). The Handler produces (or forwards) a DICOM
    Part-10 object — carried base64 over the str/store substrate (ADR 0028) — and this **stores** it to
    the DICOMweb service ``url`` (the **base**, e.g. ``https://host/dicom-web``) via a STOW-RS
    ``POST {base}/studies`` (or ``{base}/studies/{study_uid}`` when ``study_uid`` is set), framing the
    object as ``multipart/related; type="application/dicom"``. It is a **sibling of the REST destination**
    — it reuses the hardened HTTP plumbing (no-redirect TLS-verifying opener, cleartext-credential
    refusal, the retry/dead-letter classification, the ``[egress].allowed_http`` gate) and adds only the
    STOW-RS multipart framing + the ``application/dicom+json`` response classification (a per-instance
    ``FailedSOPSequence`` → permanent dead-letter, as are some other 2xx replies that do not confirm
    the store, though not all; which ones is docs/CONNECTIONS.md *DICOMweb*, *Status classification*;
    5xx/408/429/connection errors → retry). This is the
    modern HTTP imaging lane that **exceeds** both Mirth's and Corepoint's DICOM options. Put secrets in
    ``env()`` (``bearer_token``/``basic_*``), never in ``headers``. The DICOMweb server **must be
    idempotent** (delivery is at-least-once; a re-store of the same SOPInstanceUID is the native lever).

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""
    _reject_envref_headers("DICOMweb", headers)
    if tls_ca_file is not None:
        # The CA check below reads verify_tls by truthiness, so 0 would be refused as verification
        # off. Only here: elsewhere outbound() refuses it, naming the connection.
        refuse_bool_literals({"verify_tls": verify_tls}, "DICOMweb")
    _check_tls_ca_file(
        "DICOMweb",
        tls_ca_file,
        # Unlike REST/FHIR/SOAP there is no token hop here that would still read it.
        # A Python None is the default, on, as the connector reads it (vault BACKLOG #3230).
        unread=None
        if verify_tls is None or verify_tls
        else "verify_tls=False verifies nothing, and DICOMweb has no token hop",
    )
    _check_tls_ca_pin("DICOMweb", tls_ca_pin, tls_ca_file)
    _reject_envref_in_lists("DICOMweb", proxy_no_proxy=proxy_no_proxy)
    return ConnectionSpec(
        ConnectorType.DICOMWEB,
        {
            "url": url,  # stored under "url" (NOT base_url) so the §6.4 HTTP egress gate reads the same key
            "study_uid": study_uid,
            "headers": headers or {},
            "bearer_token": bearer_token,
            "basic_user": basic_user,
            "basic_password": basic_password,
            "timeout_seconds": timeout_seconds,
            "verify_tls": verify_tls,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "encoding": encoding,
            "capture_response": capture_response,
            "reingress_to": reingress_to,
            "proxy_url": proxy,
            "proxy_user": proxy_user,
            "proxy_password": proxy_password,
            "proxy_auth_type": proxy_auth_type,
            "proxy_no_proxy": proxy_no_proxy,
        },
    )


# A stored-procedure call: the ODBC call escape ``{ [? =] CALL proc(...) }`` or a T-SQL ``EXEC``/``EXECUTE``
# (which a scalar-return batch leads with a ``DECLARE @rv INT; EXEC @rv = proc; SELECT @rv`` preamble, so
# the keyword is not necessarily first). Used ONLY to gate DATABASE capture_out_params (#67) — the explicit
# opt-in must name an actual proc call so it can't mask a plain INSERT/UPDATE/DELETE (which carries neither
# CALL nor EXEC). Advisory, not a security boundary (binding stays parameterized). Lower-cased statement in.
_DB_PROC_CALL_RE = re.compile(r"\bexec(?:ute)?\b|\bcall\b", re.IGNORECASE | re.DOTALL)


def _is_db_proc_call(statement_lower: str) -> bool:
    """Whether ``statement_lower`` (an already-lower-cased SQL statement) is a stored-procedure call — an
    ODBC ``{ ... CALL ... }`` escape or a T-SQL ``EXEC``/``EXECUTE`` (#67, ADR 0013 amendment)."""
    return bool(_DB_PROC_CALL_RE.search(statement_lower))


def _reject_unlisted_generic_driver(dialect: object, odbc_driver: object) -> None:
    """Refuse a literal generic ``dialect`` with a literal ``odbc_driver`` off the generic driver
    allowlist, at declaration (BACKLOG #5041), as ``DatabasePoll`` refuses a writing
    ``poll_statement``: ``messagefoundry check`` builds connectors only with a messagefoundry.toml,
    so the build's own refusal alone would leave a bare config directory passing. Both factories are
    reachable from ``connections.toml``, so this covers that file too. An ``env()`` dialect or driver
    is left to the build, which resolves it and refuses the same names, and to
    :func:`refused_generic_db_drivers`. Imported lazily: ``messagefoundry.transports`` imports this
    module at its top level."""
    if not (isinstance(dialect, str) and dialect.lower() == "generic"):
        return
    if not isinstance(odbc_driver, str):
        return
    from messagefoundry.transports.db_endpoint import (
        GENERIC_DRIVER_REFUSAL,
        generic_driver_family,
    )

    if generic_driver_family(odbc_driver) is None:
        raise WiringError(f"DATABASE {GENERIC_DRIVER_REFUSAL}")


def _reject_envref_odbc_params(odbc_params: Mapping[str, Any] | None) -> None:
    """Refuse an ``env()`` ref inside ``odbc_params`` (#66), in **both** spellings. Nested settings are
    NOT env-resolved (only top-level ones are — see :func:`resolve_env_settings`), so an env ref here
    would stringify to a broken literal at connect. Fail loud at authoring, pointing to the top-level
    ``username``/``password`` fields (which ARE env-resolved + secret-redacted) for a
    per-environment/secret value.

    The two spellings reach this function as **different objects**, and testing only the first let the
    second through (BACKLOG #1806). Code-first ``odbc_params={"PWD": env("acme_pw")}`` arrives as an
    :class:`EnvRef`. A ``connections.toml`` ``[settings.odbc_params]`` inline table arrives as a **raw
    dict** — :func:`parse_env_setting` decodes only *top-level* settings values and does not descend, so
    ``PWD = { env = "acme_pw", default = "…" }`` is copied through verbatim. Both factories that take
    ``odbc_params`` are reachable from a TOML table (see :mod:`messagefoundry.config.connections_file`),
    so that raw dict used to pass unrefused and stringify into the DSN with its fallback attached.

    At least one further position exists and is not nested: ``odbc_params = { env = "..." }`` names
    the *whole table*, which IS a top-level settings value, so ``parse_env_setting`` decodes it to an
    :class:`EnvRef`. That object has no ``items()``, and the resulting :class:`AttributeError` is
    neither a ``TypeError`` nor a ``ValueError``, so ``connections_file._build_spec`` did not convert
    it — the operator got a bare traceback. The mapping check below makes that a typed
    :class:`WiringError` instead; ``_build_odbc_dsn`` already refuses a non-mapping at connect, so
    this only moves an existing refusal earlier. It does **not** make the refusal name the connection
    or the file: ``_build_spec`` re-raises a factory ``WiringError`` unwrapped, ahead of the arm that
    adds that context, so every factory refusal is un-located in the same way.

    From ``connections.toml``, the loader's type check (``connections_file._check_setting_types``,
    BACKLOG #1809) runs before this function, and where it refuses, its message names the
    connection. What it lets through reaches the mapping check below, as does every code-first call,
    which that check never sees. Which whole-table shapes land where is pinned in
    ``tests/test_odbc_params_envref_toml_shape.py``.

    **The residual is a marker one container deep**, and it is deliberately still open here: a dict
    carrying ``env`` plus an unrecognised key, or a marker inside a list, fails ``set(v) <=
    _ENVREF_KEYS`` and reaches ``_build_odbc_dsn``, which ``str()``-splices it into the DSN with any
    ``default`` attached. Closing it means refusing every non-scalar ``odbc_params`` value (no ODBC
    keyword takes a container), which is a wider rule than mirroring the decoder and wants its own
    row rather than being folded in here.

    Offenders are reported as **keys only**; the refusal must never echo the value, which may be a
    fallback secret. The non-mapping arm reports the type name for the same reason."""
    if odbc_params is None:
        return
    # Ahead of the empty-table short-circuit on purpose: `odbc_params = ""` is falsy AND not a table,
    # and `_build_odbc_dsn`'s `or {}` would otherwise read it as "no params" with no diagnostic.
    if not isinstance(odbc_params, Mapping):
        raise WiringError(
            "Database odbc_params must be a table of ODBC keyword -> value pairs, not "
            f"{type(odbc_params).__name__} — write it as a table (TOML "
            "[settings.odbc_params], or a Python dict). An env() reference naming the whole table "
            "is refused here too; put a credential/password in the top-level username/password "
            "fields (env-resolved + redacted)."
        )
    if not odbc_params:
        return
    offenders = sorted(k for k, v in odbc_params.items() if _is_nested_envref(v))
    if offenders:
        raise WiringError(
            f"Database odbc_params may not use env() ({', '.join(offenders)}) — nested settings are "
            "not env-resolved, in either spelling (a code-first env() ref, or a connections.toml "
            'inline table like PWD = { env = "acme_pw" }). Put a credential/password in the top-level '
            "username/password fields (env-resolved + redacted); odbc_params carries only static "
            "driver keywords."
        )


def Database(
    *,
    server: str | EnvRef,  # DB host (may be env())
    statement: str,  # parameterized SQL / proc call with :name placeholders
    database: str
    | EnvRef
    | None = None,  # required for dialect='sqlserver'; optional for 'generic'
    dialect: Literal[
        "sqlserver", "generic"
    ] = "sqlserver",  # 'sqlserver' preset (default) | 'generic' ODBC (#66)
    auth: Literal[
        "sql", "integrated", "entra"
    ] = "sql",  # sql | integrated | entra (SQL Server preset only)
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,  # secret — use env()
    port: int | EnvRef = 1433,
    encrypt: bool = True,  # SQL Server preset: False (dev only) is refused unless tls_hop_attested is declared; MEFOR_ALLOW_INSECURE_TLS does not permit it, even at [security].enforcement = warn
    trust_server_certificate: bool = False,  # SQL Server preset only
    connect_timeout: int = DEFAULT_DB_CONNECT_TIMEOUT,
    app_name: str = "messagefoundry",
    odbc_driver: str = "ODBC Driver 18 for SQL Server",  # name the OS-installed driver for 'generic'
    odbc_params: dict[str, str | EnvRef]
    | None = None,  # generic dialect: driver-specific ODBC keywords (PORT, SSLmode, …)
    odbc_user_key: str = "UID",  # generic dialect: ODBC keyword the username is emitted under
    odbc_password_key: str = "PWD",  # generic dialect: ODBC keyword the password is emitted under
    pool_max: int = 5,
    acquire_timeout: float = 30.0,  # cap a pooled-connection borrow (s) — fail transiently, not forever
    statement_timeout: int | None = None,  # cap each statement (s); 0 none, None per dialect
    capture_response: bool = False,  # capture the statement's RETURNING/OUTPUT result-set (ADR 0013)
    capture_out_params: bool = False,  # #67: capture a stored-proc CALL's OUT params + scalar RETURN value
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    capture_max_rows: int = 100,  # cap captured rows (over-cap → outcome='unparseable', empty body)
) -> ConnectionSpec:
    """A SQL database endpoint (**outbound only** today; via the ``[sqlserver]`` extra's ``aioodbc``).

    ``dialect='sqlserver'`` (default) is the **production / supported** SQL Server preset over ODBC Driver
    18. ``dialect='generic'`` (#66) targets an OS-installed ODBC driver that reads ``SERVER`` as its
    target (PostgreSQL / MySQL): name it in ``odbc_driver`` by a name on the generic driver
    allowlist (docs/CONNECTIONS.md, *The generic driver allowlist*; any other is refused, here when
    both it and ``dialect`` are literals, BACKLOG #5041), and pass
    driver-specific keywords (``PORT``, ``SSLmode``, …) via ``odbc_params``; credentials stay in
    ``username``/``password`` (emitted under ``odbc_user_key``/``odbc_password_key`` — default
    ``UID``/``PWD``). **On the generic path configure TLS via the driver's own keyword** (e.g.
    ``odbc_driver="PostgreSQL Unicode", odbc_params={"SSLmode": "verify-full"}``; ``odbc_driver``
    defaults to Microsoft's driver, which refuses ``SSLmode``) — the SQL-Server weakened-TLS refusal
    does not apply there.

    The Handler produces a JSON-object body; the connector binds its keys to the ``:name`` parameters in
    ``statement`` (translated to positional ``?`` — always parameterized, never string-built) and runs it. A
    transient DB error retries; a constraint/data error (or a payload that doesn't match) dead-letters. Put
    secrets (``password``) in ``env()``; ``odbc_params`` values are literals (put per-env/secret values in
    the top-level fields). The write **must be idempotent** (at-least-once).

    ``capture_response=True`` captures the statement's ``RETURNING``/``OUTPUT`` result-set (ADR 0013).
    ``capture_out_params=True`` (#67, ADR 0013 amendment) captures a **stored-procedure call's OUT params +
    scalar RETURN value** — for a proc that reports status through OUT/return rather than a result-set. It
    **implies** capture, requires the ``statement`` to be a stored-proc call (an ODBC ``{ … CALL … }`` escape
    or a leading ``EXEC``/``EXECUTE``), and reads the values back **pre-commit from the same cursor** via a
    trailing readback ``SELECT`` in the proc batch. The proc **must be idempotent and must not COMMIT/ROLLBACK
    internally**, or a crash-re-send may capture a divergent value (ADR 0013 amendment atomicity caveat)."""
    _reject_envref_odbc_params(odbc_params)
    _reject_unlisted_generic_driver(dialect, odbc_driver)
    return ConnectionSpec(
        ConnectorType.DATABASE,
        {
            "server": server,
            "database": database,
            "statement": statement,
            "dialect": dialect,
            "auth": auth,
            "username": username,
            "password": password,
            "port": port,
            "encrypt": encrypt,
            "trust_server_certificate": trust_server_certificate,
            "connect_timeout": connect_timeout,
            "app_name": app_name,
            "odbc_driver": odbc_driver,
            "odbc_params": odbc_params,
            "odbc_user_key": odbc_user_key,
            "odbc_password_key": odbc_password_key,
            "pool_max": pool_max,
            "acquire_timeout": acquire_timeout,
            "statement_timeout": statement_timeout,
            "capture_response": capture_response,
            "capture_out_params": capture_out_params,
            "reingress_to": reingress_to,
            "capture_max_rows": capture_max_rows,
        },
    )


def DatabasePoll(
    *,
    server: str | EnvRef,  # DB host (may be env())
    poll_statement: str,  # SELECT of the next batch (e.g. WHERE status='NEW' ORDER BY id)
    database: str
    | EnvRef
    | None = None,  # required for dialect='sqlserver'; optional for 'generic'
    dialect: Literal[
        "sqlserver", "generic"
    ] = "sqlserver",  # 'sqlserver' preset (default) | 'generic' ODBC (#66)
    mark_statement: str
    | None = None,  # UPDATE/DELETE run per row after the handler succeeds (:name)
    body_column: str | None = None,  # None → whole row as JSON; set → that column's value verbatim
    poll_seconds: float = 5.0,
    poll_max_rows: int
    | None = 500,  # rows ONE poll may take; the rest wait for the next poll (0/None = unlimited)
    auth: Literal[
        "sql", "integrated", "entra"
    ] = "sql",  # sql | integrated | entra (SQL Server preset only)
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,  # secret — use env()
    port: int | EnvRef = 1433,
    encrypt: bool = True,  # SQL Server preset: False (dev only) is refused unless tls_hop_attested is declared; MEFOR_ALLOW_INSECURE_TLS does not permit it, even at [security].enforcement = warn
    trust_server_certificate: bool = False,  # SQL Server preset only
    connect_timeout: int = DEFAULT_DB_CONNECT_TIMEOUT,
    app_name: str = "messagefoundry",
    odbc_driver: str = "ODBC Driver 18 for SQL Server",  # name the OS-installed driver for 'generic'
    odbc_params: dict[str, str | EnvRef]
    | None = None,  # generic dialect: driver-specific ODBC keywords (PORT, SSLmode, …)
    odbc_user_key: str = "UID",  # generic dialect: ODBC keyword the username is emitted under
    odbc_password_key: str = "PWD",  # generic dialect: ODBC keyword the password is emitted under
    pool_max: int = 5,
    acquire_timeout: float = 30.0,  # cap a pooled-connection borrow (s) — fail transiently, not forever
    statement_timeout: int | None = None,  # cap each statement (s); 0 none, None per dialect
    encoding: str = "utf-8",
) -> ConnectionSpec:
    """A SQL database polling **source** (inbound, ADR 0003 §3; SQL Server via the ``[sqlserver]`` extra +
    ODBC Driver 18 — **production / supported**). Every ``poll_seconds`` it runs ``poll_statement`` (a ``SELECT``),
    hands each row to the bound router as a body, then runs ``mark_statement`` (bound from the row's
    columns) so the row isn't re-read — the File source's *process-then-mark-done* shape.
    At-least-once with a poll that does not write and a mark that takes out only the row handed off:
    a crash before the mark re-emits the row, so the downstream pipeline **must tolerate
    duplicates**.

    Lead pattern is a status column: ``poll_statement='SELECT id, payload FROM mf_inbox WHERE status=\\'NEW\\''``
    + ``mark_statement='UPDATE mf_inbox SET status=\\'DONE\\' WHERE id=:id'`` (a ``DELETE`` keyed
    the same way also works as the ``mark_statement``). ``body_column`` unset → the whole row as a
    JSON object (pair with ``content_type=json``); set → that one column's value verbatim (e.g. a
    column holding an HL7 message → ``content_type=hl7v2``). With a ``mark_statement``, a handler
    failure stops that poll at the failed row, so a row that fails every time holds back the rows
    behind it (BACKLOG #4921). A high-water-mark ``UPDATE`` also runs as a ``mark_statement``, but
    even with that stop it is not at-least-once: it can leave a row that was never handed off behind
    its cursor. The *Database source* section of docs/CONNECTIONS.md says what one needs and names
    some of the cases where it loses a row even then (BACKLOG #4958). Put secrets (``password``) in
    ``env()``; TLS is on by default (on the SQL Server preset, weakening it is refused unless the
    ``inbound()`` declares ``tls_hop_attested``; ``MEFOR_ALLOW_INSECURE_TLS`` does not permit it,
    even at ``[security].enforcement = warn``); the polled ``server`` is gated by ``[egress].allowed_db``.

    ``poll_max_rows`` mirrors transports.base.DEFAULT_MAX_ITEMS_PER_POLL and **ships on**: one poll
    fetches at most this many rows and leaves the rest of the result set in the table for the next poll.
    A deferral, not a drop — an unfetched row is not read, not marked and not errored. It bounds the
    fetch itself, so a long-unattended table is no longer materialised whole into memory. Progress needs
    ``mark_statement`` to take a handled row out of ``poll_statement``'s predicate, which is the shape
    this connector already requires. Pass None/0 for the unbounded fetch.

    ``dialect='generic'`` (#66) polls through an OS-installed ODBC driver that reads ``SERVER`` as its
    target (PostgreSQL / MySQL; as for ``Database``) — name it in ``odbc_driver``, pass driver
    keywords via ``odbc_params``, and configure TLS through the driver's own keyword (the SQL-Server weakened-TLS refusal does not apply on that path). Credentials stay in
    ``username``/``password`` (under ``odbc_user_key``/``odbc_password_key``, default ``UID``/``PWD``).

    At least a ``poll_statement`` of a writing shape is refused: a literal one here, when declared
    (as ``generic`` while the dialect is an ``env()`` value), and every
    one, an ``env()`` value included, when the source is built (BACKLOG #2178;
    ``transports.database._read_only_poll_refusal`` says what and why). Not every writing poll is
    refused: at least a ``SELECT`` that calls a function which writes, and a T-SQL second statement
    with no ``;`` whose verb the test does not list, pass."""
    _reject_envref_odbc_params(odbc_params)
    _reject_unlisted_generic_driver(dialect, odbc_driver)
    # Refused at declaration, as DatabaseRef's statement is (BACKLOG #2617), because
    # `messagefoundry check` builds connectors only with a messagefoundry.toml. An empty statement is
    # a missing setting, which construction refuses. Imported here: messagefoundry.transports imports
    # this module at its top level.
    # A dialect that is not a literal (an env() ref) is tested as generic: it refuses every write the
    # sqlserver test does, admitting more only for the INSERT(/TRUNCATE( calls, which the build
    # re-tests with the resolved dialect. It is not a pure superset (BACKLOG #5259): its MySQL comment
    # scan and its bare-CALL refusal can refuse a read that a resolved sqlserver dialect would admit,
    # at least a `--x` comment holding a write keyword. That false refusal fails closed.
    if isinstance(poll_statement, str) and poll_statement:
        from messagefoundry.transports.database import _read_only_poll_refusal

        poll_dialect = dialect.lower() if isinstance(dialect, str) else "generic"
        poll_refusal = _read_only_poll_refusal(poll_statement, dialect=poll_dialect)
        if poll_refusal is not None:
            raise WiringError(poll_refusal)
    return ConnectionSpec(
        ConnectorType.DATABASE,
        {
            "server": server,
            "database": database,
            "poll_statement": poll_statement,
            "dialect": dialect,
            "mark_statement": mark_statement,
            "body_column": body_column,
            "poll_seconds": poll_seconds,
            "poll_max_rows": poll_max_rows,
            "auth": auth,
            "username": username,
            "password": password,
            "port": port,
            "encrypt": encrypt,
            "trust_server_certificate": trust_server_certificate,
            "connect_timeout": connect_timeout,
            "app_name": app_name,
            "odbc_driver": odbc_driver,
            "odbc_params": odbc_params,
            "odbc_user_key": odbc_user_key,
            "odbc_password_key": odbc_password_key,
            "pool_max": pool_max,
            "acquire_timeout": acquire_timeout,
            "statement_timeout": statement_timeout,
            "encoding": encoding,
        },
    )


#: A SOAP body-secret placeholder token: 16–64 chars of a URL/XML-safe alphabet. High entropy is the
#: author's responsibility (e.g. ``secrets.token_hex(12)``); the length floor makes an accidental
#: collision with real HL7-derived body content vanishingly unlikely (ADR 0015 amendment, #236).
_BODY_SECRET_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.@\-]{16,64}$")


def _hoist_body_secrets(body_secrets: Mapping[str, Any] | None) -> dict[str, Any]:
    """Desugar the author-facing ``body_secrets={placeholder_token: env(...)}`` map into **flat**
    top-level settings (ADR 0015 amendment, BACKLOG #236).

    The flat shape is load-bearing, not cosmetic: :func:`resolve_env_settings` resolves only
    **top-level** ``EnvRef`` values (a nested one is copied through verbatim — the tested
    ``_reject_envref_odbc_params`` ruling), so a nested ``{token: env()}`` would reach the connector as
    unresolved ``EnvRef`` *objects* and be spliced onto the wire as their ``repr``. Emitting
    ``body_secret_tokens: list[str]`` + ``body_secret_value_<i>: EnvRef`` keeps every secret a
    top-level ``EnvRef`` that the existing resolver materializes at connector build, that
    :func:`referenced_env_keys` sees (so the ADR 0050 missing-value gate arms), and that
    :func:`_is_secret_setting` redacts.

    **Code-first only.** Each value must be an ``env()`` ref with no ``default=`` (a fallback secret
    would leak through ``display_settings``) and no ``cast=``. A ``connections.toml`` ``[settings.
    body_secrets]`` table arrives here as raw ``{"env": ...}`` dicts (``parse_env_setting`` is
    top-level only and does not descend), so the ``isinstance(..., EnvRef)`` check below rejects it
    with a message pointing back to code-first — there is deliberately no TOML/GUI round-trip."""
    if not body_secrets:
        return {}
    if not isinstance(body_secrets, Mapping):
        raise WiringError(
            "SOAP body_secrets must be a mapping of {placeholder_token: env(secret_key)}"
        )
    tokens = sorted(body_secrets)
    for tok in tokens:
        if not isinstance(tok, str) or not _BODY_SECRET_TOKEN_RE.fullmatch(tok):
            raise WiringError(
                f"SOAP body_secrets placeholder {tok!r} must match {_BODY_SECRET_TOKEN_RE.pattern} "
                "(16–64 chars of [A-Za-z0-9_.@-]) — use a high-entropy token, e.g. secrets.token_hex(12)"
            )
    for shorter in tokens:
        for longer in tokens:
            if shorter != longer and shorter in longer:
                raise WiringError(
                    f"SOAP body_secrets placeholder {shorter!r} is a substring of {longer!r}; tokens "
                    "must be disjoint (a replace of the shorter would corrupt the longer)"
                )
    out: dict[str, Any] = {"body_secret_tokens": tokens}
    for i, tok in enumerate(tokens):
        value = body_secrets[tok]
        if not isinstance(value, EnvRef):
            raise WiringError(
                f"SOAP body_secrets[{tok!r}] must be an env() reference — secrets are never inline "
                "(CLAUDE.md §5), and body_secrets is code-first only (define this outbound as a Soap() "
                "call in Python, not in connections.toml) (ADR 0015 amendment, #236)"
            )
        if value.default is not _UNSET:
            raise WiringError(
                f"SOAP body_secrets[{tok!r}] env() must not carry a default= — a fallback secret would "
                "be emitted by `graph --json` / the API metadata view; require it be set per environment"
            )
        if value.cast is not None:
            raise WiringError(
                f"SOAP body_secrets[{tok!r}] env() must not carry a cast= (a body secret is text)"
            )
        out[f"body_secret_value_{i}"] = value
    return out


def Soap(
    *,
    url: str | EnvRef,  # the SOAP endpoint (may be env())
    soap_action: str | EnvRef | None = None,  # SOAPAction (1.1 header / 1.2 content-type param)
    soap_version: Literal["1.1", "1.2"] = "1.1",  # "1.1" | "1.2"
    headers: dict[str, str]
    | None = None,  # static extra headers (no secrets; a nested env() is refused)
    bearer_token: str | EnvRef | None = None,  # Authorization: Bearer … (use env() for the secret)
    basic_user: str | EnvRef | None = None,  # set with basic_password, or neither (#5526)
    basic_password: str | EnvRef | None = None,
    timeout_seconds: float = 30.0,
    verify_tls: bool = True,  # False (dev only) is refused off-box unless tls_hop_attested is declared, and in every case with a credential or a static header off the allowlist; MEFOR_ALLOW_INSECURE_TLS works only at [security].enforcement = warn
    tls_allow_expired: bool = False,  # honour an EXPIRED server cert (chain signatures+hostname still verified, not validity windows; #129)
    tls_ca_file: str | EnvRef | None = None,  # PEM: trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    encoding: str = "utf-8",
    capture_response: bool = False,  # capture the SOAP response envelope as a reply (ADR 0013)
    capture_response_headers: list[str]
    | None = None,  # #154: allow-list of response header names to capture
    reingress_to: str
    | None = None,  # route the captured reply into this Loopback inbound (implies capture; ADR 0013)
    # --- ADR 0015: mutual TLS + WS-* (Timestamp / UsernameToken / WS-Addressing) ---
    client_cert_file: str
    | EnvRef
    | None = None,  # PEM client cert (mTLS); requires client_key_file
    client_key_file: str | EnvRef | None = None,  # PEM private key (path or env() text)
    client_key_password: str | EnvRef | None = None,  # key passphrase — secret, use env()
    ws_security: bool = False,  # stamp <wsse:Security> (Timestamp + optional UsernameToken) in send()
    ws_username: str | EnvRef | None = None,  # UsernameToken user; pairs with ws_password
    ws_password: str | EnvRef | None = None,  # no basic_password fallback (#5526)
    ws_password_type: Literal["text"] = "text",  # PasswordText; "digest" retired (#1171)
    ws_addressing: bool = False,  # stamp <wsa:Action/To/MessageID> in send(); requires soap_version 1.2
    ws_timestamp_ttl_seconds: int = 300,  # Created→Expires window (must be >= max retry backoff)
    # ADR 0015 amendment (#236): {placeholder_token: env(secret)} substituted into the <Body> at send
    # time, so a config secret reaches a body-credential SOAP operation WITHOUT entering the message.
    body_secrets: Mapping[str, EnvRef] | None = None,
    # --- ADR 0126: outbound forward/egress web proxy (#112/#127/#128) ---
    proxy: str
    | None = None,  # #112: None = inherit [egress].proxy_url / off; "default" = system default web proxy; or an http(s):// address
    proxy_user: str | EnvRef | None = None,  # #127: forward-proxy auth username (use env())
    proxy_password: str
    | EnvRef
    | None = None,  # #127: forward-proxy auth password — secret, use env()
    proxy_auth_type: Literal["basic", "digest", "ntlm", "windows"]
    | None = None,  # #127: "basic" (default) | "digest" (http targets only); ntlm/windows deferred
    proxy_no_proxy: list[str]
    | None = None,  # #128: hosts that skip this proxy; an env/system proxy may still apply
) -> ConnectionSpec:
    """A SOAP web-service endpoint (**outbound only**, ADR 0003 + 0015).

    *Plain mode* (default): the Handler produces the **full SOAP envelope** and this POSTs it to ``url``
    with the SOAP ``Content-Type`` (+ a ``SOAPAction`` header for 1.1). *WS-\\* mode* (``ws_addressing``
    / ``ws_security``, ADR 0015): the Handler produces only the operation **``<Body>`` fragment** and
    the transport wraps it + stamps the non-deterministic ``<wsa:MessageID>`` / ``<wsu:Timestamp>`` /
    optional ``<wsse:UsernameToken>`` headers in ``send()`` (so a pure transform never mints them);
    WS-\\* requires ``soap_version="1.2"``. ``client_cert_file``/``client_key_file`` enable **mutual
    TLS** (incompatible with ``verify_tls=False``).

    A WS-Security auth/expiry fault, a **Sender/Client** fault, or an unrecognized fault dead-letters;
    a **Receiver/Server** fault retries; otherwise the HTTP status decides. Put secrets in ``env()``
    (``bearer_token``/``basic_*``/``client_key_password``/``ws_password``); the host is gated by
    ``[egress].allowed_http`` (shared with REST — **populate it for a PHI mTLS destination**).

    ``body_secrets={placeholder: env(secret)}`` (ADR 0015 amendment, #236) is for a partner whose
    operation carries credentials as **body elements** rather than a WS-Security header: the Handler
    emits the opaque ``placeholder`` token inside the ``<Body>`` (staying pure — it never holds the
    credential), and the transport substitutes the ``env()``-resolved secret in ``send()``, after the
    payload leaves the store and before the wire encode. The secret is therefore never in the
    ``Message``, the outbound/done/dead-letter rows, a replayed body, or ``dryrun`` output — the token
    is. **Check the live WSDL first:** if the service accepts a WS-Security ``UsernameToken`` header,
    use ``ws_security`` (above) and this is unnecessary. The
    operation **must be idempotent**: an at-least-once re-send mints a fresh ``<wsa:MessageID>`` (correct
    WS-\\* retry semantics), so the partner's dedup must treat a re-send as a retry, not a duplicate.

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""
    _reject_envref_headers("Soap", headers)
    _check_tls_ca_file("Soap", tls_ca_file)
    _check_tls_ca_pin("Soap", tls_ca_pin, tls_ca_file)
    _reject_envref_in_lists(
        "Soap",
        capture_response_headers=capture_response_headers,
        proxy_no_proxy=proxy_no_proxy,
    )
    return ConnectionSpec(
        ConnectorType.SOAP,
        {
            "url": url,
            "soap_action": soap_action,
            "soap_version": soap_version,
            "headers": headers or {},
            "bearer_token": bearer_token,
            "basic_user": basic_user,
            "basic_password": basic_password,
            "timeout_seconds": timeout_seconds,
            "verify_tls": verify_tls,
            "tls_allow_expired": tls_allow_expired,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "encoding": encoding,
            "capture_response": capture_response,
            "capture_response_headers": capture_response_headers,
            "reingress_to": reingress_to,
            "client_cert_file": client_cert_file,
            "client_key_file": client_key_file,
            "client_key_password": client_key_password,
            "ws_security": ws_security,
            "ws_username": ws_username,
            "ws_password": ws_password,
            "ws_password_type": ws_password_type,
            "ws_addressing": ws_addressing,
            "ws_timestamp_ttl_seconds": ws_timestamp_ttl_seconds,
            "proxy_url": proxy,
            "proxy_user": proxy_user,
            "proxy_password": proxy_password,
            "proxy_auth_type": proxy_auth_type,
            "proxy_no_proxy": proxy_no_proxy,
            # Desugared to flat top-level body_secret_tokens + body_secret_value_<i> so env() resolves
            # them (nested EnvRefs are NOT resolved). Absent → {} → byte-identical to before.
            **_hoist_body_secrets(body_secrets),
        },
    )


def Sftp(
    *,
    host: str | EnvRef,  # the SFTP/SSH server (may be env())
    port: int | EnvRef = 22,
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,  # secret — use env()
    private_key: str | EnvRef | None = None,  # RSA private key TEXT, not a path — secret, use env()
    key_password: str | EnvRef | None = None,  # refused (#1352): key must be clear
    known_hosts: str | EnvRef | None = None,  # extra known_hosts file (system hosts always loaded)
    remote_dir: str | EnvRef,
    filename: str | EnvRef = "{MSH-10}.hl7",  # outbound: upload name (may template HL7 fields)
    pattern: str = "*.hl7",  # inbound: glob of files to poll
    poll_seconds: float = 5.0,  # inbound: poll interval
    after_read: Literal[
        "move", "delete", "leave"
    ] = "move",  # inbound: "move" (to processed_subdir) | "delete" | "leave" (process in place, #142)
    min_age_seconds: float = 0.0,  # inbound: skip files modified within this window (partial writes)
    max_file_bytes: int | None = 16 * 1024 * 1024,  # inbound: skip files over this (OOM guard)
    poll_max_files: int
    | None = 500,  # inbound: files ONE poll may take; the rest wait for the next poll (0/None = unlimited)
    validate_directory: bool = False,  # both directions (#114): fail-fast at start on an unreachable remote dir, and never create it
    overwrite: bool = False,  # outbound: overwrite vs. uniquify a name collision
    processed_subdir: str = ".processed",
    error_subdir: str = ".error",
    encoding: str = "utf-8",
) -> ConnectionSpec:
    """An **SFTP** (SSH file transfer) endpoint — source **and** destination (ADR 0003 follow-on).

    Inbound polls ``remote_dir`` for ``pattern`` (process-then-move/delete, at-least-once); outbound
    uploads to ``remote_dir``/``filename`` (write to a temp name then rename, so a poller never sees a
    partial). Needs the ``[sftp]`` extra (``pip install 'messagefoundry[sftp]'``; paramiko is lazily
    imported). **Host-key verification is ON by default** (system + ``known_hosts``; an unknown key is
    refused). ``MEFOR_ALLOW_INSECURE_TLS`` at ``[security].enforcement = warn`` accepts an unknown
    key for a key-only login, and never saves it. A ``password`` login to an unknown key is refused
    with no escape (vault BACKLOG #3230, #3533 item 8). Put secrets (``password``/
    ``private_key``) in ``env()``; ``private_key`` must be unencrypted, and ``key_password`` is
    refused (BACKLOG #1352). The host is gated by ``[egress].allowed_remote``
    (both directions). At-least-once: an upload may re-send and a poll may re-emit, so downstreams
    **must be idempotent**.

    ``validate_directory`` (#114, both directions) makes an unreachable/missing ``remote_dir`` **fail
    startup** — the connection is reported ``failed`` — instead of the default deferral to run time; on
    an outbound it additionally stops the upload directory from ever being created (on send, or by the
    on-demand test probe). Off by default: an intermittently-available remote dir must still start.

    ``poll_max_files`` (inbound) mirrors transports.base.DEFAULT_MAX_ITEMS_PER_POLL and **ships on**: one
    poll takes at most this many files and the rest stay on the share for the next poll. A deferral, not
    a drop. Pass None/0 for unlimited."""
    return ConnectionSpec(
        ConnectorType.REMOTEFILE,
        {
            "protocol": "sftp",
            "host": host,
            "port": port,
            "username": username,
            "password": password,
            "private_key": private_key,
            "key_password": key_password,
            "known_hosts": known_hosts,
            "remote_dir": remote_dir,
            "filename": filename,
            "pattern": pattern,
            "poll_seconds": poll_seconds,
            "after_read": after_read,
            "min_age_seconds": min_age_seconds,
            "max_file_bytes": max_file_bytes,
            "poll_max_files": poll_max_files,
            "validate_directory": validate_directory,
            "overwrite": overwrite,
            "processed_subdir": processed_subdir,
            "error_subdir": error_subdir,
            "encoding": encoding,
        },
    )


def _protocol_for_tls(flag: Any) -> str:
    """``"ftps"`` or ``"ftp"`` for an ``Ftp`` ``env()`` ``tls`` value read strictly. A ``None`` is
    FTPS, not the literal's default of off: before vault BACKLOG #3234 every ``env()`` ``tls`` meant
    FTPS, and a ref that resolves to ``None`` must not turn TLS off. Only a false spelling does."""
    return "ftps" if _read_bool_setting(flag, True) else "ftp"


@dataclass(frozen=True)
class _FtpTlsProtocol:
    """The cast of the derived ``protocol`` reference :func:`_ftp_protocol` builds: the author's own
    cast, then the strict boolean read, then the protocol.

    A frozen dataclass rather than a closure, so two loads of one config build EQUAL specs. The
    reload compares the prior spec with the new one to decide whether a connection changed, and a
    fresh closure per load would read every ``Ftp(tls=env(...))`` as changed on every reload."""

    inner: Callable[[Any], Any] | None

    #: What a refusal and EnvRef's repr print: "value is not a valid bool for tls".
    __name__ = "bool for tls"

    def __call__(self, raw: Any) -> str:
        return _protocol_for_tls(raw if self.inner is None else self.inner(raw))


def _ftp_protocol(tls: bool | EnvRef) -> str | EnvRef:
    """The ``protocol`` setting ``Ftp(tls=...)`` stores: ``"ftps"`` or ``"ftp"``, or for an
    ``env()`` reference a derived reference that resolves to one of them (vault BACKLOG #3234).

    The factory turns ``tls`` into ``protocol``, so no ``tls`` key ever reaches
    :func:`resolve_env_settings` and its strict boolean read. A reference passed through as it was
    is truthy, so ``"ftps" if tls`` chose FTPS whatever the environment said, and a value of
    ``false`` could not turn TLS off. The derived reference reads the value with the reference's own
    cast and then strictly, as a ``bool`` setting is read, so ``false`` reads as plain FTP and an
    unknown spelling is refused with the value withheld. A ``None``, from ``default=None`` or from
    the author's cast, reads as FTPS (:func:`_protocol_for_tls` says why). A ``default=`` is read
    here, because :func:`resolve_env_settings` never casts a default.

    A literal is a real ``bool`` here: :func:`Ftp` refuses anything else first."""
    if not isinstance(tls, EnvRef):
        return "ftps" if tls else "ftp"
    default = tls.default
    if default is not _UNSET:
        # Not through the ref's own cast: that never touches a default.
        flag = (
            None if default is None else _strict_bool_default(default, f"Ftp tls env {tls.key!r}")
        )
        default = _protocol_for_tls(flag)
    return EnvRef(key=tls.key, default=default, cast=_FtpTlsProtocol(tls.cast))


def Ftp(
    *,
    host: str | EnvRef,  # the FTP server (may be env())
    port: int | EnvRef = 21,
    tls: bool | EnvRef = False,  # True → FTPS (explicit TLS, PROT P); False → plain ftp
    # FTPS: honour an EXPIRED server cert (#129). The chain's signatures are still verified (not the
    # other chain certificates' or a CRL's validity windows; relax_verify_expiry), and the hostname too
    # unless a hand-built spec sets tls_check_hostname=False, which a credentialed hop may not.
    tls_allow_expired: bool = False,
    tls_ca_file: str | EnvRef | None = None,  # FTPS: PEM, trust ONLY this CA for the server (#1180)
    tls_ca_pin: str | EnvRef | None = None,  # SHA-256 of tls_ca_file; a mismatch refuses (#2371)
    username: str | EnvRef | None = None,
    password: str | EnvRef | None = None,  # secret — use env()
    remote_dir: str | EnvRef,
    filename: str | EnvRef = "{MSH-10}.hl7",  # outbound: upload name (may template HL7 fields)
    pattern: str = "*.hl7",  # inbound: glob of files to poll
    poll_seconds: float = 5.0,  # inbound: poll interval
    after_read: Literal[
        "move", "delete", "leave"
    ] = "move",  # inbound: "move" (to processed_subdir) | "delete" | "leave" (process in place, #142)
    min_age_seconds: float = 0.0,  # inbound: skip files modified within this window (partial writes)
    max_file_bytes: int | None = 16 * 1024 * 1024,  # inbound: skip files over this (OOM guard)
    poll_max_files: int
    | None = 500,  # inbound: files ONE poll may take; the rest wait for the next poll (0/None = unlimited)
    validate_directory: bool = False,  # both directions (#114): fail-fast at start on an unreachable remote dir, and never create it
    overwrite: bool = False,  # outbound: overwrite vs. uniquify a name collision
    processed_subdir: str = ".processed",
    error_subdir: str = ".error",
    encoding: str = "utf-8",
) -> ConnectionSpec:
    """An **FTP** (``tls=False``) or **FTPS** (``tls=True`` — explicit TLS) endpoint, source **and**
    destination (stdlib ``ftplib`` — no extra). Same poll/upload shape as :func:`Sftp`.

    A ``username`` or ``password`` is **refused** over plain ``ftp`` (use ``tls=True`` for FTPS, or
    :func:`Sftp`), and over FTPS with a check off; docs/SECURITY-LOOSENING.md, *No escape sends a
    credential to an unverified peer*, states the rule. Put secrets (``password``) in ``env()``. The host is gated by ``[egress].allowed_remote`` (both
    directions). At-least-once → downstreams **must be idempotent**. ``validate_directory`` and
    ``poll_max_files`` behave exactly as they do on :func:`Sftp`.

    ``tls_ca_file`` (BACKLOG #1180) pins this hop to one private CA. What it does, and what it does
    not, is stated once in ``docs/CONNECTIONS.md``, "Pinning a private CA per connection"."""
    # vault BACKLOG #3234: a literal tls is turned into the protocol below, so the load's
    # bool_literal_problems never sees it. bool() read "false" as FTPS and None as plain FTP, the
    # insecure side, so anything but a bool is refused first, before the CA check reads it too.
    # require_flag's wording, raised outside any handler (tests/test_from_none_is_not_redaction.py).
    if not isinstance(tls, (bool, EnvRef)):
        raise WiringError(
            f"Ftp: setting 'tls' must be true or false, not {type(tls).__name__}{_bool_remedy('tls', tls)}"
        )
    # An env() tls is truthy here. Once resolved, ``refuse_resolved_verify_off`` refuses a CA beside
    # plain ftp, and ``unread_ca_reason`` a pin beside it in the anchor preflight (#3234).
    _check_tls_ca_file(
        "Ftp", tls_ca_file, unread=None if tls else "plain FTP (tls=False) builds no TLS context"
    )
    _check_tls_ca_pin("Ftp", tls_ca_pin, tls_ca_file)
    return ConnectionSpec(
        ConnectorType.REMOTEFILE,
        {
            "protocol": _ftp_protocol(tls),
            "host": host,
            "port": port,
            "tls_allow_expired": tls_allow_expired,
            "tls_ca_file": tls_ca_file,
            "tls_ca_pin": tls_ca_pin,
            "username": username,
            "password": password,
            "remote_dir": remote_dir,
            "filename": filename,
            "pattern": pattern,
            "poll_seconds": poll_seconds,
            "after_read": after_read,
            "min_age_seconds": min_age_seconds,
            "max_file_bytes": max_file_bytes,
            "poll_max_files": poll_max_files,
            "validate_directory": validate_directory,
            "overwrite": overwrite,
            "processed_subdir": processed_subdir,
            "error_subdir": error_subdir,
            "encoding": encoding,
        },
    )


@dataclass(frozen=True)
class Send:
    """A Handler's instruction to deliver ``message`` to a named outbound connection."""

    to: str
    message: Message | RawMessage | str

    def __post_init__(self) -> None:
        # Copy-on-Send (ADR 0104). When the engine has activated the run-scoped flag for this transform
        # run, snapshot the payload at THIS construction instant so a later mutation of the same object
        # (a divergent fan-out: set(); Send(); set(); Send()) does not leak into an already-constructed
        # Send. The flag is read from a run-scoped ContextVar — never a constructor argument — so this is
        # a single choke point the fused path (which calls transform_one WITHOUT run_context=) cannot
        # bypass. Flag OFF (a run started with snapshot_on_send=False — the engine, dry-run and their
        # entry points default it ON, BACKLOG #5794 — and any Send built outside a transform run, such
        # as a test's, where the ContextVar default False applies) => a no-op => Send stores the
        # caller's exact reference => byte-identical to pre-ADR-0104. Frozen dataclass, so rebind via object.__setattr__.
        if snapshot_on_send_active():
            snap = snapshot_payload(self.message)
            if snap is not self.message:  # a str is returned as-is -> nothing to rebind
                object.__setattr__(self, "message", snap)


#: JSON-serializable scalar/container types a :class:`SetState` value may carry. Validated at
#: construction (fail loud in the author's code, not deep in a store INSERT), and what
#: :func:`messagefoundry.config.state.state_get` returns on a hit.
StateValue = str | int | float | bool | None | list[Any] | dict[str, Any]

#: The longest :class:`SetState` ``namespace`` or ``key``, in UTF-16 code units: SQL Server's
#: ``state`` columns are ``NVARCHAR(256)``, and a longer bind would fail the handoff there.
STATE_KEY_MAX_UNITS: Final = 256
#: The longest ``namespace`` plus ``key``, in UTF-16 code units. ``pk_state`` is SQL Server's
#: clustered primary key, whose key is capped at 900 bytes, two per code unit. Two full-width
#: ``NVARCHAR(256)`` columns would be 1024 bytes, so this pair cap, not the column width, binds.
STATE_KEY_MAX_PAIR_UNITS: Final = 450
#: The deepest a :class:`SetState` value may nest, counted in containers (``dict``, ``list``,
#: ``tuple``): a bare scalar is depth 0, ``[1]`` is depth 1. A fixed number, so whether a value is
#: accepted no longer depends on the interpreter or the stack, as ``json.dumps``' own
#: ``RecursionError`` did. The store's readers refuse JSON nested past their parser's depth, and the
#: sandbox codec refuses a value past its own cap, which must stay at or above this one.
STATE_VALUE_MAX_DEPTH: Final = 256
_STATE_CONTAINERS: Final = (dict, list, tuple)


def _is_state_container(node: object) -> bool:
    # type(), never isinstance(): isinstance reads a spoofable __class__, which is user code, and
    # json and the sandbox codec decide on the real type too.
    return issubclass(type(node), _STATE_CONTAINERS)


def _state_value_too_deep(value: object) -> bool:
    """Whether ``value`` nests more than :data:`STATE_VALUE_MAX_DEPTH` containers deep.

    Iterative, with an explicit stack, so the check itself cannot raise ``RecursionError``. It reads
    each container the way ``json.dumps`` encodes it (:func:`_state_children`), so the depth it
    measures is the depth stored, a container subclass's ``__iter__`` or ``items()`` included. That
    is user code, which ``json.dumps`` and the sandbox codec run too; :func:`validate_state_value`
    converts a ``TypeError`` or ``ValueError`` it raises, as it converts json's. A container already
    on the current path is skipped, so a cycle ends the walk and is left for ``json.dumps`` to
    refuse as a circular reference. A container shared at several places is walked at each one, as
    ``json.dumps`` encodes it at each one.

    Cost: one step per element of every container on every path, the same order of work as the
    ``json.dumps`` that follows, a value that shares one subtree at many places included. It stops
    at the first path past the cap and builds no output: a stack at most
    :data:`STATE_VALUE_MAX_DEPTH` deep and a set of the ids on that path."""
    if not _is_state_container(value):
        return False
    on_path = {id(value)}
    frames: list[tuple[object, Iterator[object]]] = [(value, _state_children(value))]
    while frames:
        node, children = frames[-1]
        for child in children:
            if _is_state_container(child) and id(child) not in on_path:
                # The child sits one level below the deepest frame.
                if len(frames) >= STATE_VALUE_MAX_DEPTH:
                    return True
                on_path.add(id(child))
                frames.append((child, _state_children(child)))
                break
        else:
            frames.pop()
            on_path.discard(id(node))
    return False


def _state_children(node: object) -> Iterator[object]:
    """The children ``json.dumps`` encodes for one container, measured on Python 3.14: a ``list`` or
    ``tuple``, subclasses included, through ``iter()``; a ``dict`` with no stored entries as ``{}``,
    without calling ``items()``; any other ``dict`` through its storage when exact, else through its
    ``items()``, whose entries json takes when each is a ``tuple``, subclasses included, of length 2
    by the tuple's own storage."""
    if issubclass(type(node), dict):
        mapping = cast("dict[object, object]", node)
        if not dict.__len__(mapping):
            return iter(())
        if type(node) is dict:
            return iter(dict.values(mapping))
        return (
            tuple.__getitem__(pair, 1)
            for pair in mapping.items()
            if issubclass(type(pair), tuple) and tuple.__len__(pair) == 2
        )
    return iter(cast("Iterable[object]", node))


def validate_state_value(value: object) -> None:
    """Raise :class:`WiringError` unless ``value`` is a storable :class:`SetState` value: nested at
    most :data:`STATE_VALUE_MAX_DEPTH` containers deep, and accepted by ``json.dumps``.

    :class:`SetState` runs it at construction, and :func:`recheck_state_value` runs it again at the
    transform seam.

    Every message names the rule and, for a ``json.dumps`` refusal, json's reason, never the value:
    it may be PHI. The cost is :func:`_state_value_too_deep`'s walk plus one ``json.dumps``."""
    try:
        too_deep = _state_value_too_deep(value)
        if not too_deep:
            json.dumps(value)
    except (TypeError, ValueError, RecursionError) as exc:
        # From json, or from a container subclass's own __iter__ or items() run by the walk.
        # RecursionError: kept as a backstop. The depth cap should keep json well clear of the
        # interpreter's limit, but a refusal here must still be the documented WiringError.
        reason = str(exc)
    else:
        if not too_deep:
            return
        raise WiringError(
            f"SetState value is nested more than {STATE_VALUE_MAX_DEPTH} containers deep "
            "(dict/list/tuple); flatten the state, for example by splitting it across several keys"
        )
    # Raised outside the handler, so no __context__ is chained: on 3.14 json adds __notes__ such
    # as "when serializing dict item '<key>'", and a traceback would print the value's own keys.
    # ASCII only: this text reaches an operator's log, and a cp1252 console cannot encode a dash.
    raise WiringError(
        f"SetState value must be JSON-serializable (str/int/float/bool/None/list/dict): {reason}"
    )


def recheck_state_value(value: object) -> None:
    """:func:`validate_state_value` again, at the transform seam, for a value that may have changed.

    A Handler can still change a ``list`` or ``dict`` value after building the :class:`SetState`
    that holds it, so ``transform_one`` (in process) and the sandbox worker (before the codec
    describes the result) run this on each returned ``SetState``. A value that is not a container
    is not checked again: a ``SetState`` is frozen, so it still holds the scalar it was built with."""
    if _is_state_container(value):
        validate_state_value(value)


@dataclass(frozen=True)
class SetState:
    """A Handler's instruction to **declare** a state write (cross-message correlation, ADR 0005).

    A Handler does not mutate state imperatively; it returns ``SetState(namespace, key, value)``
    alongside its :class:`Send`\\ s, and the engine applies the upsert **inside the routed→outbound
    handoff transaction** — so a crash before commit leaves no state and a re-run applies it exactly
    once (preserving the staged pipeline's pure-re-run invariant). ``value`` must be JSON-serializable
    (validated here); read it back synchronously with
    :func:`messagefoundry.config.state.state_get`."""

    namespace: str
    key: str
    value: StateValue

    def __post_init__(self) -> None:
        # Validate at construction so a non-serializable value fails in the author's handler (with a
        # clear message) rather than deep inside the store's INSERT during a handoff. namespace/key
        # are the composite PK and must be non-empty strings.
        # Every message names the field and the rule, plus the length in UTF-16 code units for a
        # length refusal and json's reason for a value refusal, never the text: namespace, key and
        # value may be PHI.
        # Each key rule below is refused on EVERY backend, though only one backend needs it, so a
        # feed behaves the same wherever it runs (BACKLOG #1588, #4917).
        units = 0
        for name, text in (("namespace", self.namespace), ("key", self.key)):
            if not isinstance(text, str) or not text:
                raise StateKeyError(f"SetState {name} must be a non-empty string")
            # SQL Server pads trailing U+0020 (the `state` DDL comment in store/sqlserver.py), so
            # 'k' and 'k ' would be one stored row there and two cache entries.
            if text.endswith(" "):
                raise StateKeyError(f"SetState {name} must not end with a space")
            # Postgres TEXT cannot hold U+0000, so the handoff INSERT would fail there.
            if "\x00" in text:
                raise StateKeyError(f"SetState {name} must not contain U+0000 (NUL)")
            # NVARCHAR counts UTF-16 code units. ASCII is one unit per char, so the usual MRN-style
            # key skips the encode. A strict encode refuses any surrogate code point (U+D800..U+DFFF),
            # a lone one or half of a pair held as two code points: no backend stores either, and
            # the backend's bind would raise it inside the handoff, a
            # store error the runner retries rather than a content fault it dead-letters. A key
            # already over the limit in code points is refused unencoded: each is at least a unit,
            # so a huge content-derived key costs no copy.
            at_least = ""
            if text.isascii():
                field_units = len(text)
            elif len(text) > STATE_KEY_MAX_UNITS:
                field_units, at_least = len(text), "at least "
            else:
                surrogate = False
                try:
                    field_units = len(text.encode("utf-16-le")) // 2
                except UnicodeEncodeError:
                    # Raised outside the handler: the encode error's `.object` is the whole key, so
                    # it must not ride the chain as __context__ (nor would `from None` stop that).
                    surrogate = True
                if surrogate:
                    raise StateKeyError(
                        f"SetState {name} must not contain a surrogate code point (U+D800..U+DFFF);"
                        " write a character beyond U+FFFF as one code point"
                    )
            if field_units > STATE_KEY_MAX_UNITS:
                raise StateKeyError(
                    f"SetState {name} is {at_least}{field_units} UTF-16 code units; the limit is "
                    f"{STATE_KEY_MAX_UNITS}"
                )
            units += field_units
        if units > STATE_KEY_MAX_PAIR_UNITS:
            raise StateKeyError(
                f"SetState namespace and key together are {units} UTF-16 code units; the limit is "
                f"{STATE_KEY_MAX_PAIR_UNITS}"
            )
        validate_state_value(self.value)


#: Per-message metadata cap (BACKLOG #150, ADR 0081): a handler's `SetMeta` contribution is bounded so
#: the encrypted `messages.metadata` column stays small. Over-cap raises at transform time → dead-letter.
META_MAX_KEYS = 32
META_MAX_BYTES = 4096


@dataclass(frozen=True)
class SetMeta:
    """A Handler's instruction to attach a small key/value to *this* message (channelMap / userdata
    parity, BACKLOG #150, ADR 0081).

    Like :class:`SetState`, a Handler does not mutate imperatively — it returns ``SetMeta(key, value)``
    alongside its :class:`Send`\\ s, and the engine merges it under the message's ``metadata.user``
    sub-key **inside the routed→outbound handoff transaction**, so a crash before commit leaves nothing
    and a re-run applies it exactly once (the staged-pipeline pure-re-run invariant). The bag is surfaced
    **read-only** (PHI-redacted) on the message API; there is no pipeline read-back. ``value`` is a
    ``str`` (Corepoint-faithful); last-writer-wins on a repeated key within a message."""

    key: str
    value: str

    def __post_init__(self) -> None:
        # Validate in the author's handler (clear message), not deep in a store UPDATE. Both are the
        # public metadata surface, so both must be plain strings.
        if not isinstance(self.key, str) or not self.key:
            raise WiringError("SetMeta key must be a non-empty string")
        if not isinstance(self.value, str):
            raise WiringError(
                f"SetMeta({self.key!r}, ...): value must be a str (got {type(self.value).__name__})"
            )


#: What a Router/Handler receives: a mutable HL7 :class:`Message`, or a :class:`RawMessage` for a
#: non-HL7 inbound (ADR 0004). The author knows which — a Router/Handler is bound to one inbound.
Payload = Message | RawMessage
RouterFn = Callable[[Payload], "list[str] | str | None"]
#: What a Handler returns: deliveries and/or writes (ADR 0005 state, ADR 0081 metadata) — a single
#: :class:`Send`/:class:`SetState`/:class:`SetMeta`, **any non-``str`` iterable** of them (list, tuple,
#: set, generator — BACKLOG #341), or ``None`` (filtered). ``Send``-only returns are unchanged —
#: backward compatible. ``Iterable`` is covariant, so a plain ``list[Send]`` is assignable here where
#: the invariant ``list[Send | SetState | SetMeta]`` used to be required.
HandlerResult = Send | SetState | SetMeta | Iterable[Send | SetState | SetMeta] | None
HandlerFn = Callable[[Payload], HandlerResult]


def handler_result_items(result: object) -> list[object] | None:
    """The elements of a Handler's returned **container**, or ``None`` — "this is a single value".

    The ONE materialization rule for a Handler return (BACKLOG #341). It lives here, beside
    :class:`Send`/:class:`SetState`/:class:`SetMeta`, because **both** consumers already import this
    module and neither gains a dependency: the in-process partitioner
    (:func:`messagefoundry.pipeline.dryrun._partition`) and the sandbox child
    (:mod:`messagefoundry.pipeline._sandbox_codec` / ``_sandbox_worker``). Sharing the rule is what
    keeps ``[sandbox].mode`` from ever changing WHICH ``Send``\\ s a Handler delivers (ADR 0087).

    A ``list``/``tuple``/``set``/generator of :class:`Send`\\ s all deliver the same ``Send``\\ s. The
    Router half (``dryrun._handler_names``) has always accepted any iterable; narrowing the Handler half
    to ``list`` made a returned tuple an **accept-and-drop** — the one thing CLAUDE.md §12 forbids
    outright. An EMPTY container yields ``[]``, so the documented ``return []`` / ``return ()`` filter
    idiom keeps filtering rather than delivering or raising.

    **Order is the container's, and a ``set`` has none.** The returned order is preserved verbatim and
    becomes the order the outbound rows are inserted in (``store.transform_handoff``) — i.e. the FIFO
    order of two ``Send``\\ s to the SAME outbound. A ``set``'s iteration order is unspecified:
    :class:`Send` is a frozen dataclass hashed on its fields and ``str`` hashing is seeded per process,
    so it differs between processes — which means between ``[sandbox].mode=off`` and ``mode=subprocess``
    (the child is a separate process) AND between a first pass and a **crash re-run**. Purity (CLAUDE.md
    §2) survives in the sense that carries the reliability invariant — a re-run re-derives the identical
    *multiset* of outbound rows, and each delivery is independent and idempotent — but their relative
    order is not reproducible. Ordered containers carry no such caveat, and the user-facing docs steer
    authors to them; a ``set`` is accepted so that the widen has no arbitrary hole, not recommended.

    Two deliberate carve-outs:

    * ``str``/``bytes``/``bytearray`` are iterable but are **not** containers of ``Send``\\ s —
      iterating one would partition its characters/bytes. They are single values.
    * The gate is ``isinstance(result, Iterable)`` — an explicit ``__iter__`` — **not** a duck-typed
      ``try: list(result)``. A :class:`~messagefoundry.parsing.message.Message` defines
      ``__getitem__(path: str)`` and no ``__iter__``, so ``list()`` would drive the legacy sequence
      protocol with an *int* index and raise ``TypeError`` from inside the Handler's own frame — a
      diagnosis that names neither the Handler nor what it should have returned. That slip is a
      :func:`handler_item_fault` for the partitioner to report by name instead (BACKLOG #1687).
    """
    # Tuple, not a `str | bytes | bytearray` union, for the reason recorded on HANDLER_ITEM_TYPES
    # below: a PEP-604 union is rebuilt on every call, and this runs once per handler per message.
    if isinstance(result, (str, bytes, bytearray)):
        return None
    if isinstance(result, Iterable):
        return list(result)
    return None


#: The three things a Handler may return as a SINGLE item — the admissible set
#: :func:`handler_item_fault` tests against, named so a consumer that BUCKETS these items can be held
#: to the same set rather than restating it (``tests/test_dryrun.py`` pins that agreement). A tuple,
#: not a ``Send | SetState | SetMeta`` union: a PEP-604 union is not constant-folded, so the union form
#: allocates a fresh ``types.UnionType`` on every call — measured 221 ns against 24 ns for the tuple,
#: on a path that runs once per item per handler per message.
HANDLER_ITEM_TYPES: Final[tuple[type, ...]] = (Send, SetState, SetMeta)


def handler_item_fault(item: object) -> str | None:
    """``None`` when ``item`` is one of the three things a Handler may return; otherwise the one-line
    reason it is not, for the caller to raise inside its own exception type (BACKLOG #1687).

    The companion to :func:`handler_result_items`, and here for the same reason: its two consumers —
    the in-process partitioner (:func:`messagefoundry.pipeline.dryrun._partition`) and the sandbox
    child's encoder (:func:`messagefoundry.pipeline._sandbox_codec._enc_item`) — already import this
    module, and ``[sandbox].mode`` must never decide whether a return value is accepted (ADR 0087).
    Materialization says *what the items are*; this says *whether each one is admissible*.

    **Both sites used to drop an inadmissible item.** The partitioner ran three ``isinstance``
    filters and an item matching none of them fell out of all three lists; the encoder described it
    as an ignored slot the parent rebuilt as inert. So a Handler that returned its
    :class:`~messagefoundry.parsing.message.Message` instead of ``Send(out, msg)``, or a ``dict``, or
    ``msg.encode()``, or a ``(name, message)`` tuple, delivered nothing and errored nothing — the
    message finalized ``FILTERED``, which is what a Handler that *deliberately* declines looks like.
    That is the accept-and-drop CLAUDE.md §12 forbids: the author's mistake would be indistinguishable
    from their intent, on a first deployment, with no ERROR, no dead-letter and no replay.

    An EMPTY container is untouched — it yields no items at all, so ``return []`` / ``return ()``
    keeps filtering (this function never sees one). A non-empty ``dict`` DOES fault: it is iterable,
    so materialization yields its **keys**, and a key is not a ``Send``."""
    if isinstance(item, HANDLER_ITEM_TYPES):
        return None
    # Deliberately ASCII: this text reaches an operator's log and a stock Windows cp1252 console
    # raises UnicodeEncodeError on the em dash the prose around it uses freely (CLAUDE.md section 11).
    return (
        f"returned an unsupported {type(item).__name__}; a Handler returns a Send, a SetState, a "
        "SetMeta, any non-str iterable of those, or None"
    )


def send_text(message: object) -> str:
    """The exact ``str`` a :class:`Send` delivers: its ``message`` if that is text, otherwise what the
    message's ``encode()`` returns, refused with ``TypeError`` unless that is text (vault BACKLOG #5890).

    The one rule for both ``[sandbox]`` modes: the in-process transform
    (:func:`messagefoundry.pipeline.dryrun.transform_one`) and the sandbox child
    (``_sandbox_worker._encode_sends``) both apply it to every ``Send`` a Handler returns, in the
    Handler's order, whatever the target, so the mode never decides whether a Handler whose
    ``encode()`` raises or returns ``bytes`` fails. The text is copied through ``str.__str__``, so a
    ``str`` subclass's own methods never run after this, here or downstream."""
    if type(message) is str:
        return message
    text = message if isinstance(message, str) else cast("Any", message).encode()
    if not isinstance(text, str):
        hint = " (an XmlMessage's .text() gives its text)" if isinstance(text, bytes) else ""
        raise TypeError(f"Send message encoded to {type(text).__name__}, expected a str{hint}")
    return str.__str__(text)


def exact_send(item: Send) -> Send:
    """``item`` carrying :func:`send_text` of its message, and its destination as an exact ``str``
    where it is text; ``item`` itself where both already are exact ``str``."""
    if type(item.message) is str and type(item.to) is str:
        return item
    to = str.__str__(item.to) if isinstance(item.to, str) else item.to
    return Send(to, send_text(item.message))


def exact_set_meta(item: SetMeta) -> SetMeta:
    """``item`` with its key and value copied to exact ``str``, so a ``str`` subclass's own methods
    never run on them later at ``mode=off``, as they never run in the sandbox codec (vault BACKLOG
    #5890)."""
    if type(item.key) is str and type(item.value) is str:
        return item
    return SetMeta(str.__str__(item.key), str.__str__(item.value))


#: An optional **router-stage** applicability predicate a Handler may declare (``@handler(name,
#: accepts=...)``; ADR 0084). It is evaluated while the Router's selection is still being computed —
#: *before* any routed row is materialized — so a handler that declines costs **0** transactions
#: instead of the 2 an in-handler filter pays (ADR 0051's ``2H`` term becomes ``2·H_accepted``).
#:
#: It MUST be a **pure peek** over the message (message in → bool out): at-least-once replay re-runs
#: the router handoff, so which handlers were declined has to re-derive identically. It runs in the
#: router phase, where ``db_lookup``/``fhir_lookup`` already **raise** (ADR 0010/0043). The two OTHER
#: run-scoped inputs, ``state_get``/``response_get`` (ADR 0005/0013), are registered TRANSFORM-only and
#: **fail OPEN** in the router phase (they return their ``default``, not raise) — so a predicate that
#: read them would silently see an EMPTY view and could INVERT a suppression/dedup filter migrated from
#: a Handler. That would deliver PHI a rule excluded, with no ERROR/dead-letter/disposition anomaly, so
#: :meth:`Registry.validate` REJECTS an ``accepts=`` predicate that names ``state_get``/``response_get``
#: (fail-closed at load/``check`` time — a Handler that needs run-scoped state keeps its filter). It
#: must also **not mutate** the payload: the predicates of one message share the Router's payload object.
HandlerAccepts = Callable[[Payload], bool]

#: Run-scoped accessors that FAIL OPEN (return ``default``, never raise) when their view is inactive —
#: the router phase, where an ``accepts=`` predicate runs, activates neither. A predicate that named one
#: would silently read an empty view and could invert a filter, so it is refused at load time. (Unlike
#: ``db_lookup``/``fhir_lookup``, which RAISE in the router phase and so need no static check.)
_ACCEPTS_FORBIDDEN_ACCESSORS = frozenset({"state_get", "response_get"})


def _accepts_callees(obj: object) -> list[object]:
    """What calling ``obj`` runs, one step in: a ``functools.partial``'s function, a bound method's
    function, a ``__wrapped__`` it carries, and a callable instance's ``__call__``. Empty for a plain
    function with no ``__wrapped__``.

    A callable instance's ``__call__`` and ``__wrapped__`` are looked up with
    ``inspect.getattr_static``, so no author ``__getattr__`` or ``__getattribute__`` runs for
    them. Not every read here is free of author code: at least the ``func`` read off a
    ``functools.partial`` runs a subclass's override, and a function's ``__wrapped__`` is read with
    ``.get`` on its ``__dict__``, which an author can replace with a ``dict`` subclass whose
    ``get`` runs. A class-based wrapper that calls ``functools.update_wrapper``
    yields both its own ``__call__`` and the function it wraps, since either may run."""
    kind = type(obj)
    if issubclass(kind, functools.partial):
        return [cast("functools.partial[object]", obj).func]
    if issubclass(kind, MethodType):
        return [cast("MethodType", obj).__func__]
    if issubclass(kind, FunctionType):
        wrapped = cast("FunctionType", obj).__dict__.get("__wrapped__")
        return [] if wrapped is None else [wrapped]
    if issubclass(kind, type) or not callable(obj):
        return []
    out: list[object] = []
    call = inspect.getattr_static(kind, "__call__", None)
    if issubclass(type(call), FunctionType):
        out.append(call)
    with suppress(AttributeError):
        out.append(inspect.getattr_static(obj, "__wrapped__"))
    return out


#: Objects the run-scoped walk always follows, then judges their targets (BACKLOG #5514).
_ACCEPTS_ALWAYS_FOLLOWED: Final = (functools.partial, MethodType, staticmethod, classmethod)

#: Containers the run-scoped walk reads the items of, by EXACT type: a subclass could run author
#: code from its ``__iter__`` (BACKLOG #5514, engine PR 2997's left list).
_ACCEPTS_CONTAINER_TYPES: Final = (tuple, list, dict, set, frozenset)


def _is_accepts_container(kind: type) -> bool:
    """Whether ``kind`` is exactly one of :data:`_ACCEPTS_CONTAINER_TYPES`. By identity: ``kind in``
    the tuple would test equality and run an author metaclass's ``__eq__`` during the walk."""
    return any(kind is container for container in _ACCEPTS_CONTAINER_TYPES)


#: The instructions that load a local, the first parameter included.
_LOCAL_LOADS: Final = frozenset({"LOAD_FAST", "LOAD_FAST_BORROW", "LOAD_FAST_CHECK"})

#: Combined instructions (Python 3.13 and later) whose SECOND name is the local they leave on top
#: of the stack, where a ``LOAD_ATTR`` straight after reads off it (``return x, self.getter``).
_PAIRED_LOCAL_LOADS: Final = frozenset(
    {"LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW", "STORE_FAST_LOAD_FAST"}
)


#: The instructions that load a closure cell, a class body nested in a method included.
_CELL_LOADS: Final = frozenset({"LOAD_DEREF", "LOAD_FROM_DICT_OR_DEREF"})


def _loads_name(ins: dis.Instruction, name: str, *, cell: bool) -> bool:
    """Whether ``ins`` leaves the variable ``name`` on top of the stack: a local load, the second
    half of a combined load, or, when ``name`` is a closure cell here, a cell load."""
    if ins.opname in _LOCAL_LOADS:
        return bool(ins.argval == name)
    if ins.opname in _PAIRED_LOCAL_LOADS:
        pair = ins.argval
        return isinstance(pair, tuple) and len(pair) == 2 and pair[1] == name
    return cell and ins.opname in _CELL_LOADS and ins.argval == name


def _attributes_loaded_off(code: CodeType, name: str, *, cell: bool) -> set[str]:
    """The attribute names ``code`` loads straight off the variable ``name``. ``EXTENDED_ARG``
    prefixes are skipped, so a ``LOAD_ATTR`` with a wide argument still pairs with its load. When
    ``name`` is a closure cell, code nested in ``code`` that holds it as a free variable reads the
    same cell, so its loads count too."""
    instructions = [ins for ins in dis.get_instructions(code) if ins.opname != "EXTENDED_ARG"]
    found = {
        ins.argval
        for previous, ins in itertools.pairwise(instructions)
        if ins.opname == "LOAD_ATTR"
        and isinstance(ins.argval, str)
        and _loads_name(previous, name, cell=cell)
    }
    if cell:
        for const in code.co_consts:
            if isinstance(const, CodeType) and name in const.co_freevars:
                found |= _attributes_loaded_off(const, name, cell=True)
    return found


def _first_argument_attributes(code: CodeType) -> set[str]:
    """The attribute names ``code`` loads straight off its first parameter (``self.getter``), read
    from the bytecode, where a load of it comes right before the ``LOAD_ATTR``: a plain local load,
    the second half of Python 3.14's combined two-local load, or a ``LOAD_DEREF`` when a nested
    function also uses ``self``, with any ``EXTENDED_ARG`` before the ``LOAD_ATTR`` skipped. A
    nested function or lambda that reads ``self`` through its closure cell counts too. Empty for
    code with no parameter. It misses at least a ``self`` that is rebound before the read, which
    it still reads as the first parameter, and a ``self`` passed to nested code any other way, such
    as a default (``lambda s=self: s.getter``)."""
    if not code.co_argcount:
        return set()
    first = code.co_varnames[0]
    return _attributes_loaded_off(code, first, cell=first in code.co_cellvars)


def _accepts_walk(start: object, expand: Callable[[object], Iterable[object]]) -> Iterator[object]:
    """Every object reachable from ``start`` through ``expand``, each once, depth first."""
    stack: list[object] = [start]
    seen: set[int] = set()
    while stack:
        obj = stack.pop()
        if id(obj) in seen:
            continue
        seen.add(id(obj))
        yield obj
        stack += expand(obj)


def _accepts_is_async(pred: object) -> bool:
    """Whether ``pred``, or a function it runs through :func:`_accepts_callees`, is a coroutine,
    async-generator or generator function: calling it returns an object that is always truthy.

    A ``__wrapped__`` counts as code that may run, so a sync wrapper around an async function is
    refused too, though it might run that function to completion. That errs closed, and the author
    can drop the ``functools.wraps``."""
    return any(
        issubclass(type(obj), FunctionType)
        and (
            inspect.iscoroutinefunction(obj)
            or inspect.isasyncgenfunction(obj)
            or inspect.isgeneratorfunction(obj)
        )
        for obj in _accepts_walk(pred, _accepts_callees)
    )


#: No object fills a bound partial's first parameter (``partial_self_reads``).
_NO_OWNER: Final = object()


def _accepts_run_scoped_reads(pred: object) -> set[str]:
    """The fail-open run-scoped accessors ``pred`` can reach, by name (BACKLOG #5514).

    The walk starts at ``pred`` and follows at least these edges: a ``functools.partial``'s function,
    arguments and keywords; a bound method's function; a ``__wrapped__``; a callable instance's
    ``__call__``; and, for a function, what ``reachability.captured_values`` says it reads: its
    globals, the attributes it reads off a config module, its closure cells and its defaults. Of
    those it follows an accessor itself, a function, partial, bound method or callable instance,
    when the function or the instance's class is defined in a loaded config module or in the
    predicate's own module, and every partial and bound method, whose targets are judged the same
    way. An accessor counts when a reached object IS ``state_get`` or ``response_get``, so an alias
    is caught, or when a reached function's code, or code nested in it (a lambda or an inner
    ``def``), names one, as the earlier one-level check did. A function or instance defined
    elsewhere that carries a ``__wrapped__`` chain, such as a ``functools.lru_cache`` or a library
    decorator around a config helper, is judged by the function at the end of the chain
    (``reachability._function_of``). The walk's attribute lookups by name use
    ``inspect.getattr_static``, but it is not free of author code: at least the ``func``, ``args``
    and ``keywords`` it reads off a ``functools.partial`` and the ``__func__`` it reads off a
    ``staticmethod`` or ``classmethod`` are plain attribute reads, which a subclass can override,
    a function's ``__wrapped__`` is read off a ``__dict__`` an author can replace (see
    :func:`_accepts_callees`), and ``captured_values`` tests a global with ``isinstance``, which can run an object's
    ``__class__``; :func:`_check_accepts_predicate` refuses a predicate whose walk raises.

    Engine PR 2997's left list adds these edges (vault BACKLOG #5514): an attribute a function
    reads as ``Name.attr`` off a class or an instance, not only off a module; the items of a
    ``tuple``, ``list``, ``dict`` (keys and values), ``set`` or ``frozenset`` the walk reaches,
    by exact type; a ``staticmethod`` or ``classmethod``'s function, so ``staticmethod(state_get)``
    is caught; any wrapper whose ``__wrapped__`` chain ends at the accessor itself; and
    the attributes a config bound method, or a callable instance's ``__call__``, reads straight off
    its first parameter (``self.getter``) in the bytecode forms :func:`_first_argument_attributes`
    reads, looked up on the bound ``__self__`` or the instance, a method found there bound to it in
    turn, read with ``inspect.getattr_static``.

    Engine PR 3347's left list adds these (BACKLOG #5514): a method read as ``Name.attr`` off a
    module-level instance (``FILTER.check(msg)``) is bound to that instance, and a classmethod
    over a plain function found by any static lookup to its class, so their reads off ``self``
    and ``cls`` are followed, and a function found anywhere else by such a lookup, except a
    slot's value, is bound to its holder too, which errs closed (see ``attribute`` below); a ``functools.partial`` with positional arguments has its
    function's reads off its first parameter looked up on the first argument (``partial(Cls.m,
    obj)``), a partial or ``functools.partialmethod`` held on a class has them looked up on the
    instance; a slot's value is read through its member descriptor; and
    :func:`_first_argument_attributes` reads the combined,
    ``LOAD_DEREF`` and ``EXTENDED_ARG`` forms of a ``self`` load, and a nested function's reads of
    ``self`` through its closure. It does not see at least: a call through ``getattr`` or another
    computed name, a function in any other module, an attribute read off a local or off an
    attribute (``self.a.b``), a subclass of a container, an object's methods the walk does not
    reach by name, a value the predicate builds while it runs, a ``self`` load that
    :func:`_first_argument_attributes` misses, a plain function called off a class with an explicit
    first argument (``Cls.m(obj, msg)``), whose reads off ``obj`` are looked up on the class, a
    method reached through ``super()`` (``LOAD_SUPER_ATTR``), a descriptor other than a function,
    ``functools.partial``, ``functools.partialmethod``, classmethod or slot that binds or computes
    what ``self.name`` gives, a classmethod over a ``functools.partial``
    (``classmethod(functools.partial(f))``), whose reads off ``cls`` are not followed, a function
    held in ``__slots__`` and passed ``self`` by hand, which is not bound, a classmethod defined
    on a metaclass and called through the class (``C.m(msg)``), which the walk binds to the class
    rather than the metaclass, so its reads off ``cls`` are looked up on the wrong object, and a
    ``@property`` read through ``self.reader``. The
    ``functools.partialmethod`` edge reads its ``func``, ``args`` and ``keywords`` as plain
    attributes, which a subclass can override, as it can a ``functools.partial``'s."""
    # Lazy: both accessor modules are imported by handler code, not by the loader, and reachability
    # imports this module at its top level.
    from messagefoundry.config.reachability import (
        _function_of,
        _is_config_module,
        captured_values,
        code_names,
    )
    from messagefoundry.config.response import response_get
    from messagefoundry.config.state import state_get

    accessors = {id(state_get): "state_get", id(response_get): "response_get"}
    root, steps = pred, {id(pred)}
    while not issubclass(type(root), FunctionType) and (callees := _accepts_callees(root)):
        if id(callees[0]) in steps:
            break  # a __wrapped__ cycle among callables: stop rather than loop
        root = callees[0]
        steps.add(id(root))
    home = root.__module__ if issubclass(type(root), FunctionType) else None
    if not isinstance(home, str) or home.startswith("messagefoundry."):
        # A shipped predicate such as message_type_of's: its module's globals are engine code, which
        # this walk is not for, and following them would walk the engine.
        home = ""

    def followed(value: object) -> bool:
        kind = type(value)
        if id(value) in accessors or issubclass(kind, _ACCEPTS_ALWAYS_FOLLOWED):
            return True
        if _is_accepts_container(kind):  # exact types, so no author __iter__ runs
            return True
        if issubclass(kind, type) or not callable(value):
            return False
        own = cast("FunctionType", value) if issubclass(kind, FunctionType) else None
        if _is_config_module(own.__module__ if own else kind.__module__, home):
            return True
        # A cache or a library decorator around a config helper, or a functools.wraps wrapper
        # around an accessor itself: judge the function it wraps.
        inner = _function_of(value)
        return inner is not None and (
            id(inner) in accessors or _is_config_module(inner.__module__, home)
        )

    bound: dict[tuple[int, int], MethodType] = {}

    def bind_to(value: object, owner: object) -> MethodType:
        # One bound object per pair, kept alive here, so the walk's seen-by-id set ends a method
        # that reads itself off ``self`` rather than looping on fresh bindings.
        key = (id(value), id(owner))
        if key not in bound:
            bound[key] = MethodType(cast("Callable[..., object]", value), owner)
        return bound[key]

    def attribute(holder: object, name: str) -> list[object]:
        """What the walk follows for ``holder.name``, looked up statically, so no author
        ``__getattr__`` runs. A slot's value is read through its member descriptor, C code, and
        is not bound. A classmethod over a plain function is bound to the class; one over anything
        else is returned as it is. Any other function or ``functools.partial`` is bound to
        ``holder`` wherever it is found: where Python binds it (on an instance's class), and
        also where it does not (in an instance's own ``__dict__``, or off a class or metaclass),
        because there the caller passes the first argument and it may well be ``holder``
        (``self.reader(self, msg)``, ``cls.helper(cls, msg)``); that errs closed. A
        ``functools.partialmethod`` yields its function, arguments and keywords, and its
        function's reads off its first parameter are looked up on ``holder``, without running its
        ``__get__`` (BACKLOG #5514)."""
        value = inspect.getattr_static(holder, name, None)
        on_class = issubclass(type(holder), type)
        if type(value) is MemberDescriptorType and not on_class:
            try:
                return [value.__get__(holder, type(holder))]
            except AttributeError:
                return []  # an unset slot holds nothing to follow; any other raise refuses
        if issubclass(type(value), classmethod):
            func = cast("classmethod[Any, ..., object]", value).__func__
            if issubclass(type(func), FunctionType):
                return [bind_to(func, holder if on_class else type(holder))]
            return [value]
        if issubclass(type(value), (FunctionType, functools.partial)):
            return [bind_to(value, holder)]
        if issubclass(type(value), functools.partialmethod):
            pm = cast("functools.partialmethod[object]", value)
            # A lazy bound edge rather than an eager self_reads, so the walk's seen-by-id set
            # ends a partialmethod that reads itself or a sibling off ``self``.
            func = pm.func
            if issubclass(type(func), (FunctionType, functools.partial)):
                func = bind_to(func, holder)
            return [func, *pm.args, *pm.keywords.values()]
        return [value]

    def self_reads(func: object, owner: object) -> list[object]:
        # What ``func``, a config function, reads off its first parameter, looked up on ``owner``.
        # attribute() binds what it finds there, so a method's own reads off ``self`` are
        # followed in turn. Engine and library code is not read, as elsewhere here.
        if not (issubclass(type(func), FunctionType) and followed(func)):
            return []
        edges: list[object] = []
        for name in _first_argument_attributes(cast("FunctionType", func).__code__):
            edges += [value for value in attribute(owner, name) if followed(value)]
        return edges

    def partial_self_reads(part: functools.partial[object], then: object) -> list[object]:
        # The reads off the first parameter of a partial's function, looked up on what fills it:
        # the first positional argument, or else ``then``, the object a bound partial passes
        # first (``_NO_OWNER`` for none). A ``functools.Placeholder`` there is filled by ``then``.
        if part.args and part.args[0] is not functools.Placeholder:
            return self_reads(part.func, part.args[0])
        return [] if then is _NO_OWNER else self_reads(part.func, then)

    def expand(obj: object) -> list[object]:
        if id(obj) in accessors:
            return []
        kind = type(obj)
        edges = [edge for edge in _accepts_callees(obj) if obj is pred or followed(edge)]
        if _is_accepts_container(kind):
            items = cast("Iterable[object]", obj)
            if kind is dict:
                table = cast("dict[object, object]", obj)
                items = itertools.chain(table.keys(), table.values())
            edges += [item for item in items if followed(item)]
        elif issubclass(kind, (staticmethod, classmethod)):
            inner = cast("staticmethod[..., object]", obj).__func__
            if followed(inner):
                edges.append(inner)
        elif issubclass(kind, functools.partial):
            part = cast("functools.partial[object]", obj)
            edges += [value for value in (*part.args, *part.keywords.values()) if followed(value)]
            # partial(Cls.m, obj) calls m with obj as its first parameter.
            edges += partial_self_reads(part, _NO_OWNER)
        elif issubclass(kind, MethodType):
            bound_method = cast("MethodType", obj)
            target, owner = bound_method.__func__, bound_method.__self__
            if issubclass(type(target), functools.partial):
                # A partial bound as a method passes the instance after its own arguments.
                edges += partial_self_reads(cast("functools.partial[object]", target), owner)
            else:
                edges += self_reads(target, owner)
        elif issubclass(kind, FunctionType):
            func = cast("FunctionType", obj)
            edges += [c.value for c in captured_values(func, home) if followed(c.value)]
            # ``Global.attr`` off a class or an instance: captured_values reads it off a module only.
            # attribute() binds a method of a module-level instance (``FILTER.check``) and a
            # classmethod over a plain function, so their reads off ``self`` and ``cls`` are
            # followed; a classmethod over a partial is not bound. A plain function
            # read off a class (``Cls.m(obj, msg)``) is bound to the class, so its reads off
            # ``obj`` are looked up on the class instead and can be missed.
            for holder_name, name in code_names(func.__code__)[1]:
                holder = func.__globals__.get(holder_name)
                if holder is not None and not issubclass(type(holder), ModuleType):
                    edges += [value for value in attribute(holder, name) if followed(value)]
        elif callable(obj) and not issubclass(kind, type):
            edges += self_reads(inspect.getattr_static(kind, "__call__", None), obj)
        return edges

    found: set[str] = set()
    for obj in _accepts_walk(pred, expand):
        if id(obj) in accessors:
            found.add(accessors[id(obj)])
        elif issubclass(type(obj), FunctionType):
            codes: list[CodeType] = [cast("FunctionType", obj).__code__]
            while codes:
                code = codes.pop()
                codes += [const for const in code.co_consts if isinstance(const, CodeType)]
                found |= _ACCEPTS_FORBIDDEN_ACCESSORS.intersection(code.co_names)
    return found


# The verdict types :func:`accepts_verdict` refuses unless the class has a truth value of its own:
# each otherwise reads as True without being awaited or iterated.
_ALWAYS_TRUE_VERDICT_TYPES: Final = (Awaitable, Iterator, AsyncIterator)


def check_router_names(
    handlers: Mapping[str, object], router: str, names: Sequence[object]
) -> None:
    """Refuse the first of ``names``, in iteration order, that is not a handler (BACKLOG #5780).

    ``route_only`` applies it engine-side to every Router return, and the sandbox child applies it to
    a return holding a non-``str`` name, which the codec cannot describe, so that refusal carries
    the same text under every ``[sandbox].mode``. A ``str`` name is quoted; any other item is named
    by its type only, never its ``repr()``, which could carry message content."""
    for hname in names:
        if hname not in handlers:
            if issubclass(type(hname), str):
                label = repr(hname)
            else:
                label = f"of type {scrub_log_argument(type(hname).__name__)}"
            raise ValueError(f"router {router!r} returned unknown handler {label}")


def accepts_verdict(hname: str, verdict: object) -> bool:
    """The truth value of ``verdict``, the value an ``accepts=`` predicate returned, or
    :class:`TypeError` when it is an awaitable, an iterator or an async iterator (BACKLOG #5514).

    The router stage reads the verdict as a truth value without awaiting or iterating it. A coroutine,
    a generator, an async generator and iterators such as ``filter`` or ``re.finditer`` each read as
    True, so the handler would accept every message. The static check in
    :func:`_check_accepts_predicate` misses a plain function that returns one. The raise propagates
    out of ``route_only`` like any predicate raise, into the router-stage error path. The text names
    the handler and the verdict's type, never its value. Every mode applies this one rule, so
    ``[sandbox].mode`` does not change the verdict (ADR 0087).

    The refusal neither consumes nor closes the object, because the predicate may share it, for
    example a module-level generator, and closing it would end it for its other holders. It drops its
    own reference before raising. ``dryrun._accepted`` and the sandbox worker pass the verdict straight
    in rather than binding it to a local, so on those paths an object the predicate made for this
    call, and that is in no reference cycle, is collected before the error leaves this function, on
    the calling thread and inside whatever run context the caller holds. The dry-run tracer's
    recorder keeps the predicate's frame, so on the traced path the object waits for the cyclic
    collector, as does an object in a cycle on any path. When Python finalizes it, a started
    generator's ``finally`` runs, a raise from that ``finally`` goes to Python's unraisable-exception
    hook rather than into this error, and a coroutine draws Python's "never awaited" warning.

    An object whose class defines ``__bool__`` or ``__len__`` has a truth value of its own, so it is
    read by that value as before, iterator or not."""
    if verdict is None or type(verdict) is bool:  # the contract's shapes: the routing hot path
        return bool(verdict)
    cls = type(verdict)
    if (
        isinstance(verdict, _ALWAYS_TRUE_VERDICT_TYPES)
        and not hasattr(cls, "__bool__")
        and not hasattr(cls, "__len__")
    ):
        # A class name is author-controlled and type() accepts one with CR or LF in it, so it is
        # escaped before it reaches text that is logged. hname goes in through repr, which escapes.
        type_name = scrub_log_argument(cls.__name__)
        del verdict, cls  # see the docstring: the traceback must not keep the verdict alive
        raise TypeError(
            f"accepts= predicate for handler {hname!r} returned an object of type "
            f"{type_name}, which the router stage cannot await or iterate "
            "and would read as True; it must return a value whose truth value is the verdict, "
            "such as a bool"
        )
    return bool(verdict)


def _check_accepts_predicate(hname: str, pred: object) -> None:
    """Fail closed on an ``accepts=`` predicate that can't hold its contract (ADR 0084).

    Three static checks, all at load/``check`` time so a broken predicate is a :class:`WiringError`
    rather than a per-message routing-stage dead-letter storm or a filter that passes everything:

    * **Non-callable** — ``accepts=True`` (passing the intended default instead of a predicate, a
      plausible typo) would pass the orphan check yet ``pred(msg)`` raises ``TypeError: 'bool' object is
      not callable`` on the FIRST message, dead-lettering every message on that inbound.
    * **Async** — an ``async def`` predicate, or a partial, method, wrapper or callable instance that
      runs one (:func:`_accepts_is_async`), returns a coroutine, which the router stage reads as
      truthy, so the handler would accept every message (BACKLOG #5514). A plain function that returns
      an awaitable, an iterator or an async iterator is not seen here; :func:`accepts_verdict`
      refuses such a verdict at run time instead, as a router-stage error, unless its class has a
      truth value of its own.
    * **Fail-open run-scoped read** — a predicate that can reach ``state_get``/``response_get`` (ADR
      0005/0013) would see an EMPTY view in the router phase and silently invert (deliver what a
      suppression rule excluded). Those accessors return ``default`` instead of raising, so nothing
      catches it at runtime; refuse it here (a filter that needs run-scoped state stays in the Handler).
      :func:`_accepts_run_scoped_reads` says which edges it follows and, at least, which it does not.
    """
    if not callable(pred):
        raise WiringError(
            f"accepts= predicate for handler {hname!r} is not callable ({pred!r}); it must be a "
            "function (msg) -> bool"
        )
    if _accepts_is_async(pred):
        raise WiringError(
            f"accepts= predicate for handler {hname!r} is async or a generator; the router stage "
            "calls it without awaiting or iterating, so the object it returns would read as True "
            "and accept every message. Make it a plain function (msg) -> bool"
        )
    refusal: str | None = None
    try:
        named = _accepts_run_scoped_reads(pred)
    except Exception as exc:  # noqa: BLE001 -- author code ran inside the walk; see below
        # The walk can run an object's own __class__ (captured_values' isinstance), which is author
        # code and can raise anything. Fail closed as a configuration problem naming only the
        # exception type, never its text, rather than crash the load with a raw traceback.
        refusal = (
            f"accepts= predicate for handler {hname!r} could not be inspected for run-scoped reads "
            f"({type(exc).__name__}); keep what it reads to plain functions and values"
        )
        named = set()
    if refusal is not None:
        raise WiringError(refusal)
    if named:
        raise WiringError(
            f"accepts= predicate for handler {hname!r} reads run-scoped state "
            f"({', '.join(sorted(named))}), which is unavailable in the router phase where the predicate "
            "runs — it would silently return its default and could invert the filter. Keep that guard in "
            "the Handler body (it runs in the transform phase, where the state view is active)."
        )


class MessageTypeError(ValueError):
    """A :func:`message_type_of` predicate met a body with no single usable MSH-9 — a
    :class:`~messagefoundry.parsing.message.RawMessage`, a BHS/FHS batch envelope, a bare multi-message
    batch (2+ ``MSH``), or an empty MSH-9.1 (ADR 0104).

    Raised **at run time** from inside the predicate. The ``accepts=`` predicate is called bare in the
    router stage, so this propagates out as a router-stage **content** fault → ``ERROR``/dead-letter —
    never a silent decline to ``UNROUTED``, never accept-and-drop. Deterministic on the same input, so
    it is re-run-stable. Subclasses :class:`ValueError` so a broad handler still classifies it as a
    content fault (parallel to :class:`WiringError` for the *author-time* grammar faults below)."""


def _parse_type_spec(spec: str) -> tuple[str | None, str | None]:
    """Validate + split one ``message_type_of`` spec at author time into ``(code, trigger)`` matchers.

    The spec string always uses a **literal** ``^`` (it is Python source, never the message's own
    separator); ``*`` in a component means "match any" (→ None). A third component (the structure id,
    e.g. ``ADT_A01``) is accepted but **ignored** — the match is MSH-9.1 + MSH-9.2 only. Raises
    :class:`WiringError` on a malformed spec (surfaced at config load / ``check``)."""
    if not isinstance(spec, str) or not spec:
        raise WiringError("message_type_of: each spec must be a non-empty str")
    parts = spec.split("^")
    if len(parts) > 3 or any(p == "" for p in parts[:2]):
        raise WiringError(
            f"message_type_of: malformed spec {spec!r} (expected 'CODE', 'CODE^TRIGGER', or "
            "'CODE^TRIGGER^STRUCTURE'; '*' is a wildcard component)"
        )
    code = None if parts[0] == "*" else parts[0]
    event = (None if parts[1] == "*" else parts[1]) if len(parts) >= 2 else None
    return code, event


def message_type_of(*specs: str) -> HandlerAccepts:
    """A pure :data:`HandlerAccepts` predicate (the ADR 0084 ``accepts=`` seam) that matches the HL7
    message type **component-wise** against the message's own MSH-2 separators (ADR 0104).

    Grammar (one or more specs; a message matching **any** is accepted): code-only ``"ADT"`` (any
    trigger); exact ``"ADT^A01"``; 3-component ``"ADT^A01^ADT_A01"`` (structure ignored); a ``"*"``
    wildcard component (``"ADT^*"`` / ``"*^A01"``); a variadic union
    ``message_type_of("ADT^A01", "ORU^R01")``. Use it as
    ``@handler("x", accepts=message_type_of("ADT^A01"))``.

    It matches on MSH-9.1 (:attr:`~messagefoundry.parsing.message.Message.message_code`) + MSH-9.2
    (:attr:`~messagefoundry.parsing.message.Message.trigger_event`), each read through the message's own
    MSH-2 and unescaped — never a whole-field caret-literal compare, so a conformant 3-component MSH-9
    and a custom component separator both match correctly. It **fails loud** (:class:`MessageTypeError`
    → ``ERROR``/dead-letter) on any body without exactly one usable MSH-9 (a ``RawMessage``, a BHS/FHS
    envelope, a multi-``MSH`` batch, or an empty MSH-9.1) rather than silently declining. HL7-only and
    optional; inheriting ADR 0084's ``FILTERED → UNROUTED`` shift, it is always a deliberate author
    choice. A malformed spec raises :class:`WiringError` at construction (config load / ``check``)."""
    if not specs:
        raise WiringError("message_type_of() requires at least one message-type spec")
    parsed = tuple(_parse_type_spec(s) for s in specs)  # eager author-time grammar validation

    def _pred(msg: Payload) -> bool:
        if not isinstance(msg, Message):  # narrows to Message for the rest (mypy-strict)
            raise MessageTypeError(
                f"message_type_of enforces an HL7 message type but received {type(msg).__name__} "
                f"(content_type={getattr(msg, 'content_type', '?')!r}); it has no MSH-9 to match"
            )
        segs = msg.segments()
        first = segs[0] if segs else None
        if first != "MSH":  # a BHS/FHS batch envelope (or an empty message) has no single MSH-9
            raise MessageTypeError(
                f"message_type_of: message does not lead with MSH (first segment {first!r}); a BHS/FHS "
                "batch envelope has no single MSH-9 to match"
            )
        msh_count = msg.count_segments("MSH")
        if msh_count != 1:  # a bare multi-message batch (2+ MSH) has no single message type
            raise MessageTypeError(
                f"message_type_of: message carries {msh_count} MSH segments (a batch); there is no "
                "single message type to match"
            )
        code = msg.message_code  # MSH-9.1 via the message's OWN MSH-2, unescaped
        if code is None:
            raise MessageTypeError(
                "message_type_of: MSH present but MSH-9.1 (message_code) is empty"
            )
        event = msg.trigger_event  # MSH-9.2 (may be None: a code-only MSH-9)
        for want_code, want_event in parsed:
            if want_code is not None and want_code != code:
                continue
            if want_event is None or want_event == event:
                return True
        return False

    return _pred


@dataclass(frozen=True)
class InboundConnection:
    name: str
    spec: ConnectionSpec
    router: str
    ack_mode: AckMode = AckMode.ORIGINAL
    # None = inherit the global [inbound] ack_after default; an explicit value overrides it. Resolved
    # in the RegistryRunner, which rejects 'delivered' until that path is implemented (ADR 0001).
    ack_after: AckAfter | None = None
    validation: Validation = field(default_factory=Validation)
    content_type: ContentType = ContentType.HL7V2  # payload format (ADR 0004); HL7V2 = the HL7 path
    # ADR 0057: opt into the inline Step-A fast-path. For an ELIGIBLE message (no-lookup graph,
    # single-handler, all-deliver) the router worker fuses route+transform+handoff into ONE committed
    # transaction (7 -> 5 commits/msg). Default False = the split pipeline, byte-identical. Eligibility is
    # re-checked per message at runtime (RegistryRunner); anything not eligible falls back to the split path.
    inline: bool = False
    # Per-connection auto-start (#115): True = the RegistryRunner binds this inbound's listener at engine
    # start (the default — unchanged behaviour); False = it is NOT bound at boot and reports
    # status:"stopped", but an operator can still start it at runtime (POST /connections/{name}/start).
    # A persisted "declare this feed start-disabled across restarts" flag (e.g. a test endpoint) — the
    # missing durable counterpart to the transient runtime start/stop. Code-first AND connections.toml.
    auto_start: bool = True
    # Present in the config but NOT deployed (#233, ADR 0111): True (the default) = wired and run exactly
    # as today; False = the connection stays in the graph (validate/check/graph --json all still see it)
    # but the engine never builds its connector, never resolves its env() values, and never spawns a
    # worker for it. Distinct from auto_start (deployed, just not up right now — startable at runtime),
    # from a DR/scheduler park (rows are RETAINED and retried), and from simulate (the lane IS built and
    # DOES take rows). deployed=False WINS over auto_start. Code-first AND connections.toml.
    deployed: bool = True
    # Per-connection active-window scheduler (#147, ADR 0095): None = always-on (no scheduler task,
    # byte-identical). Set = the RegistryRunner runs a per-connection scheduler task that AUTO-STARTs
    # this inbound's listener on entering an active window and cleanly STOPs it on leaving — distinct
    # from auto_start (a one-time boot gate) and from a TIMER source (which emits a body but never gates
    # a connection up/down). Code-first AND connections.toml.
    schedule: Schedule | None = None
    # Operability (Tier 4): free-form operator metadata (owner/runbook/env labels — surfaced by the
    # API, never used for routing); a per-connection inbound bind interface that overrides the service
    # [inbound].bind_host; and an inbound peer-IP allowlist (MLLP/TCP listen sources only). All
    # default to None/absent = unchanged behaviour.
    metadata: Mapping[str, Any] | None = None
    bind_address: str | None = None
    source_ip_allowlist: tuple[str, ...] | None = None
    # Corepoint-style event log overrides (#46): None = inherit the matching [diagnostics] master switch
    # for this connection; True/False = explicit override. capture_ack → "Response Sent" (ADR 0021);
    # capture_connection_errors → the inbound connection_event log (lifecycle + pre-ingress failures).
    capture_ack: bool | None = None
    capture_connection_errors: bool | None = None
    # Per-connection retention override (#34, ADR 0027): None = inherit the global [retention].messages_days
    # window; 0 = keep this connection's bodies forever; >0 = days. Keyed on the receiving inbound
    # (purge_message_bodies keys by messages.channel_id = this inbound name). Same override idiom as
    # capture_ack/RetryPolicy/BuildupThreshold — authored code-first AND via connections.toml (ADR 0007).
    messages_days: int | None = None
    # Per-connection embedded-document pruning (#47, ADR 0042): None = never strip embedded documents for
    # this inbound (the back-compat default); >0 = after that many days, retention strips each base64
    # embedded document (mfb64:v1: carriage value / HL7 OBX-5 ED embed) IN PLACE to a small tombstone,
    # keeping the surrounding message. `prune_documents_min_bytes` (None = inherit the built-in 0 = strip
    # any size) skips an embed smaller than that decoded-byte threshold. Distinct from `messages_days`
    # (whole-body purge): this evicts only the bulky attachment while keeping the readable message. Same
    # override idiom as messages_days — code-first AND via connections.toml (ADR 0007).
    prune_documents_after: int | None = None
    prune_documents_min_bytes: int | None = None
    # Per-inbound very-large-document streaming (#149, ADR 0105 Phase 1a). HL7v2 only.
    #   stream_threshold_bytes: None (default) = OFF, byte-identical to today (no detach, no attachment
    #     rows). Set (>0) = a received body at/above this size has each oversized OBX-5 ED base64 document
    #     DETACHED VERBATIM into the store's content-addressed attachment substrate and replaced in the
    #     stored skeleton by a small `mfdoc:v1:ref:` handle; below-threshold bodies stay on the byte-
    #     identical fast path. Requires a store whose supports_streaming_attachments is True — now all
    #     three backends (SQLite + SQL Server + Postgres, ADR 0105 Phase 4 go-live parity).
    #   max_message_bytes: None (default) = inherit the engine 16 MiB ingress ceiling; set = the
    #     per-connection TOTAL body cap (the OOM guard that replaces the frame-cap-as-only-guard — a body
    #     over it is rejected/NAK'd BEFORE detach). A streaming inbound raises this above 16 MiB (and its
    #     transport's max_frame_bytes) so the large frame is admitted, then detached under the cap. On
    #     an MLLP inbound raise max_frame_seconds with them: it bounds the same frame's arrival time
    #     and ships at 60 s, so a big frame over a slow link is dropped mid-document (BACKLOG #1725).
    # Same override idiom as messages_days — code-first AND via connections.toml (ADR 0007).
    stream_threshold_bytes: int | None = None
    max_message_bytes: int | None = None
    # Per-connection DR / priority tier (#61, ADR 0048): None = inherit the global [delivery].priority
    # default; an explicit value overrides it (resolution in the RegistryRunner: per-connection override
    # > [delivery] global default > built-in NORMAL). The DR run-profile starts only inbound listeners
    # whose resolved tier rank >= [dr].priority_threshold rank — a below-threshold listener is NOT bound
    # and reports status:"filtered" (distinct from ADR 0031's "failed"). Inbound + outbound tiers are
    # INDEPENDENT. Same override idiom as messages_days/RetryPolicy — code-first AND via connections.toml.
    priority: Priority | None = None
    # Multi-process sharding (L3): the shard this inbound belongs to. None = the implicit default
    # shard. The supervisor runs one engine subprocess per distinct shard, each owning a disjoint
    # subset of inbounds (so intake parallelizes across CPU cores); outbound/routers/handlers are
    # shared across shards. Purely an intake-partition tag — never used for routing. See
    # messagefoundry/pipeline/sharding.py.
    shard: str | None = None
    # ADR 0092, owner ruling 2026-09-24: the operator attests this listener's hop is secure by means the
    # engine cannot see (a TLS-terminating proxy, an isolated segment), so an enforcing insecure-bind
    # refusal ALLOWs it. Needs a written reason. Top-level, like cleartext_accepted: a hop-policy
    # declaration, not a transport setting. Code-first AND connections.toml; threaded onto the Source
    # by _source_config, which refuses the keys in the transport settings.
    tls_hop_attested: bool = False
    tls_hop_attested_reason: str | None = None
    # ADR 0173 §1.5 item 4: the operator attests a revocation-checking PKI covers this mTLS listener's
    # client certificates OUTSIDE the engine, so check_inbound_revocation does not refuse it. Needs a
    # written reason, recorded in the audit line where it suppresses that refusal. Top-level, like
    # cleartext_accepted: a hop-policy declaration, not a transport setting. Code-first AND
    # connections.toml; threaded onto the Source by _source_config.
    tls_revocation_attested: bool = False
    tls_revocation_attested_reason: str | None = None
    source_file: str | None = None  # where it was declared (for IDE go-to-definition)
    source_line: int | None = None


@dataclass(frozen=True)
class OutboundConnection:
    name: str
    spec: ConnectionSpec
    # None = inherit the global [delivery] default; an explicit value overrides it. Resolution
    # (per-connection override > [delivery] global default > built-in) happens in the RegistryRunner.
    retry: RetryPolicy | None = None
    ordering: OrderingMode | None = None
    internal_error: InternalErrorPolicy | None = None
    buildup: BuildupThreshold | None = None
    stall: StallThreshold | None = None
    # Opt-in HL7 batch aggregation (#134, ADR 0082): None = deliver one message per send (unchanged);
    # set = coalesce up to batch.max_count lane rows into one BHS…BTS envelope per send (count-or-head-
    # age trigger). MLLP-only, and rejected on a capturing/reingressing outbound (validated at build).
    # Same override idiom as retry/buildup — code-first AND via connections.toml (ADR 0007).
    batch: BatchConfig | None = None
    # Shadow / parallel-run egress suppression (#15). False = deliver normally; True = the delivery
    # worker suppresses the real egress + finalizes PROCESSED. [shadow].simulate_all_egress forces it on.
    simulate: bool = False
    # Per-connection auto-start (#115): True = built at engine start (default, unchanged); False = NOT
    # built at boot (reports status:"stopped"), but startable at runtime (POST /connections/{name}/start).
    # Its delivery worker still spawns so any routed backlog self-heals, exactly like a DR-parked outbound.
    auto_start: bool = True
    # Present in the config but NOT deployed (#233, ADR 0111): True (the default) = wired and run exactly
    # as today; False = the connection stays in the graph (so validate/check/graph --json still see it and
    # its already-queued rows are never swept) but the engine never builds its connector, never resolves
    # its env() values, and spawns NO delivery worker — a Send to it is declined at the transform seam, so
    # no row can ever queue to it. Distinct from auto_start (deployed, just not up right now), from a
    # DR/scheduler park (rows RETAINED + retried), and from simulate (the lane IS built and DOES take
    # rows). deployed=False WINS over auto_start. Code-first AND connections.toml.
    deployed: bool = True
    # Per-connection active-window scheduler (#147, ADR 0095): None = always-on (byte-identical). Set =
    # the RegistryRunner AUTO-RESUMEs delivery on entering an active window and cleanly PAUSEs it (queued
    # rows RETAINED pending, never dropped) on leaving — reusing start_outbound/stop_outbound, the same
    # path the API uses. Code-first AND connections.toml.
    schedule: Schedule | None = None
    # Per-connection dead-letter retention override (#34, ADR 0027): None = inherit the global
    # [retention].dead_letter_days window; 0 = keep this outbound's dead-letter bodies forever; >0 = days.
    # Keyed on the outbound that dead-lettered the row (purge_dead_letters keys by queue.destination_name =
    # this outbound name). Same override idiom as retry/ordering/buildup — code-first AND connections.toml.
    dead_letter_days: int | None = None
    # Per-connection DR / priority tier (#61, ADR 0048): None = inherit the global [delivery].priority
    # default; an explicit value overrides it. The DR run-profile builds only outbound connectors whose
    # resolved tier rank >= [dr].priority_threshold rank — a below-threshold outbound is NOT built and
    # reports status:"filtered" (its delivery worker still spawns, so rows routed to it sit in the
    # outbound stage and self-heal on the next full startup, exactly as an ADR-0031 degraded outbound).
    # Inbound + outbound tiers are INDEPENDENT. Same override idiom as retry/ordering/stall.
    priority: Priority | None = None
    metadata: Mapping[str, Any] | None = (
        None  # operability labels (Tier 4); API-surfaced, not routing
    )
    # Cosmetic per-message "Waiting for Reply" display delay (#136, ADR 0065 amendment): seconds after a
    # send before the connection is SHOWN awaiting a reply (the MLLP connector stamps a side-band marker
    # around its ACK read). DISPLAY ONLY — no delivery effect, independent of `timeout_seconds`/pacing.
    # Default 0.0. Threaded to the Destination by _dest_config. Code-first AND connections.toml.
    waiting_display_delay: float = 0.0
    # ADR 0153 decision 2: this outbound's hop is cleartext, is NOT secure, and the operator accepts
    # that (with a written reason). WARN, never ALLOW — crossed, but logged at every construction and
    # audited. The opposite claim to `tls_hop_attested` ("this hop IS secure by means the engine cannot
    # see"), deliberately kept a separate field so the audit trail can tell a proxy-terminated hop from
    # plaintext on a flat network. Outbound-only. Threaded to the Destination by _dest_config.
    cleartext_accepted: bool = False
    cleartext_reason: str | None = None
    # ADR 0092, owner ruling 2026-09-24: the operator attests this hop IS secure by means the engine
    # cannot see, so an enforcing refusal ALLOWs it. Needs a written reason. Threaded to the Destination
    # by _dest_config, which refuses the keys in the transport settings.
    tls_hop_attested: bool = False
    tls_hop_attested_reason: str | None = None
    # ADR 0173 §1.5 item 4: the operator attests a revocation-checking PKI covers this VERIFYING TLS
    # hop, so the RevocationHopGuard ALLOWs it on an enforcing instance -- audited at construction with
    # the mandatory reason. A different claim from cleartext_accepted (that hop has no TLS at all).
    # Threaded to the Destination by _dest_config.
    tls_revocation_attested: bool = False
    tls_revocation_attested_reason: str | None = None
    source_file: str | None = None
    source_line: int | None = None


# --- inbound listener port-conflict detection (review low-13) -----------------
# A listening source (MLLP/TCP/X12/DICOM C-STORE SCP) binds a local (host, port); two that bind the
# SAME port on OVERLAPPING interfaces collide at OS bind time with an EADDRINUSE that would otherwise
# abort the engine (or a single listener) with a bare, unattributed OSError. These primitives catch it
# statically — Registry.port_collisions at validate/check/load (literal ports), inbound_binding_conflicts
# (env-resolved + reserved-port aware) at the runner's start/reload — and the RegistryRunner also
# classifies the runtime bind failure, so a conflict always names the connection(s) + the contended port.
# A configured ``port = 0`` is never compared; see _EPHEMERAL_PORT.

#: Connector types that bind a local listening port (so a port conflict is possible). File/Timer/
#: Loopback/RemoteFile sources never bind a listening port. A DATABASE poll source carries a ``port``
#: (the SQL server's), but it DIALS OUT — it must not be mistaken for a bind (a latent false positive
#: the literal-port-only check used to have, now excluded by this filter).
_LISTEN_TYPES: frozenset[ConnectorType] = frozenset(
    {
        ConnectorType.MLLP,
        ConnectorType.TCP,
        ConnectorType.X12,
        ConnectorType.DIMSE,
        ConnectorType.HTTP,
    }
)

#: Host spellings that mean "every interface": a wildcard bind contends with ANY host on the same port.
# B104 false positive: these are wildcard spellings we DETECT for port-conflict analysis, not a bind.
_WILDCARD_HOSTS = frozenset({"", "0.0.0.0", "::", "*", "::0"})  # nosec B104

#: Label for the reserved engine API-listener binding in a port-conflict message — the single source of
#: truth shared by the engine (which reserves it at runtime) and the ``connection`` CLI (which reserves
#: it when validating an edit). E.g. "inbound 'X' binds port 8765, reserved for the engine API listener
#: ([api].port)".
API_LISTENER_LABEL = "the engine API listener ([api].port)"


@dataclass(frozen=True)
class _Binding:
    """One resolved listener binding for conflict comparison: a display ``label`` + normalized
    ``host`` + ``port``. ``host`` is ``None`` when it inherits the (here-unknown) service
    ``[inbound].bind_host`` — two such inheritors resolve to the same interface, so they overlap."""

    label: str
    host: str | None
    port: int


def _normalize_bind_host(host: str | None) -> str | None:
    """Canonicalize a bind host for overlap comparison. ``None`` (inherit ``[inbound].bind_host``) is
    kept as ``None``; a wildcard spelling (``0.0.0.0``/``::``/``*``) folds to ``"*"`` (binds every
    interface); ``localhost`` folds to ``127.0.0.1``. IPv6 ``::1`` is left distinct from ``127.0.0.1``
    (whether v4/v6 loopback contend is OS-dependent — the runtime bind catch backstops that edge)."""
    if host is None:
        return None
    h = host.strip().lower()
    if h in _WILDCARD_HOSTS:
        return "*"
    if h == "localhost":
        return "127.0.0.1"
    return h


def _hosts_overlap(a: str | None, b: str | None) -> bool:
    """Whether two normalized bind hosts contend for the same port. A wildcard (``"*"``) overlaps every
    host; the inherit sentinel (``None``) overlaps another inheritor (same resolved bind_host) but NOT
    an explicit distinct interface — that may be a different NIC, so don't false-positive (the runner's
    env-resolved pass, which knows the real bind_host, decides those exactly)."""
    if a == "*" or b == "*":
        return True
    if a is None or b is None:
        return a is None and b is None
    return a == b


#: ``port = 0`` asks the OS to choose the port at bind time, so two listeners configured with it do
#: not contend with each other, and treating the 0 as a concrete port refused a valid graph. Every
#: comparison below therefore skips it; a non-zero pair is compared exactly as before. What this
#: does NOT cover: the port the OS hands out is unknown until the bind, so a concrete-port listener
#: that happens to name it is not caught here, and the runner's bind reports it as an ordinary
#: EADDRINUSE conflict. This is the one statement of the rule; the docstrings below point here.
_EPHEMERAL_PORT = 0


def _ports_contend(port_a: int, port_b: int) -> bool:
    """Whether two configured listener ports name the same socket port: equal and not ephemeral."""
    return port_a == port_b and port_a != _EPHEMERAL_PORT


def _binding_conflicts(bindings: list[_Binding]) -> list[tuple[_Binding, _Binding]]:
    """Every pair of bindings sharing a non-ephemeral port on overlapping interfaces, in declaration
    order."""
    out: list[tuple[_Binding, _Binding]] = []
    for i, a in enumerate(bindings):
        for b in bindings[i + 1 :]:
            if _ports_contend(a.port, b.port) and _hosts_overlap(a.host, b.host):
                out.append((a, b))
    return out


def _resolve_port(raw: Any, env_values: Mapping[str, Any]) -> int | None:
    """Resolve a connector ``port`` setting to an ``int`` when possible, else ``None`` (uncheckable).

    Handles a literal ``int``, a string literal (``"2575"`` from ``connections.toml``), and an
    :func:`env` ref (resolved against ``env_values``, applying its cast), and reads the number by the
    connectors' own rule (``transports.base.port_setting``). A value that rule refuses, or an
    unresolved one, yields ``None`` so the caller simply skips it — a missing ``env()`` value is
    reported loud elsewhere (when the connector is built), not doubled here. Imported here:
    ``messagefoundry.transports`` imports this module."""
    from messagefoundry.transports.base import port_setting

    if isinstance(raw, EnvRef):
        if raw.key not in env_values:
            return None
        value: Any = env_values[raw.key]
        if raw.cast is not None:
            try:
                value = raw.cast(value)
            except (Exception, SystemExit):  # noqa: BLE001
                # Any cast failure, a sys.exit() in it included (vault BACKLOG #5105), is skipped
                # here unread: its text can carry the value, and resolve_env_settings refuses the
                # same ref loud and redacted when the connector is built. Not BaseException: a
                # KeyboardInterrupt is not the cast's failure.
                return None
        raw = value
    try:
        return port_setting(raw, transport="listener")
    except ValueError:
        return None


def resolve_listener_binding(
    ic: InboundConnection, *, bind_host: str, env_values: Mapping[str, Any]
) -> tuple[str | None, int] | None:
    """The ``(normalized_host, port)`` a listener inbound will bind, or ``None`` when it binds no
    checkable listening port (not a listening source, an inbound that is present-but-NOT-DEPLOYED, or an
    ``env()`` port with no value yet). The host is the per-connection ``bind_address`` else the service
    ``bind_host`` (matching ``_source_config``), normalized for overlap comparison.

    ``deployed=False`` (#233, ADR 0111) binds NO socket — ever — so it can contend for none. Excluding it
    here is what lets the superseded half of a retired/replacement pair keep its real port in the config
    (carrying the record IS the point of the state) without failing the port pre-flight against the
    successor that took the port over."""
    if ic.spec.type not in _LISTEN_TYPES or not ic.deployed:
        return None
    port = _resolve_port(ic.spec.settings.get("port"), env_values)
    if port is None:
        return None
    return _normalize_bind_host(ic.bind_address or bind_host), port


def bindings_overlap(host_a: str | None, port_a: int, host_b: str | None, port_b: int) -> bool:
    """Whether two resolved ``(host, port)`` listener bindings contend for the same socket. Hosts are
    (re-)normalized defensively, so a caller may pass a raw reserved host (e.g. ``"0.0.0.0"``). A
    configured port 0 is skipped (:data:`_EPHEMERAL_PORT`)."""
    return _ports_contend(port_a, port_b) and _hosts_overlap(
        _normalize_bind_host(host_a), _normalize_bind_host(host_b)
    )


def inbound_binding_conflicts(
    registry: Registry,
    *,
    bind_host: str,
    env_values: Mapping[str, Any],
    reserved: Sequence[tuple[str, str, int]] = (),
) -> list[str]:
    """Human-readable port-conflict messages for the inbound listeners in ``registry``, resolved
    against this instance's settings — the authoritative pass the runner runs at start/reload.

    Unlike :meth:`Registry.port_collisions` (registry-only, literal ports), this resolves ``env()``
    ports and the EFFECTIVE bind host (a connection's ``bind_address`` else the service ``bind_host``),
    and checks each listener against the ``reserved`` service bindings — each a ``(label, host, port)``,
    e.g. the engine's API listener — so an inbound that would steal the API's port is caught here rather
    than as a bare bind failure. A ``port = 0`` listener is skipped (:data:`_EPHEMERAL_PORT`).
    Returns ``[]`` when there is no conflict."""
    listeners: list[_Binding] = []
    for conn in registry.inbound.values():
        binding = resolve_listener_binding(conn, bind_host=bind_host, env_values=env_values)
        if binding is None:
            continue  # not a listener, or an env() port with no value yet (reported loud at build)
        listeners.append(_Binding(conn.name, binding[0], binding[1]))
    messages = [
        f"inbound connections {a.label!r} and {b.label!r} both bind port {a.port}"
        for a, b in _binding_conflicts(listeners)
    ]
    for label, rhost, rport in reserved:
        for listener in listeners:
            if bindings_overlap(listener.host, listener.port, rhost, rport):
                messages.append(
                    f"inbound connection {listener.label!r} binds port {listener.port}, "
                    f"reserved for {label}"
                )
    return messages


# --- declared text-encoding validation (BACKLOG #1613) -----------------------
# A connection's `encoding` names a Python text codec. It is read once when the connector is built
# and then used PER MESSAGE, so a name Python cannot resolve is invisible at load and at connection
# start and would first fail on the first real message. The ingress decode (`ingress_guards.
# decode_body`) refuses that message as a `decode` ERROR row since BACKLOG #2431, so it is no longer
# an escape, but every message on the connection would be refused the same way.
# Registry.encoding_problems catches it statically; the probe below is how.

#: The ``kind`` :meth:`Registry._declared_encodings` gives an inbound connection. An inbound's
#: ``env()`` encoding is refused at load (BACKLOG #2431), so the passes below tell it apart by this.
_INBOUND_ENCODING_KIND = "inbound connection"


def _is_text_codec(value: str) -> bool:
    """True if ``value`` names a codec ``str.encode`` / ``bytes.decode`` will accept.

    ``"".encode(value)`` is the probe, deliberately rather than ``codecs.lookup(value)``: it is the
    same call the connectors make, so it also rejects a registered **non-text** codec (``base64``,
    ``hex``, ``rot13``, ``zlib``), which ``codecs.lookup`` accepts and the transports do not. The
    mirror-image probe ``b"".decode(value)`` is no probe at all — CPython short-circuits an empty
    decode without consulting the codec, so it returns cleanly for *every* string including
    ``"not-a-real-codec"``.

    ``UnicodeError`` is caught beside ``LookupError`` because the two failures are NOT interchangeable
    and only one of them is a lookup: ``"undefined"`` is a real registered codec whose whole purpose is
    to refuse every conversion, so ``codecs.lookup`` finds it and ``"".encode`` raises ``UnicodeError``
    (a ``ValueError``, not a ``LookupError``). Measured: catching only ``LookupError`` let that escape
    this function uncaught, out of ``load_config`` and — once the resolved pass existed — out of
    ``build_check_registry`` as a bare ``UnicodeError`` rather than the ``WiringError`` every caller
    funnels into a red check line or a 422. Unusable for the same reason a missing codec is unusable,
    so it gets the same verdict rather than a different exception."""
    try:
        "".encode(value)
    except (LookupError, UnicodeError):
        return False
    return True


def _resolve_one_env_value(ref: EnvRef, values: Mapping[str, Any]) -> Any:
    """``ref``'s value for this instance, or :data:`_UNSET` when it has none here.

    :func:`resolve_env_settings`' resolution order — the environment value (cast if a ``cast`` was
    given), else the ``default`` — narrowed to a single ref and made **non-raising**, so a caller that
    only wants to *probe* a value can skip what it cannot resolve instead of pre-empting that
    function's own loud, all-problems-at-once report.

    A cast is an arbitrary callable, so **every** exception it raises is caught, as
    :func:`resolve_env_settings` catches it (BACKLOG #1656): a ``KeyError`` from a lookup-table cast
    carries the value. Only the exception's class is logged, at DEBUG, never its message, for the
    same reason; that function reports the ref redacted when the connector is built."""
    if ref.key in values:
        raw = values[ref.key]
        if ref.cast is None:
            return raw
        try:
            return ref.cast(raw)
        # BACKLOG #1656: any cast error can quote the value; a sys.exit() in the cast is a cast
        # failure too (vault BACKLOG #5105), as resolve_env_settings treats it.
        except (Exception, SystemExit) as exc:  # noqa: BLE001
            _logger.debug(
                "env() value %r: its cast raised %s; skipped by this probe",
                ref.key,
                type(exc).__name__,
            )
            return _UNSET
    if ref.default is not _UNSET:
        return ref.default
    return _UNSET


def resolved_encoding_problems(registry: Registry, *, env_values: Mapping[str, Any]) -> list[str]:
    """Human-readable messages for ``env()``-supplied ``encoding`` values that resolve, in THIS
    environment, to no usable text codec — the resolved half of :meth:`Registry.encoding_problems`
    (BACKLOG #1767).

    The relationship is exactly :func:`inbound_binding_conflicts` to :meth:`Registry.port_collisions`:
    the registry-only pass probes what the graph alone can answer, and this one re-probes what only the
    instance's environment values can. Run from ``build_check_registry``, so it fires at
    ``messagefoundry check``, at every reload and promote, and at every ``connection upsert``.

    **A ``deployed=False`` connection is SKIPPED (#233, ADR 0111), and the skip IS the design.** That
    ADR's bright line is that a not-deployed connection's ``env()`` values are never resolved on any
    path; reading one here to probe it would cross that line just as surely as building the connector
    would. So an ``env()``-named encoding on a not-deployed outbound connection stays unchecked until
    the connection is deployed — the accepted cost of the owner ruling that chose this over amending
    ADR 0111, counted by :meth:`Registry.encoding_census` rather than hidden.

    An ``env()`` ref this cannot resolve — a missing key, or a value its ``cast`` raises on — is skipped
    rather than reported: for a connection, a database lookup and a FHIR lookup,
    :func:`resolve_env_settings` raises on it loudly moments later when the connector is built, and a
    second message here would only make the first read as the failure. :func:`_resolve_port` skips an
    unresolved port for the same reason.

    **That justification does NOT extend to a reference set, and the difference is not this pass's to
    fix.** ``_build_check_connectors`` env-resolves ``inbound``, ``outbound``, ``lookups`` and
    ``fhir_lookups`` only; ``references`` is resolved by ``pipeline.reference_sync`` on a serving
    engine, so a reference source whose ``encoding`` key has no value anywhere is skipped here and
    reported by nothing until sync. A reference set whose key DOES have a value is probed here like any
    other, so this is the missing-value gap and not an encoding gap — widening it belongs with the
    reference table's build-check resolution, unfiled and named rather than numbered.

    **An INBOUND connection is skipped: an ``env()`` inbound encoding is refused outright at load**
    (:meth:`Registry.encoding_problems`, BACKLOG #2431). The ingress text decode reads the
    inbound's own ``spec.settings``, where an ``env()`` encoding is still the reference, so no
    environment value this pass could accept would be the name the decode uses.

    A value resolving to ``None`` or ``""`` is refused with its own message, because readers differ
    on it and an env() value should not depend on which one reads it. At least the remote-file
    destination reads a falsy name as ``utf-8``, a reference set's ``encoding`` is informational (its
    loaders read ``utf-8``), and at least some other outbound connectors and the FHIR lookup read the
    value as the codec name itself. So the message asks for a codec name rather than saying every send would
    fail."""
    problems: list[str] = []
    for kind, name, value, deployed in registry._declared_encodings():
        if not isinstance(value, EnvRef):
            continue  # a literal — Registry.encoding_problems owns it and has already probed it
        if kind == _INBOUND_ENCODING_KIND:
            continue  # refused at load by Registry.encoding_problems, whatever its value here
        if not deployed:
            continue  # ADR 0111: never resolve a not-deployed connection's env() values
        resolved = _resolve_one_env_value(value, env_values)
        if resolved is _UNSET:
            continue  # no value here — reported loud by resolve_env_settings at connector build
        if resolved is None or resolved == "":
            # Not every reader would fail on it (the remote-file destination reads a falsy name as
            # utf-8), so the message says a name is required rather than that sends would fail.
            problems.append(
                f"{kind} {name!r}: encoding from environment value {value.key!r} resolves to no "
                f"codec name (empty or None); outside an inbound connection set a codec name such "
                f"as 'utf-8', 'latin-1' or 'cp1252' in this environment's values "
                f"(environments/<env>.toml or MEFOR_VALUE_*)"
            )
            continue
        if isinstance(resolved, str) and _is_text_codec(resolved):
            continue
        # NEVER render ``resolved``. It is a MEFOR_VALUE_* environment value and this string is raised
        # as a WiringError into the operator log, the support bundle, GET /logs/tail and a 422 body —
        # the exact carriage BACKLOG #1183 had to strip a value out of once already. The key is
        # operator-authored, so `encoding=env('store_password')` is one copy-paste away and printed the
        # password verbatim (measured). `_cast_bool` says why withholding AT THE SOURCE, rather than
        # trusting the handler that renders it, is what makes that invariant hold.
        # The TYPE is safe to name and is the other half of the diagnostic: `charset = 8859` in a value
        # file types as an int, and "not a text codec" alone sends the operator hunting a misspelling
        # that is not there. Spelled "type X" because an article would have to agree with a name this
        # does not control — "a int" is how "a {name}" reads when it does not.
        withheld = (
            "value withheld"
            if isinstance(resolved, str)
            else f"type {type(resolved).__name__}, value withheld"
        )
        problems.append(
            f"{kind} {name!r}: encoding from environment value {value.key!r} is not a Python text "
            f"codec ({withheld}) — every message would fail at decode/encode; set it to a codec "
            f"name such as 'utf-8', 'latin-1' or 'cp1252' in this environment's values "
            f"(environments/<env>.toml or MEFOR_VALUE_*)"
        )
    return problems


def _outbound_record_name(name: str) -> str:
    """An outbound renders bare; see :func:`~messagefoundry.connection_names.inbound_record_name`."""
    return name


def _require_connection_name(conn: InboundConnection | OutboundConnection, kind: str) -> None:
    """Refuse a connection name the operator API would refuse (BACKLOG #1107, ASVS 1.2.2).

    Registration is the point both authoring surfaces pass through: a code-first
    ``inbound()``/``outbound()`` call and a ``connections.toml`` entry. Why the loader holds the
    API's rule is in :mod:`messagefoundry.connection_names`."""
    if is_connection_name(conn.name):
        return
    where = ""
    if conn.source_file:
        line = f":{conn.source_line}" if conn.source_line else ""
        where = f" (declared at {conn.source_file}{line})"
    raise WiringError(
        f"invalid {kind} name {conn.name!r}{where}: a connection name must match "
        f"{CONNECTION_NAME_PATTERN}"
    )


def case_twins(names: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Each pair of ``names`` that differ only in case, as (first declared, later one) (BACKLOG
    #5392). A SQL Server store with a case-insensitive default collation compares the queue,
    response and scope rows a connection name keys without case, so two such connections would
    share them there while SQLite and Postgres keep them apart. A connection or FHIR lookup name is
    ASCII (the name rule), so the fold is exactly that collation's comparison for it. A reference
    set or database lookup name is not bound by the name rule, so the fold also drops trailing
    U+0020 spaces, which SQL Server's ``=`` ignores, and maps the full-width ASCII forms and the
    ideographic space to ASCII, the width a ``_CI_AS`` collation ignores. It still only
    approximates the collation for such a name: at least kana differences and half-width katakana,
    which that collation also ignores, are not folded, so a pair differing only there passes. A
    name that is not a string is compared as it is rather than folded, so it cannot crash this. Per
    table: an inbound and an outbound may share a name, as they may exactly."""
    seen: dict[object, str] = {}
    for name in names:
        key: object = name
        if isinstance(name, str):
            key = name.translate(_FULL_WIDTH_TO_ASCII).casefold().rstrip(" ")
        first = seen.setdefault(key, name)
        if first != name:
            yield first, name


#: The full-width ASCII forms (U+FF01 to U+FF5E) and the ideographic space, mapped to ASCII: the
#: width difference a SQL Server ``_CI_AS`` collation ignores, and no more, so it folds nothing
#: that collation keeps apart (BACKLOG #5392).
_FULL_WIDTH_TO_ASCII: Final = {
    **{code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)},
    0x3000: 0x20,
}


#: The registry tables :meth:`Registry.graph_problems` refuses case twins in, as (rename kind,
#: :class:`Registry` attribute, the label a refusal names) (BACKLOG #5392). Each table's names are
#: written into records a SQL Server column comparing without case would merge: the connections
#: key queue, response and scope rows, and every kind's record name (``connection_names``) reaches
#: at least the attestation and loosening records. An inbound and an outbound are separate tables
#: here because they may share a name exactly. The rename kinds are ``impact.RENAMEABLE_KINDS``
#: ones, so ``plan_rename`` refuses a rename onto a twin in exactly these tables.
CASE_TWIN_TABLES: Final[tuple[tuple[str, str, str], ...]] = (
    ("inbound", "inbound", "inbound connection"),
    ("outbound", "outbound", "outbound connection"),
    ("fhir_lookup", "fhir_lookups", "fhir lookup"),
    ("lookup", "lookups", "database lookup"),
    ("reference", "references", "reference set"),
)


@dataclass
class Registry:
    """The wired graph produced by loading config modules."""

    inbound: dict[str, InboundConnection] = field(default_factory=dict)
    outbound: dict[str, OutboundConnection] = field(default_factory=dict)
    routers: dict[str, RouterFn] = field(default_factory=dict)
    handlers: dict[str, HandlerFn] = field(default_factory=dict)
    # Router-stage `accepts=` predicates (ADR 0084), keyed by handler name — a SPARSE table holding an
    # entry only for a handler that declared one. Deliberately parallel to `handlers` rather than folded
    # into it: `handlers` maps name -> the bare fn, and eight call sites introspect that fn directly
    # (`fn.__code__`, `__module__`) — reachability/impact analysis, the CLI, the sandbox worker, the
    # support bundle. A record type there would break every one of them; a parallel dict touches none.
    # Empty on a graph with no predicates, which route_only early-outs on (zero hot-path cost).
    handler_accepts: dict[str, HandlerAccepts] = field(default_factory=dict)
    # Reference lookup tables loaded from <config_dir>/codesets/ — attached so a runner can re-publish
    # this graph's code sets as the active set while its routers/handlers run (call-time resolution).
    code_sets: dict[str, CodeSet] = field(default_factory=dict)
    # Reference-set declarations (ADR 0006): name -> source + cadence. The engine's ReferenceSyncRunner
    # materializes each into a store snapshot; reference(name) reads the snapshot (data lives in the
    # store, not here). Carried with the graph so a reload re-arms the sync set atomically.
    references: dict[str, ReferenceSpec] = field(default_factory=dict)
    # Live-lookup connection declarations (ADR 0010): name -> connection settings. The RegistryRunner
    # builds one pooled executor from these; db_lookup(name, ...) queries it at handler run time. Carried
    # with the graph so a reload re-arms the executor atomically.
    lookups: dict[str, DatabaseLookupSpec] = field(default_factory=dict)
    # Live FHIR-lookup connection declarations (ADR 0043): name -> connection settings. Beside `lookups`
    # (the SQL kind): the RegistryRunner builds one read executor from these; fhir_lookup(name, query)
    # reads it at handler run time. Carried with the graph so a reload re-arms the executor atomically.
    fhir_lookups: dict[str, FhirLookupSpec] = field(default_factory=dict)
    # Engine-shard identity (ADR 0073), attached by pipeline.sharding.filter_registry_for_shard and
    # None on an unfiltered graph OR a single-shard config (which stays byte-identical to plain
    # `serve`). shard_id names THIS process's shard; all_shard_ids pins the full shard universe of
    # the config the filter ran against (sorted). Sharded-mode behaviors — the ownership-scoped
    # startup recovery, the single-delivery-consumer-per-outbound-lane gates, and the shard-set
    # reload refusal — all key off these.
    shard_id: str | None = None
    all_shard_ids: tuple[str, ...] | None = None
    # The Loopback inbound NAMES of the WHOLE config, pinned beside the shard identity by the same
    # filter (None on an unfiltered graph / single-shard config, where `inbound` IS the whole config).
    # A shard's `inbound` map holds only its OWN inbounds, but `reingress_to` is a fact about the
    # CONFIG, not about which shard owns the loopback — the runtime already spans the two (the
    # capturing outbound's shard produces the Stage.RESPONSE row; the loopback's shard drains it).
    # Names only, deliberately not the connections: every other reader of `inbound` must keep seeing
    # only this shard's, so a map here would re-leak foreign inbounds into filtered-only paths.
    all_loopback_inbound: frozenset[str] | None = None
    # EVERY inbound NAME in the deployment, pinned beside the shard identity by the same filter (None
    # on an unfiltered graph / single-shard config, where `inbound` IS the whole config). A shard's
    # `inbound` map holds only its own, but "is this channel_id still configured anywhere?" is a fact
    # about the CONFIG — and the startup orphan sweep that asks it writes to a UNIFIED store shared
    # with every sibling shard, so keying it off one slice would dead-letter their live rows. Names
    # only, for the same reason as `all_loopback_inbound`: every other reader of `inbound` must keep
    # seeing only this shard's, so a map here would re-leak foreign inbounds into filtered-only paths.
    all_inbound: frozenset[str] | None = None
    # EVERY pass-through (PT) inbound in the deployment, NAME -> its declared `deployed` flag, pinned
    # beside the shard identity by the same filter (None on an unfiltered graph / single-shard config).
    # A Handler's `Send` into a PT is a fact about the CONFIG, not about which shard owns the PT: the
    # transform writes the child INGRESS row to the UNIFIED store and the owning shard's router worker
    # drains it. Keyed off `inbound` alone, every Send into a sibling shard's PT failed at transform
    # (vault BACKLOG #2755). The flag rides along because `transform_one` declines a Send to a
    # not-deployed target (ADR 0111) and must decide that identically on every shard. Names and a
    # flag only, not the connections, for the same reason as `all_loopback_inbound`.
    all_pt_inbound: Mapping[str, bool] | None = None
    # EVERY inbound's DIRECTORY settings in the deployment (NAME -> connector type + only the settings
    # it reads its watch and `.error` directories from, before env() resolution; None for a connector
    # that declares directories but not their settings), pinned beside the shard identity by
    # pipeline.sharding (None on an unfiltered graph / single-shard config, where `inbound` IS the
    # whole config). Read only by the `.processed` archive sweep's guard (BACKLOG #1188): a sibling
    # shard's watch directory is a fact about the CONFIG, and an archive directory that overlaps it
    # would otherwise age out that shard's undelivered drops. Never a whole spec: a credential setting
    # does not travel with it, and every other reader of `inbound` keeps seeing only this shard's.
    all_inbound_guard_settings: (
        Mapping[str, tuple[ConnectorType, Mapping[str, Any] | None]] | None
    ) = None
    # EVERY inbound's explicit `messages_days` retention override in the deployment (NAME -> days,
    # 0 = keep forever; an inbound that inherits the global window is omitted), pinned beside the
    # engine shard identity by pipeline.sharding (None on an unfiltered graph / single-engine-shard
    # config). Read through :meth:`inbound_messages_days`, at least by the retention runner's body
    # purge, which runs over the UNIFIED store every engine shard shares (ADR 0063): keyed off
    # `inbound` alone it would apply the global cutoff to a sibling engine shard's keep-forever or
    # longer-window bodies (BACKLOG #5889).
    all_inbound_messages_days: Mapping[str, int] | None = None
    # The directory :func:`load_config` read this graph from, or None for a graph built in code. A
    # `[sandbox].mode=subprocess` worker re-loads its Router/Handler functions from here, so after
    # an operator reload from another root the workers load the root the running graph came from,
    # not the startup dir (vault BACKLOG #3094). Carried with the graph, so it swaps atomically.
    source_dir: Path | None = None
    # A digest of the config modules' bytes as this load read them
    # (:func:`config_code_digest`), or None for a graph built in code: a load refuses when it has
    # no digest (BACKLOG #5334). The engine refuses a sandbox worker whose digest differs (vault
    # BACKLOG #2724).
    code_digest: str | None = None
    # The one read of the directory this graph was loaded from, whose bytes it ran (vault BACKLOG
    # #2596), or None for a graph built in code. Its fingerprint is the reload's audit digest, and a
    # sandbox worker is sent it, so a worker runs these bytes and never reads the directory.
    config_snapshot: ConfigSnapshot | None = field(default=None, repr=False, compare=False)

    def inbound_names(self) -> frozenset[str]:
        """Every inbound connection NAME in the deployment — the pinned unfiltered set when this is one
        engine shard's filtered view, else this graph's own inbounds. The key for the startup
        ``dead_letter_missing_inbounds`` sweep, which must not mistake a sibling shard's live lane on
        the shared store for a removed one."""
        if self.all_inbound is not None:
            return self.all_inbound
        return frozenset(self.inbound)

    def loopback_inbound_names(self) -> frozenset[str]:
        """Every ``Loopback()`` inbound in the deployment — the pinned unfiltered set when this is one
        engine shard's filtered view, else derived from this graph's own inbounds. The single source of
        truth for the ADR 0013 cross-registry ``reingress_to`` rule, which must see the whole config so a
        shard that doesn't own the loopback still validates (and still rejects a typo)."""
        if self.all_loopback_inbound is not None:
            return self.all_loopback_inbound
        return frozenset(
            name for name, ic in self.inbound.items() if ic.spec.type is ConnectorType.LOOPBACK
        )

    def passthrough_inbounds(self) -> Mapping[str, bool]:
        """Every pass-through (PT) inbound in the deployment, NAME -> its ``deployed`` flag — the
        pinned unfiltered map when this is one engine shard's filtered view, else derived from this
        graph's own inbounds. The source the shard filter pins from, and the key for the PT backend
        gate: a shard that owns no PT but Sends into a sibling's still writes PT children."""
        if self.all_pt_inbound is not None:
            return self.all_pt_inbound
        return {
            name: ic.deployed
            for name, ic in self.inbound.items()
            if ic.spec.type is ConnectorType.PT
        }

    def inbound_messages_days(self) -> Mapping[str, int]:
        """Every inbound's explicit ``messages_days`` override in the deployment (#34, ADR 0027), NAME
        -> days, 0 = keep forever, an inheriting inbound omitted: the pinned unfiltered map when this
        is one engine shard's filtered view, else derived from this graph's own inbounds. Why it
        spans the deployment: the ``all_inbound_messages_days`` field comment."""
        if self.all_inbound_messages_days is not None:
            return self.all_inbound_messages_days
        return {
            ic.name: ic.messages_days
            for ic in self.inbound.values()
            if ic.messages_days is not None
        }

    def add_inbound(self, conn: InboundConnection) -> None:
        _require_connection_name(conn, "inbound connection")
        self._add(self.inbound, conn.name, conn, "inbound connection")

    def add_outbound(self, conn: OutboundConnection) -> None:
        _require_connection_name(conn, "outbound connection")
        self._add(self.outbound, conn.name, conn, "outbound connection")

    def add_router(self, name: str, fn: RouterFn) -> None:
        self._add(self.routers, name, fn, "router")

    def add_handler(self, name: str, fn: HandlerFn, accepts: HandlerAccepts | None = None) -> None:
        self._add(self.handlers, name, fn, "handler")
        if accepts is not None:
            # _add on `handlers` already rejected a duplicate name, so this can't collide.
            self.handler_accepts[name] = accepts

    def add_reference(self, spec: ReferenceSpec) -> None:
        # BACKLOG #6613: SQL Server pads a trailing space when it compares a set name (the `state`
        # comment in store/sqlserver.py's _SCHEMA says why), so a set renamed from `npi` to `npi `
        # across a reload would share the old set's stored rows there, where SQLite and Postgres
        # keep them apart. This refusal comes first, so case_twins' trailing-space fold no longer
        # sees a reference set name. Postgres text cannot hold U+0000, and no backend stores a
        # surrogate code point. Refused on every backend, as SetState refuses such a key. A name
        # that is not a string is left to graph_problems, as before.
        if isinstance(spec.name, str):
            if spec.name.endswith(" "):
                raise WiringError(
                    f"reference set {spec.name!r}: a set name must not end with a space"
                )
            if "\x00" in spec.name:
                raise WiringError(
                    f"reference set {spec.name!r}: a set name must not contain U+0000 (NUL)"
                )
            if has_lone_surrogate(spec.name):
                raise WiringError(
                    f"reference set {spec.name!r}: a set name must not contain a surrogate code"
                    " point (U+D800..U+DFFF)"
                )
        self._add(self.references, spec.name, spec, "reference set")

    def add_lookup(self, spec: DatabaseLookupSpec) -> None:
        self._add(self.lookups, spec.name, spec, "database lookup")

    def add_fhir_lookup(self, spec: FhirLookupSpec) -> None:
        # The same rule inbound and outbound names pass (BACKLOG #1107). A lookup name is rendered in
        # its audit records and refusals, and a name holding a space, ":" or "=" is partly scrubbed by
        # the log filters there, which leaves the record unable to name its declaration.
        if not is_connection_name(spec.name):
            raise WiringError(
                f"invalid fhir lookup name {spec.name!r}: a lookup name must match "
                f"{CONNECTION_NAME_PATTERN}"
            )
        self._add(self.fhir_lookups, spec.name, spec, "fhir lookup")

    @staticmethod
    def _add(table: dict[str, Any], name: str, value: Any, kind: str) -> None:
        if name in table:
            raise WiringError(f"duplicate {kind} name: {name!r}")
        table[name] = value

    def validate(self, *, allow_empty: bool = False) -> None:
        """Raise ``WiringError`` on the FIRST problem :meth:`graph_problems` reports.

        ``allow_empty`` suppresses the empty-graph rule and nothing else. Only ``messagefoundry
        check --allow-empty-config`` passes it (BACKLOG #1648); ``serve`` and the engine reload
        never do, so an empty graph is refused on every path that would run it.
        """
        problem = next(self.graph_problems(allow_empty=allow_empty), None)
        if problem is not None:
            raise WiringError(problem)

    @property
    def declares_no_connections(self) -> bool:
        """True when this graph would receive and send nothing (BACKLOG #1648).

        The predicate on its own, because it has two readers that must not drift: the load-time rule
        in :meth:`graph_problems`, and ``Engine.reload_detail``'s POST-shard-filter check, which is
        a genuinely different moment (the filter can empty a graph the loader already passed) and
        raises its own message naming the directory. Widening the rule must move both, so it lives
        in one place even though the two messages deliberately differ.
        """
        return not self.inbound and not self.outbound

    def graph_problems(self, *, allow_empty: bool = False) -> Iterator[str]:
        """Every static problem in this graph, as human-readable messages, in report order.

        The SINGLE rule list behind both validators (BACKLOG #1656). It **yields** rather than
        raising because the two callers have deliberately different contracts: :meth:`validate`
        stops at the first problem (the loader has nothing to hand the engine), while
        :func:`validate_config` collects them all so an editor can show the full set at once.
        A new rule belongs here, not in either caller — and so do the message strings, which
        ``tests/test_wiring.py`` asserts by substring on both paths.
        """
        # An empty graph is a config the operator can start and watch do nothing: no listener binds,
        # no destination drains, and every surface reports a healthy engine (BACKLOG #1648). The
        # predicate is inbound AND outbound — deliberately the WIDER of the two shapes already in the
        # tree, matching Engine.reload_detail — so an outbound-only config (a half-built graph, or one
        # shard's slice viewed unfiltered) is still accepted here rather than newly refused.
        if not allow_empty and self.declares_no_connections:
            yield (
                "config declares no connections — no inbound and no outbound connection is "
                "declared, so this graph would receive and send nothing; declare one, or run "
                "'messagefoundry-toolkit init' to scaffold a starter config"
            )
        # Before the other rules: some read the same literals laxly, and validate raises only the
        # first problem, so a symptom would hide the bad literal (vault BACKLOG #3234).
        yield from self.bool_literal_problems()
        # A module can set an env() on reingress_to / reply_from after the declaration refused one;
        # build-check skips a deployed=False connection, so this is what refuses it there (#5966).
        directions: tuple[tuple[Literal["inbound", "outbound"], Mapping[str, Any]], ...] = (
            ("inbound", self.inbound),
            ("outbound", self.outbound),
        )
        for direction, table in directions:
            for cname, conn in table.items():
                problem = _unnamed_connection_ref_problem(conn.spec.settings, direction)
                if problem is not None:
                    yield f"{direction} connection {cname!r}: {problem}"
        for _rename_kind, attribute, kind in CASE_TWIN_TABLES:
            for first, second in case_twins(getattr(self, attribute)):
                yield (
                    f"duplicate {kind} name: {second!r} differs only in case, width or trailing "
                    f"spaces from {first!r}, and "
                    "a SQL Server store column that compares without case would read the records "
                    "naming the two as one"
                )
        for conn in self.inbound.values():
            if conn.router not in self.routers:
                yield f"inbound connection {conn.name!r} references unknown router {conn.router!r}"
        # An `accepts=` predicate keyed to no handler would silently never run (ADR 0084): the router
        # filter looks the predicate up BY handler name, so an orphan is dead code that reads as an
        # armed filter. Fail closed at load/`check` time. (add_handler cannot produce one; a registry
        # assembled by hand — a rebuild that drops a handler, a test — can.)
        for hname, pred in self.handler_accepts.items():
            if hname not in self.handlers:
                yield f"accepts= predicate declared for unknown handler {hname!r}"
                continue
            try:
                _check_accepts_predicate(hname, pred)
            except WiringError as exc:
                yield str(exc)
        yield from self.encoding_problems()
        yield from self.dialling_pin_problems()
        for port, first, second in self.port_collisions():  # low-13
            yield f"inbound connections {first!r} and {second!r} both bind port {port}"

    def dialling_pin_problems(self) -> list[str]:
        """A ``tls_ca_pin`` on a connection that dials out, whose hop never reads ``tls_ca_file``
        (vault BACKLOG #2371). Such a pin reads as pinned while nothing checks it.

        Here and not in the factories: a SMART or OAuth2 token hop, which reads the CA, is composed
        onto a spec after its factory returns. The reasons are those of ``unread_ca_reason`` in
        ``auth/trust_anchors.py``. Literal values only, as :meth:`encoding_problems` judges every
        ``env()`` reference but an inbound encoding's: an ``env()`` value reads as unknown, and the
        check after resolution refuses it then."""
        from messagefoundry.auth.trust_anchors import (
            unread_ca_flags_refused,
            unread_ca_reason,
            unread_pin_message,
        )

        dialling = [
            ("outbound connection", c.name, c.spec.settings) for c in self.outbound.values()
        ]
        dialling += [
            ("inbound connection", c.name, c.spec.settings)
            for c in self.inbound.values()
            if c.spec.type is ConnectorType.REMOTEFILE
        ]
        dialling += [("fhir lookup", s.name, s.settings) for s in self.fhir_lookups.values()]
        problems: list[str] = []
        for kind, name, settings in dialling:
            if settings.get("tls_ca_pin") is None or not settings.get("tls_ca_file"):
                continue
            if unread_ca_flags_refused(settings):
                # The strict read in unread_ca_reason may raise on it, ending validate_config's
                # collection; bool_literal_problems names the literal. The skip covers all four
                # flags, read or not, so an unread-CA problem here shows once the literal is fixed.
                continue
            if (unread := unread_ca_reason(settings)) is not None:
                problems.append(unread_pin_message(f"{kind} {name!r}:", unread))
        return problems

    def port_collisions(self) -> list[tuple[int, str, str]]:
        """Inbound listeners that bind a shared literal port on overlapping interfaces, as
        ``(port, first, colliding)`` tuples.

        Caught statically so a duplicate port surfaces at validate/``check`` time naming both
        connections, instead of aborting the whole engine with a bare bind ``OSError`` (review low-13).
        Registry-only (no service settings here): the interface is the per-connection ``bind_address``
        — two listeners that override it to *different* explicit interfaces don't collide, while the
        common case (both inheriting ``[inbound].bind_host``) still does. Only listener types bind a
        port, and only an ``int`` literal is checkable (an ``EnvRef`` port resolves per environment —
        the runner's :func:`inbound_binding_conflicts` covers those, plus the reserved API port, at
        start/reload). A ``deployed=False`` inbound (#233, ADR 0111) is excluded: it never binds, so it
        cannot collide — see :func:`resolve_listener_binding`, which excludes it on the resolved path.
        A ``port = 0`` listener is skipped too (:data:`_EPHEMERAL_PORT`)."""
        bindings = [
            _Binding(conn.name, _normalize_bind_host(conn.bind_address), port)
            for conn in self.inbound.values()
            if conn.deployed
            and conn.spec.type in _LISTEN_TYPES
            and isinstance((port := conn.spec.settings.get("port")), int)
            and not isinstance(port, bool)
        ]
        return [(a.port, a.label, b.label) for a, b in _binding_conflicts(bindings)]

    def bool_literal_problems(self) -> list[str]:
        """A literal on a boolean setting that is neither a ``bool`` nor ``None`` (vault BACKLOG
        #3234). A connector reads most flags with ``bool()`` or plain truthiness, so a code-first
        ``persistent="false"`` or ``tls_allow_expired="no"`` would read as True; ``connections.toml``
        already refuses a quoted value there (``_check_setting_types``).

        Refused, never read: a factory's own body and the pre-resolve readers have read the literal
        by now, so turning it into a bool here would split one setting into two readings, and a
        refused graph never runs. Here and not only in the factories, because a ``with_*`` composer
        writes its ``enabled`` flag onto a spec after its factory returns, a ``FhirLookup`` already
        registered. ``inbound()``/``outbound()`` refuse a connection's literals at declaration, and
        at least ``MLLP``, ``DICOM``, ``DICOMweb`` and ``Http`` refuse a non-bool literal on the
        flag that a check of their own would read first, when that check runs
        (:func:`refuse_bool_literals`), as ``Ftp`` refuses its ``tls``, ``None`` included, by its
        own check; this pass sees the rest, a lookup's and a composer's
        included. ``None`` passes where the setting has one default on every factory: there an
        explicit ``None`` is that default to ``bool_setting`` (vault BACKLOG #3230). It is refused on
        a composer's flag, whose reader takes ``None`` as off while the composer's own default is on,
        and on a setting with no single default. ``env()`` references are read strictly once
        resolved (:func:`resolve_env_settings`). The value is withheld.

        Only a graph that is validated sees this, as the loader's is. A :class:`Registry` built in
        code and handed straight to a runner, or settings changed after the load, meet the same
        rule at the builds :func:`refuse_bool_literals` names."""
        problems: list[str] = []
        try:
            for kind, name, settings, _deployed in self.settings_carriers():
                problems.extend(
                    f"{kind} {name!r}: {bad}" for bad in _bool_literal_problems_in(settings)
                )
        except WiringError as exc:  # a factory whose annotations do not resolve; report, not raise
            return [str(exc)]
        return problems

    def settings_carriers(self) -> Iterator[tuple[str, str, Mapping[str, Any], bool]]:
        """Every declaration that carries transport settings, as ``(kind, name, settings,
        deployed)``: each inbound and outbound connection, database lookup, FHIR lookup and
        reference set's source. A reader that must see them all reads this rather than keeping its
        own copy, so a table added here reaches each of them (:meth:`bool_literal_problems`,
        :meth:`_declared_encodings`, ``anchor._iter_settings_values``).

        ``deployed`` is the #233 / ADR 0111 flag. Only a connection has one; a lookup, a FHIR lookup
        and a reference set are always ``True``, there being no declared-but-not-deployed state for
        them."""
        for name, ic in self.inbound.items():
            yield _INBOUND_ENCODING_KIND, name, ic.spec.settings, ic.deployed
        for name, oc in self.outbound.items():
            yield "outbound connection", name, oc.spec.settings, oc.deployed
        for name, lk in self.lookups.items():
            yield "database lookup", name, lk.settings, True
        for name, fl in self.fhir_lookups.items():
            yield "fhir lookup", name, fl.settings, True
        for name, ref in self.references.items():
            yield "reference set", name, ref.source.settings, True

    def env_resolution_problems(self, values: Mapping[str, Any]) -> list[str]:
        """One message per deployed settings carrier whose ``env()`` references do not resolve
        against ``values``, by :func:`resolve_env_settings`, which names keys and settings and never
        a value. A ``deployed=False`` connection is skipped, as the engine never builds one. So is a
        reference set: the engine and ``check``'s build check let one with an unresolved source
        through, and only that set's sync fails.

        For the offline ``validate``, ``graph`` and ``dryrun`` given ``--env`` (vault BACKLOG #5554).
        It is not the build check: no connector is constructed, so a problem only a build finds,
        such as an egress refusal, is still ``check --env``'s. Each owner is named as the engine's
        refusals name it (:mod:`messagefoundry.connection_names`)."""
        problems: list[str] = []
        for kind, name, settings, deployed in self.settings_carriers():
            if not deployed or kind == "reference set":
                continue
            connection: str | None = None
            if kind == _INBOUND_ENCODING_KIND:
                connection = inbound_record_name(name)
            elif kind == "outbound connection":
                connection = name
            elif kind == "fhir lookup":
                connection = fhir_lookup_record_name(name)
            try:
                resolve_env_settings(settings, values, connection=connection)
            except WiringError as exc:
                problems.append(f"{kind} {name!r}: {exc}")
        return problems

    def encoding_problems(self) -> list[str]:
        """Human-readable messages for declared ``encoding`` values naming no usable text codec.

        Caught statically, naming the connection and withholding the offending string, the way
        :meth:`port_collisions` catches a duplicate port before it becomes a bare bind ``OSError``
        (see the section comment above for the runtime failure this pre-empts).

        **Literal names only**, exactly like :meth:`port_collisions`, with one refusal that needs no
        value. An :func:`env` reference on an outbound connection, a lookup or a reference set is
        skipped **deliberately, not by oversight**: it carries no value here (``resolve_env_settings``
        needs the instance's environment values and :func:`validate_config` is handed only a
        directory). It is **deferred rather than unchecked** (BACKLOG #1767):
        :func:`resolved_encoding_problems` probes it inside ``build_check_registry``, where the
        environment values exist, beside the second pass :func:`inbound_binding_conflicts` already runs
        for ``env()`` ports. :meth:`encoding_census` keeps deferred and unchecked apart, because they
        are not the same promise.

        **An :func:`env` reference on an INBOUND connection is refused** (BACKLOG #2431), deployed or
        not, from Python config and ``connections.toml`` alike, and whatever its ``content_type``.
        The ingress text decode reads the inbound's own settings, where the reference is never
        resolved, so a text inbound would refuse every message. A binary inbound never text-decodes;
        it is refused too, so the rule does not turn on a second setting. Nothing is resolved to
        refuse it, so ADR 0111 holds, and the message names the reference's key, never a value. An
        inbound encoding is set per environment by editing the connection.

        **``None`` is accepted on an inbound connection only**, whose decode reads it as "not
        declared" and falls back to ``utf-8`` (:func:`~messagefoundry.transports.framing.
        declared_encoding`). Elsewhere it is refused (BACKLOG #2431): at least most outbound
        connectors and the FHIR lookup read the value as the codec name itself, so a ``None`` there
        would fail every send. Not every reader would (the remote-file destination reads it as
        ``utf-8``), so the message asks for a codec name rather than predicting a failure.

        **A ``deployed=False`` connection is checked HERE and nowhere else — the split is deliberate
        (BACKLOG #1767, owner ruling 2026-09-18), and the old blanket claim above it no longer holds.**
        A literal is read straight off the graph, so a not-deployed connection's typo'd codec name is
        still caught: declaring a feed not-deployed does not make a typo'd codec name correct, and the
        ``inbound -> router`` check above treats a not-deployed connection the same way. **The resolved
        pass cannot follow it there.** Resolving an ``env()`` value on a not-deployed connection is what
        ADR 0111 forbids on every path, ``messagefoundry check`` included, so that stance now holds of
        a LITERAL encoding name and of an inbound's ``env()`` reference, which is refused unresolved,
        and NOT of any other ``env()`` reference. A reader who takes the literal half
        as covering both will read the resolved pass as a bug; it is the accepted cost of the ruling.
        (``port_collisions`` excludes a not-deployed connection for a reason that does not apply
        here — it never binds, so it genuinely cannot collide.)"""
        problems: list[str] = []
        for kind, name, value, _deployed in self._declared_encodings():
            inbound = kind == _INBOUND_ENCODING_KIND
            if isinstance(value, EnvRef):
                if inbound:
                    problems.append(
                        f"{kind} {name!r}: encoding is the environment reference {value.key!r}, and "
                        f"an inbound encoding must be a literal codec name such as 'utf-8', "
                        f"'latin-1' or 'cp1252', because the inbound decode never resolves an "
                        f"env() reference — set it per environment by editing the connection"
                    )
                # Otherwise spelled out rather than swallowed: probing an EnvRef raises TypeError,
                # and a try/except wide enough to catch that could not tell it from a real failure.
                continue
            if value is None:
                if not inbound:
                    problems.append(
                        f"{kind} {name!r}: encoding is None, and outside an inbound connection it "
                        f"must be a codec name such as 'utf-8', 'latin-1' or 'cp1252'"
                    )
                continue  # on an inbound, an explicit "not declared": the decode falls back to utf-8
            if not isinstance(value, str):
                # A literal such as `encoding = 1252` or `true`. An encoding must be a codec NAME, a
                # string. A number is ambiguous: the run-time rule stringifies it, and some numbers
                # then name a real codec (1252 reads as cp1252, 8859 as iso8859-1, 437 as cp437)
                # while others name none, so what it decodes with would depend on that accident. It
                # is refused here, whatever str() would make of it (BACKLOG #2431). The type is
                # named so the operator is not sent hunting a misspelling.
                problems.append(
                    f"{kind} {name!r}: encoding is a {type(value).__name__}, not a codec name "
                    f"string; a number or other non-string value is ambiguous, so write the name "
                    f"quoted, such as 'utf-8', 'latin-1' or 'cp1252'"
                )
                continue
            if not _is_text_codec(value):
                # The literal is config-module text, which a load error does not quote (BACKLOG
                # #3765 item 1): the connection names where to look, and the value is withheld.
                problems.append(
                    f"{kind} {name!r}: encoding is not a Python text codec (value withheld) — "
                    f"every message would fail at decode/encode; use a codec name such as "
                    f"'utf-8', 'latin-1' or 'cp1252'"
                )
        return problems

    def encoding_census(self) -> tuple[int, int, int]:
        """Declared ``encoding`` values, as ``(checked, deferred, unchecked)``.

        A pass that examined **nothing** and one that examined everything and found it good both
        return no problems, so these counts are what tell them apart. Three populations, held apart
        because they carry three different promises (BACKLOG #1767) and collapsing the last two is
        the exact false-green BACKLOG #1613 built this census against:

        * ``checked`` — a value judged right here by :meth:`encoding_problems`: a literal codec name
          is probed, any other literal is refused but ``None`` on an inbound, and an :func:`env` ref
          on an inbound connection is refused whatever its value (BACKLOG #2431).
        * ``deferred`` — an :func:`env` ref on a DEPLOYED entry other than an inbound. Not probed here;
          :func:`resolved_encoding_problems` probes it inside ``build_check_registry``, which has the
          environment values. The word is *deferred* and not *checked* because that pass can be
          absent: ``messagefoundry check`` SKIPs its ``build-check`` line on a bare config dir with no
          ``messagefoundry.toml``, and that line says so itself. *Deferred* is therefore a promise
          about WHERE the value is probed, never that a value exists to probe — a ref with no value at
          all is counted here and reported by the missing-value path instead, whose one gap
          :func:`resolved_encoding_problems` names.
        * ``unchecked`` — nothing probes it on any path. The population this bucket exists for is an
          :func:`env` ref on a ``deployed=False`` outbound connection, whose values ADR 0111 forbids
          resolving.

        The three are derived from the total, so no entry can fall into a silent fourth bucket. Only a
        connector type with no ``encoding`` argument at all is in none of them — every other factory
        writes its ``utf-8`` default into ``settings``, so leaving the argument off still counts as
        checked."""
        declared = list(self._declared_encodings())
        checked = sum(
            1
            for kind, _n, value, _d in declared
            if not isinstance(value, EnvRef) or kind == _INBOUND_ENCODING_KIND
        )
        deferred = sum(
            1
            for kind, _n, value, deployed in declared
            if isinstance(value, EnvRef) and deployed and kind != _INBOUND_ENCODING_KIND
        )
        return checked, deferred, len(declared) - checked - deferred

    def _declared_encodings(self) -> Iterator[tuple[str, str, Any, bool]]:
        """``(kind, name, value, deployed)`` for every registry entry whose settings carry an
        ``encoding``.

        Every settings-bearing table (:meth:`settings_carriers`), because an unusable codec name is a
        property of the setting and not of the direction it is read in. ``deployed`` is carried so
        :func:`resolved_encoding_problems` can honour it without re-deriving it per table."""
        for kind, name, settings, deployed in self.settings_carriers():
            if "encoding" in settings:
                yield kind, name, settings["encoding"], deployed


# --- declaration API (writes to the registry being loaded) -------------------

_active: Registry | None = None


def _active_registry() -> Registry:
    if _active is None:
        raise WiringError(
            "inbound/outbound/router/handler must be declared in a config module loaded "
            "via load_config()"
        )
    return _active


def accepted_cleartext_hops(registry: Registry) -> list[tuple[str, str]]:
    """Every connection that DECLARES ``cleartext_accepted``, as ``(name, reason)`` (ADR 0153).

    The SINGLE reader of the accepted set, shared by ``messagefoundry check``'s ``cleartext-accepted``
    surface and by the API's ``GET /security/posture`` loosening registry, so the two can never report
    different sets. Sorted by connection name for a stable, diffable list.

    It walks **both** connection tables that can cross a declared cleartext hop: ``outbound`` and
    ``fhir_lookups``. The lookups are not optional coverage — the read executor honours the declaration
    for a PHI-bearing read hop, so omitting them here would let a live cleartext hop cross while every
    visibility surface reported the accepted set as empty. Lookup names are prefixed ``fhir_lookup:``
    because they live in a separate namespace and could otherwise collide with an outbound's name.

    Pure — it reads the loaded graph and touches nothing else. It lives HERE, beside the ``Registry`` it
    reads, rather than in ``checks`` or ``api``, so neither of those has to import the other: the
    acceptance is connection-scoped by construction, which is exactly why the settings-scoped
    ``security_loosenings`` takes the resolved NAMES rather than a graph."""
    out = [
        (oc.name, oc.cleartext_reason or "(none recorded)")
        for oc in registry.outbound.values()
        if _declares(oc.cleartext_accepted)
    ]
    # A lookup's typed fields, not its settings: the read executor trusts only the typed declaration
    # (wiring_runner._fhir_lookup_settings strips a raw key), so this reports exactly what crosses.
    out.extend(
        (fhir_lookup_record_name(spec.name), spec.cleartext_reason or "(none recorded)")
        for spec in registry.fhir_lookups.values()
        if spec.cleartext_accepted
    )
    return sorted(out)


@dataclass(frozen=True)
class AttestedHop:
    """One declaration that attests its hop secure, as :func:`attested_secure_hop_records` reads it.

    ``refused`` is its own field, never text in ``reason`` (vault BACKLOG #3139). An earlier draft
    appended a mark to the reason, and an author could then write the mark into a live reason and
    make a hop the engine crosses read as refused. ``name`` and ``reason`` are the author's raw text,
    so a renderer must escape and quote them; ``reason`` is ``None`` when none was recorded."""

    name: str
    reason: str | None
    refused: bool


# The field types Source and Destination declare for their cleartext and revocation pairs, so the
# hop report reads a value set past the factory exactly as the build's model does: a lax bool flag
# and a reason that must be a str (or None).
_LAX_BOOL: Final = TypeAdapter(bool)
_MODEL_REASON: Final = TypeAdapter(str | None)


def read_lax_flag(value: object, where: str, key: str) -> bool:
    """``value`` read as the typed models read a declaration flag: pydantic's lax ``bool``, so a
    false spelling such as ``"off"`` or ``b"false"`` is ``False`` (vault BACKLOG #5286).

    A value that lax ``bool`` refuses is a :class:`WiringError` naming ``where`` and ``key``, never
    the value: pydantic's own error quotes its input, so it is raised after the handler ends,
    with neither a cause nor a context."""
    try:
        return _LAX_BOOL.validate_python(value)
    except ValidationError:
        pass
    raise WiringError(f"{where}: {key} must be a boolean")


def _declares(flag: object) -> bool:
    """Whether a connection's typed declaration flag is set, for a report. A report lists a flag
    lax ``bool`` reads as true, as :func:`read_lax_flag` reads it and the build and the settings
    mirror honour it, and does not list one it reads as false, so a falsy string such as ``"no"``
    is not listed (vault BACKLOG #5286). ``None`` is not listed, as
    :func:`attested_secure_hop_records` reads it. Every other value lax ``bool`` refuses is listed
    although the build refuses it, because a report fails toward listing (vault BACKLOG #2232)."""
    if flag is None:
        return False
    try:
        return _LAX_BOOL.validate_python(flag)
    except ValidationError:
        return True


def _attested_reason_text(value: object) -> str | None:
    """The text of an attestation reason for a report, or ``None`` when none was recorded.

    A reason written past the factory may be any value. An ``env()`` reference is named by its key,
    never its default, and any other non-string, a list holding an ``env()`` included, is named by
    its type only, so no default or ``repr`` reaches ``check`` output (vault BACKLOG #3139). Only
    ``None`` and an empty string count as no reason, so a falsy wrong type such as ``0`` is still
    named as a wrong type."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        return value
    if _is_nested_envref(value):
        return _envref_label(value)
    return f"(not a string: {type(value).__name__})"


def attested_secure_hop_records(registry: Registry) -> list[AttestedHop]:
    """Every declaration that ATTESTS its hop secure (``tls_hop_attested``), sorted by name.

    The one walk behind :func:`attested_secure_hops` and ``messagefoundry check``'s
    ``tls-hop-attested`` line, so the two can never list different sets. Owner ruling 2026-09-24.

    It walks every carrier a hop gate reads the attestation from, and reads each one where its gate
    does: the typed field on an inbound or outbound connection (``_source_config`` / ``_dest_config``
    refuse the keys in their transport settings), and the settings of a ``FhirLookup``, a
    ``DatabaseLookup`` and a ``DatabaseRef`` reference source, whose executors read those settings. Names
    other than an outbound's are prefixed with their table, because each table is its own namespace.

    It fails toward listing (vault BACKLOG #2232). Every carrier is listed unless its flag is ``None``
    or ``False``, so a value the report cannot read, such as an ``env()`` reference written into a
    lookup's settings after its factory ran, is listed rather than missed. The build check, start
    and each reference sync refuse that declaration (:func:`refuse_unresolved_hop_flags`), but this
    report can run without them, so such an entry has ``refused`` set rather than read as a hop the
    engine crosses (vault BACKLOG #3139).

    Pure: it reads the loaded graph and touches nothing else."""

    def _listed(flag: object) -> bool:
        return flag is not None and flag is not False

    def _refused(name: str, settings: Mapping[str, Any], accepted: bool) -> bool:
        try:
            refuse_unresolved_hop_flags(settings, name)
            refuse_bool_literals(settings, name)
            # A FhirLookup's typed cleartext_accepted with an attestation written into its settings
            # is refused by the lookup settings builder, so it is marked too.
            _refuse_attested_and_accepted(name, True, accepted)
        except WiringError:
            return True
        return False

    def _typed_refused(
        settings: Mapping[str, Any],
        attested: bool,
        reason: str | None,
        *,
        accepted: object = False,
        cleartext_reason: object = None,
        revocation: object = False,
        revocation_reason: object = None,
    ) -> bool:
        # What _source_config and _dest_config refuse on a connection's declarations: a raw
        # declaration key or a non-bool literal in its transport settings, the cleartext and
        # revocation pairs the Source
        # and Destination validators check, then the typed attestation by the settings carriers'
        # own rule above (the flag type, a missing, blank or control-character reason, and the
        # attested-plus-accepted pair). Such an entry is a hop the engine never builds, however it
        # got past the factory.
        #
        # The cleartext and revocation values are read the way those models read them: each flag
        # is a lax pydantic bool and each reason a pydantic str. So an int 1 or the string "false"
        # is the flag the typed Source or Destination holds, the build builds it and it is no
        # refusal, and a reason of another type is refused as the model refuses it, never passed to
        # the pair rule's .strip(). The mark answers only "does the build refuse this hop". The
        # flags go through read_lax_flag, the reader _dest_config's settings mirror uses too, so a
        # string "false" reads unset in both (vault BACKLOG #5286).
        try:
            refuse_raw_declarations(settings, "")
            refuse_bool_literals(settings, "")
            accepted_flag = read_lax_flag(accepted, "", "cleartext_accepted")
            _check_cleartext_acceptance(
                accepted_flag, _MODEL_REASON.validate_python(cleartext_reason)
            )
            _check_revocation_attestation(
                read_lax_flag(revocation, "", "tls_revocation_attested"),
                _MODEL_REASON.validate_python(revocation_reason),
            )
        except (WiringError, ValueError):
            return True
        pair = {"tls_hop_attested": attested, "tls_hop_attested_reason": reason}
        return _refused("", pair, accepted_flag)

    out = [
        AttestedHop(
            inbound_record_name(ic.name),
            _attested_reason_text(ic.tls_hop_attested_reason),
            _typed_refused(
                ic.spec.settings,
                ic.tls_hop_attested,
                ic.tls_hop_attested_reason,
                revocation=ic.tls_revocation_attested,
                revocation_reason=ic.tls_revocation_attested_reason,
            ),
        )
        for ic in registry.inbound.values()
        if _listed(ic.tls_hop_attested)
    ]
    out += [
        AttestedHop(
            oc.name,
            _attested_reason_text(oc.tls_hop_attested_reason),
            _typed_refused(
                oc.spec.settings,
                oc.tls_hop_attested,
                oc.tls_hop_attested_reason,
                accepted=oc.cleartext_accepted,
                cleartext_reason=oc.cleartext_reason,
                revocation=oc.tls_revocation_attested,
                revocation_reason=oc.tls_revocation_attested_reason,
            ),
        )
        for oc in registry.outbound.values()
        if _listed(oc.tls_hop_attested)
    ]
    hop_carriers: list[tuple[str, Mapping[str, Any], bool]] = [
        *(
            (fhir_lookup_record_name(s.name), s.settings, s.cleartext_accepted)
            for s in registry.fhir_lookups.values()
        ),
        *((db_lookup_record_name(s.name), s.settings, False) for s in registry.lookups.values()),
        *(
            (reference_record_name(r.name), r.source.settings, False)
            for r in registry.references.values()
        ),
    ]
    out += [
        AttestedHop(
            name,
            _attested_reason_text(settings.get("tls_hop_attested_reason")),
            _refused(name, settings, accepted),
        )
        for name, settings, accepted in hop_carriers
        if _listed(settings.get("tls_hop_attested"))
    ]
    return sorted(out, key=lambda hop: hop.name)


def attested_secure_hops(registry: Registry) -> list[tuple[str, str]]:
    """Every declaration that ATTESTS its hop secure, as ``(name, reason)``.

    The sibling of :func:`accepted_cleartext_hops`, and the same contract: the SINGLE reader behind
    ``security_loosenings()`` and ``GET /security/posture``, built on
    :func:`attested_secure_hop_records`, which ``messagefoundry check``'s ``tls-hop-attested`` line
    reads, so the three can never report different sets. Owner ruling 2026-09-24.

    A name and a reason are shown with their control characters escaped, so a newline written past
    every factory cannot split a line (vault BACKLOG #3139). Whether the build check refuses an
    entry is not in this pair; read :attr:`AttestedHop.refused` for that."""
    return [
        (scrub_control_chars(hop.name), scrub_control_chars(hop.reason or "(none recorded)"))
        for hop in attested_secure_hop_records(registry)
    ]


#: What :func:`_peer_label` says when an address does not parse as scheme, host and port. It is fixed
#: text, so an address the label cannot read is never echoed, since that address may hold a secret.
_WITHHELD_PEER = "(peer address withheld: it did not parse as a host and port)"

#: A DNS name or IPv4 address, or a bracketed IPv6 literal. No ``%``: an encoded ``@`` or ``:`` in
#: the host is how a userinfo hides from a parser that looks only for the literal characters.
_HOST = re.compile(r"[a-z0-9._-]+|\[[0-9a-f:.]+\]")
_PORT = re.compile(r"[0-9]{1,5}")
#: A SQL Server ``server`` value that is not a URL authority: an optional ``tcp:`` prefix, a host, an
#: optional ``\INSTANCE`` and an optional ``,port``. Tried only when the URL parse refuses the value.
_SQL_SERVER = re.compile(
    r"(?:tcp:)?([A-Za-z0-9._-]+(?:\\[A-Za-z0-9_$-]+)?)(?:,([0-9]{1,5}))?", re.IGNORECASE
)


def _split_address(text: str) -> tuple[str, str, str] | None:
    """``(scheme, host, port)`` from one address, scheme and port possibly empty, or ``None``.

    ``urlsplit`` is the one URL parser here (``tests/test_security_static.py``), so this label and
    the egress host check agree on what the host is. A value with no ``://`` is parsed as a bare
    authority, which is what a scheme-less ``user:password@proxy:3128`` is. The userinfo is dropped,
    and so are the path, query and fragment. An ``@`` after the authority returns ``None``: that is
    either an ``@`` in a query or a credential holding an unencoded ``/``, ``?`` or ``#``, and in the
    second case the "host" a parser finds is the head of the credential. A value with no scheme must
    be a bare authority, so any path, query or fragment on it returns ``None`` too.

    Whitespace or a control character anywhere returns ``None`` before parsing, because ``urlsplit``
    silently deletes tab, CR and LF: ``host\\tSECRET`` would otherwise parse as one host name."""
    text = text.strip()
    if any(c.isspace() or not c.isprintable() for c in text):
        return None
    has_scheme = "://" in text
    try:
        parts = urllib.parse.urlsplit(text if has_scheme else "//" + text)
        port = parts.port
    except ValueError:  # a malformed IPv6 literal, or a port that is not a number in range
        return None
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    tail = parts.path + parts.query + parts.fragment
    if "@" in tail or (tail and not has_scheme) or not _HOST.fullmatch(host):
        return None
    return parts.scheme, host, "" if port is None else str(port)


def _bare_ipv6(text: str) -> str | None:
    """``[addr]`` for a bare IPv6 literal, which a ``host`` setting may hold and a socket accepts, but
    which no authority parse can read (its colons look like a port). A zone ID (``%...``) is refused:
    ``ip_address`` accepts almost any text after the ``%`` and hands it back unchanged."""
    if "%" in text:
        return None
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return f"[{addr}]" if addr.version == 6 else None


def _peer_label(settings: Mapping[str, Any]) -> str:
    """A peer label that cannot carry a secret: scheme, host and port, and nothing else.

    It reads the ``url`` if there is one, else ``host`` or ``server`` with its ``port``, else says
    ``"(unknown peer)"``. Three keys because the connectors use three: ``url`` (Rest/FHIR/Soap),
    ``host`` (MLLP/DICOM/Ftp) and ``server`` (Database, which is also the ``[egress].allowed_db``
    allowlist key). The labels reach ``GET /security/posture`` and ``messagefoundry check`` output.

    **Built up from parsed parts, never cut down from the configured string** (BACKLOG #1182). The
    label this replaced masked only the password half of a URL's userinfo, so a key-only userinfo, a
    scheme-less ``user:password@proxy``, a secret in a webhook path and a query credential all went
    through, and an ``@`` in a query was read as a userinfo. Here userinfo, path, query and fragment
    are never copied, and an address that does not parse renders as :data:`_WITHHELD_PEER`, never as
    itself. An unresolved :class:`EnvRef` renders as ``env(<key>)``: the key, never the value. A
    ``port`` setting is appended only when the address carries none, and only when it is a number or
    an ``env()`` reference."""
    raw_port = settings.get("port")
    if isinstance(raw_port, EnvRef):
        port_setting = f"env({raw_port.key})"
    else:
        port_setting = str(raw_port) if _PORT.fullmatch(str(raw_port)) else ""
    for key in ("url", "host", "server"):
        raw = settings.get(key)
        if raw is None or raw == "":
            continue
        if isinstance(raw, EnvRef):
            scheme, host, port = "", f"env({raw.key})", ""
        elif key != "url" and (v6 := _bare_ipv6(str(raw))):
            scheme, host, port = "", v6, ""
        elif parsed := _split_address(str(raw)):
            scheme, host, port = parsed
        elif key == "server" and (sql := _SQL_SERVER.fullmatch(str(raw).strip())):
            scheme, host, port = "", sql.group(1), sql.group(2) or ""
        else:
            return _WITHHELD_PEER
        if key != "url" and not port:
            port = port_setting
        # A database ``server`` joins its port as the DSN does (``SERVER=host,port``), however the
        # operator spelled it; every other address uses ``host:port``.
        sep = "," if key == "server" else ":"
        label = f"{host}{sep}{port}" if port else host
        return f"{scheme}://{label}" if scheme else label
    return "(unknown peer)"


def expiry_relaxed_hops(registry: Registry) -> list[tuple[str, str]]:
    """Every connection that declares ``tls_allow_expired``, as ``(name, peer)`` (#129 / ADR 0094,
    surfaced by #333): every outbound, and the inbound REMOTEFILE pollers.

    The sibling of :func:`accepted_cleartext_hops`, and the same contract: the SINGLE reader, so
    ``messagefoundry check``, ``security_loosenings()`` and ``GET /security/posture`` can never report
    different sets. Sorted by connection name for a stable, diffable list.

    The flag lands in the connection's ``spec.settings`` dict (the outbound factories that take it
    include ``MLLP``/``Rest``/``FHIR``/``DICOM``/``Soap``/``Ftp``/``Tcp``/``X12``) rather than in a typed
    ``OutboundConnection`` field like ``cleartext_accepted``, so this reads the dict.

    **Inbound too.** ``Ftp()`` is a source factory as well, and a REMOTEFILE poller dials out over
    FTPS through the same context, which honours the flag. Inbound names are prefixed ``inbound:``.
    Only that inbound type is walked: an MLLP or HTTP listener verifies a client, and its context
    never reads the flag. Like the outbound arm, this lists what is DECLARED, so a plain-FTP poller
    or an outbound with TLS off that sets the flag is listed though nothing is relaxed there.
    CORRECTED (ASVS 12.3.2 re-read review, 2026-10-01): this read *"Outbound only, and that is a fact
    about the graph ... no inbound factory takes it"*, which was false for that poller, so an expired
    certificate it accepted was logged at construction and listed nowhere. ``FhirLookup`` exposes
    ``verify_tls`` but no ``tls_allow_expired``; whoever adds it there must extend this function.

    Pure — it reads the loaded graph and touches nothing else."""
    out = [
        (oc.name, _peer_label(oc.spec.settings))
        for oc in registry.outbound.values()
        if oc.spec.settings.get("tls_allow_expired")
    ]
    out.extend(
        (inbound_record_name(ic.name), _peer_label(ic.spec.settings))
        for ic in registry.inbound.values()
        if ic.spec.type is ConnectorType.REMOTEFILE and ic.spec.settings.get("tls_allow_expired")
    )
    return sorted(out)


def _declares_hostname_check_off(settings: Mapping[str, Any]) -> bool:
    """Whether a connection's settings turn ``tls_check_hostname`` off, or might.

    An ``env()`` reference counts, because it is unresolved here and could resolve to false: a
    reader that skipped it would miss exactly the hop whose value nobody can read in the config. The
    construction WARNING names the resolved value either way."""
    # An explicit None or an empty string is the default, on, as bool_setting reads it (vault
    # BACKLOG #3230). Any other value counts when bool() reads it as false, without raising, as
    # before bool_setting turned strict (vault BACKLOG #3234), so this lists at least the hops that
    # read listed. That is a deliberate second reading beside bool_setting's: the connectors refuse
    # a non-bool where they read the key, and a Registry build refuses one, but the settings dict
    # stays mutable after the build, so this reader can still meet one and must not raise on it.
    value = settings.get("tls_check_hostname")
    if isinstance(value, EnvRef):
        return True
    return value is not None and not (isinstance(value, str) and value == "") and not bool(value)


def hostname_unchecked_hops(registry: Registry) -> list[tuple[str, str]]:
    """Every connection that declares ``tls_check_hostname=false``, as ``(name, peer)`` (ASVS 12.3.2).

    The sibling of :func:`expiry_relaxed_hops`, on the same contract: the SINGLE reader, so
    ``messagefoundry check``, ``security_loosenings()`` and ``GET /security/posture`` can never report
    different sets. Sorted by name.

    The flag keeps the chain check and drops the name check, so any certificate that chains to the
    hop's trust anchor is accepted whatever host it names. At least the ``MLLP``, ``Tcp``, ``X12``,
    ``Email`` and ``Direct`` factories take it, and it can also be a ``connections.toml``
    ``[settings]`` key.
    ``Ftp()`` does not take it, but the FTPS context honours it from a hand-built ``ConnectionSpec``,
    and that is why this reads the settings dict of EVERY connection rather than a factory list. Inbound is walked too, because a REMOTEFILE
    poller dials out over FTPS; inbound names are prefixed ``inbound:``, as
    :func:`revocation_attested_hops` prefixes them.

    It lists what is DECLARED, including on a hop whose TLS is off, where the flag is inert, and
    including an ``env()`` value it cannot resolve. Over-reporting an inert flag is the safe
    direction for a register whose job is to show what an operator loosened. Pure."""
    out = [
        (oc.name, _peer_label(oc.spec.settings))
        for oc in registry.outbound.values()
        if _declares_hostname_check_off(oc.spec.settings)
    ]
    out.extend(
        (inbound_record_name(ic.name), _peer_label(ic.spec.settings))
        for ic in registry.inbound.values()
        if _declares_hostname_check_off(ic.spec.settings)
    )
    return sorted(out)


def query_credential_hops(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """Every outbound and ``FhirLookup`` whose ``url`` carries a credential-like query parameter, as
    ``(name, parameter names)`` (ASVS 14.2.1). Lookup names are prefixed ``fhir_lookup:``.

    The single reader, on the contract of :func:`expiry_relaxed_hops`, so ``messagefoundry check``,
    ``security_loosenings()`` and ``GET /security/posture`` cannot disagree on a literal ``url``;
    on an ``env()`` one they read the values each has, as below. Sorted by name. The
    second element is the parameter NAMES only, comma-joined, from
    :func:`~messagefoundry.secretscrub.credential_query_params`; a value never leaves this function.

    A credential in the query rides the request line, so the partner's and every proxy's access log
    holds it. ``refuse_url_credentials`` refuses a credential in the userinfo, because that shape
    never authenticated anything; a query credential does authenticate, and some partner APIs take
    it nowhere else, so it is reported rather than refused, except where
    ``transports.egress.warn_url_query_credentials`` says a build refuses it.

    An ``env()`` URL is resolved with :func:`resolve_env_settings`, the build's own resolution and
    the one ``transports.egress.warn_url_query_credentials_before_build`` applies, against
    ``env_values`` (the live posture route passes the runner's). A key the values do not hold, or
    no values at all, falls back to its literal ``default=`` (vault BACKLOG #3766 item 15); one with
    neither is not read. A ``deployed=False`` outbound with an ``env()`` URL is skipped, as the
    DATABASE and ECH readers skip one: its values are never resolved and it is never built (ADR
    0111 AC-1). It touches nothing but the graph and the values, except that resolving runs an
    ``env()`` URL's operator ``cast``, as the build does. The cast runs synchronously in the
    caller's thread, so ``GET /security/posture`` runs each one on the event loop, once per request
    (vault BACKLOG #3766 item 46). An outbound whose type is in
    ``transports.egress.URL_QUERY_REFUSED_DESTINATIONS`` is left off: its build refuses any url
    query (vault BACKLOG #5358), so the hop never exists."""
    from messagefoundry.transports.egress import URL_QUERY_REFUSED_DESTINATIONS

    out: list[tuple[str, str]] = []
    for name, settings in (
        *(
            (oc.name, oc.spec.settings)
            for oc in registry.outbound.values()
            if not _dark_env_setting(oc, "url")
            and oc.spec.type not in URL_QUERY_REFUSED_DESTINATIONS
        ),
        *((fhir_lookup_record_name(s.name), s.settings) for s in registry.fhir_lookups.values()),
    ):
        url = _resolved_setting(settings, "url", None, env_values or {})
        if isinstance(url, str) and (names := credential_query_params(url)):
            out.append((name, ", ".join(names)))
    return sorted(out)


#: The note :func:`path_form_fhir_updates` gives a connection whose ``update_url_form``,
#: ``interaction``, ``conditional`` or a Bundle entry list is an ``env()`` reference it could not
#: resolve.
#: ``GET /security/posture`` keeps only names, so it marks such a name with this text rather than
#: state the connection takes the path form.
UNRESOLVED_UPDATE_URL_FORM = "possibly: an env() value this reading could not resolve"


def path_form_fhir_updates(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """Every outbound ``FHIR()`` connection that sets ``update_url_form="path"``, or may, as
    ``(name, note)`` (vault BACKLOG #2550, #2571).

    The single reader of that set, on the contract of :func:`expiry_relaxed_hops`: ``messagefoundry
    check`` reads it, and so does ``GET /security/posture`` for the ``update_url_form`` entry of
    ``security_loosenings()`` (vault BACKLOG #2571). Any later surface must read it too, so they
    apply one rule. Sorted by name.

    The path form puts each message's resource id in the request URL, which owner ruling R3 (ASVS
    14.2.1) keeps out of it by default. It is an interoperability relaxation for a server with no
    ``transaction`` interaction, reported rather than refused, as ``tls_allow_expired`` is.

    The note is empty for a connection that takes the path form. An ``env()`` value of
    ``update_url_form``, ``interaction``, ``conditional`` or a Bundle entry list is resolved against
    ``env_values`` when the caller has them, as the build resolves it. The live posture route passes the runner's, and
    ``check`` passes none, so the two can name different sets. A connection with a value this cannot
    resolve is listed with :data:`UNRESOLVED_UPDATE_URL_FORM` rather than left off, so a value
    nobody can read in the config counts as a possible loosening, never as none. At least these are
    left off: a connection whose resolved values rule the path form out (another form, writes
    that are not updates, or Bundle entry lists that are set, which the build refuses with the path
    form), and a ``deployed=False`` connection whose ``update_url_form`` is an ``env()``, as
    :func:`ech_cleartext_sidecar_hops` skips one: its values are never resolved and it is never
    built (ADR 0111 AC-1). A not-deployed connection with a literal path form is read with no
    values, so an ``env()`` beside it marks it possibly.

    It reads the loaded graph and ``env_values`` and writes nothing, but resolving an ``env()``
    runs that reference's ``cast``, as the build does."""
    out: list[tuple[str, str]] = []
    for oc in registry.outbound.values():
        if oc.spec.type != ConnectorType.FHIR:
            continue
        settings = oc.spec.settings
        if _dark_env_setting(oc, "update_url_form"):
            continue
        # A not-deployed connection's values are never resolved (ADR 0111 AC-1), so none are read
        # for it: a literal path form beside an env() interaction or conditional is named possibly.
        values = env_values if oc.deployed else None
        form = _resolved_setting(settings, "update_url_form", "transaction", values)
        # FhirDestination's own read: an unset or empty value is the transaction form.
        if form is not _UNRESOLVED and str(form or "transaction") != "path":
            continue
        kind = _resolved_setting(settings, "interaction", "create", values)
        cond = _resolved_setting(settings, "conditional", None, values)
        # A list this cannot resolve rules nothing out; one that resolves to None is unset.
        lists = [
            _resolved_setting(settings, key, None, values)
            for key in ("allowed_entry_methods", "allowed_entry_types")
        ]
        lists_set = any(value is not None and value is not _UNRESOLVED for value in lists)
        if _path_form_ruled_out(kind, cond, lists_set):
            continue  # the build refuses the path form here, so no update is ever sent in it
        unresolved = any(value is _UNRESOLVED for value in (form, kind, cond, *lists))
        out.append((oc.name, UNRESOLVED_UPDATE_URL_FORM if unresolved else ""))
    return sorted(out)


def path_form_fhir_updates_without_if_match(registry: Registry) -> list[tuple[str, str]]:
    """Every path-form ``FHIR()`` update that declares no ``If-Match``, as ``(name, note)`` (vault
    BACKLOG #2570).

    The single reader of that set, on the contract of :func:`path_form_fhir_updates`, whose list it
    narrows. Sorted by name.

    A plain ``interaction="update"`` sends ``PUT {base}/{ResourceType}/{id}`` with no ``If-Match``
    header. Only ``conditional="if-match"`` adds one, from the resource's ``meta.versionId``. A server
    that requires ``If-Match`` on update would refuse the plain request, and the message would
    dead-letter. ``docs/CONNECTIONS.md``, "Vendor compatibility and the path-form opt-in", records one
    vendor that documents the requirement, and is where the sourcing for it stops.

    A connection is named when all three hold: it takes the path form, or may, its ``conditional`` is
    not ``if-match``, and its static ``headers`` carry no ``If-Match`` key in any letter case.

    **The note says what this reader cannot see.** A Handler can stamp ``If-Match`` per message when
    ``dynamic_headers`` is on, and no load-time reader can know whether it does. An
    ``update_url_form``, a ``conditional`` or a ``headers`` table written as one ``env()`` reference
    is unresolved here. Each case is still named, with the reason in the note, so the set is
    "declares none", never "sends none".

    There is no vendor setting to read, so this cannot tell which server a connection points at. It is
    an inventory for review, not a verdict.

    Pure: it reads the loaded graph and touches nothing else."""
    out: list[tuple[str, str]] = []
    for name, possible in path_form_fhir_updates(registry):
        settings = registry.outbound[name].spec.settings
        conditional = settings.get("conditional")
        if conditional == "if-match":
            continue
        unread = f"{possible}; " if possible else ""
        if isinstance(conditional, EnvRef):
            unread += "its conditional is an env() reference, which check does not resolve; "
        headers = settings.get("headers")
        # The whole table as one reference, the only shape `_reject_envref_headers` lets through.
        if isinstance(headers, EnvRef):
            unread += "its headers are an env() reference, which check does not resolve; "
        elif isinstance(headers, Mapping) and any(
            str(key).lower() == "if-match" for key in headers
        ):
            continue
        dynamic = settings.get("dynamic_headers")
        if isinstance(dynamic, EnvRef):
            stamped = "dynamic_headers is an env() reference, which check does not resolve"
        elif dynamic:
            stamped = "dynamic_headers is on, so a Handler may stamp If-Match per message"
        else:
            stamped = "dynamic_headers is off, so no Handler can add one"
        out.append((name, unread + stamped))
    return out


def revocation_attested_hops(registry: Registry) -> list[tuple[str, str]]:
    """Every connection that declares ``tls_revocation_attested``, as ``(name, reason)`` (ADR 0173).

    The SINGLE reader of the attested set, on the same contract as :func:`accepted_cleartext_hops`, so
    ``messagefoundry check``, ``security_loosenings()`` and ``GET /security/posture`` can never report
    different sets. Sorted by name for a stable, diffable list.

    The attestation says a revocation-checking PKI covers the hop OUTSIDE the engine, so the posture-
    keyed revocation refusal is lifted wherever it would apply there. That suppression is logged as a
    WARNING with the reason where it happens, and a log line is not the surface anyone queries later
    -- this is. It lists what is DECLARED, not only hops where a refusal was actually lifted.

    It walks **all three** tables the pair is authorable on: ``inbound`` (an mTLS listener, the
    ``check_inbound_revocation`` refusal, or an FTPS poller, the ``RevocationHopGuard`` its
    constructor runs, BACKLOG #2193), ``outbound`` (the ``RevocationHopGuard``) and
    ``fhir_lookups`` (a lookup's https read and the SMART token hop it signs in to). All three carry
    it as typed fields, like ``cleartext_accepted``, and this reads those fields: a copy in a
    ``FhirLookupSpec``'s
    ``settings`` dict is never trusted, because the executor strips it. Names are prefixed
    ``inbound:`` and ``fhir_lookup:`` because those are separate namespaces that could otherwise
    collide with an outbound's name.

    Pure -- it reads the loaded graph and touches nothing else."""
    out: list[tuple[str, str]] = [
        (oc.name, oc.tls_revocation_attested_reason or "(none recorded)")
        for oc in registry.outbound.values()
        if _declares(oc.tls_revocation_attested)
    ]
    out.extend(
        (inbound_record_name(ic.name), ic.tls_revocation_attested_reason or "(none recorded)")
        for ic in registry.inbound.values()
        if _declares(ic.tls_revocation_attested)
    )
    # Typed fields, as for cleartext_accepted: the executor strips a raw key (BACKLOG #2050).
    out.extend(
        (
            fhir_lookup_record_name(spec.name),
            spec.tls_revocation_attested_reason or "(none recorded)",
        )
        for spec in registry.fhir_lookups.values()
        if spec.tls_revocation_attested
    )
    return sorted(out)


#: The note :func:`ech_cleartext_sidecar_hops` gives a connection whose ``ech_egress`` or
#: ``ech_sidecar`` is an ``env()`` reference it could not resolve. ``GET /security/posture`` keeps
#: only names, so it marks such a name with this text rather than state the hop is cleartext.
UNRESOLVED_ECH_SIDECAR = "possibly: an env() value this reading could not resolve"


def ech_cleartext_sidecar_hops(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """Every outbound that sends through an ECH sidecar at an ``http://`` URL, as ``(name, note)``
    (ADR 0139).

    The single reader of that set, on the contract of :func:`path_form_fhir_updates`:
    ``messagefoundry check`` and the ``ech_sidecar`` entry of ``security_loosenings()`` read it.
    Sorted by name. What the hop carries is stated once, in ``docs/SECURITY-LOOSENING.md``.

    It decides each connection with the build's own rules, imported lazily for the one-way rule:
    the connector types ``transports.base`` lets take ``ech_egress`` (every other one refuses it at
    build), ``transports.rest.ech_sidecar_url_from_settings``, so a sidecar the build refuses
    (off-host, a bad scheme) is not listed, and ``ech_sidecar_is_cleartext``, the rule the
    construction WARNING applies. It reads only those two keys, so a connection the build refuses
    for another reason, such as a ``proxy_url`` beside ``ech_egress``, can still be listed.

    An ``env()`` value is resolved against ``env_values`` when the caller has them, as the build
    resolves it (the live posture route passes the runner's). One it cannot resolve is listed with
    :data:`UNRESOLVED_ECH_SIDECAR` rather than left off, unless the other key alone already rules
    the hop out. A ``deployed=False`` connection with an ``env()`` value is skipped, as the
    DATABASE readers skip one: its values are never resolved and it is never built (ADR 0111 AC-1).

    Pure: it reads the loaded graph and touches nothing else."""
    from messagefoundry.transports.base import _ECH_ROUTING_DESTINATIONS
    from messagefoundry.transports.rest import (
        ech_sidecar_is_cleartext,
        ech_sidecar_url_from_settings,
    )

    out: list[tuple[str, str]] = []
    for oc in registry.outbound.values():
        if oc.spec.type not in _ECH_ROUTING_DESTINATIONS:
            continue
        settings = oc.spec.settings
        if _dark_env_setting(oc, "ech_egress", "ech_sidecar"):
            continue
        egress = _resolved_setting(settings, "ech_egress", None, env_values)
        sidecar = _resolved_setting(settings, "ech_sidecar", None, env_values)
        # As the build reads it, strictly (vault BACKLOG #6092): a value that is not True, such as
        # the string "false", is a connection the build refuses or routes direct, so no hop.
        if egress is not True and egress is not _UNRESOLVED:
            continue
        if sidecar is _UNRESOLVED:
            out.append((oc.name, UNRESOLVED_ECH_SIDECAR))
            continue
        try:
            resolved = ech_sidecar_url_from_settings({"ech_egress": True, "ech_sidecar": sidecar})
        except ValueError:
            continue  # the build refuses this sidecar, so no hop to it is ever made
        if resolved is None or not ech_sidecar_is_cleartext(resolved):
            continue
        note = UNRESOLVED_ECH_SIDECAR if egress is _UNRESOLVED else "an http:// sidecar"
        out.append((oc.name, note))
    return sorted(out)


#: The note :func:`listener_trusted_proxy_hops` gives a listener whose ``trusted_proxies`` is an
#: ``env()`` value it could not resolve. Short, since the posture entry shows it beside the name and
#: its text says what a name marked possibly means.
UNRESOLVED_LISTENER_PROXIES = "possibly"


def listener_trusted_proxy_hops(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """Every inbound ``Http()`` listener that trusts ``X-Forwarded-For`` from a listed proxy, as
    ``(name, note)`` (BACKLOG #5525).

    The single reader of that set, on the contract of :func:`ech_cleartext_sidecar_hops`:
    ``GET /security/posture`` reads it for the ``listener_trusted_proxies`` entry of
    ``security_loosenings()``, which the ``posture_loosened`` alert and the start's audit row read
    too. Sorted by name.

    Any non-empty list is named, a single proxy address included. A listed proxy may key the
    failed-attempt budget on any address it writes, so each client behind it holds its own
    per-peer budget, and the global budget is then the only bound on guessing across them; the
    ``[api]`` list names only ranges because there a single proxy changes no budget. The note is
    ``"range"`` where an entry covers more than one address, since every host inside it is trusted
    as a proxy, and empty otherwise. An ``env()`` value is resolved against ``env_values`` as the
    build resolves it; one this cannot resolve is named with :data:`UNRESOLVED_LISTENER_PROXIES`,
    never left off. A ``deployed=False`` listener with an ``env()`` value is skipped, as
    :func:`ech_cleartext_sidecar_hops` skips one, since its values are never resolved. A value the
    build would refuse is skipped too: no listener is built from it."""
    from messagefoundry.config.listener_proxies import trusted_proxy_networks

    out: list[tuple[str, str]] = []
    for ic in registry.inbound.values():
        if ic.spec.type != ConnectorType.HTTP:
            continue
        if _dark_env_setting(ic, "trusted_proxies"):
            continue
        value = _resolved_setting(ic.spec.settings, "trusted_proxies", None, env_values)
        if value is _UNRESOLVED:
            out.append((ic.name, UNRESOLVED_LISTENER_PROXIES))
            continue
        try:
            networks = trusted_proxy_networks(value)
        except ValueError:
            continue  # the build refuses this list, so no listener reads it
        if networks:
            ranged = any(network.num_addresses > 1 for network in networks)
            out.append((ic.name, "range" if ranged else ""))
    return sorted(out)


#: Opens the reason :func:`unverified_generic_db_hops` gives for a hop whose ``env()`` dialect it
#: could not resolve. ``GET /security/posture`` keeps only names, so it marks such a name with this
#: text rather than state the hop is generic.
POSSIBLY_GENERIC_DB_HOP = "possibly generic: dialect is an unresolved env() reference"

#: The generic-hop reason when ``odbc_driver`` is an ``env()`` reference the reader cannot resolve,
#: so its driver family is unknown, and at least one family the engine places would count the mode
#: set (BACKLOG #5053). Where none would, the hop gets the reason every family gives instead.
UNRESOLVED_DRIVER_REASON = "possibly delegated: odbc_driver is an unresolved env() reference"

#: Opens the reason :func:`refused_generic_db_drivers` gives for an ``odbc_driver`` off the
#: generic dialect's driver allowlist, which the build refuses (BACKLOG #5041).
REFUSED_DRIVER_REASON = "refused at build: odbc_driver is not one the generic dialect accepts"

#: Opens the reason :func:`refused_generic_db_drivers` gives when ``odbc_driver`` is an ``env()``
#: reference it cannot resolve, so whether the build refuses it is unknown (BACKLOG #5041).
UNRESOLVED_REFUSED_DRIVER_REASON = "possibly refused: odbc_driver is an unresolved env() reference"


def _db_dialect(settings: Mapping[str, Any], env_values: Mapping[str, Any] | None) -> str | None:
    """A DATABASE connection's dialect in lower case, or ``None`` when it is an ``env()`` reference
    this reader cannot resolve.

    The build resolves the reference with :func:`resolve_env_settings` against the running instance's
    values, so a reader handed those values resolves it the same way, default included. With no
    values, or a key the values do not hold and no default, the answer is ``None``: a reader must not
    guess an arm, since each arm reads the same settings differently."""
    dialect = _resolved_setting(settings, "dialect", "sqlserver", env_values)
    return None if dialect is _UNRESOLVED else str(dialect).lower()


def _dark_env_dialect(conn: InboundConnection | OutboundConnection) -> bool:
    """Whether ``conn`` is ``deployed=False`` with an ``env()`` dialect, which both DATABASE readers
    skip before :func:`_db_dialect` can resolve it.

    ADR 0111 AC-1: a not-deployed connection's ``env()`` values are never resolved on any path, so an
    operator's ``cast`` never runs for it, and the engine never builds it. Skipped rather than read as
    unresolved, so neither reader lists a connection that is not built because of a value it never
    reads. A not-deployed connection with a literal dialect resolves nothing and is read as before."""
    return _dark_env_setting(conn, "dialect")


def _dark_env_setting(conn: InboundConnection | OutboundConnection, *keys: str) -> bool:
    """Whether ``conn`` is ``deployed=False`` and any of ``keys`` is an ``env()`` reference, which
    the graph readers skip before resolving it (vault BACKLOG #3766 item 31): at least the DATABASE,
    ECH, FHIR path-form, listener-proxy and query-credential ones.

    ADR 0111 AC-1: a not-deployed connection's ``env()`` values are never resolved on any path, so
    an operator's ``cast`` never runs for it, and the engine never builds it."""
    if conn.deployed:
        return False
    settings = conn.spec.settings
    return any(isinstance(settings.get(key), EnvRef) for key in keys)


def odbc_hops(registry: Registry) -> list[tuple[str, str, str | None, str | None]]:
    """Entries of the graph that open an ODBC connection, as ``(kind, record name, dialect,
    driver)``, for ``messagefoundry verify``'s ``host.odbc`` and ``host.ciphers`` rows (BACKLOG
    #3803 R3).

    Kept beside the factories that write the settings it reads, so the verifier does not re-derive
    them. The entries are each deployed ``DATABASE`` connection, on either dialect, each
    database-backed reference set and each database lookup; the last two are always on the
    ``sqlserver`` preset. ``dialect`` is that preset or ``generic``, in lower case, and ``driver``
    the ``odbc_driver`` setting as written, the factories' ``ODBC Driver 18 for SQL Server`` when
    unset; either is ``None`` when it is an ``env()`` reference, read with no values. Which driver
    a name is, and so which TLS the hop takes, is the caller's to judge. A connection that is not
    deployed is left out, since the engine never builds it (ADR 0111). A connection is named by its
    record name, as the other readers here name it, so an inbound and an outbound of one name stay
    apart. The connections come first, then the reference sets, then the lookups, each by name."""

    # Imported lazily: messagefoundry.transports imports this module at its top level.
    from messagefoundry.transports.db_endpoint import SQLSERVER_DEFAULT_DRIVER

    def driver(settings: Mapping[str, Any]) -> str | None:
        value = _resolved_setting(settings, "odbc_driver", SQLSERVER_DEFAULT_DRIVER, None)
        return None if value is _UNRESOLVED else str(value)

    connections = [
        (
            "DATABASE connection",
            record_name(conn.name),
            _db_dialect(conn.spec.settings, None),
            driver(conn.spec.settings),
        )
        for record_name, table in (
            (_outbound_record_name, registry.outbound),
            (inbound_record_name, registry.inbound),
        )
        for conn in table.values()
        if conn.spec.type is ConnectorType.DATABASE and conn.deployed
    ]
    connections.sort(key=lambda hop: hop[1])
    references = [
        ("DatabaseRef reference set", name, "sqlserver", driver(ref.source.settings))
        for name, ref in sorted(registry.references.items())
        if ref.source.kind == "database"
    ]
    lookups = [
        ("DatabaseLookup", name, "sqlserver", driver(spec.settings))
        for name, spec in sorted(registry.lookups.items())
    ]
    return [*connections, *references, *lookups]


def unverified_generic_db_hops(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """The generic-ODBC ``DATABASE`` connections the TLS classifier flags, as
    ``(name, reason)`` (#66 / ADR 0092 amendment, surfaced by #333).

    On ``dialect='generic'`` MessageFoundry cannot introspect an arbitrary driver's TLS posture, so the
    posture-keyed weakened-TLS refusal does not apply and TLS is delegated to the operator's own driver
    keyword. ADR 0092 accepted that exemption on the strength of ONE mitigation — construction logs it —
    and a log line emitted once at startup is not the surface anyone queries three months later. This is
    that surface for the hops the classifier flags only. A hop whose mode it cannot judge is logged at
    DEBUG and listed on no surface, so this is not an inventory of delegated hops.

    The exemption itself is narrower since BACKLOG #1178: a hop this function reports is also refused at
    connector construction on an enforcing instance off-loopback, through the shared cleartext-hop
    authority. This lists what that classifier flags, not every delegated hop: one whose mode value
    counts for its driver family (see ``transports.database._sets_tls_mode``) and is outside the
    no-TLS deny-list is absent. A mode counts only on the keyword the family placed from
    ``odbc_driver`` reads, and for psqlODBC and MySQL only at that family's own spellings, so a mode
    keyword the named driver does not read is flagged and listed (BACKLOG #5053). A hop whose
    ``odbc_driver`` is off the generic driver allowlist is not: the build refuses it on every
    posture, so it is no TLS loosening, and :func:`refused_generic_db_drivers` lists it (BACKLOG
    #5041). An unresolved ``env()`` driver is still listed here. A blank, padded or non-string mode value is
    flagged and listed too. A hop can appear here and still be crossed legitimately, on-box or
    under a declared attestation or acceptance, so never read it as "who is crossing in the clear".

    It walks **both** connection tables, unlike :func:`accepted_cleartext_hops`: a ``DatabasePoll``
    inbound crosses the same hop in the same dialect with the same credential in the same DSN, so
    reading only ``outbound`` would report a live unenforced hop as absent. Inbound names are prefixed
    ``inbound:`` because the two tables are separate namespaces and a name could otherwise collide.

    A ``dialect`` given as ``env()`` is resolved against ``env_values`` when the caller has them, as
    the build resolves it, so the live posture route lists such a hop only when it resolves to
    generic. With no values (``messagefoundry check`` reads the graph alone) the hop is read as
    possibly generic, and its reason opens with :data:`POSSIBLY_GENERIC_DB_HOP` and names the
    reference's key, never its value. Comparing the reference's text with ``generic`` would never
    match, and would leave off every surface a hop the build then gates or, on a non-enforcing
    instance, builds with only a WARNING. A ``deployed=False`` connection with an ``env()`` dialect is
    skipped before anything is resolved (ADR 0111 AC-1, :func:`_dark_env_dialect`).

    ``registry.lookups`` is deliberately NOT walked, and the reason is a property of the code rather
    than a scoping choice: neither ``DatabaseLookup`` nor ``DatabaseRef`` takes a ``dialect`` or
    ``odbc_params`` parameter, and the ADR 0010 read executor calls ``_build_dsn`` directly, so a live
    lookup is SQL-Server-only and keeps that preset's posture-keyed refusal. Stated here so that giving
    a lookup the generic dialect later cannot silently escape this reader — whoever adds it must extend
    this function.

    The classification is :func:`~messagefoundry.transports.database.generic_odbc_tls_unenforced` — the
    same predicate the construction WARNING uses, imported here rather than restated, so this reader and
    that log line can never disagree. Imported lazily inside the function: ``config`` must not take a
    module-import dependency on ``transports`` (the one-way rule), and this reader runs on operator
    surfaces, never on the hot path.

    Pure — it reads the loaded graph and touches nothing else."""
    from messagefoundry.transports.database import (
        generic_odbc_tls_unenforced,
        generic_odbc_tls_unenforced_unread,
    )
    from messagefoundry.transports.db_endpoint import generic_driver_family

    def unenforced(settings: Mapping[str, Any], *, deployed: bool) -> str | None:
        dialect = _db_dialect(settings, env_values)
        if dialect is not None and dialect != "generic":
            return None
        params = settings.get("odbc_params") or {}
        if not isinstance(params, Mapping):
            return None
        # The classifier reads the driver family from odbc_driver (BACKLOG #5053), resolved as the
        # dialect is. An unresolved one places no family, so the hop is listed, the safe direction
        # for an advisory list, under a reason that says the name was not read.
        # A not-deployed connection's env() values are never resolved (ADR 0111 AC-1), so its
        # env() driver stays unread; a no-TLS value beside it is still reported.
        driver = _resolved_setting(settings, "odbc_driver", None, env_values if deployed else None)
        # Possibly delegated only where some family would clear the params: a hop at risk on
        # every driver keeps the reason they all give.
        reason: str | None
        if driver is _UNRESOLVED:
            reason = generic_odbc_tls_unenforced_unread(params) or UNRESOLVED_DRIVER_REASON
        elif generic_driver_family(driver) is None:
            # BACKLOG #5041: the build refuses this driver on every posture and no declaration
            # lifts that, so it is not a TLS loosening; refused_generic_db_drivers lists it.
            return None
        else:
            reason = generic_odbc_tls_unenforced(params, driver=driver)
        if reason is None or dialect is not None:
            return reason
        # Unresolved: read as possibly generic rather than as not generic. A SQL Server value would
        # make the entry a false alarm, the safe direction for an advisory list, and the reason opens
        # with POSSIBLY_GENERIC_DB_HOP so a surface that keeps only names can still say so.
        key = settings["dialect"].key
        return f"{POSSIBLY_GENERIC_DB_HOP} (env({key})); if it is generic, {reason}"

    out: list[tuple[str, str]] = []
    for record_name, table in (
        (_outbound_record_name, registry.outbound),
        (inbound_record_name, registry.inbound),
    ):
        for conn in table.values():
            if conn.spec.type is not ConnectorType.DATABASE or _dark_env_dialect(conn):
                continue
            reason = unenforced(conn.spec.settings, deployed=conn.deployed)
            if reason is not None:
                out.append(
                    (record_name(conn.name), f"{reason} ({_peer_label(conn.spec.settings)})")
                )
    return sorted(out)


def refused_generic_db_drivers(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """The generic-ODBC ``DATABASE`` connections whose ``odbc_driver`` is off the generic dialect's
    driver allowlist, as ``(name, reason)`` (BACKLOG #5041, which replaced BACKLOG #5163's
    advisory list of the same hops).

    The build refuses such a name, at least at connector construction and so at ``messagefoundry
    check``'s required ``build-check``, and the ``[egress].allowed_db`` check refuses it too. This
    is the graph's view of the same decision, through the same classifier,
    :func:`~messagefoundry.transports.db_endpoint.generic_driver_family`, imported lazily for the
    one-way rule. A literal generic dialect with a literal name off the list is refused where it
    is declared (:func:`_reject_unlisted_generic_driver`), so what this lists is a hop with an
    ``env()`` dialect or driver, which only the build resolves.

    Read as :func:`unverified_generic_db_hops` reads the graph: both connection tables, inbound
    names prefixed ``inbound:``; an ``env()`` dialect resolved against ``env_values`` when given and
    otherwise read as possibly generic; a ``deployed=False`` connection with an ``env()`` dialect
    skipped (ADR 0111 AC-1). An ``env()`` ``odbc_driver`` is resolved as that function resolves
    it, never on a ``deployed=False`` connection, and one left unresolved is listed as possibly
    refused, naming the reference's key and never its value: the build resolves it, and refuses
    it unless it resolves to a name on the allowlist. ``registry.lookups`` is not walked, for the
    reason that function gives: ``DatabaseLookup`` and ``DatabaseRef`` take no dialect.

    Pure -- it reads the loaded graph and touches nothing else."""
    from messagefoundry.transports.db_endpoint import generic_driver_family

    def refused(settings: Mapping[str, Any], *, deployed: bool) -> str | None:
        dialect = _db_dialect(settings, env_values)
        if dialect is not None and dialect != "generic":
            return None
        raw_driver = settings.get("odbc_driver")
        # ADR 0111 AC-1: a not-deployed connection's env() values are never resolved, so its
        # env() driver stays unread and is listed as such, as unverified_generic_db_hops lists it.
        driver = _resolved_setting(settings, "odbc_driver", None, env_values if deployed else None)
        # Only an env() reference resolves to _UNRESOLVED, so raw_driver has a key to name.
        if driver is _UNRESOLVED and isinstance(raw_driver, EnvRef):
            reason = (
                f"{UNRESOLVED_REFUSED_DRIVER_REASON} (env({raw_driver.key})); the build refuses "
                "it unless it resolves to a driver on the allowlist"
            )
        elif generic_driver_family(driver) is not None:
            return None
        else:
            reason = REFUSED_DRIVER_REASON
        if dialect is not None:
            return reason
        key = settings["dialect"].key
        return f"{POSSIBLY_GENERIC_DB_HOP} (env({key})); if it is generic, {reason}"

    out: list[tuple[str, str]] = []
    for record_name, table in (
        (_outbound_record_name, registry.outbound),
        (inbound_record_name, registry.inbound),
    ):
        for conn in table.values():
            if conn.spec.type is not ConnectorType.DATABASE or _dark_env_dialect(conn):
                continue
            reason = refused(conn.spec.settings, deployed=conn.deployed)
            if reason is not None:
                # The server alone: the generic string never sends the ``port`` setting, so the
                # label must not print its 1433 default as the endpoint.
                peer = _peer_label({"server": conn.spec.settings.get("server")})
                out.append((record_name(conn.name), f"{reason} ({peer})"))
    return sorted(out)


#: The two ``auth`` values that are a DELEGATED identity rather than an unchanging credential, on the
#: SQL Server preset: Windows Integrated (a machine/gMSA principal) and Entra ID. Kept beside the reader
#: that spends it and matched against the SAME vocabulary
#: :func:`~messagefoundry.transports.database._build_dsn` dispatches on, so the classification and the
#: DSN can never disagree about what "sql" means.
_DELEGATED_DB_AUTH = frozenset({"integrated", "entra"})


def static_credential_db_hops(
    registry: Registry, *, env_values: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """Every declared DATABASE hop that authenticates with an UNCHANGING credential, as
    ``(name, reason)`` (BACKLOG #1182, ASVS 13.2.1).

    The SINGLE reader of the static-credential database set, on the same contract as
    :func:`accepted_cleartext_hops`, :func:`expiry_relaxed_hops` and :func:`unverified_generic_db_hops`,
    so ``messagefoundry check`` and any later surface cannot disagree. Sorted by name for a stable,
    diffable list.

    **This is an INVENTORY, not a gate, and the distinction is the point.** ASVS 13.2.1 asks that
    backend communications use individual service accounts, short-term tokens or certificates rather
    than unchanging credentials. Nothing here refuses anything: a hop this function names may be
    entirely legitimate, and a site that has no managed-identity option on a given database has no
    compliant answer to move to. Read it as "which database hops present a static credential", never as
    "which hops are misconfigured". It is the DATABASE ARM of the engine-wide reader,
    :func:`messagefoundry.config.static_credentials.static_credential_hops`, which every surface calls
    instead of this one; the opt-in refusal that reads the wide set is
    ``[security].require_nonstatic_credentials``, off by default (owner decision 2026-09-23).

    **It walks FOUR tables, because there are four database-hop factories and the ledger named two.**
    ``Database()`` lands in ``outbound``; ``DatabasePoll()`` lands in ``inbound`` and crosses the same
    hop with the same credential in the same DSN; ``DatabaseLookup()`` lands in ``lookups`` (the ADR
    0010 ``db_lookup`` read pool); and ``DatabaseRef()`` lands in ``references`` as a ``"database"``
    source, which the reference sync dials on its own refresh cadence. Names are prefixed per table
    (``inbound:``, ``db_lookup:``, ``reference:``) because those are separate namespaces that could
    otherwise collide, exactly as ``accepted_cleartext_hops`` prefixes ``fhir_lookup:``.

    **The store hop is NOT here, and that is a fact about where it lives rather than a scoping choice.**
    ``[store]`` is service settings, not a graph entry, so its own precondition —
    :meth:`~messagefoundry.config.settings.StoreSettings.managed_identity_precondition`, gated by the
    opt-in ``[store].require_managed_identity`` — is the only thing that reads it. That flag covers the
    store and nothing else: it is a ``StoreSettings`` method, so no connector, lookup or reference hop
    is within its reach by construction. Said out loud here because the flag's name reads as though it
    governs the whole engine's database posture, and it does not.

    **Two classification rules, and the second is where a grep would get it wrong.**

    * On the SQL Server preset (``dialect='sqlserver'``, the default, and the only dialect
      ``DatabaseLookup``/``DatabaseRef`` have) the credential kind IS ``auth``: ``integrated`` or
      ``entra`` is a delegated identity and anything else emits ``UID``/``PWD``.
    * On ``dialect='generic'`` ``auth`` is **ignored entirely** — ``_build_odbc_dsn`` never reads it and
      emits the top-level ``username``/``password`` under the operator's own ODBC keywords. So a generic
      hop is classified on whether it emits a credential, and an ``auth='integrated'`` written on a
      generic connection is reported as static, because that is what the DSN does with it.

    **One residual, written down rather than implied:** a generic hop that sets no top-level
    ``username``/``password`` is NOT reported. ``odbc_params`` takes a fixed keyword list
    (:data:`~messagefoundry.transports.database._ODBC_PARAM_ALLOWLIST`), and the only credential that
    list can carry is a client certificate: ``sslcert`` and ``sslkey``, with ``sslpassword`` for the
    key's passphrase. Such a hop may sign in with that certificate, on a driver that reads those
    keywords, or as the service's own account, and this reader classifies neither (docs/CONNECTIONS.md,
    *Static database credentials*).

    **A ``dialect`` given as ``env()``** is resolved against ``env_values`` when the caller has them,
    as the build resolves it. With none, both arms are read and the hop is listed when either would
    list it, with a fixed reason saying the dialect is unresolved: an inventory that guessed the
    SQL Server arm would drop a generic hop's static username/password. A ``deployed=False``
    connection with an ``env()`` dialect is skipped before anything is resolved (ADR 0111 AC-1,
    :func:`_dark_env_dialect`).

    Pure — it reads the loaded graph and touches nothing else."""

    def generic_kind(settings: Mapping[str, Any]) -> str | None:
        if not (settings.get("username") or settings.get("password")):
            return None
        return "generic-ODBC hop emits a static username/password (auth= is not read on this arm)"

    def preset_kind(settings: Mapping[str, Any]) -> str | None:
        auth = str(settings.get("auth", "sql")).lower()
        if auth in _DELEGATED_DB_AUTH:
            return None
        # Named from a closed set rather than echoed: this reason reaches the static-credential detail,
        # which must not be able to carry an operator-typed string.
        return "static SQL login (auth='sql')" if auth == "sql" else "static SQL login"

    def kind(settings: Mapping[str, Any]) -> str | None:
        """The reason this hop's credential is unchanging, or ``None`` when it is delegated."""
        dialect = _db_dialect(settings, env_values)
        if dialect == "generic":
            return generic_kind(settings)
        if dialect is not None:
            return preset_kind(settings)
        # Fixed text, never the reference's key: see the closed-set note above.
        generic, preset = generic_kind(settings), preset_kind(settings)
        if generic and preset:
            return "dialect is an unresolved env() reference, and either dialect sends a static credential"
        if generic:
            return "dialect is an unresolved env() reference; if generic, it sends a static username/password"
        if preset:
            return "dialect is an unresolved env() reference; if sqlserver, a static SQL login"
        return None

    out: list[tuple[str, str]] = []
    for record_name, table in (
        (_outbound_record_name, registry.outbound),
        (inbound_record_name, registry.inbound),
    ):
        for conn in table.values():
            if conn.spec.type is not ConnectorType.DATABASE or _dark_env_dialect(conn):
                continue
            reason = kind(conn.spec.settings)
            if reason is not None:
                out.append(
                    (record_name(conn.name), f"{reason} ({_peer_label(conn.spec.settings)})")
                )
    for spec in registry.lookups.values():
        reason = kind(spec.settings)
        if reason is not None:
            out.append(
                (db_lookup_record_name(spec.name), f"{reason} ({_peer_label(spec.settings)})")
            )
    for ref in registry.references.values():
        if ref.source.kind != "database":
            continue
        reason = kind(ref.source.settings)
        if reason is not None:
            out.append(
                (reference_record_name(ref.name), f"{reason} ({_peer_label(ref.source.settings)})")
            )
    return sorted(out)


def overbroad_smart_scopes(registry: Registry) -> list[tuple[str, str]]:
    """Every SMART-authenticated connection whose requested ``smart_scope`` asks for permission letters
    its DECLARED shape cannot spend, as ``(name, detail)`` (#1159, ASVS 10.2.3).

    The SINGLE reader of the over-grant set, on the same contract as :func:`accepted_cleartext_hops` and
    :func:`expiry_relaxed_hops`, so ``messagefoundry check`` and any later surface cannot disagree.
    Sorted by connection name for a stable, diffable list. Lookup names are prefixed ``fhir_lookup:``
    because they live in a separate namespace and could otherwise collide with an outbound's name.

    Three predicates arrive by lazy import from ``transports``, on the precedent
    :func:`unverified_generic_db_hops` states for ``generic_odbc_tls_unenforced`` — restating any of
    them here would be a second definition that can silently disagree with the code that acts on it,
    and ``config`` must not take a module-import dependency on ``transports``:

    * ``smart_auth_configured`` — whether SMART auth is ON, shared with the code that builds the
      provider and with the mutual-exclusion screen. Three spellings of this test had already drifted.
    * ``smart_scope_letters`` — the scope grammar, beside the code that puts ``scope`` on the wire.
    * ``scope_letters_for_shape`` — the letters a declared shape can spend, beside the
      interaction/conditional dispatch it mirrors, which is what makes it read ``conditional`` FIRST.

    A ``FhirLookup`` is not passed through that last one: it has no ``ConnectionSpec``, no interaction,
    and is structurally GET-only (ADR 0043 — the read executor cannot mutate), so it spends ``r`` and
    ``s`` and nothing else. Stated here so that giving a lookup a write path later cannot silently
    escape this reader, exactly as ``accepted_cleartext_hops`` had to grow its ``fhir_lookups`` arm.

    **Over-grant only, never under-grant.** ASVS 10.2.3 asks that the client request only the scopes it
    requires; asking for MORE authority than the connection can spend is the thing that verb names. A
    connection that requests too LITTLE is a correctness defect and it is not this verb, so this reader
    stays silent on it: telling an operator to ADD a letter would tell them to request authority their
    authorization server may never have registered, which a conformant server refuses outright.
    Narrowing a request to a subset of what IS registered always succeeds, which is what makes the
    over-grant direction safe to advise.

    **Quiet wherever the shape does not determine the answer**, because an advisory that fires on a
    valid clinical configuration teaches operators to ignore it: SMART auth off; no ``smart_scope``
    set, so the server applies its registered default; ``transaction``/``batch``, a plain ``Rest()``
    composed with SMART auth, or any connector declaring no interaction; a scope string carrying no
    parseable FHIR resource scope; and the RESOURCE half, always.

    The generic OAuth2 leg (``oauth2_scope``) is NOT graded HERE, because its scope vocabulary belongs
    to the partner (the shipped worked example is ``claims.write``): there is no declared shape to
    compute a requirement from. :func:`oauth_request_advisories` reads that leg instead, and it is a
    different and much narrower rule. It names a wildcard token and nothing else, so it never guesses
    at what a named scope in someone else's namespace permits.

    Pure — it reads the loaded graph and touches nothing else."""
    from messagefoundry.transports.fhir import scope_letters_for_shape
    from messagefoundry.transports.smart import smart_auth_configured, smart_scope_letters

    def one(
        name: str, settings: Mapping[str, Any], conn_type: ConnectorType | None
    ) -> tuple[str, str] | None:
        if not smart_auth_configured(settings):
            return None
        scope = settings.get("smart_scope")
        requested = smart_scope_letters(scope) if isinstance(scope, str) else None
        allowed: frozenset[str] | None
        if conn_type is None:  # a FhirLookup: structurally GET-only, so read and search
            allowed, shape = frozenset("rs"), "GET-only lookup"
        elif conn_type is ConnectorType.FHIR:
            conditional = settings.get("conditional")
            # An env() conditional is unresolved here, and hashing one with a list or dict default
            # raises TypeError, so it is read as a shape that determines no letters (quiet).
            allowed = (
                None
                if isinstance(conditional, EnvRef)
                else scope_letters_for_shape(str(settings.get("interaction") or ""), conditional)
            )
            shape = f"interaction={settings.get('interaction')!r}"
            if settings.get("conditional"):
                shape += f"/conditional={settings.get('conditional')!r}"
        else:
            return None  # a plain Rest() composed with SMART auth declares no interaction
        if requested is None or allowed is None:
            return None
        extra = requested - allowed
        if not extra:
            return None
        return (
            name,
            f"requests {'/'.join(sorted(extra))} which a {shape} connection cannot use "
            f"(scope={scope!r}, usable={'/'.join(sorted(allowed))})",
        )

    # Two loops rather than the one table-driven loop `unverified_generic_db_hops` uses, because its two
    # tables both hold connections carrying a `ConnectionSpec` and these two do not: an
    # `OutboundConnection` has `.spec.settings` and a typed connector, a `FhirLookupSpec` has bare
    # `.settings` and no connector type at all. Folding them costs a `getattr` that defeats the type
    # checker to save two lines.
    out = [
        hit
        for oc in registry.outbound.values()
        if (hit := one(oc.name, oc.spec.settings, oc.spec.type)) is not None
    ]
    out += [
        hit
        for spec in registry.fhir_lookups.values()
        if (hit := one(fhir_lookup_record_name(spec.name), spec.settings, None)) is not None
    ]
    return sorted(out)


@dataclass(frozen=True)
class OAuthRequestAdvisories:
    """What :func:`oauth_request_advisories` read, in two sorted ``(name, detail)`` lists.

    ``findings`` are the settings worth a second look. ``not_compared`` are the settings the reader
    could NOT grade, each with the reason. The second list exists so a quiet result is never read as
    a clean one."""

    findings: list[tuple[str, str]]
    not_compared: list[tuple[str, str]]


def _wildcard_scope_tokens(scope: str) -> list[str]:
    """The tokens of a space-separated ``scope`` string that contain a ``*``.

    That covers ``*``, ``claims.*``, ``*/*``, ``read:*`` and a prefix form such as ``Get*``. A
    comma-joined list is one token on the wire, so it is named whole. RFC 6749 section 3.3 lets a
    scope token carry ``*`` and gives it no meaning. This reader takes it as a wildcard, which is a
    guess about a partner's vocabulary, so the token is named and never judged. A scope with no
    ``*`` is never named, however many scopes it lists."""
    return [token for token in scope.split() if "*" in token]


def _http_origin(value: str) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` of an absolute ``http``/``https`` URL, else ``None``.

    Built on :func:`_split_address`, so it inherits that function's refusals: a credential holding an
    unencoded ``/`` returns ``None`` here, never the head of the credential as a "host". A missing
    port becomes the scheme's default and a trailing dot on the host is dropped, so those spellings
    of one origin compare equal. ``None`` covers every value that is not such a URL: an opaque API
    identifier, a ``urn:``, a URL that does not parse. It also covers a valid URL with an ``@`` after
    the authority, which :func:`_split_address` refuses whole; the caller names that as not compared.
    """
    parsed = _split_address(value)
    if parsed is None or parsed[0] not in HTTP_DEFAULT_PORTS:
        return None
    scheme, host, port = parsed
    return scheme, host.rstrip("."), int(port) if port else HTTP_DEFAULT_PORTS[scheme]


def _origin_label(origin: tuple[str, str, int]) -> str:
    """``scheme://host:port``, from the parts :func:`_http_origin` kept. No userinfo, path or query."""
    return "{}://{}:{}".format(*origin)


def oauth_request_advisories(registry: Registry) -> OAuthRequestAdvisories:
    """The outbound OAuth request settings worth a second look: a wildcard ``oauth2_scope``, and a
    ``smart_audience`` or ``oauth2_audience`` that does not match its endpoint (vault BACKLOG #2334,
    ASVS 10.2.3).

    The SINGLE reader of that set, on the contract of :func:`overbroad_smart_scopes`, so
    ``messagefoundry check`` and any later surface cannot disagree. Lookup names are prefixed
    ``fhir_lookup:``. All three settings reach the wire through one ``str(...)`` conversion and
    nothing else read them before this.

    **Three rules, each narrow on purpose**, because an advisory that fires on a valid configuration
    teaches operators to ignore it:

    * ``oauth2_scope`` becomes the ``scope`` form field of the token request. A token is named only
      when it contains a ``*`` (:func:`_wildcard_scope_tokens`). The vocabulary belongs to the
      partner, so a named scope is never graded, and neither is a long list of them. This is a
      character rule, and it is the only one available on this leg: there is no declared shape to
      compute from, as there is for ``smart_scope``. So it catches the widest request and nothing
      subtler. ``smart_scope`` is not read here at all.
    * ``smart_audience`` becomes the ``aud`` claim of the signed client assertion, which defaults to
      the token URL. It is sent as written, so it is named whenever it is set and is not exactly
      that URL, down to letter case and a trailing slash. A server may document a different
      audience, so this can be correct, and the check line says so.
    * ``oauth2_audience`` becomes the ``audience`` form field. It is named when it is an absolute
      ``http``/``https`` URL whose scheme, host and port differ from the connection's ``url``. An
      audience that is not a URL is an opaque API identifier, which many servers use, so it is never
      graded.

    **It reads literal values only, and that limit is large.** An ``env()`` reference is unresolved in
    the loaded graph; :func:`query_credential_hops` resolves its ``url``, and this reader does not.
    Measured
    2026-10-04 over the tracked tree: all five worked examples of the two composers spell the endpoint
    ``url`` and the token URL as ``env()``, and none sets an audience. So on a configuration written
    the documented way, both audience rules have nothing to compare. No construction-time reader of
    the resolved values exists, as one does for a query credential. Each setting that could not be
    compared is returned in ``not_compared`` with the reason, so the check line can say what it did
    not look at. The scope rule is far less affected: the composers type ``scope`` as a plain string,
    and all five examples write a literal.

    **Quiet when the provider is off**, through the two shared predicates, imported lazily on the
    precedent :func:`overbroad_smart_scopes` states: ``smart_auth_configured`` and
    ``oauth2_auth_configured``. A ``FhirLookup`` is read on the SMART leg only, because its executor
    builds no other provider.

    **No value of an unresolved reference is ever rendered.** A finding shows the wildcard tokens, or
    origins built by :func:`_http_origin`; a path, a query and a userinfo are never copied.

    Pure: it reads the loaded graph and touches nothing else."""
    from messagefoundry.transports.http_auth import oauth2_auth_configured
    from messagefoundry.transports.smart import smart_auth_configured

    findings: list[tuple[str, str]] = []
    not_compared: list[tuple[str, str]] = []

    def literal(name: str, settings: Mapping[str, Any], key: str) -> str | None:
        """The setting when it is a string. Otherwise ``None``, with the reason recorded."""
        value = settings.get(key)
        if isinstance(value, str):
            return value
        reason = "an env() reference" if isinstance(value, EnvRef) else "not a string"
        not_compared.append((name, f"{key} is {reason}"))
        return None

    def smart_leg(name: str, settings: Mapping[str, Any]) -> None:
        if not smart_auth_configured(settings) or not settings.get("smart_audience"):
            return
        audience = literal(name, settings, "smart_audience")
        token_url = None if audience is None else literal(name, settings, "smart_token_url")
        if audience is None or token_url is None or audience == token_url:
            return
        aud_origin, token_origin = _http_origin(audience), _http_origin(token_url)
        if audience.rstrip("/").lower() == token_url.rstrip("/").lower():
            how = "it differs only by letter case or a trailing slash, and it is sent as written"
        elif aud_origin is None:
            how = "it is not an http(s) URL that check can read"
        elif token_origin is None:
            how = (
                f"it names {_origin_label(aud_origin)}, and the token URL is not an http(s) URL "
                "that check can read"
            )
        elif aud_origin != token_origin:
            how = (
                f"it names {_origin_label(aud_origin)} and the token endpoint is "
                f"{_origin_label(token_origin)}"
            )
        else:
            how = f"it is on the same origin, {_origin_label(token_origin)}, and is a different URL"
        findings.append((name, f"smart_audience is not the token URL: {how}"))

    def oauth2_leg(name: str, settings: Mapping[str, Any]) -> None:
        if not oauth2_auth_configured(settings):
            return
        if settings.get("oauth2_scope"):
            scope = literal(name, settings, "oauth2_scope")
            if scope is not None and (wild := _wildcard_scope_tokens(scope)):
                # The token is operator-typed text bound for a terminal, so one that would not
                # print as itself is described, not echoed.
                shown = " ".join(
                    token if token.isascii() and token.isprintable() else "(a token not shown)"
                    for token in wild
                )
                findings.append((name, f"oauth2_scope requests a wildcard: {shown}"))
        if not settings.get("oauth2_audience"):
            return
        audience = literal(name, settings, "oauth2_audience")
        if audience is None:
            return
        aud_origin = _http_origin(audience)
        if aud_origin is None:
            # Not a URL means an opaque API identifier, which has nothing to be compared with. A
            # value that starts like a URL and does not parse is a different case, and is named.
            if audience.strip().lower().startswith(("http://", "https://")):
                not_compared.append(
                    (name, "oauth2_audience is an http(s) URL that check cannot read")
                )
            return
        url = literal(name, settings, "url")
        if url is None:
            return
        url_origin = _http_origin(url)
        if url_origin is None:
            not_compared.append((name, "url is not an http(s) URL that check can read"))
        elif url_origin != aud_origin:
            findings.append(
                (
                    name,
                    f"oauth2_audience names {_origin_label(aud_origin)} and the connection "
                    f"calls {_origin_label(url_origin)}",
                )
            )

    for oc in registry.outbound.values():
        smart_leg(oc.name, oc.spec.settings)
        oauth2_leg(oc.name, oc.spec.settings)
    for spec in registry.fhir_lookups.values():
        smart_leg(fhir_lookup_record_name(spec.name), spec.settings)
    return OAuthRequestAdvisories(findings=sorted(findings), not_compared=sorted(not_compared))


def _call_site() -> tuple[str | None, int | None]:
    """File + line of the config module that called the declaration (for IDE go-to-definition)."""
    caller = sys._getframe(2)  # _call_site -> inbound/outbound -> config module
    return caller.f_code.co_filename, caller.f_lineno


def _check_metadata(name: str, metadata: Mapping[str, Any] | None) -> None:
    """Operability metadata must be a key/value table (or absent) — operator labels, not config."""
    if metadata is not None and not isinstance(metadata, Mapping):
        raise WiringError(f"connection {name!r}: metadata must be a table (key/value mapping)")


#: What ``source_ip_allowlist`` takes: a list, a tuple or a single-pass iterator of entries. Not
#: ``Iterable[str]``, which a bare ``str`` satisfies, so mypy still catches that mistake.
SourceIpAllowlist = list[str] | tuple[str, ...] | Iterator[str]


def _check_source_ip_allowlist(
    name: str, listens: bool, allowlist: SourceIpAllowlist | None
) -> tuple[str, ...] | None:
    """Validate an inbound peer-IP allowlist and freeze it to a tuple. Each entry must parse as an IP
    address or a CIDR network; the allowlist is only meaningful for an MLLP/TCP/X12/DIMSE/HTTP
    **listen** source, which ``None`` or an empty one leaves unrestricted (the ``[egress]``
    allowlist convention). Any allowlist on another source is refused, an empty one included.

    It is read once, so a generator is not consumed by validation and frozen empty, which a
    listener would read as no restriction (BACKLOG #5333)."""
    if allowlist is None:
        return None
    if isinstance(allowlist, EnvRef):
        raise WiringError(
            f"inbound connection {name!r}: source_ip_allowlist does not take an env() reference; "
            "write the list of IP addresses or CIDR networks"
        )
    # A set would freeze in hash order, so the stored tuple and a refusal's entry index would
    # differ between processes.
    refused = (str, bytes, Mapping, set, frozenset)
    if isinstance(allowlist, refused) or not isinstance(allowlist, Iterable):
        raise WiringError(
            f"inbound connection {name!r}: source_ip_allowlist must be a list of IP addresses or "
            f"CIDR networks, not {type(allowlist).__name__}"
        )
    entries = tuple(allowlist)
    if not listens:
        raise WiringError(
            f"inbound connection {name!r}: source_ip_allowlist is only valid for an "
            "MLLP/TCP/X12/DIMSE/HTTP listen source"
        )
    if not entries:
        return None
    for position, entry in enumerate(entries):
        if not isinstance(entry, str) or not entry.strip():
            raise WiringError(
                f"inbound connection {name!r}: source_ip_allowlist entries must be non-empty strings"
            )
        if not _is_ip_or_network(entry):
            raise WiringError(
                f"inbound connection {name!r}: source_ip_allowlist entry {position} is not a valid "
                "IP address or CIDR network (value withheld)"
            )
    return entries


def _is_ip_or_network(entry: str) -> bool:
    """A yes or no, so ipaddress's error, which quotes ``entry``, stays off any refusal's chain."""
    try:
        if "/" in entry:
            ipaddress.ip_network(entry, strict=False)
        else:
            ipaddress.ip_address(entry)
    except ValueError:
        return False
    return True


def _coerce_content_type(name: str, content_type: ContentType | str) -> ContentType:
    """Coerce a ``content_type`` argument to the :class:`ContentType` enum (or fail loud).

    A code-first author may pass the bare string (``content_type="x12"``) rather than the enum member;
    coerce it here, at the one shared inbound boundary, so a raw string can't flow into the pipeline and
    blow up later as ``'str' object has no attribute 'value'`` deep in dry-run. An unrecognized value
    fails loud as a :class:`WiringError` naming the connection and the allowed values, and not quoting
    the value. The ``connections.toml`` loader's own failure for this key (``connections_file._enum``)
    is as loud and does quote it. A member passed in is returned unchanged."""
    if isinstance(content_type, ContentType):
        return content_type
    # Tested rather than caught: the enum's error quotes the value, and it would ride the chain.
    values = [member.value for member in ContentType]
    if content_type in values:
        return ContentType(content_type)
    allowed = ", ".join(repr(value) for value in values)
    raise WiringError(
        f"inbound connection {name!r}: invalid content_type, value withheld (allowed: {allowed})"
    )


def finite_seconds(value: object, *, key: str, where: str) -> float:
    """A connection-level number of seconds, ``strict_timeout_s``, ``waiting_display_delay`` or
    ``send_min_interval_seconds``, as a finite float, or a :class:`WiringError` naming ``where`` and ``key`` with the value withheld
    (BACKLOG #5321). Both authoring surfaces read it here: the connections.toml reader and the shared
    build_inbound_connection / build_outbound_connection choke points.

    A bool and anything but an int or a float are refused first, so text is not read as a number.
    The number is then read by :func:`~messagefoundry.transports.base.float_setting`, which holds the
    rest of the rule: a NaN, an infinity and an integer too large for a float are refused. A NaN
    compares false with ``> 0``, so as ``strict_timeout_s`` it would disable the strict-validation
    backstop; an infinity would enable one that never fires, or a display delay that never ends. Zero
    and negatives come back as they are, for the caller's own rule."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise WiringError(f"{where}: {key} must be a number of seconds (value withheld)")
    # Imported here: messagefoundry.transports imports this module at its top level.
    from messagefoundry.transports.base import float_setting

    # The refusal is raised outside the handler, so it carries no exception chain.
    refusal: str
    try:
        return float_setting(value, knob=key, transport=f"{where}:")
    except ValueError as exc:
        refusal = str(exc)
    raise WiringError(refusal)


def build_inbound_connection(
    name: str,
    spec: ConnectionSpec,
    *,
    router: str,
    ack_mode: AckMode = AckMode.ORIGINAL,
    ack_after: AckAfter | None = None,
    strict: bool = False,
    hl7_version: str | None = None,
    strict_timeout_s: float | None = None,
    content_type: ContentType | str = ContentType.HL7V2,
    inline: bool = False,
    auto_start: bool = True,
    deployed: bool = True,
    schedule: Schedule | None = None,
    metadata: Mapping[str, Any] | None = None,
    bind_address: str | None = None,
    source_ip_allowlist: SourceIpAllowlist | None = None,
    capture_ack: bool | None = None,
    capture_connection_errors: bool | None = None,
    messages_days: int | None = None,
    prune_documents_after: int | None = None,
    prune_documents_min_bytes: int | None = None,
    stream_threshold_bytes: int | None = None,
    max_message_bytes: int | None = None,
    priority: Priority | None = None,
    shard: str | None = None,
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
    tls_revocation_attested: bool = False,
    tls_revocation_attested_reason: str | None = None,
    source_file: str | None = None,
    source_line: int | None = None,
) -> InboundConnection:
    """Validate the inbound-connection invariants and build an :class:`InboundConnection`.

    The shared core of code-first :func:`inbound` **and** the ``connections.toml`` loader (ADR 0007),
    so both authoring surfaces enforce identical guards. Pure — it does not touch the active registry;
    the caller is responsible for ``add_inbound``. ``content_type`` accepts a :class:`ContentType`
    member **or** its bare string value (``"x12"``, ``"json"``, …); it is coerced to the enum here so a
    raw string can't reach the pipeline and crash later."""
    # Refused here so `load_config` and `check` fail on it, and again at build (_source_config),
    # because the settings dict stays mutable after the declaration returns. Before the bool-literal
    # refusal, which would otherwise give a raw non-bool tls_hop_attested the generic remedy.
    refuse_raw_declarations(spec.settings, f"inbound connection {name!r}")
    refuse_bool_literals(spec.settings, f"inbound connection {name!r}")
    # Before any check below reads one: the content_type check read strict="false" as strict on.
    _refuse_non_bool_flags(
        f"inbound connection {name!r}",
        {
            "strict": strict,
            "inline": inline,
            "auto_start": auto_start,
            "deployed": deployed,
            "capture_ack": capture_ack,
            "capture_connection_errors": capture_connection_errors,
        },
        none_inherits=("capture_ack", "capture_connection_errors"),
    )
    content_type = _coerce_content_type(name, content_type)
    if (
        spec.type
        in (
            ConnectorType.MLLP,
            ConnectorType.TCP,
            ConnectorType.X12,
            ConnectorType.DIMSE,
            ConnectorType.HTTP,
        )
        and spec.settings.get("host") is not None
    ):
        # The bind interface is an environment/service decision (which NIC this instance exposes),
        # not a per-connection one — and exposing an unauthenticated raw listener on 0.0.0.0 must be
        # an admin choice, not a developer default. Set it service-side via [inbound].bind_host.
        kind = spec.type.value.upper()
        factory = "DICOM" if spec.type is ConnectorType.DIMSE else kind.title()
        raise WiringError(
            f"inbound connection {name!r}: {kind} inbound takes no host; the bind interface is a "
            f"service setting ([inbound].bind_host). Declare it as {factory}(port=...)."
        )
    if spec.type in (ConnectorType.TCP, ConnectorType.X12):
        # BACKLOG #311: only the destination takes TLS. A listener would never read these, and
        # would accept cleartext while the config reads as TLS.
        try:
            refuse_listener_tls(spec.settings, transport=spec.type.value.upper())
        except ValueError as exc:
            # The ValueError names setting keys only, never a value, so chaining it hides nothing.
            raise WiringError(f"inbound connection {name!r}: {exc}.") from exc
    if ack_after == AckAfter.DELIVERED:
        # Deferred-until-delivered ACK needs the listener to hold/replay the ACK from the delivery
        # worker (sender socket details, held connection) — not built in Step A. Fail loud at wiring
        # so a config asking for it is caught in dry-run / `messagefoundry check`, not silently
        # downgraded. (This also rules out the incoherent DELIVERED + ack_mode=NONE combination.)
        # Compared by VALUE not identity: AckAfter is a str-Enum, so a raw-string ack_after='delivered'
        # (== the member but not `is` it) must still be caught rather than slipping through as INGEST.
        raise WiringError(
            f"inbound connection {name!r}: ack_after='delivered' is not yet implemented "
            "(Step A ships ACK-on-receipt only — use ack_after='ingest', the default)"
        )
    if content_type is not ContentType.HL7V2 and strict:
        # Strict validation is hl7apy structure/cardinality validation — meaningless for a JSON/XML/text
        # body. Fail loud at wiring (caught in dry-run / `messagefoundry check`) rather than silently
        # ignoring it; non-HL7 payloads are validated in the Handler instead (ADR 0004).
        raise WiringError(
            f"inbound connection {name!r}: validation.strict is HL7-specific and can't apply to a "
            f"{content_type.value!r} content_type — validate non-HL7 payloads in the Handler instead"
        )
    if spec.type is ConnectorType.DIMSE and not content_type.is_binary:
        # A text type decodes each received object as text, and a Part-10 object never decodes
        # cleanly (binary lengths and NUL bytes), so the SCP would refuse every object it receives,
        # whatever the inbound's codec. Refused here, where check and dry-run see it, rather than
        # as one ERROR row per object (BACKLOG #5102).
        raise WiringError(
            f"inbound connection {name!r}: a DICOM inbound needs a binary content_type, but it "
            f"declares {content_type.value!r}, which decodes each object as text and so would "
            'refuse every object received. Declare content_type="dicom".'
        )
    if spec.type in (ConnectorType.LOOPBACK, ConnectorType.PT):
        # An internal inbound (loopback re-ingress / pass-through, ADR 0013) has no socket and no
        # untrusted intake: strict HL7 validation is meaningless, and there is no external peer to ACK.
        # Messages arrive only via the engine-internal handoff (ingress_handoff / the PT branch of
        # transform_handoff). A PT inbound is a normal inbound for ROUTING (it carries a required
        # router — enforced by the inbound() signature — and gets router/transform workers), but it has
        # no LISTENER, so it shares these guards with Loopback().
        factory = "Loopback()" if spec.type is ConnectorType.LOOPBACK else "PassThrough()"
        if strict:
            raise WiringError(
                f"inbound connection {name!r}: validation.strict is meaningless for a {factory} "
                "inbound (no socket / no untrusted intake)"
            )
        if ack_mode in (AckMode.NONE, AckMode.ORIGINAL):
            ack_mode = AckMode.NONE  # unset/default → NONE (no external peer to ACK)
        else:
            raise WiringError(
                f"inbound connection {name!r}: {factory} takes no ACK (no external peer) — "
                "ack_mode must be NONE"
            )
    _check_metadata(name, metadata)
    # ADR 0154 D4: an env() reply_from would load and then always fail build-check (BACKLOG #5966).
    refuse_unnamed_connection_refs(
        spec.settings, f"inbound connection {name!r}", direction="inbound"
    )
    # Listen sources bind an interface and can carry a per-connection bind_address + peer-IP allowlist.
    # DIMSE (the C-STORE SCP) and X12 are listeners like MLLP/TCP — all bind an interface.
    listens = spec.type in (
        ConnectorType.MLLP,
        ConnectorType.TCP,
        ConnectorType.DIMSE,
        ConnectorType.X12,
        ConnectorType.HTTP,
    )
    if bind_address is not None:
        if not listens:
            # Only a listen source (MLLP/TCP/DIMSE/X12/HTTP) binds an interface; File/DB/etc. have none.
            raise WiringError(
                f"inbound connection {name!r}: bind_address is only valid for an "
                "MLLP/TCP/DIMSE/X12/HTTP listen source"
            )
        if not bind_address.strip():
            # A present-but-blank bind_address would crash asyncio.start_server at boot (getaddrinfo
            # fails on whitespace) — fail loud at wiring so it's caught in dry-run / `messagefoundry
            # check`, like the allowlist. (Omit bind_address to inherit [inbound].bind_host.)
            raise WiringError(
                f"inbound connection {name!r}: bind_address must be a non-empty host/IP, not blank"
            )
        if host_is_bracketed(bind_address):
            # BACKLOG #5915 step 8, a fail-closed tightening: an inbound connection's own
            # bind_address is refused here at load when written in brackets. Nothing else is
            # checked here, and no other host setting is covered by this call.
            raise WiringError(bracketed_host_refusal(f"inbound connection {name!r}: bind_address"))
    allowlist = _check_source_ip_allowlist(name, listens, source_ip_allowlist)
    # Corepoint-style event-log overrides (#46). capture_ack="Response Sent" only makes sense when the
    # inbound actually returns an HL7 ACK, so True requires an HL7v2 content_type with ACKs enabled
    # (ADR 0021 §4). capture_connection_errors logs pre-ingress framing/refuse failures, which only a
    # LISTEN source has (ADR 0021 §7.4) — content-agnostic, so no HL7/ack constraint. None = inherit.
    if capture_ack and (ack_mode is AckMode.NONE or content_type is not ContentType.HL7V2):
        raise WiringError(
            f"inbound connection {name!r}: capture_ack=True requires an HL7v2 content_type with ACKs "
            "enabled (ack_mode != NONE) — there is no ACK to record otherwise"
        )
    if capture_connection_errors and not listens:
        raise WiringError(
            f"inbound connection {name!r}: capture_connection_errors=True is only valid for an "
            "MLLP/TCP listen source (a poll/file source has no per-connection framing/refuse failures)"
        )
    if messages_days is not None and messages_days < 0:
        # Per-connection retention override (#34, ADR 0027). None = inherit [retention].messages_days;
        # 0 = keep forever; >0 = days. A negative window is meaningless — fail loud at wiring (caught in
        # dry-run / `messagefoundry check`), mirroring RetentionSettings(messages_days=-1) rejection.
        raise WiringError(
            f"inbound connection {name!r}: messages_days must be >= 0 "
            "(0 = keep forever, omit to inherit the global [retention] window)"
        )
    if prune_documents_after is not None and prune_documents_after <= 0:
        # Per-connection embedded-document pruning (#47, ADR 0042). None = never strip; a window must be a
        # POSITIVE day count (0/negative is meaningless — "never" is None, not 0). Fail loud at wiring so
        # it's caught in dry-run / `messagefoundry check`.
        raise WiringError(
            f"inbound connection {name!r}: prune_documents_after must be > 0 days "
            "(omit it to never strip embedded documents)"
        )
    if prune_documents_min_bytes is not None and prune_documents_min_bytes < 0:
        raise WiringError(
            f"inbound connection {name!r}: prune_documents_min_bytes must be >= 0 "
            "(0 = strip any size, omit to inherit the default)"
        )
    if prune_documents_min_bytes is not None and prune_documents_after is None:
        # A size threshold with no window does nothing — catch the likely-mistaken config loud.
        raise WiringError(
            f"inbound connection {name!r}: prune_documents_min_bytes is set but prune_documents_after "
            "is not — the threshold has no effect without a pruning window"
        )
    if stream_threshold_bytes is not None:
        # Per-inbound very-large-document streaming (#149, ADR 0105 Phase 1a). None = OFF; a set value must
        # be a POSITIVE byte size and only applies to the HL7 path (the detach targets OBX-5 ED embeds).
        if stream_threshold_bytes <= 0:
            raise WiringError(
                f"inbound connection {name!r}: stream_threshold_bytes must be > 0 bytes "
                "(omit it to disable very-large-document streaming)"
            )
        if content_type is not ContentType.HL7V2:
            raise WiringError(
                f"inbound connection {name!r}: stream_threshold_bytes is HL7-specific (it detaches "
                f"OBX-5 documents) and can't apply to a {content_type.value!r} content_type"
            )
    if max_message_bytes is not None and max_message_bytes <= 0:
        # The per-connection total-body OOM guard (replaces the frame-cap-as-only-guard). None = inherit
        # the engine 16 MiB ceiling; a set value must be positive. Fail loud at wiring (dry-run / check).
        raise WiringError(
            f"inbound connection {name!r}: max_message_bytes must be > 0 bytes "
            "(omit it to inherit the engine ingress ceiling)"
        )
    if (
        stream_threshold_bytes is not None
        and max_message_bytes is not None
        and max_message_bytes < stream_threshold_bytes
    ):
        # A cap below the detach threshold is incoherent — a body large enough to detach would always be
        # rejected first, so streaming could never engage. Catch the likely-mistaken config loud.
        raise WiringError(
            f"inbound connection {name!r}: max_message_bytes ({max_message_bytes}) must be >= "
            f"stream_threshold_bytes ({stream_threshold_bytes}) — a lower cap rejects every message "
            "the threshold would detach"
        )
    # Owner ruling 2026-09-24: coherence-checked at this shared choke point, so a flag with no reason
    # fails at `messagefoundry check` / dry-run on either authoring surface.
    _hop_attestation_entries(
        f"inbound connection {name!r}", tls_hop_attested, tls_hop_attested_reason
    )
    # ADR 0173: the revocation-attestation pair is coherence-checked at this shared choke point, so a
    # flag with no reason fails at `messagefoundry check` / dry-run on either authoring surface.
    try:
        _check_revocation_attestation(tls_revocation_attested, tls_revocation_attested_reason)
    except ValueError as exc:
        raise WiringError(f"inbound connection {name!r}: {exc}") from exc
    if shard is not None and not shard.strip():
        # A present-but-blank shard tag would silently collapse into its own nameless shard (the
        # supervisor would spawn a subprocess named ""), a config footgun — fail loud at wiring so
        # it's caught in dry-run / `messagefoundry check`. Omit shard to use the default shard.
        raise WiringError(
            f"inbound connection {name!r}: shard must be a non-empty name, not blank "
            "(omit it to use the default shard)"
        )
    return InboundConnection(
        name=name,
        spec=spec,
        router=router,
        ack_mode=ack_mode,
        ack_after=ack_after,
        validation=Validation(
            strict=strict,
            hl7_version=hl7_version,
            strict_timeout_s=None
            if strict_timeout_s is None
            else finite_seconds(
                strict_timeout_s, key="strict_timeout_s", where=f"inbound connection {name!r}"
            ),
        ),
        content_type=content_type,
        inline=inline,
        auto_start=auto_start,
        deployed=deployed,
        schedule=schedule,
        metadata=metadata,
        bind_address=bind_address,
        source_ip_allowlist=allowlist,
        capture_ack=capture_ack,
        capture_connection_errors=capture_connection_errors,
        messages_days=messages_days,
        prune_documents_after=prune_documents_after,
        prune_documents_min_bytes=prune_documents_min_bytes,
        stream_threshold_bytes=stream_threshold_bytes,
        max_message_bytes=max_message_bytes,
        priority=priority,
        shard=shard,
        tls_hop_attested=tls_hop_attested,
        tls_hop_attested_reason=tls_hop_attested_reason,
        tls_revocation_attested=tls_revocation_attested,
        tls_revocation_attested_reason=tls_revocation_attested_reason,
        source_file=source_file,
        source_line=source_line,
    )


def inbound(
    name: str,
    spec: ConnectionSpec,
    *,
    router: str,
    ack_mode: AckMode = AckMode.ORIGINAL,
    ack_after: AckAfter | None = None,
    strict: bool = False,
    hl7_version: str | None = None,
    strict_timeout_s: float | None = None,
    content_type: ContentType | str = ContentType.HL7V2,
    inline: bool = False,
    auto_start: bool = True,
    deployed: bool = True,
    schedule: Schedule | None = None,
    metadata: Mapping[str, Any] | None = None,
    bind_address: str | None = None,
    source_ip_allowlist: SourceIpAllowlist | None = None,
    capture_ack: bool | None = None,
    capture_connection_errors: bool | None = None,
    messages_days: int | None = None,
    prune_documents_after: int | None = None,
    prune_documents_min_bytes: int | None = None,
    stream_threshold_bytes: int | None = None,
    max_message_bytes: int | None = None,
    priority: Priority | None = None,
    shard: str | None = None,
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
    tls_revocation_attested: bool = False,
    tls_revocation_attested_reason: str | None = None,
) -> None:
    """Declare an inbound connection that feeds every received message to ``router``.

    ``ack_after`` selects ACK *timing* (staged pipeline, ADR 0001): the default ``INGEST``
    (ACK-on-receipt) is the only value supported in Step A — ``DELIVERED`` (defer the ACK until
    delivery) is not yet implemented and raises ``WiringError``. ``ack_after`` is distinct from
    ``ack_mode`` (the ACK code family).

    ``content_type`` (ADR 0004) selects the payload format: the default ``HL7V2`` runs the HL7
    peek/validate/ACK path and the Router/Handler receive a :class:`Message`; any other value skips HL7
    parsing and they receive a :class:`RawMessage` (``.raw``/``.text``/``.json()``). It may be a
    :class:`ContentType` member **or** its bare string value (``content_type="x12"``), coerced at load —
    an unrecognized string fails loud as a :class:`WiringError`. ``strict`` validation is HL7-only, so it
    cannot combine with a non-HL7 ``content_type``. ``strict_timeout_s`` (#89) bounds the wall-clock a
    single strict hl7apy validate may run before the message dead-letters (a DoS backstop against a
    pathological body): ``None`` (default) inherits the engine default, ``<= 0`` disables it. Also a
    ``connections.toml`` key (ADR 0007), so it stays hand-/GUI-editable.

    Operability (Tier 4, all optional): ``metadata`` attaches free-form operator labels
    (owner/runbook/environment) surfaced by the API and never used for routing; ``bind_address``
    overrides the service ``[inbound].bind_host`` for this MLLP/TCP listener only; ``source_ip_allowlist``
    restricts an MLLP/TCP listener to the given peer IPs / CIDR networks (absent/empty = no restriction).

    ``messages_days`` (#34, ADR 0027) overrides the global ``[retention].messages_days`` window for this
    inbound only: ``None`` (default) inherits the global window, ``0`` keeps this connection's message
    bodies forever, ``>0`` prunes them after that many days — the Mirth per-channel storage lever. It is
    also a ``connections.toml`` key (ADR 0007), so it stays hand-/GUI-editable.

    ``prune_documents_after`` (#47, ADR 0042) strips bulky base64 **embedded documents** in place after
    that many days: ``None`` (default) never strips; ``>0`` replaces each ``mfb64:v1:`` carriage value /
    HL7 OBX-5 ED embed with a small size/content-type tombstone while keeping the surrounding message
    parseable (distinct from ``messages_days``, which nulls the whole body). ``prune_documents_min_bytes``
    (``None`` = strip any size) skips an embed below that decoded-byte threshold. Both are
    ``connections.toml`` keys.

    ``shard`` (L3 multi-process sharding) tags this inbound for a named engine subprocess: ``messagefoundry
    supervise`` runs one subprocess per distinct shard, each owning a disjoint set of inbounds (intake
    parallelizes across CPU cores; outbound/routers/handlers stay shared). ``None`` = the implicit default
    shard. It never affects routing — see :mod:`messagefoundry.pipeline.sharding`.

    ``priority`` (#61, ADR 0048) tags this inbound with a DR / priority tier (``critical``/``normal``/
    ``low``): ``None`` inherits the global ``[delivery].priority`` default, an explicit value overrides
    it. Under a DR run-profile the engine binds only inbound listeners whose resolved tier rank meets
    ``[dr].priority_threshold`` — a below-threshold listener is **not bound** and reports
    ``status:"filtered"`` (distinct from ADR 0031's ``"failed"``). It governs only **when** the
    connection runs, never routing; also a ``connections.toml`` key (ADR 0007).

    ``deployed`` (#233, ADR 0111) declares the connection **present in the config but not deployed**:
    ``True`` (the default) is today's behaviour; ``False`` keeps it in the graph (``validate``/``check``/
    ``graph --json`` still see it) while the engine never builds it, never resolves its ``env()`` values
    and never runs it — so a retired or not-yet-live feed can stay in the config repo without failing the
    build or degrading the engine. It is stronger than ``auto_start=False`` (deployed, just not up right
    now — startable at runtime) and **wins** over it. Also a ``connections.toml`` key.

    ``tls_hop_attested`` (ADR 0092, owner ruling 2026-09-24) attests that this listener's hop is secure by
    means the engine cannot see, such as a TLS-terminating proxy in front of it or an isolated segment.
    An enforcing instance then ALLOWs a non-loopback bind without TLS. It needs a written
    ``tls_hop_attested_reason``, which the bind WARNING records, and it is reported as a loosening.
    Prefer ``tls=true``. Also a ``connections.toml`` key; never a transport setting.

    ``tls_revocation_attested`` (ADR 0173) declares that a revocation-checking PKI covers this mTLS
    listener's client certificates **outside** the engine, so an enforcing instance does not refuse a
    listener that sets ``tls_ca_file`` without ``tls_crl_file``. It needs a written
    ``tls_revocation_attested_reason``, recorded in the WARNING audit line logged whenever the
    attestation suppresses that refusal. Prefer ``tls_crl_file``, which checks revocation in the engine.
    On an ``Ftp(tls=True)`` poller, which dials out, the same pair attests the partner SERVER's
    certificates instead, and crosses the refusal of an off-box poll with no ``[tls].crl_file`` on
    its context (BACKLOG #2193). Also a ``connections.toml`` key."""
    file, line = _call_site()
    _active_registry().add_inbound(
        build_inbound_connection(
            name,
            spec,
            router=router,
            ack_mode=ack_mode,
            ack_after=ack_after,
            strict=strict,
            hl7_version=hl7_version,
            strict_timeout_s=strict_timeout_s,
            content_type=content_type,
            inline=inline,
            auto_start=auto_start,
            deployed=deployed,
            schedule=schedule,
            metadata=metadata,
            bind_address=bind_address,
            source_ip_allowlist=source_ip_allowlist,
            capture_ack=capture_ack,
            capture_connection_errors=capture_connection_errors,
            messages_days=messages_days,
            prune_documents_after=prune_documents_after,
            prune_documents_min_bytes=prune_documents_min_bytes,
            stream_threshold_bytes=stream_threshold_bytes,
            max_message_bytes=max_message_bytes,
            priority=priority,
            shard=shard,
            tls_hop_attested=tls_hop_attested,
            tls_hop_attested_reason=tls_hop_attested_reason,
            tls_revocation_attested=tls_revocation_attested,
            tls_revocation_attested_reason=tls_revocation_attested_reason,
            source_file=file,
            source_line=line,
        )
    )


def build_outbound_connection(
    name: str,
    spec: ConnectionSpec,
    *,
    retry: RetryPolicy | None = None,
    ordering: OrderingMode | None = None,
    internal_error: InternalErrorPolicy | None = None,
    buildup: BuildupThreshold | None = None,
    stall: StallThreshold | None = None,
    batch: BatchConfig | None = None,
    simulate: bool = False,
    auto_start: bool = True,
    deployed: bool = True,
    schedule: Schedule | None = None,
    dead_letter_days: int | None = None,
    priority: Priority | None = None,
    metadata: Mapping[str, Any] | None = None,
    waiting_display_delay: float = 0.0,
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
    tls_revocation_attested: bool = False,
    tls_revocation_attested_reason: str | None = None,
    source_file: str | None = None,
    source_line: int | None = None,
) -> OutboundConnection:
    """Validate the outbound-connection invariants and build an :class:`OutboundConnection`.

    The shared core of code-first :func:`outbound` **and** the ``connections.toml`` loader (ADR 0007).
    Pure — it does not touch the active registry; the caller is responsible for ``add_outbound``."""
    # Before the bool-literal refusal, which would otherwise give a raw non-bool tls_hop_attested
    # the generic remedy instead of naming the declaration that carries it.
    refuse_raw_declarations(spec.settings, f"outbound connection {name!r}")
    refuse_bool_literals(spec.settings, f"outbound connection {name!r}")
    _refuse_non_bool_flags(
        f"outbound connection {name!r}",
        {"simulate": simulate, "auto_start": auto_start, "deployed": deployed},
    )
    # ADR 0153 decision 2: the cleartext-acceptance pair is coherence-checked HERE, the one choke point
    # both authoring surfaces pass through, so a flag with no reason (or a reason with no flag) fails at
    # `messagefoundry check` / dry-run rather than at connector construction. Re-raised as a WiringError
    # so it surfaces with the connection name attached, exactly like every other wiring invariant; the
    # Destination model re-validates it independently (defense in depth for a hand-built Destination).
    try:
        _check_cleartext_acceptance(cleartext_accepted, cleartext_reason)
        _check_revocation_attestation(tls_revocation_attested, tls_revocation_attested_reason)
    except ValueError as exc:
        raise WiringError(f"outbound connection {name!r}: {exc}") from exc
    _hop_attestation_entries(
        f"outbound connection {name!r}", tls_hop_attested, tls_hop_attested_reason
    )
    _refuse_attested_and_accepted(
        f"outbound connection {name!r}", tls_hop_attested, cleartext_accepted
    )
    if dead_letter_days is not None and dead_letter_days < 0:
        # Per-connection dead-letter retention override (#34, ADR 0027). None = inherit
        # [retention].dead_letter_days; 0 = keep forever; >0 = days. A negative window is meaningless —
        # fail loud at wiring (caught in dry-run / `messagefoundry check`).
        raise WiringError(
            f"outbound connection {name!r}: dead_letter_days must be >= 0 "
            "(0 = keep forever, omit to inherit the global [retention] window)"
        )
    waiting_display_delay = finite_seconds(
        waiting_display_delay, key="waiting_display_delay", where=f"outbound connection {name!r}"
    )
    if waiting_display_delay < 0:
        # #136 (ADR 0065 amendment): the cosmetic "Waiting for Reply" pre-display delay is seconds; a
        # negative value is meaningless (0.0 = show immediately). Fail loud at wiring (dry-run / check).
        raise WiringError(
            f"outbound connection {name!r}: waiting_display_delay must be >= 0 seconds "
            "(0 = show 'waiting for reply' immediately)"
        )
    send_pace = spec.settings.get("send_min_interval_seconds")
    if isinstance(send_pace, EnvRef):
        # BACKLOG #1653. `send_min_interval_seconds: float | None` carries no `EnvRef` member and
        # `build_schema()` reports `"env": false` for it, so an env() ref here is not a supported
        # spelling and never was -- it is a pacing number, not a per-environment or secret value.
        # Refuse it rather than skip the sign check below: NOTHING downstream would resolve it.
        # `_resolve_send_pace` (pipeline/wiring_runner.py) reads `oc.spec.settings` UNRESOLVED at both
        # of its call sites and calls `float(raw)`, so accepting the ref at wiring only MOVES the
        # TypeError into outbound start -- a dead lane AFTER the sender has been ACKed, which is
        # strictly worse than a load-time error.
        #
        # Refused HERE because this is the one choke point both authoring surfaces pass through, so
        # code-first and connections.toml now give the identical error. They used to diverge: a raw
        # TypeError escaping `validate`/`load` on the TOML surface (`_build_spec` wraps only the
        # factory call), versus an opaque `_exec_module` WiringError naming no field on the
        # code-first one.
        raise WiringError(
            # Keep the remedy SURFACE-NEUTRAL. This message is the one string both authoring
            # surfaces share, so naming a Python spelling (`send_min_interval_seconds=0.5`) would
            # hand a connections.toml author the wrong syntax and half-undo the point of refusing at
            # this shared choke point.
            f"outbound connection {name!r}: send_min_interval_seconds may not use env() "
            f"(env {send_pace.key!r}) — it is a plain pacing interval in seconds, not a "
            "per-environment or secret value. Give it a plain number (0.5), or omit it "
            "for no pacing."
        )
    if send_pace is not None:
        # BACKLOG #5321: held to the finite rule both surfaces share. An infinity would stall the lane
        # after its first send, a NaN would turn pacing off, and an integer too large for a float
        # would raise OverflowError at lane setup rather than at load.
        send_pace = finite_seconds(
            send_pace, key="send_min_interval_seconds", where=f"outbound connection {name!r}"
        )
    if send_pace is not None and send_pace < 0:
        # BACKLOG #82: per-connection egress send pacing (min seconds between sends on this lane). A
        # negative interval is meaningless (None/0 = no pacing). Fail loud at wiring (dry-run / check).
        raise WiringError(
            f"outbound connection {name!r}: send_min_interval_seconds must be >= 0 seconds "
            "(None or 0 = no pacing)"
        )
    if (
        spec.type in (ConnectorType.MLLP, ConnectorType.TCP, ConnectorType.X12)
        and spec.settings.get("host") is None
    ):
        # Outbound MLLP/TCP/X12 dials a downstream peer, so a host is mandatory. (It's the value that
        # legitimately differs per environment — see env() for DEV/PROD-specific peers.)
        kind = spec.type.value.upper()
        raise WiringError(
            f"outbound connection {name!r}: {kind} outbound requires a host (the downstream peer), "
            f"e.g. {kind.title()}(host=..., port=...)."
        )
    # BACKLOG #114: validate_directory was rejected here while it was INBOUND-ONLY (no destination read
    # it, and DestinationConnector had no validate_startup hook, so accepting it was a silent no-op).
    # Both halves are built now — DestinationConnector.validate_startup, overridden by the FILE and
    # REMOTEFILE destinations and awaited on the runner's outbound start path — so the option is
    # honoured in both directions and there is nothing left to refuse.
    _check_metadata(name, metadata)
    # ADR 0013 Increment 2: reingress_to (route this outbound's reply back as a new inbound message)
    # IMPLIES capture (the reply must be captured to re-ingress it). Force capture_response here so the
    # capture-validity guards below also gate a re-ingress declaration; the cross-registry check that
    # reingress_to names an existing Loopback() inbound runs in build_check_registry (it sees the whole
    # registry). A re-ingress on FILE/REMOTEFILE therefore fails with the "no synchronous response" error.
    refuse_unnamed_connection_refs(
        spec.settings, f"outbound connection {name!r}", direction="outbound"
    )
    reingress_to = spec.settings.get("reingress_to")
    if reingress_to is not None:
        if not reingress_to.strip():  # a str here; refused at declaration as on origin/main
            raise WiringError(
                f"outbound connection {name!r}: reingress_to must be a non-empty inbound name (ADR 0013)"
            )
        spec.settings["capture_response"] = True
    # #67 (ADR 0013 amendment): capturing a stored-proc's OUT params + scalar return value IMPLIES
    # capture, so the capture-validity guards (and the connector) treat it as a capturing outbound.
    # BACKLOG #3724: an env() ref does not force it, or capture would stay on after the ref resolves
    # False. Each reader of the flags ORs the two once resolved.
    out_params = spec.settings.get("capture_out_params")
    if out_params and not isinstance(out_params, EnvRef):
        spec.settings["capture_response"] = True
    # ADR 0082 (#134): opt-in HL7 batch aggregation. Gate at the wiring choke point so `check`/dry-run
    # rejects an unsupportable config before any store is opened.
    if batch is not None and spec.type is not ConnectorType.MLLP:
        # BHS/BTS framing is HL7v2-specific; other transports have no batch-envelope analogue. The
        # outbound has no content_type (inbound-only), so gate on the MLLP connector type itself.
        raise WiringError(
            f"outbound connection {name!r}: batch aggregation is MLLP (HL7v2) only, "
            f"not {spec.type.value.upper()} (ADR 0082)."
        )
    refuse_capture_conflicts(
        spec.type, spec.settings, f"outbound connection {name!r}", batched=batch is not None
    )
    if spec.settings.get("tls_client_subjects"):
        # BACKLOG #4907: an inbound control. A destination never reads it, so an outbound that sets
        # it would read as pinning the downstream server's identity while pinning nothing.
        raise WiringError(
            f"outbound connection {name!r}: tls_client_subjects names the senders an inbound "
            "listener admits; a destination never reads it, so it is refused here. To pin the "
            "downstream server, use tls_ca_file (and tls_ca_pin)."
        )
    # ADR 0015: WS-* / mutual-TLS validity for SOAP, at `check`/dry-run time (no store). The url-scheme
    # checks (https required for a client cert, cleartext-credential refusal) need the resolved url and
    # run in SoapDestination.__init__; the structural ones below work on the unresolved spec (an EnvRef
    # is truthy, so presence/pairing checks hold even before env() resolution).
    if spec.type is ConnectorType.SOAP:
        cert = spec.settings.get("client_cert_file")
        key = spec.settings.get("client_key_file")
        if bool(cert) != bool(key):
            raise WiringError(
                f"outbound connection {name!r}: SOAP client_cert_file and client_key_file must be set "
                "together (a client cert needs its key) (ADR 0015)."
            )
        if cert and spec.settings.get("verify_tls") is False:
            raise WiringError(
                f"outbound connection {name!r}: SOAP client cert is incompatible with verify_tls=false "
                "(presenting an identity to an unverified peer is incoherent) (ADR 0015)."
            )
        pw_type = spec.settings.get("ws_password_type", "text")
        if pw_type == "digest":  # nosec B105 -- a password *type*, not a secret
            raise WiringError(
                f"outbound connection {name!r}: SOAP ws_password_type='digest' is retired "
                "(BACKLOG #1171, ASVS 11.4.1). Its PasswordDigest construction is SHA-1 by profile "
                "definition, and it protected nothing this connector was not already protecting: a "
                "UsernameToken over a cleartext hop is refused, so the channel carries the "
                "credential either way. Use 'text'."
            )
        if pw_type != "text":
            raise WiringError(
                f"outbound connection {name!r}: SOAP ws_password_type must be 'text', value "
                "withheld (ADR 0015, BACKLOG #1171)."
            )
        if (spec.settings.get("ws_security") or spec.settings.get("ws_addressing")) and str(
            spec.settings.get("soap_version", "1.1")
        ) != "1.2":
            raise WiringError(
                f"outbound connection {name!r}: SOAP ws_security/ws_addressing require "
                "soap_version='1.2' (WS-Addressing/WS-Security are coherent only on SOAP 1.2) (ADR 0015)."
            )
        # ADR 0015 amendment (BACKLOG #236): body-secret substitution. The Handler emits placeholder
        # tokens; the transport swaps in the env()-resolved secret in send(), so the credential never
        # enters the persisted message. Refuse it together with reingress_to: re-ingress promotes the
        # (best-effort-scrubbed) partner reply into a first-class persisted message, and reingress_to
        # force-sets capture_response — widening the one surface the scrub can only cover best-effort.
        # (capture_response alone stays allowed: the feed needs its submit confirmation.)
        if spec.settings.get("body_secret_tokens") and spec.settings.get("reingress_to"):
            raise WiringError(
                f"outbound connection {name!r}: SOAP body_secrets is incompatible with reingress_to "
                "(re-ingress would persist a best-effort-scrubbed partner reply as a new message; "
                "use capture_response for reconciliation instead) (ADR 0015 amendment, #236)."
            )
    return OutboundConnection(
        name=name,
        spec=spec,
        retry=retry,
        ordering=ordering,
        internal_error=internal_error,
        buildup=buildup,
        stall=stall,
        batch=batch,
        simulate=simulate,
        auto_start=auto_start,
        deployed=deployed,
        schedule=schedule,
        dead_letter_days=dead_letter_days,
        priority=priority,
        metadata=metadata,
        waiting_display_delay=waiting_display_delay,
        cleartext_accepted=cleartext_accepted,
        cleartext_reason=cleartext_reason,
        tls_hop_attested=tls_hop_attested,
        tls_hop_attested_reason=tls_hop_attested_reason,
        tls_revocation_attested=tls_revocation_attested,
        tls_revocation_attested_reason=tls_revocation_attested_reason,
        source_file=source_file,
        source_line=source_line,
    )


def outbound(
    name: str,
    spec: ConnectionSpec,
    *,
    retry: RetryPolicy | None = None,
    ordering: OrderingMode | None = None,
    internal_error: InternalErrorPolicy | None = None,
    buildup: BuildupThreshold | None = None,
    stall: StallThreshold | None = None,
    batch: BatchConfig | None = None,
    simulate: bool = False,
    auto_start: bool = True,
    deployed: bool = True,
    schedule: Schedule | None = None,
    dead_letter_days: int | None = None,
    priority: Priority | None = None,
    metadata: Mapping[str, Any] | None = None,
    waiting_display_delay: float = 0.0,
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    tls_hop_attested: bool = False,
    tls_hop_attested_reason: str | None = None,
    tls_revocation_attested: bool = False,
    tls_revocation_attested_reason: str | None = None,
) -> None:
    """Declare an outbound connection that Handlers can ``Send`` to.

    ``retry``/``ordering``/``internal_error``/``buildup``/``stall`` override the global ``[delivery]``
    defaults for this connection only (omit to inherit). ``ordering`` defaults to FIFO — strict in-order
    delivery per connection; ``internal_error`` defaults to continue (dead-letter a code-error row and
    advance); ``buildup`` sets the ``queue_buildup`` alert thresholds for this lane; ``stall`` sets the
    ``message_stall`` oldest-undelivered-age threshold (Corepoint "Max Message Stall", off by default).
    ``simulate=True``
    runs the full pipeline but **suppresses the real egress** (shadow / parallel-run mode, #15) — no
    bytes leave the box and the message still finalizes PROCESSED. ``dead_letter_days`` (#34, ADR 0027)
    overrides the global ``[retention].dead_letter_days`` window for this outbound's dead-lettered bodies:
    ``None`` inherits the global window, ``0`` keeps them forever, ``>0`` prunes after that many days (also
    a ``connections.toml`` key). ``priority`` (#61, ADR 0048) tags this outbound with a DR / priority
    tier (``critical``/``normal``/``low``): ``None`` inherits the global ``[delivery].priority`` default,
    an explicit value overrides it; under a DR run-profile the engine builds only outbound connectors
    whose resolved tier rank meets ``[dr].priority_threshold`` — a below-threshold outbound reports
    ``status:"filtered"`` and queues its routed rows for later delivery (also a ``connections.toml`` key).
    ``metadata`` attaches free-form operator labels (Tier 4) surfaced by the API, never used for
    delivery.

    ``deployed`` (#233, ADR 0111) declares the connection **present in the config but not deployed**:
    ``True`` (the default) is today's behaviour; ``False`` keeps it in the graph (``validate``/``check``/
    ``graph --json`` still see it, and its already-queued rows are never swept) while the engine never
    builds it, never resolves its ``env()`` values and spawns no delivery worker — a ``Send`` to it is
    declined and logged rather than queued. Unlike ``simulate=True`` (the lane IS built and DOES take
    rows) and unlike a DR/scheduler park (rows are retained and retried), **nothing queues to it at
    all**. It **wins** over ``auto_start``. Also a ``connections.toml`` key.

    ``cleartext_accepted`` (ADR 0153) declares that **this** outbound's hop is cleartext, is NOT secure,
    and the operator accepts that — with a mandatory ``cleartext_reason`` recorded for the audit trail.
    It yields a loud WARN at every construction (never a silent ALLOW) and lets the hop cross even under
    ``[security].enforcement = enforce``. It is the opposite claim to a connection's ``tls_hop_attested``
    ("this hop *is* secure by means the engine cannot see", which ALLOWs), and the two are deliberately
    separate so the audit trail can tell a proxy-terminated hop from plaintext on a flat network. It
    is transitional on every connector that has ``tls = true`` to migrate to, ``Tcp()`` and ``X12()``
    included since BACKLOG #311 gave their outbounds TLS. Also a ``connections.toml`` key.

    ``tls_hop_attested`` (ADR 0092, owner ruling 2026-09-24) is that opposite claim: this hop is secure
    by means the engine cannot see, so an enforcing cleartext or verify-off refusal ALLOWs it. It needs
    a written ``tls_hop_attested_reason`` and it is reported as a loosening. It cannot be combined with
    ``cleartext_accepted``. Also a ``connections.toml`` key; never a transport setting.

    ``tls_revocation_attested`` (ADR 0173) declares that a revocation-checking PKI covers **this**
    outbound's *verifying* TLS hop, which the engine cannot check itself (stdlib ``ssl`` has no
    OCSP/CRL fetch). It lets the hop cross the revocation refusal under ``[security].enforcement =
    enforce``, and needs a written ``tls_revocation_attested_reason``, recorded in the WARNING audit
    line logged at every construction where it suppresses that refusal. It is a different claim from
    ``cleartext_accepted`` and never reaches a cleartext or verify-off hop. Also a
    ``connections.toml`` key."""
    file, line = _call_site()
    _active_registry().add_outbound(
        build_outbound_connection(
            name,
            spec,
            retry=retry,
            ordering=ordering,
            internal_error=internal_error,
            buildup=buildup,
            stall=stall,
            batch=batch,
            simulate=simulate,
            auto_start=auto_start,
            deployed=deployed,
            schedule=schedule,
            dead_letter_days=dead_letter_days,
            priority=priority,
            metadata=metadata,
            waiting_display_delay=waiting_display_delay,
            cleartext_accepted=cleartext_accepted,
            cleartext_reason=cleartext_reason,
            tls_hop_attested=tls_hop_attested,
            tls_hop_attested_reason=tls_hop_attested_reason,
            tls_revocation_attested=tls_revocation_attested,
            tls_revocation_attested_reason=tls_revocation_attested_reason,
            source_file=file,
            source_line=line,
        )
    )


def router(name: str) -> Callable[[RouterFn], RouterFn]:
    """Register a Router: ``def route(msg) -> list[str] | str | None`` (handler names; [] => unrouted)."""

    def decorate(fn: RouterFn) -> RouterFn:
        _active_registry().add_router(name, fn)
        return fn

    return decorate


def handler(
    name: str, *, accepts: HandlerAccepts | None = None
) -> Callable[[HandlerFn], HandlerFn]:
    """Register a Handler: ``def handle(msg) -> Send | SetState | SetMeta | Iterable[...] | None``
    (``None`` => filtered; any non-``str`` iterable — list, tuple, set, generator — fans out, BACKLOG
    #341; :class:`SetState` declares a cross-message state write, ADR 0005; :class:`SetMeta` attaches a
    per-message metadata key/value, ADR 0081 — both applied exactly-once in the handoff).

    ``accepts`` (ADR 0084) is an optional **pure** router-stage predicate — ``(msg) -> bool`` — that
    lets this handler decline a message at *routing* time, before a routed row is materialized: a
    decline then costs 0 transactions instead of the 2 an in-handler ``return []`` pays. Omitted (the
    default) the handler behaves exactly as today. See :data:`HandlerAccepts` for the purity contract
    (no live lookups — they raise in the router phase anyway; no ``state_get``/``response_get`` — they
    fail OPEN there and are rejected at load time; no mutation of the payload).

    **Disposition shift when migrating a filter.** Moving an in-handler ``return []`` to ``accepts=``
    changes a message that EVERY handler declines from ``FILTERED`` ("handlers ran, delivered nothing")
    to ``UNROUTED`` ("no handler took it") — the ratified ADR 0084 §4 semantic, since a declined handler
    never ran. Re-key any dashboard/alert that distinguishes the two buckets before migrating."""

    def decorate(fn: HandlerFn) -> HandlerFn:
        _active_registry().add_handler(name, fn, accepts)
        return fn

    return decorate


# --- loader ------------------------------------------------------------------


#: The scheme of :func:`config_code_digest`, apart from the config fingerprint's because it
#: hashes a different set of files.
_CODE_DIGEST_SCHEME: Final = b"mefor-config-code:v1\n"


def config_code_digest(source: Path | ConfigSnapshot) -> str | None:
    """A SHA-256 over every config module a load may run, ``_`` helpers included: each file's name
    and the digest of its bytes, in name order (vault BACKLOG #2724).

    ``source`` is the :class:`~messagefoundry.config.snapshot.ConfigSnapshot` a load ran, so the
    digest describes the bytes that ran (vault BACKLOG #2596), or a directory, which is read now.
    The loader records it on the graph, and a sandbox worker's load records its own; the engine
    refuses a worker whose digest differs. Python modules only: ``connections.toml`` changes the
    graph's names, which are compared anyway, and the worker serves the code sets the engine hands
    it. None when a module cannot be read, which is logged; a load refuses before it gets here
    (:func:`_require_loadable`), and :func:`load_snapshot` refuses a None digest too.

    Kept here rather than built on :mod:`messagefoundry.config.fingerprint`: importing that module
    would give every importer of the loader its comparison and hash operations in the crypto
    inventory (``scripts/security/crypto_inventory_check.py``)."""
    # Not strict: only the modules are digested, so a code-set table or value file that cannot be
    # read does not take the digest away.
    snapshot = (
        source if isinstance(source, ConfigSnapshot) else read_config_snapshot(source, strict=False)
    )
    # Only an unread module, or the unlistable directory, takes the digest away, as only those are
    # what a load refuses: a suffix test also caught a value file named ``*.py`` (BACKLOG #5334).
    unread = [rel for rel in snapshot.unreadable if rel == "." or _is_module_rel(rel)]
    if unread:
        # A module it could not read is not described by the rest.
        _logger.warning(
            "config module digest unavailable for %s: could not read %s",
            scrub_log_argument(str(snapshot.directory)),
            scrub_log_argument(", ".join(unread)),
        )
        return None
    digest = hashlib.sha256(_CODE_DIGEST_SCHEME)
    for name in snapshot.modules:
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(snapshot.files[name]).digest())
        digest.update(b"\0")
    return digest.hexdigest()


#: How every config-source refusal of a load begins.
_CONFIG_SOURCE_LEAD = "refusing to load config from"

#: The folder Python's source loader reads compiled modules from. A matching cache file there runs
#: in place of the source beside it, so whoever can write it changes the code a load runs.
_BYTECODE_CACHE_DIR = "__pycache__"


def config_source_trust_paths(
    directory: Path, *, refuse: Callable[[str], None] | None = None
) -> list[Path]:
    """Every path in ``directory`` whose writer could change what a load of it runs or reads, that
    the config-source policy judges: the list a caller may hand :func:`_check_trusted_paths` as its
    ``paths``. The folders above a link's paths are not on it, since another rule judges them;
    :func:`_config_source_trust_lists` returns them as its second list, and the load's check
    (:func:`_assert_safe_config_source`) walks both.

    The directory and each ``*.py`` (:func:`config_py_files`), and, when they exist, the
    ``__pycache__`` folder and each entry in it, ``connections.toml``, and the ``codesets`` folder
    with each table the loader reads from it. Each of those that is a link (:func:`_is_link`),
    the directory included, is followed by the object it resolves to and, for a file, that file's
    folder (:func:`_with_link_targets`, which says what ``refuse`` is handed). Both arms of the
    config load's trust check, Windows and POSIX, judge this list (vault BACKLOG #2626 step 3,
    #2596 step 4).

    **The cache folder is on the list although no load reads it.** The loader compiles each module
    from the bytes of its snapshot (:func:`load_config`), so a ``.pyc`` there never runs in place of
    its ``.py``. It once did: Python's ordinary source loader prefers a matching cache file and never
    compares the two, and the checks then read the ``.py`` alone (vault BACKLOG #2596). The folder
    stays vetted because a writer of it is a writer inside the config directory, and because tools
    other than the loader (``python -m``, an editor's run button) still read it.

    **Not on the list:** the value file and the settings file, which sit outside the config
    directory and are checked at ``serve`` start (:func:`assert_trusted_start_paths`), and the
    folders above ``directory`` as such, and the folders above a link's paths, which
    :func:`_config_source_trust_lists` lists apart (:func:`_with_link_targets` says which); a
    folder holding a link the walk names is on this list wherever it lies, above ``directory``
    too. A link at ``connections.toml``,
    ``codesets`` or a code-set table is listed even when it leads to nothing, so that it is
    refused, as a dangling module link is: a writer of the folder it points into could create the
    missing name before the read. So is a ``__pycache__`` link.
    The directory's own link is followed with no ``refuse``, so one that dangles raises ``OSError``
    rather than a refusal; a lax read (:func:`read_trusted_snapshot`) then lists the directory
    again, and refuses one that is gone as missing."""
    return _config_source_trust_lists(directory, refuse=refuse)[0]


def _config_source_trust_lists(
    directory: Path, *, refuse: Callable[[str], None] | None = None
) -> tuple[list[Path], list[Path]]:
    """:func:`config_source_trust_paths` as two lists: the paths the config-source policy judges,
    and then the folders above, which the trust-anchor walk's rule for a folder in a chain judges
    (:func:`_check_trusted_paths`). A folder on both is on the first list alone, so the stricter
    rule judges it."""
    # Lazy: connections_file imports this module (no circular import at load time).
    from messagefoundry.config.connections_file import CONNECTIONS_FILE_NAME

    paths = [directory, *config_py_files(directory)]
    cache = directory / _BYTECODE_CACHE_DIR
    if cache.is_dir():
        paths.append(cache)
        paths.extend(sorted(cache.iterdir()))
    elif _is_link(cache) or _unread_entry(cache):
        paths.append(cache)
    connections = directory / CONNECTIONS_FILE_NAME
    # A dangling link is listed too, so the link check refuses it rather than leaving it unread,
    # and so is a name whose lstat fails for any reason but absence, so the policy reads it.
    if connections.exists() or _is_link(connections) or _unread_entry(connections):
        paths.append(connections)
    codesets = directory / CODESETS_DIR_NAME
    if codesets.is_dir():
        paths.append(codesets)
        # The loader's own rule (code_sets.is_code_set_name), so a table spelled .CSV is vetted on
        # POSIX too.
        paths.extend(
            p
            for p in sorted(codesets.iterdir())
            if (p.is_file() or _is_link(p) or _unread_entry(p)) and is_code_set_name(p.name)
        )
    elif _is_link(codesets) or _unread_entry(codesets):
        paths.append(codesets)
    # The directory raises rather than being handed to refuse: see _with_link_targets.
    own, own_above = _with_link_targets(paths[:1])
    members, members_above = _with_link_targets(paths[1:], refuse=refuse)
    listed = list(dict.fromkeys(own + members))
    above = own_above + members_above
    if above:
        left_off = _folders_above_directory(directory) | set(listed)
        above = [p for p in dict.fromkeys(above) if p not in left_off]
    return listed, above


def _folders_above_directory(directory: Path) -> frozenset[Path]:
    """The folders above ``directory`` as given, and, where it is not itself a link, above the
    real folder it names: none is listed as a folder above a link's paths (docs/SERVICE.md, vault
    BACKLOG #3106). A config directory that is a link has the folders above its real folder
    listed, as the folders above any other link's target are. The given path's ``..`` is folded
    first, as the open folds it (:func:`_folded_as_opened`): ``Path.absolute`` keeps it, and
    ``a/b/../cfg`` would leave ``a/b``, which is not above the config directory, off the list."""
    given = _folded_as_opened(directory)
    folders = set(given.parents)
    if not _is_link(given):
        try:
            folders.update(given.resolve().parents)
        except (OSError, ValueError, RuntimeError) as exc:
            # Nothing more is left off the list, the stricter answer, so the load goes on.
            _logger.warning(
                "config directory %s could not be resolved (%s); only the folders above it as "
                "given are left off its trust list",
                scrub_log_argument(str(directory)),
                type(exc).__name__,
            )
    return frozenset(folders)


def _folded_as_opened(directory: Path) -> Path:
    """``directory`` made absolute with each ``..`` folded as an open of it folds it. On Windows that
    is the text (``os.path.abspath``), since Win32 folds ``..`` before it follows any link. On POSIX
    the kernel takes ``..`` as the parent of the folder the path reached so far, links followed, so
    the part before each ``..`` is resolved first (``os.path.realpath``) and its parent taken; the
    part after the last ``..`` is kept as written, so a link there is still seen as one."""
    if os.name == "nt":
        return Path(os.path.abspath(directory))
    parts = directory.absolute().parts
    folded = parts[0]
    for name in parts[1:]:
        if name == "..":
            folded = os.path.dirname(os.path.realpath(folded))
        elif name != ".":
            folded = os.path.join(folded, name)
    return Path(folded)


def _unread_entry(path: Path) -> bool:
    """Whether ``lstat`` of ``path`` fails for any reason but nothing being there, so a member at
    that name is listed for the policy to read rather than left off as absent (vault BACKLOG #2596
    step 4). ``_is_link`` logs the failure."""
    try:
        os.lstat(path)
    except ValueError:  # a name holding a NUL, which no file can have
        return False
    except OSError as exc:
        return not is_missing_directory(exc)
    return False


def _is_link(path: Path) -> bool:
    """Whether ``path`` is a symbolic link or, on Windows, any name-surrogate reparse point, a
    junction among them, whether or not it leads anywhere (``atomic_edit._names_a_link``).

    A name surrogate that is neither a symbolic link nor a junction names another object too, so
    it is walked as a link is, and :func:`_link_chain` refuses it (vault BACKLOG #2596 step 4).
    A path whose ``lstat`` fails is not a link, as ``Path.is_symlink`` answered when this used it,
    and a failure other than nothing being there is logged. The trust list keeps such a path:
    every ``*.py``, and ``__pycache__``, ``connections.toml``, ``codesets`` or a code-set table
    whose ``lstat`` so fails (:func:`_unread_entry`). The policy then reads it as a plain path
    (:func:`_check_trusted_paths` says what a failed read there does)."""
    # Lazy: atomic_edit imports the config layer's leaf modules, and only this test is needed.
    from messagefoundry.config.atomic_edit import _names_a_link

    try:
        info = os.lstat(path)
    except ValueError as exc:  # a name holding a NUL, which no file can have
        _logger.warning(
            "the config trust check could not tell whether %s is a link (%s); it is judged "
            "as a plain path",
            scrub_log_argument(repr(os.fspath(path))),
            type(exc).__name__,
        )
        return False
    except OSError as exc:
        if not is_missing_directory(exc):
            _logger.warning(
                "the config trust check could not tell whether %s is a link (%s); it is judged "
                "as a plain path",
                scrub_log_argument(str(path)),
                type(exc).__name__,
            )
        return False
    return _names_a_link(info)


def _with_link_targets(
    paths: list[Path], *, refuse: Callable[[str], None] | None = None
) -> tuple[list[Path], list[Path]]:
    """``paths`` with, after each one that is a link (:func:`_is_link`), the config directory
    included, the object it resolves to and, for a file, the folder holding that file (vault
    BACKLOG #2596); and the folders above those, as the second list.

    A load reads a link's target, so vetting the link alone let a config module that is a link into
    a writable folder pass: whoever can write that folder can swap the code the load runs, and on
    Windows the link object's own access list was read rather than the target's. The target is
    what :meth:`~pathlib.Path.resolve` answers: on POSIX that is Python's own ``realpath`` walk in
    userspace, and nothing here checks it against the object an open of the path reaches, as the
    ``serve`` start check does (:func:`_file_and_folder`).

    A link whose target cannot be resolved, or that leads to nothing at check time, is refused: a
    writer of the folder it points into could create the missing name before the read (Manager
    decision under the owner's standing instruction of 2026-10-22). That refusal is handed to
    ``refuse`` where one is given, and the link is listed with no target if ``refuse`` returns;
    with none given it raises ``OSError`` naming the link. The load's check hands it
    :func:`_refuse_unvetted_link`, which the dev/test escape does not downgrade.

    Each such link is then walked as the ``serve`` start check walks its own files
    (:func:`_member_link_chain`): what :func:`_link_chain` names is listed too, the real folder
    holding each link the walk follows, the folder holding the config directory's own link
    included, each link itself on Windows, and the object it reaches. A walk that cannot run, that
    reaches nothing, or that reaches another object than an open of the link, is refused the same way.

    **The folders above** each path listed for such a link are the second list, which the caller
    puts after every other path, less the folders above the config directory: each folder above
    the target, above the folder holding it, and above each folder and link the walk names
    (vault BACKLOG #2596 step 4). Whoever can rename one can put another folder, holding other
    code or another link, in its place after the check. They are judged by the trust-anchor walk's
    rule for a folder in a chain, not by the config-source policy (:func:`_check_trusted_paths`
    says what each passes); a folder also on the first list is judged by that policy alone.

    A path is not repeated within either list."""
    out: list[Path] = []
    above: list[Path] = []
    for path in paths:
        out.append(path)
        target = _resolved_link(path)
        if target is None:
            continue
        if isinstance(target, str):
            if refuse is None:
                raise OSError(errno.EINVAL, target, str(path))
            refuse(f"{_CONFIG_SOURCE_LEAD} {path}: {target}")
            continue
        reached = [target] if target.is_dir() else [target, target.parent]
        out += reached
        above += _folders_above(reached)
        chain = _member_link_chain(path)
        if isinstance(chain, str):
            if refuse is None:
                raise OSError(errno.EINVAL, chain, str(path))
            refuse(f"{_CONFIG_SOURCE_LEAD} {path}: {chain}")
            continue
        out += chain
        above += _folders_above(chain)
    return list(dict.fromkeys(out)), list(dict.fromkeys(above))


def _folders_above(paths: Iterable[Path]) -> list[Path]:
    """Every folder above each of ``paths``, nearest first, up to the root of its volume."""
    return [parent for path in paths for parent in path.parents]


def _member_link_chain(path: Path) -> list[Path] | str:
    """What :func:`_link_chain` names for the trust-list link at ``path``, or the reason as text
    where the walk cannot vouch for it: the walk could not run, or reached nothing, or reached
    another object than an open of ``path`` does (``os.path.samefile``, as
    :func:`_file_and_folder` checks it; vault BACKLOG #2596 step 4).

    The walk names the real folder holding each link it follows, each link itself on Windows, and
    the object it reaches, so a link in between, the folder holding it outside the config
    directory, and a Windows reparse point the walk cannot follow are vetted or refused, as the
    ``serve`` start check vets its own files (:func:`_file_and_folder`)."""
    try:
        chain, end = _link_chain(path)
        same = end is not None and os.path.samefile(path, end)
    except (OSError, ValueError) as exc:  # ValueError: a link target holding a NUL
        return f"its link chain could not be walked ({getattr(exc, 'strerror', None) or type(exc).__name__})"
    if end is None:
        return "the walk of its link chain reaches nothing where the link resolves to an object"
    if not same:
        return "the walk of its link chain reaches another object than the open of the link"
    return chain


def _resolved_link(path: Path) -> Path | str | None:
    """What the link at ``path`` resolves to: ``None`` where ``path`` is not a link, and the reason
    as text where its target cannot be resolved or leads to nothing at check time."""
    if not _is_link(path):
        return None
    try:
        target = path.resolve()
    except (OSError, ValueError, RuntimeError) as exc:
        # Not expected from a non-strict resolve on the interpreters this project supports;
        # caught so an unforeseen failure refuses the load rather than escaping it.
        return f"a link could not be resolved ({type(exc).__name__})"
    if not target.exists():
        # exists() is False for any stat failure, so this also covers a target the check
        # cannot reach (a permission fault, a link loop), not only one that is gone.
        return "a link leads to nothing the check can read at check time"
    return target


def _config_module_name(path: Path) -> str:
    # Derive a collision-free module name from the resolved absolute path (not just the stem):
    # two same-stem files in different dirs must not share __module__ (breaks pickling, dataclass
    # __module__, get_type_hints). Helpers are named the same way, so a helper is never registered
    # under the plain name a stdlib or installed module would use (vault BACKLOG #2780).
    digest = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[
        : _CONFIG_MODULE_SUFFIX_LEN - 1
    ]
    return f"{_CONFIG_MODULE_PREFIX}{path.stem}_{digest}"


def _is_helper_name(name: str) -> bool:
    """A top-level import name the helper convention covers: ``_``-prefixed and not dotted."""
    return name.startswith("_") and "." not in name and name.isidentifier()


def _same_file(origin: str | None, path: Path) -> bool:
    if not origin:
        return False
    try:
        return os.path.samefile(origin, path)
    except OSError:
        return False


def _refuse_shadowing_helper(name: str, path: Path) -> None:
    """Refuse a helper whose name is already a module's: ``_csv.py``, ``_json.py``, ``_pytest.py``.

    Helpers are served only to config modules (see :class:`_HelperImporter`), so such a helper can no
    longer replace the real module for the rest of the process. But ``import _csv`` in a config module
    would still mean two different things depending on whether ``_csv.py`` sits beside it, and the
    reader of the config cannot tell which one runs. So the name is refused, naming the file
    (vault BACKLOG #2780).

    The standard library has many ``_``-prefixed top-level modules (``_csv``, ``_json``,
    ``_strptime``, ``_decimal``, ...), and installed packages add more (``_cffi_backend``,
    ``_pytest``), so the ``_`` prefix alone never separated a helper from a real module. A module
    found at the helper's own path (the config dir on ``sys.path``, as when the engine runs from it)
    is the helper itself, not a clash."""
    if name in sys.stdlib_module_names:
        clash = "a standard library module"
    elif name in sys.modules and not _same_file(getattr(sys.modules[name], "__file__", None), path):
        clash = "a module this process has already imported"
    else:
        try:
            spec = importlib.machinery.PathFinder.find_spec(name)
        except (ImportError, ValueError):
            spec = None
        # A spec with no origin is a namespace package (a plain directory on sys.path), not a module.
        if spec is None or spec.origin is None or _same_file(spec.origin, path):
            return
        clash = "an installed module"
    raise WiringError(
        f"config helper {path.name} has the same name as {clash} ({name}); rename the helper, "
        f"for example to _cfg{name}.py, and update the imports that name it"
    )


# The exception classes an ``except`` clause can name that catch an ImportError. ``*`` stands for a
# bare ``except:``. ModuleNotFoundError catches only that subclass; see _guard_covers.
_IMPORT_GUARD_NAMES = frozenset(
    {"ImportError", "ModuleNotFoundError", "Exception", "BaseException", "*"}
)


def _caught_import_guards(handler: ast.ExceptHandler) -> frozenset[str]:
    """The names in ``except`` clause ``handler`` that can catch an ImportError (``builtins.X`` too)."""
    if handler.type is None:
        return frozenset({"*"})
    caught = handler.type
    names = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    found = {
        n.id if isinstance(n, ast.Name) else n.attr
        for n in names
        if isinstance(n, ast.Name | ast.Attribute)
    }
    return frozenset(found & _IMPORT_GUARD_NAMES)


def _guard_covers(caught: frozenset[str], exc: ImportError) -> bool:
    """Whether a guard catching ``caught`` would catch ``exc`` at run time."""
    if caught - {"ModuleNotFoundError"}:
        return True
    return bool(caught) and isinstance(exc, ModuleNotFoundError)


def _body_helper_imports(source: bytes, stems: frozenset[str]) -> list[tuple[str, frozenset[str]]]:
    """The helpers ``source`` imports inside a function body, each with what its ``try`` guards catch.

    Only function bodies: a module's top-level statements already ran, with their real control flow,
    so a top-level import that was skipped (``if TYPE_CHECKING``, a failed optional import) stays
    skipped. Inside a body the scan does NOT follow control flow: a helper named under an ``if`` that
    is never true, or in a function never called, is still loaded with the config. A body import is
    guarded only when a ``try`` around it has an ``except`` that can catch an ImportError (it names
    ``ImportError``, ``ModuleNotFoundError``, ``Exception`` or ``BaseException``, or is bare); the
    caller then lets that helper's own ``ImportError`` stand when the guard would catch it, so the
    guard decides at run time. ``contextlib.suppress`` is not read as a guard. ``[]`` when the source does not parse: it ran, so a later edit is the next
    load's to report."""
    if not any(stem.encode() in source for stem in stems):
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        # MemoryError and RecursionError are the parser's width and depth walls (BACKLOG #1858).
        return []
    found: list[tuple[str, frozenset[str]]] = []
    nothing: frozenset[str] = frozenset()

    def visit(node: ast.AST, in_function: bool, guarded: frozenset[str]) -> None:
        for child in ast.iter_child_nodes(node):
            child_guarded = guarded
            if isinstance(node, ast.Try | ast.TryStar) and any(child is st for st in node.body):
                for handler in node.handlers:
                    child_guarded = child_guarded | _caught_import_guards(handler)
            if in_function and isinstance(child, ast.Import):
                found.extend((a.name, child_guarded) for a in child.names if a.name in stems)
            elif (
                in_function
                and isinstance(child, ast.ImportFrom)
                and child.level == 0
                and child.module is not None
                and child.module in stems
            ):
                found.append((child.module, child_guarded))
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                visit(child, True, nothing)  # a try around a def does not guard what its body runs
            else:
                visit(child, in_function, child_guarded)

    try:
        visit(tree, False, nothing)
    except RecursionError:
        return found  # a deeply nested module that already ran; the preload covers what it reached
    return found


class _SnapshotLoader(importlib.abc.InspectLoader):
    """The import loader for one config module or helper: it serves the bytes the load's
    :class:`~messagefoundry.config.snapshot.ConfigSnapshot` holds for ``path``, once.

    It takes the place of the ``SourceFileLoader`` that ``spec_from_file_location`` gave a config
    module before (vault BACKLOG #2596). The module still executes through the import system's own
    ``exec_module``; only where the bytes come from changed. It has no bytecode methods, so it never
    reads or writes a ``__pycache__`` file, and it reads nothing from the directory: a sandbox
    worker that was sent the snapshot runs the same bytes.

    **One code object, for the load's own run.** The first :meth:`get_code` drops the snapshot, so
    nothing can run the module a second time through its spec (``runpy.run_module`` gets no code
    and refuses, as it did when a config module had no loader), and a module kept alive after a
    reload holds no snapshot bytes.

    No source and no ``get_data``. :mod:`inspect` and a traceback read the file on disk, which may
    hold other bytes than the ones that ran, as before this loader. ``pkgutil.get_data`` and
    :mod:`importlib.resources` find no resources beside a config module, since the snapshot holds
    only the files a load reads."""

    def __init__(self, files: Mapping[str, bytes], path: Path) -> None:
        self._files: Mapping[str, bytes] | None = files
        self._path = path

    def is_package(self, fullname: str) -> bool:
        return False

    def get_source(self, fullname: str) -> None:
        # No source: linecache would cache what this returned, for a file missing at that moment,
        # with no time to check it against, so a later load of the same path would show these lines.
        # linecache and inspect read the file, as they did when a config module had no loader.
        return None

    def get_code(self, fullname: str) -> CodeType | None:
        files, self._files = self._files, None
        if files is None:
            return None  # already run: exec_module and runpy refuse with an ImportError
        # compile() here, not InspectLoader.source_to_code, so a compile failure's innermost frame is
        # this package's, as _exec_module expects; the lookup is here too, inside its try. Compiled
        # from the bytes, so a PEP 263 coding line and a BOM are read from them, as the source loader
        # reads them. The file name is the path an author edits, which a traceback and a load
        # diagnostic name.
        return compile(files[self._path.name], str(self._path), "exec", dont_inherit=True)


class _HelperImporter:
    """Resolve a config module's ``import _helpers`` to a sibling ``_helpers.py``, for one load only.

    The loader runs non-``_`` modules under mangled names and skips ``_``-prefixed files as top-level
    modules, but CLAUDE.md section 4 documents importing shared ``_``-prefixed helpers from siblings.
    Those files are not on ``sys.path``, so Python cannot find them unaided (review low-10).

    This importer is bound into each config module and each helper as that module's own
    ``__import__`` (its ``__builtins__``), and nowhere else. Nothing is put on ``sys.meta_path`` and
    no helper is registered under its plain name, so an import anywhere else in the process -- another
    thread's first ``import csv`` during a reload, which reaches ``_csv`` -- never sees the config dir
    (vault BACKLOG #2780; this replaced a process-wide finder whose ``_`` scoping assumed no real
    top-level module starts with ``_``, which is false). A config-dir file named after a real module
    without a ``_`` (``os.py``, ``json.py``) is never served either (SEC-019, CWE-427).

    Because the binding lives in the module's globals, a Router or Handler that imports a helper
    inside its body resolves it at run time too, long after the load (vault BACKLOG #2783). So that
    the run-time path never reads the config dir or runs a file, every helper a function body imports
    is loaded during the load, once the config module that started the chain has finished (so an
    in-body import written to break a cycle still breaks it). An unguarded failure there is a load
    or ``check`` error rather than a dead-lettered message. After :meth:`close` the importer serves
    only the helpers already loaded.

    Two limits. Only the ``import`` statement goes through ``__import__``:
    ``importlib.import_module("_x")`` in a config module does not find a helper. And the module's
    builtins are a copy taken when the load starts, so a name added to :mod:`builtins` later is not
    seen by config code; a live view would cost a Python-level lookup on every builtin name a
    Handler reads, on the per-message path. :func:`_assert_safe_config_source` vets every ``*.py``
    (including ``_*``), so a helper sits inside the same trust boundary as its importers.

    Every helper is compiled from the load's :class:`~messagefoundry.config.snapshot.ConfigSnapshot`,
    never read from the directory, so a helper runs the bytes the load hashed, and a ``__pycache__``
    file is never consulted (vault BACKLOG #2596)."""

    def __init__(self, snapshot: ConfigSnapshot) -> None:
        self._snapshot = snapshot
        self._dir = snapshot.directory
        self._modules: dict[str, ModuleType] = {}
        self._open = True
        # Helper files whose body imports are not yet loaded, drained by preload().
        self._pending: list[Path] = []
        # What this load put in sys.modules, with what each name held before, for discard().
        self._registered: list[tuple[str, ModuleType, ModuleType | None]] = []
        # Optional helpers whose ImportError a guard is left to decide, by name: a textless stand-in
        # of the failure (only its type is read) and its withheld diagnostic, taken from its
        # traceback when it was recorded (vault BACKLOG #3249).
        self._failed: dict[str, tuple[ImportError, str]] = {}
        # The helper stems present when the load starts: the only names this importer serves, so an
        # ordinary ``import json`` in a Handler body costs one set lookup before the real import.
        self._files = {
            Path(name).stem: name for name in snapshot.modules if _is_helper_name(Path(name).stem)
        }
        self._stems = frozenset(self._files)
        self.builtins: dict[str, Any] = {**vars(builtins), "__import__": self._import}

    def close(self) -> None:
        """End the load: from now on serve only the helpers already loaded, and read no file.

        Also drops the load's bookkeeping. Each module's builtins point at this importer for the life
        of the graph, so a kept ``previous`` module would hold the generation before it alive, and
        that one the generation before it, for every reload of the service."""
        self._open = False
        self._registered.clear()
        self._pending.clear()

    def register(self, mod_name: str, module: ModuleType) -> None:
        """Put ``module`` in ``sys.modules`` as this load's own entry for ``mod_name``.

        The name is path-derived, so an earlier, live load of the same file holds the same name. The
        entry it replaces is kept so :meth:`unregister` and :meth:`discard` can put it back."""
        self._registered.append((mod_name, module, sys.modules.get(mod_name)))
        sys.modules[mod_name] = module

    def unregister(self, mod_name: str, module: ModuleType) -> None:
        """Undo :meth:`register` for one module that failed to run."""
        for index in range(len(self._registered) - 1, -1, -1):
            name, mine, previous = self._registered[index]
            if name == mod_name and mine is module:
                del self._registered[index]
                self._restore(name, mine, previous)
                return

    def discard(self) -> None:
        """Undo every :meth:`register` of this load (it failed): each name gets back what it held
        before, so a live graph loaded earlier from the same files keeps its modules. A name this load
        no longer owns -- a later load replaced it -- is left alone."""
        while self._registered:
            self._restore(*self._registered.pop())

    @staticmethod
    def _restore(mod_name: str, mine: ModuleType, previous: ModuleType | None) -> None:
        if sys.modules.get(mod_name) is not mine:
            return
        if previous is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = previous

    def drop_pending(self) -> None:
        """Forget queued body scans: the module that queued them failed (or they all ran)."""
        self._pending.clear()

    # The parameter names are __import__'s own, so a keyword call (``__import__(n, fromlist=[...])``)
    # in a config module still works.
    def _import(
        self,
        name: str,
        globals: Mapping[str, object] | None = None,
        locals: Mapping[str, object] | None = None,
        fromlist: Sequence[str] = (),
        level: int = 0,
    ) -> ModuleType:
        if level == 0 and name in self._stems:
            module = self._modules.get(name)
            if module is None and self._open:
                module = self._load(name)
            if module is not None:
                return module
            if not self._open:
                # Never fall through to the normal import: with the config dir on sys.path it would run
                # the file at run time and register it under its plain name.
                recorded = self._failed.get(name)
                if recorded is None:
                    raise ModuleNotFoundError(f"No module named {name!r}", name=name)
                failed, _detail = recorded
                raise ModuleNotFoundError(
                    f"No module named {name!r} (config helper failed at load: "
                    f"{type(failed).__name__})",
                    name=name,
                ) from failed
        return builtins.__import__(name, globals, locals, fromlist, level)

    def _load(self, name: str) -> ModuleType:
        path = self._dir / self._files[name]
        _refuse_shadowing_helper(name, path)
        mod_name = _config_module_name(path)
        module = self.new_module(mod_name, path)
        # Cached before it runs, as Python's own import does, so a helper cycle sees the partial module.
        self._modules[name] = module
        self.register(mod_name, module)
        try:
            self.run(module, path)
        except BaseException:
            del self._modules[name]
            self.unregister(mod_name, module)
            raise
        self._pending.append(path)
        return module

    def new_module(self, mod_name: str, path: Path) -> ModuleType:
        """A module named ``mod_name`` for the config file at ``path``, whose own ``import``
        statements resolve helpers through this load.

        Its spec names ``path`` as its origin, so ``__file__``, a traceback and a diagnostic name
        the file an author edits, and its loader is a :class:`_SnapshotLoader` over this load's
        snapshot, so it never finds a cache file. ``importlib.reload`` still refuses it: no finder
        on ``sys.meta_path`` knows its mangled name, so nothing runs it again from disk."""
        # Built by hand with has_location, as spec_from_file_location builds one, so the module
        # gets a __file__; spec_from_loader would leave it without one.
        loader = _SnapshotLoader(self._snapshot.files, path)
        spec = importlib.machinery.ModuleSpec(mod_name, loader, origin=str(path))
        spec.has_location = True  # sets __file__ from the origin
        module = importlib.util.module_from_spec(spec)
        module.__dict__["__cached__"] = None  # no cache file is ever read for it
        module.__dict__["__builtins__"] = self.builtins
        return module

    def run(self, module: ModuleType, path: Path) -> None:
        """Run ``module``'s body the way ``import`` runs one, by its spec's loader: the
        :class:`_SnapshotLoader` :meth:`new_module` gave it, over the snapshot's bytes for ``path``.

        Config modules are code by design (CLAUDE.md section 1); the directory's trust check (ADR
        0036) is what holds them, and docs/DANGEROUS-FUNCTIONALITY.md section 2 names this site."""
        spec = module.__spec__
        if spec is None or not isinstance(spec.loader, _SnapshotLoader):  # pragma: no cover
            raise WiringError(f"error loading config file {path.name}: not a snapshot module")
        spec.loader.exec_module(module)

    def source_of(self, filename: str) -> bytes | None:
        """The snapshot bytes a module compiled under ``filename`` ran, or ``None`` for a file
        this load did not compile. A diagnostic reads its line from these rather than from the
        directory, which may hold other bytes by now and which a sandbox worker never reads."""
        path = Path(filename)
        if path.parent != self._dir:
            return None
        return self._snapshot.files.get(path.name)

    def preload(self, path: Path) -> None:
        """Load every helper a function body in ``path`` imports -- and, in turn, every helper those
        helpers' bodies import -- so an in-body import works after the load. Called once ``path`` has
        finished running, so nothing it imports at top level is still half-initialized."""
        self._pending.append(path)
        while self._pending:
            self._preload_one(self._pending.pop(0))

    def _preload_one(self, current: Path) -> None:
        if not self._stems:
            return
        # The bytes that ran, from the snapshot: the directory is never read again.
        source = self._snapshot.files[current.name]
        for name, caught in _body_helper_imports(source, self._stems):
            if name in self._modules:
                continue
            recorded = self._failed.get(name)
            if recorded is not None:
                failed, detail = recorded
                # Already failed under a guard elsewhere; this import site must be guarded too, or
                # every message through it would fail.
                if not _guard_covers(caught, failed):
                    # Engine wording, so _exec_module keeps this text: the helper and the importer
                    # are files the loader chose, and the detail was taken from the failure's own
                    # traceback when it was recorded, under the same withholding.
                    raise WiringError(
                        f"config helper {name}.py failed to load "
                        f"({detail}; {_WITHHELD}), and "
                        f"{current.name} imports it outside an ImportError guard"
                    ) from failed
                continue
            try:
                self._load(name)
            except ImportError as exc:
                if not _guard_covers(caught, exc):
                    raise
                # An optional helper whose own import failed, under a guard that catches it: left
                # unloaded, so the run-time import raises ModuleNotFoundError (chained to this) and the
                # guard decides, as it would have. Any other failure is not optional and fails the
                # load. Kept as a textless stand-in, so neither its text nor its frames outlive the
                # load. Names only, never the exception text (CLAUDE.md section 9).
                self._failed[name] = (
                    _textless_import_error(exc),
                    _failure_detail(
                        self._dir.resolve(), self._files[name], exc, source_of=self.source_of
                    ),
                )
                _logger.warning(
                    "config helper %s failed to load (%s) and is left to the ImportError guard in %s",
                    safe_name(f"{name}.py"),
                    _type_name(exc),
                    safe_name(current.name),
                )


# Serializes the shared module-global load state (_active, sys.modules mutations) so a reload
# offloaded to a worker thread can't race a concurrent validate/load (review low-3).
_load_lock = threading.Lock()


@contextmanager
def _loading(snapshot: ConfigSnapshot, registry: Registry) -> Iterator[_HelperImporter]:
    """Hold the load lock, publish ``registry`` as the active declaration target **and its code sets
    as the active set** (so a module-top-level ``code_set(...)`` resolves), and yield the load's
    :class:`_HelperImporter` over ``snapshot``, closed on exit so it serves only what this load
    imported. A load that raises inside this block gets back, in ``sys.modules``, whatever each of
    its names held before, so a live graph loaded earlier from the same files keeps its modules. (A
    failure after the block -- graph validation, the connections.toml merge -- leaves this load's
    entries, as it leaves its config modules'.)

    Under a CLI command whose stdout carries its result, a ``print()`` the modules run goes to
    stderr: :func:`~messagefoundry.author_output.author_code_stdout` (vault BACKLOG #3474)."""
    global _active
    helpers = _HelperImporter(snapshot)
    with _load_lock:
        _active = registry
        # Code sets are published BEFORE the modules run so a top-level capture resolves; the registry
        # already holds them (loaded in load_config/validate_config), and activated() restores cleanly.
        try:
            with _code_sets_activated(registry.code_sets), author_code_stdout():
                yield helpers
        except BaseException:
            helpers.discard()
            raise
        finally:
            _active = None
            helpers.close()


def read_trusted_snapshot(directory: str | Path, *, strict: bool = False) -> ConfigSnapshot:
    """Read the config directory a load runs, after its trust check: the one read of it.

    Refuses a missing directory (:class:`~messagefoundry.config.fingerprint.ConfigDirMissing`), a
    source :func:`_assert_safe_config_source` refuses, and a directory or file the load needs but
    cannot read (``WiringError``). A file only the fingerprint covers (``environments/*.toml``) that
    cannot be read is left out and named in :attr:`ConfigSnapshot.unreadable`, as the observational
    fingerprint names it. With ``strict``, any file or folder it cannot read raises its
    ``OSError`` instead, so the snapshot's digest covers every file the fingerprint names: the
    digest a dual-control release checks. Blocking."""
    directory = Path(directory)
    # Fail loudly on a missing/typo'd dir: Path.glob() on a nonexistent dir yields nothing, so the
    # engine would otherwise start with an empty graph — a silently dead interface (review M-24).
    _require_config_dir(directory, strict=strict)
    try:
        _assert_safe_config_source(directory)
    except ConfigDirMissing:
        raise
    except OSError as exc:
        # Its walk raises what it cannot list, and a path it could not vet must not load. Outside
        # strict that is a refusal, not a raw error, which a reload would answer as a 500.
        if strict:
            raise
        unvetted: OSError | None = exc
    else:
        unvetted = None
    if unvetted is not None:
        # Judged again, outside the handler so its raise carries no __context__: a directory that
        # cannot be listed refuses as unreadable, and one gone as missing (vault BACKLOG #5248). A
        # fault deeper in it, such as in its code-set folder, is the refusal below.
        try:
            _require_config_dir(directory, strict=False)
        except (OSError, WiringError):
            # ConfigDirMissing and ConfigDirUnlistable each replace the walk's fault: log it.
            _logger.warning(
                "config directory %s failed its listing after its trust walk could not vet it: %s",
                scrub_log_argument(str(directory)),
                scrub_log_argument(safe_exc(unvetted, limit=REFUSAL_LOG_LIMIT)),
            )
            raise
        raise WiringError(
            f"{_CONFIG_SOURCE_LEAD} {directory}: could not vet it: {safe_exc(unvetted)}"
        ) from unvetted
    snapshot = read_config_snapshot(directory, strict=strict)
    # Before the directory is judged again, so that judging it cannot replace a fault this read
    # recorded with a different answer.
    _require_loadable(snapshot)
    if not strict and not snapshot.files:
        # A lax read reads a vanished directory as an empty one; a load must not run that as an
        # empty graph. Judged again: missing if it is gone, refused if it cannot be read (BACKLOG
        # #3157).
        _require_config_dir(directory, strict=False)
    return snapshot


def _require_config_dir(directory: Path, *, strict: bool) -> None:
    """Raise unless ``directory`` can be listed.

    :class:`~messagefoundry.config.fingerprint.ConfigDirMissing` when no directory can be opened by
    that path (:func:`~messagefoundry.config.fingerprint.is_missing_directory`), or by a name
    ``os.scandir`` refuses outright. A reload maps only that to not_found, so a directory moved
    away after the reload's own check still answers as missing (BACKLOG #3157). Any other fault
    is refused by :func:`_refuse_config_dir`. Listed, not ``is_dir``, which answers ``False`` for a
    share Windows cannot reach or a parent this account cannot traverse, and so would call either
    one missing. A directory that lists while ``is_dir`` says no is a fault too: the two calls
    disagree about the one path whose modules what follows this check runs."""
    try:
        with os.scandir(directory):
            pass
    except ValueError as exc:
        # An embedded NUL, which is_dir answered False for.
        _logger.warning(
            "config directory %s cannot be opened: %s",
            scrub_log_argument(str(directory)),
            scrub_log_argument(safe_exc(exc)),
        )
    except OSError as exc:
        if not is_missing_directory(exc):
            _refuse_config_dir(directory, exc, strict=strict)
    else:
        if directory.is_dir():
            return
        _refuse_config_dir(
            directory,
            PermissionError(
                errno.EACCES, "config directory lists but is_dir says no", str(directory)
            ),
            strict=strict,
        )
    # Outside the handler, so the error it replaces does not ride __context__.
    raise ConfigDirMissing(f"config directory not found: {directory}")


def _refuse_config_dir(directory: Path, fault: OSError, *, strict: bool) -> NoReturn:
    """Raise ``fault`` with ``strict``, whose caller logs it, and otherwise log it and raise the
    refusal a lax read's unlistable ``.`` gets."""
    if strict:
        raise fault
    _logger.warning(
        "config directory %s could not be read: %s",
        scrub_log_argument(str(directory)),
        scrub_log_argument(safe_exc(fault)),
    )
    raise _unreadable_source(directory, (".",)) from fault


def _require_loadable(snapshot: ConfigSnapshot) -> None:
    """Refuse a snapshot missing a file a load would read: it cannot run bytes it does not have."""
    missing = snapshot.unreadable_loaded
    if missing:
        raise _unreadable_source(snapshot.directory, missing)


def _unreadable_source(directory: Path, unreadable: Sequence[str]) -> WiringError:
    """The refusal of a load that could not read ``unreadable``: :class:`ConfigDirUnlistable`
    where that includes the directory itself (``.``), a plain ``WiringError`` otherwise."""
    refusal = ConfigDirUnlistable if "." in unreadable else WiringError
    return refusal(f"refusing to load config from {directory}: {unreadable_text(unreadable)}")


def load_config(
    directory: str | Path, *, allow_empty: bool = False, snapshot: ConfigSnapshot | None = None
) -> Registry:
    """Load every ``*.py`` config module in ``directory`` (sorted; ``_*`` skipped) into a Registry.

    Config modules are **executed** in-process with the engine's full privilege, so the source
    location is part of the trust boundary: :func:`_assert_safe_config_source` refuses a
    group/world-writable directory before any code runs. Blocking: an async caller (engine reload)
    should run this via ``asyncio.to_thread`` so heavy user-config imports don't stall listeners.

    **One read, then the bytes it read** (vault BACKLOG #2596). The directory is read once, into a
    :class:`~messagefoundry.config.snapshot.ConfigSnapshot` (:func:`read_trusted_snapshot`), and
    everything the load runs or parses comes from it: each module and helper is compiled from its
    bytes by the loader itself, so a ``__pycache__`` file is never consulted, and the code sets and
    ``connections.toml`` are parsed from it. The graph carries the snapshot
    (:attr:`Registry.config_snapshot`), so its fingerprint and a sandbox worker use the same bytes.
    ``snapshot`` is one the caller already read with :func:`read_trusted_snapshot`, such as the one a
    dual-control release checked against its approval; the directory is then not read again.

    ``allow_empty`` is passed straight to :meth:`Registry.validate` and suppresses the empty-graph
    refusal only. It exists for ``messagefoundry check --allow-empty-config`` (BACKLOG #1648) and
    is deliberately NOT reachable from ``serve``: a running engine must never start on a graph that
    would receive and send nothing."""
    directory = Path(directory)
    if snapshot is None:
        snapshot = read_trusted_snapshot(directory)
    # Resolved, so the graph names the directory it came from even if a link in the path moves.
    return load_snapshot(snapshot, allow_empty=allow_empty, source_dir=directory.resolve())


def load_snapshot(
    snapshot: ConfigSnapshot,
    *,
    allow_empty: bool = False,
    source_dir: Path | None = None,
    code_sets: Mapping[str, CodeSet] | None = None,
) -> Registry:
    """Load the graph ``snapshot`` holds, reading nothing from disk.

    :func:`load_config` once the directory is read and checked. A ``[sandbox].mode=subprocess``
    worker calls it with the snapshot its engine sent, so a worker, a respawned one included, runs
    the bytes the engine loaded and never reads the directory (vault BACKLOG #2596). The trust
    check belongs to whoever read the snapshot; this function runs what it is given.
    ``source_dir`` is recorded as :attr:`Registry.source_dir`, the snapshot's directory when
    omitted. ``code_sets``, when given, are the tables the load publishes in place of parsing the
    snapshot's ``codesets/``: a worker is sent the engine's parsed tables and not their files, so
    one boot frame does not carry each table twice."""
    _require_loadable(snapshot)
    directory = snapshot.directory
    code_digest = config_code_digest(snapshot)
    if code_digest is None:
        # The sandbox compares a worker's digest only when the engine has one (BACKLOG #5334).
        raise WiringError(
            f"{_CONFIG_SOURCE_LEAD} {directory}: the config modules' digest could not be "
            "computed, so a sandbox worker's config code could not be compared with it"
        )
    registry = Registry(
        source_dir=source_dir if source_dir is not None else directory,
        code_digest=code_digest,
        config_snapshot=snapshot,
    )
    # Load the bundle's reference tables (codesets/ relative to the config dir) BEFORE importing the
    # config modules, so a module-top-level code_set(...) capture resolves. A bad/duplicate table is a
    # WiringError here (fail loud), like a bad env value; a missing codesets/ dir is fine (no tables).
    if code_sets is not None:
        registry.code_sets = dict(code_sets)
    else:
        try:
            registry.code_sets = code_sets_from_files(
                snapshot.code_set_files, directory / CODESETS_DIR_NAME
            )
        except CodeSetError as exc:
            raise WiringError(str(exc)) from exc
    with _loading(snapshot, registry) as helpers:
        for name in snapshot.modules:
            if not name.startswith("_"):
                _exec_module(directory / name, helpers)
    # Connections may also be authored as data (ADR 0007): merge connections.toml into the SAME
    # registry the code-first inbound()/outbound() calls populated, before validating the whole graph.
    # Imported lazily to avoid a wiring<->connections_file import cycle. A name in both surfaces is a
    # duplicate WiringError via add_inbound/add_outbound (no silent precedence).
    from messagefoundry.config.connections_file import (
        connections_file_path,
        load_connections_data,
    )

    if snapshot.connections is not None:
        # Named as the live file, or the candidate a `connections_edit` write is validating before
        # it replaces the live one (vault BACKLOG #2782); the bytes are the snapshot's.
        load_connections_data(snapshot.connections, connections_file_path(directory), registry)
    registry.validate(allow_empty=allow_empty)
    return registry


# Group-write (0o020) | world-write (0o002): a writable bit for anyone but the owner.
_GROUP_WORLD_WRITABLE = 0o022

# --- Windows config-source trust (SEC-003, CWE-732) --------------------------
#
# On Windows the config dir + each *.py DACL/owner is parsed in-process (mirroring the POSIX
# group/world-writable + foreign-owner check) and a source whose DACL grants a broad/low-privilege
# principal a write-class right is refused. The check used to be an unconditional no-op, delegating
# entirely to install-time ACLs — but Windows is the documented primary deployment target and the
# installer does not lock the config dir, so an inherited write ACE could let a low-privileged local
# user rewrite a module that then executes as the engine service account (local privilege escalation).

# Any ALLOWED ACE granting one of these access rights is "write-class" — enough to rewrite/replace the
# executed code or hijack its ACL. FILE_WRITE_DATA/APPEND/WRITE_EA/WRITE_ATTRIBUTES + DELETE + the two
# ACL-control bits (WRITE_DAC/WRITE_OWNER) + GENERIC_WRITE/GENERIC_ALL.
_WIN_WRITE_MASK = (
    0x00000002  # FILE_WRITE_DATA
    | 0x00000004  # FILE_APPEND_DATA
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)

# What the config-source check refuses: the write class above, plus FILE_DELETE_CHILD (0x40). On a
# folder that bit lets its holder delete any file in it whatever that file's own access list says,
# so a holder on the config directory can drop a module from the graph the engine runs (BACKLOG
# #5622, #8251 item 13). On a file it means nothing, so it is checked on every path, with no stat to
# tell the two apart; ``_WIN_WRITE_MASK`` stays equal to ``anchor_path.WIN_FILE_MASK``.
_WIN_CONFIG_WRITE_MASK = _WIN_WRITE_MASK | 0x00000040  # FILE_DELETE_CHILD

# Broad/low-privilege well-known SIDs that must never hold a write-class right on executed config.
_WIN_REJECTED_SIDS = frozenset(
    {
        "S-1-1-0",  # Everyone
        "S-1-5-11",  # NT AUTHORITY\Authenticated Users
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-4",  # NT AUTHORITY\INTERACTIVE
        "S-1-5-7",  # NT AUTHORITY\Anonymous Logon
    }
)

# BUILTIN\Administrators, the group a foreign owner must resolve into to be trusted.
_WIN_ADMINISTRATORS_SID = "S-1-5-32-544"

# NT SERVICE\TrustedInstaller, the Windows servicing identity. It can replace any system file
# already and owns ``C:\`` and ``C:\Program Files`` as Windows ships them, so refusing it as an
# owner or a grantee would refuse on no evidence. ``auth/anchor_path.py`` trusts it the same way.
_WIN_TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

# Literal SIDs whose holder administers this machine whatever domain it is joined to.
_WIN_ADMIN_SIDS = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM
        _WIN_ADMINISTRATORS_SID,
        _WIN_TRUSTED_INSTALLER_SID,
    }
)

# SIDs trusted to hold write on executed config (the directory owner, and the current process user
# unless it is LocalService or NetworkService, are added at evaluation time): the admin SIDs above,
# plus two owner-relative placeholders.
#
# CREATOR OWNER (S-1-3-0) and OWNER RIGHTS (S-1-3-4) are trusted because neither names a principal
# this ACL can be read against, so refusing them would refuse on no evidence: S-1-3-4 carries the
# CURRENT owner's effective rights, and S-1-3-0 is an inherit-only placeholder Windows replaces with
# the CREATOR's SID when the ACE is inherited by a child. They appear on ordinary inherited ACLs (e.g.
# the user-profile temp dir) and must not be refused.
#
# Do NOT read that as "they alias the owner, so the owner arm covers them". It does not hold for
# S-1-3-0 (a creator is not necessarily the current owner — ownership can be transferred afterwards),
# and the owner arm is skipped entirely when the process token cannot be read (``self_sid is None`` in
# :func:`_evaluate_config_dacl`). The justification is the paragraph above, not the owner arm.
_WIN_TRUSTED_SIDS = _WIN_ADMIN_SIDS | frozenset(
    {
        "S-1-3-0",  # CREATOR OWNER (inherit-only placeholder: resolved to the child's creator)
        "S-1-3-4",  # OWNER RIGHTS (the current owner's effective rights)
    }
)

# Relative identifiers (a SID's last sub-authority) of the well-known administrator principals inside a
# machine/domain SID (``S-1-5-21-<authority>-<RID>``): the built-in Administrator account and the
# Domain / Schema / Enterprise Admins groups. Unlike SYSTEM these vary per domain, so they cannot be
# listed as literal SIDs.
_WIN_ADMIN_RIDS = frozenset(
    {
        500,  # the built-in Administrator account
        512,  # Domain Admins
        518,  # Schema Admins
        519,  # Enterprise Admins
    }
)

# The admin RIDs above that name a GROUP (Domain, Schema, Enterprise Admins): the only ones a
# grantee may carry (:func:`_is_domain_admin_group_sid`). 500 is an account.
_WIN_ADMIN_GROUP_RIDS = frozenset({512, 518, 519})

# ACE type byte (ACE_HEADER.AceType) for an ACCESS_ALLOWED_ACE, the only granting type whose
# trustee the reader parses.
_WIN_ACCESS_ALLOWED_ACE_TYPE: Final = win32_sid.ACCESS_ALLOWED_ACE_TYPE

# ACE types that can GRANT a right in a DACL: allowed, compound, object, callback and callback-object.
# A callback or object entry grants conditionally, so the policy cannot say whom it applies to and
# refuses one that carries a write-class right (BACKLOG #5622; ``auth/anchor_path.py`` reads the
# same set). Deny entries are not here: they can only take a right away.
_WIN_GRANTING_ACE_TYPES: Final = win32_sid.GRANTING_ACE_TYPES

# LocalService and NetworkService run many services, so the engine running as one of them does not
# make that SID the engine's alone: self-trust skips them, as a grantee and as an owner.
_WIN_SHARED_SERVICE_SIDS = frozenset({"S-1-5-19", "S-1-5-20"})


def _is_well_known_admin_sid(sid: str) -> bool:
    """Whether ``sid`` names an administrator by its well-known form alone, with no lookup.

    Deciding these syntactically keeps the Administrators-membership lookup off the path for every
    ordinary SYSTEM- or admin-owned install, which is what makes a fail-closed membership arm
    affordable in :func:`_evaluate_config_dacl`.

    **Known limitation, deliberately accepted (ADR 0036 Amendment A).** The RID arm matches an admin
    RID under *any* machine/domain authority, not only this machine's or a domain it trusts, so a
    directory carrying a foreign ``S-1-5-21-<other machine>-500`` owner (an NTFS volume from another
    host: removable media, a mounted VHD, a restored backup) is trusted here. Narrowing it needs the
    local machine SID *and* the trusted-domain list, and the naive narrowing — requiring the owner's
    authority to match ``self_sid``'s — breaks the ordinary case, because the engine's default run-as
    identity is a virtual account (``S-1-5-80-*``) with no machine authority to compare. The RID arm
    exists so a legitimate domain admin owner resolves at all; the local-only membership lookup cannot
    see a nested domain group."""
    if sid in _WIN_ADMIN_SIDS:
        return True
    parts = sid.split("-")
    # A machine/domain SID is S-1-5-21-<three sub-authorities>-<RID>: exactly 8 dash-separated parts.
    # Anything shorter (e.g. "S-1-5-21-1-500") is malformed, and matching it would widen the arm to
    # strings no Windows API produces. isascii() rejects the Unicode digits int() would otherwise
    # accept ("٥٠٠" parses as 500); isdigit() rejects a sign or surrounding space.
    if len(parts) != 8 or parts[:4] != ["S", "1", "5", "21"]:
        return False
    rid_text = parts[-1]
    if not (rid_text.isascii() and rid_text.isdigit()):
        return False
    return int(rid_text) in _WIN_ADMIN_RIDS


def _is_domain_admin_group_sid(sid: str) -> bool:
    """Whether ``sid`` is a Domain, Schema or Enterprise Admins group SID by its form alone.

    These are the only domain-relative grantees the DACL pass trusts, and only once the local
    Administrators lookup resolves them (BACKLOG #5622). A group, not an account: UAC marks these
    groups deny-only in an unelevated token, so a write grant to one is usable only by an elevated
    administrator, who could take ownership anyway. A user account's own SID is never deny-only, so
    a grant to one does not depend on elevation, and a non-owner account stays refused as a grantee
    (the built-in Administrator, RID 500, included)."""
    return (
        _is_well_known_admin_sid(sid)
        and sid not in _WIN_ADMIN_SIDS
        and int(sid.rsplit("-", 1)[1]) in _WIN_ADMIN_GROUP_RIDS
    )


def _evaluate_config_dacl(
    owner_sid: str,
    aces: Sequence[tuple[int, int, str]],
    self_sid: str | None,
    owner_in_admins: Callable[[str], bool | None],
) -> str | None:
    """Pure DACL + owner policy: return a refusal reason, or ``None`` if the source is trusted.

    ``aces`` is ``(ace_type, access_mask, trustee_sid)`` tuples as strings (``ConvertSidToStringSidW``
    form), with an empty trustee for every type but 0x00. A source is refused when any **ALLOWED**
    ACE grants a **write-class** right to a principal that is neither the file owner, nor the current
    process user, nor a trusted admin/SYSTEM/TrustedInstaller SID, nor a Domain/Schema/Enterprise
    Admins group that resolves as a direct member of Administrators
    (:func:`_is_domain_admin_group_sid`) — and unconditionally when a broad/low-privilege SID
    (Everyone/Authenticated Users/Users/…) holds such a right. Any other granting entry type
    (compound, object, callback) carrying a write-class right refuses too, because its trustee or
    condition cannot be judged here. A LocalService or NetworkService process user is not
    self-trusted: other services share that SID (BACKLOG #5622). The write class also holds
    FILE_DELETE_CHILD (:data:`_WIN_CONFIG_WRITE_MASK`).

    The **owner** is then vetted in its own right (CONFIG-2), mirroring the POSIX arm's refusal of a
    foreign uid: an owner holds WRITE_DAC implicitly, so a low-privilege owner can rewrite the code
    this loader executes as the service account no matter what the DACL currently says. The owner
    passes as the current process user (unless that user is LocalService or NetworkService, which
    other services share), as a well-known admin SID (:func:`_is_well_known_admin_sid`), or as a
    resolved member of Administrators. ``owner_in_admins`` returning ``None`` means the
    membership could **not** be determined, and that is a **refusal**, not a warning-and-proceed —
    ASVS v5.0.0 V16.5.3 (fail gracefully and securely, no fail-open when validation logic errors).
    The refusal carries the documented ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` escape because it is
    raised through :func:`_refuse_unsafe_config_source`, which says where that escape is honoured.

    Order matters, and it is not cosmetic: the ACEs are evaluated first so an observed insecure ACE is
    reported as itself instead of being masked by the owner verdict, and the scan runs past an entry
    it cannot judge, so a definite insecure entry later in the list is reported ahead of it. A
    ``self_sid`` of ``None`` (the
    process token could not be read) **skips** the owner comparison here, because there is nothing to
    compare an owner against. This function does not refuse on it; the caller does.
    :func:`_enforce_windows_paths` refuses an unreadable token before any path is evaluated
    (BACKLOG #1654), so the skip is reached only when an honoured
    ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` has downgraded that refusal, and the ACE pass still runs
    for that load.

    Kept free of ctypes so the policy is unit-testable on every platform."""
    # The engine's own SID earns self-trust only when no other service can hold it.
    engine_sid = self_sid if self_sid not in _WIN_SHARED_SERVICE_SIDS else None
    trusted = set(_WIN_TRUSTED_SIDS)
    trusted.add(owner_sid)
    if engine_sid is not None:
        trusted.add(engine_sid)
    unsure: str | None = None  # the first entry that cannot be judged, reported if none is worse
    for ace_type, access_mask, trustee_sid in aces:
        if ace_type not in _WIN_GRANTING_ACE_TYPES:
            continue  # DENY ACEs never grant a right
        if not access_mask & _WIN_CONFIG_WRITE_MASK:
            continue  # read/execute-only ACE (e.g. Users:RX on a repo checkout) is fine
        if ace_type != _WIN_ACCESS_ALLOWED_ACE_TYPE:
            unsure = unsure or (
                f"a compound, object or callback access entry (type 0x{ace_type:02x}) grants write "
                "access, and this check cannot tell whom it applies to"
            )
            continue
        if trustee_sid in _WIN_REJECTED_SIDS:
            return f"a broad/low-privilege principal ({trustee_sid}) has write access"
        if trustee_sid in trusted:
            continue
        if trustee_sid == self_sid:
            return (
                f"the account the engine runs as ({trustee_sid}) has write access, but other "
                "services share that identity, so it is not trusted as the engine's own"
            )
        # The RID arm alone would trust an admin group of any domain (ADR 0036 Amendment A accepted
        # that for owners only), so a grantee must also resolve as a member of Administrators here.
        if _is_domain_admin_group_sid(trustee_sid):
            member = owner_in_admins(trustee_sid)
            if member is True:
                continue
            if member is None:
                unsure = unsure or (
                    f"an administrators group ({trustee_sid}) has write access, and its "
                    "Administrators membership could not be resolved"
                )
                continue
        return f"a non-owner, non-admin principal ({trustee_sid}) has write access"
    # A definite owner refusal is reported ahead of an entry the scan could not judge.
    return _config_owner_problem(owner_sid, self_sid, engine_sid, owner_in_admins) or unsure


def _config_owner_problem(
    owner_sid: str,
    self_sid: str | None,
    engine_sid: str | None,
    owner_in_admins: Callable[[str], bool | None],
) -> str | None:
    """The owner arm of :func:`_evaluate_config_dacl`: a refusal reason, or ``None``."""
    if self_sid is None or owner_sid == engine_sid or _is_well_known_admin_sid(owner_sid):
        return None
    owner_is_admin = owner_in_admins(owner_sid)
    if owner_is_admin:
        return None
    if owner_sid == self_sid:
        who = "is the account the engine runs as, but other services share that identity"
    else:
        who = "is not the account the engine runs as"
    if owner_is_admin is None:
        return (
            f"the owner ({owner_sid}) {who}, and its Administrators membership could not be "
            "resolved"
        )
    if owner_sid == self_sid:
        return f"the owner ({owner_sid}) {who}, so it can rewrite the code this loader executes"
    return (
        f"the owner ({owner_sid}) is neither the account the engine runs as nor an administrator, "
        f"so it can rewrite the code this loader executes"
    )


# ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND: a candidate *.py removed between the glob and the read.
_WIN_PATH_GONE_ERRORS = frozenset({2, 3})

#: The read failures of the config directory's own owner and DACL that say nothing about its policy,
#: only that the directory was not there to read: gone (2, 3), or on a share Windows cannot reach,
#: the errors a listing reads the same way (``_UNREACHABLE_WINERRORS``: 53 and 67).
#: :func:`_assert_safe_config_source` alone may answer such a refusal from a listing of the
#: directory (vault BACKLOG #5248, #3535).
_WIN_CONFIG_DIR_UNREACHED_ERRORS = _WIN_PATH_GONE_ERRORS | _UNREACHABLE_WINERRORS


class _ConfigDirUnreached(WiringError):
    """The refusal of a config directory whose own owner and DACL read failed with one of
    :data:`_WIN_CONFIG_DIR_UNREACHED_ERRORS`. A ``WiringError`` with the refusal's own text, so every
    caller refuses it as before; its type alone tells the load it may judge the directory again. A
    policy refusal is never one, so no later listing can replace it."""


def _refuse_unreached_config_dir(refuse: Callable[[str], None], message: str) -> None:
    """``refuse(message)``, with a refusal it raises marked as :class:`_ConfigDirUnreached`."""
    try:
        refuse(message)
    except WiringError as exc:
        refusal = exc
    else:
        return
    # Outside the handler, so the marked copy carries no __context__: it is the same refusal.
    raise _ConfigDirUnreached(str(refusal))


@dataclass(frozen=True, slots=True)
class _WinPathSecurity:
    """What the Win32 read of one candidate path returned, before any policy is applied.

    :func:`_win32_config_source_probes` fills this in with ctypes, and
    :func:`_enforce_windows_paths` decides on it. The split lets every error arm of the Windows
    check run on the Linux CI leg: a test hands the enforcer a fake reader at this boundary instead of
    replacing the check itself (BACKLOG #1654). The enforcer reads the fields in order, and the first
    one that failed is the one its refusal names."""

    # GetNamedSecurityInfoW's return value. Non-zero means the read failed and nothing below was read.
    status: int = 0
    # The system's text for a non-zero status, so a refusal that stops the service says what failed.
    status_text: str = ""
    # False for a NULL DACL, which grants everyone full control.
    dacl_present: bool = True
    # The owner as a string SID, or None when ConvertSidToStringSidW could not render it.
    owner_sid: str | None = None
    # (ace_type, access_mask, trustee_sid) per ACE, or None when the DACL walk could not read it all.
    aces: tuple[tuple[int, int, str], ...] | None = None
    # Why ``aces`` is None, when the walk said, such as an entry too short to hold its rights.
    aces_reason: str = ""


@dataclass(frozen=True, slots=True)
class _WinConfigSourceProbes:
    """The Win32 inputs the Windows config-source check reads, bundled at the ctypes boundary.

    ``self_sid`` is the engine process's own user SID, or ``None`` when its token could not be read.
    ``read_path`` reads one path's owner and DACL. ``owner_in_admins`` answers local Administrators
    membership, where ``None`` means it could not be determined."""

    self_sid: str | None
    read_path: Callable[[Path], _WinPathSecurity]
    owner_in_admins: Callable[[str], bool | None]
    #: Reads one folder above a link's paths with the trust-anchor walk's own reader
    #: (``anchor_path.windows_host_readers``), which keeps each entry's flags. ``None``, as test
    #: stand-ins leave it, judges that folder from ``read_path``'s entries with no flags, so no
    #: entry there reads as inherit-only.
    read_folder_above: Callable[[Path], WinSecurity] | None = None


def _enforce_windows_paths(
    paths: Sequence[Path],
    probes: _WinConfigSourceProbes,
    *,
    lead: str,
    refuse: Callable[[str], None],
    first_is_required: bool = False,
    above: Sequence[Path] = (),
) -> None:
    """Hand ``refuse`` a reason for each path in ``paths`` that does not read clean and pass the
    policy, and for each of ``above`` that the folder-in-a-chain rule refuses
    (:func:`_check_trusted_paths`, :func:`_folder_above_problem`). Each message starts with
    ``lead``.

    For a config load ``paths`` is :func:`config_source_trust_paths`, the same list the POSIX arm
    reads; that function says what it holds. With ``first_is_required``, a not-found read of the
    first path refuses outright: that is the config directory itself. That refusal, and one of a read of it that could not reach its share,
    is a :class:`_ConfigDirUnreached`, which the load may answer from a listing of the directory.
    Any other path that is gone by the time it is read is skipped, as below.

    **A read that fails also REFUSES** (ADR 0036 Amendment B, BACKLOG #1654). That covers at least a
    ``GetNamedSecurityInfoW`` error, an owner SID that cannot be rendered, a DACL that cannot be
    enumerated, and a process token that cannot be read. Each refusal goes through
    :func:`_refuse_unsafe_config_source`, so ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` downgrades it to a
    WARNING where that function honours it. That is the same shape as the owner-membership arm. A check that could not finish has not
    shown the code safe to execute, and ASVS v5.0.0 V16.5.3 forbids proceeding on that.

    With the escape honoured, an unreadable token lets the load go on with the owner comparison skipped,
    and the ACE pass still runs. A per-path read failure skips that one path.

    One read failure is not a refusal: a ``*.py`` that is gone by the time it is read, confirmed by
    ``os.path.lexists`` so a dangling link (which reads as not-found too) still refuses. A file that
    no longer exists is not code this load can execute. The POSIX arm skips a path with nothing
    there too; :func:`_check_trusted_paths` says what it does with any other failed read.

    Kept free of ctypes so the whole decision is testable on every platform. ``above`` is judged
    even where ``paths`` is empty."""
    if paths and probes.self_sid is None:
        refuse(
            f"{lead} {paths[0]}: this process's own user SID could not be read, so the owner "
            f"of each path cannot be vetted; see docs/SERVICE.md"
        )
    for index, path in enumerate(paths):
        sec = probes.read_path(path)
        is_config_dir = first_is_required and index == 0
        if sec.status in _WIN_PATH_GONE_ERRORS and not is_config_dir and not os.path.lexists(path):
            continue
        if sec.status != 0:
            detail = f": {sec.status_text}" if sec.status_text else ""
            message = (
                f"{lead} {path}: its owner and DACL could not be read (Win32 "
                f"error {sec.status}{detail}), so it cannot be shown safe to execute; see "
                f"docs/SERVICE.md for required permissions"
            )
            if is_config_dir and sec.status in _WIN_CONFIG_DIR_UNREACHED_ERRORS:
                _refuse_unreached_config_dir(refuse, message)
            else:
                refuse(message)
            continue
        # A NULL DACL means "no DACL present": everyone is implicitly allowed full control. That is an
        # observed insecure state, not an inability to read one.
        if not sec.dacl_present:
            refuse(
                f"{lead} {path}: it has no DACL at all (a null DACL: everyone "
                f"implicitly has full control); see docs/SERVICE.md for required permissions"
            )
            continue
        if sec.owner_sid is None:
            refuse(
                f"{lead} {path}: its owner SID could not be resolved, so it "
                f"cannot be shown safe to execute; see docs/SERVICE.md for required permissions"
            )
            continue
        if sec.aces is None:
            why = f" ({sec.aces_reason})" if sec.aces_reason else ""
            refuse(
                f"{lead} {path}: its DACL could not be enumerated{why}, so it "
                f"cannot be shown safe to execute; see docs/SERVICE.md for required permissions"
            )
            continue
        reason = _evaluate_config_dacl(
            sec.owner_sid, sec.aces, probes.self_sid, probes.owner_in_admins
        )
        if reason is not None:
            refuse(
                f"{lead} writable-by-others path {path}: {reason}; "
                f"see docs/SERVICE.md for required permissions"
            )
    for folder in above:
        problem = _folder_above_problem(folder, probes)
        if problem is not None:
            refuse(
                f"{lead} folder above a link {folder}: {problem}; "
                f"see docs/SERVICE.md for required permissions"
            )


def _folder_above_problem(folder: Path, probes: _WinConfigSourceProbes) -> str | None:
    """Why the trust-anchor walk's rule for a folder in a chain refuses ``folder``
    (``anchor_path.evaluate_windows_object``, ``anchor_path.WIN_DIR_MASK``), or ``None``. A read
    that failed is a finding of that rule, so it refuses too."""
    from messagefoundry.auth.anchor_path import DIRECTORY, WinTrust, evaluate_windows_object

    if probes.read_folder_above is not None:
        sec = probes.read_folder_above(folder)
    else:
        sec = _as_anchor_security(probes.read_path(folder))
    trust = WinTrust(probes.self_sid, probes.owner_in_admins)
    findings = evaluate_windows_object(str(folder), DIRECTORY, sec, trust)
    return findings[0].reason if findings else None


def _as_anchor_security(sec: _WinPathSecurity) -> WinSecurity:
    """``sec`` as ``anchor_path.WinSecurity``, every entry with no flags: what a probe with no
    folder-above reader gives :func:`_folder_above_problem`."""
    from messagefoundry.auth.anchor_path import WinSecurity

    if sec.status != 0:
        detail = f": {sec.status_text}" if sec.status_text else ""
        return WinSecurity(owner=None, aces=(), error=f"Win32 error {sec.status}{detail}")
    if not sec.dacl_present:
        return WinSecurity(owner=sec.owner_sid, aces=None)
    if sec.aces is None:
        return WinSecurity(owner=sec.owner_sid, aces=(), error="its DACL could not be enumerated")
    return WinSecurity(
        owner=sec.owner_sid, aces=tuple((kind, 0, mask, sid) for kind, mask, sid in sec.aces)
    )


def _assert_safe_config_source_windows(
    paths: Sequence[Path],
    *,
    lead: str,
    refuse: Callable[[str], None],
    first_is_required: bool = False,
    above: Sequence[Path] = (),
) -> None:
    """Windows NTFS-DACL/owner check mirroring the POSIX guard (SEC-003), over ``paths``, and the
    folder-in-a-chain rule over ``above`` (:func:`_check_trusted_paths`).

    Reads the Win32 inputs through :func:`_win32_config_source_probes` and hands them to the pure
    :func:`_enforce_windows_paths`, which makes every decision, including what a failed read means.
    All ctypes work stays behind the ``sys.platform == 'win32'`` guard so mypy/lint pass on the
    Linux CI leg (mirrors :mod:`messagefoundry.secrets_dpapi`).

    **The one Windows seam.** The config load and the ``serve`` start check (vault BACKLOG #2626)
    both read through it, so the test suites replace this one name with clean readers on win32,
    where the checkout's own access list grants ``BUILTIN\\Users`` write."""
    if sys.platform != "win32":  # pragma: no cover - guard for type-checker / non-Windows
        return
    _enforce_windows_paths(
        paths,
        _win32_config_source_probes(),
        lead=lead,
        refuse=refuse,
        first_is_required=first_is_required,
        above=above,
    )


def _win32_config_source_probes() -> _WinConfigSourceProbes:
    """Build the ctypes/advapi32 readers for :func:`_enforce_windows_paths`.

    Nothing here decides. Each reader reports what it could and could not read, and the enforcer
    turns a failed read into a refusal."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows config-source readers run only on Windows")
    import ctypes
    from ctypes import wintypes

    from messagefoundry import win32_sid

    # The SID, account and token prototypes and the DACL walk come from the leaf win32_sid, which
    # auth/anchor_path.py's reader also uses.
    advapi32, kernel32 = win32_sid.sid_libraries()

    # Declare prototypes so 64-bit pointers aren't truncated to a default c_int arg (which raises an
    # OverflowError on a high address). PVOID = c_void_p; PSID/PACL/PSECURITY_DESCRIPTOR are pointers.
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,  # pObjectName
        ctypes.c_int,  # SE_OBJECT_TYPE
        wintypes.DWORD,  # SECURITY_INFORMATION
        ctypes.POINTER(ctypes.c_void_p),  # ppsidOwner
        ctypes.POINTER(ctypes.c_void_p),  # ppsidGroup
        ctypes.POINTER(ctypes.c_void_p),  # ppDacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSecurityDescriptor
    ]
    # GetNamedSecurityInfoW(pObjectName, SE_FILE_OBJECT=1, SecurityInfo, ppOwner, ppGroup, ppDacl,
    # ppSacl, ppSecurityDescriptor). We request OWNER (0x1) | DACL (0x4). The SD is allocated by the
    # API and must be LocalFree'd; the owner/DACL pointers point INTO that buffer (do not free them).
    _SE_FILE_OBJECT = 1
    _OWNER_SECURITY_INFORMATION = 0x00000001
    _DACL_SECURITY_INFORMATION = 0x00000004

    def _sid_to_str(sid_ptr: int) -> str | None:
        return win32_sid.sid_text(advapi32, kernel32, sid_ptr)

    # LOCALGROUP_MEMBERS_INFO_0 — level 0 of NetLocalGroupGetMembers returns member SIDs only. Levels
    # 1..3 return NAMES, and translating a domain member's SID to a name is what reaches out to a domain
    # controller; level 0 keeps the lookup on the local SAM/LSA. That matters because the owner arm is
    # fail-closed: a lookup that could block on an unreachable DC would turn a network partition into a
    # refused start. The cost of staying local is that only DIRECT members are seen — an account that is
    # an administrator only through a nested domain group does not resolve, and is refused.
    class _LOCALGROUP_MEMBERS_INFO_0(ctypes.Structure):
        _fields_ = (("lgrmi0_sid", ctypes.c_void_p),)

    _MAX_PREFERRED_LENGTH = 0xFFFFFFFF
    _ERROR_MORE_DATA = 234
    # With MAX_PREFERRED_LENGTH the API allocates as much as it needs, so a real local Administrators
    # group is one page. The budget bounds a provider that keeps saying "more data" without ever
    # draining; it is a termination guard, not a size limit anyone should tune.
    _MAX_MEMBER_PAGES = 64

    def _administrators_group_name() -> str | None:
        # NetLocalGroupGetMembers takes a NAME, so resolve BUILTIN\Administrators to its localized one
        # ("Administratoren", "Administradores", ...). S-1-5-32-544 is a BUILTIN SID that LSA resolves
        # locally, so this lookup does not depend on a domain controller either.
        sid_ptr = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(_WIN_ADMINISTRATORS_SID, ctypes.byref(sid_ptr)):
            return None
        try:
            name_len = wintypes.DWORD(0)
            domain_len = wintypes.DWORD(0)
            use = ctypes.c_int(0)
            advapi32.LookupAccountSidW(  # sizing probe: fails by design, fills the two lengths
                None,
                sid_ptr,
                None,
                ctypes.byref(name_len),
                None,
                ctypes.byref(domain_len),
                ctypes.byref(use),
            )
            if name_len.value == 0:
                return None
            name = ctypes.create_unicode_buffer(name_len.value)
            domain = ctypes.create_unicode_buffer(max(domain_len.value, 1))
            if not advapi32.LookupAccountSidW(
                None,
                sid_ptr,
                name,
                ctypes.byref(name_len),
                domain,
                ctypes.byref(domain_len),
                ctypes.byref(use),
            ):
                return None
            return name.value
        finally:
            if sid_ptr:
                kernel32.LocalFree(sid_ptr)

    def _unresolved(why: str) -> tuple[frozenset[str], bool]:
        """Log why the membership lookup gave up, then report an EMPTY, INCOMPLETE result.

        Every abandon path funnels through here because the arm it feeds is fail-closed: it stops the
        service, and without this line the operator sees one string — "its Administrators membership
        could not be resolved" — for a missing netapi32, an access-denied enumeration, an unreadable
        member SID and a short read alike, with no way to tell which."""
        _logger.warning(
            "config-source trust guard could not resolve local Administrators membership (%s); an "
            "owner that is neither the run-as account nor a well-known admin SID, or an admins "
            "group holding write, will be REFUSED "
            "(see docs/SERVICE.md for the required config-dir ownership)",
            why,
        )
        return frozenset(), False

    def _local_administrators_members() -> tuple[frozenset[str], bool]:
        """Direct member SIDs of the local Administrators group, and whether the read was COMPLETE.

        The completeness flag is why this returns a pair rather than an optional set. Membership is
        **monotone**: a SID found in a partial enumeration really is a member, so a partial read can
        still answer *yes* soundly. Only a *no* needs the full set — and answering *no* from a short
        read is what would refuse a legitimate admin owner while reporting, confidently and wrongly,
        that it "is neither the account the engine runs as nor an administrator"."""
        try:
            netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
        except OSError:
            # No netapi32 on this SKU: unresolvable, and the caller refuses a non-well-known owner.
            return _unresolved("netapi32 is not available on this Windows SKU")
        netapi32.NetLocalGroupGetMembers.restype = wintypes.DWORD
        netapi32.NetLocalGroupGetMembers.argtypes = [
            wintypes.LPCWSTR,  # servername (NULL = this machine)
            wintypes.LPCWSTR,  # localgroupname
            wintypes.DWORD,  # level
            ctypes.POINTER(ctypes.c_void_p),  # bufptr
            wintypes.DWORD,  # prefmaxlen
            ctypes.POINTER(wintypes.DWORD),  # entriesread
            ctypes.POINTER(wintypes.DWORD),  # totalentries
            ctypes.POINTER(ctypes.c_void_p),  # resumehandle
        ]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]

        group = _administrators_group_name()
        if group is None:
            return _unresolved(
                "BUILTIN\\Administrators could not be resolved to its local group name"
            )
        members: set[str] = set()
        resume = ctypes.c_void_p(0)
        for _page in range(_MAX_MEMBER_PAGES):
            buf = ctypes.c_void_p()
            read = wintypes.DWORD(0)
            total = wintypes.DWORD(0)
            rc = netapi32.NetLocalGroupGetMembers(
                None,
                group,
                0,
                ctypes.byref(buf),
                _MAX_PREFERRED_LENGTH,
                ctypes.byref(read),
                ctypes.byref(total),
                ctypes.byref(resume),
            )
            if rc not in (0, _ERROR_MORE_DATA):
                # rc is a NET_API_STATUS: 5 is ERROR_ACCESS_DENIED (a SAM-access hardening baseline,
                # or a domain controller where the group object's own ACL decides), 2220 is
                # NERR_GroupNotFound. Naming the number is the difference between an operator who can
                # look it up and one who only knows the service will not start.
                return _unresolved(f"NetLocalGroupGetMembers returned status {rc}")
            try:
                entries = ctypes.cast(buf, ctypes.POINTER(_LOCALGROUP_MEMBERS_INFO_0))
                for i in range(read.value):
                    member_ptr = entries[i].lgrmi0_sid
                    member = _sid_to_str(member_ptr) if member_ptr else None
                    if member is None:
                        # Keep what was read: membership is monotone, so the SIDs already collected
                        # are still sound evidence for a YES. Only the NO becomes unavailable.
                        return frozenset(members), False
                    members.add(member)
            finally:
                if buf:
                    netapi32.NetApiBufferFree(buf)
            if rc == _ERROR_MORE_DATA:
                # A "there is more" page that yielded nothing cannot have advanced the resume handle,
                # so looping again asks the identical question — an unbounded spin inside load_config
                # (startup, and every POST /config/reload) rather than an answer.
                if read.value == 0:
                    return _unresolved("NetLocalGroupGetMembers made no progress across a page")
                continue
            # rc == 0 terminates the enumeration. totalentries counts what was available from THIS
            # resume position, so a final page that read fewer than it was promised is a short read.
            # It is not an error and nothing is logged: the members collected still answer YES, and
            # only a NO is withheld.
            return frozenset(members), read.value >= total.value
        return _unresolved(
            f"the Administrators enumeration did not finish in {_MAX_MEMBER_PAGES} pages"
        )

    # One enumeration per load, not per candidate file: the directory and its *.py share an owner in
    # every realistic layout, and the group does not change mid-load. A list is the memo cell because
    # the result is a tuple whose "not yet computed" state must stay distinct from any valid value.
    admins_cache: list[tuple[frozenset[str], bool]] = []

    def _owner_in_admins(sid: str) -> bool | None:
        if not admins_cache:
            admins_cache.append(_local_administrators_members())
        members, complete = admins_cache[0]
        if sid in members:
            return True  # monotone: a SID present in a partial read is still genuinely a member
        return False if complete else None

    def _read_path(path: Path) -> _WinPathSecurity:
        # Copy everything out as Python values before the descriptor is freed: the owner and DACL
        # pointers point INTO the descriptor GetNamedSecurityInfoW allocated.
        owner_sid_ptr = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        rc = advapi32.GetNamedSecurityInfoW(
            ctypes.c_wchar_p(str(path)),
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid_ptr),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sd_ptr),
        )
        try:
            if rc != 0:
                return _WinPathSecurity(status=int(rc), status_text=ctypes.FormatError(rc).strip())
            if not dacl_ptr:
                return _WinPathSecurity(dacl_present=False)
            owner_addr = owner_sid_ptr.value
            owner_sid = _sid_to_str(owner_addr) if owner_addr else None
            if owner_sid is None:
                return _WinPathSecurity(owner_sid=None)
            # Copy exactly the DACL's own AclSize bytes, bounded by the descriptor's allocation, and
            # walk the copy with the shared walk, so each entry is read from its own bytes: an
            # entry too short to hold the rights or SID its type carries never takes them from the
            # next entry or from past the DACL (BACKLOG #5622 added item 1). A DACL that does not
            # fit its descriptor, or an incomplete walk, is an unreadable DACL, which the enforcer
            # refuses.
            copied = win32_sid.copy_dacl(kernel32, sd_ptr.value, dacl_ptr.value)
            if isinstance(copied, str):
                return _WinPathSecurity(owner_sid=owner_sid, aces=None, aces_reason=copied)
            acl = ctypes.create_string_buffer(copied, len(copied))
            walk = win32_sid.dacl_entries(acl.raw)
            entries, reason = win32_sid.dacl_aces(
                walk, lambda offset: _sid_to_str(ctypes.addressof(acl) + offset)
            )
            if reason is not None:
                return _WinPathSecurity(owner_sid=owner_sid, aces=None, aces_reason=reason)
            aces = tuple((ace_type, mask, trustee) for ace_type, _flags, mask, trustee in entries)
            return _WinPathSecurity(owner_sid=owner_sid, aces=aces)
        finally:
            if sd_ptr:
                kernel32.LocalFree(sd_ptr)

    hosts: list[Any] = []

    def _read_folder_above(path: Path) -> WinSecurity:
        # The anchor walk's own reader, built on first use: most loads have no folder above.
        from messagefoundry.auth.anchor_path import DIRECTORY, windows_host_readers

        if not hosts:
            hosts.append(windows_host_readers())
        read: Callable[[str, str], WinSecurity] = hosts[0].read_security
        return read(str(path), DIRECTORY)

    return _WinConfigSourceProbes(
        # The run-as account's SID, so a config dir the service account itself owns passes.
        self_sid=win32_sid.process_user_sid(advapi32, kernel32),
        read_path=_read_path,
        owner_in_admins=_owner_in_admins,
        read_folder_above=_read_folder_above,
    )


def _refuse_unsafe_config_source(message: str) -> None:
    """Raise ``WiringError(message)`` unless the dev/test escape is honoured, then warn instead.

    Fail-closed by default: a PHI service must not execute config Python a low-privileged user can
    rewrite. ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` (off by default; never set in production)
    downgrades the refusal to a loud warning for a user-writable dev/CI checkout. Symmetric across the
    POSIX and Windows guards.

    **The escape is clamped (vault BACKLOG #2599).** It is honoured only with
    ``MEFOR_SECURITY_ENFORCEMENT=warn`` in the same environment. Under ``enforce`` it is inert and the
    refusal names it, so an operator who set it learns why it did nothing.
    :func:`~messagefoundry.config.settings.insecure_config_source_escape_permitted` owns the rule and
    the reasoning. Every load passes through here, so no entry point can skip the clamp.

    A locked install (``-LockConfigDir``) does not trip the permission arms. It can still trip a
    Windows read-failure arm (ADR 0036 Amendment B), and the cure there is to fix what made the read
    fail, not to set the escape."""
    # Local import keeps the settings <-> wiring module load order independent (no circular import).
    from messagefoundry.config.settings import (
        INSECURE_CONFIG_SOURCE_ESCAPE_ENV,
        SECURITY_ENFORCEMENT_ENV,
        insecure_config_source_allowed,
        insecure_config_source_escape_permitted,
    )

    if insecure_config_source_escape_permitted():
        _logger.warning(
            "%s — proceeding because %s is set on an instance at %s=warn (dev/test override; "
            "NEVER set this in production)",
            message,
            INSECURE_CONFIG_SOURCE_ESCAPE_ENV,
            SECURITY_ENFORCEMENT_ENV,
        )
        return
    if insecure_config_source_allowed():
        # True in every case that reaches here: no dial in the environment, a dial that is not
        # warn, warn in the settings file only, and two spellings of the dial that disagree.
        raise WiringError(
            f"{message}. {INSECURE_CONFIG_SOURCE_ESCAPE_ENV} is set but not honoured: it works only "
            f"with {SECURITY_ENFORCEMENT_ENV}=warn in the same environment, and every spelling of "
            "that name there must say warn. The settings file's dial does not count, and under "
            "[security].enforcement = enforce the escape is refused. Lock the config directory "
            "instead (docs/SERVICE.md)"
        )
    raise WiringError(message)


def _refuse_unvetted_link(message: str) -> NoReturn:
    """Raise ``WiringError(message)`` for a trust-list link that cannot be resolved or leads to
    nothing at check time, whatever the dev/test escape says: nothing about what it leads to was
    vetted (Manager decision d20261121T195422910-02289f, after vault BACKLOG #6654 item 2). The
    ``serve`` start check differs for a link it can walk to a missing name: it vets the folder
    that name would sit in, through the escape-aware refusal."""
    raise WiringError(message)


def _refuse_unvetted_path(message: str) -> NoReturn:
    """Raise ``WiringError(message)`` for a path the POSIX policy could not ``stat`` for any reason
    but nothing being there, whatever the dev/test escape says: nothing about it was vetted, as for
    a link :func:`_refuse_unvetted_link` refuses (vault BACKLOG #2596 step 4)."""
    raise WiringError(message)


def _assert_safe_config_source(directory: Path) -> None:
    """Refuse to execute config Python from a writable-by-others location.

    Because :func:`_exec_module` runs arbitrary Python as the engine's service account, a
    lower-privileged user who can write into the config dir (or a module file) could execute
    code as that account on the next reload. On POSIX we hard-fail on a group/world-writable
    directory or module, **and on one owned by any uid other than root or the engine's effective
    uid; when the engine runs as root, only a root owner is trusted** -- the owner rule
    :func:`messagefoundry.auth.anchor_path.posix_path_verdict` applies to a trust anchor. A
    root-owned, read-only config is therefore accepted under a service-account engine. This check
    reads both lists :func:`_config_source_trust_lists` returns, the paths
    :func:`config_source_trust_paths` lists (following links) and the folders above a link's paths;
    docs/SERVICE.md states what the layout then still depends on. On
    Windows the equivalent NTFS-DACL check now runs in-process
    (:func:`_assert_safe_config_source_windows`, SEC-003): the owner and DACL of each of those
    paths is parsed via ctypes and a source is refused when its DACL grants a broad/low-privilege
    principal a write-class right, **or when its owner is neither the engine's own account nor an
    administrator** (the Windows counterpart of that foreign-uid arm, CONFIG-2) — no longer a silent
    no-op delegated entirely to install-time ACLs (docs/SERVICE.md, DEPLOY-1).

    A directory it cannot list raises that ``OSError``, a missing one included, and each caller
    refuses the load. It returned with nothing vetted where ``Path.is_dir`` said no, which it says
    for a share Windows cannot reach (vault BACKLOG #5117).

    A refusal that came from the directory's own read finding nothing there, or no share to reach
    (:class:`_ConfigDirUnreached`), is judged again by listing the directory, as the walk's own
    listing would have answered: one moved away raises ``ConfigDirMissing``, which a reload audits
    ``not_found``, and one that does not list raises that ``OSError``, which a lax load refuses as
    :class:`ConfigDirUnlistable`, audited ``unreadable`` (vault BACKLOG #5248, #3535). Neither is a
    config to fix. The refusal is logged then. One that still lists keeps the refusal. Every other
    refusal stands whatever happens to the directory afterwards, a policy refusal above all: a
    listing must never replace the answer that names what was refused."""
    try:
        # Include _*.py: the loader skips them as top-level modules, but a sibling can import them,
        # so a writable/foreign-owned helper is just as much an injection vector (review M-21).
        paths, above = _config_source_trust_lists(directory, refuse=_refuse_unvetted_link)
    except OSError as exc:
        if is_missing_directory(exc):
            # Moved away since the caller's own check: missing, as that check answers (#3157).
            _require_config_dir(directory, strict=True)
        raise
    try:
        _check_trusted_paths(
            paths,
            lead=_CONFIG_SOURCE_LEAD,
            refuse=_refuse_unsafe_config_source,
            first_is_required=True,
            above=above,
            unvetted=_refuse_unvetted_path,
        )
    except _ConfigDirUnreached as exc:
        # As a plain WiringError, so a log that names the refusal's type names a public one.
        refusal = WiringError(str(exc))
    else:
        return
    # Outside the handler, so a ConfigDirMissing raised here does not carry the refusal as its
    # __context__; the refusal is logged instead, so it is never lost.
    try:
        _require_config_dir(directory, strict=True)
    except OSError:
        # ConfigDirMissing included. The read never reached the directory's policy, so the listing
        # answers what the read could not; this refusal is logged rather than lost.
        _logger.warning(
            "config directory %s failed its listing after its trust check refused it: %s",
            scrub_log_argument(str(directory)),
            scrub_log_argument(safe_exc(refusal, limit=REFUSAL_LOG_LIMIT)),
        )
        raise
    raise refusal


def _check_trusted_paths(
    paths: Sequence[Path],
    *,
    lead: str,
    refuse: Callable[[str], None],
    first_is_required: bool = False,
    above: Sequence[Path] = (),
    unvetted: Callable[[str], None] | None = None,
) -> None:
    """Hand ``refuse`` a reason for each path in ``paths`` the config-source policy would refuse:
    the owner and DACL on Windows, the mode and owning uid on POSIX. Every caller of the policy
    comes through here, at least the config load, the ``serve`` start check and the install report
    (:func:`untrusted_install_paths`).

    **A path it cannot read.** On POSIX a path in ``paths``, or a folder in ``above``, whose
    ``stat`` (``lstat`` for a folder above) fails for any reason but nothing being there is handed
    to ``unvetted`` (``refuse`` when none is given): nothing about it was vetted. The config load
    and the ``serve`` start check hand :func:`_refuse_unvetted_path`, which the dev/test escape
    does not downgrade, as for a link that cannot be resolved; the install report hands its own
    list. A path in ``paths`` with nothing there is skipped, and a folder above with nothing there
    is handed to ``refuse``. On Windows a read of the owner and DACL that fails is handed to
    ``refuse``, which the escape downgrades (ADR 0036 Amendment B), and so is a folder above whose
    read fails: :func:`_enforce_windows_paths` says which failures it skips.

    Each of ``above``, the folders above a trust-list link's paths (vault BACKLOG #2596 step 4),
    is judged instead by the rule the trust-anchor walk applies to a folder in a chain
    (``anchor_path``): its owner, and who may delete or rename an entry in it, rename it, or change
    its access list or owner. A right only to add a name is not refused, since it cannot replace an
    existing one; on Windows an inherit-only entry grants nothing on the folder itself, and on POSIX
    a sticky folder others can write passes, since the folder below it is vetted for its own owner.
    ``WIN_DIR_MASK`` does not vet the right to write a folder's attributes or extended attributes;
    docs/SERVICE.md says what that is measured to leave. Every other refusal goes through
    ``refuse``, so the dev/test escape downgrades it."""
    if sys.platform == "win32":
        _assert_safe_config_source_windows(
            paths, lead=lead, refuse=refuse, first_is_required=first_is_required, above=above
        )
    elif os.name == "posix":
        _enforce_posix_paths(paths, lead=lead, refuse=refuse, above=above, unvetted=unvetted)


def _enforce_posix_paths(
    paths: Sequence[Path],
    *,
    lead: str,
    refuse: Callable[[str], None],
    above: Sequence[Path] = (),
    unvetted: Callable[[str], None] | None = None,
) -> None:
    """Hand ``refuse`` a reason for each path in ``paths`` another account could write: a group- or
    world-writable mode, or an owner other than root or the engine's own effective uid; and for each
    of ``above`` the folder-in-a-chain rule refuses. Each message starts with ``lead``. What a path
    that cannot be stat'ed is handed to is in :func:`_check_trusted_paths` (vault BACKLOG #2596
    step 4)."""
    unread = refuse if unvetted is None else unvetted
    if sys.platform == "win32":  # pragma: no cover - callers reach this arm off Windows only
        return
    # The EFFECTIVE uid is the account the executed code runs as, so it is the one to compare. Called
    # directly: os.geteuid exists on every POSIX platform, and a missing one must fail loudly rather
    # than switch the owner check off.
    euid = os.geteuid()
    # Root can rewrite anything, so a root owner adds no writer the engine does not already trust. A
    # root engine trusts only root (the set collapses to {0}): any other owner could rewrite code
    # that then runs as root.
    #
    # Neither binding below is named "trusted". CodeQL's clear-text-logging query read the local
    # this rule's text was once bound to, `trusted`, as a secret, and followed it through the
    # refusal into the escape-hatch WARNING in _refuse_unsafe_config_source (alert 265). The set
    # only feeds a membership test today; it is renamed too, so that rendering it in a refusal
    # later does not hand the query the same word. ADR 0034's 2026-10-03 amendment, rule 1.
    allowed_owners = frozenset({0, euid})
    owner_rule = "root" if euid == 0 else f"root or uid {euid}"
    for path in paths:
        try:
            st = path.stat()
        except OSError as exc:
            if not is_missing_directory(exc):
                unread(_posix_unread(lead, path, exc))
            continue
        if st.st_mode & _GROUP_WORLD_WRITABLE:
            refuse(
                f"{lead} group/world-writable path {path} "
                f"(mode {oct(st.st_mode & 0o777)}); see docs/SERVICE.md for required permissions"
            )
            continue
        # Code here runs as the engine's account, so a file owned by any other non-root user is an
        # escalation vector even at 0644 -- that user can rewrite it (CONFIG-2 / review M-21).
        if st.st_uid not in allowed_owners:
            # "what the engine loads", not "the executed code": a start's settings and env files
            # come through here too, and neither is code.
            refuse(
                f"{lead} {path} owned by uid {st.st_uid} -- the engine runs as "
                f"uid {euid} and trusts only an owner that is {owner_rule}; uid {st.st_uid} "
                "could rewrite what the engine loads (see docs/SERVICE.md)"
            )
    if above:
        from messagefoundry.auth.anchor_path import PosixStat, posix_folder_findings

    for folder in above:
        try:
            # lstat, as the anchor walk reads each folder: a folder replaced by a link since the
            # walk is not a directory, and refuses.
            st = folder.lstat()
        except OSError as exc:
            # A folder above something the walk reached: nothing there is a change since the walk,
            # so it is refused rather than skipped.
            (refuse if is_missing_directory(exc) else unread)(_posix_unread(lead, folder, exc))
            continue
        found = posix_folder_findings(
            str(folder), PosixStat(uid=st.st_uid, mode=st.st_mode), euid=euid
        )
        if found:
            refuse(
                f"{lead} folder above a link {folder}: {found[0].reason}; see docs/SERVICE.md "
                "for required permissions"
            )


def _posix_unread(lead: str, path: Path, exc: OSError) -> str:
    """The POSIX policy's refusal of a path it could not ``stat``."""
    return (
        f"{lead} {path}: it could not be read ({exc.strerror or type(exc).__name__}), so it "
        "cannot be shown safe to load; see docs/SERVICE.md"
    )


# --- the serve start check (vault BACKLOG #2626 step 3) ------------------------------------------------
#
# The config tree is checked by every load, above. A start also reads two files that sit outside it,
# and runs code from two places nothing checked. Each goes through the policy above, so there is one
# answer to "who can write this path" for config and for start, on each platform.


def _stat_mode(path: Path) -> int | None:
    """The mode of what an open of ``path`` reaches, following links.

    ``None`` where no object can be opened by that path (:func:`is_missing_directory`), so nothing
    there is read. Any other stat error raises: ``Path.is_dir`` and ``Path.is_file`` answer
    ``False`` for it too, and the start check then vetted nothing there (vault BACKLOG #6654 items
    2 and 17)."""
    try:
        return path.stat().st_mode
    except OSError as exc:
        if is_missing_directory(exc):
            return None
        raise


def _link_chain(path: Path) -> tuple[list[Path], Path | None]:
    """What a walk modelling an open of ``path`` passes through that its writer could re-point,
    and where the walk ends.

    The first list holds the real folder holding each link the walk follows, a folder link
    anywhere in the path included, and on Windows the link itself: whoever can write that folder,
    or on Windows the link, can re-point it between a vet and a read. A POSIX link's own mode
    means nothing, so it is not listed. The list ends with the real object the walk reaches, which
    the second item names too (vault BACKLOG #2596, #6654 item 5). Where the walk meets a name
    that is not there, the list ends instead with the last real folder the walk reached on the way
    to it, or, for a file met where a folder belongs, the folder holding that file, if a link led
    there, and the second item is ``None``. A path may appear more than once. Only folders holding
    a link are named: the folders above a path's own folder are not vetted, as for a path with no
    link.

    A model of how the open resolves, walked one name at a time from the root, so a relative link
    target names a path from the real folder holding the link: on POSIX ``..`` is the real parent
    of the folder reached, and on Windows the text is normalized before each pass. The model is
    not the open: :func:`_file_and_folder` checks where it ends against the kernel's own answer.

    Raises ``OSError`` where a name cannot be stat'ed for any reason but absence, a link cannot be
    read, more than :data:`_LINK_HOPS` links are followed, or, on Windows, a name in the path or
    in a link target holds a colon or ends in a space or a dot, a link leads to a device path, a
    drive with no separator after it or a path rooted with no drive, the name is a reparse point
    other than a symbolic link or a junction, or a relative link target holding ``..`` is met
    after a junction. Each of those could leave a folder the open passes through unread, or have
    the walk vet another object than the open reaches: Win32 strips a trailing dot or space where
    a link's target, opened as written, keeps it, a joined name holding a colon restarts the path
    at a drive (``anchor_path.windows_chain`` refuses both), and the open can resolve the ``..``
    of a relative link reached through a junction against the path through the junction
    (measured). That last refusal holds for the rest of the walk, so it also refuses some layouts
    the open would land on safely, such as one with an absolute link between the junction and the
    relative link: it fails closed."""
    from messagefoundry.auth.anchor_path import _IO_REPARSE_TAG_MOUNT_POINT, _NAME_SURROGATE_BIT

    windows = os.name == "nt"
    found: list[Path] = []
    hops = 0
    # Measured on Windows: the open can resolve the ``..`` of a relative link reached through a
    # junction against the path through the junction, not the real folder this walk reaches, so
    # it can take a route this walk never vets. Once a junction is crossed, such a target is
    # refused for the rest of the walk, which fails closed on some layouts the open lands on
    # safely, such as an absolute link between the two.
    junction_crossed = False
    pending = os.fspath(path.absolute())
    while True:
        if windows:
            # Win32 collapses ``.`` and ``..`` in the text before it follows any link.
            pending = os.path.normpath(pending)
        drive, rest = os.path.splitdrive(pending)
        cur = drive + os.sep
        cur_is_folder = True
        parts = [part for part in rest.split(os.sep) if part]
        if windows:
            # Checked over the whole pass before anything is joined, as windows_chain does: a
            # remaining name ``a:b`` joined after a link target restarts the path at ``a:\``.
            if any(":" in part for part in parts):
                raise OSError(errno.EINVAL, "a name in the path holds a colon")
            if any(part.endswith((" ", ".")) and part not in (".", "..") for part in parts):
                raise OSError(errno.EINVAL, "a name in the path ends in a space or a dot")
        for index, name in enumerate(parts):
            if name == ".":
                continue
            if name == "..":
                # POSIX only: the kernel takes the parent of the folder already reached, which
                # holds no link.
                cur = os.path.dirname(cur)
                cur_is_folder = True
                continue
            child = os.path.join(cur, name)
            try:
                st = os.lstat(child)
            except OSError as exc:
                if is_missing_directory(exc):
                    if found:
                        # A link leads here: whoever can write this folder can create the
                        # missing name before the read. A file met where a folder belongs
                        # (ENOTDIR) can be replaced by a folder through its own folder.
                        found.append(Path(cur if cur_is_folder else os.path.dirname(cur)))
                    return found, None
                raise
            tag = getattr(st, "st_reparse_tag", 0)
            if not (stat.S_ISLNK(st.st_mode) or tag == _IO_REPARSE_TAG_MOUNT_POINT):
                if tag & _NAME_SURROGATE_BIT:
                    raise OSError(
                        errno.EINVAL, f"a reparse point (tag 0x{tag:08x}) this check cannot follow"
                    )
                cur, cur_is_folder = child, stat.S_ISDIR(st.st_mode)
                continue
            hops += 1
            if hops > _LINK_HOPS:
                raise OSError(errno.ELOOP, f"more than {_LINK_HOPS} links were followed")
            found.append(Path(cur))
            if windows:
                # GetNamedSecurityInfoW reads a link's own access list, not its target's.
                found.append(Path(child))
            target = os.readlink(child)
            if windows:
                target = _windows_link_target(target)
            if not os.path.isabs(target):
                if junction_crossed and ".." in re.split(r"[\\/]", target):
                    raise OSError(
                        errno.EINVAL, "a relative link climbing with '..' follows a junction"
                    )
                target = os.path.join(cur, target)
            if tag == _IO_REPARSE_TAG_MOUNT_POINT:
                junction_crossed = True
            pending = os.path.join(target, *parts[index + 1 :])
            break
        else:
            found.append(Path(cur))
            return found, found[-1]


#: Past every platform's own bound on a chain of links (40 on Linux, 63 on Windows), so a chain
#: the open follows is never refused for its length alone.
_LINK_HOPS: Final = 64


def _windows_link_target(text: str) -> str:
    """A Windows link's target, as :func:`_link_chain` joins it: its ``\\\\?\\`` prefix dropped.
    Raises ``OSError`` for a target the walk could not follow to the folder the open reaches: a
    device path, a drive with no separator after it (``D:x``), read from that drive's own working
    directory, or a path rooted with no drive (``\\x``), which may name the object namespace.

    Read through the anchor walk's own reader of a link target (``anchor_path._strip_nt_target``),
    so a device prefix that walk refuses is refused here too, by the one list in its
    ``windows_chain``: at least any prefix but an all-backslash ``\\\\?\\`` or ``\\??\\``, a verbatim
    one holding a ``/``, a ``.`` or ``..`` name, or an empty name, and one that strips to a name
    ``ntpath.isreserved`` reports. Win32 rewrites a ``\\\\.\\`` or forward-slash prefix before the
    open, so stripping one, as this once did, walked a path the open may not reach (vault BACKLOG
    #5515)."""
    from messagefoundry.auth.anchor_path import _drive_relative, _strip_nt_target

    plain = _strip_nt_target(text)
    if plain is None:
        raise OSError(errno.EINVAL, "a link leads to a device path this check does not read")
    if _drive_relative(plain):
        raise OSError(errno.EINVAL, "a link leads to a drive with no separator after it")
    if not ntpath.splitdrive(plain)[0] and plain[:1] in ("\\", "/"):
        raise OSError(errno.EINVAL, "a link leads to a path rooted with no drive")
    return plain


def assert_trusted_start_paths(
    files: Iterable[Path], *, lead: str = "refusing to start from", folders: Iterable[Path] = ()
) -> None:
    """Refuse a start that reads a settings file or value file another account could write.

    ``files`` are the settings file and the value file this start reads. Each one that is a
    regular file is checked with the folder it sits in, by the config-source policy: on Windows the
    owner and DACL, on POSIX the mode and the owning uid. A refusal raises :class:`WiringError`
    through :func:`_refuse_unsafe_config_source`, so the clamped
    ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` escape downgrades it exactly as it does a config refusal
    (vault BACKLOG #2599). Each message starts with ``lead``, so a re-read of the value file on
    reload says what it refused.

    Neither file is code, but each one steers code: the settings file sets the posture, the DR hook
    command, the reload roots and the egress lists, and the value file feeds every ``env()`` lookup
    in the graph. A writer of either would own the service at its next start (vault BACKLOG #2626
    step 3).

    Each of ``folders`` that is a folder is checked too, whether or not a file in it is: a reload
    that applies value bytes read earlier needs the folder vetted even when the file has gone since
    (vault BACKLOG #2596).

    Where a file or folder is reached through links, what :func:`_link_chain` names is checked
    too, by the same policy; docs/SECURITY.md says what that refuses and misses (vault BACKLOG
    #6654 item 5).

    A path that cannot be stat'ed, for any reason but nothing being there, or whose link chain
    cannot be walked, is refused with ``WiringError`` naming it, and the escape does not downgrade
    that: nothing about it was vetted (vault BACKLOG #6654 item 2). So is a path whose open and
    walk disagree, where one reaches an object and the other none, or ``os.path.samefile`` says
    they reach two: the walk vetted another route than the open takes. That includes a path no
    open can read but the walk can, such as one whose final link names a file with a trailing
    separator, which is refused rather than read as absent. A file or folder that both
    find not there is not itself checked, because nothing reads it; what its link chain names,
    if a link leads to it, still is.

    **Not checked**, at least: the folders above each file's own folder and above each folder
    holding a link, a ``subst`` drive's own folder, and a file named in the settings that the start
    reads later, such as a key, certificate or CRL file. Those have their own checks where they are
    read, or none."""
    paths = _file_and_folder(files, folders, lead=lead)
    _check_trusted_paths(
        paths, lead=lead, refuse=_refuse_unsafe_config_source, unvetted=_refuse_unvetted_path
    )


def _file_and_folder(
    files: Iterable[Path], folders: Iterable[Path] = (), *, lead: str = "refusing to start from"
) -> list[Path]:
    """What :func:`assert_trusted_start_paths` checks, each path once: each of ``files`` that is a
    regular file, then the folder it sits in, then what :func:`_link_chain` names for it with the
    real file's real folder; then each of ``folders`` that is a folder, with what
    :func:`_link_chain` names for it. A file or folder that is not there adds what its link chain
    names, if a link leads to it, and nothing otherwise; so does a path holding a NUL, which no
    open accepts, logged as skipped. Raises ``WiringError``, its message starting with ``lead``,
    for a path that cannot be stat'ed or walked, and for one whose open and walk disagree: one
    reaches an object and the other reaches none, or they reach two objects."""
    paths: list[Path] = []
    for path, folder in [*((f, False) for f in files), *((f, True) for f in folders)]:
        if "\0" in os.fspath(path):
            _logger.warning(
                "the start check skipped %s: no file can have that name",
                scrub_log_argument(repr(os.fspath(path))),
            )
            continue
        try:
            mode = _stat_mode(path)
            present = mode is not None and (stat.S_ISDIR if folder else stat.S_ISREG)(mode)
            chain, end = _link_chain(path)
            # The kernel's own answer, against the walk's, for any gap left in the walk's model:
            # a final link naming a file with a trailing separator, for one, which the open
            # refuses (ENOTDIR) and the walk's split drops. A device-prefixed link target the walk
            # would read as another path than the open is refused before this, by
            # _windows_link_target. Where they disagree the walk vetted another route than the
            # open takes.
            if mode is not None and end is None:
                raise OSError(
                    errno.EINVAL, "the open reaches an object where the walk reaches none"
                )
            if mode is None and end is not None:
                raise OSError(
                    errno.EINVAL, "the walk reaches an object where the open reaches none"
                )
            if end is not None and not os.path.samefile(path, end):
                raise OSError(errno.EINVAL, "the open reaches another object than the walk")
        except (OSError, ValueError) as exc:
            # ValueError: a link target holding a NUL, which lstat refuses.
            refusal = safe_exc(exc)
        else:
            if not present and (end is not None or not chain):
                # Nothing there, or something that is not a file or folder as asked, with no
                # dangling link leading anywhere a writer could create one.
                continue
            if present:
                given = path.absolute()
                paths += [given, given.parent] if not folder else [given]
            # A dangling link's chain too: it ends with the last real folder the walk reached on
            # the way to the missing name.
            paths += chain
            if end is not None and not folder:
                paths.append(end.parent)
            continue
        # Outside the handler, so the refusal carries no __context__.
        raise WiringError(f"{lead} {path}: could not vet it: {refusal}")
    return list(dict.fromkeys(paths))


def install_trust_paths() -> list[Path]:
    """The interpreter this process runs, the folder it is in, the ``messagefoundry`` package
    folder, its ``__init__.py``, and its ``__pycache__`` folder when there is one.

    Not every module in the package: a whole-package walk was declined (vault BACKLOG #1432)."""
    package = Path(__file__).resolve().parent.parent
    paths: list[Path] = []
    if sys.executable:
        interpreter = Path(sys.executable)
        paths += [interpreter, interpreter.parent]
    paths += [package, package / "__init__.py"]
    cache = package / _BYTECODE_CACHE_DIR
    if cache.is_dir():
        paths.append(cache)
    return paths


def untrusted_install_paths() -> list[str]:
    """Why the interpreter or the package folder fails the config-source policy, one line each, or
    nothing when both pass. **Reported, never refused** (vault BACKLOG #2626 step 3).

    The installer refuses an install whose interpreter, package ``__init__.py`` or
    ``__pycache__``, or a folder above one, another account can write (#2626 step 1). It reads them
    at install time, so this report is what catches a change after it, and a start the installer
    did not set up, such as ``serve`` from a prompt in a checkout. Refusing at start is #2626 step
    3."""
    reasons: list[str] = []
    _check_trusted_paths(
        install_trust_paths(), lead="the engine runs code from", refuse=reasons.append
    )
    return reasons


#: Exceptions whose ``name`` attribute is usually an identifier from the SOURCE -- a module, a
#: variable, an attribute. It is kept only where it also appears in the source line it was raised
#: from: ``getattr(obj, value)`` or ``import_module(value)`` put a RUNTIME value in ``name``, which
#: the line does not spell, so such a name is withheld with the rest.
_NAMED_EXCEPTIONS: Final = (ImportError, NameError, AttributeError)

#: The argument a call's ``TypeError`` objects to: an unexpected keyword or one given twice, which
#: is how a factory typo reads. No attribute holds it. It goes through the same source-line check as
#: a ``name``, because ``factory(**{value: 1})`` puts a RUN-TIME value here (vault BACKLOG #3765).
_CALL_ARGUMENT_RE: Final = re.compile(r"\bargument '([^']+)'")

#: The shortest text :func:`_rewritten_refusal` replaces. Shorter, it matches the engine's prose.
_SHORTEST_QUOTATION: Final = 3

#: What the runtime raises at a limit, in the loader's own compile as well as in author code.
_RUNTIME_LIMITS: Final = (MemoryError, RecursionError)

#: The builtin descriptor, read past whatever a config module's exception class defines.
_NAME_OF_A_TYPE: Final[Any] = type.__dict__["__name__"]

#: How the loader names a config file's module (:func:`_config_module_name`): the prefix, then the
#: stem, then ``_`` and 12 hex digits. An ImportError naming a helper carries this mangled name.
_CONFIG_MODULE_PREFIX: Final = "mefor_config_"
_CONFIG_MODULE_SUFFIX_LEN: Final = 13


#: Why the loader's diagnostic for author code carries no exception text.
_WITHHELD: Final = "its message is withheld: it can carry a value the module held"

#: What :func:`_failure_detail` adds when a folder :func:`_in_dir` could not resolve may make the
#: location short; its docstring says when.
_FOLDER_UNRESOLVED: Final = ", and the folder of at least one source file could not be resolved"


def _module_failure(
    path: Path, exc: BaseException, source_of: Callable[[str], bytes | None]
) -> str:
    """The loader's diagnostic for author code that failed: the exception TYPE, the config-directory
    file and line it was raised from, each identifier :func:`_failure_detail` can vouch for, and
    its fixed note when a folder it could not resolve may make that location short, but never the
    exception's text (vault BACKLOG #3249).

    The text is author code's, or a library's quoting author data, and can carry any value the module
    held -- an inline credential, a row it read. It reached ``messagefoundry validate`` and ``check``
    output (so CI logs), the reload WARNING and the ``POST /connections/{name}/flag`` 409, and a
    credential scrub only replaces a LABELLED value, so it is a backstop, not a boundary.

    Reading ``exc`` can run its own code, and a fault there leaves the type alone, which is still a
    withheld diagnostic: :func:`_read_fault` says what happens to one. The module is refused, which
    ends a load, and a ``validate`` run goes on to its next module, unless :func:`_read_fault`
    stops the load, which ends either. Call this outside any handler of ``exc``, so an interrupt
    leaving through here does not carry ``exc`` as its context."""
    fault: BaseException | None = None
    try:
        detail = _failure_detail(path.parent.resolve(), path.name, exc, source_of=source_of)
    except BaseException as caught:  # noqa: BLE001 - _read_fault lets an interrupt through
        fault = caught
    if fault is not None:
        _read_fault(path, fault)
        detail = _type_name(exc)
    return f"error loading config module {path.name}: {detail} ({_WITHHELD})"


def _is_a_signal(exc: BaseException, path: Path) -> bool:
    """Whether ``exc``, which ``path`` or something it ran raised, can be what Ctrl-C raised. A
    subclass is not what a signal raises, and Python delivers a signal only to the main thread, so
    on any other, such as a reload's worker, an interrupt is code, and one leaving there would stop
    the event loop.

    Under any handler but Python's own it is treated as code too, whether or not a signal raised it.
    uvicorn holds SIGINT for the whole lifespan, where ``serve`` loads its graph, and a Ctrl-C there
    only sets a flag on the server. A handler can also raise one itself: while it is in force at this
    read, that module is refused, which ends a load, and ``validate`` goes on to its next module.
    asyncio's does at a second Ctrl-C, but that is refused only under a runner around the load: a
    module's own ``asyncio.run`` has put Python's handler back by now, so that one stops the load.

    Under Python's own handler, one that stopped on a ``raise`` statement in a config file is code,
    because a signal does not stop on a ``raise``. Only a config file: ``asyncio.run`` raises one
    for a real Ctrl-C, and puts that handler back as it leaves. A frame goes no further. At least a
    module calling ``signal.default_int_handler()`` or throwing one into a generator stops as a real
    signal does, and the handler in force is read here, after the module ran, so a module can have
    put Python's back. What passes this can still be code, so :func:`_exec_module` logs the module.

    These reads can run a module's code: ``getsignal`` reads a handler's ``__class__``, and a
    traceback entry can be built by hand. This runs outside the loader's other guards, so what such
    a read raises would leave the loader as raised. A fault here means no, and the module is refused."""
    try:
        return (
            type(exc) is KeyboardInterrupt
            and threading.current_thread() is threading.main_thread()
            and getsignal(SIGINT) is default_int_handler
            and not _raised_in_the_config_dir(exc, path)
        )
    except BaseException:  # noqa: BLE001 - see the docstring; the type alone reaches the refusal
        return False


def _raised_in_the_config_dir(exc: BaseException, path: Path) -> bool:
    file = raise_statement_file(exc)
    # A raise in a folder that could not be resolved cannot prove a config file raised it.
    return file is not None and _in_dir(file, path.parent.resolve()) is True


def _read_fault(path: Path, fault: BaseException) -> None:
    """Act on ``fault``, which reading a failed module's exception raised.

    Called after the ``except`` that caught it, so neither ``fault`` nor the module's exception is
    chained to what this raises, though the frames on its traceback still hold them. A read runs
    the module's code, so a real Ctrl-C can land in it: that stops the load as a new, bare interrupt,
    by the rule :func:`_run_author_code` gives. Anything else is absorbed, ``SystemExit`` included
    on every thread: the module has failed, and ``SystemExit(0)`` leaving here would end ``validate``
    or ``check`` with exit 0 and no output. It is logged: the file and the fault's type, never its
    text, which is the module's, so ``exc_info`` stays off too.

    That line runs any log handler the module added, so it is the same kind of read: what it raises
    is judged by the same rule, and the line is lost rather than the refusal."""
    if _is_a_signal(fault, path):
        raise KeyboardInterrupt
    logging_fault: BaseException | None = None
    try:
        _logger.warning(
            "config module %s: reading its failure raised %s, so the diagnostic is reduced",
            safe_name(path.name),
            _type_name(fault),
        )
    except BaseException as caught:  # noqa: BLE001 - judged after the handler, for what it chains
        logging_fault = caught
    # A real Ctrl-C can land on entering _is_a_signal, ahead of its guard, and in the handler above
    # it would chain what this caught, which can hold the module's text.
    if logging_fault is not None and _is_a_signal(logging_fault, path):
        raise KeyboardInterrupt


def _type_name(exc: BaseException) -> str:
    """``exc``'s class name, by the builtin descriptor: ``type(exc).__name__`` reads a metaclass's
    own ``__name__`` or ``__getattribute__`` when a config module's class has one. Made an exact
    ``str``, because a class can be built with a ``str`` subclass as its name, whose ``__format__``
    and ``__add__`` would run in the loader's own f-strings."""
    return str.__str__(_NAME_OF_A_TYPE.__get__(type(exc)))


def _failure_detail(
    config_dir: Path,
    own_file: str,
    exc: BaseException,
    *,
    source_of: Callable[[str], bytes | None] | None = None,
) -> str:
    """``exc``'s TYPE, the config-directory file and line it was raised from (the file only when it
    is not ``own_file``), and each identifier the exception claims that the source line spells.

    The file is the deepest frame in the config directory, so a failing helper is named rather than
    the config module's import of it. A file name and a line number are layout, not data.

    A file whose folder could not be resolved (:func:`_in_dir`) is not named. When one is a frame
    deeper than the last config-directory frame, is any frame when no frame is in the config
    directory, or is the file a SyntaxError names, the detail ends with :data:`_FOLDER_UNRESOLVED`,
    because the location may then be short (vault BACKLOG #3765, LF10)."""
    located: tuple[str, int] | None = None
    filename = getattr(exc, "filename", None) if isinstance(exc, SyntaxError) else None
    lineno = getattr(exc, "lineno", None)
    # A SyntaxError's own file is not a frame, so no config-directory frame outweighs it.
    syntax_file_unresolved = False
    if isinstance(filename, str):
        in_dir = _in_dir(filename, config_dir)
        syntax_file_unresolved = in_dir is None
        if in_dir is True and isinstance(lineno, int):
            located = (filename, lineno)
    deeper_unresolved = False
    if located is None:
        # One resolve per distinct file: a RecursionError walks about a thousand frames of one file.
        seen: dict[str, bool | None] = {}
        for frame, frame_line in traceback.walk_tb(exc.__traceback__):
            name = frame.f_code.co_filename
            if name not in seen:
                seen[name] = _in_dir(name, config_dir)
            if seen[name] is True:
                located = (name, frame_line)
                deeper_unresolved = False
            elif seen[name] is None:
                deeper_unresolved = True
    note = _FOLDER_UNRESOLVED if syntax_file_unresolved or deeper_unresolved else ""
    detail = _type_name(exc)
    # A frame's line can be None (a code object with no line table): no line, and nothing vouched.
    if located is None or not isinstance(located[1], int):
        return detail + note
    source_file, line = located
    if Path(source_file).name != own_file:
        detail += f" in {Path(source_file).name}"
    detail += f" at line {line}"
    claimed = _claimed_identifiers(exc)
    if claimed:
        source = source_of(source_file) if source_of is not None else None
        names_on_line = _dotted_names_on_line(source_file, line, source)
        idents = [
            ident
            for ident in map(_source_name, claimed)
            if ident is not None and _spelled(ident, names_on_line)
        ]
        if idents:
            detail += " naming " + ", ".join(repr(ident) for ident in idents)
    return detail + note


def _claimed_identifiers(exc: BaseException) -> tuple[object, ...]:
    """What ``exc`` says the source named. Nothing here is trusted until the source line spells it.

    Only an exact ``TypeError`` is read, by its ``args``: a subclass can define what its text is."""
    if isinstance(exc, _NAMED_EXCEPTIONS):
        # `from x import y` puts the module in `name` and the symbol in `name_from`.
        return exc.name, getattr(exc, "name_from", None)
    if type(exc) is TypeError and exc.args and isinstance(exc.args[0], str):
        argument = _CALL_ARGUMENT_RE.search(exc.args[0])
        return (argument[1],) if argument else ()
    return ()


def _dotted_names_on_line(source_file: str, line: int, source: bytes | None = None) -> list[str]:
    """Every dotted name (``a``, ``a.b.c``) written in code in the statement that starts on, or spans,
    ``line`` of ``source_file`` -- a parenthesized import over several lines is one statement --
    never a string literal's or a comment's content.

    ``source`` is the bytes that ran, from the load's snapshot, so the line read is the line that
    raised even when the file has been edited since, and a sandbox worker reads no file (vault
    BACKLOG #2596). Without it the file is read afresh, never through :mod:`linecache`: that cache
    holds whatever version of the file was read first, so after an edit and a reload a stale line
    could vouch for a run-time value. It is tokenized from the top, so a line inside a multi-line
    string is read as the string it is. ``[]`` -- nothing vouched for -- when the source cannot be
    read or tokenized."""
    try:
        if source is not None:
            # tokenize.tokenize reads a PEP 263 coding line and a BOM from the bytes, as compile did.
            runs = _name_runs(tokenize.tokenize(io.BytesIO(source).readline), line)
        else:
            with tokenize.open(source_file) as f:
                runs = _name_runs(tokenize.generate_tokens(f.readline), line)
    except (OSError, SyntaxError, UnicodeDecodeError, tokenize.TokenError):
        return []
    # "a b" is two runs of names, never one name, so a run is split where two names abut.
    return [name for run in runs for name in " ".join(run).replace(" . ", ".").split()]


def _name_runs(tokens: Iterable[tokenize.TokenInfo], line: int) -> list[list[str]]:
    """The runs of names and dots in the logical line of ``tokens`` that spans ``line``."""
    runs: list[list[str]] = [[]]
    for tok in tokens:
        if tok.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
            # A logical line ended: keep it only if it spans `line`, else start afresh.
            if tok.start[0] >= line:
                break
            runs = [[]]
        elif tok.type == tokenize.NAME or (tok.type == tokenize.OP and tok.string == "."):
            runs[-1].append(tok.string)
        elif runs[-1]:
            runs.append([])
    return runs


def _spelled(ident: str, names: list[str]) -> bool:
    """Whether dotted ``ident`` is a whole run of parts in one of ``names``: ``b`` and ``a.b`` are
    spelled by ``a.b.c``, but ``ab`` is not spelled by ``abc`` nor by ``"ab"``."""
    return any(f".{ident}." in f".{name}." for name in names)


def _source_name(name: object) -> str | None:
    """``name`` as an author would have written it, or ``None`` when it is not a dotted identifier:
    a helper's mangled module name is given back as its stem."""
    if not isinstance(name, str) or not all(part.isidentifier() for part in name.split(".")):
        return None
    if name.startswith(_CONFIG_MODULE_PREFIX) and len(name) > (
        len(_CONFIG_MODULE_PREFIX) + _CONFIG_MODULE_SUFFIX_LEN
    ):
        return name[len(_CONFIG_MODULE_PREFIX) : -_CONFIG_MODULE_SUFFIX_LEN]
    return name


def _in_dir(filename: str, directory: Path) -> bool | None:
    """Whether ``filename`` sits directly in ``directory`` -- config modules and their helpers are
    siblings -- compared resolved, or ``None`` when its folder could not be resolved.

    ``None`` is not a match, and the names are not compared as text in its place. Nothing is logged
    here: this runs while an interrupt is judged (:func:`_is_a_signal`), where a log call would run
    a handler a module added. :func:`_failure_detail` says it in its diagnostic when it may make the
    location short; the interrupt verdict records nothing of it.

    Only an absolute filename counts. The loader's modules record one (the import machinery makes the
    spec's path absolute, even for a config directory given as a relative path), while ``<string>``,
    ``<frozen ...>`` and any other relative name would resolve against the working directory, and so
    match whenever the engine runs from the config directory."""
    candidate = Path(filename)
    if not candidate.is_absolute():
        return False
    try:
        # The folder, not the file, is resolved: a config file may be a symlink into another folder
        # (the Kubernetes ConfigMap layout, or one shared helper), and still sits in this one.
        return candidate.parent.resolve() == directory
    except (OSError, ValueError):
        return None


def _textless_import_error(exc: ImportError) -> ImportError:
    """A stand-in for ``exc`` that keeps only its type: no text, and no ``name``, which can hold a
    run-time value (``import_module(value)``) the diagnostic withholds. The engine-shard preflight
    (:mod:`messagefoundry.pipeline._config_preflight`) reads only the cause's type."""
    return ModuleNotFoundError() if isinstance(exc, ModuleNotFoundError) else ImportError()


def _is_engine_text(exc: BaseException) -> bool:
    """Whether ``exc`` reads as engine text: its frame's ``raise`` is this package's, and its class
    renders through a builtin's ``__str__`` and ``__repr__``, because a class's own method writes
    what prints, whoever raised the instance. Read from the class dicts, so no code of the class
    runs. This is evidence, not proof: :mod:`messagefoundry.exception_origin` says what passes."""
    return worded_by_the_engine(exc) and all(
        id(_class_attribute(type(exc), name)) in _BUILTIN_EXC_RENDERS
        for name in ("__str__", "__repr__")
    )


def _keeps_engine_wording(exc: BaseException) -> bool:
    """Whether the loader may print ``exc``'s own text: :func:`_is_engine_text`.

    An import or name error is judged by its identifier, not its frame: a failed import ends in
    this package's own helper finder whoever wrote the import. A builtin such as ``int()`` failing
    in engine code is not engine wording, so it is withheld like a module's own text, except at a
    runtime limit, whose fixed text quotes nothing: the parser wall in the loader's ``compile``."""
    if isinstance(exc, _NAMED_EXCEPTIONS):
        return False
    if _is_engine_text(exc):
        return True
    # The exact class: only the runtime's own has fixed text, and a subclass can write its own. By
    # identity, because ``in`` would run a metaclass's ``__eq__``.
    return any(type(exc) is limit for limit in _RUNTIME_LIMITS) and raised_only_by_the_engine(exc)


def _is_identifier_character(character: str) -> bool:
    return character.isalnum() or character in "_-"


def _is_part_of_a_token(text: str, at: int, following: int) -> bool:
    """Whether ``text[at:following]`` is made only of identifier characters, with another one
    touching it in ``text``. Text with any other character in it cannot be part of an identifier."""
    if not all(map(_is_identifier_character, text[at:following])):
        return False
    return (at > 0 and _is_identifier_character(text[at - 1])) or (
        following < len(text) and _is_identifier_character(text[following])
    )


def _occurrences(text: str, quotation: str) -> Iterator[int]:
    at = text.find(quotation)
    while at != -1:
        yield at
        at = text.find(quotation, at + 1)


def _withhold_quotations(text: str, quoted: Mapping[str, str]) -> str:
    """``text`` with each key of ``quoted`` replaced by a marker naming its value, a type.

    Every occurrence is found in the original text, so a quotation cannot match inside a marker. No
    regular expression: these patterns are a config module's text. Occurrences that overlap or touch
    become one span with one marker, naming the type of the longest, so neither the head nor the tail
    of either prints, and two side by side do not each pass for part of a token. A span made only of
    identifier characters, with another identifier character next to it, stays, or an argument such
    as ``tls`` would rewrite the connection name ``IB_tls``. Any other span is replaced, even where
    it equals an identifier or a word of the refusal: nothing here can tell a connection named
    ``tls`` from a quoted value, and the marker is the failure to prefer."""
    spans: list[tuple[int, int, str, int]] = []
    for at, following, kind in sorted(
        (at, at + len(quotation), kind)
        for quotation, kind in quoted.items()
        for at in _occurrences(text, quotation)
    ):
        length = following - at
        if spans and at <= spans[-1][1]:
            first, last, widest_kind, widest = spans[-1]
            if length > widest:
                widest_kind, widest = kind, length
            spans[-1] = (first, max(last, following), widest_kind, widest)
        else:
            spans.append((at, following, kind, length))
    pieces: list[str] = []
    written = 0
    for at, following, kind, _widest in spans:
        if not _is_part_of_a_token(text, at, following):
            pieces += [text[written:at], f"[{kind} text withheld]"]
            written = following
    pieces.append(text[written:])
    return "".join(pieces)


def _rewritten_refusal(exc: BaseException) -> str | None:
    """The text of ``exc``, an engine refusal, with the whole text it quotes from each foreign link
    of its chain replaced by that exception's type name, or ``None`` when it has no such link and no
    note, and stands as raised (vault BACKLOG #3765 item 1). The caller builds a new, plain
    ``WiringError`` from this text, so a subclass, every note and the whole chain go with it, engine
    links included.

    A foreign link is one that is not :func:`_is_engine_text`, ``from None`` or not: that hides a
    context from
    the default printer, and it is still there to be read. A note counts because a printed traceback
    shows it, and ``add_note`` works on a refusal a config module caught.

    A template of ours around somebody else's text is not ours: ``f"{where}: {exc}"`` prints what
    ``int()`` or a library said, and either can quote the value it was given. A quotation in any
    other shape, such as a slice of that text, or that text run into a longer token when it is made
    only of identifier characters, is not caught.
    So the raise sites that wrap are still the place to convert a failure. A short quotation can
    also take a word of the engine's prose with it, which is the cheaper failure."""
    links = list(exception_chain(exc))
    foreign = [link for link in links if link is not exc and not _is_engine_text(link)]
    if not foreign and not any(hasattr(link, "__notes__") for link in links):
        return None
    quoted = {
        quotation: _type_name(link)
        for link in foreign
        for quotation in (repr(link), str(link), *(a for a in link.args if isinstance(a, str)))
        if len(quotation) >= _SHORTEST_QUOTATION
    }
    return _withhold_quotations(str.__str__(str(exc)), quoted)


def _refusal_for(
    path: Path, exc: Exception, source_of: Callable[[str], bytes | None]
) -> tuple[WiringError, BaseException | None] | None:
    """The refusal to raise for ``exc``, which a module's run raised, and its cause, or ``None``
    when ``exc`` stands as raised.

    The engine's own wording -- a factory or registry refusal naming a connection or a setting --
    is the diagnostic an author needs, so it keeps its text. A class with its own render does not,
    whoever raised it: :func:`_is_engine_text`. That relies on engine raise sites not quoting a
    value; tests/test_config_module_error_withheld.py sweeps the factories for one, and reaches no
    refusal that sits behind another. What it was raised from that the engine did not word can hold
    a value: the whole text of such an exception is taken out of the refusal, and the chain goes. A
    slice of that text, a copy made before the raise, or that text run into a longer token when it
    is made only of identifier characters, stays. Only an exact ``WiringError`` whose
    arguments are text stands as raised: a subclass can write what prints through more methods than
    one, and ``check`` formats a refusal with an f-string, so any other is rebuilt plain.

    An import failure keeps a textless stand-in of its type as the cause, because the engine-shard
    preflight (_config_preflight) reads the cause's type for its helper advice.

    Every read here can run a config module's code: ``isinstance`` falls back to the instance's
    ``__class__``, and ``__str__``, ``__repr__``, a ``reason`` property and ``__getattribute__`` are
    the class's own. So the judgement sits in one guard, and a fault in it withholds the whole
    refusal, with no stand-in, or stops the load: :func:`_read_fault`. Call this outside any handler
    of ``exc``, as :func:`_module_failure` says."""
    fault: BaseException
    try:
        if _keeps_engine_wording(exc):
            text = _rewritten_refusal(exc)
            if text is None:
                # The real type: ``__class__`` can answer WiringError, and a ``raise`` of that would
                # leave ``validate_config``, which catches only the real one. Only text: a caller
                # reads ``str()``, past this guard, and that runs an object in ``args``.
                if type(exc) is WiringError and all(type(arg) is str for arg in exc.args):
                    return None
                if not issubclass(type(exc), WiringError):
                    # ``!s``, or the f-string would run a ``__format__`` of the class's own.
                    return WiringError(f"error loading config module {path.name}: {exc!s}"), exc
                text = str(exc)
            # A refusal built here starts its traceback in the loader, with no frame of the module
            # on it, so its text has to name the module for a log line or a 409 to say which failed.
            # An exact ``str``: ``str()`` can return a subclass, whose own ``__format__`` the f-string
            # would run, and whose own ``__str__`` a caller would run past this guard.
            text = f"error loading config module {path.name}: {str.__str__(text)}"
            imported = exc.__cause__
        else:
            text = _module_failure(path, exc, source_of)
            imported = exc
        cause = _textless_import_error(imported) if isinstance(imported, ImportError) else None
        return WiringError(text), cause
    except BaseException as caught:  # noqa: BLE001 - _read_fault lets an interrupt through
        fault = caught
    _read_fault(path, fault)
    return WiringError(_module_failure(path, exc, source_of)), None


def _run_author_code(path: Path, module: ModuleType, helpers: _HelperImporter) -> None:
    """Run a config module, then load its helpers, and refuse a ``BaseException`` it raises that is
    not an :class:`Exception`. ``_exec_module`` handles only that class, so anything else would
    leave the loader with its text (vault BACKLOG #3765 item 4).

    A module that calls ``sys.exit()`` at import is a bad config, not a request to end the process
    (vault BACKLOG #3134). The config diagnostics elsewhere in this module leave ``SystemExit``
    alone because it is not their kind of failure, though the ``env()`` cast readers refuse it since
    vault BACKLOG #5105, a cast being the author's code too; this runs the author's module: on a
    serving engine (at least a reload) it would leave the event loop and stop every connection, and
    at ``check`` it would end the run as if it had passed. So it is refused like any
    failing module, by its real type, because ``isinstance`` would run a ``__class__`` of the
    module's own. The exit code is not quoted, since it may be the author's text.

    A ``KeyboardInterrupt`` that :func:`_is_a_signal` passes stops the load, whatever is on it. A real
    interrupt raised during a handler has a context, and code raising one looks the same, so neither
    can be judged by what it carries; refusing one would make Ctrl-C a config error. What leaves is a
    new, bare one, so the original's arguments, notes and chain stay behind. Any other is refused."""
    failure: BaseException | None = None
    try:
        helpers.run(module, path)
        # The helpers its function bodies import, loaded now that it has run (vault BACKLOG #2783).
        helpers.preload(path)
    except Exception:
        raise
    except BaseException as exc:
        failure = exc
    if failure is not None:
        # Judged AFTER the handler, for the reason _exec_module gives, and the local goes before the
        # raise, for the reason it gives there.
        leaving: BaseException = KeyboardInterrupt()
        if issubclass(type(failure), SystemExit):
            leaving = WiringError(
                f"error loading config module {path.name}: it, or a helper it loads, called "
                "sys.exit() at import, which config code may not do"
            )
        elif not _is_a_signal(failure, path):
            leaving = WiringError(_module_failure(path, failure, helpers.source_of))
        del failure
        raise leaving


def _exec_module(path: Path, helpers: _HelperImporter) -> None:
    # Register the module in sys.modules under its path-derived name so intra-config imports and
    # anything relying on sys.modules[__name__] resolve correctly; remove it again on failure.
    mod_name = _config_module_name(path)
    module = helpers.new_module(mod_name, path)
    helpers.register(mod_name, module)
    failure: Exception | None = None
    try:
        try:
            _run_author_code(path, module, helpers)
        except Exception as exc:
            failure = exc
        if failure is None:
            return
        # Everything from here runs AFTER the handler, so a withheld original is not the __context__
        # of a refusal or a stop: a rendered traceback, a structured log or a crash reporter would
        # print it again from there.
        helpers.unregister(mod_name, module)
        refusal = _refusal_for(path, failure, helpers.source_of)
    except KeyboardInterrupt:
        # The stop is bare, and it can be code the module ran, so this is all that says where it
        # happened. The file and a fixed sentence, never the original's text. A module can have
        # added a log handler, and what that raises must not replace the stop.
        with suppress(BaseException):
            _logger.warning(
                "config module %s: a KeyboardInterrupt stopped the load here, from Ctrl-C or from "
                "code the module ran",
                path.name,
            )
        raise
    finally:
        # Whatever this module queued -- a failure part-way included, or a read of it importing a
        # helper -- is never drained by the next module, whose diagnostic would then name the wrong
        # file.
        helpers.drop_pending()
    if refusal is None:
        raise failure
    withheld, cause = refusal
    # This frame is on the refusal's traceback, so a local would keep the original reachable.
    del failure
    raise withheld from cause


def validate_config(
    directory: str | Path,
    *,
    allow_empty: bool = False,
    env_values: Mapping[str, Any] | None = None,
) -> list[Diagnostic]:
    """Load ``directory`` best-effort and return **all** problems (not just the first).

    Unlike :func:`load_config`, a bad module is recorded and loading continues, and every
    unresolved ``inbound → router`` reference is reported — so an editor can show the full set
    at once. Returns ``[]`` when the config is valid.

    ``allow_empty`` suppresses the empty-graph rule, for ``messagefoundry check
    --allow-empty-config`` (BACKLOG #1648). The rules themselves live in
    :meth:`Registry.graph_problems`, shared with :meth:`Registry.validate`.

    ``env_values``, when given, also reports each ``env()`` reference that does not resolve against
    them (:meth:`Registry.env_resolution_problems`), for ``validate --env`` (vault BACKLOG #5554).
    """
    directory = Path(directory)
    try:
        # Fail loudly, not silently empty (review M-24), by load_config's own first check.
        _require_config_dir(directory, strict=False)
        # Same trust boundary as load_config: never execute Python from an unsafe source (review low-11).
        _assert_safe_config_source(directory)
    except (ConfigDirMissing, WiringError) as exc:
        return [Diagnostic(message=str(exc), file=str(directory))]
    except OSError as exc:
        return [Diagnostic(message=safe_exc(exc), file=str(directory))]
    # One read, as load_config's, so the modules, tables and connections it reports on are one
    # set of bytes (vault BACKLOG #2596). A file it needs but cannot read is a diagnostic.
    snapshot = read_config_snapshot(directory, strict=False)
    registry = Registry()
    diagnostics: list[Diagnostic] = [
        Diagnostic(
            message=unreadable_text((rel,), permissions_hint=False),
            file=scrub_log_argument(str(directory / rel)),
        )
        for rel in snapshot.unreadable_loaded
    ]
    # Tracked separately from `diagnostics` on purpose — see the empty-graph note at the end of this
    # function. Only a source that could have DECLARED a connection counts: a module or
    # connections.toml. A bad code-set table is a diagnostic that explains nothing about emptiness.
    declaring_source_failed = any(
        rel != CODESETS_DIR_NAME and not rel.startswith(f"{CODESETS_DIR_NAME}/")
        for rel in snapshot.unreadable_loaded
    )
    # Load reference tables first (so a module-top-level code_set(...) resolves during import). A
    # bad/duplicate table is recorded as a diagnostic, not raised, so the editor sees every problem.
    codesets_dir = directory / CODESETS_DIR_NAME
    try:
        registry.code_sets = code_sets_from_files(snapshot.code_set_files, codesets_dir)
    except CodeSetError as exc:
        diagnostics.append(Diagnostic(message=str(exc), file=str(codesets_dir)))
    with _loading(snapshot, registry) as helpers:
        for name in snapshot.modules:
            if name.startswith("_"):
                continue
            path = snapshot.directory / name
            try:
                _exec_module(path, helpers)
            except WiringError as exc:
                # Not scrubbed, because the scrub would mangle the engine's own fix advice, which
                # spells `credential_password=env(...)`. `_exec_module` has already withheld a
                # module's own text (vault BACKLOG #3249) and the whole text of a foreign exception
                # an engine refusal wraps (vault BACKLOG #3765 item 1). It cannot reach at least a
                # slice of that text, identifier-shaped text run into a longer token, or a value a
                # raise site interpolates.
                diagnostics.append(Diagnostic(message=str(exc), file=str(path)))
                declaring_source_failed = True
    # Merge connections.toml best-effort too (ADR 0007), so the editor sees TOML problems alongside the
    # *.py ones and the router/port checks below cover TOML-authored connections. Lazy import (cycle).
    from messagefoundry.config.connections_file import (
        CONNECTIONS_FILE_NAME,
        connections_file_path,
        load_connections_data,
    )

    # The candidate a `connections_edit` write is validating, when this runs inside one (vault
    # BACKLOG #2782), as `load_config` does.
    conn_file = connections_file_path(directory)
    if snapshot.connections is not None:
        try:
            load_connections_data(snapshot.connections, conn_file, registry)
        except WiringError as exc:
            # Scrubbed like the arm below, and for the SAME reason: a WiringError out of the TOML
            # loader is a project-authored TEMPLATE wrapped around somebody else's exception text.
            # What `_policy` (connections_file.py) does and does not withhold is stated in its
            # docstring; other loader arms interpolate an exception's text too. So "this arm is
            # ours, therefore it withholds the value" is FALSE -- only the template is ours. Both
            # arms get the same treatment because both carry the same kind of text.
            diagnostics.append(Diagnostic(message=scrub_credentials(str(exc)), file=str(conn_file)))
            declaring_source_failed = True
        except Exception as exc:
            # BACKLOG #1653: the *.py arm above cannot leak an unexpected exception (`_exec_module`
            # wraps whatever a module raises), but this one could -- the TOML loader converts only
            # what it anticipates, so anything else escaped `validate_config` as a raw traceback and
            # took the OTHER diagnostics with it. That breaks this function's contract (return ALL
            # problems, raise none) and leaves the IDE with nothing to render. A loader gap is still
            # a bug to fix at its source; reporting it as a diagnostic is what keeps the contract
            # while it exists. `Exception`, never `BaseException`: a KeyboardInterrupt or SystemExit
            # is not a config problem and must keep propagating.
            #
            # `exc` IS interpolated here, and it is scrubbed on the way out -- same as the arm
            # above. An exception the loader never anticipated was worded by somebody else and can
            # stringify whatever it was handed, including an inline credential from
            # connections.toml. A `Diagnostic.message` is printed verbatim by `messagefoundry
            # validate` and carried into `messagefoundry check` output, so it reaches CI logs.
            #
            # STATE WHAT THE SCRUB DOES AND DOES NOT DO, so nobody reads either arm as safe.
            # MEASURED over three shapes: it replaces a LABELLED credential value (`password=<v>`)
            # and it does NOT see pydantic's `input_value='<v>'` spelling, nor a bare unlabelled
            # value (`KeyError: 'hunter2'`). It is a backstop that lowers the exposure, NOT a
            # boundary, and nothing downstream may be built on it holding. The real fix for any
            # instance is still to convert the failure at its source in the loader, which is why the
            # exception TYPE is named: that name is the actionable half.
            diagnostics.append(
                Diagnostic(
                    message=scrub_credentials(
                        f"{CONNECTIONS_FILE_NAME}: unexpected {type(exc).__name__} while "
                        f"loading connections — {exc}"
                    ),
                    file=str(conn_file),
                )
            )
            # Set on BOTH connections.toml arms, not just the WiringError one: the file is a
            # DECLARING source either way, so an empty graph after it failed to load is a
            # derived symptom and must not be reported beside its own cause.
            declaring_source_failed = True
    # The graph rules are NOT re-implemented here (BACKLOG #1656): Registry.graph_problems is the
    # one place the inbound->router, `accepts=` (ADR 0084), encoding (BACKLOG #1613), port-collision
    # (low-13) and empty-graph (BACKLOG #1648) rules — and their exact message strings — live. This
    # caller reports them all; Registry.validate raises the first.
    #
    # `declaring_source_failed` also absorbs the empty-graph rule: with a module or connections.toml
    # broken, an empty graph is a DERIVED symptom, and printing it beside its own cause sends the
    # reader after the wrong problem. It is deliberately NOT `bool(diagnostics)` — a diagnostic that
    # cannot explain emptiness (a bad codesets/ table) must not hide a genuinely empty graph, and
    # keying on the list would also couple this suppressor to `Diagnostic.severity`, which is a plain
    # str field: a future warning-severity diagnostic would suppress the rule here while
    # `checks._check_validate` filters it out, leaving its own `load_config` to raise unhandled.
    problems = registry.graph_problems(allow_empty=allow_empty or declaring_source_failed)
    diagnostics.extend(Diagnostic(message=m) for m in problems)
    if env_values is not None:
        diagnostics.extend(
            Diagnostic(message=m) for m in registry.env_resolution_problems(env_values)
        )
    return diagnostics
