# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Operational **service settings** — deployment config, distinct from the code-first message graph.

The message graph (Connections/Routers/Handlers) is authored in Python and loaded from ``--config``;
this module covers the *operational* knobs an admin sets to run the service: where the store lives,
the API bind address, logging. They load from a TOML file + environment + CLI, with precedence::

    CLI flag  >  environment variable  >  messagefoundry.toml  >  built-in default

Secrets (e.g. a future DB password) belong in **env** (``MEFOR_<SECTION>_<KEY>``), never in the file.
This is the first cut (build-order step 1 of docs/CONFIGURATION.md): ``[store]`` (backend/path/
synchronous), ``[api]`` (host/port), and ``[logging]`` (level + structured-JSON ``format`` + off-box
``forward_*`` syslog shipping — sec-offbox-log). ``[retention]`` is now enforced (the
``RetentionRunner``), except its ``audit_days`` key, which is reserved/keep-forever by design.

An unrecognized **key in the TOML file** is **refused** at load (:func:`_reject_unknown_file_keys`) — a
silently-dropped key leaves the setting it was meant to apply un-applied, with nothing anywhere
reporting a problem. An unknown top-level **section**, or a top-level key outside any section, is
refused the same way and for the same reason: a misspelt ``[integrty]`` drops every key under it.

The **env** layer has a refusal of its own, narrower than the file's
(:func:`_reject_unknown_env_keys`, vault BACKLOG #2600): a ``MEFOR_<SECTION>_<KEY>`` variable whose
section has an env layer and whose key that section does not define, and a variable that is a
modelled section's name alone, with or without trailing ``_`` (``MEFOR_STORE``,
``MEFOR_UPDATE_CHECK``), whatever the section. It is narrower because some
documented ``MEFOR_*`` variables are read straight from ``os.environ`` by their consuming module
and are not fields on any section (``MEFOR_STORE_VAULT_ADDR``, ``MEFOR_TLS_REVOCATION_ATTESTED``
and siblings); those are spared by name. A variable whose SECTION part matches no section with
an env layer is refused when it names a modelled section. When it names none it is not applied:
:func:`load_settings` logs a WARNING for at least some such names, and the rest are dropped
with no message. The ``cli`` mapping is not checked: its keys are engine-written
from parsed arguments, never operator-spelled, and an operator's unknown flag never reaches them,
because argparse refuses it first with exit 2. ``[security]`` has its own refusal from env (the
arm inside :func:`_desugar_security`). Anything stated to an operator about these refusals must
carry that scope — see ``docs/CONFIGURATION.md``.
"""

from __future__ import annotations

import difflib
import functools
import ipaddress
import logging
import math
import ntpath
import os
import re
import string
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date
from enum import Enum
from pathlib import Path
from typing import Any, Final, Literal, Self, cast
from urllib.parse import SplitResult, urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from messagefoundry.api_tls_source import api_tls_source
from messagefoundry.childenv import pass_environment_refusal
from messagefoundry.config.ai_policy import (
    AiDataScope,
    AiMode,
    SecurityEnforcement,
)
from messagefoundry.config.bool_numbers import NumbersRefuseBool
from messagefoundry.config.input_hiding import HIDDEN_INPUT as HIDDEN_INPUT
from messagefoundry.config.input_hiding import _InputHidingModel as _InputHidingModel
from messagefoundry.config.models import (
    SATURATION_MIN_GROWTH_DEFAULT,
    SATURATION_MIN_GROWTH_MAX,
    AckAfter,
    BuildupThreshold,
    InternalErrorPolicy,
    OrderingMode,
    Priority,
    RetryPolicy,
    SaturationThreshold,
    Schedule,
    SignatureAlgorithm,
    StallThreshold,
    _check_flag_with_reason,
    _check_hop_attestation,
    infinite_age_is_off,
)
from messagefoundry.config.retention_classification import PHI_RETENTION_WINDOWS
from messagefoundry.config.tls_policy import (
    HopDisposition,
    HopPosture,
    TrustAnchorMode,
    TrustAnchorPolicy,
    current_hop_posture,
    insecure_hop_disposition,
    is_loopback_hop_host,
    validate_proxy_tls_posture,
    validate_tls_ciphers,
)
from messagefoundry.connection_names import is_connection_name
from messagefoundry.controlchars import has_control_char, has_lone_surrogate
from messagefoundry.credential import QUALIFIED_CERT_NAME
from messagefoundry.domainshape import (
    MAX_MAIL_DOMAIN,
    domain_shape_problem,
    is_canonical_ipv4,
    upn_suffix_key,
)
from messagefoundry.hostlist import (
    allow_entry_problem,
    bracketed_host_refusal,
    host_is_bracketed,
    names_no_host,
    parse_allow_entry,
)
from messagefoundry.logging_setup import LOG_LEVELS

# Moved to netaddr, the neutral leaf, so the HTTP listener reads them without importing private
# config names (BACKLOG #5525); the old private names stay bound for this module's callers.
from messagefoundry.netaddr import IPV4_MAPPED as _IPV4_MAPPED
from messagefoundry.netaddr import IPV4_MAPPED_BASE as _IPV4_MAPPED_BASE
from messagefoundry.netaddr import ipv4_meaning as _ipv4_meaning
from messagefoundry.netaddr import not_a_host_address as _not_a_host_address
from messagefoundry.password_bounds import (
    PASSWORD_MAX,
    PASSWORD_MIN_LENGTH_MAX,
    TEMPORARY_PASSWORD_CLASS_SUFFIX,
)
from messagefoundry.redaction import json_loads_or_refusal
from messagefoundry.remotedebug import (
    REMOTE_DEBUG_ACCEPTANCE_LOOSENING,
    RemoteDebugPosture,
    remote_debug_loosening,
)
from messagefoundry.service_status import is_safe_service_name
from messagefoundry.serviceenv import ServiceEnvPosture, service_env_loosenings
from messagefoundry.startupcode import StartupPosture, startup_loosenings
from messagefoundry.urlscreen import HTTP_DEFAULT_PORTS, UNCACHED_URLSPLIT, setting_must_be

__all__ = [
    "StoreBackend",
    "SqliteSync",
    "SqlAuth",
    "StoreSettings",
    "ApiSettings",
    "TlsSettings",
    "InboundSettings",
    "DeliverySettings",
    "PipelineSettings",
    "SandboxSettings",
    "DiagnosticsSettings",
    "EnvironmentsSettings",
    "is_valid_environment_name",
    "LoggingSettings",
    "LogWriteFailurePolicy",
    "LogFormat",
    "SyslogProtocol",
    "ReferenceSettings",
    "RetentionSettings",
    "AuthSettings",
    "AiSettings",
    "AiMode",
    "AiDataScope",
    "SecurityEnforcement",
    "EgressSettings",
    "ShadowSettings",
    "AlertsSettings",
    "SecretsSettings",
    "ClusterSettings",
    "ClusterVipSettings",
    "ApprovalsSettings",
    "IntegritySettings",
    "BackupSettings",
    "DrSettings",
    "DrActivationMode",
    "ServiceSettings",
    "load_settings",
    "SectionNameEnvError",
    "store_path_refusal",
    "settings_file_path",
    "settings_error_detail",
    "keyless_opt_out_refusal",
    "KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION",
    "KEYLESS_REFUSED_BY_NO_OPT_OUT",
    "KEYLESS_REFUSED_BY_NO_STRICT_ACK",
    "KEYLESS_REFUSED_BY_UNREAD_KEY",
    "OIDC_SECOND_FACTOR_CLAIM_EXCEPTION",
    "oidc_second_factor_claim_exception",
]

#: Known config sections (used to parse ``MEFOR_<SECTION>_<KEY>`` env vars).
_SECTIONS = (
    "store",
    "api",
    "tls",
    "inbound",
    "delivery",
    "environments",
    "logging",
    "reference",
    "retention",
    "auth",
    "ai",
    "egress",
    "shadow",
    "alerts",
    "secrets",  # enables MEFOR_SECRETS_* env overrides (connector SecretProvider selection, ADR 0019 §5)
    "cluster",
    "approvals",
    "integrity",
    "diagnostics",
    "backup",
    "dr",
    "pipeline",  # enables MEFOR_PIPELINE_* env overrides (e.g. MEFOR_PIPELINE_PER_LANE_WAKE, ADR 0061)
    "security",  # ADR 0118: the plain-language posture switches (MEFOR_SECURITY_* env overrides)
    # ADR 0087 subprocess isolation. ABSENT UNTIL BACKLOG #1365, which made MEFOR_SANDBOX_MODE parse
    # to a section that did not exist and be DROPPED -- so an operator who set it by environment got
    # in-process execution and no warning, while the identical key in the config FILE worked. A
    # missing entry here does not fail; it disappears, which is why nothing caught it.
    "sandbox",
)
_ENV_PREFIX = "MEFOR_"
_DEFAULT_FILE = "messagefoundry.toml"

#: How many failing fields :func:`settings_error_detail` names before it counts the rest. A bad
#: section can fail every key in it, and an unbounded list is unreadable in a one-line CLI error.
_ERROR_DETAIL_ROWS = 5

_log = logging.getLogger(__name__)

#: The legacy ``[logging]`` rotation keys and the field each became (BACKLOG #122, ADR 0162). The
#: model refuses each by name, and the env unknown-key refusal leaves them to it.
_RENAMED_LOGGING_KEYS: dict[str, str] = {
    "max_bytes": "file_max_bytes",
    "backups": "file_backup_count",
}

#: (section, key) secrets that belong in env, never the config file (see _warn_file_secrets).
_FILE_SECRET_KEYS = (
    ("store", "password"),
    ("store", "encryption_key"),
    ("store", "encryption_keys_retired"),
    ("auth", "ad_bind_password"),
    ("auth", "oidc_client_secret"),  # ADR 0142: env only (MEFOR_AUTH_OIDC_CLIENT_SECRET)
    ("auth", "oidc_client_private_key_password"),  # BACKLOG #296: env only
    ("alerts", "email_password"),
    ("api", "tls_key_password"),
    ("ai", "api_key"),  # ADR 0135: engine-broker LLM credential — env only (MEFOR_AI_API_KEY)
)

#: (section, key) fields that take inline PEM or a path to a PEM file. Only inline PEM in the config
#: file warns; a path there is the [api].tls_key_file pattern (see _warn_file_secrets). "Inline" is
#: the signer's own test, a "-----BEGIN" header (transports/signing.py `_read_key_material`); config
#: cannot import transports, so the test is restated there and here.
_FILE_INLINE_PEM_KEYS = (("auth", "oidc_client_private_key"),)  # BACKLOG #296


class StoreBackend(str, Enum):  # noqa: UP042
    SQLITE = "sqlite"
    SQLSERVER = (
        "sqlserver"  # production server-DB backend; full staged pipeline (see store/sqlserver.py)
    )
    POSTGRES = (
        "postgres"  # production server-DB backend with single-node parity (see store/postgres.py)
    )


class StorePrivilegeStatus(str, Enum):  # noqa: UP042
    """Whether the store principal's effective privileges were actually READ (#1008, ASVS 13.2.2).

    Three values, and the third is the point. ``OBSERVED`` with an empty excess list is a clean bill
    of health; ``UNOBSERVABLE`` is the ABSENCE of one. A two-valued version of this enum would let a
    probe that never ran report as a pass, which is the fail-open shape the preflight exists to close.
    """

    OBSERVED = "observed"  # the probe ran and read the principal's effective privileges
    NOT_APPLICABLE = "not_applicable"  # SQLite: a local file, no server principal exists to probe
    UNOBSERVABLE = "unobservable"  # the probe could NOT run — permission denied, no probe, an error


@dataclass(frozen=True, slots=True)
class StorePrivilegePosture:
    """The store-privilege preflight's finding in the plain data shape :func:`security_loosenings`
    consumes.

    A plain dataclass rather than the store package's richer report for the same reason the
    connection-scoped deviations arrive there as plain NAMES: ``config.settings`` must never import
    the store package (``store/*`` imports THIS module, so the reverse direction is a cycle)."""

    status: StorePrivilegeStatus
    #: What the principal holds beyond the documented least-privilege grant; empty when it holds
    #: nothing extra, and always empty when ``status`` is not ``OBSERVED``.
    excess: tuple[str, ...] = ()
    #: Why the probe could not observe (``UNOBSERVABLE``), or what it observed against (otherwise).
    detail: str = ""
    #: Grants the probe named as not read (BACKLOG #6015). Beside an ``OBSERVED`` excess the
    #: over-grant entry names them, so it does not read as a complete observation. Empty does not
    #: mean every grant was read: at least a failed SQL Server user-defined role enumeration is
    #: noted in ``detail`` and not here.
    unread: tuple[str, ...] = ()


class SchemaManagement(str, Enum):  # noqa: UP042
    """Who runs the store's schema DDL (BACKLOG #305, ASVS 13.2.2).

    ``AUTO``: the engine runs its own DDL batch at open, so its runtime principal needs standing DDL
    rights. ``EXTERNAL``: a separate provisioning step (``messagefoundry store provision-schema``, run
    by a DDL-capable principal) owns the DDL, and open only READS the ``schema_meta`` marker and
    refuses on a mismatch. The runtime principal then needs row access only."""

    AUTO = "auto"
    EXTERNAL = "external"


class SqliteSync(str, Enum):  # noqa: UP042
    NORMAL = "normal"  # crash-safe under WAL, no per-commit fsync (default)
    FULL = "full"


class SqlAuth(str, Enum):  # noqa: UP042
    SQL = "sql"  # SQL login (username + password)
    INTEGRATED = "integrated"  # Windows Integrated auth
    ENTRA = "entra"  # Microsoft Entra ID (Azure AD)


def refuse_a_blank_anchor_pin(value: str | None, setting: str) -> str | None:
    """Refuse a trust-anchor SHA-256 pin that is set but blank (BACKLOG #1142).

    ``None`` is the only spelling of "no pin". An empty or whitespace value, such as an environment
    variable set to nothing, used to reach the anchor code as a pin and refuse there or, on a
    connection, read as no pin at all. A blank pin is a mistake, so it refuses at load, naming the
    setting. Shared with the per-connection ``tls_ca_pin`` check in ``auth/trust_anchors.py``."""
    if value is not None and not value.strip():
        raise ValueError(
            f"{setting} is set but empty, so it pins nothing. Remove it for no pin, or set it to "
            "the SHA-256 of the CA file (64 hex characters)"
        )
    return value


def refuse_a_non_canonical_issuer(issuer: str, setting: str) -> None:
    """Refuse an issuing-CA DN key that could never equal a loaded CA's subject (#2237, #2287).

    Shared by ``[api].tls_client_cert_identities`` and the ``Http`` factory's
    ``intake_client_subjects``, so both surfaces hold an issuer key to one round trip and one wording.
    Raises ``ValueError``; the factory re-raises it as its own error type."""
    # Lazy: pki pulls in cryptography, which a config with no issuer-keyed map never needs.
    from messagefoundry.pki import canonical_dn

    canonical = canonical_dn(issuer)
    if canonical is None:
        raise ValueError(
            f"{setting} issuer is not an RFC 4514 distinguished name "
            "(value withheld; attr=value,...); name the issuing CA's DN"
        )
    if canonical != issuer:
        # Shown as a TOML literal (single-quoted) key, which keeps its backslashes as written.
        raise ValueError(
            f"{setting} issuer {issuer!r} is not in the canonical form the engine compares, "
            f"so it would never match; write it as the key '{canonical}'"
        )


def _refuse_a_missing_crl_file(value: str | None, setting: str) -> str | None:
    """Refuse a CRL path that names no file, at load, naming ``setting`` (BACKLOG #1997).

    ``harden_crl_check`` would catch it only when the hop's context is built; this refuses it at
    load, led by the setting the operator wrote, so a bad path on any CRL knob is reported against
    its own config section. The refusal does not quote the value: one that is not a file has not
    been shown to be a path, and could be a pasted secret (BACKLOG #5111).

    A blank value is refused too, as ``refuse_a_blank_anchor_pin`` refuses a blank pin. ``None`` is
    the only spelling of "no CRL": some consumers test ``is not None`` and would hand ``""`` to
    ``harden_crl_check``, while others test truthiness and would silently read it as unset."""
    if value is not None and not value.strip():
        raise ValueError(f"{setting} is set but empty. Remove it for no CRL, or name a CRL file")
    if value is not None and not Path(value).is_file():
        # The value is not quoted: it has not been shown to be a path (BACKLOG #5111).
        raise ValueError(setting_must_be(setting, "the path of an existing file"))
    return value


class _Section(_InputHidingModel, NumbersRefuseBool):
    # extra="ignore" stays on the MODEL; unknown keys are refused by the LOADER instead
    # (_reject_unknown_file_keys for the file, _reject_unknown_env_keys for the environment). A model-level extra="forbid" would refuse the engine's OWN writes:
    # _env_overrides scrapes every MEFOR_<section>_<key> into its section dict, and a dozen documented
    # variables are read straight from os.environ by their consuming module rather than being fields here
    # (the Vault KMS/Transit and secret-provider credentials, MEFOR_TLS_REVOCATION_ATTESTED, the two
    # phase-timing levers) — a Vault-backed store configured exactly as the shipped docs instruct would
    # fail to start. Two further reasons the model is the wrong surface: pydantic's extra_forbidden error
    # echoes the offending VALUE and the CLI prints the exception verbatim to a log file, so a mistyped
    # SECRET key would disclose the secret; and `security show` validates SecuritySettings directly, so a
    # forbidding model would deny an operator the very view they use to repair the typo. The one
    # exception is a REMOVED key (_refuse_removed_keys below): it is no typo, and its refusal names
    # the fix and echoes no value.
    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def _refuse_removed_keys(cls, data: Any) -> Any:
        """Refuse a REMOVED key (``_REMOVED_KEYS``) loudly rather than drop it (vault BACKLOG #3062).

        The loader refuses these keys from a file or the environment before any model is built. A
        section built in code skips the loader, and ``extra="ignore"`` would drop the key, so
        ``SecuritySettings(require_sign_in=False)`` would quietly keep sign-in on. Unlike a blanket
        ``extra="forbid"``, this names only keys that were removed, and its message carries no value.
        ``security show`` builds ``[security]`` this way, so on a file still holding one of that
        section's removed keys it refuses with the fix in its message. The operator removes the
        line, by hand or with ``security set`` and a ``null`` value. The other sections' removed
        keys reach this refusal only from code.

        Keys are checked in ``_REMOVED_KEYS`` order, so the key named is the one the loader names.
        The removal step differs from the loader's, because a section built here read no
        environment variable (:func:`_removed_key_message`)."""
        if isinstance(data, Mapping) and (removed := _removed_keys_for(cls)):
            for key, refusal in removed.items():
                if key in data:
                    raise ValueError(refusal)
        return data

    @model_validator(mode="after")
    def _refuse_non_finite_floats(self) -> Self:
        """Refuse NaN or an infinity left in any float field once its own validators ran (BACKLOG
        #5769).

        No setting gives either a meaning as a number, and each slips past the usual range check:
        NaN compares False against every bound, so a ``value <= 0`` refusal admits it, and +inf
        admits ``value > 0``. A consumer then waits on a deadline or a cadence that never arrives,
        such as a WAL checkpoint that never runs. This runs after the field validators, so a field
        that already refuses a non-finite value keeps its own message, and one that reads ``inf`` as
        a spelling of off (the ``[delivery]`` age thresholds) has turned it into ``None`` by now. A
        model-wide ``allow_inf_nan=False`` would do neither. The message names the field, never
        the value."""
        for name in type(self).model_fields:
            value = getattr(self, name)
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number; nan and infinity are refused")
        return self


#: Env var that explicitly permits MITM-able TLS overrides for a trusted-network dev/test bind,
#: honoured only on an instance at ``[security].enforcement = warn``.
INSECURE_TLS_ESCAPE_ENV = "MEFOR_ALLOW_INSECURE_TLS"


def insecure_tls_allowed() -> bool:
    """Whether the dev escape for insecure TLS overrides is SET to a true value (ASVS 12.3.2).

    Set is not honoured. Certificate-validation overrides (``tls_verify=false`` on MLLP, for one)
    are MITM-able, so the escape lets one through only when
    ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at ``[security].enforcement = warn``. The
    cells ask :func:`weakened_tls_escape_permitted` or :func:`hop_insecure_escape_downgrades`, which
    add that condition. Under ``enforce``, the default, or where the code knows no posture, the
    escape changes nothing. Some connections have a per-hop way across that needs neither the escape
    nor the dial, such as ``tls_hop_attested``. Some credential hops refuse even at ``warn``;
    docs/SECURITY-LOOSENING.md, *No escape sends a credential to an unverified peer*, names them
    and the ones that still cross."""
    return os.environ.get(INSECURE_TLS_ESCAPE_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def hop_insecure_escape_downgrades(*, enforcing: bool) -> bool:
    """Whether ``MEFOR_ALLOW_INSECURE_TLS`` may downgrade an insecure-hop REFUSE→WARN here (#200):
    only on an instance at ``[security].enforcement = warn``.

    The **clamp** on the blunt global escape for the posture-keyed hop refusal (ADR 0092, decision 2):
    the escape may only relax a hop REFUSE to WARN when the security dial is **not enforcing**. Under
    ENFORCE it is **inert** — it can NEVER satisfy an enforcing hop (a deliberate behaviour change from
    the pre-#200 global escape, which silenced the refusal in every environment).

    **Scope after ADR 0153 (decision 5).** The cleartext-hop authority
    (:func:`~messagefoundry.config.tls_policy.insecure_hop_disposition`) lost its
    ``audited_opt_out`` parameter, so the variable no longer reaches a hop that authority decides as
    cleartext; the per-connection ``cleartext_accepted`` declaration replaced it there. This clamp
    is still called by at least the ``[logging]`` forwarder (:func:`forward_hop_disposition`), the
    API PHI-read serve hop, and the HTTP family's ``verify_tls=false`` cell
    (``transports.rest._shipped_strict_disposition``). :func:`weakened_tls_escape_permitted` applies
    the same clamp to at least the other verify-off cells and the Direct and Email cleartext SMTP
    hops."""
    return insecure_tls_allowed() and not enforcing


def weakened_tls_escape_permitted(posture: HopPosture | None) -> bool:
    """Whether ``MEFOR_ALLOW_INSECURE_TLS`` may permit a weakened / verify-off TLS hop under ``posture``,
    CLAMPED so an enforcing hop is NEVER relaxed (#200, ADR 0092 decision 2): only when ``posture``
    is known and the instance is at ``[security].enforcement = warn``.

    The **weakened-TLS / cleartext-escape** cells route their global-escape check through
    here so the blunt escape can no longer silence an **enforcing** refusal (matching the
    ``--allow-insecure-bind`` API-bind clamp). That is **at least** the MLLP
    and the anonymous FTPS ``tls_verify=false`` context, **and — since #329 —** the SFTP
    unknown-host-key acceptance for a login with no ``password``
    (:mod:`messagefoundry.transports.remotefile`). The credential hops it no longer reaches are
    named once, in docs/SECURITY-LOOSENING.md, *No escape sends a credential to an unverified peer*. Pass the construction-time
    :func:`~messagefoundry.config.tls_policy.current_hop_posture` (in-gate transport cells, via
    :func:`weakened_tls_escape_permitted_here`) or an explicitly-threaded posture (the out-of-gate
    #329 cells, whose construction never stamps the contextvar). The engine<->store hop and the SQL
    Server DATABASE connection no longer ask: a weakened one refuses at every posture (owner ruling
    2026-11-14, vault BACKLOG #3533 item 2). Semantics: the escape must
    be set, AND a posture must be known, AND it must not be enforcing. For a known posture this is
    :func:`hop_insecure_escape_downgrades`, which it calls rather than repeats (vault BACKLOG #3753).

    **``None`` FAILS CLOSED (vault BACKLOG #2354).** No posture means the escape is NOT permitted.
    CORRECTED: this read *"``None`` (a backup utility / embedding / test outside the construction gate)
    falls back to the **unclamped** escape -- byte-identical to pre-#200 -- since the enforced
    serve/reload gate already vetted the real production posture"*. That premise was false for every
    caller the gate never reaches: a reference sync, and every CLI command that opens the store. Each
    let the escape cross a weakened hop under ``enforce``. A caller that needs the escape on a
    ``warn`` instance passes that posture explicitly; there is no other way to say "not enforcing".

    The clamp used to require an enforcing **PHI** hop. Every instance carries patient data now
    (BACKLOG #1279), so the second conjunct could not vary and is gone: under ``enforce`` the blunt
    escape is inert, full stop."""
    return posture is not None and hop_insecure_escape_downgrades(enforcing=posture.enforcing)


def weakened_tls_escape_permitted_here() -> bool:
    """:func:`weakened_tls_escape_permitted` keyed on the ACTIVE construction posture (#200).

    Convenience for a transport cell built inside the ``active_hop_posture`` construction scope: reads
    :func:`~messagefoundry.config.tls_policy.current_hop_posture` itself so the call site stays a drop-in
    replacement for the old bare ``insecure_tls_allowed()`` check."""
    return weakened_tls_escape_permitted(current_hop_posture())


#: Env var that explicitly permits loading config from a source a low-privileged principal can write
#: (a user-writable dev/CI checkout). Off by default so a production service fails closed (SEC-003).
INSECURE_CONFIG_SOURCE_ESCAPE_ENV = "MEFOR_ALLOW_INSECURE_CONFIG_SOURCE"


#: The documented environment spelling of the ``[security].enforcement`` dial. The config-source
#: escape reads the dial from the environment; :func:`insecure_config_source_escape_permitted` says why.
SECURITY_ENFORCEMENT_ENV = "MEFOR_SECURITY_ENFORCEMENT"


def insecure_config_source_allowed(environ: Mapping[str, str] | None = None) -> bool:
    """Whether the dev/test escape to load config from a writable-by-others source is SET.

    Set is not honoured. :func:`insecure_config_source_escape_permitted` is the question the loader
    asks, and it also needs the ``warn`` dial. This one says only that the variable is present, so a
    refusal can name it.

    The config loader executes config Python as the engine's service account (which holds PHI + DB
    credentials), so a directory a low-privileged user can write is a local code-execution vector and
    is **refused** at load time (SEC-003, CWE-732). A production deployment locks the config dir
    (``install-service.ps1 -LockConfigDir``, see docs/SERVICE.md), so the permission arms do not trip.
    A Windows read that cannot finish still refuses (ADR 0036 Amendment B); fix the read rather than
    set this. Where it is honoured, the escape downgrades the refusal to a
    loud warning for a dev/CI checkout that is intentionally user-writable (e.g. the default ACL on a
    Windows runner grants ``BUILTIN\\Users`` write); it must never be set in production."""
    env = os.environ if environ is None else environ
    return env.get(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def insecure_config_source_escape_permitted(environ: Mapping[str, str] | None = None) -> bool:
    """Whether ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` may downgrade the config-source refusal, CLAMPED
    so it never does under ``[security].enforcement = enforce`` (vault BACKLOG #2599).

    The escape is honoured only when the SAME environment also carries
    ``MEFOR_SECURITY_ENFORCEMENT=warn``. Under ``enforce`` it is inert: a safe source loads, an unsafe
    one is refused, and the refusal names the variable. It used to be honoured at any dial, so one
    variable in the service environment would have turned off the check that keeps writable Python
    from running as the service account, and nothing would have reported it. The insecure-TLS escape
    ``MEFOR_ALLOW_INSECURE_TLS`` has its own clamp, honoured only on an instance at
    ``[security].enforcement = warn`` (:func:`weakened_tls_escape_permitted`).

    **Why the dial is read from the environment and not from loaded settings.** The check runs in every
    process that reads a config directory, through ``load_config`` or ``read_trusted_snapshot``:
    ``serve``, a reload, a sandbox session that reads its own directory, and offline commands. At least ``check`` and ``dryrun``
    load config before they read any settings. A posture handed down by each caller would be missed
    by the caller nobody remembered (the lesson of vault BACKLOG #2354). The escape is an environment
    variable, so the dial that unlocks it is read from the same place, the same way in every one of
    those processes. The sandbox worker is not one of them: it loads the snapshot its parent read
    and checked, sent in the boot frame (vault BACKLOG #2596), so neither variable is in its
    environment (vault BACKLOG #2587).

    **Where "never under enforce" holds.** For a process whose settings come from
    :func:`load_settings` over this same environment, which is ``serve``, ``supervise`` and every CLI
    command. There the environment outranks the settings file and no command-line override sets this
    dial, so the dial being ``warn`` here means the instance resolves to ``warn``.
    ``tests/test_config_source_trust.py`` pins both halves. Only the exact value settings accept
    counts. The settings loader lowercases variable names, so on POSIX two spellings of the dial can
    coexist; every one it would read must say ``warn``, or the escape stays inert.

    **Where it does not hold.** A caller that builds an engine from settings it constructed itself,
    and never calls :func:`load_settings`, has a dial this function cannot see. The escape follows
    the environment there, not those settings. ``harness/load/ingress_probe.py`` was such a caller
    until 2026-10-03, when it moved to a ``serve`` subprocess.

    **Two limits, stated so nobody trips on them.** ``warn`` set only in the settings FILE does not
    unlock the escape; mirror it into the environment beside the escape. And the dial in the
    environment is the instance's dial: a ``check`` run with both variables judges every posture gate
    at ``warn``, not only this one. To check a config at ``enforce``, lock its directory instead. Both
    are the strict direction, and the escape is for a dev or CI checkout, never for a deployment.

    Reads ``os.environ`` unless a mapping is passed. :func:`security_loosenings` asks the same
    question, so the report and the loader cannot disagree."""
    env = os.environ if environ is None else environ
    return insecure_config_source_allowed(env) and _environment_dial_is_warn(env)


def security_enforcement_env_names(environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Every name in the environment that :func:`_env_overrides` reads as the enforcement dial.

    ``_env_overrides`` lowercases what follows the prefix, so ``MEFOR_SECURITY_enforcement`` is the
    same setting as :data:`SECURITY_ENFORCEMENT_ENV`, and on a case-sensitive platform both can be
    set. The escape's clamp reads every one of them."""
    env = os.environ if environ is None else environ
    key = SECURITY_ENFORCEMENT_ENV[len(_ENV_PREFIX) :].lower()
    return tuple(
        name
        for name in env
        if name.startswith(_ENV_PREFIX) and name[len(_ENV_PREFIX) :].lower() == key
    )


def _environment_dial_is_warn(env: Mapping[str, str]) -> bool:
    """Whether every spelling of the enforcement dial in ``env`` says ``warn``, and at least one is
    present. Which of two spellings the settings loader takes is iteration order, so one that
    disagrees fails this closed."""
    names = security_enforcement_env_names(env)
    return bool(names) and all(env[name] == SecurityEnforcement.WARN.value for name in names)


def _check_vault_revocation_attestation(flag: bool, reason: str | None, *, section: str) -> None:
    """Load-validate one ``vault_revocation_attested`` pair (vault BACKLOG #2983, owner ruling
    2026-10-13). ``section`` is ``store`` or ``secrets``.

    The pair says *revocation of this Vault's server certificate is covered outside the engine*.
    It is the only thing that crosses the revocation refusal on a Vault hop under
    ``[security].enforcement = enforce``; no CRL lever is built for these hops. So it follows the
    three rules every flag-plus-reason pair shares (``models._check_flag_with_reason``): a reason
    without the flag, the flag without a reason, and a blank reason each refuse at load.

    The reason is also refused when it holds a control character or a lone surrogate. It is
    written into the loosening report, and so into the serve-time WARNING and the JSON of
    ``GET /security/posture``. A CR or LF could forge a log line there, which is the rule
    ``models.require_hop_reason`` holds a connection's reason to. A lone surrogate cannot be
    encoded as UTF-8, so the route could not serialize its answer; an environment value with a
    byte that is not UTF-8 decodes to one."""
    _check_revocation_attestation_pair(
        flag,
        reason,
        flag_name=f"[{section}].vault_revocation_attested",
        reason_name=f"[{section}].vault_revocation_attested_reason",
        flag_means="attest revocation checking for this Vault hop",
        why="say what covers revocation of the Vault server certificate (for example, that the "
        "certificate is short-lived, with its lifetime), so the record says what was relied on",
    )


def _check_revocation_attestation_pair(
    flag: bool,
    reason: str | None,
    *,
    flag_name: str,
    reason_name: str,
    flag_means: str,
    why: str,
) -> None:
    """Load-validate one settings-held revocation attestation pair (ADR 0173 section 12).

    The rules :func:`_check_vault_revocation_attestation` gives, for any section's pair: the three
    flag-plus-reason rules, and no control character or lone surrogate in the reason, which is
    printed in the loosening report. At least the Vault pairs, the ``[alerts]`` SMTP login and
    webhook pairs, and ``[ai].endpoint_revocation_attested`` go through it (BACKLOG #2193)."""
    _check_flag_with_reason(
        flag,
        reason,
        flag_name=flag_name,
        reason_name=reason_name,
        flag_means=flag_means,
        why=why,
    )
    if reason is not None and (has_control_char(reason) or has_lone_surrogate(reason)):
        raise ValueError(f"{reason_name} must not contain control characters or lone surrogates")


#: Ceiling for ``[store].schema_lock_timeout`` (s): the largest whole-second ``sp_getapplock``
#: ``@LockTimeout``, a T-SQL ``int`` of milliseconds (BACKLOG #1726).
_SCHEMA_LOCK_TIMEOUT_MAX: Final[float] = float((2**31 - 1) // 1000)


def store_path_names_a_directory(value: str) -> bool:
    """Whether ``value``'s last part, as written, is empty, ``.`` or ``..``, so the path names a
    directory rather than a file (``""``, ``data/``, ``data/..``). On Windows a backslash also
    separates parts. The test :func:`store_path_refusal` applies, shared with ``supervise``, which
    derives each engine shard's file name from the path's stem (BACKLOG #5817)."""
    last = re.split(r"[\\/]", value)[-1] if os.name == "nt" else value.split("/")[-1]
    return last in ("", ".", "..")


def store_path_refusal(
    value: str, *, name: str = "[store].path (from the settings file, MEFOR_STORE_PATH or --db)"
) -> str | None:
    """Why ``value`` cannot be a SQLite store path the project root anchors, or None if it can
    (BACKLOG #5926). ``name`` is the setting or flag the refusal names.

    It refuses at least these shapes, by their spelling; it cannot see whether a plain name such
    as ``data`` is an existing directory. A value ``str.isspace`` accepts is refused under its own
    reason. A path whose last part is empty, ``.`` or ``..`` (an empty path, ``data/``,
    ``data/..``) names a directory, which passes an exists() guard as if it were a store. On
    Windows, where a backslash also separates parts, a last part ending in a dot or a space (Win32
    trims it, so ``...`` is the working directory), and a colon anywhere except right after the drive letter of a fully-qualified path: ``C:mf.db`` is
    drive-relative, resolved against that drive's per-process current directory, and
    ``mf.db:x`` names an NTFS alternate data stream. SQLite's ``:memory:`` is not a file and is
    accepted. Off Windows those Windows spellings are ordinary file names. The value is withheld
    from the refusal, as the file source's path refusals withhold theirs."""
    if value == ":memory:":
        return None
    if value.isspace():
        # Taken as a mistake, such as an env var set to spaces. Not "names no file": on POSIX
        # such a value is a legal file name, so that reason would be false there. isspace also
        # accepts the separators U+001C to U+001F and U+0085, so the reason names them too.
        return (
            f"{name} holds only whitespace or separator characters (value withheld); name the "
            "SQLite file, e.g. 'messagefoundry.db'"
        )
    windows = os.name == "nt"
    # The last part as written: Win32 trims a trailing dot or space, so it is tested unstripped.
    last = re.split(r"[\\/]", value)[-1] if windows else value.split("/")[-1]
    if store_path_names_a_directory(value):
        return (
            f"{name} names no file (value withheld); name the SQLite file, e.g. 'messagefoundry.db'"
        )
    if windows and last != last.rstrip(". "):
        return (
            f"{name} ends in a dot or a space, which Windows trims from a file name (value "
            "withheld)"
        )
    drive = Path(value).drive
    if (windows and ":" in value[len(drive) :]) or (drive and not Path(value).is_absolute()):
        return (
            f"{name} is drive-relative or names a file stream (value withheld); on Windows use a "
            "colon only after the drive letter of a fully-qualified path (e.g. 'C:/data/mf.db'), "
            "or give a plain relative path (e.g. 'mf.db')"
        )
    return None


class StoreSettings(_Section):
    backend: StoreBackend = StoreBackend.SQLITE

    # --- SQLite (default backend) -------------------------------------------
    path: str = "messagefoundry.db"
    synchronous: SqliteSync = SqliteSync.NORMAL
    # PRAGMA secure_delete on the writer connection (vault BACKLOG #2619). ON zeroes the bytes of a
    # deleted row or a purged body, so a retention purge or a consumed queue row leaves no copy in the
    # file's free space. Default ON. The cost is extra write I/O for each page a delete frees; turning
    # it off is a throughput choice that leaves purged bytes readable in the file, and a LOOSENING
    # that security_loosenings() names on a file-backed store. SQLite only: the server backends
    # ignore it, and how a server database reuses freed space is the DBA's.
    secure_delete: bool = True
    # App-side group-commit (ADR 0055, SQLite only). When > 0, the SQLite store runs a dedicated
    # committer coroutine that COALESCES the grouped stage-handoff mutations (enqueue_ingress,
    # route_handoff, transform_handoff, mark_done, complete_with_response, dead_letter_now, mark_failed)
    # into ONE durable commit, amortizing the per-commit fsync (a large win under synchronous=FULL,
    # muted under the default NORMAL). A member waits up to this window (milliseconds) for siblings to
    # join before the batch commits; the claim*/reference-snapshot/audit writes stay STANDALONE (never
    # grouped — Hazard A / hash-chain). The window is bounded above by `command_timeout`-class latency,
    # but in practice a few ms is plenty. DEFAULT 0 = DISABLED → byte-identical to the inline-commit
    # path (no committer coroutine, each method commits as it always has). Off-by-default is mandatory:
    # this is reliability-core code (ADR 0055). Ignored by the server-DB backends, which coalesce via
    # their connection pool + concurrent submission instead. "Native commit_delay" is PostgreSQL-ONLY
    # (a durability-neutral GUC, a planned gated/off-by-default increment); SQL Server has NO durability-
    # neutral group-commit knob (its DELAYED_DURABILITY relaxes durability and is rejected for the PHI
    # store), so its scale path is the concurrent pool + engine sharding (ADR 0037), not a native
    # GUC.
    group_commit_window_ms: float = 0.0
    # Flush threshold for the group-commit committer: once this many members are enrolled in the open
    # batch, it commits immediately without waiting out the rest of `group_commit_window_ms` (bounds
    # batch size / latency under load). Ignored when group-commit is disabled (window == 0).
    group_commit_max_batch: int = 64
    # Batch-claim on the INGRESS/ROUTED FIFO claim path (ADR 0058; all three backends). The router /
    # transform workers normally claim ONE row per commit (claim_next_fifo, a standalone DB round-trip on
    # the critical path). When this is > 1 they instead claim the CONTIGUOUS DUE head-prefix — up to this
    # many of the lane's oldest due rows in ONE commit (claim_next_fifo_batch) — then process each in
    # strict FIFO order with its own per-row off-loop route/transform + separate handoff, amortizing the
    # standalone claim commit toward 1/N. The contiguous-due-prefix + block-on-locked-head rules keep
    # strict per-lane FIFO (#285); a not-due/locked head still blocks the lane (empty batch == single-claim
    # None). The OUTBOUND/delivery claim is NEVER batched (its skip-and-complete dedup must stay atomic).
    # DEFAULT 1 = OFF → byte-identical to the single TOP(1)/LIMIT 1 claim (the batch method is never
    # invoked). > 1 is opt-in throughput tuning (recommend 8-16; size against worst-case message size, not
    # the average — N decrypted bodies are resident per lane between the one claim and the N handoffs).
    fifo_claim_batch: int = Field(
        default=1,
        ge=1,
        le=64,
        description=(
            "Max rows the INGRESS/ROUTED FIFO claim takes per commit (ADR 0058). 1 = OFF "
            "(byte-identical to the single claim). > 1 claims the contiguous due head-prefix in one "
            "commit (opt-in throughput tuning; outbound is never batched)."
        ),
    )
    # ADR 0114 Phase-4 claim-path sub-levers. All three: DEFAULT OFF (reliability-core), read ONCE at
    # store open (restart to change, like claim_mode), and SQL-Server-only by construction: only
    # SqlServerStore reads them; MessageStore/PostgresStore never reference them, so on those backends
    # they are provable no-ops (the ADR 0075 scoping precedent, frozen by a sentinel test). Each may be
    # flipped ON only after ITS OWN ADR 0114 §8 bench gate; default flips are a separate, owner-gated
    # follow-up decision recorded against the passed gate (AC-14).
    fifo_claim_fold_reset: bool = Field(
        default=False,
        description=(
            "Fold the pooled claim's session LOCK_TIMEOUT reset into the claim batch on the CLEAN "
            "success path at INGRESS/ROUTED (commit#2 disappears; the shielded finally-guard remains "
            "for every non-clean exit). SQL Server only; OFF = byte-identical shipped batch + guard."
        ),
    )
    fifo_claim_proc: bool = Field(
        default=False,
        description=(
            "Execute the pooled claim via the two lane-family versioned procs "
            "(mefor_claim_fifo_heads_cid_v2/_dst_v2 in the store's schema; fixed-arity CALL) "
            "instead of the ~3KB ad-hoc "
            "batch. Fails safe to the batch (loud) whenever the startup gate cannot verify both "
            "deployed bodies against this build — at least: a missing proc, a body matching no form "
            "this build deploys, a definition this principal cannot read (no VIEW DEFINITION, or "
            "WITH ENCRYPTION), or compat < 130. SQL Server only; OFF = byte-identical."
        ),
    )
    fifo_claim_prepared: bool = Field(
        default=False,
        description=(
            "Stabilize the pooled claim's statement text (one JSON lanes parameter) and retain a "
            "prepared claim cursor on store-owned dedicated connections (INGRESS/ROUTED). Logs + "
            "no-ops unless fifo_claim_fold_reset is ON. Non-DDL fallback lane to fifo_claim_proc. "
            "SQL Server only; OFF = byte-identical."
        ),
    )

    # --- PHI-at-rest encryption (both backends; STORE-1 / WP-5) -------------
    # Base64 32-byte ACTIVE key; when set, PHI columns (raw bodies + summary/metadata + error/
    # last_error/detail) are AES-256-GCM-encrypted at rest. (SQL Server encrypts raw + summary/metadata
    # + the response/payload bodies; its error/last_error/detail stay plaintext — see sqlserver.py.)
    # Secret — supply via MEFOR_STORE_ENCRYPTION_KEY, never the file.
    # Empty = off (values stored as-is).
    # Out of the repr (vault BACKLOG #8163 item 21): a frame on a store refusal's traceback holds
    # `settings`, so a renderer that prints locals would print the key. Reads are unchanged.
    encryption_key: str | None = Field(default=None, repr=False)
    # Comma-separated base64 RETIRED keys, kept available for *decrypt only* during a key rotation
    # (ASVS 11.2.2) until `messagefoundry rotate-key` finishes re-encrypting under the active key.
    # Secret — env-only (MEFOR_STORE_ENCRYPTION_KEYS_RETIRED). Empty = none. Out of the repr too.
    encryption_keys_retired: str = Field(default="", repr=False)
    # When true, `serve` refuses to start without an encryption key even when the audited opt-out
    # below is set. Off by default. See docs/PHI.md §3.
    require_encryption: bool = False
    # Explicit, audited opt-out of the keyless-start refusal (H3, OWASP *Fail Securely* / SDS §4.3
    # PW.9). Every instance carries patient data (BACKLOG #1279), so by default EVERY instance, in
    # ANY environment, REFUSES to start with no encryption key — secure-by-default. Setting this true
    # is the loud, deliberate override that lets one start keyless (it still emits the
    # UNENCRYPTED-at-rest warning and the override is audited at startup). It does NOT override
    # `require_encryption=true` (that wins). Under [security].enforcement = enforce it needs a SECOND
    # acknowledgment, `allow_unencrypted_phi_under_strict_enforcement` (ADR 0140).
    allow_unencrypted_phi: bool = False
    # Windows DPAPI-protected key file (WP-11d, ASVS 13.3.1): a path produced by
    # `messagefoundry protect-key`. When `encryption_key` is unset and this is set, the active key is
    # CryptUnprotectData'd from this file at open — so the plaintext key never sits in the service
    # environment. This is a *path*, not a secret, so it may live in the config file. Windows-only;
    # the env key takes precedence. Empty = use `encryption_key` (the cross-platform default).
    encryption_key_file: str | None = None
    # Bind each at-rest AES-256-GCM value to its (table, column, row) cell via GCM Associated Data
    # (ASVS 11.3.3, ADR 0019). **On by default** (ADR 0148 GIVEN 1: the default configuration runs the
    # hardened path, so it is exercised everywhere and not first in production): NEW writes use the
    # mfenc:v4 writer (v2 before ADR 0196) with cell-bound AAD (it sets the cipher's `write_v2`), so a
    # ciphertext cut-and-pasted
    # into another cell fails the auth tag (dead-lettered, not silently accepted). Legacy v1 rows still
    # decrypt (dual-read) and `messagefoundry rotate-key` upgrades them v1 to v4, so the flip is safe on an
    # existing store and reversible. No effect without an encryption key (the identity cipher has nothing
    # to bind). Setting it false selects the frozen mfenc:v1 writer (byte-identical at rest, CRYPTO-1) and
    # is a LOOSENING — `security_loosenings()` names it, so the opt-out is never silent.
    aad_bind: bool = True
    # Accept an UNMARKED value in a cipher-covered column of a KEYED store (BACKLOG #1169, ASVS 11.3.3).
    # **Off by default**: a keyed store writes only `mfenc:` ciphertext there, and the at-open sweep
    # seals legacy plaintext only on a (table, column) surface that is still unsealed: not yet
    # recorded in `keyed_surface` and holding no ciphertext (BACKLOG #3383). So a non-blank unmarked
    # value on a sealed surface is a stripped marker or a planted row -- the cipher
    # REFUSES it (`CipherError`, an `integrity_drift` alert with subject `store-cipher`) instead of
    # returning it as plaintext. A purged '' is never refused. Setting it true restores the old
    # behaviour: unmarked values read back as plaintext and the sweep seals every unmarked value. It is
    # a LOOSENING -- `security_loosenings()` names it. No effect without an encryption key. It also
    # restores the passthrough for a plaintext UPLOADED FILE, which a keyed store otherwise refuses
    # until `rotate-key` seals it, alerting under `upload-cipher` (owner ruling 2026-09-23).
    allow_unmarked_ciphertext: bool = False
    # KeyProvider seam (ADR 0019, ASVS 13.3.3): selects HOW the active/retired DEK bytes are *sourced* —
    # never how they are used (the cipher, keyring, and `mfenc:v1` format are unchanged). `auto` (the
    # default) is the env-then-DPAPI ladder, BYTE-IDENTICAL to the pre-seam behavior; `env`/`dpapi` pin a
    # single built-in source; `vault` is the one external envelope-decrypt provider (a lazy, optional
    # extra, store/keyprovider_vault.py). Any other name fails closed (vault BACKLOG #2595 slice D
    # removed the external names nobody built). Every external provider counts as a
    # configured key for the keyless at-rest gate, before it resolves (BACKLOG #1998). This
    # names a *provider*, not key material, so it is NOT a secret — it must never be added to
    # `_FILE_SECRET_KEYS`. Unknown/unresolvable values fail closed at `open_store` (store/keyprovider.py).
    # `host` reads the key custody host blob the engine mints with the store, and pins the store id
    # at every open (vault BACKLOG #3411, store/custody_host.py); it refuses any other key beside it.
    key_provider: str = "auto"
    # Store CIPHER provider (ADR 0138, ASVS 13.3.3): selects the at-rest cipher ITSELF — distinct from
    # `key_provider` above, which only *sources* DEK bytes for the in-process AES-GCM cipher. `aesgcm` (the
    # default) is that in-process cipher, BYTE-IDENTICAL to today. `vault_transit` performs the bulk
    # encrypt/decrypt INSIDE Vault/OpenBao Transit (store/crypto_transit.py), so the plaintext DEK never
    # enters engine heap — the ASVS 13.3.3 "isolated security module" control (13.3.1's L3 hardware clause
    # still wants the vault HSM-sealed). In `vault_transit` mode the local `encryption_key`/`key_provider`
    # are unused (Transit holds the key), at-rest values carry the `mfenc:v3:` marker, and the audit chain
    # is keyed by an ISOLATED-MODULE MAC — Transit's `generate_hmac`, computed inside the vault so no HMAC
    # key ever enters heap (ADR 0138). Threaded into ALL THREE store backends (ASVS 13.3.3): before that,
    # a vault_transit + Postgres/SQL Server store ran its chain fully UNKEYED, because
    # `TransitCipher.audit_mac_key()` returns None by design. Vault address/token/data-key name
    # come from MEFOR_STORE_VAULT_* env. Names a *provider*, NOT key material → not a secret, never in
    # `_FILE_SECRET_KEYS`. Unknown values fail closed at `open_store`.
    cipher_provider: str = "aesgcm"
    # Attest that revocation of the STORE Vault's server certificate is covered outside the engine
    # (vault BACKLOG #2983, owner ruling 2026-10-13). It covers both store hops to that Vault: the
    # `vault` key provider and the `vault_transit` cipher, which read one address
    # (MEFOR_STORE_VAULT_ADDR). The engine verifies that certificate and checks no CRL and no OCSP, so
    # an off-box Vault hop is REFUSED unless this is set. What the refusal keys on, and what the
    # attestation can and cannot do, is stated once, on
    # transports.strict_requests._refuse_an_unrevoked_vault_hop. Setting it adds no check on the
    # wire. The reason is MANDATORY; a flag without one, a blank one, or a reason without the flag
    # refuses at load. It is a LOOSENING: security_loosenings() names it, with the reason. Not a
    # secret.
    vault_revocation_attested: bool = False
    vault_revocation_attested_reason: str | None = None
    # Threads in the Transit BULK pool (BACKLOG #3929). Under `vault_transit`, a call that makes many
    # round trips in one go (an audit chain walk, a reference cache decode, SQL Server's state cache
    # load, an at-open seal batch) runs there, apart from the row seal pool the auth path's seal
    # checks use, so a walk cannot queue them. Read each time the Transit cipher is built; ignored
    # under `aesgcm`. The bounds are store/row_seal.py's TRANSIT_BULK_WORKERS_DEFAULT and _MAX, and
    # the default is a judgement, not a measurement. Not a secret.
    transit_bulk_workers: int = Field(default=2, ge=1, le=64)

    # --- Offline uploaded-logs (BACKLOG #125/#126, ADR 0134) ----------------
    # Directory holding operator-uploaded diagnostic message files (browsed offline, decoupled from any
    # live connection). UNSET (the default) DISABLES the uploaded-logs subsystem entirely — every
    # upload/list/browse/resend/delete route 503s — so no new PHI-at-rest surface exists unless an
    # operator explicitly opts in. When set, uploaded files are stored here AES-256-GCM-encrypted under
    # the store DEK when a key is configured (identity/plaintext-on-disk otherwise — the File-connector
    # spill-dir at-rest tier, see docs/PHI.md §2). A configured-but-absent dir is created best-effort on
    # first use (owner-only, like the store DB). This is a storage PATH, not a secret.
    uploads_dir: str | None = None
    # Hard cap (bytes) on a single uploaded file. Bounds the in-memory whole-file split at browse time and
    # the multipart upload buffer (ADR 0134). Default 25 MiB. The global 1 MiB HTTP-body cap is raised to
    # this value ONLY on the upload route.
    max_upload_bytes: int = Field(
        default=25 * 1024 * 1024,
        ge=1,
        le=512 * 1024 * 1024,
        description=(
            "Max size (bytes) of a single operator-uploaded diagnostic file (ADR 0134). Bounds the "
            "upload buffer and the offline whole-file split. Default 25 MiB."
        ),
    )
    # Per-uploader quotas + retention on the uploaded-logs surface (ASVS 5.2.4). These are DEFAULTS-ON
    # with a `ge=1` floor, so the control cannot ship disabled — the *subsystem* is opt-in via
    # `uploads_dir`, but once it is enabled a user cannot exhaust disk or hoard files unbounded, and stale
    # PHI-at-rest is age-pruned. Enforced in `UploadStore.save` (a would-be over-quota upload is refused
    # HTTP 409 before any write, audited `upload.reject_quota`) and by an age-based prune sweep (blob+meta
    # pairs older than `uploads_retention_days` are deleted, opportunistically at save time plus a periodic
    # task, each prune audited `upload.prune`). Quotas are enforced per-`uploads_dir`, NOT per-process:
    # the check reads the sidecars off disk with no cache, so engine shards sharing one dir see each
    # other's files and the budget does NOT multiply (measured 2026-08-10 — two UploadStores over one
    # dir, the second refused the same uploader at quota, against a live positive control). The
    # check-then-write race that used to survive across them — an overshoot of one file per engine
    # shard caught between its scan and its write — is closed by an atomic reservation on the unified
    # store every engine shard shares (ASVS 2.3.4, BACKLOG #1112); the surviving residuals are stated
    # once in `uploads.UploadQuotaError`. Engine shards given SEPARATE dirs get separate budgets,
    # by construction.
    max_upload_files_per_user: int = Field(
        default=100,
        ge=1,
        description=(
            "Max number of uploaded diagnostic files one uploader may retain at once (ASVS 5.2.4). A "
            "would-be 101st upload is refused HTTP 409. Default 100."
        ),
    )
    max_upload_total_bytes_per_user: int = Field(
        default=250 * 1024 * 1024,
        ge=1,
        description=(
            "Max aggregate bytes of uploaded diagnostic files one uploader may retain (ASVS 5.2.4). An "
            "upload that would push the uploader's total over this cap is refused HTTP 409. Default 250 "
            "MiB."
        ),
    )
    uploads_retention_days: int = Field(
        default=30,
        ge=1,
        description=(
            "Age (days) after which an uploaded diagnostic file (blob+meta pair) is pruned (ASVS 5.2.4). "
            "Swept opportunistically at save time and by a periodic task; every prune is audited. "
            "Default 30."
        ),
    )

    # --- Server-DB backends (backend = "sqlserver" | "postgres") ------------
    # These connection fields are shared by every server-database backend. SQL Server consumes them
    # via an ODBC DSN (store/sqlserver.py); Postgres maps them onto asyncpg connection params
    # (store/postgres.py). trust_server_certificate/encrypt drive the TLS posture identically.
    server: str | None = None
    # Default is SQL Server's port (1433); for the Postgres backend a left-at-default 1433 is treated
    # as "use Postgres's conventional 5432" by the model_validator below, so a Postgres deployment that
    # omits `port` still connects (set MEFOR_STORE_PORT explicitly to override either default).
    # A TCP port a database server can listen on (BACKLOG #5769).
    port: int = Field(default=1433, ge=1, le=65535)
    database: str | None = None
    auth: SqlAuth = SqlAuth.SQL
    username: str | None = None
    password: str | None = None  # secret — supply via MEFOR_STORE_PASSWORD, never the file
    # Delegated-identity precondition (#203, ASVS 13.2.1/13.3.2). Off by default. When true, `serve`
    # asserts the store authenticates via a MANAGED / DELEGATED identity (Windows Integrated or Entra),
    # NOT a static username+password: a production instance refuses to start and a non-production one
    # warns if the store uses a static credential. It makes the operator's least-privilege identity
    # posture a CHECKED precondition rather than a silent assumption. SQLite (a local file, no network
    # credential) is exempt; Postgres has no managed-identity auth mode, so it cannot satisfy it. Admin
    # device posture + AD/SMTP managed identity stay deployment-delegated (see docs/SECURITY.md).
    require_managed_identity: bool = False
    # Least-PRIVILEGE precondition on the store principal (#1008, ASVS 13.2.2) — the privilege sibling
    # of require_managed_identity above, which constrains the credential's KIND and never what it may
    # do (a `sysadmin` gMSA satisfies that one clean). The serve-time probe
    # (store/privilege.py) reads the principal's EFFECTIVE fixed-server-role / database-role membership
    # on SQL Server and its role attributes / grants on Postgres, and compares them against the grant
    # docs/DEPLOY-SERVER-DB.md §1.1/§1.2 prescribes.
    #
    # The probe always runs, logs, audits and feeds security_loosenings(). Since ADR 0199 (owner ruling
    # 2026-09-27) an OBSERVED over-grant REFUSES under [security].enforcement = enforce with this left
    # FALSE; the audited escape is [security].allow_over_granted_store_principal. An UNOBSERVABLE probe
    # only warns by default. Setting this TRUE is the stricter declaration: it also refuses on a probe
    # that could NOT RUN, because a declared refusal that passes an unobservable principal is exactly
    # the fail-open shape the operator turned it on to prevent, and it outranks the opt-out. The split
    # reads [security].enforcement, NOT the deployment tier, so enforcement='warn' downgrades every
    # refusal here to a warning. SQLite is exempt (a local file has no server principal to probe).
    require_least_privilege: bool = False
    # Who runs the schema DDL (#305, ASVS 13.2.2); see SchemaManagement. None resolves per backend in
    # resolved_schema_management(): EXTERNAL on SQL Server and Postgres, AUTO on SQLite. External is
    # the server-DB default because it is the only mode in which the runtime principal can run without
    # DDL rights; `auto` keeps the engine building and upgrading its own schema at open. Under
    # external, a fresh database or a build whose schema moved REFUSES to open until a DBA runs
    # `messagefoundry store provision-schema`. SQLite has no principal to split, so it is always auto
    # and an explicit `external` there is refused at load (see _schema_management_backend).
    schema_management: SchemaManagement | None = None
    encrypt: bool = True
    trust_server_certificate: bool = False
    # Optional certificate file to verify the DB server WITHOUT installing anything box-globally into the OS
    # trust store (the common hospital-estate posture is a PRIVATE / self-signed CA). Honored by BOTH
    # server-DB backends (#45), on the SECURE posture only (encrypt=true, trust_server_certificate=false),
    # and never applied on a weakened one; SQL Server refuses it at load beside one (BACKLOG #3714).
    # The two backends read it differently:
    #   * POSTGRES — asyncpg takes an SSLContext, so this loads ssl.create_default_context(cafile=...), a
    #     CA-bundle pin (chain + hostname still verified).
    #   * SQL SERVER — the ODBC Driver 18.1+ `ServerCertificate` keyword pins the server's OWN certificate
    #     by file (an exact-cert match, brace-quoted STORE-5-safe), so a CA file matches nothing. It goes
    #     out with `Encrypt=strict` (vault BACKLOG #2223). Why strict, the server version it needs, and the
    #     build and platform it was tested on: the `ssl_root_cert` row of docs/CONFIGURATION.md. Not a
    #     revocation control.
    # REJECTED for SQLite (no TLS at all). A path, not a secret — it may live in the config file /
    # connections.toml. Empty = use the system trust store (the secure default). Existence is checked at load
    # (a missing file fails loud here, not confusingly at connect).
    ssl_root_cert: str | None = None
    # BACKLOG #299: optional PEM file of CRLs checked against the DB SERVER's certificate.
    # The store hop builds its own context and resolves no trust anchor, so [tls].crl_file never reaches
    # it -- this is its own knob rather than a silent inheritance, the per-hop scoping error that item
    # warns about. POSTGRES ONLY, on a verifying posture: the engine builds the SSLContext asyncpg uses
    # on both verifying branches, the pinned CA (`ssl_root_cert`) and, since BACKLOG #300, the system
    # trust store, so a CRL loads on either. It used to require `ssl_root_cert`, because the default
    # path returned `True` and asyncpg built the context. SQL Server never sees this (it rides an ODBC
    # keyword string, not a context). Same fail-closed refusals as every other CRL: absent, unloadable
    # or past nextUpdate refuses at store open rather than at the first DB handshake.
    ssl_crl_file: str | None = None
    # SQL SERVER ONLY: emit the ODBC `MultiSubnetFailover=Yes` keyword so a client connecting to an
    # Always On Availability Group *listener* reaches the current PRIMARY promptly across subnets,
    # instead of serially waiting out each replica subnet's DNS/TCP timeout on failover. A no-op for
    # Postgres/SQLite (they never see the ODBC string). Default off — only multi-subnet AOAG needs it.
    multi_subnet_failover: bool = False
    # At least one connection; a pool of 0 could serve no borrow (BACKLOG #5769).
    pool_size: int = Field(default=40, ge=1)
    # Seconds (BACKLOG #5769). The login timeout is at least 1, as a connection's is
    # (check_db_connect_timeout): asyncpg reads 0 as a deadline already past, so every connect would
    # fail, and pyodbc reads it as the driver's default. The statement timeout keeps its
    # documented 0 = no limit (STORE-3) and refuses only a negative.
    connect_timeout: int = Field(default=15, ge=1)
    command_timeout: int = Field(default=30, ge=0)
    # Upper bound (seconds) on ONE pooled-connection borrow from the server-DB store pool, and on the
    # throwaway pool a DatabaseRef reference sync opens (BACKLOG #1052, ASVS 13.2.6). Server-DB only —
    # SQLite has no pool. `connect_timeout` bounds the LOGIN and `command_timeout` the STATEMENT;
    # neither bounds the WAIT for a free pooled connection, which was unbounded, so a pool-exhausted or
    # unresponsive database could block an acquiring task forever with the queue backing up behind it.
    # At the limit the borrow raises `StoreAcquireTimeout`, which every store caller already handles as
    # a transient stage failure (retry / dead-letter) — see docs/CONNECTIONS.md "Behaviour at the
    # store-pool acquire limit". 30 s matches the connector tier's per-connection `acquire_timeout` and
    # sits far above a healthy wait; watch p95/p99 in the pool_status acquire-wait histogram before
    # lowering it. Must be > 0: the point of the knob is that the wait is always bounded. The two
    # session writes that follow a committed auth change wait without it on Postgres (BACKLOG
    # #2283) and for a fixed multiple of it on SQL Server, longer but still bounded (BACKLOG #3023);
    # docs/CONNECTIONS.md has both, and says what else this knob does not reach.
    acquire_timeout: float = 30.0
    # Upper bound (seconds) on a server-DB store open's wait for the schema lock (BACKLOG #1726).
    # Must be > 0 and at most _SCHEMA_LOCK_TIMEOUT_MAX. Why it exists and what it does not bound:
    # docs/CONFIGURATION.md.
    schema_lock_timeout: float = 600.0
    # POSTGRES ONLY, refused on the other backends (see _db_schema_backend). 'db_schema' avoids
    # shadowing BaseModel.schema; env: MEFOR_STORE_DB_SCHEMA.
    db_schema: str | None = None
    application_name: str = "messagefoundry"
    # Inflight-row lease TTL (seconds) for the multi-node server-DB backends (Track B Step 2). When a
    # worker claims a row it stamps owner + a lease_expires_at = now + this, and a leader sweep reclaims
    # only rows whose lease has expired (so a crashed node's work is recovered without stealing a live
    # sibling's in-flight rows). A shared server-DB field — harmless to SQL Server / SQLite, which don't
    # lease and ignore it. The lease is wall-clock across nodes, so the no-theft guarantee assumes clocks
    # are NTP-synced to well within this TTL.
    #
    # THE ROW LEASE IS STAMPED ONCE AT CLAIM AND IS NEVER RENEWED — there is no renew timer anywhere in
    # the store (earlier text here and in the sweep's own docstrings claimed one; it did not exist).
    # So size this against the longest a single row can legitimately stay claimed, not against a renew
    # interval: it must comfortably exceed the connector's timeout_seconds + any pacing + batch-gather,
    # plus expected clock skew. Set it too low and the leader's own sweep re-pends rows it is still
    # processing — the sweep is owner-blind, so "a crashed node's rows" includes this node's own.

    lease_ttl_seconds: float = 60.0

    # --- Store connection-pool pre-warm (server-DB backends only; no-op on SQLite) ----------
    # On graph start/promotion the engine fires a best-effort BACKGROUND task that pre-opens pooled
    # connections so a connection burst (the post-promotion delivery workers in active-passive HA, or a
    # cold start) finds them warm instead of paying cold connects (TCP+TLS+login — the dogfood box
    # measured 340-958 ms ODBC acquires stretching failover recovery). UNLIKE group-commit this is
    # ON-by-default: it touches no message-handling/commit seam (it only pre-acquires then releases
    # connections, is bounded, self-releasing, never raises), so the reliability-core off-by-default rule
    # does not apply — but a connection-constrained/licensed site can set this false to opt out.
    warm_pool: bool = True
    # Upper bound (seconds) on the background warm-up; on expiry it logs and continues with a partially
    # warm pool. Default 15.0 = connect_timeout (a warm acquire IS a connect), comfortably below the
    # cluster's leader_fence_timeout_seconds (default 20.0) so a warm can't outlive the leadership term
    # that started it. A clustered server-DB node rejects an EXPLICIT value that violates that bound
    # (ServiceSettings._warm_pool_timeout_under_fence); the default never breaks a config.
    warm_pool_timeout: float = 15.0
    # How many connections to pre-open. None (default) = a safe fraction of the pool
    # (min(pool_size-1, pool_size//2)) so the warm never pins more than half the pool while the concurrent
    # startup work (on-promotion recovery, the coordinator heartbeat, the first delivery workers) keeps
    # slots; an explicit value is clamped to pool_size-1. A pool of 1 is never warmed. At the default
    # pool_size=40 this resolves to min(39, 20) = 20 pre-opened connections per server-DB engine at startup.
    warm_pool_target: int | None = None

    def managed_identity_precondition(self) -> str | None:
        """When ``require_managed_identity`` is set, the reason the store VIOLATES the delegated-
        identity precondition (#203, ASVS 13.2.1/13.3.2), or ``None`` when it is satisfied / the flag
        is off. SQLite (a local file) is exempt; SQL Server must use Integrated/Entra auth; Postgres
        has no managed-identity mode. The caller (``serve``) refuses on production, warns otherwise."""
        if not self.require_managed_identity:
            return None
        if self.backend is StoreBackend.SQLITE:
            return None  # a local file has no network credential to delegate
        if self.backend is StoreBackend.SQLSERVER:
            if self.auth in (SqlAuth.INTEGRATED, SqlAuth.ENTRA):
                return None
            return (
                "the SQL Server store uses a static SQL login ([store].auth='sql'); "
                "set [store].auth to 'integrated' (gMSA) or 'entra'"
            )
        return (
            "the Postgres store authenticates with a static username+password (no managed-identity "
            "mode); use a SQL Server store with [store].auth='integrated'/'entra', or clear "
            "[store].require_managed_identity"
        )

    @field_validator("path")
    @classmethod
    def _anchorable_store_path(cls, value: str, info: ValidationInfo) -> str:
        # BACKLOG #5926 (and #5927's remaining harm): [store].path is joined under the project root
        # (config/anchor.py) by serve and the offline store commands alike; store_path_refusal
        # says which values no anchor can place. Refused here, at load, for every command that
        # loads settings. serve anchors its --db before the load, so it applies the same test to
        # the flag after it. Server backends are not checked here. `backend` is
        # declared first, so it is in info.data once it validated.
        if info.data.get("backend", StoreBackend.SQLITE) != StoreBackend.SQLITE:
            return value
        refusal = store_path_refusal(value)
        if refusal is not None:
            raise ValueError(refusal)
        return value

    @field_validator("lease_ttl_seconds")
    @classmethod
    def _positive_lease_ttl(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("lease_ttl_seconds must be > 0")
        return value

    @field_validator("group_commit_window_ms")
    @classmethod
    def _nonneg_group_commit_window(cls, value: float) -> float:
        # 0 = disabled (the default); a negative window is meaningless and would otherwise enable an
        # always-flush committer with no coalescing benefit.
        if value < 0:
            raise ValueError("group_commit_window_ms must be >= 0 (0 disables group-commit)")
        return value

    @field_validator("group_commit_max_batch")
    @classmethod
    def _positive_group_commit_max_batch(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("group_commit_max_batch must be > 0")
        return value

    @field_validator("warm_pool_timeout")
    @classmethod
    def _positive_warm_pool_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("warm_pool_timeout must be > 0")
        return value

    @field_validator("acquire_timeout")
    @classmethod
    def _positive_acquire_timeout(cls, value: float) -> float:
        # No "0 disables" escape hatch, unlike command_timeout: an unbounded pool wait is the defect
        # this setting exists to remove, so there is deliberately no way to configure it back. A
        # NaN passes ``<= 0`` and an inf passes ``> 0``, and neither is a bound on the wait that
        # ``store.base.acquire_pooled`` hands to asyncio, so both are refused too (BACKLOG #5979).
        if not (value > 0 and math.isfinite(value)):
            raise ValueError("acquire_timeout must be > 0 (the pool wait is always bounded)")
        return value

    @field_validator("schema_lock_timeout")
    @classmethod
    def _positive_schema_lock_timeout(cls, value: float) -> float:
        # No "0 disables" value, as with acquire_timeout: on SQL Server an unbounded wait could hang
        # a store open, and a service stop behind it, forever (BACKLOG #1726). The ceiling is the
        # largest sp_getapplock @LockTimeout (a T-SQL int of ms), so both backends wait what is set.
        if not 0 < value <= _SCHEMA_LOCK_TIMEOUT_MAX:
            raise ValueError(
                "schema_lock_timeout must be > 0 and at most "
                f"{_SCHEMA_LOCK_TIMEOUT_MAX:.0f} s (the wait is always bounded)"
            )
        return value

    @field_validator("warm_pool_target")
    @classmethod
    def _positive_warm_pool_target(cls, value: int | None) -> int | None:
        if value is not None and value <= 0:
            raise ValueError("warm_pool_target must be > 0 (or unset for the pool-size default)")
        return value

    @field_validator("server", "database", "username", "application_name")
    @classmethod
    def _no_odbc_injection(cls, value: str | None) -> str | None:
        """Reject ODBC connection-string metacharacters in identity fields (STORE-5).

        These go into the DSN; a ``;``/``{``/``}``/``=`` or newline could smuggle extra keywords
        (e.g. downgrade TLS or redirect the server). Passwords legitimately contain these, so they
        are brace-escaped at build time instead (see ``sqlserver.connection_string``)."""
        if value is not None and any(ch in value for ch in ";{}=\r\n"):
            raise ValueError(
                "must not contain ';', '{', '}', '=', or newlines (ODBC injection risk)"
            )
        return value

    @model_validator(mode="after")
    def _require_server_db_fields(self) -> StoreSettings:
        """When a server-database backend (SQL Server or Postgres) is selected, its connection
        essentials must be present. Both backends share the ``server``/``database`` (+ ``username``
        for SQL auth) connection fields; Postgres additionally only supports SQL (username/password)
        auth in this phase — INTEGRATED/ENTRA are SQL-Server-only until a Postgres equivalent
        (Kerberos/IAM) is built."""
        if self.backend in (StoreBackend.SQLSERVER, StoreBackend.POSTGRES):
            label = self.backend.value
            if self.backend is StoreBackend.POSTGRES:
                if self.auth is not SqlAuth.SQL:
                    raise ValueError(
                        "postgres backend supports only auth='sql' (username + MEFOR_STORE_PASSWORD) "
                        f"in this phase, not auth={self.auth.value!r}"
                    )
                if self.port == 1433:
                    # Left at the SQL-Server default → fall back to Postgres's conventional port so a
                    # Postgres deployment that omits `port` doesn't silently dial 1433 and fail.
                    self.port = 5432
            missing = [name for name in ("server", "database") if getattr(self, name) is None]
            if self.auth is SqlAuth.SQL and self.username is None:
                missing.append("username")  # SQL login needs a user (+ MEFOR_STORE_PASSWORD)
            if missing:
                raise ValueError(f"{label} backend requires: " + ", ".join(missing))
            # BACKLOG #5512. No hop guard reads a SQL Server store's host, so one that names none
            # would reach the driver as `SERVER=,1433`. On Postgres only spaces are refused: the
            # `server` row of docs/CONFIGURATION.md says what an empty value means there.
            server = self.server or ""  # `missing` above already refused None
            if self.backend is StoreBackend.SQLSERVER:
                unnamed = names_no_host(server)
            else:
                unnamed = bool(server) and not server.strip()
            if unnamed:
                raise ValueError(f"[store].server names no host: name the {label} host")
        return self

    @field_validator("ssl_root_cert")
    @classmethod
    def _ssl_root_cert_exists(cls, value: str | None) -> str | None:
        """Fail loud at load if the pinned cert path is missing, rather than surfacing a confusing
        error only at connect (#45). Cheap to stat here. Empty/unset = no-op. The refusal does not
        quote the value: one that is not a file has not been shown to be a path (BACKLOG #5111)."""
        if value and not Path(value).is_file():
            # The value is not quoted: it has not been shown to be a path (BACKLOG #5111).
            raise ValueError(
                setting_must_be("[store].ssl_root_cert", "the path of an existing file")
            )
        return value

    @model_validator(mode="after")
    def _ssl_root_cert_backend(self) -> StoreSettings:
        """``ssl_root_cert`` pins the DB server certificate for verification (#45). Both server-DB
        backends honor it — Postgres as an asyncpg SSLContext CA-bundle, SQL Server via the ODBC Driver
        18.1+ ``ServerCertificate`` keyword under ``Encrypt=strict`` — but SQLite uses no TLS, so
        setting it there is a silent no-op: fail loud instead of leaving the operator thinking a
        private CA is pinned."""
        if self.ssl_root_cert and self.backend is StoreBackend.SQLITE:
            raise ValueError(
                "[store].ssl_root_cert requires a server-DB backend (postgres or sqlserver); "
                "SQLite uses no TLS, so pinning a certificate has no effect."
            )
        pin = self.sqlserver_pin_path()
        if self.ssl_root_cert and self.backend is StoreBackend.SQLSERVER and pin is None:
            # Vault BACKLOG #3714 item 9: the store sends the pin only on the verifying posture, so
            # beside a weakened one it would be dropped with nothing said. Refuse rather than ignore,
            # as _ssl_crl_file_reachable does for its own setting.
            raise ValueError(
                "[store].ssl_root_cert requires a verifying SQL Server hop (encrypt=true and "
                "trust_server_certificate=false); with verification off the store sends no pin, "
                "so the pinned certificate would NOT be checked."
            )
        if pin:
            # Vault BACKLOG #2223: on SQL Server the file is an exact-match pin, so a bundle or a CA
            # certificate would refuse every connect. Say so at load, naming the setting. The file
            # holds only a public certificate, and no part of it goes into the message.
            from messagefoundry.pki import read_pinned_server_certificate

            problem = read_pinned_server_certificate(pin)
            if isinstance(problem, str):
                raise ValueError(f"[store].ssl_root_cert {pin!r} {problem}")
        return self

    @field_validator("ssl_crl_file")
    @classmethod
    def _ssl_crl_file_exists(cls, value: str | None) -> str | None:
        """Fail loud at load if the CRL path is missing or blank (#299); why is on the helper."""
        return _refuse_a_missing_crl_file(value, "[store].ssl_crl_file")

    @model_validator(mode="after")
    def _ssl_crl_file_reachable(self) -> StoreSettings:
        """``ssl_crl_file`` only reaches a handshake on a VERIFYING POSTGRES hop, so refuse the
        configurations where it would be a silent no-op (#299).

        Refuse rather than ignore, exactly as ``_ssl_root_cert_backend`` does — and the stakes are
        higher here, because this is the setting that crosses the #201 revocation refusal. An
        operator who sets it and gets nothing believes revocation checking is on when it is not, and
        a security control that silently does nothing is worse than an absent one.

        * On SQL SERVER or SQLITE: neither ever sees an ``SSLContext`` — SQL Server pins via an ODBC
          keyword string and SQLite uses no TLS — so no CRL can be loaded on either.
        * With ``encrypt=false`` or ``trust_server_certificate=true``: the hop verifies no
          certificate, so a CRL means nothing there. ``_build_ssl`` refuses such a hop at open in
          any case (vault BACKLOG #3533 item 2); this names the CRL setting at load.

        Before BACKLOG #300 this also refused ``ssl_crl_file`` without ``ssl_root_cert``, because the
        default path returned ``True`` and asyncpg built the context. The engine builds that context
        now, so the CRL loads on the system-trust path too."""
        if not self.ssl_crl_file:
            return self
        if self.backend is not StoreBackend.POSTGRES:
            raise ValueError(
                "[store].ssl_crl_file requires the postgres backend; SQL Server pins its certificate "
                "through an ODBC keyword and SQLite uses no TLS, so neither can load a CRL."
            )
        if not self.encrypt or self.trust_server_certificate:
            raise ValueError(
                "[store].ssl_crl_file requires a verifying store hop (encrypt=true and "
                "trust_server_certificate=false); with verification off the hop checks no "
                "certificate, so revocation would NOT be checked."
            )
        return self

    @model_validator(mode="after")
    def _vault_revocation_attestation_pair(self) -> StoreSettings:
        """The flag and its reason travel together; why is on the helper (vault BACKLOG #2983)."""
        _check_vault_revocation_attestation(
            self.vault_revocation_attested, self.vault_revocation_attested_reason, section="store"
        )
        return self

    @model_validator(mode="after")
    def _db_schema_backend(self) -> StoreSettings:
        """``db_schema`` is honoured only by Postgres, which points the pool's ``search_path`` at it.

        The SQL Server store never reads it: it creates and queries every table unqualified, so the
        names resolve against the login's default schema. Two installs on one database would share
        the queue and the cluster election while believing they were isolated. The SQL Server
        coordinator used to namespace its lease key by this setting, which would have elected one
        leader per install over that one shared queue; its keys are now constant. SQLite has no
        schemas. Refuse rather than ignore, as ``_ssl_root_cert_backend`` does. An empty string stays
        accepted, because both Postgres readers treat it as unset."""
        if self.db_schema and self.backend is not StoreBackend.POSTGRES:
            raise ValueError(
                "[store].db_schema is honoured only by the postgres backend, not "
                f"{self.backend.value!r}, whose store never reads it. "
                "Give each install its own database."
            )
        return self

    @model_validator(mode="after")
    def _schema_management_backend(self) -> StoreSettings:
        """An explicit ``external`` on SQLite is refused rather than ignored. The file store has no
        server principal to split, so it always builds its own schema; accepting the setting would let
        an operator believe the runtime cannot run DDL when it can."""
        if (
            self.schema_management is SchemaManagement.EXTERNAL
            and self.backend is StoreBackend.SQLITE
        ):
            raise ValueError(
                "[store].schema_management = 'external' applies to the sqlserver and postgres "
                "backends only; the sqlite store always builds its own schema at open"
            )
        return self

    def resolved_schema_management(self) -> SchemaManagement:
        """The mode this store actually runs in (#305): the explicit setting on a server backend,
        else EXTERNAL there, and always AUTO on SQLite."""
        if self.backend is StoreBackend.SQLITE:
            return SchemaManagement.AUTO
        return self.schema_management or SchemaManagement.EXTERNAL

    def sqlserver_pin_path(self) -> str | None:
        """The ``ssl_root_cert`` file the SQL Server store sends as its ``ServerCertificate`` pin,
        or ``None`` (vault BACKLOG #2223). Only SQL Server sends one, and only on the verifying
        posture: ``encrypt`` on and ``trust_server_certificate`` off.

        The load check, the store and the trust-anchor preflight ask here, so those three cannot
        disagree on whether a pin is sent (BACKLOG #3714). The certificate-expiry monitor
        (``pipeline/cert_expiry.py``) still writes the same test out itself. Load refuses a pin beside a weakened
        posture, so on loaded settings the posture arm is a second guard for settings built
        without validation."""
        if self.backend is not StoreBackend.SQLSERVER:
            return None
        if not self.encrypt or self.trust_server_certificate:
            return None
        return self.ssl_root_cert or None


#: The hosts that count as a loopback bind for the OPERATOR API, i.e. not exposed off-box. Both IPv4 and
#: IPv6 loopback are listed so a dual-stack box never spuriously counts as exposed.
#:
#: Defined here rather than beside its ADR 0118 use because at least two security decisions in this
#: module key on it and must not disagree: :attr:`ApiSettings.is_loopback`, which used to inline the
#: same three hosts as a tuple, and ``_desugar_security``'s refusal of a non-loopback ``listen_address``
#: under ``local_access_only = true``. ``messagefoundry.api.tls`` also reads it as the names a
#: generated API certificate carries for a loopback bind (BACKLOG #5790), so a name added here is
#: added to that certificate too, must be one hostname verification can match, and makes every
#: existing generated pair for a loopback bind re-mint at its next start. Within this module it
#: is the one definition. Other packages carry same-named
#: frozensets for their own transports, with different contents (``::ffff:127.0.0.1`` in
#: ``pipeline.wiring_runner`` and ``transports.dicom``, ``[::1]`` in the harness poller); reconciling
#: those is a separate question, recorded in ADR 0154.
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: A users-row id as ``AuthService`` mints it (``uuid4().hex``). The cert map targets this, never a
#: username, because a rename can hand a username to another row (#2238).
_USER_ID = re.compile(r"[0-9a-f]{32}")


def request_host_is_browser_origin(
    *, loopback: bool, trusted_proxies: Sequence[str], tls_terminated_upstream: bool
) -> bool:
    """Whether config says the request ``Host`` is the origin the browser itself used: a loopback
    bind with no proxy declared or trusted. Only then may the web console fall back to that Host
    when no external origin is set, for the WebAuthn rp_id (ADR 0068 section 7) and for the /ui
    same-origin checks (BACKLOG #2217). Behind a proxy the forwarded Host is client-controllable.

    Both proxy fields are read. For a loaded ``ApiSettings`` the terminator term is redundant, because
    the validator makes a declared terminator imply ``trusted_proxies``. An app factory's caller is
    not validated, so there it keeps the answer closed (BACKLOG #2219). A proxy named nowhere in
    config cannot be detected here."""
    return loopback and not trusted_proxies and not tls_terminated_upstream


#: What uvicorn's ``_TrustedHosts`` builds from one ``forwarded_allow_ips`` entry: a network for an
#: entry holding "/", an address for any other.
_TrustedProxy = (
    ipaddress.IPv4Address | ipaddress.IPv6Address | ipaddress.IPv4Network | ipaddress.IPv6Network
)

_TRUST_ALL_PROXIES_REFUSAL = (
    "[api].trusted_proxies = '*' trusts the X-Forwarded-For header from EVERY peer, so "
    "any client can declare its own source address (poisoning the audit trail, the "
    "per-IP login limiter and the new-client-IP step-up signal). List the reverse "
    "proxy's exact address(es) instead."
)


_ZONED_HOST = (
    "an IPv6 entry with a zone. The engine reports every peer without its zone and uvicorn "
    "compares a host entry's zone, so uvicorn would parse this entry and match no socket peer, "
    "collapsing every client source IP to the proxy."
)
_ZONED_NETWORK = (
    "an IPv6 entry with a zone. uvicorn ignores a network's zone, so it would trust this prefix "
    "on every interface, not only on the one the zone names."
)
#: The gap the advice for a zoned host leaves open (BACKLOG #3764 item 1). The trusted_proxies row
#: of docs/CONFIGURATION.md is where its cost is stated. The zone is never echoed: ipaddress takes
#: almost any text after the '%', and the entry is already quoted escaped.
_ZONED_HOP_CAVEAT = (
    "A hop an inner proxy writes into X-Forwarded-For with a zone will not match '{host}', and "
    "becomes the client address; the trusted_proxies row of docs/CONFIGURATION.md says what "
    "that costs."
)


class TrustedProxyRefusal(ValueError):
    """What :func:`_parse_trusted_proxy` raises. ``reason`` names the refused form in words that
    never quote the entry, so a caller whose own refusal may not echo a configured value, such as
    the ``Http()`` factory, reads the parse's own decision rather than classify the entry again
    (BACKLOG #5525)."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


def _matching_form(parsed: _TrustedProxy) -> _TrustedProxy | None:
    """The form uvicorn would actually match peers with, for a ``parsed`` entry it would read
    other than as written. None when ``parsed`` matches as it stands (BACKLOG #3042).

    That form is an IPv6 entry with a zone: CPython reports a peer's host without its zone (the
    zone goes in ``scope_id``, since Python 3.7; the link-local test measures it), and an
    ``IPv6Address`` compares its zone, so the host ``fe80::1%eth0`` never equals the peer
    ``fe80::1``. A network matches by prefix and ignores its zone, so a zoned network trusts the
    prefix on every interface; it is refused too, so that no entry claims a narrowing it lacks.
    The check reads the integer, never the address object, whose comparisons include the zone.

    An IPv4-mapped entry is NOT such a form. uvicorn compares a mapped peer with a mapped entry
    only, and a dual-stack inner proxy may write a mapped hop into ``X-Forwarded-For``, so
    :func:`uvicorn_trusted_hosts` hands uvicorn both spellings of every IPv4 entry instead."""
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.scope_id is not None:
        return ipaddress.IPv6Address(int(parsed))
    if isinstance(parsed, ipaddress.IPv6Network) and parsed.network_address.scope_id is not None:
        return ipaddress.IPv6Network((int(parsed.network_address), parsed.prefixlen))
    return None


def _trusts_every_ipv4_host(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether ``network`` trusts every IPv4 host in some spelling: ``0.0.0.0/0``, or an IPv6 range
    holding the whole mapped block, such as ``::ffff:0:0/96``, ``::/80`` or ``::/0``, which trusts
    the mapped hop of every IPv4 host (BACKLOG #3042)."""
    if isinstance(network, ipaddress.IPv4Network):
        return network.prefixlen == 0
    return _IPV4_MAPPED.subnet_of(network)


def _span_wording(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    """How a refusal names a range it will not recommend: every host inside a trusted range may set
    its own source address, and a whole family is what the refused ``'*'`` trusts."""
    if network.prefixlen == 0 or _trusts_every_ipv4_host(network):
        family = "IPv6" if network.prefixlen == 0 and network.version == 6 else "IPv4"
        return (
            f"It spans '{network}', which would trust every {family} peer, as the refused '*' does."
        )
    return (
        f"It spans the network '{network}'. Trust that range only if every host in it is a "
        "proxy, since each one may set its own source address. With "
        "[security].allowed_client_networks set, the load refuses any range."
    )


def _as_matched(parsed: _TrustedProxy) -> _TrustedProxy:
    """``parsed`` in the form uvicorn would match a peer with."""
    matching = _matching_form(parsed)
    return parsed if matching is None else matching


def _parse_trusted_proxy(entry: str) -> _TrustedProxy:
    """Read one ``[api].trusted_proxies`` entry the way uvicorn's ``_TrustedHosts`` does (``uvicorn``
    is pinned exactly in ``pyproject.toml``), and refuse the forms known to load there and match
    other than as written. It is the one reader of the list: at least the load check, the
    allow-list pin check, the loosening check and :func:`uvicorn_trusted_hosts` call it, so they
    cannot disagree (BACKLOG #3042).

    uvicorn parses an entry holding "/" with a STRICT ``ip_network`` and any other with
    ``ip_address``. Whatever fails either becomes a literal that matches no peer, which would
    collapse every client source IP to the proxy and degrade the audit source IP, the per-IP login
    limiter and the new-client-IP step-up signal. ``'*'`` trusts every peer. Each raises
    :class:`TrustedProxyRefusal` with its own message, and so does a form :func:`_matching_form`
    names."""
    if entry == "*":
        raise TrustedProxyRefusal(_TRUST_ALL_PROXIES_REFUSAL, "is '*', which trusts every peer")
    parsed: _TrustedProxy
    try:
        parsed = ipaddress.ip_network(entry) if "/" in entry else ipaddress.ip_address(entry)
    except ValueError as exc:
        raise _trusted_proxy_refusal(entry, exc) from exc
    form = _matching_form(parsed)
    if form is not None:
        if isinstance(form, ipaddress.IPv6Network):
            why = _ZONED_NETWORK
            reason = "is an IPv6 network with a zone, whose prefix would be trusted on every link"
        else:
            why = _ZONED_HOST
            reason = "is an IPv6 address with a zone, which no peer address carries"
        if isinstance(form, ipaddress.IPv6Network) and form.num_addresses > 1:
            fix = _span_wording(form)  # a range is named, never recommended
        else:
            host = form.network_address if isinstance(form, ipaddress.IPv6Network) else form
            fix = f"List '{host}' instead. {_ZONED_HOP_CAVEAT.format(host=host)}"
        raise TrustedProxyRefusal(f"[api].trusted_proxies entry {entry!r} is {why} {fix}", reason)
    return parsed


def _trusted_proxy_refusal(entry: str, exc: ValueError) -> TrustedProxyRefusal:
    """The message for an ``[api].trusted_proxies`` entry that uvicorn's own parse refuses.

    A host-bits CIDR such as ``10.0.0.1/24`` gets its own message naming the single proxy address
    first, then the network it spans (BACKLOG #2488). Neither name is ever a form
    :func:`_parse_trusted_proxy` refuses: a zoned spelling is replaced by the one that matches, so
    ``fe80::1%eth0/64`` names ``fe80::1`` and ``fe80::/64`` (BACKLOG #3042). The network is named,
    never recommended, because every host inside a trusted range may set its own source address."""
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return TrustedProxyRefusal(
            f"[api].trusted_proxies entry {entry!r} is not a valid IP address or CIDR network: "
            f"{exc} (uvicorn would silently treat it as a literal that never matches, "
            "collapsing every client source IP to the proxy)",
            "is not a valid IP address or CIDR network",
        )
    written = ipaddress.ip_address(entry.partition("/")[0])
    host = _as_matched(written)
    spanned = ipaddress.ip_network(_as_matched(network))  # a network's matching form is a network
    # A zoned entry gets the zoned-hop caveat here too: the advice is the same zoneless host.
    caveat = f" {_ZONED_HOP_CAVEAT.format(host=host)}" if host != written else ""
    return TrustedProxyRefusal(
        f"[api].trusted_proxies entry {entry!r} has host bits set. uvicorn parses a CIDR strictly, "
        "so it would treat this entry as a literal that never matches, collapsing every client "
        f"source IP to the proxy. List the proxy's own address '{host}'.{caveat} "
        f"{_span_wording(spanned)}",
        "has host bits set; list the proxy's own address, or the range's network address",
    )


def _other_spelling(parsed: _TrustedProxy) -> _TrustedProxy | None:
    """``parsed`` in its other IPv4 spelling: the mapped twin of an IPv4 entry, the plain twin of a
    mapped one. None for any other entry."""
    if isinstance(parsed, ipaddress.IPv4Address):
        return ipaddress.IPv6Address(_IPV4_MAPPED_BASE | int(parsed))
    if isinstance(parsed, ipaddress.IPv4Network):
        start = _IPV4_MAPPED_BASE | int(parsed.network_address)
        return ipaddress.IPv6Network((start, _IPV4_MAPPED.prefixlen + parsed.prefixlen))
    if isinstance(parsed, ipaddress.IPv6Address):
        return parsed.ipv4_mapped
    meaning = _ipv4_meaning(parsed)
    return meaning if isinstance(meaning, ipaddress.IPv4Network) else None


def uvicorn_trusted_hosts(entries: Sequence[str]) -> list[str]:
    """The ``forwarded_allow_ips`` that ``serve`` hands uvicorn for ``[api].trusted_proxies``
    ``entries``: each entry as written, then the other IPv4 spelling of each IPv4 or mapped entry
    that the list does not already hold (BACKLOG #3042).

    uvicorn's ``_TrustedHosts`` compares an ``ip_address`` with each entry and never normalises a
    mapped one, so ``::ffff:10.0.0.1`` misses the entry ``10.0.0.1`` and the reverse. That check
    runs on the socket peer and on every ``X-Forwarded-For`` hop, and a dual-stack inner proxy
    writes its hop mapped. Both spellings name the same hosts, so the second trusts no host the
    first did not name; it does trust that host in its other spelling, so a mapped entry's plain
    twin also trusts it as a plain IPv4 socket peer, and ``::ffff:0:0/96`` gains ``0.0.0.0/0``.
    Every entry must already have loaded: one :func:`_parse_trusted_proxy` refuses raises
    ``ValueError``."""
    parsed = [_parse_trusted_proxy(entry) for entry in entries]
    seen = set(parsed)
    out = list(entries)
    for item in parsed:
        twin = _other_spelling(item)
        if twin is not None and twin not in seen:
            seen.add(twin)
            out.append(str(twin))
    return out


def _split_address_list(v: object) -> object:
    """Split the env form of a list (addresses, origins, or the ``pass_environment`` variable names)
    on COMMAS, never ``os.pathsep``.
    ``os.pathsep`` is ':' on POSIX, which also separates IPv6 groups and an origin's port, so it
    would shred both on the Linux leg (BACKLOG #3042). A list from the file passes through."""
    if isinstance(v, str):
        return [item.strip() for item in v.split(",") if item.strip()]
    return v


_WS_ORIGIN_FORM = (
    "list each origin exactly as a browser sends it in Origin, scheme://host[:port] with no "
    "path, query, fragment or wildcard, as separate TOML list items "
    '(ws_allowed_origins = ["https://a.example", "https://b.example"]) or, in '
    "MEFOR_API_WS_ALLOWED_ORIGINS, comma-separated; docs/CONFIGURATION.md has the rules "
    "(BACKLOG #3764)"
)
# A registered name as a browser serializes it into Origin: ASCII, lower case, and no character the
# WHATWG host parser forbids, decodes or rewrites (at least '%', '\', '<', '>', '^', '|').
_WS_ORIGIN_HOST = re.compile(r"[a-z0-9._-]+")
_WS_ORIGIN_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")


def _whatwg_ipv6(address: ipaddress.IPv6Address) -> str:
    """Serialize an IPv6 address as a browser writes it into ``Origin`` (the WHATWG URL standard).
    ``IPv6Address.compressed`` already does, except on an IPv4-mapped address, which it writes
    dotted where the standard writes two hex pieces."""
    mapped = address.ipv4_mapped
    if mapped is None:
        return address.compressed
    n = int(mapped)
    return f"::ffff:{n >> 16:x}:{n & 0xFFFF:x}"


def _split_origin(entry: str) -> tuple[SplitResult, int | None] | None:
    """``urlsplit`` and ``.port``, or ``None`` where either refuses (a bad bracketed host, an
    NFKC-unsafe netloc, a bad or out-of-range port). The caller raises once this has returned, so
    the parser's error, which quotes the entry, is never on its refusal's chain."""
    try:
        parts = urlsplit(entry)
        return parts, parts.port
    except ValueError:
        return None


def _ipv6_or_none(host: str) -> ipaddress.IPv6Address | None:
    """The IPv6 address ``host`` spells, or ``None``; returned rather than raised, as above."""
    try:
        return ipaddress.IPv6Address(host)
    except ValueError:
        return None


def _check_ws_allowed_origin(entry: str, position: int) -> None:
    """Raise ``ValueError`` unless one ``[api].ws_allowed_origins`` entry, the ``position``-th
    (from 1), is an origin spelled as an ``Origin`` header carries it.

    The handshake check is an exact string match against the ``Origin`` header, and a browser
    always sends its own serialization, so an entry in another form loads and matches nothing: a
    ``;``-joined list loads as one origin, and so does any text at all. An entry must therefore be
    that serialization already. One that names a real origin in another spelling (case, a trailing
    ``/``, a default port, an IPv6 literal's spelling) is refused with the spelling to list, rather
    than rewritten, so what the file says is what matches. What is refused is listed in
    docs/CONFIGURATION.md. A refusal names the entry by position and never quotes it whole: a
    pasted URL can carry a credential in its userinfo, query or path, and the message reaches the
    log. Only the other-spelling refusal quotes anything, the scheme, host and port to list. For
    the same reason no refusal is raised inside a handler: the caught parser error quotes the
    entry, and ``from exc`` or ``from None`` would keep it on the chain (BACKLOG #1796)."""
    field = f"[api].ws_allowed_origins entry {position} (the env form skips empty fields)"
    if "@" in entry:
        raise ValueError(f"{field} has an '@'; userinfo is refused: {_WS_ORIGIN_FORM}")
    if any(ch in ";," or ch.isspace() or not ch.isprintable() for ch in entry):
        raise ValueError(
            f"{field} holds a ';', a ',', whitespace or a control character: {_WS_ORIGIN_FORM}"
        )
    # Before the split: a fullwidth ':' or '@' fails urlsplit's NFKC check, and would otherwise
    # read as a bad host or port.
    if not entry.isascii():
        raise ValueError(
            f"{field} has a non-ASCII character; a non-ASCII host takes its xn-- form: "
            f"{_WS_ORIGIN_FORM}"
        )
    split = _split_origin(entry)
    if split is None:
        raise ValueError(f"{field} has a bad host or port: {_WS_ORIGIN_FORM}")
    parts, port = split
    scheme = parts.scheme  # urlsplit lowercases the scheme, and .hostname the host
    host = parts.hostname
    if (
        scheme not in HTTP_DEFAULT_PORTS
        or not host
        or parts.path not in ("", "/")
        # urlsplit drops an empty "?" or "#", so read the raw text for them.
        or "?" in entry
        or "#" in entry
    ):
        raise ValueError(f"{field} is not a bare origin: {_WS_ORIGIN_FORM}")
    if port == 0:
        raise ValueError(f"{field} has port 0, which a browser blocks: {_WS_ORIGIN_FORM}")
    if parts.netloc.startswith("["):
        literal = _ipv6_or_none(host)
        if literal is None:  # urlsplit passes an IPvFuture literal such as [v1.x]
            raise ValueError(f"{field} has a bad IPv6 literal: {_WS_ORIGIN_FORM}")
        if literal.scope_id is not None:
            raise ValueError(f"{field} has an IPv6 zone, which no browser sends: {_WS_ORIGIN_FORM}")
        host = f"[{_whatwg_ipv6(literal)}]"
    elif not _WS_ORIGIN_HOST.fullmatch(host):
        raise ValueError(
            f"{field} has a host character no browser Origin carries: {_WS_ORIGIN_FORM}"
        )
    else:
        # A browser reads a host whose last label is numeric as IPv4 and rewrites it to four
        # decimal parts (127.1, 0x7f.0.0.1, 010.0.0.1 and 127.0.0.1. all become another string).
        labels = host.split(".")
        last = labels[-2] if len(labels) > 1 and not labels[-1] else labels[-1]
        if _WS_ORIGIN_NUMERIC_LABEL.fullmatch(last) and not is_canonical_ipv4(host):
            raise ValueError(
                f"{field} is not an IPv4 address a browser sends as written; write it as four "
                f"decimal parts from 0 to 255 with no leading zeros: {_WS_ORIGIN_FORM}"
            )
    suffix = "" if port is None or port == HTTP_DEFAULT_PORTS[scheme] else f":{port}"
    canonical = f"{scheme}://{host}{suffix}"
    if canonical != entry:
        # Quoting the canonical form is safe: it is built from the scheme, host and port alone.
        raise ValueError(
            f"{field} is not spelled as a browser sends it in Origin; list {canonical!r}: "
            f"{_WS_ORIGIN_FORM}"
        )


class ApiSettings(_Section):
    host: str = "127.0.0.1"  # Phase 1 = localhost only
    # 0 to 65535 (BACKLOG #5769): 0 asks the OS for a free port, and supervise counts each engine
    # shard's port up from this one.
    port: int = Field(default=8765, ge=0, le=65535)
    # Serve the API documentation routes, at least /docs, /redoc and /openapi.json, with no sign-in.
    # Off by default; on, it widens the surface and security_loosenings() names it (#2385).
    expose_docs: bool = False
    # Serve the same-origin browser ops console under /ui (ADR 0065, BACKLOG #75). On by default (ADR
    # 0143 — the console is the operator UI, effectively core); disable with [security].serve_web_console=
    # false (a surface-reducing opt-out). When on, the engine mounts /ui + /ui/static and accepts an
    # HttpOnly session cookie CONFINED to /ui (the JSON API stays Authorization-header-only). Off a
    # loopback host it requires tls_cert_file (see serve gate) — the UI is a stricter surface.
    serve_ui: bool = True
    # The browser-facing external origin of the /ui dashboard when it is reached OFF-loopback through a
    # reverse proxy that does NOT preserve the Host header (ADR 0065). The same-origin CSRF + CSWSH checks
    # normally compare the browser's Origin to the request Host; behind such a proxy the Host is the
    # internal one, so set this to the exact public origin (e.g. "https://ops.example.com") and the checks
    # validate against it instead. Empty (default) = loopback / Host-preserving-proxy behavior, unchanged.
    public_origin: str | None = None
    # Extra directories /config/reload may load from, besides the startup --config dir. The loader
    # EXECUTES Python from these, so list only admin-owned, trusted roots (e.g. an IDE staging dir).
    config_reload_roots: list[str] = []

    # Browser Origins allowed on the native (Authorization-header) path of the /ws/stats WebSocket
    # (ASVS 4.4.2). The shipped client is the browser web console. When the console is mounted, its
    # same-origin handshake is tried first with the session cookie through the console's own hook,
    # which checks the Origin itself and does not read this list; a handshake that hook declines
    # comes to the header path. A native client sends NO Origin header, so the secure default
    # is empty: a request on the header path that carries an Origin (i.e. a browser) is rejected
    # unless its Origin is listed here.
    ws_allowed_origins: list[str] = []

    # --- In-process API/WebSocket TLS (WP-13a, ADR 0002) --------------------
    # When tls_cert_file is set the engine terminates TLS in uvicorn, so the API serves https/wss and
    # HSTS (already emitted on https) engages — the first-class way to bind off-loopback safely. PEM
    # paths (not secrets); the key may be in the cert PEM (tls_key_file optional).
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    # Passphrase for an encrypted private key. Secret — supply via MEFOR_API_TLS_KEY_PASSWORD, never
    # the file.
    tls_key_password: str | None = None
    # Minimum negotiated TLS version floor: "1.3" (the default) or "1.2". BACKLOG #8725: at least
    # the apiclient, tray, harness and VS Code extension reach the API through OpenSSL or Node,
    # each of which speaks 1.3; a client on the Windows TLS stack may not, Internet Explorer 11
    # included. "1.2" stays for a client that cannot, or a site bound to NIST SP
    # 800-52r2, which asks a server to support 1.2. One such client is a re-encrypting proxy on the
    # Windows TLS stack (SChannel) of Windows Server 2019 or Windows 10. security_loosenings() names
    # "1.2". The floor governs only the hop this listener terminates.
    tls_min_version: str = "1.3"
    # Optional OpenSSL cipher string (default = the approved AEAD suites, BACKLOG #300).
    tls_ciphers: str | None = None
    # Optional CA bundle to verify CLIENT certs (in-process mTLS; opt-in, requires tls_cert_file).
    # Set, the API requires every client to present a certificate this CA verifies. It is a trust
    # anchor. api/tls.py checks it when it builds the listener at start and loads the bytes that
    # check read. auth/trust_anchors.py re-checks the file, audited, at start and at every real (not
    # dry-run) reload, but the listener keeps the CA it loaded at start.
    tls_client_ca_file: str | None = None
    #: Opt-in CRL for the mTLS client certificates `tls_client_ca_file` verifies (BACKLOG #1005).
    #: A PEM file holding the client CA's CRL. Put the CA itself in `tls_client_ca_file`, where the
    #: #285 pin covers it: a certificate in this file the store lacks refuses start (BACKLOG #1890).
    #: Absent, client certificates are verified for chain and RFC 5280 conformance but NOT for
    #: revocation -- measured, a revoked-but-chain-valid client is ACCEPTED. Set it and a revoked
    #: partner certificate is refused at the handshake.
    #:
    #: **An expired CRL refuses EVERY client, not only revoked ones**, so this is read at startup
    #: and refused loudly there rather than at the first partner handshake. See
    #: :func:`~messagefoundry.config.tls_policy.harden_crl_check`.
    tls_client_crl_file: str | None = None
    # WP #285 (ASVS 6.7.1): optional SHA-256 pin over the mTLS client-CA trust anchor above. Set to the
    # lowercase-hex SHA-256 of the PEM file's bytes; the loaded anchor's fingerprint is checked against
    # it at construction AND at reload and a mismatch REFUSES to start — always, independent of
    # [security].enforcement (a substituted client-CA would admit a forged peer cert). Block-scoped
    # (direct-read by api/tls.py + the trust-anchor preflight, NOT desugared through [security]). None
    # (default) = no pin, dormant.
    tls_client_ca_pin: str | None = None
    # mTLS client-cert → MessageFoundry principal map (#200, ADR 0002, ADR 0083). Meaningful only with
    # in-process mTLS (tls_client_ca_file set, so the server verifies the client). A VERIFIED peer cert is
    # resolved through this ALLOW-LIST to an existing account, whose RBAC authorizes the request (a
    # service-to-service identity that carries no bearer token).
    #
    # NESTED BY ISSUER (BACKLOG #2237): the outer key is the RFC 4514 subject DN of the LOADED client CA
    # that directly issued the leaf, found by signature (pki.IssuerIndex, read by the
    # api/tls_client_cert shim), never from the leaf's own issuer field alone. The inner keys are the
    # QUALIFIED cert names "CN:<commonName>" or "SAN:<type>:<value>". A subject maps only under the CA
    # named for it, so a second CA in tls_client_ca_file issuing the same subject reaches nothing. In
    # TOML:
    #     [api.tls_client_cert_identities.'CN=Acme Service CA,O=Acme,C=US']
    #     "CN:svc.internal" = "<the account's 32-hex id>"
    # VALUES ARE ACCOUNT IDS (BACKLOG #2238): the users-row id (the "id" field of GET /users), never a
    # username. A rename can hand a username to another row; the id never moves.
    # The loader refuses a flat (issuer-less) entry, an empty or non-canonical issuer, an issuer with no
    # names, a name no certificate can carry, and a value that is not a 32-hex account id.
    #
    # DENY-BY-DEFAULT: an unmapped verified cert, a spoofed CN, a listed subject from an unlisted,
    # unloaded or ambiguous CA, or an unknown or disabled account resolves to no identity and is
    # denied. Structured map → TOML-only (no env-string form). An empty map (default) disables
    # cert-identity.
    tls_client_cert_identities: dict[str, dict[str, str]] = {}
    # ASVS 6.4.5: PEM paths of INBOUND service callers' client certs the operator holds a copy of. The
    # [cert_monitor] scan folds these in, so a caller's cert expiry is caught even when that caller stops
    # connecting (the handshake-time check can only see a cert while it is still being presented). These
    # are certs the engine VERIFIES, not ones it presents, so they are invisible to the served-cert
    # enumeration. Public certificates only — never a key (nothing here is a secret; they are paths).
    # Empty (default) = file-based client-cert monitoring off, byte-identical to before.
    tls_client_cert_files: list[str] = []

    # --- Reverse-proxy / upstream TLS termination (WP-15, ADR 0002) --------
    # Proxy IPs whose X-Forwarded-For/-Proto headers are trusted (uvicorn forwarded_allow_ips). Empty =
    # trust nothing (the audit/rate-limit source IP is then the direct TCP peer). Set this ONLY to the
    # reverse proxy's address(es), or XFF spoofing returns.
    trusted_proxies: list[str] = []
    # Declare that a reverse proxy / load balancer terminates TLS in front of the engine. Requires
    # trusted_proxies (so the engine knows a terminator is really in front). Without tls_cert_file the
    # proxy-to-engine hop is plaintext, and serve accepts that on a loopback bind only (BACKLOG #4636),
    # so a non-loopback bind behind a terminator also needs tls_cert_file. That bind is in-process
    # TLS, so the ADR 0078 revocation gate applies to it: the terminator does not exempt it, and it
    # needs MEFOR_TLS_REVOCATION_ATTESTED.
    tls_terminated_upstream: bool = False
    # The operator's acknowledgement that, with tls_terminated_upstream and no tls_cert_file, the
    # proxy-to-engine hop is PLAINTEXT by design (ADR 0172 decision 3): the engine mints no
    # certificate there, so encrypting or isolating that hop is the DEPLOYING SITE's job. `serve`
    # refuses to start that topology without it, in every mode -- enforcing or warn -- because only
    # the operator can take on a hop the engine does not protect. It covers a loopback bind only:
    # off loopback serve refuses the plaintext hop even with it (BACKLOG #4636). With an
    # operator tls_cert_file the engine serves that hop over TLS, so it is not required there (and
    # harmless if set). It records who took the hop on; it secures nothing. Meaningful only with
    # tls_terminated_upstream, so setting it without that is refused at load (a stray
    # acknowledgement would read as a decision about a hop that does not exist). Default False.
    plaintext_upstream_hop_acknowledged: bool = False

    # --- Posture-B (upstream TLS termination) attestations (#200, ADR 0002) --------
    # In Posture-B the proxy terminates browser TLS. Off loopback the proxy→engine hop then runs over
    # the engine's own TLS (BACKLOG #4636 refuses a plaintext one there, and the revocation gate then
    # applies to that bind), but the engine still cannot tell its peer is the proxy. The ENGINE
    # cannot observe the proxy's negotiated TLS/KEX or authenticate the internal hop for itself, so
    # an off-loopback Posture-B bind under enforce must not start on trust alone. These are operator
    # ATTESTATIONS made FAIL-CLOSED (mirroring MEFOR_TLS_REVOCATION_ATTESTED): the serve gate
    # REFUSES an off-loopback Posture-B bind under [security].enforcement=enforce unless both are
    # affirmatively declared, and WARNS on a loopback bind or under enforcement = warn. No instance
    # stays quiet: every instance carries patient data since BACKLOG #1279 (ADR 0186), so the gate
    # reads no synthetic condition. They are NOT runtime enforcement (see the honest docs).
    #
    # proxy_intra_service_auth — HOW the proxy→engine hop is authenticated so a rogue peer on the internal
    #   segment cannot impersonate the proxy. "none" (default) is undeclared, so an off-loopback bind
    #   refuses under enforce. Declare "mtls" (the proxy presents a client cert), "network" (an
    #   isolated proxy↔engine segment / host firewall allow-list), or "shared_secret" (a pre-shared
    #   header the proxy injects). Attestation only.
    proxy_intra_service_auth: Literal["none", "mtls", "network", "shared_secret"] = "none"
    # proxy_tls_min_version — the operator-DECLARED TLS version floor the reverse proxy negotiates with
    # browsers ("1.2"/"1.3"). None (default) is undeclared, so an off-loopback Posture-B bind refuses
    # under enforce. The engine terminates no browser TLS here, so it cannot inspect the proxy's version (11.6.2) — this
    # is the attested floor, validated only for coherence at load.
    proxy_tls_min_version: str | None = None
    # proxy_tls_ciphers — an OPTIONAL declared OpenSSL cipher list for that proxy floor. When set it must
    # resolve to forward-secret (EC)DHE suites (ASVS 11.6.2), reusing the in-process cipher validator, so
    # a declared floor can't itself name a non-forward-secret key exchange. None = no cipher declaration.
    proxy_tls_ciphers: str | None = None

    @property
    def tls_enabled(self) -> bool:
        """Whether in-process API TLS is configured (a server cert is present)."""
        return bool(self.tls_cert_file)

    @property
    def exposure_protected(self) -> bool:
        """Whether an operator certificate (``tls_cert_file``, WP-13a) OR a declared upstream TLS
        terminator behind trusted proxies (WP-15) is configured. It reads no bind host, and the
        minted placeholder does not count. True here does not mean ``serve`` starts: off loopback
        it refuses a terminator with no certificate before any serve-time gate reads this
        (BACKLOG #4636; docs/SECURITY.md, Plaintext proxy hop)."""
        return self.tls_enabled or (self.tls_terminated_upstream and bool(self.trusted_proxies))

    @property
    def is_loopback(self) -> bool:
        """Whether the API binds a loopback host, so the exposed-bind TLS gate (``serve``) does not
        apply. It is not the whole exposure test: ``serve``'s MFA-at-exposure, dual-control and ADR 0152
        arms read :attr:`host_is_browser_origin`, which also counts a declared or trusted proxy in front
        of a loopback bind (vault BACKLOG #2251). The host set is
        :data:`_LOOPBACK_HOSTS`, shared with the ``[security]`` desugar so one definition serves every
        off-box decision."""
        return self.host in _LOOPBACK_HOSTS

    @property
    def host_is_browser_origin(self) -> bool:
        """:func:`request_host_is_browser_origin` for this config. False means the browser reaches the
        engine off-box or through a proxy. ``serve`` reads it for the console exposure checks
        (BACKLOG #2218) and as ``instance_exposed``, the single exposure test at least three of its
        arms read: MFA-at-exposure, dual-control and the ADR 0152 declaration (vault BACKLOG #2251).
        They do not all refuse, and each arm in ``serve`` says what it does. A change to
        :func:`request_host_is_browser_origin` therefore moves those refusals and warnings too."""
        return request_host_is_browser_origin(
            loopback=self.is_loopback,
            trusted_proxies=self.trusted_proxies,
            tls_terminated_upstream=self.tls_terminated_upstream,
        )

    @property
    def webauthn_rp_from_request(self) -> bool:
        """Whether a WebAuthn ceremony may take its rp_id from the request URL when no external origin
        is set (ADR 0068 section 7). The app factories derive the same answer from the same rule
        (BACKLOG #2219)."""
        return self.host_is_browser_origin

    @property
    def proxy_intra_service_declared(self) -> bool:
        """Whether the Posture-B proxy→engine intra-service-auth posture is affirmatively declared
        (#200). ``"none"`` (the default) is undeclared, so an off-loopback Posture-B bind refuses
        under ``[security].enforcement = enforce``, whatever the tier."""
        return self.proxy_intra_service_auth != "none"

    @property
    def proxy_tls_floor_declared(self) -> bool:
        """Whether the Posture-B proxy TLS/KEX floor is declared (#200): a ``proxy_tls_min_version`` is
        set. When undeclared, an off-loopback Posture-B bind refuses under
        ``[security].enforcement = enforce`` (the engine cannot observe the proxy's TLS)."""
        return self.proxy_tls_min_version is not None

    @property
    def browser_tls_ends_at_proxy(self) -> bool:
        """Whether the browser's TLS ends at a reverse proxy in front of the engine, so the engine
        cannot see the floor that proxy negotiates (vault BACKLOG #3538). Two shapes count: a
        declared terminator, and a proxy named in ``trusted_proxies`` that re-encrypts to an
        operator ``tls_cert_file``. The validator makes a terminator imply ``trusted_proxies``, so
        this reads that list alone. It assumes browsers come through a listed proxy, as the
        exposure rules already do (vault BACKLOG #2251). Where browsers reach the engine directly
        and the proxy fronts other clients only, the probe dials the engine before it listens and
        the start refuses. ``serve`` reads this for the ASVS 12.1.1 probe and the
        ``proxy_tls_min_version`` attestation."""
        return bool(self.trusted_proxies)

    @property
    def serves_plaintext_upstream_hop(self) -> bool:
        """Whether the engine serves the proxy-to-engine hop in PLAINTEXT (BACKLOG #1179): a declared
        upstream terminator and no operator certificate, in :func:`api_tls_source`'s order. The one
        definition the serve refusal, its AUDIT line, the ``upstream-hop-ack`` check leg and
        ``security_loosenings()`` share, so none of them can decide the question differently."""
        return (
            api_tls_source(
                cert_file=self.tls_cert_file, tls_terminated_upstream=self.tls_terminated_upstream
            )
            == "upstream"
        )

    @field_validator("public_origin", mode="after")
    @classmethod
    def _normalize_public_origin(cls, v: str | None) -> str | None:
        """Require a bare origin (``scheme://host[:port]``, no path/query/fragment) and normalize it, so
        the same-origin comparison is an exact match against the browser's ``Origin`` header."""
        if not v:
            return None
        # urlsplit's own message can quote the netloc, userinfo included (BACKLOG #5109), so the
        # refusal is raised after the handler ends: `from None` would still leave that error on
        # __context__ (#1796), as _split_origin and urlscreen._split_or_refuse also note. Split
        # uncached, so a value that may hold a password is not a key in urllib's cache (#5287).
        parts: SplitResult | None
        try:
            parts = UNCACHED_URLSPLIT(v)
        except ValueError:
            parts = None
        if parts is None:
            raise ValueError(
                "[security].web_console_public_address is not a URL that parses; it must be a "
                "bare origin like 'https://ops.example.com'. A password written into it, an "
                "unbalanced '[' or a full-width character can cause this"
            )
        if (
            parts.scheme not in ("http", "https")
            or not parts.netloc
            or parts.path.rstrip("/")
            or parts.query
            or parts.fragment
        ):
            raise ValueError(
                "[security].web_console_public_address must be a bare origin like "
                "'https://ops.example.com' (scheme + host, no path/query/fragment)"
            )
        # Lowercase scheme + host (case-insensitive per RFC 3986 §3.2.2) so the same-origin comparison
        # is reliable regardless of how the admin cased it or how the browser sends the Origin.
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}"

    @field_validator("config_reload_roots", "tls_client_cert_files", mode="before")
    @classmethod
    def _split_roots(cls, v: object) -> object:
        # The env layer delivers path-list settings (MEFOR_API_CONFIG_RELOAD_ROOTS,
        # MEFOR_API_TLS_CLIENT_CERT_FILES) as one string; split it on the
        # platform path separator so these list-typed settings can be set via env (review low-12).
        if isinstance(v, str):
            return [p for p in v.split(os.pathsep) if p]
        return v

    @field_validator("ws_allowed_origins", "trusted_proxies", mode="before")
    @classmethod
    def _split_comma_list(cls, v: object) -> object:
        return _split_address_list(v)

    @field_validator("trusted_proxies", mode="after")
    @classmethod
    def _check_trusted_proxies(cls, v: list[str]) -> list[str]:
        # Every form _parse_trusted_proxy refuses is a FAIL-OPEN uvicorn accepts silently: '*' trusts
        # every peer, and the rest load and match no peer, which still satisfies the
        # tls_terminated_upstream pairing check below while trusting nothing. Refuse them here
        # rather than discover them from a poisoned audit trail (BACKLOG #2488, #3042).
        for entry in v:
            _parse_trusted_proxy(entry)
        return v

    @field_validator("ws_allowed_origins", mode="after")
    @classmethod
    def _check_ws_allowed_origins(cls, v: list[str]) -> list[str]:
        # An entry not spelled as an Origin header loads and matches no handshake, so a client the
        # operator meant to allow is refused with nothing naming why (BACKLOG #3764).
        for position, entry in enumerate(v, 1):
            _check_ws_allowed_origin(entry, position)
        return v

    @field_validator("tls_client_cert_identities", mode="before")
    @classmethod
    def _cert_identities_name_an_issuer(cls, v: Any) -> Any:
        """Refuse the flat, issuer-less shape with its own message (#2237). Runs BEFORE coercion, so
        the operator reads this rather than pydantic's generic "should be a valid dictionary"."""
        if isinstance(v, Mapping):
            for issuer, names in v.items():
                if not isinstance(names, Mapping):
                    raise ValueError(
                        f"[api].tls_client_cert_identities entry {issuer!r} names no issuer: every "
                        "entry must sit under the DN of the CA that issues it, e.g. "
                        "[api.tls_client_cert_identities.'CN=svc-ca,O=acme,C=US'] then "
                        '"CN:svc.internal" = ... (BACKLOG #2237)'
                    )
        return v

    @field_validator("tls_client_cert_identities")
    @classmethod
    def _cert_identities_can_match(cls, v: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
        """Refuse an entry that would silently match nothing (#2237)."""
        field = "[api].tls_client_cert_identities"
        for position, (issuer, names) in enumerate(v.items()):
            refuse_a_non_canonical_issuer(issuer, f"{field} key {position}")
            if not names:
                raise ValueError(f"{field} issuer {issuer!r} maps no certificate names")
            for name, target in names.items():
                if not QUALIFIED_CERT_NAME.fullmatch(name):
                    raise ValueError(
                        f"{field} name {name!r} under {issuer!r} is not qualified: write "
                        '"CN:<commonName>" or "SAN:<type>:<value>" (e.g. "SAN:DNS:svc.internal")'
                    )
                if not _USER_ID.fullmatch(target):
                    raise ValueError(
                        f"{field} name {name!r} under {issuer!r} maps to {target!r}, which is not "
                        "an account id: the value is the account's id (32 lowercase hex characters, "
                        "the 'id' field of GET /users), not its username, which a rename can hand to "
                        "another account (BACKLOG #2238)"
                    )
        return v

    @field_validator("tls_client_ca_pin")
    @classmethod
    def _refuse_a_blank_client_ca_pin(cls, v: str | None) -> str | None:
        return refuse_a_blank_anchor_pin(v, "[api].tls_client_ca_pin")

    @field_validator("tls_client_crl_file")
    @classmethod
    def _tls_client_crl_file_exists(cls, v: str | None) -> str | None:
        return _refuse_a_missing_crl_file(v, "[api].tls_client_crl_file")

    @field_validator("tls_min_version")
    @classmethod
    def _check_tls_min_version(cls, v: str) -> str:
        if v not in ("1.2", "1.3"):
            raise ValueError(f"tls_min_version must be '1.2' or '1.3' (NIST 800-52r2), got {v!r}")
        return v

    @field_validator("tls_ciphers")
    @classmethod
    def _check_tls_ciphers(cls, v: str | None) -> str | None:
        # Reject a cipher string that would admit a non-forward-secret key exchange (ASVS 11.6.2), so a
        # misconfiguration can't widen the suite below the ECDHE policy. Fails loud at load, not bind.
        return v if v is None else validate_tls_ciphers(v)

    @model_validator(mode="after")
    def _check_tls_cert_dependency(self) -> ApiSettings:
        # A key (or its passphrase / a client-CA) is meaningless without a server cert; require it so a
        # half-configured TLS block fails loud at load, not at bind.
        if (
            self.tls_key_file or self.tls_key_password or self.tls_client_ca_file
        ) and not self.tls_cert_file:
            raise ValueError(
                "tls_key_file / tls_key_password / tls_client_ca_file require [api].tls_cert_file"
            )
        # A cert-identity ALLOW-LIST only means anything when the engine actually verifies client certs
        # (in-process mTLS): without tls_client_ca_file no peer cert is validated, so a mapping would be
        # a false sense of a service identity. Fail loud at load, not silently ignore it (#200).
        if self.tls_client_cert_identities and not self.tls_client_ca_file:
            raise ValueError(
                "[api].tls_client_cert_identities requires [api].tls_client_ca_file (in-process mTLS "
                "verifies the client cert before its subject is resolved to a principal)"
            )
        # The client-CA pin and the client CRL each act only on the client chain that
        # tls_client_ca_file has the server verify. Without it no client certificate is asked for,
        # so a pin or CRL would load while enforcing nothing. Fail loud at load (BACKLOG #5315).
        for name, value in (
            ("tls_client_ca_pin", self.tls_client_ca_pin),
            ("tls_client_crl_file", self.tls_client_crl_file),
        ):
            if value is not None and not self.tls_client_ca_file:
                raise ValueError(
                    f"[api].{name} requires [api].tls_client_ca_file (in-process mTLS): without "
                    "it no client certificate is verified, so the setting would enforce nothing"
                )
        # A declared upstream terminator means nothing unless the engine knows (and trusts) the proxy
        # in front -- otherwise it's an unverifiable claim that XFF could spoof. It never satisfies
        # the off-loopback exposed-bind gate on its own (BACKLOG #4636; docs/SECURITY.md, Plaintext
        # proxy hop).
        if self.tls_terminated_upstream and not self.trusted_proxies:
            raise ValueError("[api].tls_terminated_upstream requires [api].trusted_proxies")
        # The reverse direction (BACKLOG #2055, ASVS 3.3.1 and 3.3.3). uvicorn rewrites the request
        # scheme from a trusted peer's X-Forwarded-Proto, so a proxy that says "http" would turn the
        # session cookie's Secure flag off on the minted-placeholder bind. So a trusted forwarded
        # scheme requires exposure_protected, which forces Secure whatever that scheme says. An
        # operator certificate earns it, so a proxy re-encrypting to one is not refused. Not keyed
        # on the minted pair: header_floor.served_chain_is_self_signed reads a false
        # exposure_protected over https as "the placeholder" and keeps HSTS off it.
        if self.trusted_proxies and not self.exposure_protected:
            raise ValueError(
                "[api].trusted_proxies requires [api].tls_terminated_upstream = true, or an "
                "operator [api].tls_cert_file if the proxy re-encrypts to the engine. Without "
                "either, a proxy forwarding X-Forwarded-Proto 'http' makes the web console issue "
                "its session cookie without Secure (BACKLOG #2055). Either route is an exposed "
                "posture, on a loopback bind too: a set [api].trusted_proxies counts as exposed "
                "with or without a declared terminator. See docs/CONFIGURATION.md for what serve "
                "then requires."
            )
        # Refuse rather than ignore a stray acknowledgement, as ad_session_recheck_seconds without
        # ad_enabled is refused: an operator who set it believes a proxy-to-engine hop exists and
        # was considered, and without tls_terminated_upstream there is no such hop.
        if self.plaintext_upstream_hop_acknowledged and not self.tls_terminated_upstream:
            raise ValueError(
                "[api].plaintext_upstream_hop_acknowledged requires [api].tls_terminated_upstream "
                "(it acknowledges the plaintext proxy-to-engine hop that only that topology has)"
            )
        # Validate the DECLARED Posture-B proxy TLS floor for internal coherence (#200, ASVS 11.6.2) —
        # an attestation, but a *coherent* one (a NIST version floor; forward-secret ciphers if named).
        validate_proxy_tls_posture(self.proxy_tls_min_version, self.proxy_tls_ciphers)
        # ASVS 3.4.1 — an IP-literal public_origin under a declared TLS posture makes HSTS INERT.
        # RFC 6797 §8.1.1: a UA "MUST NOT note" an IP-literal host as a Known HSTS Host, so the
        # Strict-Transport-Security header the engine emits for such an origin is required to be
        # DISCARDED by every conforming browser. The control would report success while doing nothing —
        # the exact shape this codebase keeps finding and refusing to ship.
        #
        # Checked HERE rather than in the public_origin field validator because the field alone cannot
        # see the posture: a bare http:// loopback origin with no TLS declared is a legitimate dev
        # flow, and only the model knows whether a TLS posture is in play.
        if self.public_origin and (self.tls_terminated_upstream or self.tls_enabled):
            host = urlsplit(self.public_origin).hostname or ""
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass  # a DNS name — HSTS is notable, nothing to refuse
            else:
                # The value is not quoted: the normalized origin keeps any userinfo, password
                # included (BACKLOG #5109; keeping it is #4840's).
                raise ValueError(
                    "[security].web_console_public_address names a host that is an IP literal "
                    "while a TLS posture is declared. RFC 6797 §8.1.1 forbids a browser from noting "
                    "an IP-literal host as "
                    "an HSTS host, so the Strict-Transport-Security header would be silently "
                    "discarded and the console would have no HTTPS-downgrade protection (ASVS 3.4.1). "
                    "Use a DNS hostname for the console — a dedicated subdomain, since "
                    "includeSubDomains on a hospital apex forces https on every sibling host."
                )
        return self


class TlsSettings(_Section):
    """``[tls]`` — the instance-wide client **trust-anchor and revocation** policy (#190, ADR 0093).

    A small, shared fallback read by at least these: the outbound connectors that verify a downstream
    *server* certificate, such as MLLP, DICOM and FTPS, and the inbound FTPS poller, which dials out
    too (vault BACKLOG #2370). By default the OS trust store roots verify the peer; a hospital estate
    whose internal endpoints present a PRIVATE / internal-CA cert can pin that CA here once instead of
    installing it box-globally or repeating a per-connection ``tls_ca_file``. This is a CLIENT trust
    anchor — it selects WHICH roots verify the peer, it NEVER disables verification — so it composes
    with (never weakens) the connectors' fail-closed no-CA / ``tls_verify=false`` / cleartext-hop
    refusals. A connection that names its **own** ``tls_ca_file`` always wins verbatim; a loopback hop
    is exempt. Default (``internal_ca_file`` unset, ``trust_anchor_mode="system"``) = no-op, so a config
    with no ``[tls]`` block builds a byte-identical SSL context."""

    # PEM path to the org's internal CA (NOT a secret — a path, like tls_cert_file / forward_tls_ca_file).
    # Empty (default) = no internal anchor; every hop uses the OS trust store (byte-identical).
    internal_ca_file: str | None = None
    # How internal_ca_file composes with the OS default roots for a non-loopback internal hop:
    #   "system"  (default) — OS trust store only; internal_ca_file is ignored (byte-identical to today).
    #   "augment" — OS roots AND the internal CA (a mixed public + private estate).
    #   "pinned"  — ONLY the internal CA, not the public bundle (a fully-private estate; strictest,
    #               the forward_tls_ca_file template).
    trust_anchor_mode: TrustAnchorMode = "system"
    # PEM path to a file of CRLs for OUTBOUND hops and the FTPS poller (BACKLOG #299, #2370). NOT a
    # secret -- a path, the same status as internal_ca_file. Empty (default) = no outbound
    # revocation checking, which is exactly the gap the #201 RevocationHopGuard refuses on an
    # enforcing hop. Set it and every hop that resolves a trust anchor loads the CRL onto its OWN
    # context and sets VERIFY_CRL_CHECK_LEAF, or with crl_check_chain the whole-chain check
    # (vault BACKLOG #5511; build_verifying_client_context says what that refuses).
    #
    # WARNING, and it is the operational half of this setting: VERIFY_CRL_CHECK_LEAF refuses a peer whose
    # issuer has NO CRL in the store, not only a revoked one. So the file must cover every issuer the
    # covered hops present, and it must be refreshed before its nextUpdate. Both failures are
    # fail-CLOSED (the handshake is refused, nothing crosses unverified), and harden_crl_check refuses an
    # already-expired or unloadable CRL at construction rather than at the first partner handshake.
    # LOOPBACK HOPS ARE EXEMPT for that reason -- an on-box peer is usually issued by a different,
    # local PKI the org CRL does not cover, and the revocation guard already ALLOWs a loopback hop, so
    # applying a CRL there would break on-box traffic to close a gap the gate does not consider open.
    crl_file: str | None = None
    # Opt-in (vault BACKLOG #5511): check revocation for every certificate in the peer's chain on
    # the outbound hops crl_file reaches, not only the leaf, so a revoked intermediate CA refuses
    # the servers under it. Default False keeps the leaf check. It needs crl_file. A hop on the OS
    # trust store refuses it at build, for the reason tls_policy.OS_ROOTS_CHAIN_CHECK_REASON gives;
    # docs/CONFIGURATION.md says what each hop refuses with it on.
    crl_check_chain: bool = False

    @field_validator("crl_file")
    @classmethod
    def _crl_file_exists(cls, v: str | None) -> str | None:
        # Only the first hop to resolve a trust anchor would otherwise stat this path, so a typo
        # would surface at that hop's construction rather than at load.
        return _refuse_a_missing_crl_file(v, "[tls].crl_file")

    @model_validator(mode="after")
    def _check_pinned_requires_internal_ca(self) -> TlsSettings:
        # "pinned" is the exclude-public-CAs posture — trust ONLY the internal CA. With no
        # internal_ca_file there is nothing to pin, so resolve_trust_anchor falls back to the full OS
        # trust store: the operator asked to EXCLUDE public roots but silently got all of them (a
        # fail-open misconfig). Refuse it at load (like [api]'s half-configured-TLS guards) so the
        # intent can't collapse to a wider trust store. ("augment" without a CA is harmless — it equals
        # "system" — and "system" ignores the field, so only "pinned" needs the anchor.)
        if self.trust_anchor_mode == "pinned" and not self.internal_ca_file:
            raise ValueError(
                "[tls].trust_anchor_mode = 'pinned' requires [tls].internal_ca_file (pinned trusts "
                "ONLY the internal CA; with no CA it would silently fall back to the full OS trust "
                "store, defeating the exclusion of public CAs)"
            )
        return self

    @model_validator(mode="after")
    def _check_chain_requires_crl_file(self) -> TlsSettings:
        # With no CRL file the chain check has nothing to check against, so the flag would read as a
        # control that is on while every hop keeps no revocation check at all.
        if self.crl_check_chain and not self.crl_file:
            raise ValueError(
                "[tls].crl_check_chain = true requires [tls].crl_file: the whole-chain check reads "
                "the CRLs in that file, and with none set no hop would check revocation"
            )
        return self

    def policy(self) -> TrustAnchorPolicy:
        """The resolved :class:`~messagefoundry.config.tls_policy.TrustAnchorPolicy` threaded onto each
        outbound, and onto each inbound ``Source`` for the FTPS poll (vault BACKLOG #2370), so a
        connector's client-verify context resolves the same anchor at build_check and live
        construction (the client-verify context builders call ``resolve_trust_anchor``). It is not
        limited to connections: at least the FHIR lookup executor, the alerts SMTP sink and its test
        send, and the security notifier also resolve it. ``TrustAnchorPolicy``'s own docstring
        names the module of each."""
        return TrustAnchorPolicy(
            internal_ca_file=self.internal_ca_file,
            mode=self.trust_anchor_mode,
            crl_file=self.crl_file,
            crl_check_chain=self.crl_check_chain,
        )


#: Vault BACKLOG #2608: the refused-body allowance defaults, here so the settings and
#: pipeline/refused_body.py share one copy. Per inbound, per window: two whole bodies at the 16 MiB
#: engine frame ceiling; refilled evenly over an hour; a head long enough for the MSH and the first
#: segments of an HL7 message.
REFUSED_BODY_ALLOWANCE_BYTES = 32 * 1024 * 1024
REFUSED_BODY_WINDOW_SECONDS = 3600.0
REFUSED_BODY_HEAD_BYTES = 8192


class InboundSettings(_Section):
    """Inbound-connection defaults that are an operational, per-environment decision rather than
    something authored in the message graph."""

    # The network interface EVERY inbound MLLP/TCP listener binds to. Loopback by default; binding
    # 0.0.0.0 exposes unauthenticated MLLP to the network, so it's a deliberate per-instance admin
    # choice (DEV typically loopback, PROD a specific NIC or 0.0.0.0) — not a developer default.
    # Connections never carry a host; they inherit this. See docs/CONNECTIONS.md.
    bind_host: str = "127.0.0.1"

    # Default ACK timing for every inbound (staged pipeline, ADR 0001): INGEST = ACK-on-receipt
    # (the message is ACKed once durably committed to the ingress stage). A connection's own
    # ack_after= overrides this. Step A supports only INGEST; 'delivered' (defer the ACK until
    # delivery) is not yet implemented and is refused at load (_ack_after_is_built).
    ack_after: AckAfter = AckAfter.INGEST

    # Very-large-document streaming in-flight budget (#149, ADR 0105 Phase 1a) — the OPT-IN aggregate DoS
    # guard for streaming inbounds. It caps the TOTAL bytes of over-threshold message bodies concurrently
    # mid-detach (buffered + being sealed into the attachment substrate) across ALL inbounds; a detach
    # that would push the running total over it is refused with backpressure (the message is
    # NAK'd/ERROR'd, never accepted-and-dropped) so a burst of huge uploads can't exhaust memory. Only
    # over-threshold streaming detaches count against it — below-threshold and non-streaming ingress is
    # byte-identical and never touches it.
    #
    # THE TWO CEILINGS BOUND DIFFERENT THINGS, and this one does NOT replace the other. A SINGLE body on a
    # streaming inbound is bounded by that inbound's per-connection max_message_bytes, which applies
    # whether or not this is set. What THIS bounds is the AGGREGATE. 0 (the default) = unlimited IN THE
    # AGGREGATE: no single body escapes max_message_bytes, but the NUMBER of such bodies in flight at once
    # is uncapped until an operator sets a positive value. docs/CONNECTIONS.md ("Two ceilings bound it")
    # is the operator-facing statement of the same split; docs/CONFIGURATION.md carries the catalog row.
    #
    # BACKLOG #1729: this block used to open by calling the setting "the aggregate DoS guard that replaces
    # the frame-cap-as-only-OOM-guard", four lines above its own "0 (the default) = unlimited" — one
    # comment contradicting itself, and the SDS-3.7 shape (a compensating control resting on a false
    # premise) for anyone who read only the first sentence. The DEFAULT is deliberately unchanged: it is a
    # coupled pin (tests/test_threat_model_doc_drift.py, "streaming-detach budget default 0 = unlimited",
    # against a vault THREAT-MODEL.md row), and "a multiple of the largest max_message_bytes" is not
    # expressible here at all — max_message_bytes is PER-CONNECTION and no registry exists at settings
    # load. What closes the visibility half is a start-time WARNING, keyed on the registry where the
    # streaming inbounds are actually in hand: pipeline/wiring_runner.warn_unbudgeted_streaming_inbound.
    stream_inflight_budget_bytes: int = 0

    # Staged-backlog depth bound (BACKLOG #290 slice 2, ASVS 15.2.2). OPT-IN per owner ruling R1 of
    # 2026-09-27: 0 (the default) = off. When positive, the engine PAUSES INTAKE while the not-done
    # rows at the ingress + routed stages of the ONE unified store exceed it, and resumes once they
    # drain to 90% of it, so the pause does not flap. Store-global, so N engine shards sharing a store
    # share one budget. The pause is backpressure only: a source stops taking in new input before
    # it reads it (docs/CONFIGURATION.md says how each one pauses, and what an open DICOM
    # association still takes in). Nothing already read is NAKed, dropped or left uncommitted. The
    # outbound stage is not counted, so one partner's down destination does not stop intake for
    # every feed. A stalled router or transform on ONE feed does
    # count, and can hold every feed paused: that is the cost of a shared budget. It lives
    # in [inbound] because it governs intake; the low-disk floor that also pauses intake is
    # [retention].min_free_disk_mb, because that one number also gates `serve`.
    max_staged_depth: int = 0

    # Vault BACKLOG #2608: the per-inbound refused-body allowance. A body a listener refuses before
    # ingress (at least decode, NUL, size, declared type, parse, strict validation, streaming detach) is
    # recorded as an ERROR row, and its length always is (with a keyed digest, never a plain hash;
    # docs/CONFIGURATION.md says when). The WHOLE body is stored only
    # while its inbound's rolling byte allowance covers it; past that, the first
    # refused_body_head_bytes of it are. A body whose head is the whole of it is stored whole. This
    # bounds the bytes a reject flood stores, never the count of refusals, and never pauses intake, so
    # it ships on and has no off value: 0 stores only heads. A poll source's refusals are always whole. The allowance refills evenly over the
    # window. Held per engine process; an inbound lives on one engine shard. docs/CONFIGURATION.md
    # carries the catalog rows.
    refused_body_allowance_bytes: int = Field(default=REFUSED_BODY_ALLOWANCE_BYTES, ge=0)
    # The window's floor and the head's ceiling keep a typo from switching the bound off in effect:
    # a near-zero window refills at once, and a head as large as a frame stores every body whole.
    refused_body_window_seconds: float = Field(
        default=REFUSED_BODY_WINDOW_SECONDS, ge=1.0, allow_inf_nan=False
    )
    refused_body_head_bytes: int = Field(default=REFUSED_BODY_HEAD_BYTES, ge=256, le=1024 * 1024)

    @field_validator("bind_host")
    @classmethod
    def _bind_host_is_bare(cls, value: str) -> str:
        # BACKLOG #5915 step 8, a fail-closed tightening: refused once here, at load, rather than
        # at each listener's build, where the exposure gate would misread `[::1]` as off-box.
        if host_is_bracketed(value):
            raise ValueError(bracketed_host_refusal("[inbound].bind_host"))
        return value

    @field_validator("max_staged_depth")
    @classmethod
    def _non_negative_depth(cls, value: int) -> int:
        if value < 0:
            raise ValueError("max_staged_depth must be >= 0 (0 = off)")
        return value

    @field_validator("ack_after")
    @classmethod
    def _ack_after_is_built(cls, value: AckAfter) -> AckAfter:
        # Vault BACKLOG #3063 item 9: refused here, at load, as a connection's own
        # ack_after='delivered' is refused at wiring. Listener start refused only the inherited
        # value, so `messagefoundry check` said OK and serve came up with every listener isolated.
        if value == AckAfter.DELIVERED:
            raise ValueError(
                "ack_after = 'delivered' (defer the ACK until delivery) is not yet implemented; "
                "use 'ingest', the default (ACK-on-receipt)"
            )
        return value


class DeliverySettings(_Section):
    """Global outbound-delivery defaults. An outbound connection that declares no ``retry=``/
    ``ordering=`` of its own inherits these; an explicit per-connection value overrides them
    (resolution order: per-connection override > ``[delivery]`` global default > built-in). The
    retry fields mirror :class:`~messagefoundry.config.models.RetryPolicy`; a test guards the sync.
    """

    # Key names match docs/CONFIGURATION.md's [delivery] catalog (retry_-prefixed so the section can
    # also grow non-retry keys like outbox_workers/dead_letter later). Mirrors RetryPolicy's finite
    # 100 default (#1051) — a test guards the sync, and the two MUST move together: leaving this at
    # None would restore retry-forever for every outbound that declares no retry= of its own, which
    # is the overwhelmingly common shape.
    # `ge=1` because a configured 0 loaded clean and dead-lettered on the FIRST failure: the delivery
    # check is `item.attempts >= max_attempts` against a POST-increment count, so 0 means give up
    # immediately while READING like "no limit". `None` is the documented retry-forever posture and
    # stays legal. The floor is on the OPERATOR-FACING setting only -- `RetryPolicy(max_attempts=0)`
    # remains a deliberate internal idiom for a permanent, no-retry failure (store `mark_failed`), and
    # constraining that instead would delete a used mechanism while claiming to add a guard.
    retry_max_attempts: int | None = Field(default=100, ge=1)
    # Vault BACKLOG #2761: the same bounds RetryPolicy carries, so a bad value fails here, at load,
    # naming the [delivery] key, rather than later at retry_policy(). Positive finite base and cap, a
    # finite multiplier of at least 1.
    retry_backoff_seconds: float = Field(default=5.0, gt=0, allow_inf_nan=False)
    retry_backoff_multiplier: float = Field(default=2.0, ge=1, allow_inf_nan=False)
    retry_max_backoff_seconds: float = Field(default=300.0, gt=0, allow_inf_nan=False)

    # BACKLOG #1217 half 2. TOML has no null literal and an env var is always a string, so `None`
    # (retry-forever) was reachable from code-first Python only. The string spelling "forever"
    # (case-insensitive; MEFOR_DELIVERY_RETRY_MAX_ATTEMPTS=forever works the same way) is coerced to
    # None here, `mode="before"` so it runs ahead of int|None coercion (precedent: _split_oidc_lists
    # above). Every other value — a real int, or a garbage string like "" or "none" — falls through
    # unchanged to that normal coercion/the `ge=1` floor, so it fails exactly as it did before.
    @field_validator("retry_max_attempts", mode="before")
    @classmethod
    def _retry_forever_spelling(cls, value: object) -> object:
        if isinstance(value, str) and value.strip().lower() == "forever":
            return None
        return value

    # Default queue ordering for every outbound (FIFO = strict in-order per connection).
    ordering: OrderingMode = OrderingMode.FIFO
    # What a delivery worker does on an internal/code error: continue (dead-letter + advance, default)
    # or stop the connection and alert. Per-connection internal_error= overrides this.
    internal_error: InternalErrorPolicy = InternalErrorPolicy.CONTINUE
    # queue_buildup alert thresholds for every outbound. Mirror BuildupThreshold (a test guards the
    # sync); buildup_max_depth unset = depth dimension off; per-connection buildup= overrides.
    buildup_max_depth: int | None = Field(default=None, ge=1)
    buildup_max_oldest_seconds: float | None = Field(default=300.0, gt=0)
    # message_stall alert threshold (Corepoint "Max Message Stall") for every outbound. Mirror
    # StallThreshold (a test guards the sync); None (the default) = the stall alert is OFF — deny-by-
    # default, opt-in because it overlaps queue_buildup's age dimension. Per-connection stall= overrides.
    stall_max_oldest_seconds: float | None = Field(default=None, gt=0)

    # BACKLOG #5778: `inf` (TOML has no null) is the age keys' spelling of off, read as None as the
    # models they feed read it, so these fields hold None rather than inf.
    @field_validator("buildup_max_oldest_seconds", "stall_max_oldest_seconds", mode="after")
    @classmethod
    def _inf_age_is_off(cls, value: float | None) -> float | None:
        return infinite_age_is_off(value)

    # saturation alert threshold (#93, ADR 0014 amendment): fire when a lane's backlog is RISING
    # SUSTAINED over this many samples (the DERIVATIVE signal, distinct from buildup/stall's absolute
    # ceilings). None (the default) = OFF — deny-by-default, opt-in because it overlaps queue_buildup's
    # age dimension. Mirror SaturationThreshold (a test guards the sync); floor of 2 (fewer can't tell a
    # burst from sustained growth). Global-only for now (per-connection saturation= override is a
    # documented follow-up); a per-connection AlertRule (connection glob + transports=[]) can still
    # suppress it for a known-bursty feed.
    saturation_sustain_samples: int | None = Field(default=None, ge=2)
    # BACKLOG #5768: how many messages a lane's depth must rise above the lowest depth sampled since
    # the engine started watching the lane before saturation fires, so one arrival on an idle lane
    # does not page.
    # SaturationThreshold.min_growth states the default and the cap.
    saturation_min_growth: int = Field(
        default=SATURATION_MIN_GROWTH_DEFAULT, ge=1, le=SATURATION_MIN_GROWTH_MAX
    )
    # Global DR / priority tier default for every connection (#61, ADR 0048). A connection that declares
    # no priority= of its own inherits this (resolution order: per-connection override > [delivery]
    # global default > built-in NORMAL); the DR run-profile then starts only connections whose resolved
    # tier rank >= [dr].priority_threshold rank. NORMAL keeps every connection at the same tier by default
    # (so a deployment that never enables DR is byte-unchanged). An unknown value fails config load.
    priority: Priority = Priority.NORMAL

    def retry_policy(self) -> RetryPolicy:
        """The global default :class:`RetryPolicy` an outbound inherits when it sets none."""
        return RetryPolicy(
            max_attempts=self.retry_max_attempts,
            backoff_seconds=self.retry_backoff_seconds,
            backoff_multiplier=self.retry_backoff_multiplier,
            max_backoff_seconds=self.retry_max_backoff_seconds,
        )

    def buildup_threshold(self) -> BuildupThreshold:
        """The global default :class:`BuildupThreshold` an outbound inherits when it sets none."""
        return BuildupThreshold(
            max_depth=self.buildup_max_depth,
            max_oldest_seconds=self.buildup_max_oldest_seconds,
        )

    def stall_threshold(self) -> StallThreshold:
        """The global default :class:`StallThreshold` an outbound inherits when it sets none (#50,
        Corepoint "Max Message Stall"). ``None`` keeps the stall alert off by default."""
        return StallThreshold(max_oldest_seconds=self.stall_max_oldest_seconds)

    def saturation_threshold(self) -> SaturationThreshold:
        """The global default :class:`SaturationThreshold` every lane inherits (#93, ADR 0014
        amendment). ``None`` keeps the saturation (rising-backlog derivative) alert off by default."""
        return SaturationThreshold(
            sustain_samples=self.saturation_sustain_samples,
            min_growth=self.saturation_min_growth,
        )


class PipelineSettings(_Section):
    """Staged-pipeline tunables (ADR 0013 Increment 2). ``max_correlation_depth`` bounds re-ingress
    loops: a re-ingressed message at this correlation depth still routes, but the next hop (depth+1)
    dead-letters its work-row and the origin is marked ``ERROR``. Coarse by design (it bounds total work,
    not topology) — a chain that legitimately bounces A→B→A a few times needs headroom; the default 8 is
    safe for typical request→response→route feeds. Floor of 1 (a value of 0 would dead-letter every
    re-ingress)."""

    max_correlation_depth: int = Field(default=8, ge=1)

    # Per-lane wake events (B12, ADR 0061). DEFAULT-OFF: when False the engine uses the historical
    # engine-wide singleton wake events (byte-identical). When True, a committed message wakes ONLY its
    # own (stage, lane) worker instead of every worker of that stage — killing the ~1,500-worker
    # thundering-herd empty-claim storm at connection scale. Reliability-core + read ONCE at engine
    # construction (a /config/reload does NOT toggle it — restart to change). Harness A/B via
    # MEFOR_PIPELINE_PER_LANE_WAKE. The 0.25s poll_interval lost-wakeup backstop is unchanged in both arms.
    per_lane_wake: bool = Field(default=False)

    # Pooled per-stage claimers (ADR 0066). DEFAULT: claim_mode="pooled" runs one StageDispatcher per
    # stage — K claimer tasks batch-claim head-prefixes across lanes, collapsing the ~1,500-worker
    # claim-session storm and holding zero-loss at high fan-out where per_lane drops messages. The
    # default was flipped from "per_lane" to "pooled" for issue #744 on the rate-walk resilience GO
    # (single-node), the reinterpreted §8.12b (target-vs-capacity, not a pooled fault), and the row-1b
    # fan-in soak PASS on live SS+PG. "per_lane" stays fully selectable as the opt-out — it is
    # byte-identical to the pre-ADR-0066 topology (one worker per inbound router/transform + per
    # outbound), enforced by a test sentinel. Reliability-core + read ONCE at engine construction (a
    # /config/reload does NOT toggle claim_mode or any pooled_* knob — restart to change, exactly like
    # per_lane_wake). Harness A/B via MEFOR_PIPELINE_CLAIM_MODE. Caveats (docs/CONNECTIONS.md): the
    # flip evidence is single-node (NullCoordinator) — failover duplicate/ordering paths are unmeasured
    # (ADR 0070 tracks the T17 infra-fault limitation); and exactly-once still degrades under load
    # (no inbound de-dup — the "receivers must be idempotent" contract contains it), not pooled-specific.
    claim_mode: Literal["per_lane", "pooled"] = Field(default="pooled")
    # K claimer tasks per stage (>1 hash-partitions lanes across claimers).
    pooled_claimers_per_stage: int = Field(default=1, ge=1)
    # The clock-driven sweep interval (the bounded at-least-once backstop). 0.25s = poll_interval parity.
    pooled_sweep_interval: float = Field(default=0.25, gt=0)
    # Max lanes batch-claimed per claim round-trip. Clamped DOWN at construction to the backend store
    # chunk (SQLite 200, SS/PG 500) so the dispatcher never over-sends lanes the store would drop.
    pooled_claim_lane_chunk: int = Field(default=256, ge=1, le=500)
    # Max concurrently-PROCESSING lanes per stage (the decrypted-body / crash-exposure bound).
    pooled_max_processing_lanes: int = Field(default=256, ge=1)
    # `require_rcsi_for_pooled` USED TO SIT HERE; it is refused at load (see `_REMOVED_KEYS`).

    # Pooled T17 (infra/machinery-fault) handling (ADR 0070). A store/handoff error, or any raise from
    # OUTSIDE the per-item body, is caught by the dispatcher's T17 handler; fix A always re-pends the
    # faulting head at an exponential-capped backoff (collapsing the ~4×/s sweep spin). This policy
    # bounds a PERSISTENT such fault. "stop" (default) STOPs the head-of-line-blocked lane after
    # infra_fault_stop_after consecutive zero-progress faults (~4 min under the backoff) — reusing the
    # InternalErrorPolicy.STOP muscle (STOPPED phase + connection_stopped alert + reload/notify_work
    # re-arm), never dead-lettering the good message. "retry_forever" never STOPs — it retries the head
    # at capped backoff forever and emits a throttled lane_stuck alert once the horizon is crossed (for
    # a deliberately-unattended flaky-infra site). A pooled lane whose T17 re-pend itself fails HOLDS
    # and retries it (BACKLOG #1611). Under "stop" the hold ends at infra_fault_stop_after failed
    # re-pends and the lane STOPs as above; under "retry_forever" it holds on and raises one
    # lane_stuck there. Reliability-core + read ONCE at construction (a /config/reload does NOT
    # re-read it — restart to change, like claim_mode).
    infra_fault_policy: Literal["stop", "retry_forever"] = Field(default="stop")
    # Consecutive zero-progress T17 faults before a "stop"-policy lane transitions to STOPPED. Also the
    # "retry_forever" stuck horizon at which the throttled lane_stuck alert first fires. Under the
    # exponential backoff (cap infra_fault_backoff_cap) 10 spans ~4 min of wall clock — a duration gate.
    # Also, under EITHER policy, the consecutive claimer deaths a lane's own dispatch may cause before
    # the dispatcher STOPs that lane (BACKLOG #2074): each death stalls the lane's siblings too.
    # And, under EITHER policy, the per-lane workers' lane_stuck bound (BACKLOG #6785): that many
    # faults with no progress, lasting as long as the pooled backoff takes to reach the count, so a
    # retune moves the per-lane page too.
    infra_fault_stop_after: int = Field(default=10, ge=1)
    # Cap (seconds) on fix A's exponential head re-pend backoff (base = the dispatcher's 1s lane-error
    # backoff, doubling per consecutive zero-progress fault). ~60s keeps a recovered dependency picked
    # back up within ~1 min while still collapsing the spin.
    infra_fault_backoff_cap: float = Field(default=60.0, gt=0)

    # #109 (ADR 0095) partner-account-lockout protection. What an outbound File/FTP/SFTP sender does on
    # a PERMANENT credential/auth fault (bad password, key rejected). "stop" (default) halts the lane
    # IMMEDIATELY (not after a streak) and RETAINS the queued rows UN-ERRORED (they stay pending/
    # claimable, never dead-lettered), so a backlog cannot repeatedly re-authenticate and lock out the
    # partner account — reusing the STOP muscle (connection_stopped alert + reload/restart re-arm).
    # "dead_letter" keeps the historical fail-fast behaviour (dead-letter just the offending row and
    # advance). A content-permanent reject (AR/CR, no-such-dir) is UNAFFECTED — it still dead-letters.
    # It also governs a permanent CONFIGURATION fault (BACKLOG #2083: an FTP server refusing AUTH TLS,
    # PROT P or the greeting, or demanding TLS of a plain session), which every row would meet alike.
    # A REST, SOAP, FHIR or DICOMweb outbound raises that fault too, when its Digest handler refuses
    # a challenge (BACKLOG #2323; ADR 0095 Amendment B says which challenges, and which are not).
    credential_fault_policy: Literal["stop", "dead_letter"] = Field(default="stop")

    # #147 (ADR 0095) per-connection active-window scheduler tick granularity (seconds). The runner
    # reconciles each SCHEDULED connection's up/down state against its window calendar every tick; a
    # window boundary is honoured within one tick. Only affects connections that declare a schedule
    # (byte-identical always-on otherwise). Small enough for prompt boundaries, large enough to not busy-
    # poll; injectable clock (tests) makes the boundary itself deterministic regardless of this value.
    schedule_tick_seconds: float = Field(default=30.0, gt=0)

    # ADR 0071 B5 thread-hop fusion. DEFAULT-OFF and SQL-Server-scoped: when True AND the store backend
    # is SQL Server AND claim_mode="pooled", each fused stage (INGRESS/ROUTED) runs its off-loop CPU
    # stage (route_only/transform_one) together with its store handoff on a SINGLE dedicated-executor
    # worker hop, collapsing a multi-statement aioodbc handoff into ONE executor->loop completion (the
    # profiled per-completion async-marshaling wall, ADR 0071 §2). Fail-closed + provably no-op on the
    # other backends: Postgres (asyncpg loop-native — nothing to fuse) and SQLite (loop-affine handoff
    # lock) keep the async path by construction; a non-SS backend logs "ignored" and runs async, and a
    # sync-handoff-pool open failure downgrades to the async path with a loud warning + a degraded gauge
    # (never a lane outage). Reliability-core + read ONCE at engine construction (a /config/reload does
    # NOT re-read it — restart to change, exactly like claim_mode). Harness A/B via
    # MEFOR_PIPELINE_FUSE_THREAD_HOPS.
    # ONE OTHER SETTING CAN CANCEL THIS ONE, and you must be told here rather than in that knob's
    # docs: the runner HARD-DISABLES fusion whenever [sandbox].mode is not off (it ships off, so
    # this bites only a site that turned the sandbox on). Fusion runs Router/Handler/accepts= code
    # in-process on an executor hop, so honouring both would silently run unsandboxed the code a
    # config asked to isolate; the runner fails CLOSED to the async sandboxed path and logs it. To
    # get fusion you must also set [sandbox].mode=off, and that trade is yours to make on purpose.
    fuse_thread_hops: bool = Field(default=False)
    # Worker count for each per-stage fusing executor (ADR 0071 B5). Each fused stage (INGRESS/ROUTED)
    # gets its OWN ThreadPoolExecutor of this width plus a matching-width dedicated synchronous pyodbc
    # handoff pool (one connection per worker, so a fused hop never blocks acquiring). Small by default —
    # a fused hop holds a worker across DB latency, so this is the fused-stage concurrency; it also
    # clamps the fused stages' effective max_processing_lanes to ~2x this value (so the claimer does not
    # reserve 256 slots for a handful of workers, inflating in_pipeline + the crash-replay recovery set).
    pooled_fusing_workers: int = Field(default=8, ge=1)

    # ADR 0075 per-hop SQL statement batching. DEFAULT-ON (retained only as an emergency off-switch —
    # promoted 2026-07-08 as a distance-insurance lever; set false to disable) and SQL-Server-scoped: when True AND the store
    # backend is SQL Server, each per-hop staged handoff (route_handoff / transform_handoff) folds the
    # non-result-returning DML of its body into the fewest ``pyodbc.execute()`` T-SQL batches — same
    # ordered (sql, params) sequence, one round-trip per batch (the _SQL_APPLOCK precedent), still
    # committing exactly ONCE per hop (commits/msg stays 2.000). It cuts network round-trips, NOT
    # transactions: no commit boundary moves, the claim stays its own poison-guard txn, the ACK-on-receipt
    # fence is untouched. Each result-consuming statement whose value gates later control flow (the guard
    # DELETE, the finalize GROUP BY, and the finalize sp_getapplock rc-check) stays its own execute — the
    # rc-check is kept a client-side gate (the "strict" / applock_hard fold: the finalize UPDATE is only
    # SENT after the rc is validated >=0), so an ungranted lock never lets an unserialized write reach the
    # wire. Fail-closed + provably no-op on the other backends: Postgres (asyncpg loop-native, pipelines
    # internally) and SQLite (loop-affine single writer) have no batched path and run byte-identically; a
    # non-SS store ignores the flag (logged). Reliability-core + read ONCE at engine construction (a
    # /config/reload does NOT re-read it — restart to change, exactly like claim_mode / fuse_thread_hops).
    # Harness A/B via MEFOR_PIPELINE_BATCH_HANDOFF_STATEMENTS.
    batch_handoff_statements: bool = Field(default=True)
    # ADR 0104: copy-on-Send snapshots each Send's payload at construction so a divergent fan-out
    # (mutate-between-Sends) delivers per-destination state instead of a last-write-collapse. Now
    # DEFAULT-ON (BACKLOG #230 default-flip): the gate is satisfied — the conservative estate AST scan
    # flagged 1/152 handlers on the "construct Send, then mutate before return" surface, and human triage
    # found that one mutates an independent clone (a false positive → genuine divergence is 0; ADR 0104
    # §8.1), so the flip changes delivered bytes for zero handlers; and Message.copy() is now genuine
    # copy-on-write, so the common
    # single-Send / no-post-mutation path is zero-copy (~0.1us) and a deepcopy fires only on an actual
    # divergence. Set False to restore the pre-ADR-0104 last-write behavior. Reliability-core + read ONCE at
    # engine construction (a /config/reload does NOT re-read it — restart to change, like claim_mode).
    # Backend-agnostic (rides the run-context seam). Env/harness override: MEFOR_PIPELINE_SNAPSHOT_ON_SEND.
    snapshot_on_send: bool = Field(default=True)


def _checked_pass_environment(names: tuple[str, ...], key: str, receiver: str) -> tuple[str, ...]:
    """``names``, or a :class:`ValueError` for the first one that may not be handed to ``receiver``.

    For the two ``pass_environment`` settings: ``[sandbox]``'s, read by the sandbox worker, and
    ``[dr]``'s, read by the DR hooks. Each child gets an allowlist
    (:mod:`messagefoundry.childenv`), and this keeps the engine's own names off both lists: no
    ``MEFOR_*`` variable at all, no secret a library reads on the engine's behalf, and no
    interpreter variable that starts a console
    (:func:`messagefoundry.childenv.pass_environment_refusal`, reused so the rules cannot drift).
    Refusing the whole namespace, not a list of secret names, cannot go stale when a secret is
    added. The text never echoes an entry that is not a name, since ``NAME=value`` typed by
    mistake would carry the value (vault BACKLOG #2600). Nor does it number one: the env form drops
    empty entries before this runs, so a position could point at the wrong one.

    A secret reference under ``[secrets].provider = "env"`` is refused once the model is built,
    by :func:`_reject_passed_secret_references`, which sees every section."""
    for name in names:
        refusal = pass_environment_refusal(name)
        if refusal:
            raise ValueError(f"{key}: {refusal}; it may not be passed to {receiver}")
    return names


class SandboxSettings(_Section):
    """``[sandbox]`` — opt-in subprocess isolation for Routers/Handlers (ADR 0087, BACKLOG #197).

    **THIS DOES NOT STOP CONFIG PYTHON EXECUTING IN THE ENGINE PROCESS, and that is the first thing
    to know about it.** The loader executes every ``*.py`` in the config directory in-process, as the
    service account, at every ``serve`` and every reload, ungated by ``mode``
    (:func:`messagefoundry.config.wiring.load_config`). What ``mode`` governs is where a Router's or
    Handler's *body* runs once the graph is built — module top level is out of its reach either way,
    and the safe-source DACL gate is still what covers that.

    Routers/Handlers are admin-authored pure Python. In the engine's own address space sit the DEK,
    the audit chain, and every live socket. ASVS 15.2.5 wants a hard isolation boundary; this section
    turns one on. ``mode="off"`` (**the default**) runs them in-process, **byte-identically and with
    zero overhead** — the isolation seam is invisible. ``mode="subprocess"`` runs each inbound's
    Router/Handler in a **persistent per-inbound worker child** (never a per-message fork), enforcing
    a forbidden-import guard (socket/store/crypto), the resource caps below, and a fail-closed refusal
    of the live ``db_lookup``/``fhir_lookup`` bridges. An isolation denial fails the message's call
    **post-ACK** (no NAK), never dropping it, and the ``[delivery] internal_error`` policy handles
    it: ``ERROR``/dead-letter under the default ``continue``; under ``stop`` the inbound's routing
    or transform halts.

    **What turning it on costs, all of it measured in ADR 0087 (do not re-derive):**

    * **Live enrichment is refused.** ``db_lookup``/``fhir_lookup`` re-enter the event loop, which a
      process boundary breaks, so they fail closed inside the child. **A Handler needing either must
      run ``mode="off"``, or ``mode="isolated"``** — the off escape is supported and is not going
      away. ``mode="isolated"`` (ADR 0147, vault BACKLOG #3131) is the same worker with both lookups
      brokered through the engine; ``docs/CONFIGURATION.md``, section ``[sandbox]``, says what it
      does and does not do. ``[sandbox]`` is a single **engine-wide** section: :meth:`messagefoundry.pipeline.engine.Engine.add_registry`
      renders ONE ``SandboxPolicy`` for the whole graph and a connection carries no per-connection
      sandbox field, so ``mode="off"`` set for one Handler runs **every** Router and Handler in the
      process in-process, not just that one.
    * **``wall_seconds`` starts being enforced.** At ``mode="off"`` there is no timeout at all; at
      ``mode="subprocess"`` or ``mode="isolated"`` the parent kills a worker that overruns and fails
      that message's call post-ACK, for the ``[delivery] internal_error`` policy to handle
      (``ERROR``/dead-letter under the default ``continue``; under ``stop`` the inbound's routing
      or transform halts). A busy-loop can no longer wedge intake, **and** a legitimately slow
      Handler that used to finish now fails. ``startup_seconds`` and the POSIX ``mem_mb`` arm with
      it.
    * **Throughput** ~0.19 ms per dispatch with no reference view; a 20k-entry crosswalk ~4.5 ms
      marshalling and ~6.2 ms end-to-end, ~1.4x a pickle round-trip — inside the pipeline's existing
      per-interface bound. **One message is not one dispatch:** a message routed to one handler with
      an ``accepts=`` predicate costs three (router, predicate, transform), and fan-out to K handlers
      costs 1 + 2K, each re-marshalling the reference view.
    * **Per inbound with traffic:** one child process, two parent daemon threads (frame reader +
      stderr relay), three parent pipe fds, and on Windows a job-object handle.
    * **The pre-deploy gate does not learn this setting.** ``messagefoundry check`` and ``dryrun``
      always run in-process (:func:`messagefoundry.pipeline.dryrun.dry_run` takes no ``sandbox``
      argument). ``docs/CONFIGURATION.md``, section ``[sandbox]``, lists where the preview and
      ``serve`` then differ, and why a ``db_lookup``/``fhir_lookup`` Handler is not one of them.

    Reliability-core + read ONCE at engine construction (a ``/config/reload`` does NOT re-read it —
    **restart to change**, exactly like ``claim_mode``)."""

    # off (default, byte-identical, no subprocess — and the supported escape for a Handler needing
    # live enrichment) | subprocess (persistent per-inbound worker child) | isolated (that worker,
    # with db_lookup/fhir_lookup brokered through the engine; ADR 0147). Any other value refuses to
    # load. ENGINE-WIDE, not per connection: one policy is rendered for the whole graph.
    mode: Literal["off", "subprocess", "isolated"] = Field(default="off")
    # Authoritative wall-clock cap (seconds) per Router/Handler call on EVERY platform: the parent
    # kills a worker that overruns it, so a pathological busy-loop can never wedge intake. Floor > 0.
    # There is no RLIMIT_CPU, so CPU spent outside a call has no bound (ADR 0087, 2026-10-07).
    wall_seconds: float = Field(default=5.0, gt=0)
    # POSIX-only memory cap (MiB) inside the child (no-op on Windows). None disables it. On Linux it is
    # HEADROOM above the loaded graph: RLIMIT_DATA at the worker's VmData after load_config, plus this,
    # with MALLOC_ARENA_MAX=2 so thread arenas cannot keep spending it.
    # Elsewhere on POSIX it is an absolute RLIMIT_AS cap. A call that hits it fails, for the
    # [delivery] internal_error policy to handle (dead-letter under the default continue; under stop
    # the inbound's routing or transform halts), and its worker is recycled (ADR 0087, amendment
    # of 2026-10-11).
    mem_mb: int | None = Field(default=512, ge=1)
    # Bound (seconds) on the one-time child bootstrap (config load + guard install) before start fails.
    startup_seconds: float = Field(default=30.0, gt=0)
    # Extra environment variable NAMES the worker is given, beyond its allowlist
    # (messagefoundry/childenv.py). The worker loads the config again under that allowlist, so a
    # config that reads another variable needs it named here, or its worker is refused when the
    # graph it builds differs from the engine's. Names only, and never a MEFOR_* name or another
    # of the engine's own: see _checked_pass_environment.
    pass_environment: tuple[str, ...] = ()

    @field_validator("pass_environment", mode="before")
    @classmethod
    def _split_pass_environment(cls, v: object) -> object:
        return _split_address_list(v)

    @field_validator("pass_environment")
    @classmethod
    def _pass_environment_names(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return _checked_pass_environment(v, "sandbox.pass_environment", "a worker")


class DiagnosticsSettings(_Section):
    """``[diagnostics]`` — the Corepoint-style event log (#46). The two event-log master switches are
    **on by default** and safe to be: ``connection_events`` writes only metadata (connection name,
    peer IP, a scrubbed reason — never a frame or body), and ``response_sent`` always stores the
    non-PHI ACK disposition metadata while storing the AA-ACK *body* only when the store is encrypted
    (else NULL). A per-connection ``capture_connection_errors`` / ``capture_ack`` flag overrides the
    matching master switch for one connection (``None`` = inherit).

    ``audit_all_authz`` is a third default-on switch and is NOT one of those two: it governs the
    tamper-evident ``audit_log`` rather than the event log, and no per-connection flag overrides it."""

    # Master switch for the connection/transport event log: inbound lifecycle (established/closed) +
    # pre-ingress failures (allowlist/capacity/oversize/peer-reset/framing) + outbound lane transitions
    # (connection_lost/restored). Metadata-only; written off the hot path by a drain task.
    connection_events: bool = True
    # Master switch for "Response Sent" — the ACK/NAK the engine returns to an inbound sender. Always
    # captures the disposition metadata (ack_code/phase/outcome); the AA body is stored only on an
    # encrypted store, and every NAK body is NULL (the offending field value is never persisted).
    response_sent: bool = True
    # Verbosity of the per-message `message_events` disposition log (#63). This governs how many rows
    # the store writes to the `message_events` table — it does NOT touch the messages/queue disposition
    # rows (count-and-log is separate) or the tamper-evident `audit_log` chain.
    #   "all"    — record every event (the default; unchanged behavior).
    #   "errors" — drop routine success events (received/delivered/replayed); keep the compliance floor.
    #   "off"    — keep ONLY the compliance floor.
    # COMPLIANCE FLOOR (retained at EVERY level, even "off"): at least `viewed` (a PHI-access record —
    # the HIPAA message-view trail must never be dropped) and the terminal failure events
    # `dead`/`error`/`failed`. The full set is `_AUDIT_FLOOR_EVENTS` in store/store.py, and
    # docs/PHI.md section 7 row 6 lists it.
    message_events: Literal["all", "errors", "off"] = "all"
    # ASVS 16.3.2 (BACKLOG #244; default flipped ON by BACKLOG #1277). Audit EVERY authorization GRANT,
    # not just the sensitive/state-changing set. Setting it false narrows the trail back to that set
    # (state-change/config/user-mgmt), which cannot answer the question an audit trail exists to answer
    # — what did this account actually reach — because the read rows were never written and cannot be
    # reconstructed after the fact. PHI-view grants stay excluded at EITHER value: the PHI-access audit
    # path already records those, and a grant row there would be a double. Threaded onto app.state by
    # create_app (api/security.py `_audit_all_authz`).
    #
    # THE OFF DEFAULT NAMED THE WRONG SURFACE, AND THIS IS THE ONE PLACE THAT RECORD LIVES (SDS-3.5).
    # This comment used to read "console polling + the /ws/stats feed". The browser console is
    # server-rendered in-process, calls engine functions directly, and gates on its own cookie-world
    # `require_ui`, which records DENIALS only — it never traverses require(), so no console page view
    # can write a grant row. authorize_ws runs once per CONNECTION rather than per message, so the
    # stats feed writes one row per connect.
    #
    # VOLUME MOVES; IT DOES NOT VANISH. The JSON API is the surface that changes. Measured at
    # 3585fe555: 33 GET routes in api/app.py traverse require() (22 directly, 11 via
    # require_phi_read/require_step_up, which wrap it), of which 30 newly write a row per authenticated
    # request — the other 3 ask only for a PHI-view permission and stay silent — and auth_routes.py
    # adds 9 more. The ceiling is ONE row per request per require() dependency, because
    # _grant_audit_permission returns a single permission. So the growth is bounded by JSON-API client
    # polling cadence (the harness polls /stats), not by console page views. Nothing prunes the chain:
    # `[retention].audit_days` is reserved and unenforced by design. The size signals that warn and
    # never delete include `[retention].audit_log_warn_rows`, on by default since BACKLOG #1421,
    # which measures this table, and `[retention].max_db_mb`, off by default, the whole store.
    #
    # THE COST IS A COMMIT, NOT JUST A ROW, and that is the half a storage estimate misses. `require()`
    # AWAITS `record_audit` before the route body runs, and `record_audit` takes the store's write lock,
    # reads the chain head, INSERTs, and commits STANDALONE — audit is explicitly excluded from the ADR
    # 0055 group committer (store.py, `_GroupCommitter`: "claim*/reference-snapshot/audit stay
    # STANDALONE"), so there is no batching lever to soften it. That puts one extra commit on the same
    # lock the staged-pipeline handoffs use, per authenticated request. If it proves too high the answer
    # is a rate or sampling bound on read grants, or enrolling audit in group-commit — not an off switch
    # on the whole trail.
    audit_all_authz: bool = True


class EnvironmentsSettings(_Section):
    """Where the per-environment **values** (``env()`` lookups in the message graph) live.

    The ACTIVE environment is the single cross-cutting selector ``[ai].environment`` (a free-form
    name, ADR 0017); this section only locates the value files. Each environment has a ``<env>.toml``
    flat table under ``dir`` for non-secret values (versioned), overlaid by ``MEFOR_VALUE_<KEY>`` env
    vars for secrets. See docs/CONFIGURATION.md."""

    dir: str = "environments"  # directory of <env>.toml value files, relative to base_dir (below)
    # Anchor that ``dir`` (and thus ``environments/<env>.toml``) resolves against. Empty (default) =
    # the process working directory — the original behavior, so an existing deployment is unchanged.
    # Set it to the config-repo root (a standalone config repo keeps environments/ at its root, a
    # sibling of the --config dir) so env-value resolution no longer depends on where serve was
    # launched — important under NSSM, whose working dir is rarely the repo. A relative value is taken
    # against the working dir; an absolute value is used as-is (on Windows it must be drive-qualified,
    # e.g. C:/repo — a leading-slash "/repo" is drive-relative and still inherits the launch drive).
    # Overridable per run via ``serve --project-root``. See resolve_values_base_dir + docs/CONFIGURATION.md.
    base_dir: str = ""


class LogFormat(str, Enum):  # noqa: UP042
    TEXT = "text"  # human-readable (the default; stdout unchanged)
    JSON = "json"  # one JSON object per line — structured for a log shipper / SIEM


class LogWriteFailurePolicy(str, Enum):  # noqa: UP042
    """What the engine does when an application-log sink is unwritable AND its replacement is too."""

    # Fail-closed (the default): stop every connection this process owns. Never fires on a first
    # failure — only when the rolled replacement is unwritable as well (#122 stage 2, ADR 0162).
    STOP = "stop"
    # Alert + roll, but keep running. The documented opt-out; an operator choosing it accepts that
    # messages can be processed with no application-log record of the processing.
    CONTINUE = "continue"


class SyslogProtocol(str, Enum):  # noqa: UP042
    # RFC 5426; fire-and-forget, never blocks the engine (the default). One unframed record per
    # datagram.
    UDP = "udp"
    # RFC 6587 octet counting (BACKLOG #5924; docs/CONFIGURATION.md forward_protocol states the
    # framing); connection-oriented (down-at-startup skipped; runtime stall bounded by a socket
    # timeout so a wedged collector can't block the event loop — synchronous send).
    TCP = "tcp"
    # RFC 5425 octet-counted frames, the same as tcp, over an ssl-wrapped TCP socket (native, no
    # local agent needed — ADR 0080). Same
    # down-at-startup-skipped + bounded-timeout posture as tcp; the handshake is also bounded so a
    # collector that stalls TLS can't block the event loop. Requires a CA trust anchor unless
    # verification is explicitly disabled (see LoggingSettings.forward_tls_*).
    TLS = "tls"


class LoggingSettings(_Section):
    """``[logging]`` — log level, stdout rendering, and optional off-box forwarding (sec-offbox-log).

    PHI redaction + control-char scrubbing are applied to **every** sink (stdout and the forwarder) by
    ``logging_setup.configure_logging``, so structured output and off-box shipping never weaken the
    "never log full PHI bodies" guarantee (docs/PHI.md §7)."""

    level: str = "INFO"
    # stdout rendering: "text" (default, unchanged) or "json" (one JSON object per line, friendlier to
    # a log shipper tailing NSSM's captured stdout).
    format: LogFormat = LogFormat.TEXT
    # Optional directory NSSM (or another supervisor) rotates the engine's captured stdout/stderr into.
    # The engine writes no log FILE of its own unless `file` below is set (opt-in, #122), but if an
    # operator tells us where the supervisor parks them, GET /status meters that directory's total bytes
    # + filesystem free space alongside the DB metrics (#50). None (the default) = stdout-only, no
    # metering. Other code reads the files' contents; docs/CONFIGURATION.md, the [logging] log_dir
    # row, says which.
    log_dir: str | None = None

    # --- Engine-managed application log file + fail-closed write guard (#122, ADR 0162) ----------
    # OPT-IN second sink the ENGINE owns end to end: it opens it, it size-rotates it (file_max_bytes /
    # file_backup_count) and it rolls it aside on a write failure. None (the default) = stdout-only,
    # byte-identical to before, and NSSM stays the sole rotation owner of the captured stdout files.
    # ONE FILE, ONE OWNER: the validator below refuses a `file` inside `log_dir` (the supervisor's
    # rotation territory) — two rotation owners renaming one file is how a log gets shredded. See
    # docs/SERVICE.md "Who owns which log file".
    file: str | None = None
    file_max_bytes: int = 50_000_000  # size-rotate at ~50 MB (0 = never rotate on size)
    file_backup_count: int = 5  # keep app.log.1 .. app.log.N alongside the live file
    # THE FAIL-CLOSED CONTROL (#122). "stop" (default): when a log sink cannot be written AND the
    # replacement rolled into its place cannot be written either, every connection this PROCESS owns
    # stops — an engine that cannot log must not keep processing (CLAUDE.md §1 count-and-log). A first
    # failure alone NEVER stops anything; the roll absorbs the transient. "continue" is the documented
    # opt-out for an operator who would rather run blind than stop a feed; it still alerts and still
    # rolls, it just does not stop.
    on_write_failure: LogWriteFailurePolicy = LogWriteFailurePolicy.STOP

    # --- Off-box forwarding to a syslog/SIEM collector (ASVS 16.x; ADR 0080) ----------
    # Ship a copy of every log record to a remote syslog collector so log evidence survives a host
    # compromise (the local audit_log is tamper-evident, but lives on the same host). PHI redaction
    # applies to the forwarded stream exactly as to stdout. The forwarder never blocks the engine
    # indefinitely: UDP is fire-and-forget; the send runs on the forwarder's own thread, bounded by a
    # socket timeout. With the on-disk spool below (the default), a TCP/TLS collector unreachable at
    # startup is retried and a refused record is kept on disk; with the spool off, the collector is
    # skipped at startup (warns) and a refused record is dropped (BACKLOG #1966).
    #
    # Default-on-when-configured (ADR 0080): None (the default) is DERIVED by the model validator to
    # (forward_host is not None) — so pointing forward_host at a collector turns forwarding ON by
    # default, forward_enabled=false is the explicit opt-out, and NO collector leaves it OFF (byte-
    # identical to the pre-0080 stdout-only default). A literal True default is impossible: it would
    # trip the forward_enabled-requires-host rule on an unconfigured engine.
    forward_enabled: bool | None = None
    forward_host: str | None = None
    forward_port: int = 514
    forward_protocol: SyslogProtocol = SyslogProtocol.UDP
    # Wire format sent off-box, independent of the stdout `format`. JSON is the SIEM-friendly default and
    # guarantees one record per line; "text" framing is best-effort (a multi-line traceback spans lines).
    forward_format: LogFormat = LogFormat.JSON
    # --- Native TLS-syslog (forward_protocol="tls"; RFC 5425, ADR 0080) ----------
    # PEM trust anchor for the collector's certificate. With protocol="tls" and verification on this is
    # REQUIRED (the validator enforces it): only this CA is trusted (system roots are NOT loaded), so an
    # on-prem SIEM's private/self-signed cert is anchored explicitly instead of silently trusting the
    # public CA bundle (which any public-CA cert could exploit to impersonate the collector).
    forward_tls_ca_file: str | None = None
    # Verify + hostname-check the collector's certificate (secure default). forward_tls_verify=false is
    # the documented INSECURE opt-out (CERT_NONE, no CA file needed) — a lab / pinned-network only.
    forward_tls_verify: bool = True
    # Optional client cert (PEM cert+key chain) for mutual TLS to the collector. None = no client auth.
    forward_tls_client_cert: str | None = None
    # Optional PEM file of CRLs checked against the COLLECTOR's certificate (BACKLOG
    # #299). The syslog forwarder builds its own context and resolves no trust anchor, so
    # [tls].crl_file never reaches it -- this is its own knob rather than a silent inheritance, which
    # would be the per-hop scoping error that item warns about. Applies only with
    # forward_tls_verify=true: the opt-out arm is CERT_NONE, where there is no chain to check against,
    # so the load refuses it there and on any forward_protocol but "tls" (BACKLOG #5316).
    # Same fail-closed refusals as every other CRL: absent, unloadable or past nextUpdate refuses at
    # startup rather than at the first collector handshake.
    forward_tls_crl_file: str | None = None
    # Per-hop insecure-forwarding attestation (#200, ADR 0092 shape — the [logging] sibling of a
    # connection's `tls_hop_attested`). The off-box forwarder ships a copy of the log and audit lines
    # it is handed (the audit tee is best-effort; docs/SECURITY.md names the committed rows it misses)
    # after the same BEST-EFFORT redaction as stdout (a single-token identifier can survive it), but
    # the default `forward_protocol = "udp"` puts that evidence stream (usernames,
    # message ids, connection names, IPs, the audit chain) on the wire in the clear, and it was the ONE
    # egress path with no posture gate at all. It is now decided by the same shared authority the
    # transports use (see `forward_hop_disposition`): a plaintext / unverified-TLS collector hop is
    # REFUSED under [security].enforcement = enforce, on any tier, unless the operator ATTESTS it —
    # the acknowledged opt-out, replacing a silent default. That hop check always allows loopback.
    # It is not the only forwarding gate: under enforce, `forwarding_gate_refusal` (BACKLOG #1966)
    # also refuses a loopback collector and any hop that is not verified TLS, and this attestation
    # does not clear it. So the ADR 0080 "point tcp/udp at 127.0.0.1 and let a local rsyslog/Vector
    # agent add TLS" deployment now starts only under enforcement = warn.
    forward_hop_attested: bool = False
    forward_hop_attested_reason: str | None = None
    # --- On-disk spool behind the forwarder (BACKLOG #1966, ADR 0200) ----------
    # Records the collector does not take (down, backing off, or still queued at shutdown) are kept
    # here, in order, and sent when it answers again. None (the default) puts it at
    # `<dir of [store].path>/log-spool/<engine or shard id>`, so each engine shard gets its own, and
    # the `supervise` process takes `log-spool/supervisor` beside them (BACKLOG #2356). It
    # holds only text the filters already processed (they run before the hand-off queue). That
    # redaction is best-effort, so the spool may still hold PHI: PL-1 like the app log.
    forward_spool_dir: str | None = None
    # Cap on the spool's size on disk, in bytes. When full, the NEWEST record is dropped and the drop
    # reported, which keeps the oldest evidence. 0 turns the spool off (the pre-#1966 behaviour).
    forward_spool_max_bytes: int = Field(default=100_000_000, ge=0)
    # --- Startup clock-sync gate (ASVS 16.2.2; ADR 0080) ----------
    # Cross-host log/audit correlation assumes the engine host's clock tracks a reference. This gate is
    # OPT-IN because the engine cannot verify sync without an operator-chosen peer (default = a NO-OP,
    # byte-identical startup). With require_time_sync + ntp_peer set, serve() runs a bounded SNTP probe
    # before listeners start and WARNS loudly on skew (or an unreachable peer); with time_sync_fail_closed
    # it REFUSES to start instead. See __main__.serve + logging_setup.query_sntp_offset.
    require_time_sync: bool = False
    ntp_peer: str | None = (
        None  # NTP/SNTP host to compare the local clock against (required if the above)
    )
    time_sync_max_skew_seconds: float = 2.0  # |local - peer| above this is "skewed"
    time_sync_fail_closed: bool = (
        False  # refuse to start on skew / unreachable peer (further opt-in)
    )

    @model_validator(mode="before")
    @classmethod
    def _refuse_renamed_file_keys(cls, data: Any) -> Any:
        """Refuse the legacy planned spellings instead of silently ignoring them.

        ``[logging]`` is pydantic ``extra="ignore"`` and CONFIGURATION.md carried ``max_bytes`` /
        ``backups`` as accepted-but-ignored *planned* keys while the engine-managed file was unbuilt.
        Now that the sink is real, ignoring them would hand an operator the 50 MB / 5-backup defaults
        while their config said otherwise — a control that reports success while doing something
        else. ``mode="before"`` because ``extra="ignore"`` drops them before any field validator
        could see them.

        **WHICH LAYER ACTUALLY REFUSES DEPENDS ON WHERE THE KEY CAME FROM, and this validator is not
        the one an operator meets first.** :func:`_reject_unknown_file_keys` refuses an unrecognized
        key in the TOML **file** before any model is built, so a file carrying either spelling never
        reaches here. Measured: ``[logging].max_bytes`` in a file is refused by the loader *and*
        suggested onward as ``file_max_bytes``, while ``[logging].backups`` is refused naming no
        replacement — the loader's nearest-name heuristic does not reach ``file_backup_count``.

        **The layer this one covers is ENV, which the file refusal deliberately does not.**
        ``_env_overrides`` scrapes ``MEFOR_LOGGING_*`` straight into the section dict. Measured:
        ``MEFOR_LOGGING_MAX_BYTES`` and ``MEFOR_LOGGING_BACKUPS`` each reach this validator and are
        refused naming their replacement. Since vault BACKLOG #2600 the loader has an unknown-key
        refusal for the environment too (:func:`_reject_unknown_env_keys`, which states what it
        spares). It spares these two, so they keep the message that names the replacement."""
        if isinstance(data, dict):
            for legacy, actual in _RENAMED_LOGGING_KEYS.items():
                if legacy in data:
                    raise ValueError(
                        f"[logging].{legacy} is not a setting — the engine-managed application-log "
                        f"file uses [logging].{actual} (BACKLOG #122, ADR 0162)"
                    )
        return data

    @field_validator("level")
    @classmethod
    def _normalize_level(cls, value: str) -> str:
        upper = value.upper()
        if upper not in LOG_LEVELS:
            raise ValueError(f"invalid log level {value!r}; expected one of {'/'.join(LOG_LEVELS)}")
        return upper

    @field_validator("forward_port")
    @classmethod
    def _check_forward_port(cls, value: int) -> int:
        if not 1 <= value <= 65535:
            raise ValueError("[logging].forward_port must be between 1 and 65535")
        return value

    @field_validator("forward_host")
    @classmethod
    def _check_forward_host(cls, value: str | None) -> str | None:
        # Vault BACKLOG #2375. Before this, such text raised out of the #1966 gate, or passed it
        # and then raised out of the forwarder's own socket call, so the start died with a
        # traceback either way.
        checked = _checked_host_text(value, "[logging].forward_host")
        if checked is not None and host_is_bracketed(checked):
            # BACKLOG #5915 step 8, a fail-closed tightening: no [egress].allowed_syslog entry can
            # match a bracketed collector, and resolvers disagree on it. Refused, not stripped, so
            # the setting, the allowlist check and the dialled host are one address.
            raise ValueError(
                bracketed_host_refusal(
                    "[logging].forward_host",
                    ", and keep the brackets for the [egress].allowed_syslog entry that admits "
                    "it, such as '[::1]:6514'",
                )
            )
        return checked

    @field_validator("ntp_peer")
    @classmethod
    def _check_ntp_peer(cls, value: str | None) -> str | None:
        # The time-sync probe hands this text to the socket layer, and its caller catches OSError
        # only. A NUL, or non-ASCII text the encoding refuses, raised TypeError there, so a
        # require_time_sync start died with a traceback (measured). ASCII text with a bad label is
        # a gaierror, which that caller already warns on or refuses cleanly, so it is left to it.
        return _checked_host_text(value, "[logging].ntp_peer", ascii_too=False)

    @field_validator("forward_tls_ca_file", "forward_tls_client_cert")
    @classmethod
    def _forward_tls_file_not_blank(cls, value: str | None, info: ValidationInfo) -> str | None:
        # A blank path names no file, but it is not None, so it counted as set: the protocol and
        # verify checks below refused it under the wrong cause, and a blank client certificate under
        # tls failed only when the forwarder built its context (BACKLOG #8269).
        if value is not None and not value.strip():
            raise ValueError(
                f"[logging].{info.field_name} is blank, which names no file; set a PEM path, or "
                "remove the setting"
            )
        return value

    @field_validator("forward_tls_crl_file")
    @classmethod
    def _forward_tls_crl_file_exists(cls, value: str | None) -> str | None:
        return _refuse_a_missing_crl_file(value, "[logging].forward_tls_crl_file")

    @field_validator("time_sync_max_skew_seconds")
    @classmethod
    def _check_skew_threshold(cls, value: float) -> float:
        # NaN passes `value <= 0` and no offset compares above it, and infinity is above every
        # offset, so either would leave the skew warning and the fail-closed refusal unable to fire
        # (BACKLOG #5317).
        if not math.isfinite(value) or value <= 0:
            raise ValueError("[logging].time_sync_max_skew_seconds must be a finite number > 0")
        return value

    @model_validator(mode="after")
    def _resolve_forwarding(self) -> LoggingSettings:
        # Default-on-when-configured: an unset forward_enabled follows whether a collector is named.
        if self.forward_enabled is None:
            self.forward_enabled = self.forward_host is not None
        if self.forward_enabled and not self.forward_host:
            raise ValueError(
                "[logging].forward_enabled requires [logging].forward_host (the syslog/SIEM collector)"
            )
        if self.forward_enabled and _is_limited_broadcast(self.forward_host or ""):
            raise ValueError(
                "[logging].forward_host is the broadcast address, which names no collector"
            )
        # Native TLS-syslog: verifying the collector needs an explicit CA anchor (see forward_tls_ca_file
        # above). Only enforced when forwarding is actually on and verification is not opted out.
        if (
            self.forward_enabled
            and self.forward_protocol is SyslogProtocol.TLS
            and self.forward_tls_verify
            and not self.forward_tls_ca_file
        ):
            raise ValueError(
                "[logging].forward_protocol='tls' with certificate verification requires "
                "[logging].forward_tls_ca_file (a PEM trust anchor for the collector); set "
                "[logging].forward_tls_verify=false to accept an unverified server (insecure; "
                "a forward_tls_crl_file must then be removed, since nothing would check it)"
            )
        # The TLS-only settings, refused where the forwarder's own protocol or verify setting means
        # they could never take effect (BACKLOG #5316): a declared mTLS or revocation check for the
        # SIEM hop would otherwise load and stay silently inactive. udp and tcp read none of the
        # three. On the verify-off arm (CERT_NONE) the CA and the CRL have no chain to act on, but
        # the client certificate is still loaded and presented to the collector
        # (logging_setup._build_tls_context), so it is not refused there. A disabled forwarder is
        # not what this check keys on: it refuses only on the protocol and verify settings.
        for name, value, needs_verify in (
            ("forward_tls_ca_file", self.forward_tls_ca_file, True),
            ("forward_tls_client_cert", self.forward_tls_client_cert, False),
            ("forward_tls_crl_file", self.forward_tls_crl_file, True),
        ):
            if value is None:
                continue
            if self.forward_protocol is not SyslogProtocol.TLS:
                raise ValueError(
                    f"[logging].{name} applies only to forward_protocol='tls', and it is "
                    f"{self.forward_protocol.value!r}, so the setting would do nothing; remove "
                    "it, or set [logging].forward_protocol='tls'"
                )
            if needs_verify and not self.forward_tls_verify:
                raise ValueError(
                    f"[logging].{name} applies only with forward_tls_verify=true, and it is "
                    "false, so no certificate chain is checked and the setting would do nothing; "
                    "remove it, or turn [logging].forward_tls_verify on"
                )
        # The attestation pair is validated by the SAME shared rule connection-level tls_hop_attested
        # uses (a reason without the flag, or a blank reason, is a config mistake) — never re-forked.
        # Re-raised under the [logging] field names so the operator sees which setting is at fault
        # (the shared helper's message names the connection-level `tls_hop_attested*` pair).
        try:
            _check_hop_attestation(self.forward_hop_attested, self.forward_hop_attested_reason)
        except ValueError as exc:
            raise ValueError(
                f"[logging].forward_hop_attested/forward_hop_attested_reason rejected: {exc}"
            ) from exc
        # Clock-sync gate config coherence (the gate itself runs in serve()).
        if self.require_time_sync and not self.ntp_peer:
            raise ValueError(
                "[logging].require_time_sync needs [logging].ntp_peer (an NTP/SNTP host to compare "
                "the local clock against)"
            )
        if self.time_sync_fail_closed and not self.require_time_sync:
            raise ValueError("[logging].time_sync_fail_closed requires [logging].require_time_sync")
        # ONE FILE, ONE ROTATION OWNER (#122, ADR 0162 §6). `log_dir` is where the SUPERVISOR (NSSM)
        # parks and rotates the captured stdout; `file` is a log the ENGINE opens, rotates and rolls.
        # Putting the engine's file inside the supervisor's directory points two rotators at one
        # directory, and the loser of that race is the log an operator reads after an incident.
        if self.file is not None and self.log_dir is not None:
            engine_file = Path(self.file).expanduser().resolve(strict=False)
            supervisor_dir = Path(self.log_dir).expanduser().resolve(strict=False)
            if engine_file == supervisor_dir or supervisor_dir in engine_file.parents:
                raise ValueError(
                    f"[logging].file ({self.file}) is inside [logging].log_dir ({self.log_dir}), "
                    "which the supervisor (NSSM) rotates. Two rotation owners on one directory "
                    "corrupt the log they are meant to preserve — put the engine-managed file "
                    "somewhere the supervisor does not rotate (docs/SERVICE.md)"
                )
        if self.file_max_bytes < 0:
            raise ValueError("[logging].file_max_bytes must be >= 0 (0 = never rotate on size)")
        if self.file_backup_count < 0:
            raise ValueError("[logging].file_backup_count must be >= 0")
        return self


class ReferenceSettings(_Section):
    """``[reference]`` — managed, versioned, read-only lookup snapshots (ADR 0006 Tier 1).

    Enforced by the engine's :class:`~messagefoundry.pipeline.reference_sync.ReferenceSyncRunner`.
    Reference sets are declared in wiring modules with ``Reference(name, source=…)`` and materialized
    OFF the message path; a transform reads them purely via ``reference("name").get(key)``. The runner
    is a no-op when no sets are declared, so these defaults are safe for an existing deployment."""

    # Base cadence (seconds) the sync loop ticks at; each set re-materializes when its own
    # refresh_seconds is due. Must be > 0.
    refresh_interval_seconds: float = 3600.0
    # Sync every declared set once at startup, before inbound listeners begin serving, so a transform's
    # reference(...) resolves on the very first message. Strongly recommended on.
    sync_on_startup: bool = True
    # Reserved freshness guard (seconds; 0 = off): alert/refuse when the active snapshot is older than
    # this. Not enforced in Tier 1 — accepted so a forward-looking file still loads.
    max_staleness_seconds: float = 0.0

    @field_validator("refresh_interval_seconds")
    @classmethod
    def _positive_interval(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("refresh_interval_seconds must be > 0")
        return value

    @field_validator("max_staleness_seconds")
    @classmethod
    def _non_negative_staleness(cls, value: float) -> float:
        if value < 0:
            raise ValueError("max_staleness_seconds must be >= 0 (0 = off)")
        return value


class RetentionSettings(_Section):
    """``[retention]`` — data-retention + SQLite maintenance (PHI.md §8, ASVS 14.2.x).

    Enforced by the engine's :class:`~messagefoundry.pipeline.retention.RetentionRunner`. Every window
    defaults to ``0``/``""`` = keep/off, so an existing deployment is unchanged until an operator opts
    in. A purge **NULLs the PHI *body*** of a message/dead-letter while **keeping the message ROW**
    (counts + disposition + audit stay intact — the Mirth Data-Pruner pattern); it never deletes a
    ``messages`` row, and never touches a body still in flight (at-least-once is preserved). The row
    survives; its PHI *columns* do not. Tiers that carry nothing but PHI and back no count (transform
    state, connection events) are DELETEd outright instead.

    At least three knobs here are default-ON rather than off. ``min_free_disk_mb``, the low-disk storage floor
    (BACKLOG #290), refuses a ``serve`` start and warns at runtime; it never purges anything.
    ``wal_checkpoint_seconds`` truncates the SQLite ``-wal`` file once an hour, so a purged body
    does not outlive the purge there (vault BACKLOG #2619). ``audit_log_warn_rows`` warns while
    ``audit_log`` holds more rows than it (BACKLOG #1421); it never purges anything either.
    """

    # Past N days, null inbound bodies (raw/summary/error/metadata) of fully-resolved messages,
    # keeping the message ROW. `metadata` rides this same window (ASVS 14.2.7) — it is operator-
    # attached PHI (#150 SetMeta), not disposition, so it can never outlive the body.
    # 0 = keep forever.
    messages_days: int = 0
    # Past N days, null the bodies of DEAD (dead-lettered) rows at EVERY stage — their own window
    # because a dead row stays replayable until its body is purged. A dead ingress or routed row
    # carries the whole raw body, so the purge reaches it as well as a dead outbound row (#1188).
    # 0 = keep forever.
    dead_letter_days: int = 0
    # Past N days, DELETE transform-state entries (ADR 0005) last written before the cutoff — keeps the
    # in-memory state cache + table bounded. A simple global age purge; per-namespace policy is a
    # follow-up. 0 = keep forever (the default — state correlation data is opt-in to purge).
    state_max_age_days: int = 0
    # Past N days, DELETE ORPHANED reference snapshots (ADR 0006) — the rows of a set that config no
    # longer declares, whose active version was synced before the cutoff. `reference.value` is PL-2
    # (PHI.md §2) and a snapshot row can be patient-keyed, but until ASVS 14.2.7 it had NO purge path at
    # all: the only thing that ever replaced a snapshot was the next sync's build-new-then-flip, which
    # never comes for a set nobody declares any more. 0 = keep forever.
    #
    # ORPHAN-SCOPED, and the limit is the honest part: a set that IS still declared is never touched
    # however old its `synced_at`, because its snapshot is live data the engine serves. So the normal
    # case — a wired set holding live PHI — remains purged by nothing. That is a stated residual, not a
    # closed cell; do not let a classification table describe this window as covering `reference.value`
    # generally, which would machine-bless a false claim.
    reference_snapshot_days: int = 0
    # Past N days, DELETE the archived copies a File inbound left in its `.processed` directory
    # (`processed_subdir`), keyed on ARCHIVE time: the File source sets each file's mtime to the moment
    # it archives it, so a partner's preserved old mtime cannot age a fresh copy out early. Each copy
    # is the full clear-text inbound payload, a second PL-1 copy beside the stored body, so it is
    # auto-bounded at the body window (owner ruling A2 of 2026-10-08, BACKLOG #1188). One level, regular
    # files only, never through a link; `.error` is NOT swept. Only a running File inbound's directory is
    # swept, and one that overlaps a directory it must not reach is refused (the list is
    # docs/CONFIGURATION.md, `processed_archive_days`). 0 = keep forever, which an enforcing PHI
    # instance refuses unless `allow_unbounded_phi` is set.
    processed_archive_days: int = 0
    # Past N HOURS, DELETE connection_event rows (#46) — the Corepoint-style transport/lifecycle log can
    # be high-volume (a connect-per-message sender, a probe storm), so it has its own short window in
    # HOURS (not days). 0 = inherit the message-body window (messages_days), the ADR 0021 §7.5 default.
    connection_event_retention_hours: int = 0
    # Past N days, DELETE application LOG FILES (``.log``/``.txt``, one level) from the configured
    # ``[logging].log_dir`` (#120). The supervisor (NSSM ``AppRotateBytes``) rotates the engine's daily
    # logs by SIZE but never deletes them by AGE, so the log directory grows unbounded; this bounds it.
    # 0 = keep forever (the default). Metadata only — file content is never read (no PHI). A no-op
    # unless ``[logging].log_dir`` is set.
    app_log_days: int = 0
    # Past N days, GZIP application LOG FILES (``.log``/``.txt``, one level) in ``[logging].log_dir`` to
    # ``<name>.gz`` (#119). NSSM rotates by size but never compresses, so a long-running box carries its
    # whole uncompressed log history; this shrinks it in place instead of deleting it, keeping the tail
    # readable (`gzip -d`) for far longer at the same disk cost. Each file is FREE-SPACE PRECHECKED
    # (skipped, not attempted, when the volume lacks room) and the written archive is INTEGRITY-VALIDATED
    # (decompressed off disk and compared byte-for-byte) *before* the original is removed — a failed
    # validation always leaves the original in place. The archive inherits the source's mtime, so the
    # `app_log_days` delete window still ages it out (that sweep extends to `*.log.gz`/`*.txt.gz`, and
    # to a claimed `*.gz.<pid>-<ns>.mfclaim` the compressor left behind, only while this window is on).
    # Set this SHORTER than `app_log_days` — a longer window compresses nothing,
    # because the delete sweep runs first and has already removed the file.
    # 0 = never compress (the default). A no-op unless ``[logging].log_dir`` is set.
    app_log_compress_days: int = 0
    # Past N days, DELETE saved-search presets (ADR 0136) whose `updated_at` is before the cutoff. The
    # stored `criteria` is the operator's own content/field_value needle — PHI-SHAPED by construction
    # (PHI.md §2, PL-2) and encrypted at rest — and until now no purge touched it (ASVS 14.2.7). The
    # whole ROW is DELETEd, not blanked: a preset's entire payload IS its criteria, so nulling would
    # leave the console listing a recallable-but-broken preset; and unlike `messages` it backs no count
    # and carries no disposition, so count-and-log does not reach it (the same reasoning that already
    # lets state/connection_event rows be DELETEd).
    #
    # The window keys on LAST-USED (#306): the cutoff is compared against the LATER of `updated_at` (a
    # save) and `last_used_at` (a recall), so a preset an operator runs daily but never re-saves is
    # KEPT. A row that predates the `last_used_at` column ages out on `updated_at` alone. The default is
    # still keep-forever rather than an inherited window — turning this on is an explicit, informed
    # choice, and nothing is deleted on upgrade.
    # 0 = keep forever (the default — byte-identical on upgrade; nothing is deleted until an operator
    # sets a window).
    search_preset_days: int = 0
    # Audit-log retention. RESERVED / not enforced. The rationale is the AUDIT-RETENTION REQUIREMENT
    # (45 CFR 164.316(b)(2)(i), ~6 years) -- not chain-breakage, which this comment used to give as
    # the reason. Whether a delete breaks the chain depends on WHICH rows go. Measured 2026-09-03,
    # BACKLOG #1421. The reasoning is stated in ONE place -- the `audit_days` row in
    # docs/CONFIGURATION.md, which also carries the contract an archive-first purge has to meet --
    # so read it there rather than restating it here; four copies of it are how the records drifted
    # apart. Archive-first pruning is a tracked follow-up. Accepted (not rejected) so a
    # forward-looking file still loads.
    audit_days: int = 0
    # Warn (WARNING log + AlertSink storage_threshold) when the DB file (+ -wal/-shm) exceeds this
    # many MB. 0 = off. Advisory only — never auto-deletes.
    max_db_mb: int = 0
    # Low-disk storage floor (BACKLOG #290, ASVS 15.2.2), in MiB of FREE space on the volume that holds
    # the SQLite store file. DEFAULT-ON at 1024 MiB (1 GiB, the DR-backup preflight's low-space line),
    # per owner ruling 2026-09-27. `serve` REFUSES TO START (exit 2) when free space is below it, and
    # the periodic retention pass logs a WARNING while free space stays below it. At runtime the engine
    # also PAUSES INTAKE below it (slice 2, pipeline/intake_bound.py) and resumes at the floor plus a
    # tenth: the same pause as [inbound].max_staged_depth, which says how sources honour it. It never
    # drops, NAKs or deletes anything: a full disk is what would. One number drives both, so the runtime WARNING
    # starts at the same line a restart would be refused at; it is not an earlier notice.
    # SQLite only: on SQL Server and Postgres the store's disk is not this process's to stat, so serve
    # logs one INFO line and skips it. 0 = off. Unlike `max_db_mb` this measures the VOLUME, not the
    # store's own size, so the two do not overlap.
    min_free_disk_mb: int = 1024
    # Audit-log growth warning (BACKLOG #1421), in ROWS of `audit_log`. DEFAULT-ON at 4,000,000. Each
    # retention pass reads the newest row's sequence number (the row count on an intact chain) and
    # logs one WARNING while it is above this. It never deletes, drops or seals anything, and it
    # writes no audit row of its own. It exists because nothing bounds audit_log -- `audit_days`
    # above is unenforced, and the grant trail writes one row per authenticated request -- while
    # `max_db_mb` ships 0, so on stock settings nothing warned. ROWS, not bytes, because the newest
    # sequence number is one cheap index seek on all three backends and is the unit the grant trail
    # grows in. The 4,000,000 default is a seat decision under owner delegation
    # 2026-10-08, not an owner ruling: no precedent in the tree fixes one. It is about 1.1 GB of
    # SQLite at the ~270 bytes a grant row measured on 2026-10-11. docs/CONFIGURATION.md says how to
    # size it. 0 = off.
    audit_log_warn_rows: int = 4_000_000
    # How often the purge/maintenance loop runs a pass (seconds).
    purge_interval_seconds: float = 3600.0
    # Maximum wall-clock seconds one maintenance pass may spend (#121, ADR 0137). A BETWEEN-PHASE soft
    # cap: `run_once` checks the elapsed monotonic time before each phase and, once this is reached, SKIPS
    # the remaining phases (marking the pass `capped`) so a long pass can't run unbounded into the next
    # maintenance window — the skipped tail re-runs next interval (a skipped WAL-checkpoint/VACUUM does NOT
    # advance its last-run marker). Checked only BETWEEN phases, never inside one, so a running VACUUM is
    # non-interruptible. 0 = off (the default — no cap, byte-identical to the pre-#121 pass); recommend
    # ~14400 (4h, the Corepoint default off-peak ceiling) when enabled.
    max_pass_seconds: float = 0.0
    # PRAGMA wal_checkpoint(TRUNCATE) cadence in seconds (SQLite). Default 3600, ON (vault BACKLOG
    # #2619): SQLite's own auto-checkpoint reuses the -wal file but never shrinks it, so frames that
    # still hold a purged body stay on disk past the write point. TRUNCATE empties the file, and the
    # pass runs it after its purges. 0 = off — rely on auto-checkpoint. Evaluated once per purge
    # pass, so a value below purge_interval_seconds is effectively rounded up to it.
    wal_checkpoint_seconds: float = 3600.0
    # Daily local clock time "HH:MM" at which to run VACUUM (SQLite; reclaims space freed by purges).
    # "" = off. A daily off-peak time, not a cron expression, to avoid a new dependency — VACUUM holds
    # a write lock on the whole DB while it runs, so it is off by default and meant for a quiet window.
    vacuum_at: str = ""
    # Secure-by-default opt-out (#186a, ASVS 14.2.4): `serve` refuses to start under
    # [security].enforcement=enforce (warns under enforcement = warn) when an auto-bounded PHI window
    # is unbounded — `messages_days`, `dead_letter_days`, `reference_snapshot_days` and
    # `processed_archive_days` (`auto_bounded_windows()` is the list; the first two keep FULL raw
    # message bodies until purged, the third covers orphaned reference snapshots only, the fourth the
    # File source's `.processed` copies) — so PHI does not
    # accumulate without bound. Unless this override is set, an UNSET window is auto-bounded to 30
    # days, so only an explicit 0 trips the gate. Setting this true is the explicit override that
    # lets an instance run with unbounded (keep-forever) retention; docs/SECURITY-LOOSENING.md says
    # what each dial records. Operators write it as
    # [security].allow_keeping_phi_indefinitely; the [retention] spelling is refused at load. Off by
    # default. No instance is exempt: every instance carries patient data since BACKLOG #1279
    # (ADR 0186). See messagefoundry/__main__.py.
    allow_unbounded_phi: bool = False

    @field_validator(
        "messages_days",
        "dead_letter_days",
        "audit_days",
        "max_db_mb",
        "min_free_disk_mb",
        "audit_log_warn_rows",
        "state_max_age_days",
        "connection_event_retention_hours",
        "app_log_days",
        "app_log_compress_days",
        "search_preset_days",
        "reference_snapshot_days",
        "processed_archive_days",
    )
    @classmethod
    def _non_negative_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("retention windows/thresholds must be >= 0 (0 = keep/off)")
        return value

    @field_validator("purge_interval_seconds")
    @classmethod
    def _positive_interval(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("purge_interval_seconds must be > 0")
        return value

    @field_validator("wal_checkpoint_seconds")
    @classmethod
    def _non_negative_wal(cls, value: float) -> float:
        if value < 0:
            raise ValueError("wal_checkpoint_seconds must be >= 0 (0 = off)")
        return value

    @field_validator("max_pass_seconds")
    @classmethod
    def _non_negative_max_pass(cls, value: float) -> float:
        if value < 0:
            raise ValueError("max_pass_seconds must be >= 0 (0 = off, no cap)")
        return value

    @field_validator("vacuum_at")
    @classmethod
    def _valid_clock_time(cls, value: str) -> str:
        value = value.strip()
        if value and cls._parse_clock(value) is None:
            raise ValueError(setting_must_be("[retention].vacuum_at", "empty or 'HH:MM' (24h)"))
        return value

    @staticmethod
    def _parse_clock(value: str) -> tuple[int, int] | None:
        m = re.fullmatch(r"(\d{1,2}):(\d{2})", value.strip())
        if not m:
            return None
        hour, minute = int(m.group(1)), int(m.group(2))
        if 0 <= hour <= 23 and 0 <= minute <= 59:
            return hour, minute
        return None

    def vacuum_time(self) -> tuple[int, int] | None:
        """The configured daily VACUUM time as ``(hour, minute)`` local, or ``None`` when disabled."""
        return self._parse_clock(self.vacuum_at) if self.vacuum_at else None


def is_ldaps_address(server: str) -> bool:
    """Whether an ``[auth].ad_server`` value names an LDAPS endpoint (vault BACKLOG #2354).

    The scheme ``ldaps://`` and nothing looser. A bare host such as ``ldapsrv01.corp.example`` starts
    with ``ldaps`` too, but ldap3 dials it on 389 with no TLS, so a prefix test without ``://`` would
    take a cleartext bind for an encrypted one. ``AuthSettings`` and ``LdapAuthenticator`` both read
    this, so the settings refusal and the TLS the authenticator builds agree on what is plain.
    Surrounding whitespace is ignored, because ldap3 strips it before it reads the scheme."""
    return server.strip().lower().startswith("ldaps://")


def split_kerberos_spn(spn: str) -> tuple[str, str]:
    """Split ``[auth].kerberos_spn`` into ``(service, hostname)`` for pyspnego (BACKLOG #275).

    pyspnego builds the acceptor SPN itself as ``"<service>/<hostname>"``, and its ``hostname``
    defaults to ``"unspecified"``. So passing the whole ``HTTP/host`` value as ``service=`` yields
    ``HTTP/host/unspecified``, which names no account. The value must be split once, here.

    Accepts exactly ``SERVICE/host`` with both halves non-empty. A realm suffix (``HTTP/host@REALM``)
    is refused rather than passed through: no lab has confirmed that form works on either provider,
    and the host's own domain supplies the realm. The ``ValueError`` text never repeats the value.
    """
    if any(ch.isspace() or not ch.isprintable() for ch in spn):
        raise ValueError(
            "kerberos_spn must not contain whitespace or control characters; use the form "
            "SERVICE/host"
        )
    if "@" in spn:
        raise ValueError(
            "kerberos_spn must not carry a realm suffix (@REALM); use the form SERVICE/host, "
            "e.g. HTTP/host.example.com -- the host's own domain supplies the realm"
        )
    service, sep, hostname = spn.partition("/")
    if not sep or not service or not hostname or "/" in hostname:
        raise ValueError(
            "kerberos_spn must be exactly SERVICE/host with one '/' and both parts non-empty, "
            "e.g. HTTP/host.example.com"
        )
    return service, hostname


def check_kerberos_realm(realm: str) -> str:
    """Refuse a ``[auth].kerberos_realm`` that is not one bare realm name (BACKLOG #2610).

    The realm is compared with the realm of every ticket's client principal, so it must be the
    realm alone: printable ASCII, with no whitespace and none of ``@``, ``/`` or ``\\``. ASCII,
    because a case-insensitive compare folds some non-ASCII letters into ASCII ones (the Kelvin sign
    lowers to ``k``), and an Active Directory realm is an upper-cased DNS name. The ``ValueError``
    text never repeats the value.
    """
    if not realm or not all(ch.isascii() and ch.isprintable() and not ch.isspace() for ch in realm):
        raise ValueError(
            "kerberos_realm must be one realm name in printable ASCII with no whitespace, "
            "e.g. EXAMPLE.COM"
        )
    if any(ch in realm for ch in "@/\\"):
        raise ValueError(
            "kerberos_realm must be the realm alone, with no '@', '/' or '\\', e.g. EXAMPLE.COM"
        )
    return realm


#: The shortest site context term ``[auth].password_extra_context_words`` accepts. The context screen
#: is a case-insensitive SUBSTRING test, so a one- or two-letter term would refuse a large share of
#: ordinary passphrases. Three is the length of the shortest shipped term (``hl7``) and admits the
#: three-letter organization acronyms ASVS 6.1.2 has in mind. A COPY of
#: ``auth.policy.EXTRA_CONTEXT_WORD_MIN_LENGTH``, which derives it; this module does not import auth,
#: and ``tests/test_site_context_words.py`` holds the two equal.
EXTRA_CONTEXT_WORD_MIN_LENGTH = 3

#: Upper bound for ``[auth].ad_connect_timeout``, ``ad_receive_timeout`` and
#: ``ad_group_search_deadline``. An hour is far past any
#: real directory round trip and far below the point where a socket timeout overflows.
_AD_TIMEOUT_MAX_SECONDS = 3600.0

#: Upper bound for the three ``[auth]`` rate-limit windows (vault BACKLOG #2466). A window holds each
#: counted attempt for its whole length, so one far longer than the process lives acts as a NaN one
#: does: the count fills once and then refuses every later attempt. One day is a JUDGMENT with no
#: measured anchor. It is 1440 times the sign-in default, and at the cap a filled count still
#: refuses for up to a day, so a long window is a choice to make with care at any length.
_RATE_WINDOW_MAX_SECONDS = 86400.0

#: The widest ``[auth].oidc_issuer`` the engine loads, in UTF-16 units (BACKLOG #2331): the width of
#: the narrowest issuer column a federated binding is stored in, SQL Server ``NVARCHAR(256)``.
_OIDC_ISSUER_MAX = 256


def _normalise_claim_value_list(v: object) -> object:
    """An OIDC list setting, stripped with blanks dropped (BACKLOG #2325). Every OIDC list reads its
    env string through it; only the lists compared with a token claim read a TOML list through it.
    ``oidc_allowed_username_domains`` splits its env string itself, keeping the blanks, and runs
    its coerced list through this, so it can refuse a blanks-only value (BACKLOG #5131).

    An env string is comma-split first. A list or tuple keeps its order. A non-string item is left
    as it is, for the field's own type check to refuse, and anything else passes through."""
    if isinstance(v, str):
        v = v.split(",")
    if isinstance(v, list | tuple):
        return [
            item.strip() if isinstance(item, str) else item
            for item in v
            if not isinstance(item, str) or item.strip()
        ]
    return v


#: The longest session limits ``[security]`` accepts (BACKLOG #5772): a year each. Generous against
#: any real policy; they only refuse a value large enough to break the session arithmetic.
SESSION_IDLE_MINUTES_MAX = 365 * 24 * 60
SESSION_ABSOLUTE_HOURS_MAX = 365 * 24


class AuthSettings(_Section):
    """Authentication + RBAC knobs. Secrets (the AD bind password) come from env, never the file.

    There is no sign-in switch here (vault BACKLOG #2825). Settings that exist build an auth service,
    and a service always requires sign-in. The open mode is the app factories' ``allow_no_auth=True``
    with no settings at all. ``enabled`` passed in code is refused by the base class, like every
    other removed key (``_Section._refuse_removed_keys``)."""

    # At least one, so a session can outlive its own sign-in; the [security] spellings below take
    # the same bounds (BACKLOG #5772).
    session_idle_timeout_minutes: int = Field(default=30, ge=1, le=SESSION_IDLE_MINUTES_MAX)
    session_absolute_hours: int = Field(default=12, ge=1, le=SESSION_ABSOLUTE_HOURS_MAX)
    # Cap concurrent sessions per user (ASVS 7.1.2); a login beyond the cap revokes the user's oldest
    # live session; lapsed sessions neither count nor survive it (BACKLOG #1900). Sign-ins still
    # owing a second factor are capped apart, so they never evict a full session (BACKLOG #2076).
    # 0 = unlimited. A negative cap is refused at load (BACKLOG #5318): it used to read as unlimited
    # too, a second spelling of off that nobody means.
    # Default 5 (WP-10): generous for a few devices/console instances.
    max_sessions_per_user: int = Field(default=5, ge=0)
    # Step-up re-verification (ASVS 7.5.3): a highly sensitive operation requires the session to have
    # re-verified its credential -- at login, via POST /me/reauth, or with a code at
    # POST /auth/mfa-verify (or their console twins) -- within this many seconds. A LOCAL login
    # that owes no second factor counts as the first verification (sudo-timestamp model) unless the
    # account has signed in before and this address is not among its recent completed sign-ins
    # (BACKLOG #288; the record and its lookback are _classify_login_address's to say). That
    # check fails open on no address or a failed read. A combined password-plus-TOTP sign-in counts
    # from any address (ADR 0197). A directory login (Kerberos, OIDC) never does (BACKLOG #1144).
    # Default 5 minutes.
    step_up_max_age_seconds: int = 300
    # Action-bound step-up (ADR 0077; ASVS 7.5.1/8.2.4). When on (default), a fixed set of routes
    # requires a fresh proof BOUND to that specific action (POST /me/reauth with a matching
    # `purpose`), single-use, instead of riding the session-wide step-up window: the self-service
    # factor and session-terminate routes, the admin user-update, reset-password, reset-mfa and
    # federated-identity routes, and since vault BACKLOG #2625 the injection and bulk-export routes:
    # resend, edit-resend, upload resend, export, purge and config reload (the STEP_UP_ACTION_*
    # constants in auth/service.py; the route list is in docs/CONFIGURATION.md). This closes the
    # most-exploitable default: a session hijacked inside the 300s login-seeded window could
    # otherwise bind an attacker's authenticator, inject a message or export bodies in bulk with no
    # fresh proof. Every other step-up route keeps the session-window step-up (7.5.3). Default True is
    # secure-by-default and does not touch the loopback bind, TLS, or any collector path. Set False to revert to the legacy
    # session-window behaviour (0.2.x semantics) — the documented org opt-out.
    require_action_step_up: bool = True

    # Multi-factor authentication (WP-14, ADR 0002 §3; ASVS 6.3.3) — a native RFC 6238 TOTP second
    # factor. It covers EVERY account, directory ones included (BACKLOG #1144, ASVS 6.8.4): a ticket
    # or a bind asserts nothing about what the directory enforced, so the engine grants nothing on it
    # and asks for its own factor instead of exempting the leg. When require_mfa is on, an in-scope
    # account (see require_mfa_scope) MUST enroll a factor and
    # satisfy it before its session may reach ANY authorized route — MFA is an ACCESS gate, not only
    # a step-up gate (ASVS 6.3.3). A user who has already enrolled a factor is always required to
    # satisfy it, whatever the scope.
    #
    # Default ON (BACKLOG #187, secure-by-default + org opt-out): best practice is that an
    # Administrator authenticates with a second factor, so the engine ships MFA required for the
    # Administrator role out of the box, INCLUDING the default 127.0.0.1 loopback bind. This is an
    # intentional break from the pre-#187 byte-identical-loopback posture — the owner chose the
    # secure default over back-compat. It cannot lock a fresh admin out: a required-but-unenrolled
    # Administrator can still reach the factor-enrollment routes (they are gated by a fresh PASSWORD
    # step-up bound to the enroll/confirm action, never by the MFA gate — see
    # api/security.py:require_reauth_only_action), so a newly provisioned admin enrolls TOTP then satisfies
    # it. Set ``require_mfa = false`` (the documented opt-out) to revert to the single-factor default.
    # An exposed instance MUST keep this on; ``serve`` makes that posture explicit (sec-mfa-on). Exposed
    # is ``_serve``'s ``instance_exposed``: an off-loopback bind, a declared TLS-terminating proxy, or a
    # set ``[api].trusted_proxies`` (vault BACKLOG #2251), on a loopback bind too. With this
    # **explicitly opted out** there, ``serve`` **refuses to start** under ``[security].enforcement =
    # "enforce"`` unless ``[security].allow_single_factor_admin_when_exposed`` lowers that to an
    # audited warning, and **warns** under ``warn``, whatever the environment (see __main__._serve),
    # so MFA can't be silently skipped at exposure.
    # Scope: since ASVS 6.3.3 it gates **every authorized route** for an in-scope
    # session, not merely step-up operations — an MFA-pending session is refused with 403 +
    # ``X-MFA-Required: 1`` (api/security.py:require) and, in the browser, confined to /ui/mfa.
    require_mfa: bool = True
    # WHICH accounts an un-enrolled session's access gate covers when require_mfa is on (ASVS 6.3.3).
    # ``every_local_account`` (default) means any account must carry a second factor;
    # ``administrators`` is the pre-6.3.3 posture where only the Administrator role must. An account
    # that has ALREADY enrolled a factor is required to satisfy it under either value — this dial only
    # decides who must enroll in the first place.
    #
    # THE ``every_local_account`` SPELLING IS NOW WIDER THAN ITS NAME (BACKLOG #1144). Directory
    # identities used to be exempt under either value; they are not, because the directory legs assert
    # no strength and the engine grants nothing on that. Renaming the Literal reaches this model, the
    # CONFIGURATION.md table and the tests that pin both -- its own coherent change, not a rider on a
    # security fix. THIS IS THE SINGLE PLACE that mismatch is explained; do not restate it (SDS-3.5).
    #
    # OPERATOR NOTE: under ``every_local_account`` a non-interactive bearer-token service account
    # becomes MFA-pending and cannot enroll unattended. ``administrators`` frees only a LOCAL account
    # without the Administrator role (AuthService._mfa_required_for keeps that role in scope under
    # either value); ``require_mfa = false`` frees any un-enrolled account, at the exposure gate's
    # cost. Moving it to AD is NO LONGER an escape: while require_mfa is on, a directory session that
    # proved no factor owes one under either require_mfa_scope value (BACKLOG #1144); setting the
    # scope to administrators takes only a local account without the Administrator role out of scope.
    # Nor is mTLS: require_service_cert (api/security.py) admits a cert identity on
    # GET /service/identity alone, so it cannot carry a working service account.
    require_mfa_scope: Literal["administrators", "every_local_account"] = "every_local_account"
    # TOTP clock-skew tolerance, in 30-second time steps, applied when verifying a submitted code
    # (BACKLOG #187; ASVS 6.5.5). Default 0 = STRICT: only the current 30 s step is accepted, so a
    # captured code is replayable for at most the remainder of its own step (ASVS 6.5.5 prefers the
    # tightest window). Set 1 (or 2) to restore RFC-6238 network-delay/clock-drift tolerance — the
    # documented opt-out: 1 also accepts the immediately-prior and (fast-clock-clamped) next step, i.e.
    # the historical ±1 behaviour. The forward half of the window is still clamped to the current step
    # so tolerating a fast-clock code can't advance the single-use high-water mark (SEC-014); values
    # above 2 are rejected (an over-wide window weakens replay resistance).
    totp_skew_steps: int = 0
    # How many single-use recovery codes are minted at enrollment (the lost-authenticator escape
    # hatch). 0 disables recovery codes (an admin reset is then the only recovery path).
    mfa_recovery_code_count: int = 10
    # THE LEAST TIME BETWEEN SIGN-IN AND THE SECOND FACTOR, AND IT IS PROVISIONAL (BACKLOG #2301, ASVS
    # 2.4.2; owner ruling R7 of 2026-09-23 chose published human-timing research over a timed
    # session). A code or passkey that completes an MFA-pending session sooner than this after the
    # session was minted is refused with the leg's ordinary failure, so the refusal says nothing about
    # timing. It is audited with reason "too_early", charges no lockout and spends no code. Only the
    # PENDING session is floored; a step-up code on a session whose factor is already satisfied is not.
    # An enrolment that would satisfy a pending session, POST /me/mfa/confirm or a passkey
    # registration, is floored the same way (BACKLOG #2389).
    # Sized from the keystroke-level model (Card, Moran and Newell, "The keystroke-level model for user
    # performance time with interactive systems", Communications of the ACM 23(7), 1980, pp. 396-410):
    #   M   take in a prompt the person has not seen, and decide    1.35 s
    #   K   one keystroke by the fastest typist the model lists     0.08 s
    # The second step is a new prompt and at least one submit, M + K = 1.43 s, even with the code
    # filled in by a password manager. The default sits about 30% below, at 1.0 s, because M is an
    # average and some people are faster; the dual-control dwell takes a margin for the same reason.
    # It is a judgment, not a measurement, and nobody has timed a person on THIS console.
    # [auth].oidc_callback_min_elapsed_seconds reuses this derivation. 0 turns the floor off.
    mfa_verify_min_elapsed_seconds: float = Field(default=1.0, ge=0, allow_inf_nan=False)
    # Admin-interface defense-in-depth contextual-risk signal (WP-L3-13, ADR 0002; ASVS 8.4.2). When
    # on, a step-up (sensitive admin) request arriving from a client IP that differs from the one the
    # session last verified from is treated as higher-risk: it emits an audit + out-of-band notice and
    # FORCES a fresh step-up (a successful re-verify re-anchors the session to the new IP). It is
    # step-up-forcing only — it NEVER changes an RBAC allow/deny. Since vault BACKLOG #2620 at least
    # the PHI reads and the paced writes refuse on it too, and the base gate never asks;
    # docs/SECURITY.md (administrative-interface item 6) names the gates. A single-host loopback deployment never trips it (loopback addresses
    # 127.0.0.1 and ::1 are treated as the same host, so a dual-stack box doesn't spuriously fire).
    #
    # DEFAULT ON since BACKLOG #288 (owner ruling 2026-09-26, ASVS 8.2.4). It used to default off,
    # with an exposure-time advisory asking an off-loopback operator to turn it on; the hardened path
    # is now the shipped path. Setting it false is a LOOSENING -- `security_loosenings()` names it
    # -- because it removes the only mid-session address signal.
    admin_new_ip_step_up: bool = True

    # Local-password policy — ASVS 5.0-aligned (WP-3): length-first, no mandatory composition.
    # 0 sets no floor (a loosening security_loosenings() names); a negative is refused at load
    # (BACKLOG #5318), as a second spelling of 0.
    password_min_length: int = Field(default=15, ge=0)
    # Character-class requirements are OFF by default (ASVS forbids mandatory composition) but kept
    # as opt-in knobs for deployments with a legacy standard that still mandates them.
    password_require_uppercase: bool = False
    password_require_lowercase: bool = False
    password_require_digit: bool = False
    password_require_symbol: bool = False
    password_check_breached: bool = True  # reject known common/breached passwords (offline corpus)
    # Reject passwords containing a context word: a shipped CONTEXT_WORDS term or a site term from
    # password_extra_context_words below. One switch for both lists.
    password_check_context: bool = True
    # A site's OWN context words (ASVS 6.1.2 / 6.2.11): organization, product, project, department or
    # role names that a shipped constant cannot know. ADDITIVE ONLY -- they join CONTEXT_WORDS in the
    # same screen and can never remove a shipped term. Validated at load by
    # `_check_extra_context_words`: lower-cased the way the screen compares, each at least
    # EXTRA_CONTEXT_WORD_MIN_LENGTH characters, and a blank entry refuses rather than being dropped.
    # Env: MEFOR_AUTH_PASSWORD_EXTRA_CONTEXT_WORDS="acme,globex" (comma-separated). An empty piece,
    # a trailing comma included, refuses the load, unlike the OIDC and egress lists.
    password_extra_context_words: list[str] = Field(default_factory=list)
    # Reject passwords containing the user's own username. No ASVS 5.0 requirement names this screen:
    # 6.2.11 grades the documented context-word list, and a username is not on it.
    password_check_username: bool = True
    # Optional path to a larger offline breach corpus that augments the bundled one (6.2.12): a
    # plaintext list OR an HIBP-style SHA-1-hash export (HASH[:count] lines, auto-detected). Fully
    # offline — no live HIBP call. Use a curated subset, not the full ~40 GB HIBP set (loaded into
    # memory). Only entries at or above password_min_length add coverage — see docs/CONFIGURATION.md.
    password_breach_corpus_file: str | None = None
    lockout_threshold: int = 5  # consecutive failed logins before the account locks
    # 0 or less expires every lock the moment it is set. Minutes below the default, a threshold above
    # it and a lockout_max_minutes below its own are each a LOOSENING `security_loosenings()` names
    # (BACKLOG #1131). A threshold of 0 or less locks on the first failure, which is stricter.
    lockout_minutes: int = 15
    # ADR 0197 (BACKLOG #1131, ASVS 6.1.1): the CEILING an escalating lock doubles up to. A lock
    # doubles per cycle only where the owner has a way past it (the second-step lock on a local
    # account, and the sign-in lock on a local account with TOTP enrolled or a discoverable passkey
    # under the configured relying party, BACKLOG #3937); every other lock keeps `lockout_minutes`.
    # 1440 (24 hours) is the owner's ruling of 2026-09-27. Must be at least `lockout_minutes`.
    lockout_max_minutes: int = 1440
    # ASVS 6.4.1: an admin-issued initial/reset credential (a `must_change_password` temp password) that
    # is never claimed EXPIRES this many hours after it was set. Without it, an unused reset password
    # grants an authenticated session indefinitely — and the one action it permits is to SET the
    # password, i.e. account takeover. Keyed on `password_changed_at`; a user who set their own password
    # has `must_change_password=False` and is unaffected. Every local account holding such a temporary
    # password is in scope: the engine creates no default account (ADR 0183 Amendment A), so there is
    # no carve-out to reason about. 0 = no expiry (not recommended on a PHI instance).
    initial_password_expiry_hours: int = 72

    # Active Directory / LDAP. The bind password is a secret: MEFOR_AUTH_AD_BIND_PASSWORD.
    #
    # `ad_enabled` means DIRECTORY BIND CAPABILITY -- this engine can reach AD and resolve principals.
    # It is what Kerberos SSO, federated OIDC and the session reconciler each depend on, and it is why
    # they all validate against it rather than against the login pathway below (BACKLOG #1137).
    # There is no switch for a directory-PASSWORD sign-in: that pathway is retired (BACKLOG #1137),
    # and AuthService._dispatch_login refuses `provider=ad`. A bind as the user survives only as the
    # step-up re-bind (`_reauth_ad`).
    ad_enabled: bool = False
    ad_server: str | None = None  # e.g. ldaps://dc1.example.com:636
    ad_domain: str | None = None  # e.g. example.com (UPN suffix)
    ad_user_search_base: str | None = None
    ad_group_search_base: str | None = None
    ad_bind_dn: str | None = None  # service-account DN used to look users up
    ad_bind_password: str | None = None  # secret — supply via env only
    # Connector SecretProvider reference (ADR 0019 §5, BACKLOG #196). When set AND [secrets].provider is
    # configured, the bind password is resolved from that provider (e.g. a Vault KV 'path#field') at
    # LdapAuthenticator construction INSTEAD of ad_bind_password — so it need not sit in an env var. Unset
    # (the default) → ad_bind_password is used exactly as before (byte-identical). Not a secret itself (a
    # reference/label, not the value), so it may live in the config file. Fail-closed: a reference with no
    # [secrets].provider, or an unresolvable one, raises at startup (never a blank bind).
    ad_bind_password_secret: str | None = None
    ad_use_nested_groups: bool = True  # resolve nested groups via LDAP_MATCHING_RULE_IN_CHAIN
    ad_tls_verify: bool = True
    ad_tls_ca_cert_file: str | None = None  # trust an internal CA without disabling verification
    # WP #285 (ASVS 6.7.1): optional SHA-256 pin over ad_tls_ca_cert_file (lowercase-hex of the PEM
    # bytes). Checked at the trust-anchor preflight (load AND reload); a mismatch REFUSES — always,
    # independent of [security].enforcement (a substituted AD anchor permits an LDAPS MITM). Dormant
    # when None. Block-scoped (direct-read by the preflight, not desugared).
    ad_tls_ca_cert_pin: str | None = None
    # BACKLOG #2193: optional PEM file of CRLs checked against the domain controller's certificate on
    # every LDAPS bind. The LDAPS context resolves no [tls] trust anchor, so [tls].crl_file never
    # reaches it: this is the hop's own knob, as oidc_tls_crl_file is the IdP's. Each bind builds a
    # fresh context and loads this file again, so a replaced CRL reaches the next bind. Same
    # fail-closed refusals as every other CRL: absent or blank at load, unloadable or past
    # nextUpdate at start and at every bind. With it unset, an off-box LDAPS bind on an enforcing
    # instance is refused when serve builds the auth service.
    ad_tls_crl_file: str | None = None
    # Opt-in (vault BACKLOG #5511): check ad_tls_crl_file against every certificate in the domain
    # controller's chain, not only the leaf, so a revoked intermediate CA refuses the controller. It
    # needs ad_tls_crl_file and ad_tls_ca_cert_file, and refuses at load without either: on the OS
    # trust store the start rule could not be met. Default False keeps the leaf check.
    ad_tls_crl_check_chain: bool = False
    # A plain ldap:// bind is refused at every posture (vault BACKLOG #3533 item 1). The opt-in that once
    # released it at [security].enforcement = warn, ad_allow_insecure_ldap, is a REMOVED key
    # (_REMOVED_KEYS), so a config that still sets it is refused by name rather than ignored.
    # Finite network timeouts for EVERY ldap3 Server/Connection the authenticator builds (ASVS 13.1.3).
    # ldap3's own defaults are None on both, and the engine never calls socket.setdefaulttimeout, so
    # without these an unresponsive domain controller made the TCP connect and every LDAP response read
    # a block-forever operation — AuthService dispatches each LDAP call through a bare asyncio.to_thread
    # with no wait_for, so one wedged DC pinned a thread-pool worker indefinitely instead of failing the
    # login. 10 s each is well above a healthy on-prem DC round trip and well below any human patience
    # for a login. Both must be > 0: a 0/negative value would restore the unbounded wait. A value
    # above 10 s is a LOOSENING that security_loosenings() names while AD is on (vault BACKLOG #2567).
    ad_connect_timeout: float = 10.0  # seconds — bound the LDAP/LDAPS TCP connect
    ad_receive_timeout: float = 10.0  # seconds — bound each LDAP response read (bind + search)
    # seconds — the one deadline all the pages of the nested group search share (auth/ldap.py
    # _search_paged, vault BACKLOG #3696). Each page's reads are still bounded by
    # ad_receive_timeout, so a directory that stops answering fails at that, unless less than
    # that is left of this, when it is refused as past this. The first page is never capped. Well
    # above it on purpose: a search past it refuses the account, whose roles and scope the
    # reconciler then cannot re-read. 120 s is twelve per-read stalls. NOT a hard wall-clock bound:
    # it caps each read of a page at what is left, so a page that arrives over several reads can
    # run past it (docs/CONNECTIONS.md, the Active Directory row). Validated and named as a
    # loosening with the two timeouts above.
    ad_group_search_deadline: float = 120.0

    # --- directory session reconciliation (ADR 0079 mechanism 2) -------------------------------
    # Disabling an account in AD does NOT terminate its live engine session: once an opaque token is
    # minted the directory is never re-consulted, so the session keeps working (and refreshing) up to
    # the flat session_absolute_hours cap. This background reconciler re-resolves each directory-backed
    # principal that still holds a live session and revokes the sessions of accounts that have been
    # disabled or deleted. See docs/adr/0079-kerberos-idp-session-coordination.md.
    #
    # How often a reconciliation pass runs, in seconds. **300 (five minutes) by default** (ADR 0148
    # GIVEN 1 — the hardened path is the shipped path), floored at 60 s: the pass costs one LDAP bind per
    # signed-in directory user, and a fat-fingered `1` would be a DC denial-of-service. `0` disables the
    # loop entirely and is a LOOSENING once AD is enabled — `security_loosenings()` names it.
    #
    # The default is INERT without AD: `AuthService.should_reconcile()` also requires an LDAP client, so a
    # deployment that never enables `ad_enabled` creates no task and issues no bind. That is why the
    # cross-field check below refuses only an EXPLICIT non-zero value without `ad_enabled` — refusing the
    # shipped default would break every non-AD deployment at startup, while an operator who deliberately
    # typed a value still gets told their control would be dead.
    ad_session_recheck_seconds: int = 300
    # How many CONSECUTIVE passes must fail to find a principal before its sessions are revoked. A
    # single ambiguous result never revokes: "the search returned nothing" cannot tell deleted from
    # moved out of the search base, and a set disabled bit or an unreadable userAccountControl strikes
    # the same way, so requiring two agreeing probes costs at most one extra interval of exposure
    # within one process's life, and buys immunity to a single flaky search. Strike state is
    # process-local (the rate-limiter precedent); what a restart loses is stated once, in
    # docs/SECURITY.md, "What a restart loses" (vault BACKLOG #3689).
    ad_session_recheck_strikes: int = 2
    # Per-pass bind budget. A pass probes at most this many distinct users; the remainder are picked up
    # by the following passes (least-recently-probed first), so a very large estate degrades to a longer
    # effective interval instead of a bind storm against the DC.
    ad_session_recheck_max_users: int = 200
    # How many CONSECUTIVE passes must read the directory unreachable before the reconciler pages
    # (BACKLOG #3709). Every such pass is fail-open: it revokes nothing, so a disable or deletion
    # does not reach a signed-in session while it lasts. One pass is a blip and pages nobody; a run
    # of them pages once, as `ad_reconcile_aborted` under its own source, and the first pass that
    # reaches the directory resolves it. 2 to 100: a single blip never pages, and the page cannot
    # be switched off by a huge value. The count is
    # process-local, like the strikes, so a restart starts it again.
    ad_reconcile_outage_passes: int = 3
    # --- mass-revoke circuit breaker ---
    # A search base that names the wrong OU, an OU reorganisation that moves the users out of it, or
    # a service account that lost read rights on the entries while it can still read the base returns
    # "not found" for EVERY user — indistinguishable from "everyone was deleted". Without a brake
    # the reconciler would sign out the entire estate during exactly the incident when operators need
    # the console. A pass that would revoke more than BOTH of these thresholds aborts,
    # revokes nothing, and raises a loud operator-visible alert (log ERROR + an
    # `auth.ad_reconcile_aborted` audit row).
    #
    # A base that was deleted or moved, or that the service account may not read at all, usually ends
    # the search with a result code instead (noSuchObject, invalidDNSyntax, insufficientAccessRights):
    # a configuration refusal (BACKLOG #3010). It alerts on its own `ad_reconcile_aborted` source.
    # The refused account is neither struck nor revoked, but it stays in this breaker's denominator,
    # the accounts probed (`ReconcilePlan.probed`). When such a pass aborts before the breaker runs
    # is stated once in docs/SECURITY.md.
    #
    # BOTH must be exceeded to trip, deliberately: the absolute floor stops the breaker firing on a tiny
    # estate where any proportion is meaningless (3 of 3 genuine offboardings is 100 %), and the
    # proportion stops a large estate being signed out wholesale. Requiring both means it fires only on
    # a change that is simultaneously large in absolute terms AND broad relative to the signed-in
    # population — the signature of a misconfiguration, not of offboarding. Below the floor the breaker
    # cannot distinguish the two cases and revokes.
    #
    # Where that AND can never hold, `_refuse_a_dead_breaker_fraction` refuses a 1.0 fraction and
    # `breaker_budget_warning` warns of a budget at or below the cap (BACKLOG #3085).
    #
    # A service account that loses read on `userAccountControl` ALONE is NOT this breaker's case any
    # more (ADR 0195, BACKLOG #2039). Those accounts read UNDETERMINED, not "not found", and the
    # reconciler holds them without revoking under the rule ADR 0195 states (`hold_engaged` in
    # auth/reconcile.py). That hold has no floor and no setting: the count of one is fixed. The
    # old reasoning here, that signing out a handful below the floor is recoverable, did not hold for
    # that case: nobody can sign back in while the attribute is unreadable, and on a larger estate the
    # breaker only delayed the wave until attrition brought it under the floor.
    ad_session_revoke_max: int = 5  # absolute: never auto-revoke more than this in one pass
    ad_session_revoke_max_fraction: float = 0.34  # proportional: ...nor more than this share

    # Windows SSO (Kerberos/SPNEGO) — passwordless login from a domain-joined client.
    # Experimental; off by default. Needs ad_enabled.
    kerberos_enabled: bool = False
    # Exactly SERVICE/host, e.g. HTTP/host.example.com; no realm suffix. Refused at load otherwise.
    # Unset or empty calls spnego.server() bare: GSSAPI then uses the default keytab, but SSPI
    # (Windows) asks for the literal principal host/unspecified, so set it there. See
    # split_kerberos_spn.
    kerberos_spn: str | None = None
    # The one Kerberos realm whose users may sign in, e.g. EXAMPLE.COM (BACKLOG #2610). Required
    # once kerberos_enabled is on. A ticket from any other realm the KDC trusts is refused, compared
    # without regard to ASCII case. Never defaulted from ad_domain: that is a UPN suffix, and it
    # often differs from the realm. See check_kerberos_realm.
    kerberos_realm: str | None = None

    # Federated SSO — OIDC authorization-code + PKCE relying party (ADR 0142, BACKLOG #274). A THIRD
    # login mechanism for an identity that ALREADY exists in on-prem AD: the id_token is verified, then
    # the account is selected by the verified (issuer, sub) pair an administrator bound to it, and its
    # principal is re-resolved in AD from that row (ADR 0184). The username claim selects nothing, and
    # roles come from LDAP, never the token. Default OFF and byte-identical when off. Hybrid-only: a
    # principal with no on-prem AD object is refused. Endpoints are operator-pinned (no .well-known
    # discovery), so no attacker-influenced URL exists.
    oidc_enabled: bool = False
    # https; exact-matched against the id_token `iss`. At most 256 UTF-16 units, refused at load
    # (_issuer_fits_the_column): a bind stores it, and the narrowest issuer column is SQL Server
    # NVARCHAR(256), so a longer one could be configured and never bound (BACKLOG #2331).
    oidc_issuer: str | None = None
    # The id_token aud/azp rule this feeds, and its known limit: docs/CONFIGURATION.md, the
    # oidc_client_id row, and _check_core_claims in auth/oidc/claims.py.
    oidc_client_id: str | None = None
    # The confidential-client secret. ENV ONLY (MEFOR_AUTH_OIDC_CLIENT_SECRET) — never the config file
    # (_FILE_SECRET_KEYS warns) — or via a [secrets].provider reference in oidc_client_secret_ref. The
    # `_ref` suffix (not the house `_secret`) avoids the absurd `oidc_client_secret_secret`; ADR 0142.
    oidc_client_secret: str | None = None
    oidc_client_secret_ref: str | None = None
    # BACKLOG #296: how the engine authenticates to the token endpoint. `client_secret_post` (the
    # default, byte-identical to before) sends the secret above. `private_key_jwt` (OIDC Core section
    # 9, RFC 7523) sends a short-lived JWT signed with the private key below instead, and no secret;
    # the two are exclusive, so a configured credential is always the one that is sent.
    oidc_token_endpoint_auth_method: Literal["client_secret_post", "private_key_jwt"] = (
        "client_secret_post"
    )
    # The signing key: inline PEM (ENV: MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY; inline PEM in the config
    # file warns) or a path to a PEM file, or a [secrets].provider reference in the `_ref` field. Read
    # eagerly at startup, so a missing, unreadable, weak or wrong-curve key refuses to start.
    oidc_client_private_key: str | None = None
    oidc_client_private_key_ref: str | None = None
    oidc_client_private_key_password: str | None = None  # env only (_FILE_SECRET_KEYS warns)
    # Asymmetric only: the enum holds no `none` and no HMAC algorithm, so neither can be configured.
    oidc_client_assertion_algorithm: SignatureAlgorithm = SignatureAlgorithm.RS256
    oidc_client_assertion_key_id: str | None = None  # JWS `kid`, for an IdP holding several keys
    # The X.509 certificate holding the key's public half (inline PEM or a path; public, not secret).
    # When set, every assertion carries its `x5t#S256` thumbprint, which is how an IdP that registers
    # a certificate (Entra ID) finds the key. Refused at startup unless it holds the signing key's
    # public half.
    oidc_client_certificate: str | None = None
    # The assertion `aud`: the pinned token endpoint (OIDC Core section 9; Entra ID and Okta require
    # it), or the pinned issuer for an IdP that asks for its issuer identifier. A closed choice, so
    # the assertion is only ever addressed to a URL already pinned and allow-listed here.
    oidc_client_assertion_audience: Literal["token_endpoint", "issuer"] = "token_endpoint"
    oidc_authorization_endpoint: str | None = None  # https, pinned
    oidc_token_endpoint: str | None = None  # https, pinned
    oidc_jwks_uri: str | None = None  # https, pinned
    # Defence-in-depth allow-list: every OIDC endpoint host must appear here. Only the
    # model-validator reads it, at load; no OIDC runtime module checks it again before an outbound
    # call (BACKLOG #5318 item 1). The pinned URLs cannot change without a restart, which re-runs
    # the validator. Refused empty when enabled.
    oidc_allowed_endpoints: list[str] = Field(default_factory=list)
    # The engine's OWN back-channel TLS trust for the IdP. transports/rest.py uses OpenSSL's default
    # trust, which does NOT consult the Windows machine store — a domain-issued / self-signed IdP cert
    # is untrusted to the engine regardless of browser trust. Mirror of ad_tls_ca_cert_file.
    oidc_tls_ca_cert_file: str | None = None
    # WP #285 (ASVS 6.7.1): optional SHA-256 pin over oidc_tls_ca_cert_file (lowercase-hex of the PEM
    # bytes). Checked at build_idp_opener AND the trust-anchor preflight (load + reload); a mismatch
    # REFUSES — always, independent of [security].enforcement (a substituted OIDC anchor permits JWKS
    # substitution + forged id_tokens). Dormant when None. Block-scoped (direct-read, not desugared).
    oidc_tls_ca_cert_pin: str | None = None
    # BACKLOG #299: optional PEM file of CRLs checked against the IdP's certificate. The
    # IdP opener resolves no trust anchor, so [tls].crl_file cannot reach it -- this is its own knob
    # rather than a silent inheritance. A revoked IdP cert matters more than on a data hop: this is the
    # leg carrying the client secret, the authorization code and the identity assertion. Same
    # fail-closed refusals as every other CRL (absent / unloadable / past nextUpdate refuses at start).
    oidc_tls_crl_file: str | None = None
    # Opt-in (vault BACKLOG #5511): check oidc_tls_crl_file against every certificate in the IdP's
    # chain on both legs, not only the leaf, so a revoked intermediate CA refuses the IdP. It needs
    # oidc_tls_crl_file and oidc_tls_ca_cert_file, and refuses at load without either: on the OS
    # trust store the start rule could not be met. Default False keeps the leaf check.
    oidc_tls_crl_check_chain: bool = False
    oidc_redirect_path: str = "/ui/oidc/callback"  # full URI derived from [api].public_origin
    oidc_scopes: list[str] = Field(default_factory=lambda: ["openid", "profile"])
    oidc_signing_algorithms: list[str] = Field(default_factory=lambda: ["RS256"])
    oidc_username_claim: str = "preferred_username"
    oidc_username_strip_domain: bool = True  # strip at the first '@'; a hint, not the account key
    # When strip_domain is on, the claim's UPN suffix MUST match one of these, or the id_token is
    # refused. This no longer decides which on-prem account a login reaches: since ADR 0184 the bound
    # (issuer, sub) pair selects it, and the claim is only a hint in the not-bound refusal. It was that
    # control before, because `preferred_username` is neither unique nor stable (OIDC Core §5.7) and is
    # self-editable on many IdPs. Unset or [] = fall back to [auth].ad_domain (a blanks-only value is
    # refused while the list is read, BACKLOG #5131); if neither is set while
    # strip_domain is on, oidc_enabled is refused at load rather than stripping unchecked. List the alternate UPN suffixes
    # of a multi-domain forest here. An ASCII suffix matches without regard to case; one holding a
    # non-ASCII character matches only as written (upn_suffix_key in domainshape.py).
    oidc_allowed_username_domains: list[str] = Field(default_factory=list)
    oidc_clock_skew_seconds: int = 60  # wall clock; validator-capped 0..300
    # The BACKLOG #99(g) control: refuse a login whose verified token carries no configured MFA claim.
    # Secure default ON. The engine verifies what the IdP ASSERTS, not what it enforced.
    oidc_require_mfa_claim: bool = True
    oidc_mfa_amr_values: list[str] = Field(default_factory=lambda: ["mfa"])
    oidc_required_acr_values: list[str] = Field(default_factory=list)
    # Requested `acr_values` authorize param. A request only: the claim gate checks the returned
    # acr against oidc_required_acr_values (while oidc_require_mfa_claim is on), so setting this
    # with no non-blank required value is refused at load (BACKLOG #2032), and so is setting it
    # while oidc_require_mfa_claim is off (BACKLOG #2325). A whitespace-only value loads as None.
    oidc_acr_values: str | None = None
    oidc_prompt: str | None = None  # requested `prompt` authorize param; blank loads as None
    # 0 serves no key as fresh, so each unknown or stale lookup asks for a fetch, still throttled by
    # the refetch bound below; 0 there removes that bound. The load refuses for both at least a
    # negative (BACKLOG #5318) and a value too large for a float (_check_oidc_jwks_interval), and
    # JwksCache refuses both at construction too.
    oidc_jwks_ttl_seconds: int = Field(default=3600, ge=0)
    oidc_jwks_min_refetch_seconds: int = Field(default=300, ge=0)  # the amplification bound
    oidc_flow_ttl_seconds: int = 300  # single-use flow window; validator-capped 30..1800
    # The FLOOR beside that ceiling (BACKLOG #2301, ASVS 2.4.2), PROVISIONAL: a callback that returns
    # sooner than this after its flow started is refused as "federated sign-in failed". A step-up
    # flow asks the IdP to authenticate afresh (max_age=0, prompt=login), so the floor always
    # applies there. A sign-in flow is floored only when the id_token's auth_time shows the person
    # signed in at the IdP during THIS flow: an IdP holding a live single sign-on session answers with
    # no human step at all, and flooring that would refuse every such sign-in, retry after retry. The
    # default reuses mfa_verify_min_elapsed_seconds' derivation (a new prompt and one submit, 1.43 s
    # by the keystroke-level model, less a margin). 0 turns it off; it must be shorter than the TTL.
    oidc_callback_min_elapsed_seconds: float = Field(default=1.0, ge=0, allow_inf_nan=False)
    # BACKLOG #2388: the amr values that mark a re-authentication with no human step, such as
    # integrated Windows sign-in or a client certificate. Such an IdP answers a step-up faster than
    # the floor above on every try, so every step-up would be refused. A callback whose
    # signature-verified amr names one of these values skips that floor, and only that one. Empty
    # (the default) exempts nothing, and the step-up floor then refuses before the code exchange,
    # as it always has. A non-empty list is a LOOSENING: it proves a device or a stored credential
    # answered, not that a person acted. security_loosenings() names it while OIDC and the floor
    # are both on. A value oidc_mfa_amr_values also accepts is refused at load while the claim
    # gate is on: every token the gate admits by it would skip the floor, the floor off in effect.
    oidc_callback_floor_exempt_amr: list[str] = Field(default_factory=list)
    # Reject-when-full (never evict — that is a login DoS). At least 1 (BACKLOG #5318): 0 or less
    # refused every federated sign-in and step-up.
    oidc_flow_cache_max: int = Field(default=512, ge=1)
    # G2: cap below id_token.exp if tighter is wanted. None = no cap. At least 1 (BACKLOG #5318):
    # the service skips a falsy cap, so 0 meant no cap, and a negative one ended every federated
    # session as it was minted.
    oidc_session_max_hours: int | None = Field(default=None, ge=1)
    # ASVS 6.8.4 / 7.6.1, BACKLOG #296 / #1150: the most time, in seconds, that may pass between the
    # user's authentication AT THE IdP and the end of the engine session it mints. Sent as `max_age` on
    # every authorization request, so a conforming IdP re-authenticates only when its own SSO session
    # is older than this (single sign-on survives for everyone inside the window) and MUST return
    # `auth_time`. The ladder refuses a token with no `auth_time` or a stale one, and the session is
    # capped at `auth_time + max_age`. There is deliberately NO off switch: None and 0 are refused
    # (0 is `prompt=login` under another name, which throws away single sign-on). The default matches
    # the shipped 12-hour absolute session cap, so a fresh IdP login changes nothing and an old one
    # cannot buy a session reaching past 12 hours from the moment the human actually authenticated.
    oidc_max_age_seconds: int = 43200

    # Login rate limiting (AUTH-RATE) — in-process sliding window in front of the per-account
    # lockout: bounds password-spray + argon2 CPU-burn. In-process only; an exposed/multi-host
    # deployment must also front the API with a proxy/WAF limiter. 0 disables a limit, and a window
    # of 0 disables both. A negative count or window is refused at load (BACKLOG #5318): a negative
    # per-address count refused every attempt after an address's first, a negative global count
    # refused every attempt, the first included, and a negative window was a second spelling of 0.
    # A count above its default, a window below it, and each off value is
    # a LOOSENING that `security_loosenings()` names (BACKLOG #1131); so are the
    # PHI-read, admin-write, session-cap and OIDC flow-cache limits below.
    login_rate_limit_enabled: bool = True
    login_rate_limit_per_ip: int = Field(default=10, ge=0)  # max attempts per client IP per window
    login_rate_limit_global: int = Field(default=60, ge=0)  # max attempts, all clients, per window
    # No nan/inf (vault BACKLOG #2466): the limiter prunes a hit once it is older than the window,
    # and no hit is ever older than a NaN or +inf one. The counts then fill once and never drain, so
    # after login_rate_limit_global attempts every sign-in would be refused until a restart. A huge
    # finite window does the same in practice, so it is capped (_RATE_WINDOW_MAX_SECONDS). -inf is
    # refused with them, and so is a finite negative; 0 still loads, as the named off value above.
    login_rate_limit_window_seconds: float = Field(
        default=60.0, ge=0, allow_inf_nan=False, le=_RATE_WINDOW_MAX_SECONDS
    )

    # Anti-automation on the authenticated PHI-read endpoints (WP-8, ASVS 2.4.1): a per-actor sliding
    # window over /messages, /messages/{id}, /dead-letters — bounds scripted PHI harvesting on top of
    # pagination + access auditing. Generous by default (clears console/human use); in-process only,
    # so an exposed deployment must also front a proxy/WAF limiter. 0 disables that dimension; a
    # negative count or window is refused at load, as for the sign-in limits (BACKLOG #5318).
    phi_read_rate_limit_enabled: bool = True
    phi_read_rate_limit_per_actor: int = Field(
        default=120, ge=0
    )  # max PHI reads per user per window
    # Max PHI reads across all users per window (0 = off).
    phi_read_rate_limit_global: int = Field(default=0, ge=0)
    # No nan/inf, for the reason login_rate_limit_window_seconds gives: the count would fill once
    # and then refuse every PHI read until a restart. Capped for the same reason.
    phi_read_rate_limit_window_seconds: float = Field(
        default=60.0, ge=0, allow_inf_nan=False, le=_RATE_WINDOW_MAX_SECONDS
    )

    # Per-actor pacing on six monitoring:read GETs (vault BACKLOG #1191, ASVS 15.2.2):
    # /graph/edges, /status, /stats, /metrics, /metrics/history and /connections, charged at
    # admission by require_monitoring_read. The default's basis and multiplier are written
    # once, in docs/SECURITY.md, "Monitoring-read pacing". In-process only, like the PHI-read
    # throttle. 0 disables that dimension.
    monitoring_read_rate_limit_enabled: bool = True
    monitoring_read_rate_limit_per_actor: int = Field(default=600, ge=0)
    monitoring_read_rate_limit_global: int = Field(default=0, ge=0)  # 0 = off
    # No nan/inf and capped, for the reason login_rate_limit_window_seconds gives.
    monitoring_read_rate_limit_window_seconds: float = Field(
        default=60.0, gt=0, allow_inf_nan=False, le=_RATE_WINDOW_MAX_SECONDS
    )

    # Anti-automation on the state-changing admin surface (BACKLOG #193, ASVS 2.4.2): a per-actor
    # sliding window folded into the step-up gate (require_step_up) for every NON-GET sensitive op —
    # purge, replay, config deploy/reload. It paces scripted admin-write abuse on top of RBAC + step-up
    # re-verification; the step-up GETs are exempt from admin-write pacing and instead charge the
    # per-actor PHI-read budget explicitly at admission (see enforce_phi_read_pacing). In-process only
    # (front a proxy/WAF when exposed). enabled=False disables it.
    #
    # THE DEFAULT IS A HUMAN-TIMING FLOOR, AND IT IS PROVISIONAL (BACKLOG #287; owner ruling R7 of
    # 2026-09-23 chose published human-timing research over a timed session on this console). It is
    # derived from the keystroke-level model (KLM): Card, Moran and Newell, "The keystroke-level model
    # for user performance time with interactive systems", Communications of the ACM 23(7), 1980,
    # pp. 396-410, the source [approvals].min_dwell_seconds cites. Its pointing time is a Fitts' law
    # average. The click time is Kieras's KLM guidance ("Using the Keystroke-Level Model to Estimate
    # Execution Times", University of Michigan, 1993), where a click is a press plus a release:
    #   M   mentally prepare                 1.35 s
    #   P   point the mouse at a target      1.1 s
    #   BB  press and release the button     0.2 s (0.1 s each)
    # A console write is a click, so the model prices it at M + P + BB = 2.65 s, and twelve take about
    # 32 s. The floor must not refuse a person who has decided a run up front, so drop M: P + BB =
    # 1.3 s is the fastest write the model allows. Twelve writes per 15 s is one per 1.25 s, just
    # under that, so a person at the model's pace does not trip it. The margin is thin, and P is an
    # average: a person clicking a button that is already under the pointer skips P and can trip it.
    # That is a judgment, not a measurement. (min_dwell_seconds prices its
    # submit at the fastest KEYSTROKE, 0.08 s. Priced that way a write would take 1.18 s and the window
    # would have to be 14 s; every console write is a click, so the click time is used here. The
    # difference is one reason the number is provisional.) The 403 -> reauth -> retry burst is two
    # writes and sits well inside the budget; a script loops far faster and trips at the thirteenth
    # write inside the window. Nobody has timed a person on THIS console, so an assessor who insists
    # on local timing will not accept the number. That is why it is labelled provisional and why the
    # window is a setting.
    admin_write_rate_limit_enabled: bool = True
    # Max state-changing admin writes per actor per window. 0 turns the count off (a loosening
    # security_loosenings() names). A negative count is refused at load (BACKLOG #3293): the limiter
    # read it as a budget of one write per window, a far tighter floor than any value an operator
    # could have meant, and no loosening check reads a negative count.
    admin_write_rate_limit_per_actor: int = Field(default=12, ge=0)
    # gt=0 and no nan/inf: a zero window turns the floor off silently, and a nan one never prunes, so
    # every write after the twelfth would be refused for the life of the process.
    admin_write_rate_limit_window_seconds: float = Field(
        default=15.0, gt=0, allow_inf_nan=False, le=_RATE_WINDOW_MAX_SECONDS
    )
    # THE MINIMUM GAP BETWEEN TWO WRITES BY ONE ACTOR, AND IT IS PROVISIONAL TOO (BACKLOG #2301, ASVS
    # 2.4.2; owner ruling R7 of 2026-09-23). The count above admits its twelve writes back to back;
    # this refuses a write that lands sooner than this after the same actor's last admitted one. It
    # charges nothing: a refused write is not recorded, as with the count. Same sources as above. The
    # fastest console write the model allows, with the decision made and the hand already in place,
    # is one click, BB = 0.2 s (Kieras 1993), or Tab then Enter at the fastest typist the model lists,
    # 2 K = 2 x 0.08 s = 0.16 s (Card, Moran and Newell 1980). The default sits just under the faster,
    # at 0.15 s. A real second write also waits for the page to come back, which only adds to the
    # gap. It is a judgment, not a measurement, and nobody has timed a person on THIS console. 0 turns
    # the gap off. It must be shorter than the window, or the last write ages out of the window before
    # the gap is measured (checked below).
    admin_write_min_interval_seconds: float = Field(default=0.15, ge=0, allow_inf_nan=False)

    # Out-of-band user notification of security events (ASVS 6.3.5/6.3.7): email the affected user on
    # lockout / first-success-after-failures / password/email/role/disable changes. Email requires the
    # [alerts] SMTP transport to be configured (no SMTP means email is skipped). This toggle does not
    # touch the audit log; which events the /me/security-events feed shows is stated once, in
    # auth/notifications.py.
    notify_security_events: bool = True

    @model_validator(mode="after")
    def _check_floors_inside_their_windows(self) -> AuthSettings:
        # A gap as long as the window measures nothing: the limiter prunes the last write before it
        # compares, so the gap would silently fall back to the count. Refused at load instead.
        if (
            self.admin_write_rate_limit_enabled
            and self.admin_write_min_interval_seconds >= self.admin_write_rate_limit_window_seconds
        ):
            raise ValueError(
                "admin_write_min_interval_seconds must be shorter than "
                "admin_write_rate_limit_window_seconds"
            )
        # The same shape for the federated floor: at or past the flow TTL, every flow would expire
        # before it could complete. Checked whether or not federation is on, as the TTL itself is.
        if self.oidc_callback_min_elapsed_seconds >= self.oidc_flow_ttl_seconds:
            raise ValueError(
                "oidc_callback_min_elapsed_seconds must be shorter than oidc_flow_ttl_seconds"
            )
        # And for the MFA floor: at or past the idle timeout, every pending session would idle out
        # before its code could be accepted, so no account with a factor could finish signing in.
        idle_seconds = self.session_idle_timeout_minutes * 60
        if self.mfa_verify_min_elapsed_seconds >= idle_seconds:
            raise ValueError(
                # Named by the key an operator sets: the [auth] spelling is refused at load.
                "[auth].mfa_verify_min_elapsed_seconds must be shorter than "
                "[security].sign_out_after_idle_minutes"
            )
        return self

    @model_validator(mode="after")
    def _check_lockout_ceiling(self) -> AuthSettings:
        # ADR 0197: a ceiling below the base would make the first lock the longest one, which reads
        # as a working escalation and is not one. Refused rather than silently raised to the base.
        if self.lockout_max_minutes < self.lockout_minutes:
            raise ValueError(
                f"lockout_max_minutes ({self.lockout_max_minutes}) must be at least lockout_minutes "
                f"({self.lockout_minutes}): it is the ceiling an escalating lock doubles up to"
            )
        return self

    @field_validator("password_extra_context_words", mode="before")
    @classmethod
    def _split_extra_context_words(cls, v: object) -> object:
        # The environment carries a list as one comma-separated string, as the OIDC lists do. Unlike
        # them, an empty piece is KEPT so the check below can refuse it: "acme,,globex" is a typo,
        # and silently dropping the gap would hide it. A wholly blank value means "no site terms".
        # A JSON array is read as one, because split on commas it would load terms that still carry
        # the brackets and quotes, and those match nothing.
        if isinstance(v, str):
            text = v.strip()
            if not text:
                return []
            if text.startswith("["):
                # The helper returns rather than raises, so this refusal has no decode error on its
                # chain (BACKLOG #2085). It also turns json's RecursionError on a deeply nested value
                # into a refusal. The raw value stays out of the error's input too, as for every
                # settings model (_InputHidingModel, BACKLOG #296).
                parsed, refusal = json_loads_or_refusal(text)
                if refusal is not None:
                    raise ValueError(
                        "[auth].password_extra_context_words looks like a JSON array but does not "
                        f"parse ({refusal}); check its brackets, quotes and commas"
                    )
                return parsed
            return v.split(",")
        return v

    @field_validator("password_extra_context_words")
    @classmethod
    def _check_extra_context_words(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            stripped = raw.strip()
            if not stripped:
                raise ValueError(
                    "[auth].password_extra_context_words holds an empty or whitespace-only entry; "
                    "remove it (an empty term would match every password)"
                )
            if any(c.isspace() for c in stripped):
                # "acme health" would never refuse "AcmeHealth2026". Make the operator choose the
                # spellings rather than guess one for them.
                raise ValueError(
                    f"[auth].password_extra_context_words entry {stripped!r} contains whitespace; "
                    "list each spelling as its own term, for example 'acmehealth' and 'acme'"
                )
            term = stripped.lower()
            # Measured before lower-casing: lower() can lengthen a non-ASCII letter.
            if len(stripped) < EXTRA_CONTEXT_WORD_MIN_LENGTH:
                raise ValueError(
                    f"[auth].password_extra_context_words entry {term!r} is shorter than "
                    f"{EXTRA_CONTEXT_WORD_MIN_LENGTH} characters; the screen is a substring test, "
                    "so a term that short would refuse a large share of ordinary passphrases"
                )
            if term not in out:
                out.append(term)
        return out

    @model_validator(mode="after")
    def _check_extra_context_words_are_screened(self) -> AuthSettings:
        # Site terms only act through the context screen. With it off they would load and do
        # nothing, which reads as a working control. Refused rather than silently ignored.
        if self.password_extra_context_words and not self.password_check_context:
            raise ValueError(
                "[auth].password_extra_context_words is set but password_check_context is false, "
                "so no site term would be screened; turn the check on or remove the terms"
            )
        return self

    @field_validator("password_min_length")
    @classmethod
    def _check_password_min_length(cls, value: int) -> int:
        # BACKLOG #5397: at least the JSON sign-in, step-up and password-change requests and the
        # console's sign-in, step-up and password forms refuse a password longer than PASSWORD_MAX.
        # A temporary password is minted at least this long, plus a class suffix when a class rule
        # is on and the random part misses a class, so a higher floor could mint a credential those
        # surfaces refuse. The cap assumes the suffix whether or not a class rule is on. Refused at
        # load rather than lowered.
        if value > PASSWORD_MIN_LENGTH_MAX:
            raise ValueError(
                f"password_min_length must be at most {PASSWORD_MIN_LENGTH_MAX}: an engine-issued "
                "temporary password is at least that long, plus a "
                f"{len(TEMPORARY_PASSWORD_CLASS_SUFFIX)}-character suffix when a character-class "
                "rule is on and the random part misses a class, and the sign-in and "
                f"password-change requests accept no password over {PASSWORD_MAX} characters; "
                "the cap holds whether or not a class rule is on"
            )
        return value

    @field_validator("mfa_recovery_code_count")
    @classmethod
    def _check_recovery_count(cls, value: int) -> int:
        if not 0 <= value <= 50:
            raise ValueError("mfa_recovery_code_count must be between 0 and 50 (0 = disabled)")
        return value

    @field_validator(
        "oidc_allowed_endpoints",
        "oidc_scopes",
        "oidc_signing_algorithms",
        mode="before",
    )
    @classmethod
    def _split_oidc_lists(cls, v: object) -> object:
        # Allow env-setting a list key as one comma-separated string (MEFOR_AUTH_OIDC_SCOPES=...);
        # without this the "zero env-plumbing" property holds only for scalars (precedent: egress).
        # The string form only: these lists keep a TOML list as written (BACKLOG #2325 scoped the
        # list-form cleanup to the claim-value lists below).
        return _normalise_claim_value_list(v) if isinstance(v, str) else v

    @field_validator("oidc_allowed_username_domains", mode="before")
    @classmethod
    def _split_username_domains(cls, v: object) -> object:
        # The env string is comma-split with its blanks kept, so the check below can tell a blank
        # value from an empty one.
        return v.split(",") if isinstance(v, str) else v

    @field_validator("oidc_allowed_username_domains")
    @classmethod
    def _username_domains_name_a_suffix(cls, v: list[str], info: ValidationInfo) -> list[str]:
        # Compared with a token claim, so every form is stripped with blanks dropped, as the
        # claim-value lists are (BACKLOG #2325). Run after the type check, so any iterable pydantic
        # accepts arrives here as a list. BACKLOG #5131: a value that names something but holds
        # only blanks used to disable the [auth].ad_domain fallback as a TOML list, and to fall
        # back to it as the env string, so a blank variable over a real TOML list moved the check
        # to a suffix the value never named. It now refuses in every form while the list is read:
        # OIDC on and the suffix stripped (the claim check reads it only then). Otherwise it loads
        # as empty, as the sibling lists do. Only an unset setting or an explicit empty list falls
        # back. The value is not quoted. Both switches are declared above this field, so info.data
        # holds them; tests/test_auth_oidc.py pins that order, since a reorder would fail open.
        out = cast(list[str], _normalise_claim_value_list(v))
        read = info.data.get("oidc_enabled", False) and info.data.get(
            "oidc_username_strip_domain", True
        )
        if v and not out and read:
            raise ValueError(
                "[auth].oidc_allowed_username_domains holds only blank entries, so it names no UPN "
                "suffix. Where MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS is set, it replaces the "
                "TOML list. List at least one suffix; to fall back to [auth].ad_domain, leave the "
                "setting unset or empty in the file and unset in the environment"
            )
        return out

    @field_validator(
        "oidc_mfa_amr_values",
        "oidc_required_acr_values",
        "oidc_callback_floor_exempt_amr",  # BACKLOG #2388: a blank must never match a blank amr
        mode="before",
    )
    @classmethod
    def _split_oidc_claim_value_lists(cls, v: object) -> object:
        # The env string form, as _split_oidc_lists reads it, and BACKLOG #2325: the TOML list form
        # is normalised the same way, stripped and with blanks dropped. Before this a `[""]` was
        # truthy, so it passed the MFA-family guard, and the claim gate then accepted a token whose
        # acr was "" as MFA. A `[" phr"]` passed the guard and could never match. Scoped to the
        # lists compared with a token claim; a non-string item is left for the type check to refuse.
        return _normalise_claim_value_list(v)

    @field_validator("oidc_acr_values", "oidc_prompt")
    @classmethod
    def _normalise_space_separated_request(cls, v: str | None) -> str | None:
        # BACKLOG #2325, and #3221 for prompt: both requests are space-separated (OIDC Core, the
        # authentication request). A whitespace-only value names nothing, so it becomes None and the
        # authorization request does not carry it, rather than the raw blanks it used to send.
        if v is None:
            return None
        return " ".join(v.split()) or None

    @field_validator("ad_tls_ca_cert_pin", "oidc_tls_ca_cert_pin")
    @classmethod
    def _refuse_a_blank_ca_cert_pin(cls, v: str | None, info: ValidationInfo) -> str | None:
        return refuse_a_blank_anchor_pin(v, f"[auth].{info.field_name}")

    @field_validator("ad_tls_crl_file", "oidc_tls_crl_file")
    @classmethod
    def _auth_crl_file_exists(cls, v: str | None, info: ValidationInfo) -> str | None:
        return _refuse_a_missing_crl_file(v, f"[auth].{info.field_name}")

    @model_validator(mode="after")
    def _check_chain_needs_crl_and_ca(self) -> AuthSettings:
        # Vault BACKLOG #5511. With no CRL file the flag would read as a control that is on while
        # nothing is checked. With no CA file the hop trusts the OS store, where the whole-chain
        # start rule would need a CRL from every root it loads, so the builder would refuse it at
        # start; refusing here says so at load, even with the hop off.
        # Each value read as an attribute, so a renamed field fails type checking, not a load.
        hops = (
            (
                "oidc",
                self.oidc_tls_crl_check_chain,
                self.oidc_tls_crl_file,
                self.oidc_tls_ca_cert_file,
            ),
            ("ad", self.ad_tls_crl_check_chain, self.ad_tls_crl_file, self.ad_tls_ca_cert_file),
        )
        for prefix, chain, crl_file, ca_file in hops:
            if not chain:
                continue
            for needed, value in (("crl_file", crl_file), ("ca_cert_file", ca_file)):
                if not value:
                    raise ValueError(
                        f"[auth].{prefix}_tls_crl_check_chain = true requires "
                        f"[auth].{prefix}_tls_{needed}: the whole-chain check reads the CRLs in "
                        f"[auth].{prefix}_tls_crl_file against the CAs in "
                        f"[auth].{prefix}_tls_ca_cert_file alone"
                    )
        return self

    @field_validator("kerberos_spn")
    @classmethod
    def _check_kerberos_spn(cls, value: str | None) -> str | None:
        # Refuse a malformed SPN at load, not at the first browser login (BACKLOG #275).
        if value:
            split_kerberos_spn(value)
        return value

    @field_validator("kerberos_realm")
    @classmethod
    def _check_kerberos_realm(cls, value: str | None) -> str | None:
        # Unset or empty reads as unset, as kerberos_spn does; the model validator then refuses
        # it when kerberos_enabled is on.
        if value:
            check_kerberos_realm(value)
        return value

    @field_validator("oidc_clock_skew_seconds")
    @classmethod
    def _check_oidc_skew(cls, value: int) -> int:
        if not 0 <= value <= 300:
            raise ValueError("oidc_clock_skew_seconds must be between 0 and 300")
        return value

    @field_validator("oidc_jwks_ttl_seconds", "oidc_jwks_min_refetch_seconds")
    @classmethod
    def _check_oidc_jwks_interval(cls, value: int, info: ValidationInfo) -> int:
        # JwksCache reads both as floats and refuses an int past the float range at construction
        # (BACKLOG #6904), so the load refuses it too: `check` and `verify` then refuse what
        # `serve` would. The value is withheld.
        try:
            float(value)
        except OverflowError:
            raise ValueError(
                f"{info.field_name} is too large for a float (value withheld)"
            ) from None
        return value

    @field_validator("oidc_flow_ttl_seconds")
    @classmethod
    def _check_oidc_flow_ttl(cls, value: int) -> int:
        # Bounded at BOTH ends (BACKLOG #1156, ASVS 10.1.2), because each end fails differently.
        # FLOOR: the value becomes the flow cookie's `Max-Age`, so at or below zero the browser
        # discards the cookie on receipt and every federated login then fails `flow_binding_missing`
        # with nothing naming the cause. CEILING: this is both the single-use replay window for the
        # staged `(state, nonce, code_verifier)` and how long one abandoned flow holds an
        # `oidc_flow_cache_max` slot -- see that field for why the cache rejects rather than evicts.
        #
        # The endpoints are a JUDGMENT with no measured anchor, and no neighbouring field supplies
        # one. What is NOT a judgment is that
        # an unbounded value is wrong in both directions.
        if not 30 <= value <= 1800:
            raise ValueError("oidc_flow_ttl_seconds must be between 30 and 1800")
        return value

    @field_validator("oidc_max_age_seconds")
    @classmethod
    def _check_oidc_max_age(cls, value: int) -> int:
        # Bounded at both ends, and the floor is what makes "no off switch" true. At 0 the IdP must
        # re-authenticate on every sign-in, which is `prompt=login` and destroys single sign-on; a
        # few seconds is that in practice. The 5-minute floor and the 24-hour ceiling are a JUDGMENT
        # with no measured anchor, like the flow-TTL bounds above. The ceiling keeps the knob from
        # quietly becoming "unbounded"; the 12-hour absolute session cap sits below it anyway.
        if not 300 <= value <= 86400:
            raise ValueError(
                "oidc_max_age_seconds must be between 300 and 86400 (there is no off switch: the "
                "IdP authentication recency bound is always enforced when oidc_enabled is set)"
            )
        return value

    @field_validator("totp_skew_steps")
    @classmethod
    def _check_totp_skew(cls, value: int) -> int:
        # 0 = strict (current step only, ASVS 6.5.5); 1/2 = the documented network-delay opt-out. A
        # negative window is meaningless and a wider-than-2 window materially weakens replay resistance.
        if not 0 <= value <= 2:
            raise ValueError(
                "totp_skew_steps must be 0, 1, or 2 (0 = strict current-step only; "
                "1/2 = RFC-6238 clock-skew tolerance)"
            )
        return value

    @field_validator("ad_connect_timeout", "ad_receive_timeout", "ad_group_search_deadline")
    @classmethod
    def _check_ad_timeout(cls, value: float, info: ValidationInfo) -> float:
        # Must stay FINITE and positive (ASVS 13.1.3): ldap3 treats a None, or a 0 connect_timeout, as
        # "wait forever", which is exactly the unbounded wait these settings exist to remove, and
        # inf/NaN are the same hole by another spelling. (A 0 receive_timeout instead makes the socket
        # non-blocking, so every read fails at once.) Rejected at config load, not at bind time.
        if not value > 0 or value == float("inf"):
            raise ValueError(
                f"{info.field_name} must be a finite number of seconds > 0 "
                "(inf, NaN or a None connect timeout would mean an unbounded LDAP wait; 0 or a "
                "negative value would fail every LDAP read or connect)"
            )
        # A huge finite value overflows socket.settimeout / setsockopt (measured from about 3e6 s on
        # Windows) with OverflowError or TypeError. auth/ldap.py now maps those to LdapError, so a
        # sign-in would fail as a directory error and be audited (BACKLOG #2566), but it would fail
        # every time. The cap refuses the value at load instead, far below that point.
        if value > _AD_TIMEOUT_MAX_SECONDS:
            raise ValueError(
                f"{info.field_name} must be at most {_AD_TIMEOUT_MAX_SECONDS:g} "
                f"seconds (got {value:g}); the cap keeps the value far below where a socket "
                "timeout overflows"
            )
        return value

    @field_validator("ad_session_recheck_seconds")
    @classmethod
    def _check_ad_recheck_seconds(cls, value: int) -> int:
        # 0 = off. Anything else must be at least 60 s: a pass costs one LDAP bind per
        # signed-in directory user, so a mistyped `1` would hammer the domain controller.
        if value < 0:
            raise ValueError("ad_session_recheck_seconds must be >= 0 (0 = disabled)")
        if 0 < value < 60:
            raise ValueError(
                "ad_session_recheck_seconds must be 0 (disabled) or >= 60 — a shorter interval "
                "would bind against the domain controller once per signed-in user per few seconds"
            )
        return value

    @field_validator("ad_session_recheck_strikes")
    @classmethod
    def _check_ad_recheck_strikes(cls, value: int) -> int:
        # >=1: a zero would revoke on the first ambiguous probe, defeating the whole point.
        if not 1 <= value <= 10:
            raise ValueError("ad_session_recheck_strikes must be between 1 and 10")
        return value

    @field_validator("ad_session_recheck_max_users")
    @classmethod
    def _check_ad_recheck_max_users(cls, value: int) -> int:
        if value < 1:
            raise ValueError("ad_session_recheck_max_users must be >= 1")
        return value

    @field_validator("ad_reconcile_outage_passes")
    @classmethod
    def _check_ad_reconcile_outage_passes(cls, value: int) -> int:
        # >=2: one unreachable pass is a blip, and paging on it would page on every blip. <=100:
        # a larger value would switch the page off in all but name.
        if not 2 <= value <= 100:
            raise ValueError("ad_reconcile_outage_passes must be between 2 and 100")
        return value

    @field_validator("ad_session_revoke_max")
    @classmethod
    def _check_ad_revoke_max(cls, value: int) -> int:
        if value < 0:
            raise ValueError("ad_session_revoke_max must be >= 0")
        return value

    @field_validator("ad_session_revoke_max_fraction")
    @classmethod
    def _check_ad_revoke_fraction(cls, value: float) -> float:
        # At 0.0 any revocation exceeds the proportional half, so every pass above the absolute cap
        # trips on any estate, a genuine offboarding wave included; refused. At 1.0 it is never
        # exceeded, so the whole breaker is dead; `_refuse_a_dead_breaker_fraction` refuses that
        # while the reconciler can run (#3085).
        if not 0.0 < value <= 1.0:
            raise ValueError(
                "ad_session_revoke_max_fraction must be > 0.0 and <= 1.0, and below 1.0 while the "
                "directory reconciler runs"
            )
        return value

    @property
    def plain_ldap_bind(self) -> bool:
        """Whether AD is on and its ``ad_server`` is not an LDAPS address (vault BACKLOG #2354).

        Read by at least the refusal below, which turns it away at every posture (vault BACKLOG
        #3533 item 1). The scheme test is :func:`is_ldaps_address`, which ``LdapAuthenticator``
        shares."""
        return (
            self.ad_enabled and self.ad_server is not None and not is_ldaps_address(self.ad_server)
        )

    @field_validator("oidc_issuer")
    @classmethod
    def _issuer_fits_the_column(cls, value: str | None) -> str | None:
        """BACKLOG #2331. Counted in UTF-16 units, not code points: the column this protects, SQL
        Server ``NVARCHAR(256)``, counts units, and a character outside the Basic Multilingual Plane
        takes two. ``surrogatepass`` so a lone surrogate is counted rather than raising an encoding
        error that quotes it. The message names the limit, never the value."""
        if (
            value is not None
            and len(value.encode("utf-16-le", "surrogatepass")) // 2 > _OIDC_ISSUER_MAX
        ):
            raise ValueError(
                f"[auth].oidc_issuer must be at most {_OIDC_ISSUER_MAX} UTF-16 code units, the"
                " width of the column a federated binding stores it in"
            )
        return value

    @model_validator(mode="after")
    def _require_ad_fields(self) -> AuthSettings:
        """AD/SSO need their connection essentials present when enabled."""
        if self.ad_enabled and (self.ad_server is None or self.ad_user_search_base is None):
            raise ValueError("ad_enabled requires: ad_server, ad_user_search_base")
        if self.plain_ldap_bind:
            # Vault BACKLOG #3533 item 1: refused at every posture, with no escape, as verify-off
            # LDAPS is. A loopback ldap:// (an on-box LDAPS proxy) is refused too.
            raise ValueError(
                "ad_enabled requires an ldaps:// ad_server: a plain ldap:// SIMPLE bind would send the "
                "service-account and user passwords in cleartext, and it is refused with no escape. "
                "Use an ldaps:// ad_server, and pin an internal CA with ad_tls_ca_cert_file if the "
                "directory needs one"
            )
        if self.ad_enabled and self.ad_bind_dn is None:
            raise ValueError("ad_enabled requires a service account: ad_bind_dn")
        if (
            self.ad_enabled
            and self.ad_bind_password is None
            and self.ad_bind_password_secret is None
        ):
            # The service-account password may come from the env (ad_bind_password via
            # MEFOR_AUTH_AD_BIND_PASSWORD) OR a [secrets].provider reference (ad_bind_password_secret,
            # ADR 0019 §5) — but one of them must be present, or the SIMPLE bind has no credential.
            raise ValueError(
                "ad_enabled requires a service-account password: set ad_bind_password (via "
                "MEFOR_AUTH_AD_BIND_PASSWORD) or ad_bind_password_secret (a [secrets].provider reference)"
            )
        if self.kerberos_enabled and not self.ad_enabled:
            raise ValueError("kerberos_enabled requires ad_enabled (SSO resolves roles via AD)")
        if self.kerberos_enabled and not self.kerberos_realm:
            # BACKLOG #2610; the field's comment says why there is no default.
            raise ValueError(
                "kerberos_enabled requires kerberos_realm, the one Kerberos realm whose users may "
                "sign in, e.g. EXAMPLE.COM"
            )
        if (
            self.ad_session_recheck_seconds
            and not self.ad_enabled
            and "ad_session_recheck_seconds" in self.model_fields_set
        ):
            # Refuse rather than no-op: an operator who set this believes directory revocation now
            # propagates. A silently-dead security control is worse than never having enabled it.
            #
            # Keyed on model_fields_set, not on the value, since the hardened SHIPPED default (300, ADR
            # 0148 GIVEN 1) is non-zero: refusing it unconditionally would fail startup on every
            # deployment that does not use AD, which is most of them. An untouched default carries no
            # operator belief to falsify, and it is inert anyway — should_reconcile() also requires an
            # LDAP client. An explicitly typed value still refuses, which is the case the rule is for.
            raise ValueError(
                "ad_session_recheck_seconds requires ad_enabled (the reconciler re-resolves "
                "principals through the same LDAP service-account bind)"
            )
        return self

    @property
    def reconciler_configured(self) -> bool:
        """Whether the directory session reconciler is set to run: AD on and a non-zero interval.
        ``AuthService.directory_reconcile_enabled`` also needs an LDAP client, which settings
        cannot see."""
        return self.ad_enabled and self.ad_session_recheck_seconds > 0

    @property
    def ad_reconcile_unreached_window(self) -> int:
        """How many of one account's last probes the unreachable-account page weighs (BACKLOG
        #3100, #3709 closing step 6): ``2K - 1`` for K ``ad_reconcile_outage_passes``, so K
        failures in it outnumber the answers. Said once here, for the service and the loosening
        text alike."""
        return 2 * self.ad_reconcile_outage_passes - 1

    @model_validator(mode="after")
    def _refuse_a_dead_breaker_fraction(self) -> AuthSettings:
        """BACKLOG #3085. Refuse a fraction under which the mass-revoke breaker never trips.

        ``breaker_tripped`` in ``auth/reconcile.py`` trips only when a pass's revocations exceed
        BOTH thresholds. A pass never revokes more accounts than it probed, so a 1.0 fraction is never
        exceeded and the whole breaker is dead. Checked only while the reconciler can run. A budget
        at or below the cap also leaves it dead, and is warned of rather than refused (owner ruling
        2026-10-17); :meth:`breaker_budget_warning` says why. At least one more dead case is
        neither: an estate with no more signed-in directory users than the cap.
        """
        if self.reconciler_configured and self.ad_session_revoke_max_fraction >= 1.0:
            raise ValueError(
                "ad_session_revoke_max_fraction must be below 1.0 while the directory reconciler "
                "runs: a pass never revokes more accounts than it probed, so at 1.0 the mass-revoke "
                "breaker can never trip"
            )
        return self

    def breaker_budget_warning(self) -> str | None:
        """The start-up warning for a budget at or below the revoke cap, or ``None`` (BACKLOG #3085).

        A pass probes at most ``ad_session_recheck_max_users`` accounts, so it can never revoke more
        than ``ad_session_revoke_max`` of them, and with the AND in ``breaker_tripped`` the breaker
        never trips. Warned of, not refused (owner ruling 2026-10-17): refusing it would force a
        small-budget site to a cap so low that every revoking pass trips, and revocation stops."""
        if not self.reconciler_configured:
            return None
        if self.ad_session_recheck_max_users > self.ad_session_revoke_max:
            return None
        return (
            f"[auth].ad_session_recheck_max_users ({self.ad_session_recheck_max_users}) is at or "
            f"below [auth].ad_session_revoke_max ({self.ad_session_revoke_max}): a pass probes at "
            "most that many accounts, so it can never revoke more than the cap, and the "
            "mass-revoke circuit breaker can never trip. Revocation still works. To arm the "
            "breaker, raise ad_session_recheck_max_users above ad_session_revoke_max. Lowering "
            "the cap instead makes a pass that revokes its whole small sample trip."
        )

    @property
    def oidc_private_key_jwt(self) -> bool:
        """Whether the OIDC client authenticates with a signed assertion, not a secret (BACKLOG #296).

        The one comparison every reader shares, so no two of them can spell the method differently.
        """
        return self.oidc_token_endpoint_auth_method == "private_key_jwt"  # nosec B105 -- a method name, not a credential

    @model_validator(mode="after")
    def _require_oidc_fields(self) -> AuthSettings:
        """Federated OIDC needs its pinned endpoints + a fail-closed posture when enabled (ADR 0142).

        The redirect origin is cross-section (``[api].public_origin``), so that one check lives on
        :class:`ServiceSettings`; everything self-contained to ``[auth]`` is enforced here.
        """
        if not self.oidc_enabled:
            return self
        if not self.ad_enabled:
            # Hybrid-only: a federated login resolves roles against on-prem AD (same as Kerberos SSO).
            raise ValueError(
                "oidc_enabled requires ad_enabled (federated logins resolve roles via AD)"
            )

        # BLANK, not merely empty — the same test the client-secret guard below already applies, and
        # for the same reason. `if not value` catches "" and lets "   " through, so a stray space in
        # a config file or an NSSM environment entry produced a whitespace-only value that loaded
        # clean. This validator disagreed with itself about what "missing" means: measured before the
        # fix, `oidc_client_id=""` was refused while "   " and "\t" both loaded.
        #
        # It is not cosmetic for `oidc_client_id`, which is the expected `aud` — the ID Token
        # audience check would have compared an incoming claim against whitespace. For the four
        # pinned URLs it deferred the failure to the https check below, which then reports a SCHEME
        # problem for what is really a missing value. Whitespace is stripped for the TEST only; the
        # value itself is never rewritten (BACKLOG #1161, ASVS 10.5.4).
        missing = [
            name
            for name, value in (
                ("oidc_issuer", self.oidc_issuer),
                ("oidc_client_id", self.oidc_client_id),
                ("oidc_authorization_endpoint", self.oidc_authorization_endpoint),
                ("oidc_token_endpoint", self.oidc_token_endpoint),
                ("oidc_jwks_uri", self.oidc_jwks_uri),
            )
            if not (value or "").strip()
        ]
        if missing:
            raise ValueError(f"oidc_enabled requires: {', '.join(missing)}")

        # EMPTY, not just absent. `is None` was the test here, and it let the most common shape of a
        # missing secret straight through: an env var exported with no value. `MEFOR_AUTH_OIDC_CLIENT_SECRET=`
        # in a service wrapper or an NSSM environment entry produces `""`, which is not None, so the guard
        # that exists to make a missing client secret fail at CONFIG LOAD did not fire — the failure moved
        # to the first token exchange, as an IdP rejection an operator has to go read a proxy log to
        # understand. `if not value` is already the emptiness test used by the `missing` list ten lines
        # above; this line was the only one in the validator that disagreed. Whitespace is stripped for the
        # test only — the value itself is never rewritten.
        def given(*values: str | None) -> bool:
            return any((v or "").strip() for v in values)

        has_secret = given(self.oidc_client_secret, self.oidc_client_secret_ref)
        # BACKLOG #296. The same blank-is-missing rule for the signing key.
        has_key = given(self.oidc_client_private_key, self.oidc_client_private_key_ref)
        if self.oidc_private_key_jwt and not has_key:
            raise ValueError(
                "oidc_token_endpoint_auth_method='private_key_jwt' requires a NON-EMPTY signing "
                "key: set oidc_client_private_key (inline PEM via "
                "MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY, or a path to a PEM file) or "
                "oidc_client_private_key_ref (a [secrets].provider reference)",
            )
        # The signer sends any non-empty `kid` verbatim, so a blank or space-padded one would reach
        # the IdP as a key id that matches nothing. Refused rather than trimmed. A blank certificate
        # or passphrase is refused for the same reason: either would be used as given.
        kid = self.oidc_client_assertion_key_id
        if (
            self.oidc_private_key_jwt
            and kid is not None
            and (not kid.strip() or kid != kid.strip())
        ):
            raise ValueError(
                "oidc_client_assertion_key_id is blank or has leading or trailing whitespace",
            )
        # The key reference too: the resolver treats a whitespace-only reference as set, and an
        # empty one as unset, so only the whitespace-only one is refused.
        blank = [
            name
            for name in ("oidc_client_certificate", "oidc_client_private_key_password")
            if getattr(self, name) is not None and not given(getattr(self, name))
        ]
        key_ref = self.oidc_client_private_key_ref
        if key_ref and not given(key_ref):
            blank.append("oidc_client_private_key_ref")
        if self.oidc_private_key_jwt and blank:
            raise ValueError(f"{', '.join(blank)} is set but blank; remove it or give a value")
        # The provider reference would win silently over the literal, so both is refused.
        if (
            self.oidc_private_key_jwt
            and given(self.oidc_client_private_key)
            and given(self.oidc_client_private_key_ref)
        ):
            raise ValueError(
                "set oidc_client_private_key or oidc_client_private_key_ref, not both: the "
                "reference would be used and the other ignored",
            )
        # A credential the configured method never sends is a live credential nobody uses. Refused
        # rather than ignored, so the configuration says exactly what goes on the wire.
        if self.oidc_private_key_jwt and has_secret:
            raise ValueError(
                "oidc_token_endpoint_auth_method='private_key_jwt' never sends the client "
                "secret: remove oidc_client_secret / oidc_client_secret_ref",
            )
        if not self.oidc_private_key_jwt and not has_secret:
            raise ValueError(
                "oidc_enabled requires a NON-EMPTY client secret: set oidc_client_secret (via "
                "MEFOR_AUTH_OIDC_CLIENT_SECRET) or oidc_client_secret_ref (a [secrets].provider "
                "reference). An env var exported with no value counts as missing.",
            )
        # The signing key's two rules above, for the secret. The resolver reads a whitespace-only
        # reference as set, and the reference wins silently over the literal. An EMPTY reference
        # reads as unset everywhere (an env var exported with no value), so only whitespace refuses.
        secret_ref = self.oidc_client_secret_ref
        if not self.oidc_private_key_jwt:
            if secret_ref and not given(secret_ref):
                raise ValueError(
                    "oidc_client_secret_ref is set but blank; remove it or give a value"
                )
            if given(self.oidc_client_secret) and given(secret_ref):
                raise ValueError(
                    "set oidc_client_secret or oidc_client_secret_ref, not both: the reference "
                    "would be used and the other ignored"
                )
        stray = [
            name
            for name in (
                "oidc_client_private_key",
                "oidc_client_private_key_ref",
                "oidc_client_private_key_password",
                "oidc_client_assertion_key_id",
                "oidc_client_certificate",
            )
            if given(getattr(self, name))
        ]
        # A non-default assertion shape set beside the secret method is dead config too.
        if self.oidc_client_assertion_algorithm is not SignatureAlgorithm.RS256:
            stray.append("oidc_client_assertion_algorithm")
        if self.oidc_client_assertion_audience != "token_endpoint":
            stray.append("oidc_client_assertion_audience")
        if not self.oidc_private_key_jwt and stray:
            raise ValueError(
                f"{', '.join(stray)} apply only with "
                "oidc_token_endpoint_auth_method='private_key_jwt'; the configured method is "
                "'client_secret_post', which sends the client secret and no assertion",
            )

        # Every pinned URL must be https (no dev escape — this is an off-box trust boundary) and its
        # host must appear in the allow-list, which must itself be non-empty.
        if not self.oidc_allowed_endpoints:
            raise ValueError("oidc_enabled requires a non-empty oidc_allowed_endpoints allow-list")
        allowed = set(self.oidc_allowed_endpoints)
        for name, url in (
            ("oidc_issuer", self.oidc_issuer),
            ("oidc_authorization_endpoint", self.oidc_authorization_endpoint),
            ("oidc_token_endpoint", self.oidc_token_endpoint),
            ("oidc_jwks_uri", self.oidc_jwks_uri),
        ):
            parts = urlsplit(url or "")
            # Neither refusal quotes the URL: it can carry credentials in its userinfo, and with
            # no "https://" urlsplit reads the text before the first ':' as the scheme.
            if parts.scheme != "https":
                raise ValueError(f"[auth].{name} must be an https URL")
            # A user name or password in a pinned URL would be printed by verify and, for the
            # token endpoint, sent as the assertion's aud. Refused rather than stripped.
            if parts.username is not None or parts.password is not None:
                raise ValueError(f"[auth].{name} must not carry a user name or password")
            if parts.hostname not in allowed:
                # Neither the host nor the allow-list is quoted (BACKLOG #5109): the host is read
                # from the value, so the reason above for not quoting the URL holds for it, and an
                # allow-list entry is not checked to be a host, so a pasted URL there can hold one.
                raise ValueError(
                    f"[auth].{name} host is not in oidc_allowed_endpoints (the URL's host is "
                    "read in lower case and compared with each entry exactly)"
                )

        # A gate that can never fire is worse than none: require at least one MFA family populated.
        if self.oidc_require_mfa_claim and not (
            self.oidc_mfa_amr_values or self.oidc_required_acr_values
        ):
            raise ValueError(
                "oidc_require_mfa_claim=true needs at least one of oidc_mfa_amr_values / "
                "oidc_required_acr_values (an MFA gate that can never match is refused)"
            )
        # BACKLOG #2388: an exempt amr names a sign-in with NO human step, and an MFA amr names one
        # with a human factor. A value on both lists would exempt every token the gate admits by
        # it, which is the floor turned off while the loosening entry says it is narrower than
        # that. Refused rather than quietly dropped. The text quotes no configured value.
        if self.oidc_require_mfa_claim and (
            set(self.oidc_callback_floor_exempt_amr) & set(self.oidc_mfa_amr_values)
        ):
            raise ValueError(
                "oidc_callback_floor_exempt_amr names a value oidc_mfa_amr_values accepts as MFA, "
                "so every sign-in the claim gate admits by that value would skip "
                "oidc_callback_min_elapsed_seconds. List only the amr values that mark a sign-in "
                "with no human step"
            )

        # BACKLOG #2032: `oidc_acr_values` is only a REQUEST. It rides the authorization URL, and
        # the claim gate checks the returned `acr` against `oidc_required_acr_values` alone (and
        # only while `oidc_require_mfa_claim` is on), which defaults to empty. So setting just the
        # request would ask the IdP for an assurance class and check nothing that came back.
        # Refused rather than inferred: acr values are not ordered, so treating the requested set
        # as the accepted set would silently turn a request into a requirement. An explicit
        # required list makes the operator state what they accept.
        requested_acr = (self.oidc_acr_values or "").split()
        # BACKLOG #2325: a request with the claim gate OFF. _check_mfa_gate then returns before it
        # reads acr at all, so nothing checks the answer, however oidc_required_acr_values is set.
        # Checked FIRST, so the #2032 advice below never sends an operator with the gate off to set
        # a required list that this check would then refuse. The text quotes no configured value.
        if requested_acr and not self.oidc_require_mfa_claim:
            raise ValueError(
                "oidc_acr_values requests an acr from the identity provider while "
                "oidc_require_mfa_claim is false, and the claim gate reads no acr while it is off, "
                "so nothing checks the acr the identity provider returns. Turn "
                "oidc_require_mfa_claim on, or remove oidc_acr_values"
            )
        # Load strips oidc_required_acr_values and drops blanks (BACKLOG #2325), so empty is "none".
        if requested_acr and not self.oidc_required_acr_values:
            raise ValueError(
                f"oidc_acr_values requests {requested_acr} from the identity provider, but "
                "oidc_required_acr_values names no acr value, so nothing checks the acr the "
                "identity provider returns. Set oidc_required_acr_values to the acr values this "
                "engine accepts, or remove oidc_acr_values. The gate reads "
                "oidc_required_acr_values only while oidc_require_mfa_claim is true"
            )

        # The callback route is registered at the literal DEFAULT path, while the redirect_uri handed
        # to the IdP is built from this key — so a non-default value would only fail at the last hop
        # of a live login, as an IdP-side redirect_uri mismatch or a 404 the operator cannot place.
        # AC-9 says an unusable combination is refused at load, naming the exact key.
        default_redirect_path = type(self).model_fields["oidc_redirect_path"].default
        if self.oidc_redirect_path != default_redirect_path:
            raise ValueError(
                f"oidc_redirect_path is fixed at {default_redirect_path!r} in this release: the "
                f"browser callback route is registered at that literal path, so a different value "
                f"would be advertised to the identity provider but never served"
            )

        # Refuse rather than strip a UPN suffix unchecked (OIDC Core §5.7: preferred_username is
        # neither unique nor stable). Before ADR 0184 an unchecked suffix let a federated principal
        # choose which on-prem account it resolved to; the bound (issuer, sub) pair now selects the
        # account, so this check is defence in depth on the claim.
        if self.oidc_username_strip_domain and not self.effective_oidc_username_domains:
            raise ValueError(
                "oidc_username_strip_domain=true requires oidc_allowed_username_domains (or "
                "[auth].ad_domain to fall back to): the claim's UPN suffix must be checked before "
                "it is stripped. The bound (issuer, sub) pair selects the account, so this check "
                "is defence in depth on the claim"
            )

        # Coerce the pinned algorithms through the closed enum (forecloses alg:none / HS* at config).
        try:
            [SignatureAlgorithm(a) for a in self.oidc_signing_algorithms]
        except ValueError as exc:
            raise ValueError(
                f"oidc_signing_algorithms must all be supported JWS algorithms: {exc}"
            ) from exc
        return self

    @property
    def effective_oidc_username_domains(self) -> tuple[str, ...]:
        """The UPN suffixes a federated ``username`` claim may carry, in the compare form.

        Explicit ``oidc_allowed_username_domains`` wins; otherwise fall back to the single
        ``ad_domain`` the LDAP layer already builds UPNs from (``auth/ldap.py``). Empty means no
        suffix source applies, which the validator above refuses with OIDC enabled and stripping on.
        """
        # Its own rule, not the shared domain rule (BACKLOG #3075 item 3, declined): an entry is
        # compared with the raw suffix an identity provider writes into a claim, not with a DNS
        # name the engine resolves, and a UPN suffix may be non-ASCII or hold an underscore,
        # both of which the shared rule refuses. upn_suffix_key is the form the claim is compared
        # in, so a change to one side of this compare cannot stop or start a match on its own.
        # A list of only blanks is refused at its field while the list is read, and loads as empty
        # otherwise (BACKLOG #5131), so a non-empty list here names a suffix. The blank filter
        # stays for a model built past that.
        if self.oidc_allowed_username_domains:
            return tuple(
                upn_suffix_key(d.strip()) for d in self.oidc_allowed_username_domains if d.strip()
            )
        # A blank ad_domain is no source: its key would allow-list the empty suffix past the load
        # refusal above. The plain strip() is for operator text, which a paste can pad; a claim
        # gets only the ASCII strip in upn_suffix_key.
        if self.ad_domain and self.ad_domain.strip():
            return (upn_suffix_key(self.ad_domain.strip()),)
        return ()


#: Characters permitted in a free-form environment NAME (it selects ``environments/<name>.toml``, so
#: it must be a safe single path segment).
_ENV_NAME_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def is_valid_environment_name(name: object) -> bool:
    """Whether ``name`` may name an environment: non-empty, of :data:`_ENV_NAME_ALLOWED` only, and
    not a name whose ``<name>.toml`` Windows reserves, such as ``nul``, ``con`` or ``com1``
    (:func:`ntpath.isreserved`), on every platform, so a config means the same file everywhere
    (BACKLOG #8269). The settings load applies it, and the environment file read,
    ``config.environments.values_file_path``, refuses the same names with its own two messages.
    ``messagefoundry.service.is_safe_environment``, which stays stdlib-only for the tray, applies
    the same two tests, and a test holds the predicates equal."""
    return (
        isinstance(name, str)
        and bool(name)
        and set(name) <= _ENV_NAME_ALLOWED
        and not ntpath.isreserved(f"{name}.toml")
    )


#: Built-in environment names whose **production tier** is derived when ``[security]
#: .production_instance`` is left unset — back-compat with the original dev/staging/prod tiers. A
#: CUSTOM name must set it explicitly (it is never inferred from a free-form string), so a
#: 'test'/'poc' instance can never default permissive (ADR 0017).
#:
#: **This used to carry a data class as well, and no longer does (BACKLOG #1279).** ADR 0148 GIVEN 1
#: had already made all three names derive PHI; what remained was a per-instance opt-out
#: (``[security].handles_real_patient_data = false``) that silenced the whole PHI gate family at
#: once. That combined override is retired: every instance carries patient data, and an operator who
#: needs a specific gate relaxed uses that gate's own switch. The tier below still differs across the
#: three — prod alone is the production tier, which drives the AI data-scope ceiling and the
#: DEBUG-log refusal, not the security refuse/warn dial (that is ``[security].enforcement``).
_KNOWN_ENV_POSTURE: dict[str, bool] = {
    "dev": False,
    "staging": False,
    "prod": True,
}

#: BACKLOG #95 -- the ``[ai].provider`` values the engine can actually SERVICE.
#:
#: **Its source of truth is ``AiBroker.chat``**
#: (:mod:`messagefoundry.transports.ai_broker`), which builds ONE wire shape unconditionally: an
#: Anthropic Messages body with ``x-api-key`` and ``anthropic-version`` headers, and an
#: ``_extract_text`` that assumes Anthropic's content-block list. There is no provider registry, no
#: dispatch, and ``AiBroker.provider`` has zero readers -- so the serviceable set is exactly one entry
#: and NOTHING can derive it. That makes this list hand-maintained, which is a real cost: it decays
#: the moment a second wire shape is added and nobody widens it.
#:
#: **The failure to avoid is the inverse one, and it is the tempting one:** listing aspirational names
#: (``azure_openai``, ``bedrock``, ``ollama``) would ACCEPT configurations the broker still cannot
#: service, turning a clean config-time refusal back into the opaque runtime 502 this validator exists
#: to eliminate. The list must describe what ``chat()`` can send, never what the roadmap intends.
_SERVICEABLE_AI_PROVIDERS = frozenset({"claude"})


def _host_list_entries(
    value: list[str],
    setting: str,
    problem: Callable[[str], str | None] = allow_entry_problem,
    forms: str = "'host', 'host:port', '[v6]' or '[v6]:port', such as 'db.example.org:5432' or "
    "'[2001:db8::10]:6661'",
) -> list[str]:
    """``value``, a ``host[:port]`` allowlist, with each entry stripped, or a refusal naming
    ``setting`` and the first entry that is blank or that ``problem`` refuses (BACKLOG #5915).

    The matcher reads every entry with :func:`~messagefoundry.hostlist.parse_allow_entry`, and an
    entry it cannot read matches nothing, so it would load and quietly admit nothing. A blank entry
    is refused rather than dropped: dropping it would turn a list that admits nothing into an unset
    one, which the audited opt-out reads as admitting any host. The environment form drops blank
    items before this runs, as it always has. The refusal names the entry by its position, from 1,
    not by text, as the ``allowed_ech_sidecar`` refusal does: an operator who pasted a URL,
    credential and all, would otherwise find it in the error. ``forms`` is the remedy it names."""
    cleaned: list[str] = []
    for position, raw in enumerate(value, start=1):
        item = raw.strip()
        why = "it is blank" if not item else problem(item)
        if why is not None:
            raise ValueError(
                f"{setting} entry {position} is refused: {why}. Write each entry as {forms}"
            )
        cleaned.append(item)
    return cleaned


def _db_entry_problem(entry: str) -> str | None:
    """:func:`~messagefoundry.hostlist.allow_entry_problem`, and an ``[egress].allowed_db`` entry
    that names an IPv6 address or holds more than one ``:``, which no DATABASE server can match
    (BACKLOG #5915). Those two reasons come before the generic one, which would tell the operator
    to write ``[v6]``; a URL or a path keeps the generic reason, which names it as one."""
    text = entry.strip()
    if "://" in text or "@" in text or "/" in text:
        return allow_entry_problem(text)
    parsed = parse_allow_entry(text)
    if parsed is not None and isinstance(parsed[0], ipaddress.IPv6Address):
        what = "it names an IPv6 address"
    elif text.count(":") > 1:
        what = "it holds more than one ':'"
    else:
        return allow_entry_problem(text)
    return (
        f"{what}, and while this list is set a DATABASE server holding a ':' is refused whatever "
        "the entries say, so name the server by a host name and list that"
    )


class AiSettings(_Section):
    """Central AI-assistance policy plus the instance's active **environment name** and security
    **posture**. The two AI axes (mode + data scope) are bounded by the production-posture ceiling
    computed by :func:`~messagefoundry.config.ai_policy.resolve_effective_policy` (the API endpoint
    and the ``ai-policy`` CLI both clamp these before serving them). See docs/AI.md.

    ``environment`` is the **free-form** active-environment name (ADR 0017): it selects
    ``environments/<name>.toml`` and is what ``current_environment()`` returns. It has **no default** —
    ``serve`` requires it, so a missing env can never silently resolve another environment's
    values/secrets. ``production`` is the explicit production **tier**, **decoupled from the name**:
    for the built-in names dev/staging/prod it is derived when unset, but a custom name must set it
    (see :meth:`require_posture`). There is no data-class axis — every instance carries patient data
    (BACKLOG #1279)."""

    mode: AiMode = AiMode.BYO
    data_scope: AiDataScope = AiDataScope.CODE_ONLY
    # Free-form active-environment NAME (ADR 0017): selects environments/<name>.toml + what
    # current_environment() returns. No default — serve requires it (a missing env must never silently
    # resolve another env's values/secrets).
    environment: str | None = None
    # Explicit production TIER, decoupled from the name. Unset is derived from a built-in name
    # (dev/staging -> non-prod, prod -> prod); a custom name must set it. The refuse/warn dial is
    # [security].enforcement (ADR 0148 GIVEN 2), not `production`.
    production: bool | None = None

    # --- engine broker (ADR 0135 / BACKLOG #95) ------------------------------------------------
    # These describe the customer-managed / self-hosted LLM the engine brokers to under
    # AiMode.MANAGED_ENDPOINT (POST /ai/chat). provider/model/endpoint select and address it;
    # baa_attested is an operator attestation carried for the P2 managed_claude_baa path (unused by
    # the code_only MVP broker, which never sends PHI regardless).
    provider: str = "claude"
    model: str = "claude-opus-4-8"
    baa_attested: bool = False
    endpoint: str | None = None
    # The broker credential (the LLM provider API key). SECRET — env only (MEFOR_AI_API_KEY), listed in
    # _FILE_SECRET_KEYS (warns if placed in the file) and _SECRET_SETTING_KEYS (redacted). Never logged.
    api_key: str | None = None
    # SSRF fail-closed allowlist (ADR 0135): each entry is "host" or "[v6]" (any port), or
    # "host:port" or "[v6]:port"; an entry `hostlist.allow_entry_problem` refuses is refused at
    # load, at least one in no such form, a URL, a pattern or a bad port. The broker
    # validates its configured `endpoint` against THIS list ITSELF — an un-listed host (or an empty list)
    # is REFUSED. Deliberately independent of [egress].allowed_http, which, when empty, allows any
    # host under the audited `[security].block_unlisted_outbound = false` opt-out (see
    # `EgressSettings.deny_by_default`), and so cannot be the gate for this new egress surface.
    allowed_endpoints: list[str] = []
    # Attest that revocation of the AI endpoint's server certificate is covered outside the engine
    # (BACKLOG #2193 slice (e), on the ADR 0173 section 12 pattern). The broker verifies that
    # certificate and checks no OCSP, and no CRL unless [tls].crl_file is set, the [tls] section
    # reaches the app serving POST /ai/chat, and the endpoint host does not read as loopback
    # (BACKLOG #5527). In code that reading is stated on
    # transports.ai_broker._refuse_an_unrevoked_ai_hop, and in full in docs/SECURITY-LOOSENING.md,
    # the [ai].endpoint_revocation_attested entry: config.tls_policy.is_loopback_hop_host on
    # the host config.tls_policy.hop_url_host takes from the URL, lowercased and without the
    # brackets of an IPv6 host, so an endpoint URL holding [::1] reads as loopback. So without
    # that CRL an endpoint whose host reads as remote there is REFUSED under
    # [security].enforcement = enforce unless this is set.
    # Setting it adds no check on the wire. The reason is MANDATORY; at least a flag without one, a
    # blank one, a reason without the flag, or a control character in the reason refuses at load.
    # It is a LOOSENING: security_loosenings()
    # names it, with the reason. Not a secret.
    endpoint_revocation_attested: bool = False
    endpoint_revocation_attested_reason: str | None = None

    @model_validator(mode="after")
    def _endpoint_revocation_attestation_pair(self) -> AiSettings:
        """The flag and its reason travel together (BACKLOG #2193 slice (e)), under the rules the
        Vault pairs follow: :func:`_check_revocation_attestation_pair`."""
        _check_revocation_attestation_pair(
            self.endpoint_revocation_attested,
            self.endpoint_revocation_attested_reason,
            flag_name="[ai].endpoint_revocation_attested",
            reason_name="[ai].endpoint_revocation_attested_reason",
            flag_means="attest revocation checking for the AI endpoint hop",
            why="say what covers revocation of the AI endpoint's server certificate (for "
            "example, that the certificate is short-lived, with its lifetime), so the record says "
            "what was relied on",
        )
        return self

    @field_validator("allowed_endpoints", mode="after")
    @classmethod
    def _endpoint_entries_are_read(cls, value: list[str]) -> list[str]:
        """Refuse at load an entry :func:`~messagefoundry.hostlist.allow_entry_problem` refuses,
        every one the broker's host match cannot read among them (BACKLOG #5915)."""
        return _host_list_entries(value, "[ai].allowed_endpoints")

    @field_validator("provider")
    @classmethod
    def _serviceable_provider(cls, v: str) -> str:
        # BACKLOG #95: refuse an unserviced provider at CONFIG time. Previously any string was
        # accepted and the mistake surfaced later as an opaque provider-side failure, or as nothing
        # at all -- the value is recorded in the per-use audit either way, so a config naming a
        # provider the engine cannot service made the audit trail assert something untrue.
        #
        # FIELD-level, so it refuses in EVERY mode rather than only under managed_endpoint. A
        # mode-gated model_validator would be narrower and is the defensible alternative, but the
        # value is audit-visible regardless of mode, and "the engine cannot service this name" is
        # true independently of whether this instance happens to call the broker today.
        if v not in _SERVICEABLE_AI_PROVIDERS:
            allowed = ", ".join(sorted(_SERVICEABLE_AI_PROVIDERS))
            raise ValueError(
                f"[ai].provider must be one of [{allowed}]; got {v!r}. The engine brokers exactly "
                "one wire shape (the Messages API body from Anthropic, in transports/ai_broker.py); a "
                "provider it cannot service is refused here rather than failing at request time."
            )
        return v

    @field_validator("environment")
    @classmethod
    def _valid_environment_name(cls, v: str | None) -> str | None:
        # The name becomes a filename segment (environments/<name>.toml), so keep it a simple token.
        if v is not None and not is_valid_environment_name(v):
            raise ValueError(
                "[ai].environment must be a non-empty name of letters, digits, '.', '_' or '-', "
                "and not a device name Windows reserves such as NUL or COM1 (it selects "
                "environments/<name>.toml)"
            )
        return v

    def derived_posture(self) -> bool | None:
        """The production **tier** with built-in-name derivation applied when it is unset.

        Still ``None`` when a *custom* environment name leaves it unset — callers that need a definite
        answer use :meth:`require_posture` (fail-closed) or default it to ``True`` (strictest ceiling)
        for an advisory read.

        It no longer returns a data class. Every instance carries patient data (BACKLOG #1279), so
        there is nothing left to derive on that axis and no caller has to ask."""
        if self.production is not None:
            return self.production
        return _KNOWN_ENV_POSTURE.get(self.environment or "")

    def require_posture(self) -> bool:
        """The fail-closed production tier; raises ``ValueError`` when a custom or unset environment
        name has no explicit tier. Used at ``serve`` so a custom env never defaults permissive
        (ADR 0017)."""
        prod = self.derived_posture()
        if prod is None:
            raise ValueError(
                f"environment {self.environment!r} has no built-in security posture (not one of "
                "dev/staging/prod); set [security].production_instance (true|false) explicitly"
            )
        return prod


def vault_revocation_attestations(
    store: StoreSettings, secrets: SecretsSettings
) -> list[tuple[str, str, str | None]]:
    """Each Vault revocation attestation that is set: its switch name, the hops it covers and its
    reason (vault BACKLOG #2983).

    The one walk of the two pairs. :func:`security_loosenings` and ``messagefoundry check`` both
    read it, so the two surfaces name a switch the same way."""
    return [
        (f"{section}.vault_revocation_attested", hops, held.vault_revocation_attested_reason)
        for section, hops, held in (
            ("store", "the store's Vault hops (the key provider and the Transit cipher)", store),
            ("secrets", "the connector secret provider's Vault hop", secrets),
        )
        if held.vault_revocation_attested
    ]


def alert_revocation_attestations(
    alerts: AlertsSettings,
) -> list[tuple[str, str, str, str | None]]:
    """Each ``[alerts]`` revocation attestation that is set: its switch name, the hop it covers,
    what that hop's own handshake can check, and its reason (BACKLOG #2193). The ``[alerts]``
    sibling of :func:`vault_revocation_attestations`, read by :func:`security_loosenings`. A CRL
    can reach the SMTP hop's context, on the conditions its entry names; none can reach the
    webhook's shared opener."""
    pairs = (
        (
            "alerts.email_tls_revocation_attested",
            "the [alerts] SMTP relay, for a login (email_username) over verified STARTTLS",
            "and no CRL unless all three hold: [tls].crl_file is set, the [tls] policy reaches "
            "the caller that builds the sink (messagefoundry serve, provision-admin and admin "
            "reset-totp hand it, the alerts test send reads the app's [tls] section as POST "
            "/ai/chat does, and at least an embedder's notifier_from_settings or "
            "security_notifier_from_settings call, or app, holds none unless it is passed one), "
            "and the relay host is not loopback as config.tls_policy.is_loopback_hop_host reads "
            "it. So "
            "at least a loopback relay checks no CRL whatever [tls].crl_file says",
            alerts.email_tls_revocation_attested,
            alerts.email_tls_revocation_attested_reason,
        ),
        (
            "alerts.webhook_tls_revocation_attested",
            "the [alerts] webhook host, over verified https",
            "and no CRL, which cannot reach this hop",
            alerts.webhook_tls_revocation_attested,
            alerts.webhook_tls_revocation_attested_reason,
        ),
    )
    return [(switch, hop, crl, reason) for switch, hop, crl, flag, reason in pairs if flag]


def hop_posture_from_ai(ai: AiSettings, *, enforcement: SecurityEnforcement) -> HopPosture:
    """The instance's :class:`~messagefoundry.config.tls_policy.HopPosture` for the #200 hop-refusal gate.

    Maps the explicit ``[security].enforcement`` level onto the ``enforcing`` the transport cells
    decide on. ``enforcing`` is ``enforcement is ENFORCE`` (the secure default), which keys the
    REFUSE/WARN dial off the explicit enforcement level rather than the production tier (ADR 0148
    GIVEN 2). The construction gate stamps the result via ``tls_policy.active_hop_posture``
    (ADR 0092).

    **The ``is_phi`` axis is gone (BACKLOG #1279).** It used to key on ``data_class == phi`` being
    explicitly declared, which made a bare/default config's hops non-PHI and left the whole family
    relaxable by one switch. Every instance now carries patient data, so the only question a hop asks
    is whether the instance is enforcing. ``ai`` stays in the signature because the tier it derives is
    still read by the callers that report posture."""
    return HopPosture(enforcing=(enforcement is SecurityEnforcement.ENFORCE))


def _names_this_host(host: str) -> bool:
    """Whether ``host`` is loopback or the unspecified address, for the #1966 gate. Stricter than
    :func:`is_loopback_hop_host`, which fails toward "remote" because it guards a CLEARTEXT hop,
    where "remote" is the cautious answer. Here "remote" is the permissive one, so ``0.0.0.0``,
    ``::``, ``localhost.`` and the IPv4 shorthand ``127.1`` must all count as this host, and so must
    a value that trims to nothing, which names no other system (BACKLOG #5512). No DNS.

    The host's own name and its own non-loopback addresses are :func:`_is_own_name_or_address`."""
    h = _bare_host(host)
    if not h or is_loopback_hop_host(h) or h.endswith(".localhost"):
        return True
    addr = _host_ip_literal(h)
    return addr is not None and (addr.is_loopback or addr.is_unspecified)


def _checked_host_text(value: str | None, setting: str, *, ascii_too: bool = True) -> str | None:
    """``value`` unchanged, or a ``ValueError`` naming ``setting`` when it is text that cannot name
    a host. The message never quotes the value.

    Two refusals. A control character or a lone surrogate can never be part of a host name. And
    the socket layer encodes a host with the "idna" codec before it resolves or connects, so text
    that codec refuses raised ``UnicodeEncodeError`` out of the start, which is not an ``OSError``
    and so was caught nowhere. At least an empty label (``a..b``), an encoded label over 63
    characters and a C1 control are such text. An IP literal and an ordinary name both pass.

    ``ascii_too=False`` runs the encoding check on non-ASCII text only. That is for a setting whose
    caller hands ASCII text to the socket layer on a path that reports a bad label as an
    ``OSError``, which that caller already handles."""
    if value is None:
        return value
    if has_lone_surrogate(value) or has_control_char(value):
        raise ValueError(f"{setting} must not contain a control character or an undecodable byte")
    if not ascii_too and value.isascii():
        return value
    # Raised OUTSIDE the handler, on purpose. The codec's error keeps the whole host text on
    # `.object`, and `from None` would hide it from the traceback printer only: the refusal's
    # `__context__` would still hold it. Raised after the handler ends, the refusal has no chain
    # (tests/test_from_none_is_not_redaction.py says why this shape is the safe one).
    encodable = True
    try:
        value.encode("idna")
    except UnicodeError:
        encodable = False
    if not encodable:
        raise ValueError(
            f"{setting} is not a host name the network layer can encode (its IDNA encoding "
            "refuses it). Look for an empty label, a label that is too long once encoded, or an "
            "invisible or prohibited character. A non-ASCII name may be written in its xn-- form"
        )
    return value


def _socket_form(host: str) -> str:
    """``host`` as the socket layer will read it: trimmed, and passed through the "idna" encoding
    that layer applies before it resolves or connects (review of vault BACKLOG #2375).

    The gate must compare THIS form. Compared raw, ``127.0.0.1`` typed in full-width digits, or
    ``localhost`` with a soft hyphen inside, read as some other host while the socket layer
    dialled loopback (measured). ASCII text comes back unchanged, case included, so an IPv6 zone
    keeps its case. Text the encoding refuses comes back as it was: the load refuses it for
    ``[logging].forward_host``, and another caller still gets an answer."""
    text = host.strip()
    try:
        # Trimmed again: the encoding drops an invisible character, which can uncover a space.
        return text.encode("idna").decode("ascii").strip()
    except UnicodeError:
        return text


def _bare_host(host: str) -> str:
    """``host`` as the two predicates here compare it: its :func:`_socket_form`, lowercased, with
    no trailing dot."""
    return _socket_form(host).rstrip(".").lower()


#: Where a fail-open note goes while :func:`forwarding_gate_check` runs: a list it returns to its
#: caller. Unset, a note is logged at once, which is what a direct caller of the helpers gets.
_gate_notes: ContextVar[list[str] | None] = ContextVar("_gate_notes", default=None)


def _fail_open_note(note: str) -> None:
    """Record that an own-host check could not be made. Never silent: the same config can pass
    before an interface is up and refuse at the next start, and this note is the only record of
    which happened. It carries no configured value; the refusal text names the setting."""
    held = _gate_notes.get()
    if held is None:
        _log.warning("%s", note)
    else:
        held.append(note)


#: The IPv4 limited broadcast address (RFC 919), which ``[logging].forward_host`` refuses (BACKLOG #5923).
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def _is_limited_broadcast(host: str) -> bool:
    """Whether ``host`` is the IPv4 limited broadcast address, in any spelling
    :func:`_host_ip_literal` reads, its IPv4-mapped IPv6 form included. No DNS.

    BACKLOG #5923: with forwarding on, such a ``[logging].forward_host`` names no collector. The
    forwarder never sets ``SO_BROADCAST``, so the OS refuses each UDP send there (EACCES on Linux)
    and a spool would hold every record behind it; a stream connect to it fails too. A directed
    subnet broadcast cannot be told from a host address without the netmask, so it is not read."""
    addr = _host_ip_literal(_bare_host(host))
    if isinstance(addr, ipaddress.IPv6Address):
        addr = addr.ipv4_mapped  # ::ffff:255.255.255.255 is the same IPv4 send
    return addr == _LIMITED_BROADCAST


def _host_ip_literal(h: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``h`` as an address when it is an IP literal, else None. Reads the IPv4 shorthand a resolver
    also accepts (``127.1``, ``0``), and a bracketed IPv6 literal. No DNS."""
    import socket as _socket

    try:
        return ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        try:
            return ipaddress.IPv4Address(_socket.inet_aton(h))
        except (OSError, ValueError):  # ValueError: a NUL, or text the OS cannot encode
            return None


def _own_host_names() -> frozenset[str]:
    """This host's name as the OS holds it, and that name's first label, both lowercased.

    ``gethostname`` reads local state, so this asks no resolver. It does NOT learn a domain the OS
    name leaves out: on a host named ``eng1``, ``eng1.example.org`` is not in the set. On Linux that
    form needs a lookup, which the gate that calls this must not make. On Windows the OS holds the
    qualified name locally (``GetComputerNameExW``); reading it there is owed work, not built."""
    import socket as _socket

    try:
        name = _bare_host(_socket.gethostname())
    except OSError as exc:
        _fail_open_note(
            f"the OS gave no host name ({type(exc).__name__}), so the ASVS 16.4.3 forwarding gate "
            "cannot compare [logging].forward_host with it; the gate decides without that check"
        )
        return frozenset()
    return frozenset({name, name.partition(".")[0]}) - {""}


def _local_source_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address this host would send FROM to reach ``addr``, or None when the OS will not say.

    Connecting a UDP socket sends no packet. It only asks the routing table for a source address,
    so it waits on nothing and resolves no name (measured well under a millisecond). The answer for
    one of the host's own addresses is that same address. Asked instead of bound, because a host
    with ``net.ipv4.ip_nonlocal_bind`` set (common beside a floating VIP) can bind any address."""
    import socket as _socket

    family = _socket.AF_INET6 if addr.version == 6 else _socket.AF_INET
    try:
        with _socket.socket(family, _socket.SOCK_DGRAM) as probe:
            probe.connect((str(addr), 9))  # discard port; nothing is sent
            # A link-local answer carries its zone ("fe80::1%eth0"), which ip_address reads.
            return ipaddress.ip_address(probe.getsockname()[0])
    except (OSError, ValueError, TypeError) as exc:  # TypeError: a NUL in an IPv6 zone
        _fail_open_note(
            f"the OS gave no source address for [logging].forward_host ({type(exc).__name__}), "
            "so the ASVS 16.4.3 forwarding gate cannot tell whether that address is this host's "
            "own; the gate decides without that check"
        )
        return None


def _is_own_name_or_address(host: str) -> bool:
    """Whether ``host`` is this host's own name or one of its own non-loopback addresses (vault
    BACKLOG #2375). The #1966 gate refused loopback only, so a collector at the engine's own LAN
    address passed although it is the same system.

    **It fails OPEN, on purpose.** When the OS gives no name or no source address, this returns
    False and the gate passes as it did before. Owner ruling R4 (a) keyed that gate on configuration
    so a fault cannot hold a clinical message path down, and a refusal resting on a failed probe
    would be such a fault. The cost is that a broken probe hides this one case. It never loosens
    the loopback, TLS or verification checks, which do not come through here.

    **What it does not catch, at least:** a name that is not the OS host name but resolves to this
    host (an alias, or the fully qualified form on a host whose OS name is short), and an address
    held by this host that the routing table does not treat as local. Both need a lookup, and
    ADR 0200 leaves the collector-separation probe to #1199's remainder.

    **Where it refuses a collector that IS separate:** an address the routing table treats as local
    although another system answers on it. A virtual address bound on every node is the known
    case: a Kubernetes Service address under kube-proxy's IPVS mode, read from the node's own
    network namespace, or a direct-server-return address held on ``lo``. Reasoned, not measured.
    A DNS name for that collector passes, since a name is compared with the OS name only. The
    refusal text points at ADR 0200 Amendment A instead of saying so itself: the same step would
    let a collector that really is this host through, and a refusal must not teach that."""
    h = _bare_host(host)
    # The name first, so an all-digit OS name such as "1234" is not read as an address instead.
    if h in _own_host_names():
        return True
    # Not lowercased: an IPv6 zone is an interface name, and those are case-sensitive on Linux.
    addr = _host_ip_literal(_socket_form(host).rstrip("."))
    if addr is None:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    source = _local_source_address(addr)
    # Zones are compared away: "fe80::1" and "fe80::1%eth0" are one address on this host.
    return source is not None and int(source) == int(addr) and source.version == addr.version


def forwarding_gate_check(log: LoggingSettings) -> tuple[str | None, list[str]]:
    """:func:`forwarding_gate_refusal` for ``log``, plus the fail-open notes it made, as text.

    For a caller that runs the gate BEFORE logging is configured, which ``serve`` does. A note
    logged there would reach stderr only, never the log file or the off-box collector, and
    ADR 0200 Amendment A calls that note the record of a fail-open pass. So the notes come back to
    the caller, which writes each where it can be kept, as ``serve`` does with the #1989
    static-credential lines. If the gate raises, the notes are logged at once before the error
    leaves, so they are never dropped."""
    notes: list[str] = []
    token = _gate_notes.set(notes)
    try:
        return forwarding_gate_refusal(log), notes
    except BaseException:
        for note in notes:
            _log.warning("%s", note)
        raise
    finally:
        _gate_notes.reset(token)


def forwarding_gate_refusal(log: LoggingSettings) -> str | None:
    """Why ``log`` fails the R4 (a) forwarding start gate, or ``None`` when it passes (BACKLOG #1966).

    Owner ruling R4 (a) of 2026-09-24 (ASVS 16.4.3, ADR 0200): once the on-disk spool exists, a PHI
    instance under ``[security].enforcement = "enforce"`` refuses to start unless log forwarding is
    configured with verified TLS to a collector that is not on loopback. This is the predicate; the
    caller owns the refuse/warn split.

    **It reads configuration and local host state only.** It sends no packet and resolves no name,
    so a collector that is down, or a DNS server that is slow, can never stop a start through it:
    the ruling keys the gate on configuration precisely so a network fault cannot hold a clinical
    message path down. The local state is the OS host name and, for an IP-literal collector, the
    routing table's source address (:func:`_is_own_name_or_address`, vault BACKLOG #2375); a probe
    that fails there passes the gate rather than refusing.

    Three things do NOT pass it, on purpose. **Loopback**, because 16.4.3 asks for a logically separate
    system, and a local agent on 127.0.0.1 is the same host; :func:`is_loopback_hop_host` never
    resolves DNS, so a NAME that resolves to loopback does pass, and the collector-separation probe
    that would catch it is #1199's remainder. **This host's own name or own address**, for the same
    reason: the engine's LAN address is no more a separate system than 127.0.0.1 is.
    **``forward_hop_attested``**, because it attests that an
    unprotected hop is secure by other means, and this gate asks whether verified TLS is configured
    at all; letting one flag answer the other's question is how a flag silently widens."""
    if not log.forward_enabled or not log.forward_host:
        return "no off-box collector is configured ([logging].forward_host is unset or forwarding is off)"
    if log.forward_protocol is not SyslogProtocol.TLS:
        return f"[logging].forward_protocol is {log.forward_protocol.value!r}, not 'tls'"
    if not log.forward_tls_verify:
        return "[logging].forward_tls_verify is false, so the collector is not authenticated"
    if _names_this_host(log.forward_host):
        return (
            f"[logging].forward_host {log.forward_host!r} is loopback or unspecified, which is this "
            "host and not a logically separate collector"
        )
    if _is_own_name_or_address(log.forward_host):
        return (
            f"[logging].forward_host {log.forward_host!r} is this host's own name or one of its "
            "own addresses, which is this host and not a logically separate collector (ADR 0200 "
            "Amendment A covers a virtual address that another system answers on)"
        )
    return None


def forward_hop_disposition(log: LoggingSettings, posture: HopPosture) -> HopDisposition:
    """Decide what to do with the off-box log/audit forwarding hop (#200 residual, ADR 0092 — PURE).

    The ``[logging].forward_*`` syslog/SIEM forwarder was the one PHI-adjacent egress path with **no**
    posture gate: ``forward_protocol`` defaults to plaintext ``udp`` (RFC 5426), so an operator who
    named a collector shipped a best-effort-redacted and still sensitive evidence stream — usernames,
    connection names, message ids, client IPs, the tamper-evident audit chain — off-box in the clear,
    silently. Native TLS-syslog has existed since ADR 0080 (``forward_protocol = "tls"``, RFC 5425,
    CA-anchored), so a secure transport is available and this is a *default* problem, not a
    capability gap.

    The decision is delegated to :func:`~messagefoundry.config.tls_policy.insecure_hop_disposition` —
    the SAME authority the transports consume — so the forwarder decides identically to every other
    egress cell. A hop is treated as **secure** (and never gated) only when it is TLS *with
    verification on*; plaintext ``udp``/``tcp`` and the ``forward_tls_verify=false`` opt-out are both
    MITM-able and go to the gradient. A forwarder with no host returns ALLOW before any of this:
    ``serve`` builds none without a host, so there is no hop to judge (BACKLOG #5512).

    #. loopback collector → ALLOW — the ADR 0080 "point ``tcp``/``udp`` at ``127.0.0.1`` and let a
       local rsyslog/Vector agent add TLS" deployment is explicitly preserved, byte-identical.
    #. ``forward_hop_attested`` → ALLOW — the acknowledged, reasoned opt-out (a trusted management
       segment), the ``[logging]`` sibling of a connection's ``tls_hop_attested``.
    #. the CLAMPED global escape → WARN (never fires under ENFORCE — see
       :func:`hop_insecure_escape_downgrades`).
    #. enforcing → REFUSE. #. else (non-enforcing) → WARN.

    Callers that have not resolved a posture pass the fail-closed one; ``serve`` supplies
    :func:`hop_posture_from_ai`. Pure so the gate is unit-testable without standing up ``serve``.

    **ADR 0153 left this cell keyed on the data label; BACKLOG #1279 removed the label.** 0153's
    scope reasoning stands and is kept: the forwarder is not a connection, so it has nowhere to carry
    a per-hop declaration, and refusing outright would create a deviation the loosening registry
    cannot express. What that reasoning bought was a restated ``not is_phi`` ALLOW arm, and with every
    instance carrying patient data there is no instance left for it to fire on, so it is gone. A
    ``[logging]`` sibling of ``cleartext_accepted`` remains the recorded follow-up and is now the only
    way this cell could express an acceptance."""
    if not log.forward_host:
        # An unconfigured forwarder: `serve` builds none without a host, so there is no hop to
        # refuse. Said here because the shared predicate no longer reads "" as loopback (#5512).
        return HopDisposition.ALLOW
    if log.forward_protocol is SyslogProtocol.TLS and log.forward_tls_verify:
        # Verified, CA-anchored TLS (ADR 0080) — an encrypted+authenticated hop, nothing to gate.
        return HopDisposition.ALLOW
    return insecure_hop_disposition(
        enforcing=posture.enforcing,
        is_loopback_hop=is_loopback_hop_host(log.forward_host),
        hop_attested=log.forward_hop_attested,
        # The global escape keeps its arm HERE (same scope carve-out): it is the only expressible
        # relaxation this non-connection cell has. Clamped upstream to non-enforcing, so under ENFORCE
        # it is always False and can never cross an enforcing PHI hop (ADR 0092 decision 2). It rides
        # the new arm 3, which occupies exactly the pre-0153 arm-4 slot, so this is byte-identical.
        cleartext_accepted=hop_insecure_escape_downgrades(enforcing=posture.enforcing),
    )


def _bare_domain_entries(
    value: list[str], *, allow_ipv4: bool, refusal: str, max_length: int | None = None
) -> list[str]:
    """One domain list's entries, normalised, or a ``ValueError`` for the first that can never match.

    Shared by ``[egress].allowed_recipient_domains`` and the two ``[security]`` navigation lists
    (vault BACKLOG #2843). Surrounding whitespace is stripped and a blank entry is skipped. Each
    entry must pass :func:`~messagefoundry.domainshape.domain_shape_problem`, or with
    ``allow_ipv4`` be a canonical IPv4 address :func:`_not_a_host_address` does not refuse
    (BACKLOG #3075). ``max_length``, when set, is a
    tighter cap than the shape rule's 253 characters. No dot is stripped, so a leading or trailing
    dot is refused rather than silently dropped. An entry is lowercased only after the check,
    because ``str.lower()`` turns some non-ASCII letters, such as the Kelvin sign, into ASCII ones,
    which would accept a value that differs from the one written. ``refusal`` ends the error
    message.

    A single label is accepted, a bare public suffix such as ``com`` included (BACKLOG #3075 item
    4, declined): an intranet name is often one label, and telling a public suffix from a private
    name needs the Public Suffix List, which this stdlib-only rule does not carry."""
    cleaned: list[str] = []
    for raw in value:
        item = raw.strip()
        if not item:
            continue
        if allow_ipv4 and is_canonical_ipv4(item):
            problem = (
                "an IPv4 address that is not one host's; list a single host's address"
                if _not_a_host_address(item)
                else None
            )
        elif max_length is not None and len(item) > max_length:
            problem = f"a domain longer than {max_length} characters"
        else:
            problem = domain_shape_problem(item)
        if problem is not None:
            raise ValueError(f"{item!r} is {problem}. {refusal}")
        cleaned.append(item.lower())
    return cleaned


def pinned_host_port(entry: str) -> tuple[str, int] | None:
    """``entry`` read as a loopback ``host:port``, or ``None`` when it is not one.

    The one parse ``[egress].allowed_ech_sidecar`` is validated with at load and matched with at
    the gate, which reads the host and port it dials through :func:`loopback_host_port`, this
    parse's comparison half, so the two cannot read a host or a port differently (BACKLOG #5528).
    It splits at the LAST ``:``, so ``[::1]:8123`` reads as a
    host and a port. The ``host[:port]`` lists have their own entry parse,
    :func:`~messagefoundry.hostlist.parse_allow_entry` (BACKLOG #5915), which differs at least in that a port is optional there. ``None`` for at
    least: no port; a port that is not 1 to 65535 in at most five ASCII digits; a host holding a
    ``:`` outside brackets, or none inside them; and a host the
    sidecar resolver would refuse, because :func:`is_loopback_hop_host` does not read it as this
    machine. An IP literal is returned in :mod:`ipaddress`'s compressed form, so ``::1`` and
    ``0:0:0:0:0:0:0:1`` are one host, and an IPv4-mapped IPv6 literal as the IPv4 address it
    can reach, so ``::ffff:127.0.0.1`` and ``127.0.0.1`` are one host; a name is returned lowercased."""
    return _read_pinned_entry(entry)[0]


def _read_pinned_entry(entry: str) -> tuple[tuple[str, int] | None, str | None]:
    """``entry`` read as :func:`pinned_host_port` reads it, as ``(pin, None)``, or ``(None,
    problem)`` naming which half of it is wrong in words that quote none of it.

    The one parse behind both :func:`pinned_host_port` and the load refusal (BACKLOG #5528 item
    14), so the refusal's reason cannot drift from what the parse refused. It splits at the last
    ``:``; ASCII whitespace around the host and around the port is dropped alike (item 22), and a
    non-ASCII space such as U+00A0 is kept, so the entry is refused rather than read unseen."""
    host, _, port = entry.strip(string.whitespace).rpartition(":")
    host, port = host.strip(string.whitespace), port.strip(string.whitespace)
    # The length cap first: int() refuses a string of more than 4300 digits with its own error.
    number = int(port) if port.isascii() and port.isdigit() and len(port) <= 5 else 0
    if not 1 <= number <= 65535:
        return None, (
            "names no port from 1 to 65535 after its last ':'; an entry with no port is refused "
            "rather than read as any port"
        )
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if ":" not in host:
            return None, "puts a host that is not an IPv6 address in brackets"
    elif ":" in host:
        return None, (
            "has a ':' in its host, which is either an IPv6 address written without brackets "
            "or a URL"
        )
    pin = loopback_host_port(host, number)
    if pin is None:
        return None, "names no host, or a host that is not this machine's loopback"
    return pin, None


def loopback_host_port(host: str, port: int) -> tuple[str, int] | None:
    """``host`` and ``port`` in the form :func:`pinned_host_port` returns, or ``None`` when the
    host is not one the sidecar resolver accepts or the port is not 1 to 65535.

    The comparison half of :func:`pinned_host_port`, for a host and port already read apart, such
    as a URL's ``hostname`` and the port urllib dials: the ``[egress].allowed_ech_sidecar`` gate
    reads the sidecar through it rather than formatting ``host:port`` and parsing that back
    (BACKLOG #5528 items 18 and 23). ``host`` is unbracketed."""
    # A '%' is refused: urlsplit keeps an IPv6 zone ID still encoded, and urllib decodes it before
    # it dials, so `[::1%31]` would compare as one host here and be dialled as `::11`.
    if "%" in host or not 1 <= port <= 65535 or not is_loopback_hop_host(host):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.lower(), port
    # An IPv4-mapped IPv6 address can reach no listener but its IPv4 address, so it compares as
    # that (BACKLOG #5528).
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return (mapped or address).compressed, port


class EgressSettings(_Section):
    """``[egress]`` — fail-closed outbound destination allowlist (WP-11c; ASVS 13.2.4/13.2.5/14.2.3).

    Bounds where the engine may **send** PHI, so a fat-fingered or hostile outbound destination can't
    exfiltrate it. ``deny_by_default`` is ON unless an operator turns it off, so a transport whose list
    is empty refuses every destination of that type; once a transport's list is set, a destination of
    that transport not on it is **refused at config load/reload** (fail-closed), checked against the
    resolved (``env()``-substituted) destination. With ``deny_by_default`` off, each list is opt-in and
    an empty one is unrestricted. The webhook/SMTP *alert* sinks keep their own ``[alerts]`` host
    allowlists. They send no message body, but some alerts carry free-text detail (the docs/PHI.md
    logging-inventory rows for the ``[alerts]`` webhook and SMTP transports, rows 10 and 11).

    The comment on ``deny_by_default`` says what else it covers and how operators set it.
    """

    # Allowed MLLP outbound destinations: each entry is "host" or "[v6]" (any port), or "host:port"
    # or "[v6]:port". `_host_entries_are_read` names the lists that refuse at load an entry
    # `hostlist.allow_entry_problem` refuses.
    allowed_mllp: list[str] = []
    # Allowed raw-TCP outbound destinations: each entry is an MLLP-style host entry.
    allowed_tcp: list[str] = []
    # Allowed File outbound directories: a destination's directory must resolve at/under one of these.
    allowed_file_dirs: list[str] = []
    # Allowed REST/SOAP (HTTP) outbound hosts: each entry is an MLLP-style host entry.
    allowed_http: list[str] = []
    # Allowed DATABASE outbound servers: each entry is "host" (any port) or "host:port". An IPv6
    # entry is refused at load: while this list is set a server holding a ':' is refused whatever
    # the entries say (docs/CONNECTIONS.md).
    allowed_db: list[str] = []
    # Allowed REMOTEFILE (SFTP/FTP/FTPS) hosts — gates the connector in BOTH directions (the source
    # dials out to poll, the destination dials out to upload). Each entry is an MLLP-style host entry.
    allowed_remote: list[str] = []
    # Allowed EMAIL (SMTP) outbound hosts: each entry is an MLLP-style host entry (ADR 0029).
    allowed_smtp: list[str] = []
    # Allowed DIRECT (S/MIME-over-SMTP HISP relay) outbound hosts: each entry is an MLLP-style host
    # entry (ADR 0085). Kept SEPARATE from allowed_smtp so an operator can permit a Direct HISP
    # relay without opening generic email egress (a distinct trust relationship carrying encrypted PHI).
    allowed_direct: list[str] = []
    # Allowed EMAIL recipient domains (vault BACKLOG #2616): every address an Email destination
    # sends to must sit in one of these domains. `allowed_smtp` gates only the relay HOP; a listed
    # relay forwards to whatever address the connection names, so this list bounds where the mail
    # ends up. Each entry is a bare domain ("hospital.example"), matched exactly and without regard
    # to case: a subdomain needs its own entry. The Email sender's domain must be listed too (vault
    # BACKLOG #2912): bounces and replies go to the sender, and they can carry the message body.
    #
    # DENY-BY-DEFAULT EVEN UNDER THE OPT-OUT, like `allowed_proxy` below. The `allowed_*`
    # destination lists are deny-by-default too, but allow any host when empty under the audited
    # `[security].block_unlisted_outbound = false` opt-out (see `deny_by_default`). An EMAIL
    # destination is refused at config load while this list is empty, whatever that switch says.
    # It does not gate DIRECT, which encrypts to one partner certificate. Env (comma-separated):
    # MEFOR_EGRESS_ALLOWED_RECIPIENT_DOMAINS.
    allowed_recipient_domains: list[str] = []

    # ADR 0126 (#112/#128): a site-wide DEFAULT forward/egress web proxy for the HTTP family
    # (REST/SOAP/FHIR/fhir_lookup/DICOMweb + the OAuth2/SMART token endpoints). A connection that sets no
    # per-connection `proxy` inherits this; a per-connection value overrides it. None (default) = no
    # site-wide proxy from this file (only per-connection proxies apply; an off-box hop still follows
    # the environment proxy urllib reads on its own). "default" = the OS default web
    # proxy (getproxies()); an http(s):// address = an explicit proxy. A loopback host is never
    # proxied, whichever of these named the proxy (vault BACKLOG #2579). Put proxy credentials on each
    # connection (secrets via env()). Its shape is checked at load by _proxy_url_shape below, which
    # also refuses a user or a password written in it (vault BACKLOG #3007); docs/CONFIGURATION.md
    # [egress] says what else applies. Env: MEFOR_EGRESS_PROXY_URL.
    proxy_url: str | None = None
    # The site-wide NO_PROXY-style bypass list inherited by a connection that sets no per-connection
    # `proxy_no_proxy` (#128). Each entry is a host / `.suffix` / `*.suffix` / `*`. Env (comma-separated):
    # MEFOR_EGRESS_PROXY_NO_PROXY. It keeps its own rule, transports/rest.py `_proxy_bypasses`, which
    # config/static_credentials.py reads rather than restates (BACKLOG #3075 item 2, declined). It
    # takes an IP literal, a port and an underscore host the shared domain rule refuses. An entry
    # that matches nothing sends that host through the proxy; that rule ignores a port and reads
    # '*:443' as '*', so a malformed entry can also bypass the proxy for every host.
    proxy_no_proxy: list[str] = []
    # The forward-PROXY host allowlist (BACKLOG #1659). Each entry is an MLLP-style host entry.
    # NOT a destination list: it gates the operator-chosen transport INTERMEDIARY an http-family
    # connection dials through, which under `proxy_auth_type = basic` receives a pre-emptive
    # `Proxy-Authorization` header on both destination schemes (ADR 0126) and so is a second
    # credential-bearing egress host. It is deliberately its OWN list rather than an arm of
    # `allowed_http`: ADR 0126 rules the proxy out of that gate's scope, because one corporate proxy
    # fronts many destinations and would have to be co-listed with every one of them.
    #
    # DENY-BY-DEFAULT EVEN UNDER THE OPT-OUT, matching `[ai].allowed_endpoints` (ADR 0135). The
    # `allowed_*` destination lists allow any host when empty under the audited
    # `[security].block_unlisted_outbound = false` opt-out (see `deny_by_default`); this one does
    # not: an explicit `proxy_url` with an EMPTY `allowed_proxy` is refused at config load, whatever
    # that switch says. That costs an operator who configures no proxy nothing (the gate only bites
    # once a proxy is set), and it is the whole point of the key -- an empty list that allowed any
    # would leave the credential-bearing host ungated under that opt-out. The `"default"`
    # sentinel is exempt: it names no address at config time, and `proxy_config_from_settings` refuses
    # to combine it with proxy credentials, so that path mints no `Proxy-Authorization`.
    # Env (comma-separated): MEFOR_EGRESS_ALLOWED_PROXY.
    allowed_proxy: list[str] = []
    # The ECH-SIDECAR address allowlist (BACKLOG #5528, ADR 0139). Each entry is "host:port", and
    # the port is REQUIRED: an entry with none is refused at load rather than read as any port, as
    # the `host[:port]` lists such as `allowed_http` read it. The host must be one the sidecar
    # resolver reads as this machine, or the entry could never match. NOT a destination list: it
    # gates the loopback sidecar an `ech_egress` REST connection sends every request to, body and
    # credential headers included, and the token-endpoint POST too on a SMART or OAuth2
    # connection. Loopback alone does not bound that hop: without this list a connection could
    # name any port on this host, and whatever listened there would receive it. Its own list, not
    # `allowed_http`, for the reason `allowed_proxy` is: the sidecar is an intermediary, not where
    # PHI is meant to end up.
    #
    # DENY-BY-DEFAULT EVEN UNDER THE OPT-OUT, like `allowed_proxy` above: an `ech_egress`
    # connection is refused at config load while this list is empty, whatever
    # `[security].block_unlisted_outbound` says. An instance with no ECH connection is never refused
    # for an empty list, though a malformed entry is refused at load either way.
    # The gate is `_check_ech_sidecar_egress` in messagefoundry/transports/egress.py, and it
    # parses each entry with `pinned_host_port`, defined above this class. Env (comma-separated):
    # MEFOR_EGRESS_ALLOWED_ECH_SIDECAR.
    allowed_ech_sidecar: list[str] = []
    # Allowed SYSLOG collectors for the off-box log forwarder (``[logging].forward_host`` and
    # ``forward_port``; BACKLOG #2356): each entry is an MLLP-style host entry. The forwarder
    # is not a connection, so no graph check sees it; ``serve`` and ``supervise`` check it at start,
    # before the forwarder opens a socket, through ``syslog_forward_refusal`` in
    # messagefoundry/transports/egress.py. Empty and unset mean what they mean for ``allowed_tcp``:
    # refused while ``deny_by_default`` is on, unrestricted under the audited opt-out. It never
    # counts toward serve's open-egress start gate, because it names no message destination.
    # Env (comma-separated): MEFOR_EGRESS_ALLOWED_SYSLOG.
    allowed_syslog: list[str] = []

    # Deny-by-default (Q5b): when true, a transport with an EMPTY allowlist refuses every destination
    # of that type instead of allowing any, and so do at least the DATABASE/REMOTEFILE sources and the
    # db_lookup/fhir_lookup reads that dial through the same lists. Operators set it as
    # [security].block_unlisted_outbound (ADR 0118), which reaches this field only when written.
    #
    # The MODEL default is true (vault BACKLOG #2605). It used to be false, with `serve` flipping it on
    # in place, so every other entry point -- an embedder, `check`, the `connection` CLI -- ran with
    # allow-all egress. Now every caller that builds settings gets deny unless the operator writes the
    # audited opt-out `block_unlisted_outbound = false`. `serve` still refuses to start when no
    # destination list is set and the switch was not written true; that gate tests the explicit
    # value itself, in `_serve` in messagefoundry/__main__.py, because this default alone would satisfy it.
    deny_by_default: bool = True

    @field_validator(
        "allowed_mllp",
        "allowed_tcp",
        "allowed_file_dirs",
        "allowed_http",
        "allowed_db",
        "allowed_remote",
        "allowed_smtp",
        "allowed_direct",
        "allowed_recipient_domains",
        "proxy_no_proxy",
        "allowed_proxy",
        "allowed_ech_sidecar",
        "allowed_syslog",
        mode="before",
    )
    @classmethod
    def _split_list(cls, v: object) -> object:
        # Allow setting via env (MEFOR_EGRESS_ALLOWED_MLLP=...) as one comma-separated string.
        if isinstance(v, str):
            return [item.strip() for item in v.split(",") if item.strip()]
        return v

    @field_validator(
        "allowed_mllp",
        "allowed_tcp",
        "allowed_http",
        "allowed_db",
        "allowed_remote",
        "allowed_smtp",
        "allowed_direct",
        "allowed_proxy",
        "allowed_syslog",
        mode="after",
    )
    @classmethod
    def _host_entries_are_read(cls, value: list[str], info: ValidationInfo) -> list[str]:
        """Refuse at load an entry :func:`~messagefoundry.hostlist.allow_entry_problem` refuses,
        every one the host matcher cannot read among them (BACKLOG #5915). An ``allowed_db``
        entry naming an IPv6 address is refused too: while the list is set the DATABASE check
        refuses every server holding a ``:``, so such an entry could never admit one."""
        setting = f"[egress].{info.field_name}"
        if info.field_name == "allowed_db":
            return _host_list_entries(
                value,
                setting,
                _db_entry_problem,
                "'host' or 'host:port', such as 'db.example.org:5432'",
            )
        return _host_list_entries(value, setting)

    @field_validator("proxy_url", mode="after")
    @classmethod
    def _proxy_url_shape(cls, value: str | None) -> str | None:
        """Refuse at load a site proxy URL the transport's one proxy parse refuses (vault BACKLOG
        #2965), so the fault names this setting rather than surfacing on each connection that
        inherits it, and a value no connection inherits is still caught.

        ``"default"`` (any case) passes, and a blank value reads as unset. ``"default"`` is written
        out rather than read from ``transports.rest.PROXY_DEFAULT``, so this import stays off the
        sentinel's path; a test pins that the two agree. The refusal is the parse's fixed text,
        which names no part of the value; the base model also hides the input. A user or a password
        in the URL is refused here too, naming this setting: the build of each inheriting connection
        would refuse it anyway (vault BACKLOG #3007), and a value no connection inherits would
        otherwise load with a credential written in it."""
        if value is None:
            return None
        proxy = value.strip()
        if not proxy:
            # Blank reads as unset. Kept as written it would be truthy, so each connection would
            # inherit it and fail its build for a scheme it does not have.
            return None
        if proxy.lower() == "default":
            return value
        # Lazy, as config/static_credentials.py does: the transport owns how a proxy URL is read,
        # and importing the transports package when this module loads would tie the two together.
        # It is imported only when a site proxy URL is set.
        from messagefoundry.transports.proxy_address import _UNCACHED_URLSPLIT, parse_proxy_url
        from messagefoundry.transports.rest import proxy_url_holds_credential

        refused = ValueError(
            "[egress].proxy_url holds a user or a password; refused, with no escape. Take it out of "
            "the URL, and put proxy_user and proxy_password on each connection that logs in to the "
            "proxy (secrets via env())"
        )
        # The credential first, as the connector's build asks it, so a URL that holds one is refused
        # for it, naming this setting, even where the parse below would refuse its shape too.
        if proxy_url_holds_credential(proxy):
            raise refused
        try:
            parse_proxy_url(proxy)
        except ValueError:
            # A user or a password alone beside a shape fault: the parse's own text says a URL
            # credential fails the connection's build, which is not where this setting is refused.
            # Read from the authority urlsplit sees, so a value urllib alone splits at a later '@'
            # (the #2965 shapes) keeps the parse's refusal for its shape. Uncached, as the two
            # credential reads above are, so it adds no urlsplit cache key (vault BACKLOG #3454).
            try:
                netloc = _UNCACHED_URLSPLIT(proxy).netloc
            except ValueError:
                netloc = ""
            userinfo, at, _ = netloc.rpartition("@")
            if not (at and userinfo.strip(":")):
                raise
        else:
            return value
        # Raised after the handler ends: tests/test_from_none_is_not_redaction.py says why.
        raise refused

    @field_validator("allowed_recipient_domains", mode="after")
    @classmethod
    def _recipient_domains_are_bare(cls, value: list[str]) -> list[str]:
        """Normalise each entry once, at load, and refuse one that can never match.

        A recipient domain is compared exactly against the part of an address after its last ``@``.
        So an address, a URL, a port or a wildcard looks plausible and matches nothing, and an
        operator would believe they had listed a domain they had not. Unlike
        ``[security].organization_domains``, subdomains are NOT matched: each needs its own entry.

        Each entry must pass the shape rule the send path applies to a recipient's domain, so an
        entry shaped like no sendable domain is refused here, not at the gate. The domain is also
        capped at 252 characters, the most the send path's 254-character address cap leaves, so a
        253-character domain no address can carry is refused too (BACKLOG #3075). Normalisation, in
        :func:`_bare_domain_entries`: whitespace stripped, blanks skipped, no dot stripped, and
        lowercased after the check. No IP address is accepted (vault BACKLOG #2843)."""
        return _bare_domain_entries(
            value,
            allow_ipv4=False,
            max_length=MAX_MAIL_DOMAIN,
            refusal="[egress].allowed_recipient_domains needs a bare domain such as "
            "'hospital.example', not an address, URL, port, wildcard or suffix; list each "
            "subdomain as its own entry",
        )

    @field_validator("allowed_ech_sidecar", mode="after")
    @classmethod
    def _ech_sidecar_entries_pin_a_port(cls, value: list[str]) -> list[str]:
        """Refuse at load an entry :func:`pinned_host_port` cannot read, so one with no port is
        never taken for any port (BACKLOG #5528). Whitespace is stripped and a blank entry skipped.
        The refusal names the entry by position among the non-blank ones, not by text: an operator
        who pasted the sidecar's URL, credential and all, would otherwise find it in the error. The
        env form drops blank items before this runs, so the position skips blanks in both forms."""
        cleaned: list[str] = []
        for raw in value:
            # ASCII whitespace only, as the parse strips it, so a non-ASCII space is refused.
            item = raw.strip(string.whitespace)
            if not item:
                continue
            # The parse's own reason, so the refusal says which half is wrong (#5528 item 14).
            problem = _read_pinned_entry(item)[1]
            if problem is not None:
                raise ValueError(
                    f"[egress].allowed_ech_sidecar entry {len(cleaned) + 1} (counting non-blank "
                    f"entries) {problem}. "
                    "Write the sidecar's loopback host and its port, such as '127.0.0.1:8123', "
                    "'localhost:8123' or '[::1]:8123'"
                )
            cleaned.append(item)
        return cleaned


#: How an operator-facing refusal says ``EgressSettings.deny_by_default`` is on (BACKLOG #1361).
#:
#: BOTH ARMS ARE REACHABLE, AND SAYING ONLY "is set" ASSERTS SOMETHING FALSE ON THE COMMON PATH. The
#: operator can write ``[security].block_unlisted_outbound`` -- but the field is also ON by default
#: (vault BACKLOG #2605; every instance is a PHI instance). An instance that configured nothing is
#: the usual way this refusal fires, so a message reading "is set" tells that operator they set
#: something they did not.
#:
#: Defined once, beside the field, because the refusal sites live in another module
#: (``transports/egress.py``, and ``__main__`` matches on it) and a second copy of this sentence
#: is how most of them stay right while one goes stale.
#:
#: Names the ``[security]`` spelling, not ``[egress].deny_by_default``: ADR 0118 relocated the key and
#: the loader REFUSES the old one as file or env input, so naming it hands out a remediation that dies
#: at load. tests/test_relocated_key_messages.py holds that line.
BLOCK_UNLISTED_OUTBOUND_IN_FORCE = (
    "[security].block_unlisted_outbound is in force (set, or defaulted ON for a PHI instance)"
)


class ShadowSettings(_Section):
    """``[shadow]`` — parallel-run / shadow-instance egress suppression (#15).

    A *shadow* MessageFoundry instance processes real (teed) traffic to validate it against a legacy
    engine, but must **not** deliver to live partners (the legacy engine is still the real sender).
    Set ``simulate_all_egress = true`` to force **every** outbound into ``simulate`` mode regardless of
    its per-connection ``simulate=`` flag — the deployment-wide safety switch so a shadow stand-up
    can't accidentally leave one outbound live. Default false = each outbound's own ``simulate=`` flag
    applies. (Per-outbound is the precise control; this is the blunt instance-wide override.)
    """

    simulate_all_egress: bool = False


class AlertSeverity(str, Enum):  # noqa: UP042
    """Severity a matching rule tags a fired alert with (ADR 0014) — carried in the payload so a
    webhook target (PagerDuty/Slack/Teams) or the email subject can triage by it."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


#: The alert event types a rule may match (plus ``"any"``); mirror the AlertSink methods.
_ALERT_EVENT_TYPES = frozenset(
    {
        "connection_stopped",
        "queue_buildup",
        "storage_threshold",
        "cert_expiry",
        "secret_rotation",  # #195b (ADR 0019 §5): a tracked secret is overdue/near-due for rotation
        "connection_error",  # #46: an outbound lane went down (connection_lost), throttled per lane
        "message_stall",  # #50: an outbound lane's oldest undelivered message aged past the threshold
        "saturation",  # #93 (ADR 0014 amendment): a lane's backlog is RISING SUSTAINED (ingest > drain)
        "integrity_drift",  # #54: startup attestation found in-place-tampered engine module(s)
        # ASVS 11.3.4: the active store DEK crossed 2**31 persisted AES-GCM invocations (half the
        # fail-closed 2**32 birthday ceiling) — rotate before encrypts start refusing.
        "gcm_invocations",
        "update_available",  # #30: a newer MessageFoundry version is pinned than is running (ADR 0026)
        "backup_failed",  # #60 (ADR 0049): a scheduled/on-demand DR backup failed (snapshot/encrypt/verify)
        # ADR 0070: a pooled lane is retrying a persistent infra fault forever (retry_forever), or is
        # held retrying a failed re-pend of its claimed rows under it (BACKLOG #1611); or a per-lane
        # worker's faults made no progress past the same bound, under either policy (BACKLOG #6785).
        "lane_stuck",
        # BACKLOG #305 (ASVS 13.2.2): the store privilege preflight found the store principal
        # over-granted, or could not read it, at start.
        "store_privilege_warning",
        # BACKLOG #2903 (ADR 0216): the Vault privilege preflight found a Vault token over-granted,
        # or could not read it, at start.
        "vault_privilege_warning",
        "leadership_acquired",  # #145 (ADR 0014 amendment): a node went non-leader→leader (HA failover / election)
        "dr_activated",  # #145 (ADR 0014 amendment, ADR 0048): a third-tier DR standby was promoted
        # BACKLOG #5965 (ADR 0048): a DR box last recorded as activated came back up passive after a
        # restart. AlertSink.dr_restarted_passive states its severity and what resolves it.
        "dr_restarted_passive",
        # ASVS 6.4.5 (BACKLOG #1141): an admin-issued temporary password is UNCLAIMED and near the
        # instant the login gate stops accepting it (keyed on the holder's username; PHI-free)
        "initial_credential_expiring",
        # #122 (ADR 0162): an application-log sink was rolled after a write failure (stage 1) or is
        # UNWRITABLE and this process's connections were stopped (stage 2). Routable on its own so an
        # operator can page on "the engine went deaf" apart from the per-connection connection_stopped
        # events the stop also emits.
        "log_write_failed",
        # BACKLOG #2612: the off-box log forwarder is absent, losing records or not sending. Keyed
        # `forwarder:<kind>`, with a process suffix where several engine processes share the
        # store. No connection can be named that, so it takes no control_action.
        "log_forward_failed",
        # ASVS 8.3.2: a dual-control release was refused because the requester no longer holds the
        # authority the operation needs (deleted, disabled, permission or channel scope withdrawn).
        "approval_stale_requester",
        # BACKLOG #287 (ASVS 2.4.2): a dual-control release refused for arriving before the
        # [approvals].min_dwell_seconds floor. Keyed `approval:<id>`, which no connection can be named.
        "approval_too_early",
        # BACKLOG #315: the first is a release by an approver account changed after the request,
        # keyed `approval:<id>`. Since BACKLOG #2125 it is also the resolution of an interrupted
        # release by such an account, keyed `approval:<id>:resolve`. The second is an Administrator
        # grant through the console API. Since vault BACKLOG #2610 a directory sign-in's role sync
        # raises it too, and since vault BACKLOG #3141 a directory reconcile pass (both granted_by
        # `<directory>`).
        "approval_approver_provenance",
        "administrator_granted",
        # vault BACKLOG #3229: a directory-driven role change left no enabled Administrator. Keyed
        # `user:<username>`, which no connection can be named.
        "no_enabled_administrator",
        # vault BACKLOG #2255: the approval gate could not write one of its audit rows. Keyed
        # `approval:<id>`, which no connection can be named. A resolution's lost provenance row is
        # keyed `approval:<id>:resolve` (vault BACKLOG #3438), and a queue listing's lost row
        # `approval:listing` (vault BACKLOG #3747). Since vault BACKLOG #2254 also an
        # inline config reload's lost config_reload_attempted row, keyed `config_reload:inline`.
        "audit_write_failed",
        # vault BACKLOG #3193 N1: an approval audit row whose write the gate read back as
        # committed, whose off-box copy was never sent. Keyed `approval:<id>`, as above.
        "audit_offbox_copy_missing",
        # ADR 0079 mechanism 2: the directory reconciler's two audited outcomes, each routable apart:
        # a pass left accounts unrevoked, and one principal's sessions were revoked. The first is
        # raised for at least a breaker trip, a referral (BACKLOG #2538), a configuration refusal
        # (#3010), a probe fault (#3100), a paging refusal (vault #3696), a lasting outage (#3709)
        # and an account the directory keeps failing for (#3100), each under its own source.
        "ad_reconcile_aborted",
        "ad_session_revoked",
        # ADR 0195: the reconciler held accounts whose userAccountControl it could not read.
        "ad_reconcile_held",
        # BACKLOG #290 (ASVS 15.2.2): the engine paused intake, because the staged backlog went over
        # [inbound].max_staged_depth or the SQLite volume fell below [retention].min_free_disk_mb.
        # Keyed `intake:<reason>`, or `intake:<reason>@<process>` when several engine processes share
        # the store (BACKLOG #2272), which no connection can be named.
        "intake_paused",
        # vault BACKLOG #2597: a start loaded a config whose fingerprint differs from the store's last
        # recorded one. Keyed `config:<12 hex>`, which no connection can be named, so it is not in
        # _ALERT_CONTROL_EVENT_TYPES below.
        "config_changed",
        # vault BACKLOG #2904: the CRL reload refused a replaced CRL file, so running TLS contexts
        # keep the copy they hold. Keyed `crl_reload:<path>`, with a process suffix where several
        # engine processes share the store, which no connection can be named.
        "crl_reload_refused",
        # vault BACKLOG #2613: the security-signal rule layer over the audit stream. Each detector
        # has its own type; pipeline/security_signals.py SECURITY_SIGNAL_TYPES mirrors this block, and
        # a test pins that each is here. None is connection-scoped: peer_refused_burst is keyed
        # `inbound:<name>`, whose colon keeps it outside the connection-name grammar.
        "signin_failure_burst",
        "access_denied_burst",
        "body_view_burst",
        "bulk_export",
        "log_level_debug",
        "posture_loosened",
        "peer_refused_burst",
        # vault BACKLOG #2742: the remote-debugging guard refused scripts another process
        # injected into the engine. Keyed `remote_debug:refused`, with a process suffix where
        # several engine processes share the store, which no connection can be named. It has no
        # inverse: a refusal is an event, not a state that clears.
        "remote_debug_refused",
        # vault BACKLOG #2724 (owner ruling 2026-10-16): a [sandbox].mode = "subprocess" worker was
        # refused because the graph it loaded differs from the engine's, most often a config file
        # edited on disk with no reload. Keyed by the inbound's name, once per refusal. Not in
        # _ALERT_CONTROL_EVENT_TYPES: a restart reloads nothing, so it cannot clear the cause.
        "sandbox_worker_refused",
        # vault BACKLOG #5885: a cert-expiry scan pass ran past its stall threshold, so no expiry
        # alert is raised until a blocked read returns. Keyed `cert_monitor:scan`, which no
        # connection can be named. An event, with no inverse.
        "cert_monitor_stalled",
        # BACKLOG #2614: the first start on a store `restore` placed revoked every session. Keyed
        # `store:restored`, which no connection can be named. An event, with no inverse.
        "store_restored",
        # NOTE: the INVERSE events (leadership_lost / dr_released / intake_resumed /
        # ad_reconcile_breaker_cleared / ad_reconcile_hold_released / posture_restored) are auto-resolve-only
        # (alert_sinks _AUTO_RESOLVE), NOT rule-targetable alert types -- a step-down, a fail-back,
        # a resumed intake or a cleared reconcile alert needs no page.
    }
)
#: The transport names a rule may route to; mirror ``AlertTransport.name``.
_ALERT_TRANSPORTS = frozenset({"webhook", "email"})

#: #144 (ADR 0128) — the whitelisted connection-control actions an alert rule may fire on match. Only
#: the two warm-restart primitives (never a bare stop, which would silently wedge a feed with no re-arm);
#: mirror ``RegistryRunner.restart_inbound`` / ``restart_outbound``.
_ALERT_CONTROL_ACTIONS = frozenset({"restart_inbound", "restart_outbound"})

#: BACKLOG #1898: the event types a rule may attach a ``control_action`` to. These are the types
#: whose emitters normally put a connection (or lane) name in the event's ``connection`` key. Every
#: other type puts a stand-in there (a username, an approval id, a DB path, a cert label, a node id).
#: Some stand-ins fit the connection-name grammar, so a restart aimed at one could hit an unrelated
#: real connection. The notifier checks the same set at dispatch (``NotifierAlertSink._emit``).
#:
#: This set checks the event TYPE only, and an allowed type can still carry a stand-in:
#: ``reference:<name>`` (pipeline/reference_sync.py) and ``cluster:transform-state``
#: (pipeline/state_convergence.py) both raise ``connection_stopped``. So the notifier also skips the
#: action for an event whose ``connection`` key is not a connection name, even at an explicit
#: control_target (BACKLOG #2527). A stand-in raised under one of these types must keep a colon.
#:
#: An allowed event can carry an inbound name or an outbound name, and the two are separate
#: namespaces. With no control_target, the api/app.py control callback restarts the bare name only
#: when it is declared on the action's side and not the other (BACKLOG #2528), and logs a skip
#: otherwise. That needs the graph, which a rule does not have, so it is not a load-time check.
_ALERT_CONTROL_EVENT_TYPES = frozenset(
    {
        "connection_stopped",
        "connection_error",
        "queue_buildup",
        "message_stall",
        "saturation",
        "lane_stuck",
    }
)

#: #138 (ADR 0127) — the CLOSED, non-PHI variable allowlist an alert-email template may reference. Every
#: name here is *structurally* non-PHI (a severity enum / event-type token / connection name / timestamp
#: / integer count / cooldown / operator rule label), so a template can NEVER interpolate a message body
#: or an arbitrary HL7 field. Any other reference is rejected at config-load (fail-closed). The renderer
#: in ``pipeline/alert_sinks.py`` MUST provide exactly these keys (a test pins the two in sync).
_ALERT_TEMPLATE_VARS = frozenset(
    {
        "severity",  # info / warning / critical
        "type",  # the alert event type (connection_stopped, queue_buildup, …)
        "connection",  # the connection / label the event is about (operator config, not PHI)
        "timestamp",  # ISO-8601 UTC of the event
        "depth",  # queue_buildup pending depth (a count) — "" when the event has none
        "oldest_age_seconds",  # oldest-undelivered age (a count) — "" when the event has none
        "cooldown_seconds",  # the effective re-alert cooldown for this event
        "rule_id",  # the matching rule's operator label ({rule_id}); "" when unset / no rule
    }
)


def validate_alert_template(template: str, *, where: str) -> None:
    """Validate one alert-email template against the closed non-PHI allowlist (#138, ADR 0127) —
    **fail-closed at config-load**. Uses ``string.Formatter().parse`` (never ``str.format``), so every
    ``{...}`` placeholder must be a **bare allowlisted identifier**: attribute/index access
    (``{connection.__class__}`` / ``{0}``), a conversion (``{x!r}``), or a format-spec (``{x:>10}``) is
    rejected, closing the ``str.format`` injection surface. Any name outside
    :data:`_ALERT_TEMPLATE_VARS` (e.g. a message-body / HL7 field) raises :class:`ValueError`. ``where``
    labels the offending setting in the error. Escaped braces (``{{`` / ``}}``) are literal text and are
    fine. A lone surrogate is refused too, or every alert email built from the template would fail
    at send or carry a garbled subject (vault BACKLOG #2842)."""
    if has_lone_surrogate(template):
        raise ValueError(f"{where}: holds a lone surrogate")
    allowed = ", ".join(sorted(_ALERT_TEMPLATE_VARS))
    for _literal, field, spec, conv in string.Formatter().parse(template):
        if field is None:
            continue
        if field == "":
            raise ValueError(
                f"{where}: an empty '{{}}' placeholder is not allowed — reference a named variable "
                f"(allowed, non-PHI only: {allowed})"
            )
        if field not in _ALERT_TEMPLATE_VARS:
            raise ValueError(
                f"{where}: unknown / PHI-unsafe template variable {{{field}}}; alert-email templates may "
                f"reference only these non-PHI variables: {allowed} (a message body / HL7 field is never "
                "permitted — ADR 0127 fail-closed)"
            )
        if conv is not None or spec:
            raise ValueError(
                f"{where}: a conversion / format-spec on {{{field}}} is not allowed — use a bare "
                "{name} placeholder (ADR 0127: no str.format attribute/spec surface)"
            )


#: Upper bound for ``[alerts].webhook_timeout`` and ``email_timeout`` (BACKLOG #5770). Each is a
#: socket timeout, so it bounds each wait on the peer, not a whole send: a peer that answers a little
#: at a time can still hold a send longer. The alert worker handles one event at a time, so each wait
#: holds every event queued behind it. Five minutes is a JUDGMENT with no measured anchor: ten times
#: the larger default, and far past any healthy relay or webhook round trip.
_ALERT_SEND_TIMEOUT_MAX_SECONDS = 300.0

#: Upper bound for ``[alerts].realert_seconds`` and a rule's ``cooldown_seconds`` (BACKLOG #5770). A
#: cooldown far longer than the process lives acts as an infinite one: the first page is the last.
#: Seven days is a JUDGMENT with no measured anchor. It still lets a daily certificate or secret
#: check page once a week, and at the cap a repeat of the same alert stays silent for a week.
_ALERT_COOLDOWN_MAX_SECONDS = 604800.0


class EscalationTier(BaseModel):
    """One **occurrence-driven escalation tier** of an :class:`AlertRule` (#81, ADR 0133). Once the
    matched alert instance has fired at least ``after_count`` times, the tier's overrides apply over the
    base rule — the highest satisfied tier wins, so a persistent condition climbs (warn → page →
    critical). Pure data; **NOT** the ADR 0014 §3-declined *timed* escalation (this keys on the
    occurrence count, never elapsed time). Any override left ``None`` inherits the base rule's value."""

    model_config = ConfigDict(extra="forbid")

    # Escalate once the open instance has fired at least this many times (ge=1; the base rule is tier 0).
    after_count: int = Field(ge=1)
    severity: AlertSeverity | None = None  # None = keep the base rule's severity
    transports: list[str] | None = None  # None = keep the base; [] = suppress at this tier
    recipients: list[str] | None = None  # None = keep the base recipients

    @field_validator("transports")
    @classmethod
    def _check_transports(cls, v: list[str] | None) -> list[str] | None:
        if v is not None:
            bad = [t for t in v if t not in _ALERT_TRANSPORTS]
            if bad:
                allowed = ", ".join(sorted(_ALERT_TRANSPORTS))
                raise ValueError(f"transports must be a subset of [{allowed}]; unknown: {bad}")
        return v

    @field_validator("recipients")
    @classmethod
    def _check_recipients(cls, v: list[str] | None) -> list[str] | None:
        # A tier recipient OVERRIDE that resolves to nobody is a config error (parity with AlertRule).
        if v is not None:
            cleaned = [addr.strip() for addr in v if addr.strip()]
            if not cleaned:
                raise ValueError(
                    "escalate[].recipients must be a non-empty list of addresses (omit it)"
                )
            return cleaned
        return v


class AlertRule(BaseModel):
    """One operator-authored alerting rule (ADR 0014). The **first** rule that matches an event decides
    its severity, which transports fire, and the re-alert cooldown; an event matching no rule keeps the
    default (notify every configured transport at ``warning`` with the global ``realert_seconds``).
    Rules are pure data — there is no embedded code/expression."""

    model_config = ConfigDict(extra="forbid")

    # --- match (all conditions must hold) ---
    event_type: str = "any"  # "any" | a member of _ALERT_EVENT_TYPES (validated below)
    connection: str = "*"  # fnmatch glob over the connection name; "*" = all
    # `default=` is spelled as a KEYWORD on every Field here, and must stay one: mypy's
    # dataclass_transform support reads only the keyword, so a positional `Field(None, ...)` types
    # the field as REQUIRED and every `AlertRule(...)` call that omits it reads as a missing
    # argument. Runtime is identical either way (BACKLOG #1799 measured 207 such false errors).
    min_depth: int | None = Field(default=None, ge=1)  # queue_buildup: match at/over this depth
    # BACKLOG #5770: finite only. An infinite age never matches, and NaN compares False with all.
    min_oldest_seconds: float | None = Field(
        default=None, ge=0, allow_inf_nan=False
    )  # queue_buildup/message_stall: …or oldest-message age (s)
    # --- outcome ---
    severity: AlertSeverity = AlertSeverity.WARNING
    transports: list[str] | None = (
        None  # None = every configured transport; [] = suppress entirely (event dropped, never sent)
    )
    cooldown_seconds: float | None = Field(
        default=None, gt=0, le=_ALERT_COOLDOWN_MAX_SECONDS, allow_inf_nan=False
    )  # override realert_seconds for matching events
    # #146 (ADR 0014 amendment): per-rule EMAIL recipient override. None = the global [alerts].email_to
    # is used, byte-identical to before. A non-empty list re-targets the email transport for events this
    # rule matches (Corepoint-parity routing — page the on-call for OB_* stops, email the interface team
    # for a specific feed). Addresses are operator config, NOT PHI; but they are an INTERNAL routing key
    # popped before any webhook payload (the webhook never carries recipient addresses). Empty [] is
    # rejected (a recipient override that sends to nobody is a config error — use transports=[] to
    # suppress instead).
    recipients: list[str] | None = None
    # #138 (ADR 0127): optional operator label for this rule, surfaced as the {rule_id} alert-email
    # template variable and in the read-only /alerts/rules view, which may withhold it (see
    # docs/SECURITY.md, GET /alerts/rules; BACKLOG #3378). Non-PHI free text; NEVER interpolated as
    # code (it is a value substituted into an allowlisted template placeholder). None = "" in a template.
    id: str | None = None
    # #144 (ADR 0128): OPTIONAL auto-remediation control action fired when this rule matches — one of
    # "restart_inbound" / "restart_outbound" (whitelisted). None (default) = notify only, no control
    # (byte-identical). Dispatched OFF the delivery worker + never-raise; throttled on its own, apart
    # from the notification, per event+connection (the 2026-11-19 amendment to ADR 0128 section 4 states the bound and at least
    # its limits, a zero cooldown and a schedule switch; owner ruling 2026-11-19); independent of transport suppression (transports=[] ⇒
    # quiet auto-remediation). Requires the notifier (≥1 transport). Pure data — no embedded code.
    # BACKLOG #1898: allowed only with an event_type in _ALERT_CONTROL_EVENT_TYPES; "any" and every
    # other type are refused at load (_check_control_scope below).
    control_action: str | None = None
    # The connection the control action targets. None = the event's own `connection` key, restarted
    # only on the action's side (see _ALERT_CONTROL_EVENT_TYPES); set it to act on a DIFFERENT connection than the one
    # that fired (e.g. restart an inbound when its paired outbound stalls). BACKLOG #1898: when set it
    # must be a connection name and needs a control_action.
    control_target: str | None = None
    # #143 (ADR 0044 amendment): a static per-rule NOTIFICATION mute. True suppresses the notification for
    # matching events (equivalent to transports=[], but reads as intent) while STILL recording the alert
    # instance (AC-3) and still permitting a quiet #144 control action. The config-static twin of the
    # operator's windowed POST /alerts/{id}/suspend. Default False = byte-identical. Pure data — no code.
    mute: bool = False
    # #81 (ADR 0133): OCCURRENCE-driven escalation tiers. Empty (default) = no escalation (byte-identical).
    # Once the matched instance has fired >= a tier's after_count, that tier's severity/transports/
    # recipients override the base rule (the highest satisfied tier wins). NOT the ADR 0014 §3-declined
    # timed chain — this keys on the occurrence count, never elapsed time. Pure data — no code/expression.
    escalate: list[EscalationTier] = []
    # #81 (ADR 0133): schedule-aware matching — the rule applies ONLY when its Schedule is active at the
    # event time (the #147/ADR 0095 Schedule: weekday + local time-of-day window + IANA tz + invert). None
    # (default) = always applies (byte-identical). Two rules with different schedules express time-varying
    # thresholds (e.g. page in business hours, email off-hours) — first match wins, per ADR 0014.
    schedule: Schedule | None = None

    @field_validator("event_type")
    @classmethod
    def _check_event_type(cls, v: str) -> str:
        if v != "any" and v not in _ALERT_EVENT_TYPES:
            allowed = ", ".join(sorted({"any", *_ALERT_EVENT_TYPES}))
            raise ValueError(f"event_type must be one of {allowed}; got {v!r}")
        return v

    @field_validator("transports")
    @classmethod
    def _check_transports(cls, v: list[str] | None) -> list[str] | None:
        if v is not None:
            bad = [t for t in v if t not in _ALERT_TRANSPORTS]
            if bad:
                allowed = ", ".join(sorted(_ALERT_TRANSPORTS))
                raise ValueError(f"transports must be a subset of [{allowed}]; unknown: {bad}")
        return v

    @field_validator("recipients")
    @classmethod
    def _check_recipients(cls, v: list[str] | None) -> list[str] | None:
        # None = fall through to [alerts].email_to (the default). A recipient OVERRIDE that resolves to
        # nobody is a config error — an operator suppresses a notification with transports=[], not by
        # handing the email transport an empty recipient list. Reject empty / all-blank fail-closed.
        if v is not None:
            cleaned = [addr.strip() for addr in v if addr.strip()]
            if not cleaned:
                raise ValueError(
                    "recipients must be a non-empty list of addresses (omit it to use the global "
                    "[alerts].email_to, or set transports=[] to suppress)"
                )
            return cleaned
        return v

    @field_validator("control_action")
    @classmethod
    def _check_control_action(cls, v: str | None) -> str | None:
        # #144 (ADR 0128): whitelist the auto-remediation action — only the two warm-restart primitives.
        if v is not None and v not in _ALERT_CONTROL_ACTIONS:
            allowed = ", ".join(sorted(_ALERT_CONTROL_ACTIONS))
            raise ValueError(f"control_action must be one of [{allowed}]; got {v!r}")
        return v

    @model_validator(mode="after")
    def _check_control_scope(self) -> AlertRule:
        # BACKLOG #1898: the two field validators above each check one field, and nothing related
        # them, so a catch-all rule (event_type "any") or one keyed on a non-connection event could
        # carry a control_action. Its default target is then the event's stand-in key, and a stand-in
        # that fits the connection-name grammar restarts whatever real connection shares that name.
        # Refuse the pair at load. The message names the rule's own label and event type, never a
        # target or any other value.
        rule = f"rule {self.id!r}" if self.id is not None else "a rule"
        if self.control_target is not None:
            # An empty target would fall back to the event's own key at dispatch (`or`), and a
            # target outside the grammar can only fail there, logged and swallowed. A target with
            # no action is dead config. Each is refused here so the rule does what it reads as.
            if self.control_action is None:
                raise ValueError(f"{rule} sets control_target without a control_action")
            if not is_connection_name(self.control_target):
                raise ValueError(f"{rule} sets a control_target that is not a connection name")
        if self.control_action is None or self.event_type in _ALERT_CONTROL_EVENT_TYPES:
            return self
        allowed = ", ".join(sorted(_ALERT_CONTROL_EVENT_TYPES))
        raise ValueError(
            f"{rule} sets control_action with event_type {self.event_type!r}; control_action is "
            f"allowed only with a connection-scoped event_type, one of [{allowed}]"
        )


class AlertsSettings(_Section):
    """Where operational alerts (``connection_stopped`` / ``queue_buildup`` from the delivery
    pipeline) are delivered. Both transports are **off by default** — with neither configured the
    engine falls back to logging the events at ``WARNING`` (``LoggingAlertSink``).

    A transport is *enabled* when its essentials are present: ``webhook_url`` for the webhook;
    ``email_smtp_host`` + ``email_from`` + at least one ``email_to`` for email. The SMTP password is a
    secret — supply it via ``MEFOR_ALERTS_EMAIL_PASSWORD``, never the file. Payloads have no
    message-body field, but they are not PHI-free: some events still send free-text detail off the
    box, and docs/PHI.md row 10 names at least some of them."""

    # --- webhook (generic HTTP POST; fronts Slack/Teams/PagerDuty/custom) ----
    webhook_url: str | None = None
    # BACKLOG #5770: bounded, and finite only, as each timeout below is (the cap says why). A socket
    # timeout: it bounds each wait on the webhook host during a POST, not the whole POST.
    webhook_timeout: float = Field(
        default=10.0, gt=0, le=_ALERT_SEND_TIMEOUT_MAX_SECONDS, allow_inf_nan=False
    )
    # Optional egress allowlist for the webhook host (ASVS 1.3.6, SSRF defense-in-depth). Empty =
    # any host (the URL is operator-configured, not request-derived). When set, the webhook_url host
    # must be listed, or the transport refuses to build, at every enforcement level and before the
    # revocation guard below (BACKLOG #5088), and refuses each send too. Comma- or
    # os.pathsep-separated via env.
    webhook_allowed_hosts: list[str] = []
    # BACKLOG #2193 (ADR 0173 section 12 pattern, owner ruling 2026-10-27): attests that revocation of
    # the webhook host's certificate is covered outside the engine. The POST can carry the webhook's
    # path token over https the engine verifies and checks no CRL or OCSP on, so an off-box https
    # webhook on an enforcing instance is refused at build unless this is true, with its mandatory
    # reason. It is the only way across: the webhook rides one shared opener, which no CRL
    # can reach. A loosening, named in security_loosenings(). It never lifts the cleartext refusal.
    webhook_tls_revocation_attested: bool = False
    webhook_tls_revocation_attested_reason: str | None = None

    # --- email / SMTP -------------------------------------------------------
    email_smtp_host: str | None = None
    # 0 is smtplib's "use the default", port 25.
    email_smtp_port: int = Field(default=587, ge=0, le=65535)
    email_from: str | None = None
    email_to: list[str] = []
    email_use_tls: bool = True  # STARTTLS
    # #323 layer 3: whether that STARTTLS hop VERIFIES the relay's certificate. True (the default) builds
    # an explicit verifying context via tls_policy.build_smtp_tls_context; before #323 there was no
    # context at all and smtplib's fallback verified NOTHING (CERT_NONE, check_hostname=False), so the
    # hop was encrypted but unauthenticated. FALSE is an audited loosening: it is named by
    # security_loosenings() and REFUSED at the serve gate on an enforcing PHI instance unless
    # [security].allow_unverified_alert_smtp_tls is also set. Only meaningful when email_use_tls=true.
    # Beside email_username: _refuse_a_login_over_an_unauthenticated_hop (vault BACKLOG #3533).
    email_tls_verify: bool = True
    # PEM bundle of trust anchors for that hop. None (the default) = the [tls] internal-CA policy if one
    # is configured, else the OS trust store. A path, not a secret — same status as [tls].internal_ca_file.
    email_tls_ca_file: str | None = None
    # BACKLOG #2193 (owner ruling 2026-10-27): with email_username set, the SMTP login crosses a
    # STARTTLS hop the engine verifies and checks no CRL or OCSP on. An off-box relay on an enforcing
    # instance is then refused at build unless [tls].crl_file reaches the hop's context or this is
    # true, with its mandatory reason. A hop with no login takes no guard (declined in ADR 0173).
    # A loosening, named in security_loosenings(). It never lifts the cleartext or verify-off refusals.
    email_tls_revocation_attested: bool = False
    email_tls_revocation_attested_reason: str | None = None
    email_username: str | None = None
    email_password: str | None = None  # secret — supply via MEFOR_ALERTS_EMAIL_PASSWORD
    # Connector SecretProvider reference (ADR 0019 §5, BACKLOG #196). When set AND [secrets].provider is
    # configured, the SMTP password is resolved from that provider (e.g. a Vault KV 'path#field') at
    # notifier construction INSTEAD of email_password. Unset (the default) → email_password is used exactly
    # as before (byte-identical). A reference/label, not the value, so it may live in the config file.
    # Fail-closed: a reference with no [secrets].provider, or an unresolvable one, raises at startup.
    email_password_secret: str | None = None
    # A socket timeout: it bounds each wait on the SMTP relay during a send, not the whole send.
    email_timeout: float = Field(
        default=30.0, gt=0, le=_ALERT_SEND_TIMEOUT_MAX_SECONDS, allow_inf_nan=False
    )
    # Egress allowlist for the SMTP host (WP-11c, parity with webhook_allowed_hosts). Empty = any.
    # A relay off a non-empty list refuses the build, at every enforcement level and before the
    # revocation guard, and each send (BACKLOG #5088).
    smtp_allowed_hosts: list[str] = []
    # #138 (ADR 0127): OPTIONAL operator-editable alert-email templates. All None (the default) = the
    # fixed subject + key/value body, byte-identical to before. When set, each is a {name} template over
    # the CLOSED non-PHI variable allowlist (_ALERT_TEMPLATE_VARS) — validated at config-load, fail-closed
    # (an unknown / message-derived reference raises). email_html_template adds an HTML alternative whose
    # substituted VALUES are HTML-escaped; the plain-text part is ALWAYS kept (never HTML-only).
    email_subject_template: str | None = None
    email_body_template: str | None = None
    email_html_template: str | None = None

    # Re-alert throttle: the same (event, connection) won't re-notify more often than this, so a
    # flapping lane can't spam the channel. 0 = no throttle. BACKLOG #5770: bounded and finite.
    realert_seconds: float = Field(
        default=300.0, ge=0, le=_ALERT_COOLDOWN_MAX_SECONDS, allow_inf_nan=False
    )

    # --- security signals (vault BACKLOG #2613) ------------------------------------------------
    # A rule layer over the audit stream (pipeline/security_signals.py) raises an alert when a count
    # below is reached inside security_window_seconds. On by default. A count of 0 switches that one
    # detector off; security_signals=false switches every detector off but the posture one, which
    # still reports the start's loosenings, this switch among them. Each, and a count above its
    # default or a window below it, is a LOOSENING security_loosenings() names. The defaults are set high on purpose: a page nobody acts on
    # teaches an operator to ignore the channel. docs/CONFIGURATION.md [alerts] lists each one.
    security_signals: bool = True
    security_window_seconds: float = Field(default=300.0, gt=0, allow_inf_nan=False)
    # Refused sign-ins from ONE client address. Keyed on the address, never the typed username.
    security_signin_failures: int = Field(default=20, ge=0)
    # auth.permission_denied + auth.channel_denied + auth.mfa_denied for ONE account.
    security_denials: int = Field(default=20, ge=0)
    # Stored-body reads by ONE account: message_body_view, outbound.read, response.read and
    # attachment_download rows.
    security_body_views: int = Field(default=100, ge=0)
    # Messages selected by ONE account's messages_export calls, summed over the window.
    security_export_messages: int = Field(default=5000, ge=0)
    # Connections ONE inbound listener refused at its source allowlist or a connection cap. Keyed on
    # the inbound's name, never the peer's address. Capped: the window holds one entry per refusal
    # until the count is reached, and a refusal costs the peer nothing.
    security_peer_refusals: int = Field(default=100, ge=0, le=100_000)

    # Secure-by-default (#188, ASVS 6.3.5/6.3.7): out-of-band security-event notifications are required
    # by default. `serve` refuses to start under [security].enforcement=enforce (warns under
    # enforcement = warn) when no effective security-notification channel exists — SMTP transport
    # (the settings above) configured AND the [auth].notify_security_events kill-switch on (both are
    # what api/app.py needs to wire the notifier) — so account-security events (lockout,
    # password/roles change, new-IP admin action) always have a push channel, not just the pull-only
    # /me/security-events feed. That feed carries the user's own events, not an administrator's
    # change to their account (auth/notifications.py states the rule). Set false to accept the
    # pull-only feed in writing (the explicit, audited opt-out). No instance is exempt: every
    # instance carries patient data since BACKLOG #1279 (ADR 0186). See
    # messagefoundry/__main__.py. BACKLOG #2008 (ASVS 6.4.5): the same gate also requires a credential-
    # reminder RECIPIENT (webhook_url, or email_to beside host + sender), and false waives that too.
    security_notifications_required: bool = True

    # Operator alert rules (ADR 0014): refine severity / which transports fire / cooldown / suppression
    # per event + connection. Empty = today's behaviour (every event → every transport, global throttle).
    # Authored as ``[[alerts.rules]]`` tables in the config file. First match wins.
    rules: list[AlertRule] = []

    @field_validator("email_to", "webhook_allowed_hosts", "smtp_allowed_hosts", mode="before")
    @classmethod
    def _split_recipients(cls, v: object) -> object:
        # The env layer delivers list-typed alerts settings (MEFOR_ALERTS_EMAIL_TO,
        # MEFOR_ALERTS_WEBHOOK_ALLOWED_HOSTS) as one string; split on commas so they can be set via
        # env (mirrors api.config_reload_roots).
        if isinstance(v, str):
            return [addr.strip() for addr in v.split(",") if addr.strip()]
        return v

    @model_validator(mode="after")
    def _webhook_url_is_buildable(self) -> AlertsSettings:
        """Vault BACKLOG #3533 item 14: refuse at load a webhook URL the notifier build would refuse.

        It runs the build's own posture-free checks, ``refuse_unbuildable_webhook_url``, so settings
        load, ``check`` and the serve pre-flight refuse what the build refuses on them; that
        function's docstring lists them. The value is kept as written. The revocation guard reads
        the posture and stays at the build. An empty value stays "not configured", as every
        consumer reads it."""
        if self.webhook_url:
            # Lazy, to keep the edit local; the module imports no transports package.
            from messagefoundry.config.alert_webhook import refuse_unbuildable_webhook_url

            refuse_unbuildable_webhook_url(self.webhook_url, self.webhook_allowed_hosts)
        return self

    @model_validator(mode="after")
    def _refuse_a_login_over_an_unauthenticated_hop(self) -> AlertsSettings:
        """Vault BACKLOG #3533 item 3: a login never crosses a hop that does not authenticate the relay.

        The sender runs SMTP AUTH whenever ``email_username`` is not ``None`` (``send_plain_email``),
        so that is the test here, an empty string included. With ``email_use_tls = false`` the hop
        is cleartext, and with ``email_tls_verify = false`` it accepts any certificate; either way the
        password goes to whichever peer answered. Refused at load, in every posture and with no
        escape, as the Email and Direct connectors already refuse a credential over such a hop.
        ``[security].allow_unverified_alert_smtp_tls`` still permits an unauthenticated hop with no
        login, at the serve gate. It lives here rather than there because the shape is decided by
        this section alone, so ``serve``, ``check``, a reload and every CLI command that loads
        settings all refuse it. The send-time refusal of cleartext AUTH stays as a second line."""
        # Gated on a configured relay, as every other [alerts] SMTP check is: with no host there is
        # no hop, and a username left behind crosses nothing.
        if (
            not self.email_smtp_host
            or self.email_username is None
            or (self.email_use_tls and self.email_tls_verify)
        ):
            return self
        knob = (
            "email_use_tls = false, so the hop is cleartext"
            if not self.email_use_tls
            else "email_tls_verify = false, so the hop accepts any certificate"
        )
        raise ValueError(
            f"[alerts].email_username is set and [alerts].{knob}: the SMTP login password would "
            "reach a relay the engine has not verified. Refused, with no escape; "
            "[security].allow_unverified_alert_smtp_tls covers only a hop with no login. Turn "
            "email_use_tls and email_tls_verify on, and pin the relay's CA with "
            "[alerts].email_tls_ca_file if it needs one; or remove email_username and the password "
            "to send unauthenticated"
        )

    @model_validator(mode="after")
    def _revocation_attestation_pairs(self) -> AlertsSettings:
        """Each flag and its reason travel together (BACKLOG #2193); the rules are on the helper."""
        _check_revocation_attestation_pair(
            self.email_tls_revocation_attested,
            self.email_tls_revocation_attested_reason,
            flag_name="[alerts].email_tls_revocation_attested",
            reason_name="[alerts].email_tls_revocation_attested_reason",
            flag_means="attest revocation checking for the alerts SMTP relay",
            why="say what covers revocation of the relay's certificate (for example, that it is "
            "short-lived, with its lifetime), so the record says what was relied on",
        )
        _check_revocation_attestation_pair(
            self.webhook_tls_revocation_attested,
            self.webhook_tls_revocation_attested_reason,
            flag_name="[alerts].webhook_tls_revocation_attested",
            reason_name="[alerts].webhook_tls_revocation_attested_reason",
            flag_means="attest revocation checking for the alert webhook host",
            why="say what covers revocation of the webhook host's certificate (for example, that "
            "it is short-lived, with its lifetime), so the record says what was relied on",
        )
        return self

    @model_validator(mode="after")
    def _check_email_templates(self) -> AlertsSettings:
        # #138 (ADR 0127): validate each configured alert-email template against the CLOSED non-PHI
        # allowlist at config-load — fail-closed, so a template referencing a message body / arbitrary
        # HL7 field (or any unknown name) refuses `serve`/reload rather than leaking PHI off-box at send.
        for value, where in (
            (self.email_subject_template, "[alerts].email_subject_template"),
            (self.email_body_template, "[alerts].email_body_template"),
            (self.email_html_template, "[alerts].email_html_template"),
        ):
            if value is not None:
                validate_alert_template(value, where=where)
        return self


class SecretsSettings(_Section):
    """``[secrets]`` — the connector **SecretProvider** selection (ADR 0019 §5, BACKLOG #196 residual).

    Selects HOW a named connector credential (an AD LDAP bind password, an SMTP password, a SQL Server
    auth password) is *sourced* — from an external secrets backend **instead of** a ``MEFOR_*`` env var.
    It is the connector-secret twin of ``[store].key_provider`` (which sources the store DEK).

    ``provider`` is one of ``none`` | ``env`` | ``vault``. **``none`` (the default) means no provider is
    consulted** — every credential point reads its env-sourced value exactly as before (BYTE-IDENTICAL). A
    provider is used only for a credential whose per-credential ``*_secret`` reference is set (e.g.
    ``[auth].ad_bind_password_secret``, ``[alerts].email_password_secret``); an unset reference always
    falls through to the env value. ``vault`` reads Vault KV v2 behind the lazy ``[vault]`` extra (the SAME
    ``hvac`` dependency the store's Vault KeyProvider uses — no new dependency). This names a *provider*,
    not credential material, so it is NOT a secret. Unknown/unresolvable values fail closed at the
    consuming credential point (config/secretprovider.py).

    ``vault_revocation_attested`` with its mandatory ``vault_revocation_attested_reason`` attests
    that revocation of the SECRETS Vault's server certificate is covered outside the engine (vault
    BACKLOG #2983, owner ruling 2026-10-13). It is the ``[secrets]`` twin of the ``[store]`` pair, a
    separate claim because the two sections may name two Vaults: see the comment on
    ``StoreSettings.vault_revocation_attested`` for what it lifts and what it cannot do."""

    provider: str = "none"
    vault_revocation_attested: bool = False
    vault_revocation_attested_reason: str | None = None

    @model_validator(mode="after")
    def _vault_revocation_attestation_pair(self) -> SecretsSettings:
        """The flag and its reason travel together; why is on the helper (vault BACKLOG #2983)."""
        _check_vault_revocation_attestation(
            self.vault_revocation_attested, self.vault_revocation_attested_reason, section="secrets"
        )
        return self


def _vip_address_problems(address: str | None, mask: str | None) -> list[str]:
    if address is None:
        return ["address is required"]
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return [f"address must be an IPv4 address (IPv6 is deferred), got {address!r}"]
    # `is_unspecified` is 0.0.0.0 alone, so the whole 0.0.0.0/8 block is tested by its first octet.
    # RFC 1122 forbids an address there as a destination, even where an OS can be set to bind one,
    # so a VIP there is not one clients should be sent to (BACKLOG #5132).
    for refused, reason in (
        (ip.packed[0] == 0, "in 0.0.0.0/8"),
        (ip.is_loopback, "loopback"),
        (ip.is_link_local, "link-local"),
        (ip.is_multicast, "multicast"),
        (ip.is_reserved, "reserved"),
    ):
        if refused:
            return [f"address {address!r} cannot float between nodes: it is {reason}"]
    if mask is not None:
        net = ipaddress.IPv4Network(f"{address}/{mask}", strict=False)
        # A /31 or /32 has no network or broadcast address; every address in it is a host.
        if net.prefixlen <= 30 and ip in (net.network_address, net.broadcast_address):
            return [f"address {address!r} is the network or broadcast address of {net}"]
    return []


def _vip_interface_problems(interface: str | None) -> list[str]:
    if interface is None or not interface.strip():
        return ["interface is required (this node's Windows connection name, e.g. 'Ethernet0')"]
    if interface != interface.strip():
        # Refused rather than trimmed: the address is scoped to one exact interface name, and a
        # silently trimmed name is a second spelling of it.
        return [f"interface {interface!r} has leading or trailing whitespace"]
    if '"' in interface or not interface.isprintable():
        # The name ends up as a command-line argument on the elevated side (ADR 0056 "Platform
        # mechanics"). Refusing a quote or a control character here is cheaper than trusting every
        # quoting layer between the file and that argument.
        return [f"interface {interface!r} contains a double quote or a non-printable character"]
    return []


class ClusterVipSettings(_Section):
    """``[cluster.vip]`` — the engine-managed virtual IP (ADR 0056), a sub-table of ``[cluster]``.

    **Configuration and load-time checks only.** Nothing in this build binds, releases or announces the
    address; the controller is a later change, so :func:`load_settings` logs a WARNING when this is on.
    **Windows-only** at v1, and IPv4 only.

    ``enabled = false`` (the default) is a complete no-op: every check is gated on it, so a switched-off
    block is never refused for what it holds (AC-6). The checks that need ``[cluster]`` live on
    :meth:`ClusterSettings._vip_fits_the_cluster`. File-only: the env layer is one level deep, so there
    is no ``MEFOR_CLUSTER_VIP_*`` override (docs/CONFIGURATION.md)."""

    enabled: bool = False
    # The floating address. IPv4 only (IPv6 is deferred on every platform, ADR 0056).
    address: str | None = None
    # This node's adapter, by its Windows connection name (e.g. "Ethernet0").
    interface: str | None = None
    # Exactly one of these two when enabled; both resolve to `mask` below.
    prefix: int | None = None
    netmask: str | None = None
    # Announce the address with an IPv4 gratuitous ARP once it is bound.
    gratuitous_arp: bool = True
    # How long a newly promoted leader waits before it binds and announces the address. Must be >= 0 and
    # < [cluster].leader_fence_timeout_seconds; ADR 0056 D2 says why 2.0, and why that bound.
    release_grace_seconds: float = 2.0

    @property
    def mask(self) -> str | None:
        """The dotted-decimal IPv4 netmask the helper's ``bind`` request carries (ADR 0056 D2), e.g.
        ``"255.255.255.0"`` from either ``prefix = 24`` or ``netmask = "255.255.255.0"``. ``None``
        unless exactly one form is set and valid, which a loaded, enabled block always satisfies."""
        if (self.prefix is None) == (self.netmask is None):
            return None
        spelled = self.netmask if self.netmask is not None else str(self.prefix)
        try:
            net = ipaddress.IPv4Network(f"0.0.0.0/{spelled}")
        except ValueError:
            return None
        # A netmask must round-trip unchanged: ipaddress also reads "0.0.0.255" as a HOSTMASK and "24" as
        # a prefix, and either would otherwise load as a mask nobody wrote.
        if net.prefixlen < 1 or (self.netmask is not None and str(net.netmask) != self.netmask):
            return None
        return str(net.netmask)

    @model_validator(mode="after")
    def _enabled_block_is_usable(self) -> ClusterVipSettings:
        """Refuse, at load rather than at the first bind, a switched-on block the helper could not act
        on. Every problem is reported in one pass, not one restart per typo."""
        if not self.enabled:
            return self
        mask = self.mask
        problems = [
            *_vip_address_problems(self.address, mask),
            *_vip_interface_problems(self.interface),
        ]
        if self.prefix is not None and self.netmask is not None:
            problems.append("set prefix or netmask, not both")
        elif self.prefix is None and self.netmask is None:
            problems.append("set one of prefix or netmask")
        elif mask is None and self.prefix is not None:
            problems.append(f"prefix must be 1-32, got {self.prefix}")
        elif mask is None:
            problems.append(
                "netmask must be a contiguous dotted-decimal IPv4 netmask such as '255.255.255.0', "
                f"got {self.netmask!r}"
            )
        # Written as a positive test so a NaN fails it too.
        if not self.release_grace_seconds >= 0:
            problems.append(f"release_grace_seconds must be >= 0, got {self.release_grace_seconds}")
        if problems:
            raise ValueError("[cluster.vip] is enabled but cannot be used: " + "; ".join(problems))
        return self


def _fence_tick_seconds(fence_timeout_seconds: float) -> float:
    """The self-fence watchdog's poll interval, as a function of the fence timeout.

    A SECOND copy of ``messagefoundry.pipeline.cluster.fence_tick_seconds``, which is the definition.
    It is copied rather than imported because ``config/`` is the leaf layer and ``pipeline/`` imports
    it, so importing back would invert the dependency — and :class:`DbCoordinator` deliberately
    duck-types its settings for the same reason. A copied safety constant is a drift hazard, so
    ``tests/test_adr0157_inc0_margin.py`` pins the two equal across a range of inputs. Do not "fix"
    this by importing; fix it by keeping the test green."""
    return max(0.05, min(1.0, fence_timeout_seconds / 5.0))


def _detection_margin_seconds(fence_timeout_seconds: float, lease_ttl_seconds: float) -> float:
    """The demotion DETECTION MARGIN: what is left of the lease after the fence timeout elapses.

    ``ttl - fence - fence_tick``. The watchdog polls once per tick, so detection lands up to one tick
    after the fence timeout, and the tick is why this is not simply ``ttl - fence``. Everything the
    ex-leader still has to do -- tear the graph down, and stop a renew it issued before it fenced --
    has to fit inside this remainder. Written once here because three callers below need it."""
    return lease_ttl_seconds - fence_timeout_seconds - _fence_tick_seconds(fence_timeout_seconds)


#: Absolute cap on the DERIVED renew clamp. A renew is one small UPDATE; waiting longer than this for
#: it is pathological whatever the lease timings are. It binds only when the margin exceeds 10.0 s, so
#: it does not bind at the shipped 10/20/30 (margin 9.0, derived 4.5).
_RENEW_CLAMP_CEILING_SECONDS = 5.0

#: Share of the detection margin the derived renew clamp may take. Deliberately the same 0.5 as
#: ``pipeline.cluster._DEMOTE_BUDGET_FRACTION``, off the same margin, because the two things that must
#: fit inside it are CONCURRENT, not sequential: at the fence moment the ex-leader starts tearing the
#: graph down while a renew it issued beforehand may still be in flight. Each gets half, each is
#: strictly inside the margin, and neither has to know the other's number.
#:
#: **That holds on Postgres only**, where the renew's borrow and statement share one deadline
#: (``pipeline.cluster._call_within``), so a renew lands within the clamp of being issued. On SQL
#: Server the claim's borrow and statement share the clamp's deadline only from a 2 s clamp up
#: (``SqlServerStore._fetchone_clamped``, BACKLOG #5064), and a COMMIT the clamp does not bound
#: follows the statement, so the derived default is NOT safe by construction there. At fence 4.0 /
#: TTL 6.0 (margin 1.2 s) the floor makes the clamp 1.0, which runs as a 1 s borrow plus a 1 s
#: statement, about 2 s, past the margin.
#: ``ServiceSettings._sqlserver_renew_bounds`` checks the borrow and statement windows together
#: (:func:`_sqlserver_renew_reach_seconds`) against the margin: it steps a derived clamp down to a
#: whole second that fits, and refuses a set clamp, or a pair no clamp fits, such as 4.0 / 6.0
#: (BACKLOG #5979).
#: ``ServiceSettings.sqlserver_renew_bound_warning`` names, for ``serve`` to log at start-up, a config
#: that passes the refusal but where ``2 * clamp >= margin``.
_RENEW_CLAMP_MARGIN_FRACTION = 0.5

#: FLOOR on the derived clamp, and the reason it exists is a LIVENESS bound the margin does not see.
#: The clamp is the lease renew's statement timeout: on Postgres asyncpg's per-call timeout, shared
#: with the borrow; on SQL Server the ODBC statement timeout, in whole seconds rounded down
#: (:func:`_clamped_statement_timeout`). Either way a renew slower than it RAISES
#: and ``_last_renew_ok`` is not advanced; enough consecutive failures and the watchdog self-fences a
#: leader whose database was merely slow. The margin bounds the clamp from ABOVE (correctness: a stray
#: renew must not outlive the fence). Nothing in the margin bounds it from BELOW, and at a tight
#: fence/TTL pair ``0.5 * margin`` lands at 0.6-0.7 s -- a plausible latency for one small UPDATE on a
#: loaded server, which would turn a slow DB into a spurious failover. 1.0 s is a sane floor for a
#: single-row UPSERT. A pair whose margin cannot fit even this is refused by the check below rather
#: than run with a clamp that would fence it; see :meth:`ClusterSettings._renew_fits_the_margin`.
_RENEW_CLAMP_FLOOR_SECONDS = 1.0

#: The remedy both SQL Server renew messages name (ServiceSettings._sqlserver_renew_bounds and
#: sqlserver_renew_bound_warning), written once so their wording cannot drift.
_FENCE_TTL_GAP = "the gap between leader_fence_timeout_seconds and leader_lease_ttl_seconds"


def _clamped_statement_timeout(clamp_seconds: float, command_timeout: int) -> int:
    """The whole-second pyodbc statement timeout for a statement clamped below ``command_timeout``
    (ADR 0157 Inc 0: the cluster coordinator's maintenance loop and stepdown, BACKLOG #5064).

    pyodbc's ``Connection.timeout`` is an integer, so the clamp rounds DOWN, never up: a bound that
    rounded up could land past the detection margin the clamp was checked against. It never drops
    below 1, because 0 means no limit at all. A clamp under one second cannot be expressed, and
    ``ServiceSettings._sqlserver_renew_bounds`` refuses one at config load. A ``command_timeout``
    shorter than the clamp still wins, and ``command_timeout == 0`` (no limit) leaves the clamp as
    the only bound. It lives here, not in ``store.sqlserver``, which applies it, so that
    :func:`_sqlserver_renew_reach_seconds` uses the same rule rather than a copy (BACKLOG #5979)."""
    whole = max(1, math.floor(clamp_seconds))
    return min(whole, command_timeout) if command_timeout > 0 else whole


#: The smallest floored SQL Server clamp under which the lease claim's borrow and statement share
#: one deadline: the statement timeout counts whole seconds and never drops below 1, so under 2 s no
#: borrow window fits in front of it (BACKLOG #5064).
_SQLSERVER_SHARED_DEADLINE_MIN_SECONDS = 2.0


def _sqlserver_shared_borrow_limit(clamp_seconds: float) -> float:
    """The pooled-connection wait of a SQL Server lease claim, whose borrow and statement share the
    clamp's deadline (``store.sqlserver.SqlServerStore._clamp_bounds``, BACKLOG #5064): the clamp
    floored at 1 s, less the 1 s a statement needs, and never under 1 s. ``[store].acquire_timeout``
    caps it further, applied by ``SqlServerStore._acquire_clamped`` so it can tell which limit cut
    a borrow. The 1 s floor keeps the wait from shrinking as the clamp rises toward 2 s."""
    return max(1.0, clamp_seconds - 1.0)


def _sqlserver_statement_timeout_left(
    clamp_seconds: float, elapsed_seconds: float, statement_cap: int
) -> int | None:
    """The whole-second statement timeout a SQL Server lease claim gets once its borrow took
    ``elapsed_seconds``, or ``None`` when the borrow left less than the 1 s a statement needs and
    the statement must not be issued (BACKLOG #5064). ``statement_cap`` is
    :func:`_clamped_statement_timeout`.

    Rounded DOWN, so the statement timeout ends by the deadline, the clamp floored at 1 s from
    before the borrow; a whole-number clamp therefore runs its statement at least 1 s short of it.
    Under :data:`_SQLSERVER_SHARED_DEADLINE_MIN_SECONDS` it is ``statement_cap``, 1 s, whatever the
    borrow took: refusing whenever the borrow left under 1 s would refuse every claim at a 1 s
    clamp. So there the claim can overrun the clamp by up to that second less the clamp's
    fraction."""
    floored = max(1.0, clamp_seconds)
    if floored < _SQLSERVER_SHARED_DEADLINE_MIN_SECONDS:
        return statement_cap
    left = math.floor(floored - elapsed_seconds)
    return min(statement_cap, left) if left >= 1 else None


def _sqlserver_renew_reach_seconds(
    clamp_seconds: float, acquire_timeout: float, command_timeout: int
) -> float:
    """The two windows of a SQL Server lease claim that config bounds, counted as if they did not
    share one deadline: the pooled-connection wait plus the statement timeout (BACKLOG #5979).

    The wait is the smaller of the clamp floored at 1 s and ``[store].acquire_timeout``; the
    statement timeout is :func:`_clamped_statement_timeout`. Since BACKLOG #5064 the claim's borrow
    and statement share the clamp's deadline from 2 s up (:func:`_sqlserver_shared_borrow_limit`),
    so this OVER-counts them there; it was left as the load check's formula so that no config that
    check refused loads, because the steps outside both windows are not bounded by it either.
    ``tests/test_adr0157_b1497_sqlserver_renew_clamp.py`` pins it against what the store applies.

    It is a LOWER bound on a late renew, not the whole of one. At least two steps are outside both
    windows: the cursor's creation between them (``SqlServerStore._cursor``, an executor dispatch)
    and the COMMIT after the statement, which is not known to be bounded
    (``SqlServerStore._fetchone_clamped``)."""
    borrow = min(max(1.0, clamp_seconds), acquire_timeout)
    return borrow + _clamped_statement_timeout(clamp_seconds, command_timeout)


def _derived_renew_timeout_seconds(margin_seconds: float) -> float:
    """The renew clamp for an operator who did not set one, from the two bounds it sits between.

    A FIXED default cannot do this job. The clamp's correctness requirement is ``clamp < margin``,
    and the margin is a function of the fence/TTL pair, so any constant is wrong for some legitimate
    pair -- a fixed 5.0 refused this repository's own failover profiles
    (``harness/load/profiles/failover.toml``, fence 4.0 / TTL 6.0, margin 1.2 s) at config load. Deriving it means a tight
    fence/TTL pair gets a proportionally tight clamp rather than a refusal.

    **But the margin is only the UPPER bound, and deriving from it alone is how this went wrong
    once.** The first cut returned ``min(ceiling, 0.5 * margin)`` with no floor, which at those same
    failover profiles is 0.6-0.7 s. That is a per-statement timeout on the lease renew, so it trades
    a config-load refusal for a RUNTIME one: a renew slower than the clamp raises, the fence baseline
    is not advanced, and a merely-slow database self-fences the leader. The floor is the lower bound
    that the margin cannot express.

    **So the result is CHECKED, not correct by construction.** With a floor in it this can exceed a
    small margin -- deliberately, because that pair cannot carry a safe clamp and should be refused
    rather than quietly run at a fencing one. :meth:`ClusterSettings._renew_fits_the_margin` applies
    the same comparison to this value as to an operator's own.

    An EXPLICIT value is never silently clamped to this -- it is checked and refused, because quietly
    overriding an operator's number would make the check unfalsifiable."""
    return max(
        _RENEW_CLAMP_FLOOR_SECONDS,
        min(_RENEW_CLAMP_CEILING_SECONDS, _RENEW_CLAMP_MARGIN_FRACTION * margin_seconds),
    )


#: The largest ``[cluster].acquire_delay_seconds`` the config accepts (BACKLOG #2539). Picked, not
#: derived; ``ClusterSettings._nonneg_acquire_delay`` says why. The stepdown pause also clamps a
#: sibling delay to it (``pipeline.cluster.stepdown_pause_seconds``), because that delay is read
#: back from a ``nodes`` row, which something other than this validator may have written.
MAX_ACQUIRE_DELAY_SECONDS = 3600.0


class ClusterSettings(_Section):
    """``[cluster]`` — active-passive HA coordination (Track B Steps 3-7).

    The multi-node coordination seam (a ``nodes`` table + per-node heartbeat + leader election) without
    changing single-node behavior: with ``enabled = false`` (the default) the engine uses the no-op
    :class:`~messagefoundry.pipeline.cluster.NullCoordinator` and runs byte-identically to before.
    With ``enabled = true`` on a shared server-DB store, the active-passive HA feature set is COMPLETE:
    leader election (Step 4 — exactly one node drains the graph; a standby takes over on failover),
    leader-gated poll-source intake (Step 4b), cross-node reference + config-reload + transform-state
    convergence (Steps 6/6b), and the read-only observability API (Step 7 — ``/cluster/status`` +
    ``/cluster/nodes``). Exactly one node runs the leader-only WRITE work (retention's shared-store
    phases, the lease-reclaim sweep) and re-reads each reference source while followers read-through the shared
    snapshot; an operator config reload propagates cluster-wide via a version token; and operators can
    see membership + leadership over the API. Operators must keep node clocks synced (NTP — the
    failover-recovery leases are wall-clock), run identical config dirs on every node, and apply config
    changes via a coordinated (not rolling) restart — see ``docs/CLUSTERING.md``. Leadership itself is a
    **self-fencing lease** (Workstream A2): the leader renews a ``leader_lease`` row every
    ``heartbeat_seconds`` to ``DB_now + leader_lease_ttl_seconds``, a standby acquires only once that
    lease has expired, and a leader that cannot renew within ``leader_fence_timeout_seconds`` self-fences
    before the lease can expire (the split-brain guard). The cross-section validator below requires
    ``[store].backend`` in ``{postgres, sqlserver}`` and ``[store].pool_size >= 2`` when this is enabled
    (a clustered node drives concurrent background work against the pool)."""

    enabled: bool = False
    # Override the auto-generated node id (host:pid:hex). Pin it for a stable identity across restarts
    # or in tests; left unset, the factory reuses the store's lease owner-id so node-id == owner-id.
    node_id: str | None = None
    # How often a node refreshes its `last_seen` heartbeat. The same cadence drives leadership-lease
    # renewal (Track B Step 4 / Workstream A2) — no separate leader-check knob. Must be > 0.
    heartbeat_seconds: float = 10.0
    # A node is considered dead when its last_seen is older than this. Consulted by DbCoordinator's
    # cluster_members() (Step 7) as the freshness filter for the /cluster/nodes observability endpoint —
    # it discards a crashed ex-leader's stale is_leader flag and bounds the failover window in which a
    # just-beaten node still counts toward the derived leader. It is NOT what transfers leadership: the
    # self-fencing leadership lease is (a standby acquires only once the lease has expired). Must be > 0.
    node_timeout_seconds: float = 30.0
    # How often the LEADER runs the lease-reclaim sweep (reclaim_expired_leases) that recovers crashed
    # nodes' in-flight rows (Track B Step 4). Only the current leader acts; followers no-op. Must be > 0.
    reclaim_interval_seconds: float = 30.0
    # The leadership LEASE TTL (Workstream A2 active-passive self-fencing). The current leader renews the
    # lease every heartbeat_seconds, extending its expiry to DB_now + this; a standby may acquire leadership
    # ONLY once the lease has expired, so it always waits out the full TTL. Measured on the DB's own clock
    # (clock_timestamp()), so inter-node clock skew is irrelevant to leadership correctness. Must be > 0.
    leader_lease_ttl_seconds: float = 30.0
    # The SELF-FENCE timeout: a leader that has not renewed its lease within this many seconds (its own
    # monotonic clock, with NO DB I/O so a hung/partitioned DB can't block it) stops reporting itself
    # leader. MUST be < leader_lease_ttl_seconds so it does so BEFORE the lease can expire and a standby
    # acquire. MUST be > heartbeat_seconds so a single missed renew doesn't fence. _fence_ordering below
    # enforces exactly that ordering — and ONLY the ordering.
    #
    # What the ordering does NOT establish, for anyone sizing these down from the defaults: detection
    # lands up to one fence tick late, so the usable margin is (ttl - fence - fence_tick) and NOT
    # (ttl - fence). _renew_fits_the_margin below checks that remainder against the renew clamp. The
    # renew round trip is no longer a term in it — ADR 0157 Inc 0 stamps the fence baseline BEFORE the
    # renew is issued, so the baseline is never later than the DB clock's own lease stamp — and the
    # prose that used to subtract it here was left over from the pre-Inc-0 ordering. Fencing still does
    # not stop the graph: it flips a boolean, and the listeners and in-flight sends wind down on the
    # DEMOTE teardown budget (ADR 0157 Inc 4/5), which is derived from that same remainder. The shipped
    # 10/20/30 leave real slack; tightened values consume it silently.
    leader_fence_timeout_seconds: float = 20.0
    # ADR 0157 Inc 0 — the CLAMP on the leadership-lease acquire/renew round trip. Before this the renew
    # inherited `[store].command_timeout` (30 s), which EQUALS the stock lease TTL, so a self-fenced node
    # could keep a renew in flight long enough to extend its own lease well past the moment it stopped
    # calling itself leader. That is a liveness cost, not a split-brain one (the fence baseline is
    # stamped before the renew is issued, so the detection margin holds either way) — a standby cannot
    # take over until the lease it just re-extended expires again.
    #
    # SCOPE, stated because a control that claims more than it covers is worse than none: on POSTGRES
    # it bounds every maintenance-loop statement with its borrow (BACKLOG #2523); on SQL SERVER the
    # heartbeat, the claim/renew, the config-version refresh and a stepdown's release (BACKLOG #5064),
    # and the paused tick's owner read at the smaller of this and half its own budget, at least,
    # each borrow and statement separately except the claim's, which share it from 2 s up, as
    # SqlServerStore._fetchone_clamped describes, and a value under 1 s is refused there
    # (ServiceSettings._sqlserver_renew_bounds).
    #
    # UNSET (the default) means DERIVED from the detection margin, not a fixed number: half the margin,
    # capped at 5.0 s and floored at 1.0 s. The floor is a LIVENESS bound the margin cannot express --
    # this value is the renew's per-statement timeout, so a clamp below a realistic latency for one
    # small UPDATE self-fences a leader whose DB was merely slow. A fixed default cannot be right
    # either. The clamp's correctness requirement is
    # `clamp < (ttl - fence - fence_tick)`, which is a function of the fence/TTL pair, so a constant is
    # wrong for some legitimate pair -- a fixed 5.0 refused this repository's own failover profiles
    # (fence 4.0 / ttl 6.0, margin 1.2 s) at config load. Deriving it gives a tight pair a
    # proportionally tight clamp instead of a refusal. It is still not safe by construction: the 1.0 s
    # floor can exceed half a small margin, or the margin itself, so the derived value is checked like
    # an explicit one; and on SQL Server the renew's COMMIT is outside the clamp, and under a 2 s
    # clamp so is its statement's last second (the comment on _RENEW_CLAMP_MARGIN_FRACTION says
    # why). At the shipped 10/20/30 the margin is 9.0 s and this resolves to 4.5.
    #
    # Set it EXPLICITLY and it is checked, not clamped: a value that does not fit the margin is
    # REFUSED at config load (_renew_fits_the_margin below). Silently shrinking an operator's number to
    # fit would make the check unfalsifiable -- it would accept everything. Must be > 0.
    lease_renew_timeout_seconds: float | None = None
    # True when _renew_fits_the_margin filled lease_renew_timeout_seconds in. On SQL Server it
    # decides whether ServiceSettings._sqlserver_renew_bounds may step the clamp down rather than
    # refuse it, and lets that refusal and the start-up warning name the fence/TTL pair rather than
    # a value the operator never set. A private attribute because the validator's own assignment
    # adds the field to model_fields_set.
    _renew_clamp_derived: bool = PrivateAttr(default=False)
    # Leader-PREFERENCE handicap (ADR 0096). Seconds this node waits — MEASURED AGAINST THE LEASE-EXPIRY
    # TIME on the DB clock — before it may claim an EXPIRED leadership lease. 0.0 (default) = no handicap
    # (byte-identical to before this knob existed). A preferred site keeps its nodes at 0.0 and a warm
    # remote-DR node at a positive value, so on a ROUTINE leadership transition (leader restart / patch /
    # DB blip) the preferred node — which may claim the instant the lease expires — wins the take-over race
    # and the DR node only becomes leader if no preferred node claims within the delay. It NEVER delays a
    # RENEWAL by the current leader (only the take-over-of-expired path) and only ever makes a node WAIT
    # LONGER than the un-handicapped expiry, so it can never open a two-leader window (the split-brain
    # guarantee is preserved). It governs take-over of an EXPIRED lease (the routine-transition path); the
    # very first election on an empty lease table is a plain race — use ``promotable`` / operator ordering
    # to control cold bring-up. Must be between 0 and 3600 (BACKLOG #2539).
    acquire_delay_seconds: float = 0.0
    # NON-PROMOTABLE standby flag (ADR 0096). True (default) = a normal HA node. False = this node may
    # NEVER become leader: it never inserts a fresh lease, never takes over an expired one, and does not
    # renew, so it can neither acquire nor retain leadership — a node that somehow already holds the lease
    # steps down cleanly on its next maintenance tick (the fence watchdog is the backstop). Use it for a
    # warm DR-site engine that must stay passive/read-only until an operator promotes it out-of-band. At
    # least ONE promotable node MUST exist in the cluster, or no node ever acquires the lease and the graph
    # never drains — an all-non-promotable cluster is a misconfiguration (documented, not guarded here).
    promotable: bool = True
    # Engine-managed virtual IP (ADR 0056): the [cluster.vip] sub-table. Off by default, and a no-op
    # while off. See ClusterVipSettings.
    vip: ClusterVipSettings = Field(default_factory=ClusterVipSettings)

    @field_validator(
        "heartbeat_seconds",
        "node_timeout_seconds",
        "reclaim_interval_seconds",
        "leader_lease_ttl_seconds",
        "leader_fence_timeout_seconds",
    )
    @classmethod
    def _positive(cls, value: float) -> float:
        # BACKLOG #5771: written so NaN fails too, since every comparison with NaN is False, and an
        # infinite or NaN lease, timeout or interval would break renewal, membership or reclaim.
        if not 0 < value < float("inf"):
            raise ValueError("must be a finite number > 0")
        return value

    @field_validator("lease_renew_timeout_seconds")
    @classmethod
    def _positive_renew_clamp(cls, value: float | None) -> float | None:
        # Split out of _positive above because None is this field's "derive it" sentinel, and the
        # shared validator would compare None to 0. There is deliberately no "0 disables" escape
        # hatch: an unbounded renew is the defect the knob removes.
        if value is not None and not 0 < value < float("inf"):
            raise ValueError(
                "must be a finite number > 0 (leave it unset to derive it from the detection margin)"
            )
        return value

    @field_validator("acquire_delay_seconds")
    @classmethod
    def _nonneg_acquire_delay(cls, value: float) -> float:
        # 0.0 (the default) = no handicap; a negative delay would let a node claim BEFORE the lease
        # expires (a two-leader window), so it is rejected at config load.
        #
        # BACKLOG #2539: bounded above too. A planned stepdown pauses the drained node for the
        # longest promotable sibling's delay, so a typo of a few extra digits on any one sibling
        # left that node unable to reclaim for hours, and an infinite or NaN delay could never be
        # met at all. 3600 s is picked, not derived: the docs only ever describe delays of seconds
        # to minutes, and an hour leaves ample room above that.
        if not 0 <= value <= MAX_ACQUIRE_DELAY_SECONDS:
            raise ValueError(
                "acquire_delay_seconds must be between 0 and "
                f"{MAX_ACQUIRE_DELAY_SECONDS:g} (0 disables the leader-preference handicap)"
            )
        return value

    @model_validator(mode="after")
    def _timeout_exceeds_heartbeat(self) -> ClusterSettings:
        """A node must beat at least once within its dead-timeout, or Step-4 election would mark a
        live node dead between beats. node_timeout_seconds is reserved for that election, but lock the
        invariant in now so a misconfiguration is caught at config load, not at election bring-up."""
        if self.node_timeout_seconds <= self.heartbeat_seconds:
            raise ValueError(
                "node_timeout_seconds must be > heartbeat_seconds "
                f"(got node_timeout_seconds={self.node_timeout_seconds}, "
                f"heartbeat_seconds={self.heartbeat_seconds}) — a node must beat at least once before "
                "it is considered dead"
            )
        return self

    @model_validator(mode="after")
    def _fence_ordering(self) -> ClusterSettings:
        """The split-brain guard's timing invariant (Workstream A2): heartbeat < fence < lease TTL. The
        leader must renew faster than it fences (so one missed beat doesn't demote it) and must fence
        before the lease can expire (so a partitioned old leader stops before a standby acquires).
        Caught at config load, not at failover."""
        if not (
            self.heartbeat_seconds
            < self.leader_fence_timeout_seconds
            < self.leader_lease_ttl_seconds
        ):
            raise ValueError(
                "cluster lease timing must satisfy heartbeat_seconds < leader_fence_timeout_seconds "
                "< leader_lease_ttl_seconds "
                f"(got heartbeat_seconds={self.heartbeat_seconds}, "
                f"leader_fence_timeout_seconds={self.leader_fence_timeout_seconds}, "
                f"leader_lease_ttl_seconds={self.leader_lease_ttl_seconds}) — the leader must renew "
                "faster than it fences, and fence before the lease can expire and a standby acquire it"
            )
        return self

    @model_validator(mode="after")
    def _renew_fits_the_margin(self) -> ClusterSettings:
        """Resolve the renew clamp against the detection margin, and refuse a pair that has none.

        The MARGIN check ``_fence_ordering`` does not make (ADR 0157 Inc 0). ``_fence_ordering``
        establishes ``fence < ttl`` and stops there, so it accepts a pair whose remaining margin --
        ``ttl - fence - fence_tick``, see :func:`_detection_margin_seconds` -- is a fraction of a
        second, or negative.

        Three outcomes, in order:

        1. **No margin at all** (``<= 0``, or NaN): refused, naming the fence/TTL pair. ``_fence_ordering``
           accepts such a pair -- fence 4.0 / TTL 4.5 orders fine and leaves -0.3 s. **This branch changes
           the MESSAGE, not the verdict:** step 3 refuses the same pair anyway, because a derived clamp
           off a negative margin is itself negative and fails the comparison. It is here so the operator
           is told their fence/TTL pair has no margin, instead of being told to lower a clamp they never
           set; do not describe it as catching something step 3 misses.
        2. **Clamp unset**: DERIVED (:func:`_derived_renew_timeout_seconds`) and filled in here, so every
           consumer downstream reads a concrete float. The derivation carries a FLOOR, so it is **not**
           correct by construction and is not trusted -- it falls through to step 3 like any other value.
           A margin too small to fit the floor is a pair that cannot carry a safe clamp, and is refused
           rather than run at one that would self-fence a merely-slow leader.
        3. **The comparison, applied to whichever value step 2 left**: it must be strictly below the
           margin, or refused. An explicit value is never silently clamped to fit: a check that rewrites
           its subject to pass accepts everything, which is the same as not checking. An operator who
           tightens the fence/TTL pair under a pinned clamp gets told.

        **It is not a proof that the teardown fits** -- the DEMOTE budget (ADR 0157 Inc 4/5) is derived
        from the same margin and bounds the source phase only.

        **Backend scope.** The comparison is with the clamp alone, which is the renew's whole bound
        on Postgres only, where its borrow and statement share one deadline. **On SQL Server a green
        load does not prove the renew lands inside the margin:** there the borrow and the statement
        share the clamp's deadline only from a 2 s clamp up, and a COMMIT the clamp does not bound
        follows the statement (``SqlServerStore._fetchone_clamped``).
        :meth:`ServiceSettings._sqlserver_renew_bounds` refuses a config whose borrow and
        statement windows together reach this margin (BACKLOG #5979), and
        :meth:`ServiceSettings.sqlserver_renew_bound_warning` is the start-up warning, not a refusal,
        when twice the clamp reaches it. The SQL Server rounding, and its refusal of a sub-second clamp, are
        :meth:`ServiceSettings._sqlserver_renew_bounds`'s too. Both live there because
        this section cannot see ``[store]``."""
        tick = _fence_tick_seconds(self.leader_fence_timeout_seconds)
        margin = _detection_margin_seconds(
            self.leader_fence_timeout_seconds, self.leader_lease_ttl_seconds
        )
        # Written as positive tests so a NaN fails them too, as _vip_fits_the_cluster is.
        if not margin > 0:
            raise ValueError(
                "cluster lease timing leaves NO demotion detection margin: "
                "(leader_lease_ttl_seconds - leader_fence_timeout_seconds - the fence tick) must "
                "be > 0 "
                f"(got leader_lease_ttl_seconds={self.leader_lease_ttl_seconds}, "
                f"leader_fence_timeout_seconds={self.leader_fence_timeout_seconds}, "
                f"fence tick={tick}, so the margin is {margin}) -- the self-fence watchdog polls once "
                "per tick, so detection can land at or after the moment the lease expires and a "
                "standby acquires it. Widen the gap between leader_fence_timeout_seconds and "
                "leader_lease_ttl_seconds; no lease_renew_timeout_seconds fits this pair"
            )
        if self.lease_renew_timeout_seconds is None:
            self.lease_renew_timeout_seconds = _derived_renew_timeout_seconds(margin)
            self._renew_clamp_derived = True
        # The derived value FALLS THROUGH the same check rather than returning early, and since the
        # derivation gained a floor it can genuinely fail here: any margin at or below the floor. That
        # is the intended refusal -- such a pair cannot carry a clamp that is both inside the margin
        # and long enough for one small UPDATE, so running it would self-fence a merely-slow leader.
        # Checked beats asserted in any case: mutating the derivation back to a fixed 5.0 makes this
        # refuse the repository's own failover profiles instead of silently handing them an oversized
        # clamp.
        if not self.lease_renew_timeout_seconds < margin:
            raise ValueError(
                "cluster lease timing leaves no room for the renew clamp: "
                "lease_renew_timeout_seconds must be < (leader_lease_ttl_seconds - "
                "leader_fence_timeout_seconds - the fence tick) "
                f"(got lease_renew_timeout_seconds={self.lease_renew_timeout_seconds}, "
                f"leader_lease_ttl_seconds={self.leader_lease_ttl_seconds}, "
                f"leader_fence_timeout_seconds={self.leader_fence_timeout_seconds}, "
                f"fence tick={tick}, so the margin is {margin}) -- a renew still in flight when this "
                "node self-fences can re-extend the lease it is standing down from, and a standby "
                "cannot take over until that extension expires. Lower lease_renew_timeout_seconds, "
                "unset it to derive it from the margin, or widen the gap between the fence timeout "
                "and the TTL"
            )
        return self

    @model_validator(mode="after")
    def _vip_fits_the_cluster(self) -> ClusterSettings:
        """``[cluster.vip]`` needs clustering on, and its grace must end inside the leadership term that
        started it, the rule :meth:`ServiceSettings._warm_pool_timeout_under_fence` applies to a pool
        warm-up. Unlike that rule this one binds the default too; ADR 0056 D2 says why. The server-DB
        half of AC-8 needs no check here: :meth:`ServiceSettings._cluster_requires_server_db` already
        refuses any clustered node without one."""
        if not self.vip.enabled:
            return self
        if not self.enabled:
            raise ValueError(
                "[cluster.vip].enabled requires [cluster].enabled = true: the address follows the "
                "leadership lease, and only a clustered node holds one"
            )
        grace = self.vip.release_grace_seconds
        # Written as a positive test so a NaN fails it too.
        if not grace < self.leader_fence_timeout_seconds:
            raise ValueError(
                "[cluster.vip].release_grace_seconds must be < [cluster].leader_fence_timeout_seconds "
                f"(got release_grace_seconds={grace}, "
                f"leader_fence_timeout_seconds={self.leader_fence_timeout_seconds}); a newly promoted "
                "leader's bind must come due before its own fence could fire. Set a smaller "
                "release_grace_seconds explicitly when you shorten the fence timeout."
            )
        return self


class CertMonitorSettings(_Section):
    """Periodic TLS-certificate expiry monitor (``[cert_monitor]``). The engine scans the certificate
    PEM files it actually serves with — the ``[api]`` TLS cert and every connection's ``tls_cert_file``
    (MLLP server/client identity) — and raises a ``cert_expiry`` alert when one is expired or within
    ``warn_days`` of expiry. Now that native off-loopback TLS is the supported posture, this catches a
    silently expiring cert (a hard PHI-feed outage at renewal time) ahead of time. Only the public
    certificate is read, never any private key. Set ``warn_days`` to 0 to disable the monitor."""

    warn_days: int = 30  # alert this many days before expiry (0 = monitor off)
    check_interval_seconds: float = 43_200.0  # rescan cadence (default 12h)
    #: BACKLOG #299: how many replaced copies of one CRL file a running hop's TLS context takes
    #: before the reload refuses the next and asks for a restart. A context can only add CRLs, so
    #: each reload stays in it. 10,000 outlasts a year of hourly CRLs (8,760). What each held copy
    #: costs, measured, is in docs/CONFIGURATION.md under this key. Read by the reload, which runs
    #: whatever ``warn_days`` is.
    crl_max_reloads: int = 10_000

    @field_validator("warn_days")
    @classmethod
    def _check_warn_days(cls, v: int) -> int:
        if v < 0:
            raise ValueError("cert_monitor.warn_days must be >= 0 (0 disables the monitor)")
        return v

    @field_validator("check_interval_seconds")
    @classmethod
    def _check_interval(cls, v: float) -> float:
        # Finite as well as positive (BACKLOG #2008): NaN passed ``v <= 0``. A NaN timer breaks
        # asyncio's timer-heap order, delaying the monitor and unrelated timers, and can raise
        # ValueError from the event loop whether or not other timers are pending;
        # ``now - last < NaN`` is never true, so the handshake re-alert throttle would never hold.
        if not (v > 0 and math.isfinite(v)):
            raise ValueError("cert_monitor.check_interval_seconds must be a finite number > 0")
        return v

    @field_validator("crl_max_reloads")
    @classmethod
    def _check_crl_max_reloads(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("cert_monitor.crl_max_reloads must be > 0")
        return v


#: The store DEK's secret-class id. It is NOT a valid ``enforce_secret_expiry_classes`` entry: the DEK
#: has its own refusal, ``enforce_store_key_expiry``, which defaults ON.
STORE_DEK_SECRET_CLASS = "MEFOR_STORE_ENCRYPTION_KEY"  # nosec B105 - an env-var NAME, not a value

#: The ``enforce_secret_expiry_classes`` token for every per-Connection ``env()`` connector credential.
#: Those are keyed by operator-chosen env names that are unknown at settings load, so they opt in as
#: one class rather than by name.
CONNECTOR_SECRET_EXPIRY_CLASS = "connector"  # nosec B105 - a class TOKEN, not a secret value

#: Every name ``[secret_rotation].enforce_secret_expiry_classes`` accepts (ASVS 13.3.4, BACKLOG #1932):
#: the fixed ``MEFOR_*`` classes the rotation watcher fingerprints, plus the connector token. Kept equal
#: to ``pipeline.secret_rotation._ENV_SECRET_CLASSES`` by ``tests/test_secret_expiry_opt_in.py``; it
#: lives here because config must not import the pipeline.
ENFORCEABLE_SECRET_EXPIRY_CLASSES: frozenset[str] = frozenset(
    {
        "MEFOR_STORE_PASSWORD",
        "MEFOR_AUTH_AD_BIND_PASSWORD",
        "MEFOR_ALERTS_EMAIL_PASSWORD",
        "MEFOR_AUTH_OIDC_CLIENT_SECRET",
        "MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY",
        "MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY_PASSWORD",
        "MEFOR_API_TLS_KEY_PASSWORD",
        "MEFOR_STORE_VAULT_TOKEN",
        "MEFOR_SECRETS_VAULT_TOKEN",
        "MEFOR_AI_API_KEY",
        CONNECTOR_SECRET_EXPIRY_CLASS,
    }
)


class SecretRotationSettings(_Section):
    """Periodic **secret-rotation reminder** (``[secret_rotation]``, ADR 0019 §5, BACKLOG #195b). Long-
    lived secrets (the store data-encryption key today; connector credentials in a future
    ``SecretProvider`` follow-on) have no natural expiry the way a TLS cert does, so nothing tells an
    operator when one is overdue for rotation. This is the secret-side twin of ``[cert_monitor]``: the
    engine periodically compares each tracked secret's **operator-configured last-rotated date** against
    its **max age** and raises a ``secret_rotation_due`` alert when it is overdue or within ``warn_days``
    of due. It reads **only** the rotation *dates* an operator supplied here — never any secret value
    (PHI-free). Set ``warn_days`` to 0 to disable the reminder.

    **The store DEK's calendar expiry is ENFORCED, not merely announced** (ASVS 13.3.4, BACKLOG #1004).
    Under ``[security].enforcement=ENFORCE`` with a keyed store, a DEK past ``store_key_max_age_days +
    enforce_grace_days`` — or one whose age cannot be determined at all — **aborts engine start**
    (``StoreKeyRotationOverdueError``), alongside the escalated alert rather than instead of it. That
    matches the same key's **usage** axis, which has always refused unconditionally at ``2**32``
    encrypts. ``enforce_store_key_expiry = false`` keeps the alert and drops the refusal; it is a
    reported security loosening, not a quiet switch.

    **The other classes refuse only when the operator opts them in** (BACKLOG #1932).
    ``enforce_secret_expiry_classes`` names the non-DEK classes whose calendar expiry refuses the same
    way, on ``secret_max_age_days + enforce_grace_days``. It ships empty, so a class not named there
    keeps its alert-only behaviour. Opting in tightens the posture; leaving it empty is not reported
    as a loosening.

    The store DEK is tracked **live-by-default** (ASVS 13.3.4, BACKLOG #282): a keyed start persists a
    non-secret tracked-since stamp (the DEK key-id + first-seen date) in store meta and watches the DEK
    off it, except for a key the rotation record holds, which ``reconcile_rotation_meta`` states
    (BACKLOG #3737, #4942), so setting ``store_key_last_rotated`` (an ISO ``YYYY-MM-DD`` date) is an
    **override**, not a prerequisite. The connector/AD/SMTP/Vault/OIDC credentials the engine holds are
    tracked too — each is fingerprinted with a keyed MAC sealed as a store-cipher cell (BACKLOG #3472)
    and its clock reset when the secret no longer matches it (rotation auto-detected). The broader
    ``SecretProvider`` generalization (a pluggable secret backend) remains a design-only follow-on
    (ADR 0019 §5)."""

    warn_days: int = (
        14  # alert this many days before a secret is due for rotation (0 = reminder off)
    )
    check_interval_seconds: float = (
        86_400.0  # rescan cadence (rotation is a slow signal; daily is ample)
    )
    # Store DEK tracking: the operator MAY record when the store encryption key was last rotated (ISO
    # YYYY-MM-DD) + how long it may live. When unset, the DEK is tracked LIVE-BY-DEFAULT off a persisted
    # tracked-since stamp (ASVS 13.3.4, BACKLOG #282): a keyed start records the DEK key-id + first-seen
    # date in store meta, unless the rotation record holds that key (BACKLOG #3737, #4942), so the
    # operator date is an OVERRIDE, not a prerequisite. These
    # are DATES, not the key — never a secret value.
    store_key_last_rotated: str | None = None
    store_key_max_age_days: int = 365  # rotate the store DEK within this many days of last_rotated
    # Cadence for the NON-DEK tracked secret classes (ASVS 13.3.4): connector/AD/SMTP/Vault/OIDC secrets
    # the engine holds are fingerprinted (keyed MAC) into store meta, their clock reset when the
    # fingerprint changes (rotation auto-detected), and alerted this many days after last-observed change.
    secret_max_age_days: int = 365
    # ENFORCE escalation grace (ASVS 13.3.4): under [security].enforcement=ENFORCE, a DEK older than
    # store_key_max_age_days + this grace escalates its rotation alert (higher severity) at restart.
    # The opt-in non-DEK refusal (enforce_secret_expiry_classes) uses the same grace.
    enforce_grace_days: int = 30
    # ASVS 13.3.4 / BACKLOG #1004 — the calendar axis REFUSES, not just alerts. Under
    # [security].enforcement=ENFORCE with a keyed store, a DEK past store_key_max_age_days +
    # enforce_grace_days (or one whose age cannot be determined) aborts engine start. Default TRUE:
    # the DEK's USAGE axis already refuses unconditionally at 2**32 encrypts, so a calendar axis
    # shipping OFF would be strictly weaker than its own sibling on the same key, and a default-off
    # build would buy the setting without the posture. Setting it false is a LOOSENING and
    # security_loosenings() names it, so the opt-out is never silent.
    enforce_store_key_expiry: bool = True
    # ASVS 13.3.4 / BACKLOG #1932 — the calendar refusal for the NON-DEK classes, OPT-IN per class.
    # Each entry names one class from ENFORCEABLE_SECRET_EXPIRY_CLASSES. Under
    # [security].enforcement=ENFORCE, a named class the engine holds that is past
    # secret_max_age_days + enforce_grace_days (or whose age cannot be determined) aborts engine start,
    # alongside an enforced alert. Default EMPTY, so every class not named here keeps the alert-only
    # behaviour it has always had; an unknown name is refused at load rather than silently ignored.
    enforce_secret_expiry_classes: list[str] = []

    @field_validator("enforce_secret_expiry_classes", mode="before")
    @classmethod
    def _split_expiry_classes(cls, v: object) -> object:
        # Accept one comma-separated string as well as a TOML array. There is no MEFOR_* env route to
        # this field: _env_overrides splits the section name at the first '_', so "secret_rotation"
        # is never reached from the environment.
        if isinstance(v, str):
            return [item.strip() for item in v.split(",") if item.strip()]
        return v

    @field_validator("enforce_secret_expiry_classes", mode="after")
    @classmethod
    def _check_expiry_classes(cls, v: list[str]) -> list[str]:
        # Refuse an unknown name at LOAD. A typo that was silently ignored would leave the operator
        # believing a class refuses when it only alerts, which is the exact gap this setting closes.
        out: list[str] = []
        for entry in v:
            if entry == STORE_DEK_SECRET_CLASS:
                raise ValueError(
                    f"[secret_rotation].enforce_secret_expiry_classes entry {entry!r} is the store "
                    "data-encryption key, which has its own refusal: use "
                    "[secret_rotation].enforce_store_key_expiry"
                )
            if entry not in ENFORCEABLE_SECRET_EXPIRY_CLASSES:
                raise ValueError(
                    f"[secret_rotation].enforce_secret_expiry_classes entry {entry!r} is not a "
                    "tracked secret class; valid entries: "
                    + ", ".join(sorted(ENFORCEABLE_SECRET_EXPIRY_CLASSES))
                )
            if entry not in out:
                out.append(entry)
        return out

    @field_validator("warn_days")
    @classmethod
    def _check_warn_days(cls, v: int) -> int:
        if v < 0:
            raise ValueError("secret_rotation.warn_days must be >= 0 (0 disables the reminder)")
        return v

    @field_validator("check_interval_seconds")
    @classmethod
    def _check_interval(cls, v: float) -> float:
        # Finite as well as positive, for the reason [cert_monitor]'s validator gives.
        if not (v > 0 and math.isfinite(v)):
            raise ValueError("secret_rotation.check_interval_seconds must be a finite number > 0")
        return v

    @field_validator("store_key_max_age_days", "secret_max_age_days")
    @classmethod
    def _check_max_age(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("secret_rotation max-age days must be > 0")
        return v

    @field_validator("enforce_grace_days")
    @classmethod
    def _check_grace(cls, v: int) -> int:
        if v < 0:
            raise ValueError("secret_rotation.enforce_grace_days must be >= 0")
        return v

    @field_validator("store_key_last_rotated")
    @classmethod
    def _check_last_rotated(cls, v: str | None) -> str | None:
        if v is None:
            return None
        try:
            date.fromisoformat(v)
        except ValueError as exc:
            raise ValueError(
                "secret_rotation.store_key_last_rotated must be an ISO date (YYYY-MM-DD); "
                f"got {v!r}"
            ) from exc
        return v


class UpdateCheckSettings(_Section):
    """Engine-side version-update check (``[update_check]``, ADR 0026 §3). The MVP is a **no-network**
    "pinned-vs-current" diff: it compares the running :data:`messagefoundry.__version__` against the
    version recorded in the installed distribution metadata (``importlib.metadata``) / the bundled
    ``requirements.lock`` — **zero outbound traffic**. The result is surfaced as one additive
    ``/status`` field and (optionally) one ``update_available`` AlertSink event.

    The no-network local diff is cheap and PHI-safe, so it is **on by default**; set ``enabled=false``
    to suppress the ``/status`` field + the alert entirely. ``mode`` is clamped to ``"local"`` — the
    ``"live"`` egress path (ADR 0026 §2) is **defined but rejected at load** so a config can never
    silently turn the check into a phone-home. ``index_*`` are forward-compat, accepted-but-unused."""

    enabled: bool = True
    check_interval_seconds: float = 86_400.0  # diff cadence (the diff is trivial; daily is ample)
    mode: str = "local"  # "local" (no-network diff, the only MVP value); "live" rejected at load
    # Forward-compat (§2 live mode only); accepted-but-unused in the MVP — like AiSettings' broker keys.
    index_url: str | None = None
    index_allowed_hosts: list[str] = Field(default_factory=list)

    @field_validator("check_interval_seconds")
    @classmethod
    def _check_interval(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("update_check.check_interval_seconds must be > 0")
        return v

    @field_validator("mode")
    @classmethod
    def _check_mode(cls, v: str) -> str:
        # ADR 0026 §3: "live" is DEFINED but rejected-at-load until the §2 constrained-egress envelope is
        # built, so the value can never silently become a phone-home out of a PHI system.
        if v == "live":
            raise ValueError(
                "update_check.mode='live' is not implemented — the live egress update-check (ADR 0026 "
                "§2) is deferred; use mode='local' (the no-network pinned-vs-current diff)"
            )
        if v != "local":
            raise ValueError(f"update_check.mode must be 'local'; got {v!r}")
        return v


#: The high-value operations dual-control can gate (registry keys). Confining ``[approvals].operations``
#: to this set catches a typo'd op name at startup rather than silently never gating it.
#: ``config_reload`` (ADR 0041 D2) is the broadest-blast-radius runtime action — one re-authenticated
#: person reloads the entire live graph (the loader EXECUTES config Python) — so it is gateable; it is
#: NOT in the default ``operations`` set below, so single-operator deployments stay byte-unchanged until
#: an operator opts it in (deny-by-default, pairs with the ADR 0041 D1 reload fingerprint).
APPROVABLE_OPERATIONS: frozenset[str] = frozenset(
    {"dead_letter_replay", "connection_purge", "config_reload"}
)

#: The subset enabled by DEFAULT when ``[approvals].enabled`` is true. ``config_reload`` is deliberately
#: excluded (opt-in) so turning dual-control on for replay/purge does not also start holding every
#: reload — an operator must add ``config_reload`` to ``[approvals].operations`` explicitly.
_DEFAULT_APPROVABLE_OPERATIONS: frozenset[str] = frozenset(
    {"dead_letter_replay", "connection_purge"}
)


class IntegritySettings(_Section):
    """``[integrity]`` — startup self-attestation of the installed engine wheel (ADR 0041 D3).

    At startup (and on demand) the engine hashes its loaded ``messagefoundry`` module files against the
    installed wheel's ``*.dist-info/RECORD`` baseline; on drift it writes a hash-chained
    ``startup_integrity`` audit row + fires the AlertSink. Both keys default safe: attestation is **on**
    but **alert-only** (it never blocks startup). An install that **declares** itself editable
    (``pip install -e .``) is a NO-OP regardless, so dev is never bricked. An install that merely *has no
    usable baseline* is not that no-op (BACKLOG #1679): it verified nothing, so it warns, audits and
    alerts, and under ``fail_closed_on_drift`` it refuses to start (see messagefoundry/integrity.py)."""

    # Run startup attestation at all. On by default (alert-only is harmless); a no-op off an editable
    # install. Set false only to suppress the check entirely (e.g. an unusual packaging where RECORD is
    # known-stale) — you then lose the in-place-tamper tripwire.
    enabled: bool = True
    # When true, drift (a loaded engine module not matching its RECORD hash) makes serve REFUSE to start
    # (after recording the audit row + alerting). Default false = alert-only: a legitimate reviewed
    # in-place security hotfix (the documented vendored-parser patch contingency) would itself trip a
    # RECORD mismatch, so fail-closed-by-default would brick a legitimate patch. Opt in for hard
    # enforcement on a locked-down instance.
    # It ALSO refuses when attestation verified NOTHING (BACKLOG #1679); `UnattestedReason` in
    # messagefoundry/integrity.py names the shapes. A pass that verified no
    # file cannot say the bytes are clean, and stripping the baseline is easier for the stated
    # adversary than editing a module. An install that declares itself editable is still exempt.
    fail_closed_on_drift: bool = False
    # When true, the engine re-walks the tamper-evident audit hash-chain once at startup (#190).
    # This is ALERT-ONLY: a broken chain logs a WARNING + fires the AlertSink, where one is
    # configured, but NEVER crashes
    # startup (a refuse-to-start on a tripped tamper alarm would be a self-inflicted DoS). The
    # audit_anchor_file read it arms can fail startup; `Engine._load_audit_anchor` says when.
    # Default false — opt in; on a very large audit_log the full re-walk adds startup latency, so it
    # is not on by default.
    audit_verify_on_start: bool = False
    # Path to a file holding one COUNT:HEAD anchor as printed by `messagefoundry audit-anchor` (BACKLOG
    # #328). Empty (the default) = the startup walk stays the bare walk it is today, byte-identical.
    #
    # WHAT IT BUYS: the walk alone cannot see a TRUNCATED TAIL — deleting the newest rows leaves a prefix
    # that still chains cleanly — so audit_verify_on_start on its own is blind to exactly what an
    # attacker hiding their tracks would do. An anchor is the external witness that catches it.
    #
    # THE ENGINE CONSUMES IT AS A PREFIX, NOT AS THE CLI'S EXACT SEAL, and that difference is why this
    # key can exist at all. `audit-verify --expected-anchor` compares the CURRENT head, so it diverges
    # the moment one more row is appended; a running engine writes audit rows, so a startup check built
    # on the exact seal would alarm on essentially every restart. This feeds `expected_prefix`
    # (`audit_prefix_verdict`) instead, which asks the weaker, survivable question: was the recorded
    # state ever true, and has the chain only GROWN since? It still catches a truncated tail and a
    # mid-chain rewrite. So a stale anchor stays VALID here — it just witnesses less.
    #
    # Alert-only for the faults it catches: a missing or unreadable anchor, or one the parser
    # refuses, logs a WARNING and lets the bare walk run, and never fires the tamper alert — a
    # config fault must not manufacture a tamper alarm, or a real one stops meaning anything. It can
    # still fail startup; `Engine._load_audit_anchor` says when. The parser passes a
    # `vault:v` head through unchecked; `_audit_head_shape` in store/store.py says what that costs.
    # `0:`, the anchor of an empty log, is refused the same way: it can witness nothing, so it is
    # reported rather than compared.
    #
    # It does nothing on its own: without audit_verify_on_start the engine warns at startup that the
    # anchor is never read.
    audit_anchor_file: str = ""


class ApprovalsSettings(_Section):
    """Optional dual-control (maker-checker) approval for high-value actions (``[approvals]``, ASVS
    2.3.5). **Off by default** so a single-operator deployment is never blocked. When ``enabled``, an
    action in ``operations`` is held as a pending request and must be released by a *distinct* second
    user holding ``approvals:approve`` — the requester can never approve their own. A request older than
    ``expiry_hours`` can no longer be approved, and one younger than ``min_dwell_seconds`` cannot be
    approved YET.

    ``min_dwell_seconds`` is the FLOOR beside ``expiry_hours``' CEILING (ASVS 2.4.2, BACKLOG #287). An
    approve that arrives sooner gets a 409 and an ``approval.too_early`` audit row.

    **The default (2.0 s) is PROVISIONAL.** It comes from published human-timing research, not from a
    timed session (owner ruling 2026-09-23). Source: Card, Moran and Newell, "The keystroke-level model
    for user performance time with interactive systems", Communications of the ACM 23(7), 1980,
    pp. 396-410. How the default follows from it, and what the floor does not do, is stated once in
    docs/SECURITY.md under "Dual-control approval for high-value actions". Change the two together."""

    enabled: bool = False
    operations: list[str] = Field(default_factory=lambda: sorted(_DEFAULT_APPROVABLE_OPERATIONS))
    # A pending request expires this many hours after it's made (0 = never). allow_inf_nan=False because
    # a non-finite expiry means something different on each store backend, and none of them is what an
    # operator asked for. `nan > 0` is also False, so a nan expiry would skip the dwell cross-check below.
    expiry_hours: float = Field(default=72.0, allow_inf_nan=False)
    # Seconds a pending request must have existed before it may be approved (0 = no floor), measured
    # from its own ``requested_at``. allow_inf_nan=False matters: nan compares False against everything,
    # so `age < nan` would switch the floor OFF silently.
    min_dwell_seconds: float = Field(default=2.0, ge=0, allow_inf_nan=False)

    @field_validator("operations")
    @classmethod
    def _known_operations(cls, v: list[str]) -> list[str]:
        unknown = sorted(set(v) - APPROVABLE_OPERATIONS)
        if unknown:
            raise ValueError(
                f"[approvals].operations has unknown operation(s) {unknown}; "
                f"valid: {sorted(APPROVABLE_OPERATIONS)}"
            )
        return v

    @field_validator("expiry_hours")
    @classmethod
    def _check_expiry(cls, v: float) -> float:
        if v < 0:
            raise ValueError("approvals.expiry_hours must be >= 0 (0 = never expires)")
        # A huge FINITE value still overflows to inf once guard() turns it into seconds, which is the
        # non-finite expiry allow_inf_nan exists to refuse.
        if v * 3600.0 == float("inf"):
            raise ValueError("approvals.expiry_hours is too large to express in seconds")
        return v

    @model_validator(mode="after")
    def _dwell_inside_expiry(self) -> ApprovalsSettings:
        # A floor at or past the ceiling leaves no moment when a request can be approved: each one is
        # refused as too early and then as expired. Refuse that at startup, not at the first release.
        # Only while dual control is ON: a disabled feature must not refuse startup over its defaults.
        if (
            self.enabled
            and self.expiry_hours > 0
            and self.min_dwell_seconds >= self.expiry_hours * 3600.0
        ):
            raise ValueError(
                "approvals.min_dwell_seconds must be shorter than approvals.expiry_hours, or no "
                "request could ever be approved"
            )
        return self


#: The two snapshot mechanisms for the SQLite store backup (ADR 0049). ``vacuum_into`` (default) writes
#: a fresh, fully-checkpointed, defragmented single-file copy. ``online_backup`` uses SQLite's Online
#: Backup API for a page-for-page copy. Neither holds the store write lock for the copy (BACKLOG #1937);
#: what the copy still costs is stated once, on ``MessageStore.snapshot_to``.
_SNAPSHOT_METHODS = frozenset({"vacuum_into", "online_backup"})

#: ``<scheme>://`` at the start of a value: a URL, which the backup and DR path settings never take
#: (ADR 0049, local/UNC only, no new egress surface). Two characters at least, so a drive letter
#: (``C://backups``) is still a path.
_URL_SCHEME = re.compile(r"[a-z][a-z0-9+.-]+://")


def _looks_like_url(value: str) -> bool:
    """Whether ``value``, stripped and lower-cased, starts with ``<scheme>://``, where the scheme is
    an ASCII letter and then at least one more ASCII letter, digit, ``+``, ``.`` or ``-``. These
    settings take a LOCAL or UNC path. A fixed list of seven cloud schemes let ``sftp://`` or
    ``s3a://`` load as a bogus local path (vault BACKLOG #2600). This detects that one shape only;
    the settings refuse through :func:`_is_local_or_unc_path`, which calls it and also refuses at
    least some URL shapes it misses (BACKLOG #5110). A one-letter scheme (``s://bucket/key``) passes
    both and loads as a path, since it reads as a drive letter.

    It hands back no text, because a refusal quotes no part of the value: see
    :func:`settings_error_detail`."""
    return _URL_SCHEME.match(value.strip().lower()) is not None


#: The Win32 prefixes a local path may carry before its drive letter, extended-length ``\\?\`` and
#: the device namespace ``\\.\``, each compared with its first four characters' slashes made
#: backslashes, so every slash spelling matches.
_WIN32_PATH_PREFIXES = ("\\\\?\\", "\\\\.\\")

#: Characters Win32 refuses in a path: ``< > " | ? *`` and the C0 controls, NUL included. A query
#: (``?sig=``) is the one these settings met; a NUL would load and then fail the runner's mkdir
#: with a ValueError its handler does not catch.
_WIN32_INVALID_PATH_CHARS = frozenset('<>"|?*') | frozenset(map(chr, range(0x20)))

#: A drive letter, two or more slashes, then a segment holding ``@``: a one-letter scheme with
#: userinfo.
_ONE_LETTER_SCHEME_USERINFO = re.compile(r"[a-z]:[\\/]{2,}[^\\/]*@", re.IGNORECASE)

#: The refused shape, as each path refusal states it; one text, so a refusal reads the same
#: whatever the value.
_PATH_SHAPE_RULE = (
    "a ':' only right after a leading drive letter, none of < > \" | ? * or a control character, "
    "and no '@' right after a drive letter's '//'"
)


def _is_local_or_unc_path(value: str) -> bool:
    """Whether ``value``, stripped, has a local or UNC path's shape (vault BACKLOG #5110): not a
    ``<scheme>://`` URL (:func:`_looks_like_url`); a ``:`` only as a drive letter's, right after
    one ASCII letter at the start, after any Win32 prefix in :data:`_WIN32_PATH_PREFIXES`; none of
    :data:`_WIN32_INVALID_PATH_CHARS`; and no ``@`` in the segment after a drive letter's ``//``.
    The scheme test is redundant with the colon rule; it is kept as the detector the docs name.

    The positive half catches at least what the scheme test misses: a one-letter scheme with
    userinfo (``x://u:pw@h``, ``x://token@h``), a scheme holding a ``:`` (``KEY:pw://h``), a
    scheme-only value (``s3:bucket?sig=...``), a scheme starting with a digit (``1s://...``) and a
    query after a drive (``C:/x?sig=...``). It also refuses a POSIX path holding a ``:`` or one of
    those characters, which these settings, read on Windows, do not need. An empty value passes;
    whether a blank or padded one is refused is each field's own rule."""
    if _looks_like_url(value):
        return False
    path = value.strip()
    if path[:4].replace("/", "\\") in _WIN32_PATH_PREFIXES:
        path = path[4:]
    if any(char in _WIN32_INVALID_PATH_CHARS for char in path):
        return False
    if _ONE_LETTER_SCHEME_USERINFO.match(path):
        return False
    colon = path.find(":")
    if colon == -1:
        return True
    return colon == 1 and path[0].isascii() and path[0].isalpha() and ":" not in path[2:]


class BackupSettings(_Section):
    """``[backup]`` — engine-managed scheduled + on-demand DR backup of the config bundle + the SQLite
    store, written as one AES-256-GCM ``.mfbak`` archive to a local/UNC destination (ADR 0049, #60).

    **Opt-in:** ``enabled = false`` (the default) is a complete no-op — a deployment with no ``[backup]``
    is unaffected. When enabled the :class:`~messagefoundry.pipeline.dr_backup.BackupRunner` (leader-gated,
    daily-clock like the RetentionRunner) takes a **consistent SQLite snapshot** (read-only against the
    live store — never claims/mutates a staged-queue row), bundles the loaded ``--config`` dir, encrypts
    to ``.mfbak`` under the existing store DEK (ADR 0019 KeyProvider), applies keep-N retention, runs a
    lightweight restore-verify (open + integrity_check + row-count), and records one PHI-free
    ``dr_backup`` audit row. **No cloud target** (local/UNC only — no new egress). For a server-DB store
    (postgres/sqlserver) the store backup is **DBA-delegated** (#52): config-only or skip per
    ``config_only_on_server_db``."""

    # Opt-in master switch; a deployment with no [backup] is unaffected (no-op default).
    enabled: bool = False
    # Operator-set LOCAL or UNC destination path, e.g. "D:/mefor-backups" or r"\\nas\mefor\backups".
    # REQUIRED (non-empty) when enabled. _is_local_or_unc_path decides which values are refused; a
    # one-letter scheme such as s://x passes it and loads as a path.
    destination: str = ""
    # Daily local "HH:MM" at which the scheduled backup runs (reusing the RetentionSettings clock parser).
    # "" = on-demand only (the `messagefoundry backup` CLI), no scheduled pass.
    schedule_at: str = "02:00"
    # keep-N: after a successful, verified new archive, prune the oldest archives beyond the newest N at
    # the destination. 0 = keep all (never prune). A verify-FAILED archive is never counted as a good
    # backup when pruning (so a failing run can't evict the last good one).
    retention_keep: int = 7
    # "vacuum_into" (default; defragmented copy) | "online_backup" (page-for-page copy). Neither holds
    # the store write lock for the copy (BACKLOG #1937). See ADR 0049 §"New store surface".
    snapshot_method: str = "vacuum_into"
    # Bundle the loaded --config dir into the archive, so the cold seed can carry the store + the config
    # that interprets it without assuming the DR box can reach the org git repo (ADR 0048). When it
    # holds every config file is in the include_config row of docs/CONFIGURATION.md (vault #5233).
    include_config: bool = True
    # Run the lightweight restore-verify after every backup (open + integrity_check + row-count). On by
    # default — a backup nobody has opened is a backup that silently doesn't restore.
    verify_after_backup: bool = True
    # The heavier full restore-verify (restore the snapshot to a throwaway temp DB and open it through the
    # real open_store path). On-demand / opt-in extra; off by default (it is not the per-backup default).
    full_restore_verify: bool = False
    # On a server-DB store (postgres/sqlserver) the DB backup is DBA-delegated (#52); back up the config
    # bundle ONLY. False = skip the backup entirely on a server-DB store (no config-only archive either).
    config_only_on_server_db: bool = True
    # Escape: permit a CLEARTEXT archive when no store key is configured (parallel to
    # [store].allow_unencrypted_phi). With no key and this flag off, the BackupRunner's key check
    # REFUSES to write an unencrypted archive (fail-closed). With it on, any keyless instance writes
    # one: the check reads no synthetic or non-PHI condition, and every instance carries patient data
    # since BACKLOG #1279 (ADR 0186), so a cleartext archive can hold PHI. Each backup's `dr_backup`
    # audit row carries `encrypted: false`. Setting it is a LOOSENING: security_loosenings() names it
    # as `backup.allow_unencrypted` (vault BACKLOG #2302), so the serve-time warning,
    # `messagefoundry security show` and GET /security/posture report it. No instance is refused for
    # setting it. docs/SECURITY-LOOSENING.md has the entry.
    allow_unencrypted: bool = False

    @field_validator("schedule_at")
    @classmethod
    def _valid_schedule(cls, value: str) -> str:
        # Reuse the RetentionSettings clock parser so [backup].schedule_at and [retention].vacuum_at
        # accept exactly the same "HH:MM" grammar (empty = on-demand only).
        value = value.strip()
        if value and RetentionSettings._parse_clock(value) is None:
            raise ValueError(setting_must_be("[backup].schedule_at", "empty or 'HH:MM' (24h)"))
        return value

    @field_validator("retention_keep")
    @classmethod
    def _non_negative_keep(cls, value: int) -> int:
        if value < 0:
            raise ValueError("[backup].retention_keep must be >= 0 (0 = keep all)")
        return value

    @field_validator("snapshot_method")
    @classmethod
    def _known_snapshot_method(cls, value: str) -> str:
        if value not in _SNAPSHOT_METHODS:
            raise ValueError(
                setting_must_be("[backup].snapshot_method", f"one of {sorted(_SNAPSHOT_METHODS)}")
            )
        return value

    @field_validator("destination")
    @classmethod
    def _no_cloud_destination(cls, value: str) -> str:
        # No cloud target / no new egress surface (ADR 0049, owner-locked). Reject a URL destination
        # at config load rather than silently treating it as a (bogus) local path at 02:00. The
        # check is positive, so a URL shape the scheme test misses is refused too (BACKLOG #5110).
        if not _is_local_or_unc_path(value):
            raise ValueError(
                "[backup].destination must be a LOCAL or UNC path, not a URL, with "
                f"{_PATH_SHAPE_RULE}; MessageFoundry DR backups have no cloud target (ADR 0049 — "
                "no new egress)"
            )
        return value

    @property
    def destination_for_log(self) -> str:
        """``destination`` as a log line may show it: the path, or a placeholder where it is not a
        local or UNC path, which a load refuses but a model built past validation could hold
        (BACKLOG #5110). A URL there could carry a credential."""
        if _is_local_or_unc_path(self.destination):
            return self.destination
        return "<not shown: not a local or UNC path>"

    @model_validator(mode="after")
    def _require_destination_when_enabled(self) -> BackupSettings:
        # A backup with nowhere to write is a misconfiguration; fail loud at config load, not at 02:00.
        if self.enabled and not self.destination.strip():
            raise ValueError(
                "[backup].enabled=true requires a non-empty [backup].destination (a LOCAL or UNC path)"
            )
        return self

    def schedule_time(self) -> tuple[int, int] | None:
        """The configured daily backup time as ``(hour, minute)`` local, or ``None`` for on-demand only."""
        return RetentionSettings._parse_clock(self.schedule_at) if self.schedule_at else None


class DrActivationMode(str, Enum):  # noqa: UP042
    """How a third-tier DR standby box takes over (ADR 0048, #61). ``MANUAL`` is the **only** mode built
    in this slice — the DR box promotes only on the explicit, RBAC-gated ``POST /dr/activate`` operator
    action; no health-probe ever activates it. ``AUTO`` (the DR box detects HA-pair loss and self-promotes)
    is a **deferred future mode**: it is named so a forward-looking config is explicit, but config load
    **rejects** it with a clear "not yet supported" error until that mode lands — never a silent no-op."""

    MANUAL = "manual"
    AUTO = "auto"


class DrSettings(_Section):
    """``[dr]`` — third-tier disaster-recovery standby (ADR 0048, #61).

    A **right-sized DR box** that activates only when the whole HA pair / site is gone and runs **only
    the high-priority feeds** in a deliberately degraded mode — the inverse of the dropped active-active
    scale-out (this runs *less*, not more). **Opt-in:** ``enabled = false`` (the default) is a complete
    no-op; a deployment with no ``[dr]`` is byte-unchanged.

    The engine owns two halves: the **per-connection priority tier** (``[delivery].priority`` +
    per-connection ``priority=``) and the **selective-startup DR run-profile** here. On activation it
    cold-seeds the store from a #60 ``.mfbak`` backup (fail-closed if the KeyProvider/DEK is unavailable
    at the DR site), starts only connections whose resolved tier rank >= ``priority_threshold`` (the rest
    report ``status:"filtered"``), and is fenced by **acquire-VIP-or-abort** (the passive ADR-0047 LB is
    the fence; ``takeover_hook`` is optional belt-and-braces for non-LB topologies). **Activation is
    MANUAL** (``POST /dr/activate``, gated by the ``dr:operate`` permission); ``auto`` is rejected at load.

    ``enabled`` is read at engine start; a deployment is either a DR box (``enabled = true``) or it
    is not. No setting brings a DR box up under the DR run-profile: ``POST /dr/activate`` is the
    only way, and that route verifies the cold seed, runs the takeover hook if one is set, and writes
    the ``dr.activate`` audit row. The former ``activate`` startup latch skipped all three, so it was
    removed and is refused at load as a removed key (owner ruling 2026-11-25, BACKLOG #5965). So
    under ``serve`` a DR box always starts PASSIVE, and an activated box that restarts comes back
    passive until it is activated again. An engine an embedder builds with no store settings has no
    coordinator, so it does not park its graph at all (``Engine._dr_standby_threshold``).
    """

    # Opt-in master switch: is this deployment a DR standby box at all? false = the engine runs the
    # NORMAL run-profile (every connection starts subject only to ADR 0031), byte-unchanged. true =
    # a provisioned-but-passive box: it binds no priority feed until POST /dr/activate promotes it.
    enabled: bool = False
    activation_mode: DrActivationMode = DrActivationMode.MANUAL
    # The DR run-profile threshold: start ONLY connections whose resolved priority rank >= this tier's
    # rank. CRITICAL (the default, owner-locked) starts only the critical feeds; NORMAL would also start
    # normal-tier feeds. A below-threshold connection reports status:"filtered" (distinct from ADR 0031's
    # "failed"). An unknown value fails config load.
    priority_threshold: Priority = Priority.CRITICAL
    # acquire-VIP-or-abort (ADR 0048): an OPTIONAL operator command run before binding the priority
    # listeners. Exit 0 = "VIP acquired"; anything else ABORTS activation. What the abort row says
    # for a hook that never started, exited non-zero, or timed out is in the takeover_hook row of
    # docs/CONFIGURATION.md (vault BACKLOG #3094). For an ADR-0047 LB topology the passive LB is
    # the fence and this is belt-and-braces only; "" (the default) = no hook (rely on the passive
    # LB). Whitespace-only is rejected at load.
    takeover_hook: str = ""
    # The symmetric release command run on POST /dr/release (release the VIP back to the recovered
    # primary). "" = no hook. Whitespace-only is rejected at load.
    release_hook: str = ""
    # Bound (seconds) on at least the takeover/release hook AND the KeyProvider-reachability check at
    # the DR site: a hook or key probe that does not succeed within this aborts activation closed (no
    # hang, no silent retry-forever — ADR 0048 AC-14). The takeover_timeout_seconds row of
    # docs/CONFIGURATION.md lists the other steps it bounds (vault BACKLOG #3094). Must be > 0.
    takeover_timeout_seconds: float = 30.0
    # The #60 .mfbak backup archive to cold-seed the DR store from on activation. "" = the operator
    # supplies the archive path in the POST /dr/activate request body instead (the runbook path),
    # which needs seed_dir below. A URL is rejected (the seed is local/UNC only, like the
    # backup destination — no new egress). With seed_dir also empty, an enabled box is refused at
    # load: no activation could ever name a seed (BACKLOG #5965 item 1). Whitespace-only is refused
    # too.
    seed_archive: str = ""
    # The one directory a POST /dr/activate request body may name an archive under (vault BACKLOG
    # #2581). "" (the default) = a request may name NO archive, and activation uses seed_archive,
    # which is operator configuration and is not confined. Must be absolute. A URL is
    # rejected, like seed_archive. With seed_archive also empty, an enabled box is refused at load;
    # see seed_archive above (BACKLOG #5965). Whitespace-only is refused too.
    seed_dir: str = ""
    # OPT-IN server-DB DR restore-token (BACKLOG #223, ADR 0102 — option b). A LOCAL/UNC path to a small
    # JSON token the DBA/operator places on the DR box recording the EXPECTED source-backup anchor of a
    # native (postgres/sqlserver) restore: {"expected_backup_archive": "<the most-recent engine dr_backup
    # archive name the restored 'mefor' DB should carry, sourced OUT-of-band from the PRIMARY>"}. When set,
    # the #102 server-DB seed gate cross-checks it against the restored DB's OWN latest successful dr_backup
    # archive — a VINTAGE FLOOR a bare boolean attestation cannot give (a stale/wrong native restore's
    # latest anchor differs → activation refuses closed). "" (the default) = OFF: the #102 gate is
    # byte-unchanged. A URL is rejected (local/UNC only, like seed_archive). Whitespace-only is
    # refused, and so is any value on a SQLite store, where no check reads it (BACKLOG #5965 item 1).
    restore_token: str = ""
    # Environment variable NAMES the takeover and release hooks are given, beyond the allowlist
    # messagefoundry/childenv.py hook_environment builds: a cloud profile, a proxy, a credential
    # the hook's own tool reads. Names only, and never a MEFOR_* name or another of the engine's
    # own: see _checked_pass_environment.
    pass_environment: tuple[str, ...] = ()

    @field_validator("pass_environment", mode="before")
    @classmethod
    def _split_pass_environment(cls, v: object) -> object:
        return _split_address_list(v)

    @field_validator("pass_environment")
    @classmethod
    def _pass_environment_names(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return _checked_pass_environment(v, "dr.pass_environment", "a hook")

    @field_validator("takeover_hook", "release_hook")
    @classmethod
    def _hook_not_blank(cls, value: str) -> str:
        # "" disables the hook; a present-but-whitespace-only command is a config footgun (it would run
        # an empty shell and "succeed") — fail loud at load, mirroring InboundConnection.bind_address.
        if value and not value.strip():
            raise ValueError(
                "[dr] takeover_hook/release_hook must be a non-blank command (or omit it)"
            )
        return value

    @field_validator("seed_archive", "seed_dir", "restore_token")
    @classmethod
    def _path_not_blank(cls, value: str, info: ValidationInfo) -> str:
        # "" switches each off. A blank or space-padded value is a path activation would try to open
        # as written and abort on every time, during the disaster (BACKLOG #5965 item 1).
        if value and not value.strip():
            raise ValueError(f"[dr].{info.field_name} must be a non-blank path (or omit it)")
        if value != value.strip():
            raise ValueError(
                f"[dr].{info.field_name} must not begin or end with whitespace; remove the padding"
            )
        return value

    @field_validator("takeover_timeout_seconds")
    @classmethod
    def _positive_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("[dr].takeover_timeout_seconds must be > 0")
        return value

    @field_validator("seed_archive", "seed_dir")
    @classmethod
    def _no_cloud_seed(cls, value: str, info: ValidationInfo) -> str:
        # Positive, so a URL shape the scheme test misses is refused too (BACKLOG #5110).
        if not _is_local_or_unc_path(value):
            raise ValueError(
                f"[dr].{info.field_name} must be a LOCAL or UNC path, not a URL, with "
                f"{_PATH_SHAPE_RULE}; the DR cold seed has no cloud source (ADR 0048 — no new "
                "egress)"
            )
        return value

    @field_validator("seed_dir")
    @classmethod
    def _seed_dir_absolute(cls, value: str) -> str:
        # "" switches request-named archives off. A relative value would instead resolve against
        # the service's working directory and quietly open that, so it fails at load; a blank or
        # padded one is refused above, as seed_archive's is (BACKLOG #5965). "Absolute" is judged
        # for THIS platform, the one that will resolve it: a rooted path with no drive is relative
        # on Windows.
        if value and not os.path.isabs(value):
            # The value is not quoted: it could still carry a credential, since a value that
            # passes _is_local_or_unc_path is only path-shaped (vault BACKLOG #2600, #5110).
            raise ValueError("[dr].seed_dir must be an absolute path, or omitted")
        return value

    @field_validator("restore_token")
    @classmethod
    def _no_cloud_restore_token(cls, value: str) -> str:
        # The restore-token is a DBA-placed local artifact on the DR box (BACKLOG #223, ADR 0102); like
        # seed_archive it is LOCAL/UNC only — a URL would imply new egress, which DR forbids.
        # Positive, so a URL shape the scheme test misses is refused too (BACKLOG #5110).
        if not _is_local_or_unc_path(value):
            raise ValueError(
                "[dr].restore_token must be a LOCAL or UNC path, not a URL, with "
                f"{_PATH_SHAPE_RULE}; the DR restore-token is a local artifact on the DR box (ADR "
                "0102 — no new egress)"
            )
        return value

    @model_validator(mode="after")
    def _reject_auto_mode(self) -> DrSettings:
        # ADR 0048: auto-probe activation is a DEFERRED future mode — config rejects it with a clear
        # "not yet supported" error (never a silent no-op / fallback to manual), so a config can never
        # quietly believe it has automatic site failover that this slice does not build.
        if self.activation_mode is DrActivationMode.AUTO:
            raise ValueError(
                "[dr].activation_mode='auto' is not yet supported — automatic HA-pair-loss detection "
                "and self-promotion are deferred to a future ADR (ADR 0048); use activation_mode='manual' "
                "(the default) and the RBAC-gated POST /dr/activate operator action"
            )
        return self

    @model_validator(mode="after")
    def _enabled_names_a_seed(self) -> DrSettings:
        # BACKLOG #5965 item 1: on a DR box with neither set, every activation aborts for want of
        # a seed, and that is found only during the disaster. seed_archive names one; seed_dir
        # lets the POST /dr/activate request name one.
        if self.enabled and not self.seed_archive and not self.seed_dir:
            raise ValueError(
                "[dr].enabled = true needs [dr].seed_archive or [dr].seed_dir: with neither, "
                "POST /dr/activate could never name the cold seed it verifies, so every activation "
                "would abort"
            )
        return self


class ServiceStatusSettings(_Section):
    """``[service]`` — optionally report the engine's own Windows-service (NSSM) run state to the ops
    console (L6a, ADR 0065). Read-only + unprivileged: ``sc query <service_name>`` off the event loop,
    gated by ``monitoring:read``. Default off. There is NO control here (start/stop/restart is cut — the
    engine can't restart its own host over the API), no path input, no shell, no elevation."""

    report_status: bool = False
    service_name: str = Field(default="", max_length=256)

    @field_validator("service_name")
    @classmethod
    def _validate_service_name(cls, value: str) -> str:
        # A plain Windows service name only — reject anything that could carry a shell metacharacter
        # even though the query uses an argv list (defense-in-depth; empty = disabled).
        if value and not is_safe_service_name(value):
            raise ValueError("service_name must be letters, digits, space, '.', '_' or '-' only")
        return value


class SecuritySettings(_Section):
    """``[security]`` — the single, plain-language home for the high-value security **posture switches**
    (ADR 0118). Every switch **defaults to the secure position**, uses **positive framing** (the secure
    state is ``true``: ``require_*`` / ``*_only``), and loosening one is deliberate and **warned at
    serve** (see ``docs/SECURITY-LOOSENING.md``).

    This section is an **input layer**, not a new enforcement surface: the loader
    (:func:`load_settings`) **desugars** it into the internal section fields it replaces
    (``[api]``/``[auth]``/``[store]``/``[egress]``/``[retention]``/``[diagnostics]``/``[ai]``) and
    **rejects** those legacy keys as file/env input (see :data:`_RELOCATED_TO_SECURITY`), so every serve
    gate + the ``checks.py`` mirror keep reading the same internal fields — **no shipped refusal is
    loosened** (No-loosen rule, ADR 0092 §5). Low-level *plumbing* (TLS cert paths, ``[egress]``
    allow-list *contents*, ``[retention].dead_letter_days``, DB identity, password policy, rate limits)
    **stays in its functional section** (CISA "minimize settings"). Editing is **IDE-only**; the web
    console is **read-only** (``GET /security/posture``, no settings-write API).

    Desugaring is **presence-gated**: an *absent* switch leaves the internal field at its own default so
    the posture-aware serve-gate flips (retention auto-bound, egress deny-by-default, keyless-PHI refusal)
    still apply exactly as today — an absent ``[security]`` section is byte-identical to the pre-ADR-0118
    behaviour. An *explicitly set* switch is written through (and the serve gate still applies its
    posture logic on top)."""

    # ── Network access (operator API + web console) ──────────────────
    local_access_only: bool = True  # reachable only from this machine (loopback bind)
    listen_address: str = "127.0.0.1"  # bind address; used only when local_access_only = false
    require_encryption_for_remote: bool = True  # any off-machine access must be over TLS
    serve_web_console: bool = True  # mount the browser ops console at /ui — on by default (ADR 0143); disable with serve_web_console=false
    web_console_public_address: str = ""  # external origin when the console is exposed off-box
    # Source-address allow-list for the operator API + web console — the guard-rail for the deliberate
    # off-box opt-in. EMPTY (the default) = NO source restriction, byte-identical to today. Non-empty =
    # a request whose client address falls outside EVERY listed network is refused in ASGI middleware,
    # before routing and before auth. Each entry is a CIDR ("10.20.0.0/16", "2001:db8::/48") or a bare
    # host address ("10.20.4.7" -> /32); IPv4 and IPv6, mixed freely. Same syntax as an inbound
    # connection's source_ip_allowlist, and the same matcher (messagefoundry.netaddr).
    # SCOPE: the OPERATOR surface only. It does NOT restrict the MLLP/TCP/X12/DICOM/HTTP ingest
    # listeners — those have their own per-connection source_ip_allowlist (an inbound(...) keyword,
    # NOT an [inbound] service key: that spelling is accepted and silently discarded).
    # LOOPBACK IS ALWAYS ALLOWED, unconditionally and with no knob: the credential-less on-box clients
    # (the tray's tokenless /health poll (ADR 0113), a browser opening /ui on the engine host,
    # `messagefoundry check`, the harness/apiclient, a container HEALTHCHECK) cannot be allow-listed, so
    # naming a ward subnet must never lock the box out of its own console.
    # HONEST LIMIT: this matches the address uvicorn reports. Behind a DECLARED reverse proxy
    # ([api].trusted_proxies -> forwarded_allow_ips) that is the real client; behind an UNDECLARED one —
    # or NAT / a bridge-networked container — every request looks like the intermediary and the control
    # is INERT. It is defence-in-depth behind a host firewall, never the primary network control.
    # Setting this also TIGHTENS [api].trusted_proxies (single-host entries only) — see ServiceSettings.
    # Env: MEFOR_SECURITY_ALLOWED_CLIENT_NETWORKS (COMMA-separated).
    allowed_client_networks: list[str] = []

    # ── Security enforcement dial ────────────────────────────────────
    # The REFUSE/WARN dial for the posture GATES + the ADR 0092 escape-clamp, DECOUPLED from the
    # production-tier fact (this refactor). ENFORCE (secure default) reproduces the historical
    # production=True refuse posture byte-identically; warn reproduces the non-production warn+continue.
    # DIRECT-READ by the serve gate / hop_posture_from_ai — NOT desugared (no legacy section it replaces).
    enforcement: SecurityEnforcement = SecurityEnforcement.ENFORCE

    # ── Encryption of stored data ────────────────────────────────────
    encrypt_stored_data: bool = True  # PHI encrypted at rest (key from env)
    allow_unencrypted_phi: bool = False  # audited escape: start a PHI instance with no key
    allow_unencrypted_phi_under_strict_enforcement: bool = (
        False  # ADR 0140: SECOND ack also required to start keyless under strict enforcement
    )

    # ── In-use data protection (ASVS 11.7.1, ADR 0152 rung 2) ────────
    # The OPERATOR'S DECLARATION that this host provides hardware memory encryption (AMD SEV-SNP,
    # Intel TDX, or equivalent), so PHI is protected in RAM while it is being processed. The engine
    # CANNOT verify it — a local CPU flag is emitted by the OS whose integrity the requirement
    # protects against — so this records WHO TOOK RESPONSIBILITY; it does not establish the property
    # and it does not satisfy ASVS 11.7.1.
    # NAMED "operator_declared", NOT "attested", ON PURPOSE. In confidential computing — the exact
    # domain of 11.7.1 — "attestation" is the term of art for a CPU-signed quote verified against the
    # silicon vendor's root PKI, which is ADR 0152 rung 3 and is NOT BUILT. The codebase's other
    # unverifiable-property switches (MEFOR_TLS_REVOCATION_ATTESTED, the Posture-B proxy
    # declarations) use "attested" in the weaker in-house sense, but that convention does not travel
    # with a JSON body leaving the building, and this is the one field whose value is quotable as a
    # compliance claim. Same discipline, different word.
    # Default FALSE and BYTE-IDENTICAL when unset.
    # DIRECT-READ by the serve gate + GET /security/posture — deliberately NOT in
    # _SECURITY_PASSTHROUGH: there is no legacy internal field this replaces (it is net-new), and a
    # passthrough entry would imply a section that owns it. Setting it TRUE is not a loosening (it
    # asserts a protection); it is nonetheless cross-checked against the platform read-out, and a
    # contradiction is reported on GET /security/posture.
    memory_encryption_operator_declared: bool = False
    # OPT-IN ENFORCEMENT of the declaration above. Default FALSE, and that default is load-bearing:
    # an exposed PHI instance with no declaration WARNS, it never refuses. The property is a HOST
    # property the engine cannot observe on Windows (the read-out reports nothing there), and many
    # Windows hosts cannot provide it (which can: ADR 0152, Amendment 2026-10-17). So a refusal by
    # default would leave an operator on such a host two choices: do not start, or declare a
    # property the host does not have. ADR 0151 scoped its companion refusal to its own opt-in, and
    # the Posture-B widening warns on the recommended loopback-behind-proxy topology; this follows
    # both. Set TRUE to turn
    # that warning into a refusal for an estate that has standardized on confidential-computing
    # hosts; the refuse/warn dial ([security].enforcement, ADR 0148) still applies on top, so
    # enforcement=warn keeps it a warning even when this is set. Not a loosening (it tightens).
    require_memory_encryption_declaration: bool = False

    # ── Outbound alert email (data in transit) ───────────────────────
    # #323 layer 3: the SECOND acknowledgment required to run the alerts / security-event SMTP hop with
    # certificate verification OFF ([alerts].email_tls_verify=false) on an ENFORCING PHI instance.
    # AN ACKNOWLEDGMENT SWITCH, NOT THE CLAMP — and the difference is the whole reason this cell shipped
    # separately from the EMAIL/DIRECT connectors. Those are built inside build_check_registry's
    # `active_hop_posture` scope, so they read the CLAMPED weakened_tls_escape_permitted_here() and an
    # enforcing PHI hop can never be relaxed. The alerts notifier is constructed in the API lifespan,
    # OUTSIDE that scope (measured: the contextvar is stamped only in pipeline/wiring_runner.py), where
    # current_hop_posture() is None and the clamp degraded to the UNCLAMPED escape — i.e. the connectors'
    # mechanism would silently have provided no refusal at all here. (Since vault BACKLOG #2354 a None
    # posture fails closed instead; this switch is unchanged by that.) So the refusal is keyed on this explicit
    # switch at the serve gate instead, in the shape of allow_unencrypted_phi_under_strict_enforcement.
    # Default FALSE and byte-identical when unset. Setting it TRUE is a LOOSENING: security_loosenings()
    # names it, so the opt-out is never silent. It covers a hop with no login only
    # (AlertsSettings._refuse_a_login_over_an_unauthenticated_hop, vault BACKLOG #3533).
    allow_unverified_alert_smtp_tls: bool = False

    # ── Store principal privileges (ASVS 13.2.2, ADR 0199) ───────────
    # The audited opt-out from the refusal an OBSERVED over-grant earns under enforcement = enforce: the
    # startup preflight (store/privilege.py) found the store login holding more than the grant
    # docs/DEPLOY-SERVER-DB.md prescribes, and the operator accepts that in writing. It lifts that one
    # refusal and nothing else: an unobservable probe needs no opt-out (it only warns), and
    # [store].require_least_privilege outranks it. Default FALSE. Setting it TRUE is a LOOSENING: an
    # AUDIT: line at every start that uses it, over_grant_accepted=true on the store_privilege_preflight
    # audit row, and a security_loosenings() entry. DIRECT-READ by the serve lifespan, not desugared.
    allow_over_granted_store_principal: bool = False

    # ── Vault token privileges (ASVS 13.2.2, ADR 0216) ───────────────
    # The audited opt-out from the refusal the gravest Vault grants earn under enforcement = enforce:
    # the startup preflight (messagefoundry/vault_preflight.py) found a Vault token the engine uses
    # holding a grant in the refusing class (privilege_check.VAULT_REFUSING_CLASS), and the
    # operator accepts that in writing. It lifts that one refusal and
    # nothing else: every other Vault over-grant only warns, and so does a probe stopped by a network
    # failure, a timeout or a 403; a probe that failed otherwise refuses under enforce whatever this
    # says (privilege_probes.excused_failure). Default FALSE.
    # Setting it TRUE is a LOOSENING: an AUDIT: line at every start that uses it,
    # over_grant_accepted=true on the vault_privilege_preflight audit row, and a
    # security_loosenings() entry. DIRECT-READ by the serve lifespan, not desugared.
    allow_over_granted_vault_token: bool = False

    # ── Interpreter remote debugging (PEP 768, vault BACKLOG #2700) ──
    # The named acceptance that lifts the refusal `serve` and `supervise` make under enforcement =
    # enforce when the interpreter's remote debugging is enabled in their process (owner ruling
    # 2026-10-16; messagefoundry/remotedebug.py remote_debug_refusal). For the developer loop.
    # Default FALSE. Setting it TRUE is a LOOSENING and security_loosenings() names it. DIRECT-READ
    # by the start gates.
    allow_remote_debugging: bool = False

    # ── Backend credentials (ASVS 13.2.1, BACKLOG #1182) ─────────────
    # OPT-IN REFUSAL of every backend hop that presents an unchanging credential or none. Default
    # FALSE by owner decision (2026-09-23): "Opt-in, off". When TRUE, `serve` refuses to start while
    # any hop that config/static_credentials.py's static_credential_hops() names lacks an entry in
    # static_credential_accepted below; the refuse/warn split is [security].enforcement, exactly like
    # [store].require_managed_identity. The settings half (six sections: [store], [secrets],
    # [alerts], [ai], [auth] and [logging]) is checked before anything starts; the graph half at every
    # graph load and /config/reload, where a refusal is a WiringError. Several hops have NO compliant
    # credential kind in the product today, so with this on they can only run under an opt-out. The
    # one list of them is the table in docs/CONNECTIONS.md, "Static credentials on every backend hop";
    # each hop's compliant_kind field is the source of record. Not a loosening (it tightens).
    # DIRECT-READ by the serve gate, not desugared: there is no legacy field it replaces.
    require_nonstatic_credentials: bool = False
    # The audited per-hop opt-outs: hop name -> the operator's reason, e.g.
    # {"OB_ACME_REST" = "partner offers HTTP Basic only", "settings:alerts.webhook" = "..."}. Hop names
    # are the ones `messagefoundry check`'s static-credentials line and GET /security/posture print.
    # Read only when require_nonstatic_credentials is TRUE; each honoured entry is logged at startup
    # (hop name and reason, never a secret) and named by security_loosenings(). A blank reason is
    # refused at load: an opt-out must say why.
    static_credential_accepted: dict[str, str] = Field(default_factory=dict)

    # ── Sign-in & identity ───────────────────────────────────────────
    # There is no sign-in switch here. `serve` always requires sign-in (vault BACKLOG #2719): the
    # loopback no-auth mode it once offered was removed, not relocated, so `require_sign_in` is
    # refused at load as a REMOVED key (_REMOVED_KEYS). AuthSettings has no such field either (vault
    # BACKLOG #2825); only an app built in code with allow_no_auth=True runs without sign-in.
    require_mfa: bool = True  # second factor, enforced as an ACCESS gate (ASVS 6.3.3)
    # Who must enroll one when require_mfa is on. Default widens the gate past the Administrator role
    # to every local account (ASVS 6.3.3); "administrators" restores the pre-6.3.3 posture.
    require_mfa_scope: Literal["administrators", "every_local_account"] = "every_local_account"
    allow_single_factor_admin_when_exposed: bool = (
        False  # ADR 0140: lift the require_mfa-off refusal at exposure under enforcement = enforce
    )
    # At least one: 0 or less would end every session at sign-in (BACKLOG #5772).
    sign_out_after_idle_minutes: int = Field(default=30, ge=1, le=SESSION_IDLE_MINUTES_MAX)
    max_session_hours: int = Field(default=12, ge=1, le=SESSION_ABSOLUTE_HOURS_MAX)

    # ── Data handling ────────────────────────────────────────────────
    block_unlisted_outbound: bool = (
        True  # deny-by-default egress; only allow-listed destinations send
    )
    delete_message_bodies_after_days: int = 30  # 0 = keep indefinitely; see SECURITY-LOOSENING.md
    allow_keeping_phi_indefinitely: bool = False
    # Per-tier acknowledgements for the retention windows the engine never auto-bounds (owner ruling
    # R4 (b), 2026-09-24; ASVS 14.2.7; BACKLOG #1967). On an enforcing instance `serve` refuses to start
    # while one of these tiers has no window, unless ITS switch here is set; each honoured switch is
    # written as a WARNING-level `AUDIT:` line naming the tier, in the shape of the keyless-PHI second
    # ack. One switch per tier, never one for all: acknowledging app logs must not also keep transform
    # state. `allow_keeping_phi_indefinitely` above does NOT satisfy them -- it covers the auto-bounded
    # body tiers only. The tier each one answers is `acknowledged_by` in
    # config/retention_classification.py. Default FALSE. Setting one TRUE is a LOOSENING and
    # security_loosenings() names it. DIRECT-READ by the serve gate; no legacy field to desugar into.
    allow_keeping_transform_state_indefinitely: bool = False  # [retention].state_max_age_days
    allow_keeping_search_presets_indefinitely: bool = False  # [retention].search_preset_days
    allow_keeping_app_logs_indefinitely: bool = False  # [retention].app_log_days
    allow_keeping_backup_archives_indefinitely: bool = False  # [backup].retention_keep
    # PHI access is ALWAYS audited (the tamper-evident chain + message-event floor are unconditional);
    # this extends tracing to EVERY authz decision, so a site can reconstruct what an account reached.
    # DEFAULT TRUE since BACKLOG #1277, which reversed the `false` ADR 0118 §5 recorded on 2026-07-17.
    # The owner delegated that call to the Console on 2026-09-02; the Console decided. The measurement
    # the reversal rests on is written once, at `[diagnostics].audit_all_authz` above — the internal
    # field this desugars to. Setting it false is now a LOOSENING and security_loosenings() names it.
    audit_all_authorization_decisions: bool = True

    # ── What this instance handles ───────────────────────────────────
    # `handles_real_patient_data` USED TO SIT HERE and is retired (BACKLOG #1279). Every instance
    # carries patient data, so there is no declaration to make: the PHI gates apply unconditionally.
    # An operator who needs a specific one relaxed uses that gate's own switch — allow_unencrypted_phi,
    # block_unlisted_outbound, allow_keeping_phi_indefinitely, allow_single_factor_admin_when_exposed,
    # allow_unverified_alert_smtp_tls, [alerts].security_notifications_required, a per-connection
    # cleartext_accepted, tls_hop_attested or tls_revocation_attested (each with its mandatory reason),
    # the process-wide MEFOR_TLS_REVOCATION_ATTESTED, or the [security].enforcement dial. Each of those
    # is separately named and separately audited; the retired lever was neither, and it silenced nineteen gates at
    # once. Setting it is now REFUSED at load with a message naming this decision (see `_REMOVED_KEYS`).
    #
    # The production TIER stays: it is a true property of the instance and it drives the AI
    # data-scope ceiling and the DEBUG-log refusal, neither of which is a PHI gate.
    # None (the default) = DERIVE from the [ai].environment name (dev/staging -> false, prod -> true);
    # a custom name must declare it or serve fails closed via require_posture.
    production_instance: bool | None = None  # was [ai].production

    # ── Leaving the organization: the ASVS 3.7.3 interstitial ────────
    # Domains that count as INSIDE the organization. ASVS 3.7.3 asks for a notification when the user
    # is sent somewhere "outside the application's CONTROL", and control is organisational rather than
    # topological — an operator's own AD FS is a different host, a different origin, and squarely
    # theirs. Matched on a LABEL boundary, so "hospital.example" covers "adfs.hospital.example" and
    # NOT "evilhospital.example"; a bare endswith would admit the lookalike. An IPv4 entry matches
    # only that address (vault BACKLOG #2843).
    #
    # EMPTY (the default) is deliberately the strict position, not the lax one: with nothing declared,
    # every absolute http(s) destination is treated as external and gets the interstitial. An operator
    # who configures nothing is warned too often, never too little.
    organization_domains: list[str] = Field(default_factory=list)
    # The interstitial itself. On by default (ADR-less: this IS the 3.7.3 control). Turning it off is
    # a posture decision, not a convenience one, and the serve gate says so.
    external_link_interstitial: bool = True
    # WARNING: THE AUDITED ESCAPE, and it LOWERS SECURITY. Destinations here are navigated to with no
    # notification and no cancel — precisely what 3.7.3 asks for. It exists because operators have
    # legitimate high-volume external destinations they do not want to declare as their own domain.
    # Same matching, an IPv4 entry exactly. Non-empty produces a startup warning naming every entry; the
    # method's rule is that a signed relaxation is never a Pass, so this is the delta, not the default.
    external_link_allowlist: list[str] = Field(default_factory=list)

    @field_validator("organization_domains", "external_link_allowlist", mode="before")
    @classmethod
    def _split_domain_list(cls, value: object) -> object:
        """Accept a comma/whitespace-separated string as well as a list — parity with the other
        list-valued settings here, so an env-var override does not need TOML array syntax."""
        if isinstance(value, str):
            return [part for part in value.replace(",", " ").split() if part]
        return value

    @field_validator("organization_domains", "external_link_allowlist", mode="after")
    @classmethod
    def _check_domains_are_bare_hosts(cls, value: list[str]) -> list[str]:
        """Reject a URL or a wildcard where a domain belongs.

        ``https://hospital.example/`` and ``*.hospital.example`` both look right and both silently
        match NOTHING under label-boundary comparison — the operator would believe they had declared
        an internal domain and get an interstitial on every internal link, or worse, believe they had
        allowlisted something that is still being warned about. Failing at config load is the only
        place this is cheap to notice.

        Each entry must pass the shape rule ``[egress].allowed_recipient_domains`` and the mail
        address check apply, which also refuses a URL, a port and a wildcard. Normalisation, in
        :func:`_bare_domain_entries`: whitespace stripped, blanks skipped, no dot stripped, and
        lowercased after the check. A leading dot is refused rather than dropped: label-boundary
        matching already covers every subdomain, which is all it could have meant (vault BACKLOG
        #2843).

        ONE DIFFERENCE FROM THE EGRESS LIST, AND WHY. A canonical dotted-quad IPv4 address, such as
        ``10.20.30.40``, is accepted here and refused there. These lists are matched against the
        host of a URL the browser navigates to, and an identity provider on a private network can
        be reached by address; a mail domain is never an IP address. A short, octal or hexadecimal
        form is still refused, and so is a partial quad such as ``0.1``, which label-boundary
        matching would let cover every address that ends in it. The console matches an IPv4 entry
        exactly. IPv6 stays refused.
        """
        return _bare_domain_entries(
            value,
            allow_ipv4=True,
            refusal="Write a bare domain such as 'hospital.example', not a URL, scheme or "
            "wildcard, and with no leading dot: subdomains are matched automatically on a label "
            "boundary",
        )

    @field_validator("static_credential_accepted", mode="after")
    @classmethod
    def _opt_outs_say_why(cls, value: dict[str, str]) -> dict[str, str]:
        blank = sorted(name for name, reason in value.items() if not str(reason).strip())
        if blank:
            raise ValueError(
                "[security].static_credential_accepted: every opt-out needs a reason; blank for "
                + ", ".join(repr(name) for name in blank)
            )
        return value

    @field_validator("allowed_client_networks", mode="before")
    @classmethod
    def _split_client_networks(cls, v: object) -> object:
        return _split_address_list(v)

    @field_validator("allowed_client_networks", mode="after")
    @classmethod
    def _check_client_networks(cls, v: list[str]) -> list[str]:
        # Parse at LOAD so a typo fails loud here rather than becoming a silently-dropped rule, which
        # would leave the surface WIDER than the operator believes. strict=False matches the inbound
        # source_ip_allowlist syntax (netaddr.peer_ip_allowed) so the two allow-lists never disagree
        # about what is legal; we store the NORMALIZED (masked) form so `security show` and
        # GET /security/posture display exactly what is enforced — an operator who wrote "10.1.2.3/24"
        # sees it become "10.1.2.0/24" instead of quietly matching a wider range than they typed.
        out: list[str] = []
        for entry in v:
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"[security].allowed_client_networks entry {entry!r} is not a valid CIDR network "
                    f"or host address: {exc}"
                ) from exc
            if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
                # An IPv4-mapped literal like ::ffff:10.20.0.0/112 can never match: the matcher unmaps a
                # dual-stack peer to its IPv4 form before testing. Say so rather than fail silently.
                raise ValueError(
                    f"[security].allowed_client_networks entry {entry!r} is an IPv4-mapped IPv6 "
                    "network; write the plain IPv4 CIDR instead (dual-stack peers are unmapped before "
                    "matching, so a mapped literal can never match)"
                )
            out.append(str(network))
        return out

    @property
    def client_networks(self) -> tuple[str, ...]:
        """``allowed_client_networks`` as the normalized strings the matcher consumes. A plain
        property, NOT a pydantic field, so ``model_dump()`` (and therefore ``GET /security/posture``)
        is unchanged."""
        return tuple(self.allowed_client_networks)

    @property
    def serve_web_console_explicit(self) -> bool:
        """Whether ``serve_web_console`` was PROVIDED, at either value (BACKLOG #2000).

        ``serve`` reads it to tell an explicit console request from the default-on posture; ADR 0143
        says what each one does. Read from ``model_fields_set`` rather than stored, so only the
        switch itself can set it. It replaced ``[api].serve_ui_explicit``, a field an operator could
        write too. A plain property, so ``model_dump()`` is unchanged.

        It holds for the model the loader validated. A copy rebuilt from ``model_dump()`` marks
        every field set, so it reads True there."""
        return "serve_web_console" in self.model_fields_set


class ServiceSettings(_InputHidingModel):
    # extra="ignore" does NOT mean an unknown section is tolerated: the LOADER refuses an unknown
    # top-level section or key in the FILE (_reject_unknown_file_keys), naming it and a near-name and
    # never its value. The refusal lives there, not here, so it has one home and one wording: the env
    # overlay (_env_overrides, filtered to _SECTIONS) and the CLI merge write only modelled sections
    # already, so a forbidding model would add nothing for them, and for the file it would raise a
    # second, less helpful pydantic error beside the loader's own.
    model_config = ConfigDict(extra="ignore")

    security: SecuritySettings = Field(default_factory=SecuritySettings)
    store: StoreSettings = Field(default_factory=StoreSettings)
    api: ApiSettings = Field(default_factory=ApiSettings)
    tls: TlsSettings = Field(default_factory=TlsSettings)
    inbound: InboundSettings = Field(default_factory=InboundSettings)
    delivery: DeliverySettings = Field(default_factory=DeliverySettings)
    pipeline: PipelineSettings = Field(default_factory=PipelineSettings)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    diagnostics: DiagnosticsSettings = Field(default_factory=DiagnosticsSettings)
    environments: EnvironmentsSettings = Field(default_factory=EnvironmentsSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    reference: ReferenceSettings = Field(default_factory=ReferenceSettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    ai: AiSettings = Field(default_factory=AiSettings)
    egress: EgressSettings = Field(default_factory=EgressSettings)
    shadow: ShadowSettings = Field(default_factory=ShadowSettings)
    alerts: AlertsSettings = Field(default_factory=AlertsSettings)
    secrets: SecretsSettings = Field(default_factory=SecretsSettings)
    cert_monitor: CertMonitorSettings = Field(default_factory=CertMonitorSettings)
    secret_rotation: SecretRotationSettings = Field(default_factory=SecretRotationSettings)
    update_check: UpdateCheckSettings = Field(default_factory=UpdateCheckSettings)
    cluster: ClusterSettings = Field(default_factory=ClusterSettings)
    approvals: ApprovalsSettings = Field(default_factory=ApprovalsSettings)
    integrity: IntegritySettings = Field(default_factory=IntegritySettings)
    backup: BackupSettings = Field(default_factory=BackupSettings)
    dr: DrSettings = Field(default_factory=DrSettings)
    service: ServiceStatusSettings = Field(default_factory=ServiceStatusSettings)

    @model_validator(mode="after")
    def _oidc_requires_public_origin(self) -> ServiceSettings:
        """A federated redirect URI is built from ``[api].public_origin`` — refuse ``oidc_enabled``
        without a resolvable one, rather than silently constructing a wrong URI the IdP rejects at
        runtime. This spans ``[auth]`` and ``[api]``, so it lives here (ADR 0142).

        ``[api].public_origin`` is the INTERNAL field. The operator-facing key is
        ``[security].web_console_public_address``, which desugars into it; the old spelling is REFUSED
        as file/env input (ADR 0118), so the refusal below must name the [security] one or it hands out
        a remediation that dies at load (BACKLOG #1361)."""
        if self.auth.oidc_enabled and not self.api.public_origin:
            raise ValueError(
                "[auth].oidc_enabled requires an external origin (the federated redirect URI is "
                "derived from it); set [security].web_console_public_address to the browser-reachable "
                "origin, e.g. 'https://ops.example.com' or 'http://localhost:8765' for a loopback lab"
            )
        return self

    @model_validator(mode="after")
    def _client_allowlist_requires_pinned_proxies(self) -> ServiceSettings:
        """A host inside ``[api].trusted_proxies`` can set ``X-Forwarded-For`` to ANY value and uvicorn
        hands that value to us as ``scope["client"]`` — so every trusted host can forge itself into
        ``[security].allowed_client_networks``. A broad entry like ``10.0.0.0/8`` on a hospital LAN
        numbered out of 10/8 therefore makes every workstation a trusted spoofer and reduces the
        allow-list to decoration — it would silently nullify the very restriction the operator just
        asked for. When the allow-list is in use, REFUSE (not warn): a warning on an off-box PHI
        console is a warning nobody reads, and this can only trigger on the opt-in, so it cannot break
        an existing deployment. Spans ``[security]`` and ``[api]``, so it lives here."""
        if not self.security.allowed_client_networks:
            return self
        for entry in self.api.trusted_proxies:
            # Already validated by ApiSettings, so it parses; a host is its one-address network.
            net = ipaddress.ip_network(_parse_trusted_proxy(entry))
            if net.num_addresses != 1:
                raise ValueError(
                    f"[api].trusted_proxies entry {entry!r} covers {net.num_addresses} addresses. "
                    "With [security].allowed_client_networks set, every trusted proxy must be a "
                    "single host (a bare address, /32 or /128): any host inside a trusted range can "
                    "forge its own X-Forwarded-For and defeat the allow-list. List the proxy's exact "
                    "address(es) instead."
                )
        return self

    @model_validator(mode="after")
    def _cluster_requires_server_db(self) -> ServiceSettings:
        """Cluster coordination needs a shared **server-DB** store to back the ``nodes`` + leadership-
        lease tables. SQLite is single-file/single-node, so it cannot. **Postgres** and **SQL Server**
        both can: each runs the active-passive leadership lease (one leader drains the graph; a standby
        takes over on failure). The leader-gate + self-fence keep a single active processor at a time on
        either backend. This spans two sections, so it lives here (not on :class:`ClusterSettings`,
        which can't see ``[store]``)."""
        if self.cluster.enabled:
            if self.store.backend not in (StoreBackend.POSTGRES, StoreBackend.SQLSERVER):
                raise ValueError(
                    "[cluster].enabled requires [store].backend in {'postgres', 'sqlserver'} "
                    f"(got {self.store.backend.value!r}); SQLite is single-node — cluster coordination "
                    "needs a shared server-DB store (Postgres active-passive, or SQL Server "
                    "active-passive)"
                )
            if self.store.pool_size < 2:
                # A clustered node runs concurrent background work against the pool — the maintenance
                # loop (heartbeat + leadership-lease renew + config-version refresh), the leader-gated
                # reclaim sweep, and the per-stage workers — alongside request traffic. A pool of 1 would
                # serialize all of it behind a single connection, so require headroom.
                raise ValueError(
                    "[cluster].enabled requires [store].pool_size >= 2 "
                    f"(got {self.store.pool_size}); a clustered node drives concurrent background work "
                    "(the membership/lease maintenance loop + the leader reclaim sweep + the per-stage "
                    "workers) against the pool, so a pool of 1 would serialize everything — prefer "
                    "pool_size >= 3 for a clustered node (Postgres or SQL Server)"
                )
        return self

    def _sqlserver_clamp_and_margin(self) -> tuple[float, float] | None:
        """``(renew clamp, detection margin)`` for a clustered SQL Server node, else ``None``: the
        gate :meth:`_sqlserver_renew_bounds` and :meth:`sqlserver_renew_bound_warning` share."""
        clamp = self.cluster.lease_renew_timeout_seconds
        if not (
            self.cluster.enabled
            and self.store.backend == StoreBackend.SQLSERVER
            and clamp is not None
        ):
            return None
        margin = _detection_margin_seconds(
            self.cluster.leader_fence_timeout_seconds, self.cluster.leader_lease_ttl_seconds
        )
        return clamp, margin

    @model_validator(mode="after")
    def _sqlserver_renew_bounds(self) -> ServiceSettings:
        """The renew clamp checks ``ClusterSettings._renew_fits_the_margin`` cannot make on SQL
        Server, because that section cannot see ``[store]``. Two refusals, in order:

        1. **A clamp under one second** would run at 1 s (:func:`_clamped_statement_timeout` says
           why), a bound above the value the margin check passed, so it is refused rather than
           quietly widened. The derived clamp is floored at 1 s and never trips this.
        2. **A claim that can still be running past the margin before its statement returns**
           (BACKLOG #5979). The margin check compares the clamp alone with the margin, which is the
           renew's bound on Postgres only. On SQL Server this check counts the pooled-connection
           wait and the statement as two windows (:func:`_sqlserver_renew_reach_seconds`, which says
           why it still does from 2 s up, where the claim shares one deadline), so a clamp
           that passed that check could still let a renew issued just before this node self-fences
           land and re-extend the lease it is standing down from. Both windows are known from
           config, so a clamp whose two windows reach the margin is refused, not warned about.
           A DERIVED clamp is first stepped down to the largest whole-second value whose windows
           fit, so only a fence/TTL pair that no clamp of at least 1 s fits is refused.

        Passing this is not proof that a renew lands inside the margin. At least the cursor's
        creation between the two windows and the COMMIT after the statement are outside both
        (:func:`_sqlserver_renew_reach_seconds`), and no load-time check covers them: that is the
        remainder this refusal leaves. :meth:`sqlserver_renew_bound_warning` does not cover them
        either. It fires only on ``2 * clamp >= margin``, which reads neither step. At the stock
        ``[store]`` timeouts (30 s each), a whole-second clamp of at most 30 s that passes this check
        never meets it, because such a clamp's two windows are ``2 * clamp`` already. So such a clamp
        that passes with little headroom draws no warning, and neither does a derived clamp this
        check stepped down, which is a whole second of at most 5 s. At least a fractional clamp,
        such as the stock derived 4.5, or a clamp above a timeout it is capped by, can still draw
        it."""
        bounds = self._sqlserver_clamp_and_margin()
        if bounds is None:
            return self
        clamp, margin = bounds
        if not clamp >= 1.0:
            raise ValueError(
                "[cluster].lease_renew_timeout_seconds must be >= 1 on [store].backend = 'sqlserver' "
                f"(got {clamp}): there it is the ODBC statement timeout, which counts whole seconds, "
                "so a sub-second clamp cannot be applied. Raise it, or unset it to derive it from the "
                "detection margin"
            )
        acquire, command = self.store.acquire_timeout, self.store.command_timeout
        reach = _sqlserver_renew_reach_seconds(clamp, acquire, command)
        # Positive tests, so a NaN margin is refused too, as in _renew_fits_the_margin.
        if reach < margin:
            return self
        floor_reach = _sqlserver_renew_reach_seconds(1.0, acquire, command)
        # Only a 1 s clamp's own pool wait can still shrink once the clamp is at the floor.
        shorter_wait = (
            ". Lowering [store].acquire_timeout below 1 s also shortens this claim's pool wait and can"
            " make it fit, but that setting bounds every pooled-connection borrow in the engine, not"
            " only this claim"
        )
        if self.cluster._renew_clamp_derived:
            # The derivation does not know the backend, so on SQL Server its value can fit the
            # margin alone and not the two windows: an even margin m derives m / 2, which runs as
            # m / 2 + m / 2. Step down to the largest whole-second clamp whose windows fit, rather
            # than refuse a value the operator never wrote (ADR 0157 deviation 4: a guard that
            # refuses the repository's own proportional configs gets deleted).
            for whole in range(int(clamp), 0, -1):
                if _sqlserver_renew_reach_seconds(whole, acquire, command) < margin:
                    self.cluster.lease_renew_timeout_seconds = float(whole)
                    return self
            cause = (
                "lease_renew_timeout_seconds is not set, and no clamp of at least 1 s, the SQL"
                f" Server floor, fits: even 1 s runs its pool wait and statement for {floor_reach:g} s"
            )
            remedy = f"Widen {_FENCE_TTL_GAP}{shorter_wait}"
        else:
            cause = (
                f"lease_renew_timeout_seconds = {clamp:g} gives the lease claim's pool wait and its"
                f" statement {reach:g} s counted as two windows"
            )
            remedy = (
                "Lower lease_renew_timeout_seconds or unset it to derive one that fits, or widen"
                f" {_FENCE_TTL_GAP}"
                if floor_reach < margin
                else f"Widen {_FENCE_TTL_GAP}: even a 1 s clamp, the SQL Server floor, runs for"
                f" {floor_reach:g} s{shorter_wait}"
            )
        raise ValueError(
            f"[cluster] on [store].backend = 'sqlserver': {cause}, which reaches the demotion"
            f" detection margin ({margin:g} s). From a 2 s clamp up the claim's pool wait and"
            " statement share one deadline, so this count over-states them, but it is kept as the"
            " headroom for what that deadline does not cover: under 2 s the statement can overrun"
            " the clamp by up to 1 s, and at least the claim's cursor creation and its COMMIT run"
            " outside that deadline, with nothing known to bound them. A renew issued just before"
            f" this node self-fences can still commit late. {remedy}"
        )

    def sqlserver_renew_bound_warning(self) -> str | None:
        """The start-up warning for a SQL Server renew that may land outside the detection margin,
        or ``None``.

        ``ClusterSettings._renew_fits_the_margin`` compares the clamp alone with the margin. On SQL
        Server a COMMIT the clamp does not bound follows the claim's statement, and under a 2 s
        clamp the borrow and statement cannot share its deadline
        (``store.sqlserver.SqlServerStore._fetchone_clamped``). The predicate below predates the
        shared deadline of BACKLOG #5064 and was kept unchanged; it does not measure the COMMIT's
        cost, which no config bounds, and whether it still earns its place is open. :meth:`_sqlserver_renew_bounds`
        refuses a config whose two windows reach the margin; this names one that passed that but
        where twice the clamp reaches the same margin. A warning, not a refusal: the bound is
        approximate (Manager decision d20261030T213636115-0af931). Spans two sections, so it lives
        here.

        Pure, and logged by ``serve`` once ``configure_logging`` has run, as
        :meth:`AuthSettings.breaker_budget_warning` is: a validator would log while settings load,
        which in ``serve`` is before logging reaches its handlers."""
        bounds = self._sqlserver_clamp_and_margin()
        if bounds is None:
            return None
        clamp, margin = bounds
        if not 2 * clamp >= margin:
            return None
        # A clamp left unset was derived from the fence/TTL pair, so "lower it" would name a value
        # the operator never wrote. The set-it remedy is offered only while a clamp both under half
        # the margin and at the 1 s SQL Server floor exists; below that only widening helps.
        gap = _FENCE_TTL_GAP
        half = margin / 2
        if self.cluster._renew_clamp_derived:
            cause = (
                "lease_renew_timeout_seconds is not set, and the value derived from"
                " leader_fence_timeout_seconds and leader_lease_ttl_seconds leaves the renew little"
                f" or no headroom on SQL Server: twice it (2 x {clamp:g} = {2 * clamp:g} s)"
            )
            other = f"set lease_renew_timeout_seconds explicitly, below {half:g} s"
            first = f"Widen {gap}"
        else:
            cause = f"twice lease_renew_timeout_seconds (2 x {clamp:g} = {2 * clamp:g} s)"
            other = f"widen {gap}"
            first = f"Lower lease_renew_timeout_seconds below {half:g} s"
        if half > 1.0:
            remedy = f"{first}, or {other}"
        else:
            remedy = (
                f"Widen {gap}: no clamp of at least 1 s, the SQL Server floor, is below half this"
                " margin"
            )
        return (
            f"[cluster] on SQL Server: {cause} reaches the demotion detection margin"
            f" ({margin:g} s). There the lease claim's COMMIT is not bounded by the clamp, so a renew"
            " issued just before this node self-fences may still land and re-extend the lease."
            f" {remedy}"
        )

    @model_validator(mode="after")
    def _config_only_backup_bundles_config(self) -> ServiceSettings:
        """A backup on a server-DB store is config-only, so with ``include_config = false`` every
        archive it writes carries nothing to restore, yet each would take a keep-N slot. The run
        refuses such a pass (vault BACKLOG #5220); this refuses the configuration that makes every
        pass one, at load, where ``serve`` and ``check`` read it. Spans two sections, so it lives
        here. A pass forced config-only on SQLite, or whose walk adds nothing, is judged at run time
        only, because only the run knows it."""
        if (
            self.backup.enabled
            and self.backup.config_only_on_server_db
            and not self.backup.include_config
            and self.store.backend in (StoreBackend.POSTGRES, StoreBackend.SQLSERVER)
        ):
            raise ValueError(
                "[backup].include_config = false cannot be combined with [store].backend = "
                f"{self.store.backend.value!r}: the store backup there is DBA-delegated, so every "
                "DR backup is config-only and would archive nothing. Set [backup].include_config = "
                "true. Setting [backup].enabled = false stops the scheduled backup, but the "
                "`messagefoundry backup` command turns enabled on, so it still refuses"
            )
        return self

    @model_validator(mode="after")
    def _dr_not_clustered(self) -> ServiceSettings:
        """A DR box must not also be a ``[cluster]`` member (ADR 0096 rider). The two govern
        DIFFERENT things — an activated ``[dr]`` box gates which *connections* start (the
        priority-threshold run-profile, ADR 0048), while ``[cluster].enabled`` makes the node contend for
        *leadership* of a shared store — and combining them is a topology error: a warm DR-site engine
        should be a NON-PROMOTABLE cluster member (``[cluster].promotable = false``) OR a cold/manually
        promoted DR box, never a lease-contending DR box that could drive the primary store cross-WAN the
        moment it activates. Refuse the combination at config load rather than let it silently co-elect.
        Spans two sections, so it lives here (not on either section, which can't see the other).

        ``[dr].enabled`` is refused with ``[cluster].enabled`` (vault BACKLOG #3263). A DR box
        starts passive (BACKLOG #5965): it binds no listener and delivers nothing (ADR 0048). As a
        cluster member it could win the lease and then serve nothing, and ``POST /dr/activate``
        would make it the lease-contending DR box described above."""
        if self.dr.enabled and self.cluster.enabled:
            raise ValueError(
                "[dr].enabled cannot be combined with [cluster].enabled: the DR run-profile gates which "
                "connections start, not leadership acquisition, so a DR box that also contends for the "
                "cluster lease could win leadership and drive the primary store cross-WAN, and one "
                "that is not activated is passive, so as leader it would serve nothing. Run the DR "
                "engine cold (or manually promoted) with [cluster] disabled, or make the warm DR node a "
                "NON-PROMOTABLE cluster member ([cluster].enabled=true, [cluster].promotable=false) "
                "instead of a [dr] box."
            )
        return self

    @model_validator(mode="after")
    def _dr_restore_token_needs_a_server_db(self) -> ServiceSettings:
        """``[dr].restore_token`` is read only by the server-DB seed gate (BACKLOG #223), so on a
        SQLite store it was a silent no-op an operator could take for provenance protection
        (BACKLOG #5965 item 1). SQLite's own seed check verifies the whole store, so there is
        nothing for it to add. Refused, as ``[store].db_schema`` is off Postgres; the message names no
        configured value."""
        if self.dr.restore_token and self.store.backend is StoreBackend.SQLITE:
            raise ValueError(
                "[dr].restore_token applies only to a Postgres or SQL Server store; on SQLite no "
                "check reads it (the cold-seed archive verifies the whole store instead). Remove it"
            )
        return self

    @model_validator(mode="after")
    def _warm_pool_timeout_under_fence(self) -> ServiceSettings:
        """A pool warm-up should finish within the leadership term that started it, so a clustered
        server-DB node rejects an **explicit** ``[store].warm_pool_timeout >= [cluster].
        leader_fence_timeout_seconds``. Only an explicitly-set value is rejected: a slow warm past the
        fence is benign by construction (it self-releases, a re-promotion cancels it, and a demoted node
        only ever holds its OWN pool's idle connections — never the incoming leader's separate pool), so
        the default must not break an otherwise-valid config that merely lowered the fence. Spans two
        sections, so it lives here; SQLite warms nothing and single-node has no fence, so both are
        exempt."""
        if (
            self.cluster.enabled
            and self.store.warm_pool
            and self.store.backend in (StoreBackend.POSTGRES, StoreBackend.SQLSERVER)
            and "warm_pool_timeout" in self.store.model_fields_set
            and self.store.warm_pool_timeout >= self.cluster.leader_fence_timeout_seconds
        ):
            raise ValueError(
                "[store].warm_pool_timeout must be < [cluster].leader_fence_timeout_seconds "
                f"(got warm_pool_timeout={self.store.warm_pool_timeout}, "
                f"leader_fence_timeout_seconds={self.cluster.leader_fence_timeout_seconds}); a pool "
                "warm-up must finish within the leadership term that started it. Lower warm_pool_timeout, "
                "or set [store].warm_pool=false to opt out."
            )
        return self


def _merge(dst: dict[str, dict[str, Any]], src: Mapping[str, Any]) -> None:
    """Shallow-merge per-section dicts from ``src`` into ``dst`` (later layers win)."""
    for section, values in src.items():
        if isinstance(values, dict):
            dst.setdefault(section, {}).update(values)


def _env_overrides(environ: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    """Parse ``MEFOR_<SECTION>_<KEY>`` vars into ``{section: {key: value}}`` (strings; pydantic coerces)."""
    out: dict[str, dict[str, Any]] = {}
    for name, value in environ.items():
        if not name.startswith(_ENV_PREFIX):
            continue
        section, _, key = name[len(_ENV_PREFIX) :].lower().partition("_")
        if section in _SECTIONS and key:
            out.setdefault(section, {})[key] = value
    return out


def _secrets_directory_overrides(environ: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    """The secret-class settings fields the secrets directory supplies, as ``{section: {key:
    value}}`` (vault BACKLOG #2595, ADR 0214).

    Merged over the environment layer, so a setting's file wins over its variable, which is the
    accessor's rule in ``engine_secrets``. Every file the directory holds for a setting is read and
    checked here, so a load refuses an unusable one even when nothing else would read it, such as a
    Vault token file on a site with no Vault. Only names that are settings fields are returned: the
    two Vault tokens are read by their own modules, and the store key is never read from the
    directory. Raises ``SecretsDirectoryError``, a ``ValueError``, when the directory cannot be
    used."""
    from messagefoundry.engine_secrets import DIRECTORY_SETTING_NAMES, open_secrets_directory

    directory = open_secrets_directory(environ)
    if directory is None:
        return {}
    found = {name: directory.read(name) for name in DIRECTORY_SETTING_NAMES}
    return _env_overrides(
        {
            name: value
            for name, value in found.items()
            if value is not None and name not in _OUT_OF_BAND_ENV
        }
    )


def environment_named_by_env(environ: Mapping[str, str] | None = None) -> str | None:
    """The active environment ``MEFOR_AI_ENVIRONMENT`` names, or ``None`` when it is unset or blank.

    Read the way :func:`load_settings` reads it, through :func:`_env_overrides`, so a spelling the
    loader accepts is a spelling this accepts. ``messagefoundry check`` uses it to tell an instance
    declared in the environment from a dev shell that merely exports a store key (vault BACKLOG
    #2355): ``serve`` refuses to start with no active environment, so a set of ``MEFOR_*`` variables
    with none is not an instance ``serve`` would run."""
    environ = os.environ if environ is None else environ
    value = _env_overrides(environ).get("ai", {}).get("environment")
    return value if isinstance(value, str) and value.strip() else None


def environments_dir_named_by_env(environ: Mapping[str, str] | None = None) -> str | None:
    """The ``[environments].dir`` that ``MEFOR_ENVIRONMENTS_DIR`` sets, or ``None`` when it is unset.

    Read through :func:`_env_overrides`, as :func:`load_settings` reads it, and returned as given, a
    blank value included, since the loader takes that too. The offline subcommands locate
    ``<dir>/<env>.toml`` without loading settings, so they need the variable that beats the file's
    ``dir`` in ``serve``'s settings (vault BACKLOG #2355)."""
    environ = os.environ if environ is None else environ
    value = _env_overrides(environ).get("environments", {}).get("dir")
    return value if isinstance(value, str) else None


def insecure_bind_escape(settings: ServiceSettings, *, flag: bool = False) -> bool:
    """The cleartext-listener escape, folded the one way every caller folds it (ADR 0118, BACKLOG
    #1672): ``serve --allow-insecure-bind`` OR ``[security].require_encryption_for_remote = false``.
    ``flag`` is the CLI half. ``messagefoundry check`` and ``connection`` have no such flag and pass
    none. The ADR 0092 clamp on an enforcing instance is applied later, by the gates themselves."""
    return flag or not settings.security.require_encryption_for_remote


def _warn_file_secrets(file_data: Mapping[str, Any], path: Path) -> None:
    """Warn when a secret is supplied via the config file instead of the environment."""
    for section, key in _FILE_SECRET_KEYS:
        sect = file_data.get(section)
        if isinstance(sect, dict) and sect.get(key) is not None:
            _warn_file_secret(section, key, path)
    # A key-or-path field is a secret only when it holds the key itself. A path in the file is the
    # TLS-key pattern and fine; inline PEM is not (BACKLOG #296).
    for section, key in _FILE_INLINE_PEM_KEYS:
        sect = file_data.get(section)
        value = sect.get(key) if isinstance(sect, dict) else None
        if isinstance(value, str) and "-----BEGIN" in value:
            _warn_file_secret(section, key, path)


def _warn_file_secret(section: str, key: str, path: Path) -> None:
    _log.warning(
        "secret [%s].%s is set in %s; move it to env (MEFOR_%s_%s) — the config file is "
        "not a safe place for secrets",
        section,
        key,
        path,
        section.upper(),
        key.upper(),
    )


def _section_models() -> dict[str, type[BaseModel]]:
    """``{section name: its settings model}``, derived from :class:`ServiceSettings` itself so it cannot
    drift out of step with the sections that exist (a hand-kept list would silently stop checking a
    section someone added)."""
    out: dict[str, type[BaseModel]] = {}
    for name, field in ServiceSettings.model_fields.items():
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            out[name] = annotation
    return out


def _near_field(model: type[BaseModel], key: str) -> str | None:
    """The closest real field name to ``key``, or ``None`` when nothing is close enough. A refusal that
    names the typo's likely intent is the difference between a fix and a search."""
    near = difflib.get_close_matches(key, sorted(model.model_fields), n=1)
    return near[0] if near else None


def _unknown_key_report(items: Sequence[tuple[str, str, str | None]]) -> str:
    """Render ``(section, key, suggestion)`` triples as ``[section].key (did you mean 'x'?)``.

    Names the section and key only — **never the value**. The offending value is frequently a secret
    (``_FILE_SECRET_KEYS`` exists because secrets land in this file), and the CLI prints a load failure
    verbatim to stderr, which the service captures to a log file."""
    return ", ".join(
        f"[{_printable(section)}].{_printable(key)}"
        + (f" (did you mean '{suggestion}'?)" if suggestion else "")
        for section, key, suggestion in items
    )


def _unknown_keys(
    table: str, model: type[BaseModel], values: Mapping[str, Any]
) -> Iterator[tuple[str, str, str | None]]:
    """Each key in ``values`` that ``model`` does not define, as ``(table, key, suggestion)``, descending
    into a sub-table whose field is itself a :class:`_Section` and naming it by its dotted path
    (``[cluster.vip]``). Only ``_Section`` sub-models: their ``extra="ignore"`` leaves unknown-key
    refusal to this loader, so a typo one level down would otherwise drop silently."""
    fields = model.model_fields
    for key, value in values.items():
        field = fields.get(key)
        if field is None:
            yield table, key, _near_field(model, key)
            continue
        sub = field.annotation
        if isinstance(value, dict) and isinstance(sub, type) and issubclass(sub, _Section):
            yield from _unknown_keys(f"{table}.{key}", sub, value)


def _printable(name: str) -> str:
    """``name`` with any non-printable character escaped. A quoted TOML key may hold a newline, and the
    refusal is printed to stderr, which the service captures to a log file: an unescaped key could
    forge a log line."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in name)


#: ``[[inbound]]`` / ``[[outbound]]`` in the service file are almost always connections.toml content
#: pasted into the wrong file (ADR 0007), so say that rather than offering a section name.
_CONNECTIONS_FILE_TABLES = frozenset({"inbound", "outbound"})


def _stray_key_home(name: str, models: Mapping[str, type[BaseModel]]) -> str | None:
    """The one ``[section].key`` a top-level key plausibly belongs in, or ``None`` when there is no safe
    answer. No suggestion when several sections define the key (picking one would move it into the
    wrong section, where it loads clean), when the key MOVED to ``[security]`` (the suggestion would be
    a spelling the loader refuses), or when it is a secret (the file is not the place for it at all)."""
    secrets = {key for _section, key in (*_FILE_SECRET_KEYS, *_FILE_INLINE_PEM_KEYS)}
    owners = [section for section, model in models.items() if name in model.model_fields]
    if len(owners) != 1 or name in secrets or (owners[0], name) in _RELOCATED_TO_SECURITY:
        return None
    return f"[{owners[0]}].{name}"


def _top_level_offender(
    name: str, values: Any, models: Mapping[str, type[BaseModel]]
) -> tuple[bool, str] | None:
    """How the file's top-level entry ``name`` fails, as ``(is_stray_key, rendered)``, or ``None`` when
    it is a modelled section written as one table.

    Names the entry and **never its value**, which may be a secret (see :func:`_unknown_key_report`).
    A known section given a NON-table value is an offender too: :func:`_merge` copies only tables, so
    ``store = "x.db"`` above the first header, or ``[[integrity]]``, would otherwise be dropped silently
    rather than reported by pydantic."""
    sections = ServiceSettings.model_fields
    shown = _printable(name)
    if isinstance(values, list) and values and all(isinstance(v, dict) for v in values):
        if name in _CONNECTIONS_FILE_TABLES:
            hint: str | None = "connection entries belong in connections.toml, not this file"
        elif name in sections:
            hint = f"a section is one [{shown}] table, not an array of tables"
        else:
            hint = None
        return False, f"[[{shown}]]" + (f" ({hint})" if hint else "")
    if isinstance(values, dict):
        if name in sections:
            return None
        near = _near_field(ServiceSettings, name)
        return False, f"[{shown}]" + (f" (did you mean '[{near}]'?)" if near else "")
    if name in sections:
        return True, f"top-level key '{shown}' (a section: write it as a [{shown}] table)"
    home = _stray_key_home(name, models)
    return True, f"top-level key '{shown}'" + (f" (did you mean '{home}'?)" if home else "")


def _reject_unknown_file_keys(file_data: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` if the config FILE sets a section, or a key in a section, that the settings
    model does not define.

    Owner ruling, 2026-08-16: refuse unknown keys. A key the engine does not recognize used to load
    clean, do nothing, and say nothing — so a mistyped ``[egress].deny_by_defalt`` left the operator
    believing a control was configured while the engine applied its permissive default. Refusing at load
    is the only way that failure surfaces at all: nothing downstream can distinguish "not set" from
    "set, misspelt, dropped".

    The 2026-10-02 full review (decision 10) extended the ruling one level up, to top-level SECTIONS and
    to a top-level key outside any section. It is the same failure, worse: ``[integrty]`` with
    ``fail_closed_on_drift = true`` dropped the whole section, so the opt-in tripwire stayed alert-only
    while the operator believed it failed closed. Nothing reads a section of this file that the model
    does not define, so there is no legitimate unmodelled section to spare.

    Scoped to the FILE. The env layer (:func:`_env_overrides`) scrapes any ``MEFOR_<section>_<key>``
    into its section dict, including documented variables that their consuming module reads straight
    from ``os.environ`` and that are not fields here, so this check cannot run over the merged data.
    The environment has its own refusal, :func:`_reject_unknown_env_keys` (vault BACKLOG #2600),
    which spares those variables by name. The env layer drops a variable naming no modelled section
    before this point, so it never reaches the section check here. The CLI layer and the
    ``[security]`` desugar write only real fields, and nothing checks a CLI key."""
    models = _section_models()
    sections: list[str] = []
    stray = False
    offenders: list[tuple[str, str, str | None]] = []
    for section, values in file_data.items():
        offender = _top_level_offender(section, values, models)
        if offender is not None:
            stray = stray or offender[0]
            sections.append(offender[1])
            continue
        model = models.get(section)
        if model is not None:
            offenders.extend(_unknown_keys(section, model, values))
    if sections or offenders:
        found = []
        if sections:
            found.append(f"unrecognized config section(s): {', '.join(sections)}")
        if offenders:
            found.append(f"unrecognized config key(s): {_unknown_key_report(offenders)}")
        raise ValueError(
            f"{'; '.join(found)}. An unrecognized section or key is REFUSED, not ignored — a dropped "
            "one leaves the setting it was meant to apply silently un-applied."
            + (" A key above the first [section] header belongs to no section." if stray else "")
            + " Check the spelling against docs/CONFIGURATION.md; a key that MOVED to another section "
            "is reported by name instead."
        )


#: ``MEFOR_<SECTION>_<KEY>`` names under a known section that are NOT settings fields, because the
#: module that uses each reads it straight from ``os.environ`` (vault BACKLOG #2600). They are spared
#: by :func:`_reject_unknown_env_keys`, exactly as spelled. ``tests/test_settings_env_keys.py`` reds
#: when engine code spells a ``MEFOR_<known section>_*`` variable that is neither a field nor listed
#: here, and when an entry here is spelled by no engine module other than this one.
_OUT_OF_BAND_ENV: frozenset[str] = frozenset(
    {
        # The two phase-timing diagnostics (pipeline/phase_timing.py).
        "MEFOR_DELIVERY_PHASE_TIMING",
        "MEFOR_PIPELINE_LANE_EPISODE_TIMING",
        # The connector SecretProvider's Vault credentials (config/secretprovider_vault.py).
        "MEFOR_SECRETS_VAULT_ADDR",
        "MEFOR_SECRETS_VAULT_CA_FILE",
        "MEFOR_SECRETS_VAULT_KV_MOUNT",
        "MEFOR_SECRETS_VAULT_TOKEN",
        # Where the secrets directory is (engine_secrets.py, vault BACKLOG #2595, ADR 0214).
        "MEFOR_SECRETS_DIRECTORY",
        # The store's Vault KeyProvider and Transit cipher (store/keyprovider_vault.py,
        # store/crypto_transit.py).
        "MEFOR_STORE_TRANSIT_AUDIT_KEY",
        "MEFOR_STORE_TRANSIT_KEY",
        "MEFOR_STORE_VAULT_ADDR",
        "MEFOR_STORE_VAULT_CA_FILE",
        "MEFOR_STORE_VAULT_TOKEN",
        "MEFOR_STORE_VAULT_TRANSIT_KEY",
        "MEFOR_STORE_VAULT_WRAPPED_DEK",
        # The process-wide revocation attestation (config/tls_policy.py).
        "MEFOR_TLS_REVOCATION_ATTESTED",
    }
)


#: ``(section, key)`` settings whose value is a SECRET REFERENCE (ADR 0019 section 5). Under
#: ``[secrets].provider = "env"`` such a value is the name of an environment variable the operator
#: chooses, so :func:`_reject_unknown_env_keys` spares the variable it names. At least these four
#: reach ``resolve_connector_secret``; a reference field added later and not listed here would have
#: its variable refused at load, by name, which is the visible direction to fail in.
_SECRET_REFERENCE_KEYS: tuple[tuple[str, str], ...] = (
    ("auth", "ad_bind_password_secret"),
    ("auth", "oidc_client_secret_ref"),
    ("auth", "oidc_client_private_key_ref"),
    ("alerts", "email_password_secret"),
)


def _reject_passed_secret_references(settings: ServiceSettings, data: Mapping[str, Any]) -> None:
    """Refuse a ``pass_environment`` name that a ``[secrets].provider = "env"`` reference reads as
    a secret, such as ``[auth].ad_bind_password_secret`` (vault BACKLOG #2587). The field
    validators see one section, so this runs once the model is built. Names only, never a value."""
    referenced = _env_secret_reference_names(data)
    for key, names, receiver in (
        ("sandbox.pass_environment", settings.sandbox.pass_environment, "a worker"),
        ("dr.pass_environment", settings.dr.pass_environment, "a hook"),
    ):
        for name in names:
            if _env_name_key(name) in referenced:
                raise ValueError(
                    f"{key}: {name} is a secret reference under [secrets].provider = 'env'; "
                    f"it may not be passed to {receiver}"
                )


#: Whether this platform's environment names ignore letter case. On Windows ``os.environ`` holds
#: every name in upper case and ``os.environ.get`` finds one written in any case, so the ``env``
#: secret provider resolves a reference spelled ``Mefor_Smtp_Password``. The spare for such a
#: variable has to match the same way there, or it refuses a variable the provider would read.
#: A module constant so a test on either platform can drive both arms.
_ENV_NAMES_IGNORE_CASE = os.name == "nt"


def _env_name_key(name: str) -> str:
    """``name`` as the platform compares environment names: upper-cased on Windows, as written
    elsewhere."""
    return name.upper() if _ENV_NAMES_IGNORE_CASE else name


def _env_secret_reference_names(data: Mapping[str, Any]) -> set[str]:
    """The environment variables the settings in ``data`` name as secret references, each through
    :func:`_env_name_key`, or an empty set unless ``[secrets].provider`` is exactly ``"env"``, the
    only provider that reads one. Compare a variable's name to these through the same function."""
    secrets = data.get("secrets")
    if not isinstance(secrets, Mapping) or secrets.get("provider") != "env":
        return set()
    names: set[str] = set()
    for section, key in _SECRET_REFERENCE_KEYS:
        values = data.get(section)
        value = values.get(key) if isinstance(values, Mapping) else None
        if isinstance(value, str):
            names.add(_env_name_key(value))
    return names


def _near_env_name(section: str, key: str, model: type[BaseModel]) -> str | None:
    """What an operator probably meant by ``MEFOR_<section>_<key>``, as the text after "did you
    mean", or ``None``. Usually a variable name. For a list or dict key one string cannot fill
    (:func:`_env_can_hold`), the ``[section].key`` to set in the file instead.

    Matched on the KEY part alone, as :func:`_near_field` matches a file key, so the shared
    ``MEFOR_<SECTION>_`` prefix cannot make two unrelated names look close.

    No hint at all is given, rather than the next nearest name, when the closest key MOVED to
    ``[security]`` or was removed (the loader refuses that spelling too), or is a sub-table.
    Offering the runner-up there would name an unrelated switch. A key that starts with a
    sub-table's name (``vip_enabled``) gets no hint either. The unread-variable note
    (:func:`_unread_env_notes`) differs here: it names a near sub-table's file setting."""
    prefix = f"{_ENV_PREFIX}{section.upper()}_"
    fields = model.model_fields
    tables = {
        name
        for name, field in fields.items()
        if isinstance(field.annotation, type) and issubclass(field.annotation, _Section)
    }
    if any(key.startswith(f"{table}_") for table in tables):
        return None
    gone = {k for s, k in (*_RELOCATED_TO_SECURITY, *_REMOVED_KEYS) if s == section}
    spared = {name[len(prefix) :].lower() for name in _OUT_OF_BAND_ENV if name.startswith(prefix)}
    near = difflib.get_close_matches(key, sorted({*fields, *gone, *spared}), n=1)
    if not near or near[0] in gone or near[0] in tables:
        return None
    if near[0] in fields and not _env_can_hold(model, near[0]):
        # A list or dict with no one-string form (vault BACKLOG #2600): its variable would fail
        # the load on its shape, so the hint names the file, as the unread-variable note does.
        return f"[{section}].{near[0]}? It has no environment form; set it in the file"
    return f"{prefix}{near[0].upper()}?"


def _section_named_alone(rest: str, models: Mapping[str, object]) -> str | None:
    """The modelled section ``rest`` names and nothing else, or ``None``. ``rest`` is a ``MEFOR_*``
    name after the prefix, in lower case; any trailing ``_`` is ignored, so ``store``, ``store_``
    and ``store__`` all name ``[store]``. :func:`_reject_unknown_env_keys` refuses such a name and
    :func:`_unread_env_notes` notes it, both through this, so the two cannot disagree on it."""
    bare = rest.rstrip("_")
    return bare if bare in models else None


def _how_to_set_in(section: str) -> str:
    """How a setting in ``section`` is set, so the obvious fix to a section's name alone is not a
    name the refusal then stops."""
    if section in _SECTIONS:
        return f"a setting in it is {_ENV_PREFIX}{section.upper()}_<KEY>"
    return "that section has no environment layer; set it in the file"


class SectionNameEnvError(ValueError):
    """The refusal :func:`_reject_unknown_env_keys` raises when at least one variable it refuses is
    a modelled section's name alone (:func:`_section_named_alone`, vault BACKLOG #2600).

    A ``ValueError``, so a caller that reports a load error reports this one too. Its own class so
    a caller that falls back to a default on a load error can tell this refusal apart and report
    it instead. Before this refusal the exact ``MEFOR_<SECTION>`` name did not stop the load, so
    those callers read the settings; falling back on it would drop the file's settings with only
    the WARNING :func:`load_settings` logs first. Some trailing-``_`` forms
    (``MEFOR_UPDATE_CHECK_``, ``MEFOR_STORE__``) were refused before as a plain ``ValueError`` and
    those callers fell back on them; they are this class now, so those callers report them too.
    At least these report it: ``dryrun``'s and ``check``'s ``[pipeline].snapshot_on_send``
    resolution, and ``alert add``'s transport and recipient-override checks.

    Each reports it only when it reaches its settings load. At least these stop first: a load
    error raised before this refusal runs (a missing or malformed file, an unknown file key),
    which is not this class and on which those callers still fall back, except ``dryrun --env``,
    which refuses such an error at its earlier load; any error the command
    reports before the load (a config graph or messages error in ``dryrun``; a dry-run leg that
    skips for no fixtures or no inbound). The ``check`` leg loads nothing when no settings source
    resolves, while ``dryrun`` with no file reads the environment alone and so refuses. Under
    ``--env``, ``dryrun`` loads the settings earlier and prints a fixed line that does not name
    the variable.

    The class is chosen per refusal, not per variable: a refusal that also names an unknown
    ``MEFOR_<SECTION>_<KEY>`` is this class when at least one name is a section's name alone, and
    a plain ``ValueError`` otherwise."""


def _reject_unknown_env_keys(environ: Mapping[str, str], data: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` if the environment sets a ``MEFOR_<SECTION>_<KEY>`` variable that names a
    modelled section and no setting in it, or a variable that is a modelled section's name alone
    (vault BACKLOG #2600). A refusal that names at least one section's name alone is raised as
    :class:`SectionNameEnvError`, a ``ValueError``, whatever else it names.

    The same failure :func:`_reject_unknown_file_keys` refuses in the file: a mistyped
    ``MEFOR_STORE_REQUIRE_ENCRYPTON`` used to be scraped into ``[store]``, ignored by the model, and
    reported by nothing, so the instance started without the hardening its environment asked for.

    Names the VARIABLE and **never its value**, which may be a secret. ``data`` is the merged file
    and environment layers, before the model is built, so a typo that is also the cause of a
    cross-field validation error is named here first.

    Three cases refuse:

    * the name is a modelled section's name and nothing else, ``MEFOR_<SECTION>`` with or without
      trailing ``_`` (``MEFOR_STORE``, ``MEFOR_STORE_``, ``MEFOR_UPDATE_CHECK``), for every
      modelled section, ``[security]`` included (:func:`_section_named_alone`). No setting has
      that name. ``MEFOR_*`` names are the engine's namespace, so a bare section name is refused
      even though a tool outside the engine could choose one. Two census tests in
      ``tests/test_settings_env_keys.py`` read the names spelled out as whole string constants in
      some of this repository's code trees and in its shipped deployment files; they miss a name
      built at run time and files outside those trees, and no test checks in general the names a
      tool outside the repository sets. The exact ``MEFOR_<SECTION>`` shape was decided under the
      owner's delegation of 2026-11-23 (Manager decision d20261123T172418598-d8ffd6, option (c));
      the trailing ``_`` forms and the every-section scope are this change's reading of it;
    * the section part is in :data:`_SECTIONS`, the list :func:`_env_overrides` reads, and the key
      is not a field of that section;
    * the name starts ``MEFOR_<SECTION>_`` for a modelled section that has NO env layer
      (``[service]``, ``[cert_monitor]``, ``[secret_rotation]``, ``[update_check]`` today). Nothing
      reads such a variable, so ``MEFOR_SECRET_ROTATION_WARN_DAYS=0`` changed nothing and said
      nothing. The refusal says the section is set in the file.

    At least these names are spared:

    * one that none of the three cases above matches because it names no modelled section
      (``MEFOR_ALLOW_INSECURE_TLS``, the escape honoured only at
      ``[security].enforcement = warn``; a harness variable; another tool's).
      So a typo in the SECTION part of a name that leaves it naming no modelled section is not
      refused; a typo that makes its leading parts another section's name (``MEFOR_AI_HOST`` for
      ``MEFOR_API_HOST``) is read as that section and refused by the cases above.
      :func:`_unread_env_notes` writes a note, which :func:`load_settings` logs as a WARNING,
      for at least some of those, and the rest are dropped with no message;
    * one in :data:`_OUT_OF_BAND_ENV`, spelled exactly;
    * a ``[security]`` name with a key, which :func:`_desugar_security` refuses with its own
      message when the key is unknown, and the
      renamed ``[logging]`` keys in :data:`_RENAMED_LOGGING_KEYS`, which the model refuses naming
      the replacement;
    * under ``[secrets].provider = "env"`` only, a variable that one of the
      :data:`_SECRET_REFERENCE_KEYS` settings names as its value. The two names are compared as
      the platform compares environment names (:func:`_env_name_key`): exactly, except on
      Windows, where letter case is ignored.

    A relocated or removed key never reaches here: :func:`_reject_relocated_keys` runs first.

    The section and key are matched in lower case, as :func:`_env_overrides` matches them."""
    models = _section_models()
    no_env_layer = sorted(set(models) - set(_SECTIONS), key=len, reverse=True)
    referenced = _env_secret_reference_names(data)
    offenders: list[str] = []
    named_alone = False
    for name, rest in _unspared_env_names(environ, referenced):
        alone = _section_named_alone(rest, models)
        if alone is not None:
            named_alone = True
            offenders.append(
                f"{_printable(name)} (names the [{alone}] section and no setting; "
                f"{_how_to_set_in(alone)})"
            )
            continue
        unread = next((s for s in no_env_layer if rest.startswith(f"{s}_")), None)
        if unread is not None:
            offenders.append(
                f"{_printable(name)} ([{unread}] has no environment layer; set it in the file)"
            )
            continue
        section, _, key = rest.partition("_")
        model = models.get(section)
        # An empty key cannot reach here: the section-name case above took it.
        if section not in _SECTIONS or section == "security" or model is None:
            continue
        if key in model.model_fields:
            continue
        if section == "logging" and key in _RENAMED_LOGGING_KEYS:
            continue
        near = _near_env_name(section, key, model)
        offenders.append(_printable(name) + (f" (did you mean {near})" if near else ""))
    if offenders:
        refusal = SectionNameEnvError if named_alone else ValueError
        raise refusal(
            f"unrecognized environment variable(s): {', '.join(offenders)}. Each names a config "
            "section and no setting the environment can give it. It is REFUSED, not ignored — a "
            "dropped one leaves the setting it was meant to apply silently un-applied. Check the "
            "spelling against docs/CONFIGURATION.md, or unset the variable."
        )


def _unspared_env_names(
    environ: Mapping[str, str], referenced: set[str]
) -> Iterator[tuple[str, str]]:
    """``(name, rest)`` for each ``MEFOR_*`` variable in ``environ`` that no spare covers, in name
    order. ``rest`` is the name after the prefix, in lower case. ``referenced`` is
    :func:`_env_secret_reference_names`. :func:`_reject_unknown_env_keys` and
    :func:`_unread_env_notes` both read through this, so a spare added here covers both."""
    for name in sorted(environ):
        if (
            name.startswith(_ENV_PREFIX)
            and name not in _OUT_OF_BAND_ENV
            and _env_name_key(name) not in referenced
        ):
            yield name, name[len(_ENV_PREFIX) :].lower()


#: Pydantic error types that mean one string can never be the field's shape. At least these.
_SHAPE_ERRORS = frozenset(
    {
        "list_type",
        "dict_type",
        "mapping_type",
        "tuple_type",
        "set_type",
        "frozen_set_type",
        "sequence_str",
        "model_type",
        "model_attributes_type",
        "dataclass_type",
        "dataclass_exact_type",
        "is_instance_of",
    }
)


@functools.cache
def _env_can_hold(model: type[BaseModel], key: str) -> bool:
    """Whether one string, all the env layer gives a field, can have ``model``'s ``key`` shape.

    PROBED, not read off the annotation: a field's ``mode="before"`` validator decides, and some
    split one comma-separated string into a list (``[alerts].email_to``) while other lists, and
    every dict and sub-table, have no string form (``[approvals].operations``,
    ``[cluster].vip``). A hint naming such a field would point at a variable that fails the load.
    Only shape errors at ``key`` say no, and only when every error there is one: a union with one
    string-shaped branch (``int | list[int]``) can hold one. A bad value or a cross-field check is
    not about shape. Cached: the answer depends on the model and the key alone."""
    try:
        model.model_validate({key: "x"})
    except ValidationError as exc:
        at_key = [err["type"] for err in exc.errors() if err["loc"][:1] == (key,)]
        return not (at_key and all(kind in _SHAPE_ERRORS for kind in at_key))
    return True


def _unread_env_notes(environ: Mapping[str, str], data: Mapping[str, Any]) -> list[str]:
    """One note per ``MEFOR_*`` variable that LOOKS like a setting nothing will read (vault
    BACKLOG #2600). Never quotes a value. Every such variable but a section's name alone is one
    :func:`_reject_unknown_env_keys` lets through; that one it refuses too (the first shape below).

    For the rest, a WARNING and not a refusal, on purpose. A name the refusal passes names no section the
    environment can set, and the engine cannot list every such name: harnesses, scripts and an
    operator's own tooling use ``MEFOR_*`` names this module has never seen. A wrong guess here
    costs a log line; a wrong refusal would stop the start.

    At least two shapes are noted:

    * the name is a modelled section's name alone (:func:`_section_named_alone`), which
      :func:`_reject_unknown_env_keys` then refuses. It is noted as well, because
      :func:`load_settings` logs the notes before its key and variable refusals, so a refused file
      key does not hide it until the next start. A file that cannot be read or parsed is refused
      before any note is logged;
    * the name splits as ``MEFOR_<NEAR>_<KEY>`` where ``NEAR`` is no section, is close to one, and
      ``KEY`` is a real setting of that section or the rest of a :data:`_OUT_OF_BAND_ENV` name
      (``MEFOR_STOER_PATH``). ``NEAR`` is compared only with sections of as many ``_``-parts as it
      has. Without that, the test suite's own ``MEFOR_TEST_FORCE_AAD_BIND`` read ``TEST_FORCE`` as
      close to ``store``, and ``aad_bind`` is a setting there. Requiring a real key keeps out at
      least some other names that belong to other tools.

    Everything else is still dropped with no message: at least a name close to no section, and a
    name with a typo in BOTH parts. Closeness is :func:`difflib.get_close_matches` at its default
    cutoff, as :func:`_near_field` uses it."""
    models = _section_models()
    referenced = _env_secret_reference_names(data)
    by_parts: dict[int, list[str]] = {}
    for section in sorted(models):
        by_parts.setdefault(section.count("_") + 1, []).append(section)
    gone = set(_RELOCATED_TO_SECURITY) | set(_REMOVED_KEYS)
    notes: list[str] = []
    for name, rest in _unspared_env_names(environ, referenced):
        alone = _section_named_alone(rest, models)
        if alone is not None:
            notes.append(
                f"{_printable(name)} names the [{alone}] section and no setting in it, so "
                f"nothing reads it ({_how_to_set_in(alone)})"
            )
            continue
        tokens = rest.split("_")
        for cut in range(1, len(tokens)):
            near_part, key = "_".join(tokens[:cut]), "_".join(tokens[cut:])
            if near_part in models:
                # A real section with a key: the refusal above already judged this name.
                break
            near = difflib.get_close_matches(near_part, by_parts.get(cut, []), n=1)
            if not near:
                continue
            meant = f"{_ENV_PREFIX}{near[0].upper()}_{key.upper()}"
            field = models[near[0]].model_fields.get(key)
            # A key that moved to [security] or was removed is refused in that spelling, as
            # :func:`_near_env_name` knows, so it is no hint either.
            is_field = field is not None and (near[0], key) not in gone
            if near[0] in _SECTIONS and (
                (is_field and _env_can_hold(models[near[0]], key)) or meant in _OUT_OF_BAND_ENV
            ):
                hint = f"{meant}?"
            elif near[0] not in _SECTIONS and is_field:
                hint = (
                    f"[{near[0]}].{key}? That section has no environment layer; set it in the file"
                )
            elif is_field:
                # A real setting one string cannot fill: still noted, with the file as the fix.
                hint = f"[{near[0]}].{key}? It has no environment form; set it in the file"
            else:
                continue
            notes.append(
                f"{_printable(name)} names no config section, so nothing reads it "
                f"(did you mean {hint})"
            )
            break
    return notes


def _unread_env_lines(environ: Mapping[str, str], data: Mapping[str, Any]) -> list[str]:
    """:func:`_unread_env_notes` as the WARNING lines :func:`load_settings` logs."""
    return [
        f"environment variable {note}. It is NOT applied."
        for note in _unread_env_notes(environ, data)
    ]


def unread_env_warnings(
    settings: ServiceSettings, environ: Mapping[str, str] | None = None
) -> list[str]:
    """The unread-variable WARNING lines :func:`load_settings` logged for ``settings``, again.

    For ``serve``: it loads its settings before ``configure_logging`` runs, so those lines reached
    stderr only, never the log file or the off-box forwarder. It logs these once logging is
    configured, as it does the other pre-logging warnings (BACKLOG #1989). The secret-reference
    spare is read from ``settings``, which holds what ``data`` held at load."""
    environ = os.environ if environ is None else environ
    data: dict[str, dict[str, Any]] = {"secrets": {"provider": settings.secrets.provider}}
    for section, key in _SECRET_REFERENCE_KEYS:
        data.setdefault(section, {})[key] = getattr(getattr(settings, section), key)
    return _unread_env_lines(environ, data)


# --- ADR 0118: the [security] section desugars into the internal fields it replaces ----------------
# The loopback host set this section keys on is _LOOPBACK_HOSTS, defined beside `ApiSettings` above so
# `is_loopback` and the desugar refusal cannot disagree about what "off-box" means.

#: Legacy ``(section, key)`` → the ``[security]`` key that replaces it (ADR 0118). Setting any of these
#: in its old section (file OR ``MEFOR_<SECTION>_<KEY>`` env) is REJECTED at load — the posture switches
#: have a single canonical home. Plumbing keys NOT relocated (``[store].require_encryption``,
#: ``[retention].dead_letter_days``, ``[egress].allowed_*``, TLS cert paths, …) stay accepted.
_RELOCATED_TO_SECURITY: dict[tuple[str, str], str] = {
    ("api", "host"): "local_access_only / listen_address",
    ("api", "serve_ui"): "serve_web_console",
    ("api", "public_origin"): "web_console_public_address",
    ("store", "allow_unencrypted_phi"): "allow_unencrypted_phi",
    ("auth", "require_mfa"): "require_mfa",
    ("auth", "require_mfa_scope"): "require_mfa_scope",
    ("auth", "session_idle_timeout_minutes"): "sign_out_after_idle_minutes",
    ("auth", "session_absolute_hours"): "max_session_hours",
    ("egress", "deny_by_default"): "block_unlisted_outbound",
    ("retention", "messages_days"): "delete_message_bodies_after_days",
    ("retention", "allow_unbounded_phi"): "allow_keeping_phi_indefinitely",
    ("diagnostics", "audit_all_authz"): "audit_all_authorization_decisions",
    ("ai", "production"): "production_instance",
}

#: ``(section, key)`` → why it is REFUSED, for a key that was **removed** rather than relocated. A
#: relocated key has somewhere to go and :data:`_RELOCATED_TO_SECURITY` says where; these have
#: nowhere, so the message has to carry the decision instead of a forwarding address.
#:
#: Both spellings of the retired data-class lever are here (BACKLOG #1279). Refusing rather than
#: ignoring matters more for a REMOVED posture switch than for a misspelled one: an operator whose
#: config says ``handles_real_patient_data = false`` believes nineteen gates are off. Ignoring the key
#: would start the engine with all nineteen ON, which is the safe direction but a silent contradiction
#: of what their config says — and the next person to read that file would draw the wrong conclusion
#: about what the running instance is doing.
_REMOVED_KEYS: dict[tuple[str, str], str] = {
    ("security", "handles_real_patient_data"): (
        "every instance now carries patient data, so there is no data-class declaration to make "
        "(BACKLOG #1279). The PHI gates this used to relax as a group each have their own switch — "
        "[security].allow_unencrypted_phi, block_unlisted_outbound, allow_keeping_phi_indefinitely, "
        "allow_single_factor_admin_when_exposed, allow_unverified_alert_smtp_tls, "
        "[alerts].security_notifications_required, a per-connection cleartext_accepted, "
        "tls_hop_attested or tls_revocation_attested (each with its reason), the process-wide "
        "MEFOR_TLS_REVOCATION_ATTESTED, or the [security].enforcement dial. Relax the one you mean"
    ),
    ("ai", "data_class"): (
        "the data class was removed, not relocated: every instance now carries patient data "
        "(BACKLOG #1279). [ai].data_class had already moved to "
        "[security].handles_real_patient_data under ADR 0118, and that key is retired too"
    ),
    # BACKLOG #2000. It was loader plumbing that an operator could also set, and setting it changed
    # startup while [security] reported no choice. `serve` now reads the same fact from what
    # [security] was given (SecuritySettings.serve_web_console_explicit), so nothing writes this key.
    ("api", "serve_ui_explicit"): (
        "it was an internal marker the loader set, never an operator setting (BACKLOG #2000). "
        "To request the web console explicitly, set [security].serve_web_console"
    ),
    # Vault BACKLOG #2719. Named here rather than left to the unknown-key refusal, because that one
    # offers the nearest spelling, and for this key the nearest is `require_mfa`: an operator following
    # the hint would swap one loosening for another.
    ("security", "require_sign_in"): (
        "`serve` always requires sign-in, on every bind, and this switch was removed rather than "
        "relocated (vault BACKLOG #2719). On a store with no Administrator yet, create the first "
        "one with `messagefoundry provision-admin`"
    ),
    # Vault BACKLOG #2719. It had moved to [security].require_sign_in under ADR 0118, and that key is
    # gone too, so the relocation notice would have named a key that no longer exists.
    ("auth", "enabled"): (
        "`serve` always requires sign-in, and the switch that turned it off was removed (vault "
        "BACKLOG #2719). ADR 0118 had relocated it to [security].require_sign_in, and that key is "
        "retired too"
    ),
    # Vault BACKLOG #3533 item 1. Named here so a config that still sets it is refused with the
    # decision, rather than offered a spelling suggestion or loaded with the key dropped.
    ("auth", "ad_allow_insecure_ldap"): (
        "a plain ldap:// AD bind would send the service-account and user passwords in cleartext, "
        "so it is refused at every posture, with no escape, as verify-off LDAPS is (vault BACKLOG "
        "#3533). Point ad_server at an ldaps:// address, and pin an internal CA with "
        "ad_tls_ca_cert_file if the directory needs one"
    ),
    # BACKLOG #2090 (ADR 0066 §12): `false` could only start the mode that deadlocks.
    ("pipeline", "require_rcsi_for_pooled"): (
        "a SQL Server store no longer opens with READ_COMMITTED_SNAPSHOT off. The pooled start "
        "check also always fails closed, so this key has nothing left to relax (BACKLOG #2090, "
        "ADR 0066 section 12). To run pooled on SQL Server, turn READ_COMMITTED_SNAPSHOT on for "
        "the database"
    ),
    # BACKLOG #5965 (owner ruling 2026-11-25). Named here so a config still setting it, true or
    # false, is refused with the route to use rather than loaded with the key dropped.
    ("dr", "activate"): (
        "a DR box always starts passive, and the only way to bring it up under the DR "
        "run-profile is POST /dr/activate, to be run only once you have confirmed the primary is "
        "not serving; it verifies the cold seed, runs the takeover hook "
        "if one is set, and writes the dr.activate audit row; the startup latch skipped all three "
        "(BACKLOG #5965)"
    ),
}


#: What an embedder who passed a removed key in code most likely wanted, where that differs from
#: what an operator wanted. Added only to the refusal a section built directly gives: `serve` cannot
#: reach the open mode, so the loader's message does not offer it.
_REMOVED_KEY_BUILT_DIRECTLY_HINT: dict[tuple[str, str], str] = {
    ("auth", "enabled"): (
        "For an app with no sign-in, pass the app factory allow_no_auth=True and no auth settings"
    ),
}


def _removed_key_message(
    section: str, key: str, reason: str, *, built_directly: bool = False
) -> str:
    """The refusal for a removed key: the decision (``reason``), then how to remove the key.

    The removal step depends on where the key came from (vault BACKLOG #3216). The loader reads a
    file and the environment, so it names both. A section built directly reads no environment:
    code passed the key (the loader's own ``cli`` overrides count as code), or at least
    ``security show`` and ``security set`` passed it from the file's table. Its refusal names no
    variable, and makes no claim that none set the key (vault BACKLOG #3350): ``security show``
    prints it for a key in the file while the service's environment may set the same key too."""
    if built_directly:
        fix = f"Remove `{key}` from the arguments or the file table the section was built from"
        if hint := _REMOVED_KEY_BUILT_DIRECTLY_HINT.get((section, key)):
            fix = f"{fix}. {hint}"
    else:
        fix = (
            f"Remove `{key}` from the config file, or unset "
            f"{_ENV_PREFIX}{section.upper()}_{key.upper()} if the environment sets it"
        )
    return (
        f"[{section}].{key} was REMOVED and is no longer accepted: {reason}. {fix} "
        "(see docs/CONFIGURATION.md)."
    )


@functools.cache
def _removed_keys_for(model: type[BaseModel]) -> dict[str, str]:
    """``key -> refusal`` for the :data:`_REMOVED_KEYS` of the section(s) ``model`` validates.

    Read through :func:`_section_models`, so a section gains the model-level refusal by being
    listed in ``_REMOVED_KEYS`` and nothing else, and a subclass of a section inherits its
    refusals. Called only when a model is built, never at import, so every name it reads exists by
    then. A section built at module level anywhere above this function would raise ``NameError``."""
    sections = {name for name, m in _section_models().items() if issubclass(model, m)}
    return {
        key: _removed_key_message(section, key, reason, built_directly=True)
        for (section, key), reason in _REMOVED_KEYS.items()
        if section in sections
    }


#: ``[security]`` key → ``(section, field)`` for the switches that map 1:1 onto a settable internal field.
#: The non-1:1 switches (network host, at-rest encryption, the posture lever, require_encryption_for_remote)
#: are handled explicitly in :func:`_desugar_security`.
_SECURITY_PASSTHROUGH: tuple[tuple[str, str, str], ...] = (
    ("serve_web_console", "api", "serve_ui"),
    ("require_mfa", "auth", "require_mfa"),
    ("require_mfa_scope", "auth", "require_mfa_scope"),
    ("sign_out_after_idle_minutes", "auth", "session_idle_timeout_minutes"),
    ("max_session_hours", "auth", "session_absolute_hours"),
    ("block_unlisted_outbound", "egress", "deny_by_default"),
    ("delete_message_bodies_after_days", "retention", "messages_days"),
    ("allow_keeping_phi_indefinitely", "retention", "allow_unbounded_phi"),
    ("audit_all_authorization_decisions", "diagnostics", "audit_all_authz"),
    ("production_instance", "ai", "production"),
)


def _reject_relocated_keys(data: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` if a relocated posture key is set in its OLD section (ADR 0118 AC-1). The
    switch moved to ``[security]``; accepting it in two places would defeat the single-canonical-home
    goal and could silently disagree with ``[security]``. Checked against file+env (not CLI plumbing).

    Also refuses the keys in :data:`_REMOVED_KEYS`, which went away entirely rather than moving. That
    arm runs FIRST: ``[security].handles_real_patient_data`` is no longer a model field, so without it
    the generic unknown-key refusal in :func:`_desugar_security` would fire and offer a spelling
    suggestion for a key that is not misspelled."""
    for (section, key), reason in _REMOVED_KEYS.items():
        sect = data.get(section)
        if isinstance(sect, dict) and key in sect:
            raise ValueError(_removed_key_message(section, key, reason))
    for (section, key), replacement in _RELOCATED_TO_SECURITY.items():
        sect = data.get(section)
        if isinstance(sect, dict) and key in sect:
            raise ValueError(
                f"[{section}].{key} moved to [security].{replacement} (ADR 0118) and is no longer "
                f"accepted; set [security].{replacement} instead (see docs/CONFIGURATION.md)."
            )


def _desugar_security(data: dict[str, dict[str, Any]]) -> None:
    """Populate the internal section fields from ``[security]`` (ADR 0118). **Presence-gated**: only an
    EXPLICITLY-set switch is written through, so an absent switch leaves the internal default (and the
    posture-aware serve-gate flips: retention auto-bound, egress deny-by-default, keyless-PHI refusal)
    intact — an absent ``[security]`` is byte-identical to pre-ADR-0118. Runs AFTER
    :func:`_reject_relocated_keys` and BEFORE the CLI merge, so ``--host``/``--db`` still win. Note:
    ``require_encryption_for_remote`` maps to no field — the serve gate reads it directly."""
    raw = data.get("security")
    if not isinstance(raw, dict):
        return

    # Pydantic sections are extra="ignore", so an UNKNOWN [security] key would load clean, do nothing,
    # and say nothing. For posture switches that is a silent fail-open: mistype `block_unlisted_outbound`
    # or set a switch that does not exist yet (a key backported from newer docs), and the operator
    # believes a control is on while the engine applies its permissive default.
    #
    # This arm REFUSES where it used to warn (owner ruling, 2026-08-16: "refuse unknown keys"). The
    # reasoning it replaces is recorded here rather than deleted, so a future reader can see the decision
    # instead of re-deriving the old one: warning was chosen because an unknown key might be a
    # forward-compatible config shared across an estate mid-upgrade, where refusing would turn a harmless
    # typo into a failed start on every host at once. That argument assumed an INSTALLED ESTATE. There is
    # none — zero deployments, zero adopters (CLAUDE.md §0) — so the cost it guarded against is zero
    # today, while the fail-open it accepted in exchange is real on the first deployment. If an estate
    # ever exists, the answer is a documented upgrade path, not a return to silence: zero deployments
    # removes the migration cost, it does not make the refusal optional.
    #
    # _reject_unknown_file_keys covers the FILE for every section including this one; this arm stays
    # because it also sees ENV-delivered [security] keys, which the file check cannot. Safe here
    # specifically: every MEFOR_SECURITY_* variable in the tree maps to a real field, so unlike
    # [store]/[secrets]/[tls] there is no out-of-band env variable for it to collide with.
    unknown = sorted(set(raw) - set(SecuritySettings.model_fields))
    if unknown:
        raise ValueError(
            f"unrecognized config key(s): "
            f"{_unknown_key_report([('security', k, _near_field(SecuritySettings, k)) for k in unknown])}. An "
            "unrecognized posture switch is REFUSED, not ignored — ignoring it would leave the operator "
            "believing a control is in effect while the engine applies its permissive default. Check the "
            "spelling against docs/CONFIGURATION.md; a switch that MOVED sections is reported by name "
            "instead."
        )

    # Validate through the model so env-delivered STRINGS are coerced properly ("false" → False, not the
    # truthy non-empty string) and ``model_fields_set`` tells us which switches were EXPLICITLY provided
    # (presence-gating). A malformed [security] value fails loud here, exactly like any other section.
    sec = SecuritySettings.model_validate(raw)
    provided = sec.model_fields_set

    def _set(section: str, key: str, value: Any) -> None:
        data.setdefault(section, {})[key] = value

    for skey, section, field in _SECURITY_PASSTHROUGH:
        if skey in provided:
            _set(section, field, getattr(sec, skey))

    # Network host: local_access_only forces loopback; a contradictory non-loopback listen_address with
    # local_access_only=true REFUSES (AC-3) rather than silently overriding.
    if "local_access_only" in provided or "listen_address" in provided:
        if sec.local_access_only and sec.listen_address not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"[security].local_access_only=true but [security].listen_address={sec.listen_address!r} "
                "is not a loopback address (127.0.0.1/localhost/::1). Set local_access_only=false to "
                "bind it off-box (TLS required), or use a loopback listen_address."
            )
        _set("api", "host", "127.0.0.1" if sec.local_access_only else sec.listen_address)

    # Web-console external origin (empty string = unset → None, matching [api].public_origin).
    if "web_console_public_address" in provided:
        origin = sec.web_console_public_address.strip()
        _set("api", "public_origin", origin or None)

    # At-rest encryption: encrypt_stored_data=false OR allow_unencrypted_phi=true both set the
    # audited opt-out from the keyless-PHI refusal. Under [security].enforcement = enforce the opt-out
    # also needs allow_unencrypted_phi_under_strict_enforcement (ADR 0140; keyless_opt_out_refusal).
    # [store].require_encryption (which refuses a keyless start even past that opt-out) is plumbing
    # that stays put and still wins.
    if "encrypt_stored_data" in provided or "allow_unencrypted_phi" in provided:
        _set(
            "store",
            "allow_unencrypted_phi",
            sec.allow_unencrypted_phi or not sec.encrypt_stored_data,
        )

    # The master posture lever USED TO BE DESUGARED HERE, into [ai].data_class. Both keys are retired
    # (BACKLOG #1279) and `_reject_relocated_keys` refuses either spelling before this runs, so there
    # is nothing left to translate. The production tier still passes through `_SECURITY_PASSTHROUGH`.


def _reconcile_effective_bind(settings: ServiceSettings) -> None:
    """Fold the EFFECTIVE API bind back into the ``[security]`` view, in the loosening direction only
    (BACKLOG #1852).

    :func:`_desugar_security` writes ``[security]`` down into ``[api].host`` and runs BEFORE the CLI
    merge so ``serve --host`` still wins. That ordering is deliberate and stays, but it leaves the two
    views disagreeing: ``--host 0.0.0.0`` moves the socket off-box while ``[security]`` still reads
    ``local_access_only = true``. Nothing reported that. :func:`security_loosenings` reads the raw
    ``[security]`` model, so BOTH the ``local_access_only`` entry and the exposure-gated
    ``allowed_client_networks`` entry stayed silent. The serve-time loosening warning,
    ``GET /security/posture`` and the web console's "Local access only" row all said the engine was
    loopback-only while it was listening on every interface. The exposed-bind TLS gate in ``__main__``
    was never fooled (it reads :attr:`ApiSettings.is_loopback`); only the REPORTING was.

    Reconciling here, on the validated object, reuses that same ``is_loopback`` predicate, so the gate
    and the posture view share one definition of "off-box" and cannot drift apart again. It also fixes
    every consumer at once without adding a parameter to the loosening registry. That parameter would
    be wrong for ``messagefoundry security show`` anyway, where the declared reading IS the effective
    one because there is no CLI bind to reconcile against. This is the same move ``serve`` already
    makes for the egress and retention flips (ADR 0118), one layer earlier.

    A FREE FUNCTION AND NOT A ``ServiceSettings`` AFTER-VALIDATOR, deliberately. The two cross-section
    validators on that model REFUSE a contradiction; they do not rewrite a field, and a mutating one
    beside them would read as the same kind of rule. More to the point, this fold is a LOADER concern:
    what it reconciles against is the CLI-over-file precedence :func:`load_settings` owns, and a
    ``ServiceSettings`` a caller builds by hand has no CLI layer for it to be about. A validator would
    not even be the stronger guarantee it looks like, since ``model_copy(update=...)`` re-runs none.

    ``is_loopback`` is a three-host string match, so a bind on ``127.0.0.2`` (loopback on every
    supported platform) reconciles as EXPOSED. That over-reports, which is the safe direction, and it
    is byte-identical to what the serve TLS gate already does with the same host. Do not "fix" it into
    an :mod:`ipaddress` ``is_loopback`` call here: that would relax the TLS gate in the same move.

    **ONE-WAY, and that is the load-bearing part.** Reconcile only where the effective bind ADDS a
    loosening:

    * effective bind is NON-loopback: force ``local_access_only`` false and point ``listen_address``
      at the host actually bound (leaving it at ``127.0.0.1`` would make the model lie, since that
      field is documented as the address used once ``local_access_only`` is false);
    * effective bind IS loopback: change nothing. Never flip ``local_access_only`` back to true. An
      operator may declare ``local_access_only = false`` and leave ``listen_address`` at its loopback
      default; the declaration is still a deviation from the one shipped posture and the registry must
      keep reporting it. Suppressing a loosening the operator declared is the wrong direction, whatever
      the socket ended up bound to.
    """
    if settings.api.is_loopback:
        return
    settings.security.local_access_only = False
    settings.security.listen_address = settings.api.host


#: The most consecutive failed attempts NIST SP 800-63B lets a verifier allow on one account before
#: it acts (SP 800-63B-4 section 3.2.2, "Rate Limiting (Throttling)"; section 5.2.2 in the superseded
#: rev. 3 set the same number). Any ``[auth].lockout_threshold`` above the shipped default is named
#: by :func:`security_loosenings` (BACKLOG #1131); one above this ceiling also says it exceeds NIST,
#: because a large enough threshold never arms, which is the lockout turned off in all but name.
LOCKOUT_THRESHOLD_CEILING = 100


def _classify_proxy_entries(entries: Sequence[str]) -> tuple[list[str], list[str]]:
    """Labels for the ``[api].trusted_proxies`` networks that cover more than one address, as
    ``(whole_family, ranges)``. Each list keeps the input order across both families, and names each
    network once, under the first spelling given for it: ``10.0.0.0/08`` and ``::ffff:10.0.0.0/104``
    both name the network ``10.0.0.0/8`` does (BACKLOG #1131, #3393). A label is that first entry,
    plus any later, different spelling, as ``10.0.0.0/8 (also written as ::ffff:10.0.0.0/104)``:
    uvicorn trusts the network until every spelling is gone. So a label is an entry only when the
    network is spelled once.

    ``whole_family`` holds EVERY multi-address network of a family whose entries, together, cover
    every address of it, so a ``10.0.0.0/8`` beside ``0.0.0.0/0`` lands there too. Collapsed per
    family, so the two ``/1`` halves of ``0.0.0.0/0`` count as the whole. Each entry counts toward a
    family in each spelling :func:`uvicorn_trusted_hosts` hands uvicorn, the entry and its
    :func:`_other_spelling`, so ``0.0.0.0/0`` completes the IPv6 family for ranges covering the rest
    of ``::/0``. One rule goes past what uvicorn is handed: an IPv6 range holding the whole mapped
    block, such as ``::/80``, trusts the mapped hop of every IPv4 host, so it counts as all of IPv4.
    ``ranges`` holds the multi-address networks of every other family. A single-host entry is in
    neither.

    The cutoff is one address, not a size. Every host inside a trusted range may set its own
    ``X-Forwarded-For``, so a ``/31``, a ``/127`` or a small pool trusts a host that is not the
    proxy as surely as a ``/8`` does. Any cutoff above one would leave some range silent.

    Each entry is read by :func:`_parse_trusted_proxy`, the load's own reader, and one it refuses is
    skipped. The load refuses such an entry (BACKLOG #2488, #3042), so on a loaded config nothing is
    skipped."""
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    # Keyed by the network an entry names, so a respelling is not named twice. The value is every
    # distinct spelling, in list order (a dict as an ordered set), and the family whose collapse
    # decides the wording.
    named: dict[ipaddress.IPv4Network | ipaddress.IPv6Network, tuple[dict[str, None], int]] = {}
    for entry in entries:
        try:
            parsed = _parse_trusted_proxy(entry)
        except ValueError:
            continue
        # A host counts toward its family's collapse as its single-address network, in both
        # spellings uvicorn is handed: a mapped entry toward IPv4's as the range it names, so
        # ``::ffff:0:0/96`` is named as the whole family it trusts, and an IPv4 entry toward
        # IPv6's as its mapped twin (BACKLOG #3042, #3393).
        net = ipaddress.ip_network(parsed)
        for spelling in (net, _other_spelling(net)):
            if isinstance(spelling, ipaddress.IPv4Network):
                v4.append(spelling)
            elif isinstance(spelling, ipaddress.IPv6Network):
                v6.append(spelling)
        every_ipv4 = _trusts_every_ipv4_host(net)
        if every_ipv4:
            # The ``::/80`` rule the docstring names. For ``0.0.0.0/0`` and ``::ffff:0:0/96`` the
            # spellings above already added this, and a repeat changes no collapse.
            v4.append(ipaddress.IPv4Network("0.0.0.0/0"))
        meaning = _ipv4_meaning(net)
        if net.num_addresses > 1:
            # An entry that counts toward IPv4 is judged by IPv4's collapse alone. That loses
            # nothing: an IPv6 collapse covering every address covers the mapped block, and each
            # entry inside or around that block, or whose mapped twin is, added an IPv4 view
            # above, so IPv4 is whole too.
            family = 4 if every_ipv4 or isinstance(meaning, ipaddress.IPv4Network) else 6
            named.setdefault(meaning, ({}, family))[0].setdefault(entry)
    # collapse_addresses takes one family at a time, so each is collapsed on its own.
    covered = {
        version
        for version, collapsed in (
            (4, ipaddress.collapse_addresses(v4)),
            (6, ipaddress.collapse_addresses(v6)),
        )
        if any(n.prefixlen == 0 for n in collapsed)
    }
    whole_family: list[str] = []
    ranges: list[str] = []
    for spellings, family in named.values():
        first, *others = spellings
        also = f" (also written as {' and '.join(others)})" if others else ""
        (whole_family if family in covered else ranges).append(first + also)
    return whole_family, ranges


def _auth_default(field: str) -> Any:
    """The SHIPPED default of an ``[auth]`` field, read off the model rather than restated, so the
    loosening test below and the default it judges against cannot drift apart."""
    return AuthSettings.model_fields[field].default


def _auth_limit_loosenings(auth: AuthSettings) -> list[tuple[str, str]]:
    """The ``[auth]`` anti-automation limits, and the other numeric ``[auth]`` knobs that weaken a
    control (vault BACKLOG #2600 step 4), set LOOSER THAN THEIR SHIPPED DEFAULT, as
    ``(switch, risk)`` entries for :func:`security_loosenings`, which always calls this, since sign-in
    is always on (BACKLOG #1131; ASVS 6.1.1, 6.3.1, 2.3.2, and the 2.4.1, 2.4.2, 7.1.2 and 15.2.2 each
    field cites).

    **Why the default is the cutoff.** The first pass named only the values the code reads as OFF,
    and a vault re-read then measured near-off values that were just as off in effect and silent: a
    sign-in window of ``1e-6`` s admitted 10000 of 10000 attempts, and a count of ``1e9`` removed the
    ceiling. There is ONE shipped posture and an operator may only loosen from it, so the shipped
    default is the one cutoff that needs no invented number (Manager decision 2026-09-30). A value
    STRICTER than the default is never named, and the defaults name nothing.

    **The direction is read from each consumer, not from the name.**

    * ``SlidingWindowRateLimiter`` (at least the sign-in, ceremony, PHI-read, monitoring-read and
      admin-write limiters) treats a
      falsy count as "no limit on that dimension" and admits more as a count rises. It prunes every hit
      older than the window, so a SHORTER window admits more, and one of 0 or less prunes each hit
      before it is counted. The load refuses a negative count or window (BACKLOG #3293 for the
      admin-write count, #5318 for the sign-in and PHI-read ones, vault BACKLOG #1191 for the
      monitoring-read ones), so none reaches here. A NaN or infinite
      window never reaches this function: the load refuses it (vault BACKLOG #2466), since a NaN or
      ``+inf`` one never prunes. A ``min_interval_seconds`` of 0 turns the gap off, and a shorter gap
      admits a faster burst.
    * ``next_lockout_state`` ends a lock at now + ``lockout_minutes`` (shorter is looser; 0 or less
      ends it at once) and arms it at ``lockout_threshold`` failures (higher is looser; 0 or less locks
      on the first failure). An escalating lock doubles up to ``lockout_max_minutes`` (ADR 0197), so a
      lower ceiling is looser, and one equal to ``lockout_minutes`` turns the doubling off. A ceiling
      at the default or above is not named even when it equals ``lockout_minutes``: every lock then
      lasts at least as long as the default's longest.
    * ``_enforce_session_cap`` skips a ``max_sessions_per_user`` of 0, and a higher cap keeps more
      sessions live. The load refuses a negative cap (BACKLOG #5318).
    * ``FlowCache`` refuses a new federated flow once it holds ``oidc_flow_cache_max`` pending ones, so
      a higher cap holds more. The load refuses a cap below 1 (BACKLOG #5318), which refused every
      flow.

    A part of a limiter is named only while that limiter is built, as ``email_tls_verify`` sits under
    ``email_use_tls``: with the limiter off, a weak count or window changes nothing and would only
    repeat the off entry. A window of 0 or less likewise stands in for its counts.

    * The BACKLOG #2301 time floors (``admin_write_min_interval_seconds``,
      ``mfa_verify_min_elapsed_seconds``, ``oidc_callback_min_elapsed_seconds``) refuse an action that
      comes sooner than the floor and skip the check at 0 or less, so a floor below its default is
      looser and 0 is off. A higher floor is stricter, and is not named.
    * ``oidc_callback_floor_exempt_amr`` (BACKLOG #2388) skips the federated floor for a matching
      ``amr``, so any value listed is looser, named while that floor is on.
    * ``ad_connect_timeout`` and ``ad_receive_timeout`` (vault BACKLOG #2567) bound how long one
      directory call may hold a worker thread, so a value above its default is looser, named while
      AD is on. They are timeouts and not rate limits; they sit here because they are read the same
      way, against the shipped default. So is ``ad_group_search_deadline`` (vault BACKLOG #3696),
      the deadline the pages of the nested group search share.
    * ``step_up_max_age_seconds``, ``totp_skew_steps`` and ``initial_password_expiry_hours`` (vault
      BACKLOG #2600 step 4) are read the same way too. A step-up window or a temporary-password
      life above its default is looser, and so is any TOTP skew above the strict 0. A
      temporary-password life of 0 or less means no expiry, and is named as off. None is gated on
      another setting. The last two entries quote no configured value.

    The rest of step 4 reads the remaining numeric ``[auth]`` fields the same way, at least those
    below; ``tests/test_security_posture_defaults.py`` holds a census of every numeric field that
    reds on a new one. Each entry below is named in its looser direction only, and only while the
    code that reads it is built. A load-time bound is not treated as a gate where a value inside it
    is still looser.

    * ``mfa_recovery_code_count``: enrolment mints this many single-use codes, and any one passes
      the second factor, so more than the default is looser. 0 mints none, which is stricter. Not
      gated: any account may enrol TOTP. ``password_min_length``: ``PasswordPolicy`` refuses a
      password shorter than this, so a lower floor is looser, and 0 or less sets none, named as
      off. Not gated: sign-in is always on. Neither entry quotes the configured value.
    * ``session_idle_timeout_minutes`` and ``session_absolute_hours`` are the ``[security]``
      switches ``sign_out_after_idle_minutes`` and ``max_session_hours``, copied in by the desugar.
      Their ``[auth]`` spellings are refused at load, so the entries carry the ``[security]`` names.
      They are read off the ``[auth]`` copy, since this function is handed no ``[security]``. A
      caller whose two disagree reports the ``[auth]`` value, so it can miss a new loosening or
      keep one just removed. A caller that pairs a ``[security]`` with an ``[auth]`` from another
      read must copy the two in first, as ``messagefoundry security`` does (vault BACKLOG #2600).
      ``SessionRecord.is_live`` refuses a session idle past the first or older than the second (its
      expiry is stamped from it at sign-in), so a longer one is looser. A value below 1 is
      refused at load (BACKLOG #5772).
    * The directory reconciler's knobs, named while ``reconciler_configured`` holds:
      ``ad_session_recheck_seconds`` above its default (a pass runs less often; 0 is the off value
      :func:`security_loosenings` names), ``ad_session_recheck_strikes`` above its default
      (``plan_pass`` revokes only at that many failing passes in a row), and
      ``ad_session_recheck_max_users`` below its default (``select_candidates`` probes at most that
      many per pass, and the smaller sample is the breaker's denominator too). Each makes a
      revocation arrive later. The strike count delays every outcome in ``REVOKE_REASONS``, and a
      role or scope change on a present account revokes on the first pass.
      ``ad_reconcile_outage_passes`` above its default (BACKLOG #3709): the service pages a
      directory outage only once that many passes have read it unreachable, and each such pass
      revokes nothing, so the page about a revocation gap arrives later. The load bounds it to 2 to
      100, inside which a larger value is still looser. ``run - 1`` intervals after the first such
      pass is the least delay, not an estimate (each pass's own run adds to it), and the
      interval's entry says so too. The same value bounds one account the directory keeps failing
      for, at that many of up to its last ``ad_reconcile_unreached_window`` probes (BACKLOG #3100,
      #3709). A value other than 3 changes which failure patterns raise that page, and when. It
      does not simply delay it: a pattern that pages at one value may never page at another.
      ``ad_session_revoke_max`` and ``ad_session_revoke_max_fraction`` feed ``breaker_tripped``,
      which aborts a pass that would revoke more than both, and an aborted pass revokes nothing.
      Below the default a smaller wave of genuine revocations aborts, so that is named, as the 0
      interval is, while the breaker can trip at all (a budget above the cap). Above it the brake
      lets a wider wave through: more sessions end, none is kept, so it is stricter for revocation
      and costs availability, as a lock on the first failure does. BACKLOG #3085 refuses the dead
      1.0 share and warns of a budget at or below the cap.
    * The federated sign-in knobs, named while ``oidc_enabled`` holds. ``oidc_clock_skew_seconds``
      above its default accepts an expired id_token for longer and widens the step-up freshness
      test. ``oidc_jwks_ttl_seconds`` above its default keeps a withdrawn signing key verifying for
      longer. ``JwksCache`` also serves a cached key until it may fetch again, so an
      ``oidc_jwks_min_refetch_seconds`` above the DEFAULT TTL is named for the same reason; below
      its own default it weakens the bound on fetches an unknown key id can force, and 0
      removes it. ``oidc_flow_ttl_seconds`` above its default keeps a staged flow redeemable for
      longer, and ``oidc_max_age_seconds`` above its default accepts an older identity-provider
      sign-in.
    * ``oidc_session_max_hours`` is never named: the sign-in takes the minimum of it and the
      token's own expiry, so any value only ends a session sooner.

    ``[approvals].min_dwell_seconds``, the dual-control approval floor, is another time floor of the
    same kind. It lives in its own section, so :func:`_approvals_loosenings` names it, read the same
    way (BACKLOG #2489)."""
    out: list[tuple[str, str]] = []

    def _count(field: str, value: int, *, what: str, so: str, off: str | None) -> None:
        """A count limit: named at 0 where ``off`` says what 0 turns off, and above its default."""
        default = _auth_default(field)
        if off is not None and value == 0:
            out.append((field, off))
        elif value > default:
            out.append((field, f"{what} is {value}, above the default of {default}, so {so}"))

    def _floor_verdict(field: str, value: float) -> Literal["off", "looser"] | None:
        """A time floor refuses an action sooner than ``value`` seconds, so 0 or less is off and a
        value below the default is looser. A floor above the default refuses more: None.

        Returns a LITERAL, never the value, so a caller can pick its text without the configured
        number ever reaching that text (see the second-factor floor below)."""
        if value <= 0:
            return "off"
        if value < _auth_default(field):
            return "looser"
        return None

    def _floor(field: str, value: float, *, what: str, so: str, off: str) -> None:
        """A time floor whose configured value the entry quotes."""
        verdict = _floor_verdict(field, value)
        if verdict == "off":
            out.append((field, off))
        elif verdict == "looser":
            default = _auth_default(field)
            out.append(
                (
                    field,
                    f"{what} is {value:g} s, shorter than the default of {default:g} s, so {so}",
                )
            )

    def _window(
        field: str, value: float, *, what: str, off: str | None, counts: tuple[int, ...]
    ) -> bool:
        """A window: named at 0 or less where ``off`` says what that turns off, and below its
        default. Returns whether the window still counts anything, which gates its counts.

        ``counts`` are the counts the window paces. When every one is 0 (off), a short window
        changes nothing, so it is not named as looser; each off count is named on its own."""
        default = _auth_default(field)
        if off is not None and value <= 0:
            out.append((field, off))
            return False
        if value < default and any(counts):
            out.append(
                (
                    field,
                    f"{what} is {value:g} s, shorter than the default of {default:g} s, so each "
                    f"limit it paces admits its count once per {value:g} s instead of once per "
                    f"{default:g} s; a short enough window admits nearly every attempt, while the "
                    "limiter still reads as on",
                )
            )
        return True

    # --- the sign-in limiter. The same keys build the per-user CEREMONY limiter (_reauth_limiter),
    # which paces re-auth, password change and MFA enrolment, and the console's second-factor step
    # at sign-in (POST /ui/mfa).
    ceremonies = (
        "the per-user limit on credential ceremonies (re-auth, password change, MFA enrolment "
        "and the console's second-factor step at sign-in)"
    )
    if not auth.login_rate_limit_enabled:
        out.append(
            (
                "login_rate_limit_enabled",
                "sign-in has NO rate limit -- neither the per-address nor the all-clients "
                f"sign-in limiter is built, and nor is {ceremonies}, so the engine applies no "
                "attempt-rate limit to a password spray across many usernames",
            )
        )
    elif _window(
        "login_rate_limit_window_seconds",
        auth.login_rate_limit_window_seconds,
        what=(
            f"the window of the per-address and all-clients sign-in limits, and of {ceremonies},"
        ),
        off=(
            "the sign-in rate-limit window is zero, which ages every attempt out "
            "before it is counted -- neither the per-address nor the all-clients sign-in "
            f"limit holds, and nor does {ceremonies}, although login_rate_limit_enabled "
            "still reads as on"
        ),
        counts=(auth.login_rate_limit_per_ip, auth.login_rate_limit_global),
    ):
        _count(
            "login_rate_limit_per_ip",
            auth.login_rate_limit_per_ip,
            what="the per-address sign-in limit",
            so=(
                "one client address may make that many attempts per window before it is "
                f"refused; the same number sets {ceremonies}, so that is looser too"
            ),
            off=(
                "there is no per-address sign-in limit, so one client address may make as "
                "many attempts as the all-clients limit allows; the same number sets "
                f"{ceremonies}, so that is off too"
            ),
        )
        _count(
            "login_rate_limit_global",
            auth.login_rate_limit_global,
            what="the all-clients sign-in limit",
            so=(
                "a password spray spread across many client addresses may make that many "
                "attempts per window before any is refused"
            ),
            off=(
                "there is no all-clients sign-in limit, so the total rate of a password "
                "spray spread across many client addresses grows with the number of "
                "addresses the attacker controls"
            ),
        )

    # --- the account lockout, on the sign-in and the second-step counter alike.
    minutes = auth.lockout_minutes
    if minutes <= 0:
        out.append(
            (
                "lockout_minutes",
                "no account lock ever holds -- a lock set at lockout_threshold failures expires "
                "the moment it is set, on the sign-in and the second-step counter alike, so no "
                "run of wrong guesses at one account's password or second factor is ever "
                "refused by a lock",
            )
        )
    elif minutes < _auth_default("lockout_minutes"):
        out.append(
            (
                "lockout_minutes",
                f"an account lock lasts {minutes} minute(s), shorter than the default of "
                f"{_auth_default('lockout_minutes')}, on the sign-in and the second-step counter "
                "alike -- a run of wrong guesses at one account's password or second factor "
                "resumes sooner after each lock",
            )
        )
    threshold = auth.lockout_threshold
    if threshold > _auth_default("lockout_threshold"):
        nist = (
            f", and above the {LOCKOUT_THRESHOLD_CEILING} that NIST SP 800-63B allows"
            if threshold > LOCKOUT_THRESHOLD_CEILING
            else ""
        )
        out.append(
            (
                "lockout_threshold",
                f"no account lock is set before {threshold} consecutive failures, above the "
                f"default of {_auth_default('lockout_threshold')}{nist} -- that many wrong guesses "
                "at one account's password or second factor are checked before any lock is set, "
                "and a session may fail that many re-proofs before it is revoked",
            )
        )
    # With no lock holding, a ceiling on how long it grows changes nothing.
    ceiling = auth.lockout_max_minutes
    if minutes > 0 and ceiling < _auth_default("lockout_max_minutes"):
        if ceiling <= minutes:
            risk = (
                f"lock escalation is OFF: the ceiling equals lockout_minutes ({minutes}), so a "
                "repeated lock on one account never grows (ADR 0197), and every run of wrong "
                f"guesses waits the same {minutes}-minute lock"
            )
        else:
            risk = (
                f"an escalating lock stops doubling at {ceiling} minutes, below the default of "
                f"{_auth_default('lockout_max_minutes')} (ADR 0197), so the longest lock a run of "
                "repeated lock cycles on one account can reach is shorter than the default's"
            )
        out.append(("lockout_max_minutes", risk))

    # --- the PHI-read limiter (WP-8, ASVS 2.4.1): per account, over the PHI-read routes and views.
    # The all-users count ships OFF (0), so no value of it is looser than the default.
    if not auth.phi_read_rate_limit_enabled:
        out.append(
            (
                "phi_read_rate_limit_enabled",
                "PHI reads have NO rate limit -- a signed-in account may read message bodies and "
                "dead letters through the API and the console as fast as the engine answers, so "
                "a stolen session can harvest PHI at machine speed",
            )
        )
    elif _window(
        "phi_read_rate_limit_window_seconds",
        auth.phi_read_rate_limit_window_seconds,
        what="the PHI-read rate-limit window",
        off=(
            "the PHI-read rate-limit window is zero, which ages every read out before "
            "it is counted -- no PHI-read limit holds, although phi_read_rate_limit_enabled still "
            "reads as on"
        ),
        counts=(auth.phi_read_rate_limit_per_actor, auth.phi_read_rate_limit_global),
    ):
        _count(
            "phi_read_rate_limit_per_actor",
            auth.phi_read_rate_limit_per_actor,
            what="the per-account PHI-read limit",
            so=(
                "one signed-in account may make that many PHI reads per window before it is "
                "refused, and a stolen session harvests more PHI"
            ),
            off=(
                "there is no per-account PHI-read limit, so one signed-in account may read PHI "
                "as fast as the engine answers (only an all-users limit, if one is set, holds)"
            ),
        )

    # --- the monitoring-read limiter (vault BACKLOG #1191, ASVS 15.2.2): per actor, on the six
    # paced monitoring:read GETs. Its window cannot be 0 or less (gt=0 at load), and the
    # all-users count ships OFF (0), so neither has an off value to name.
    if not auth.monitoring_read_rate_limit_enabled:
        out.append(
            (
                "monitoring_read_rate_limit_enabled",
                "the six paced monitoring reads (the wiring graph, status, stats, metrics, "
                "metrics history and the connections dashboard) have NO pace on the JSON API -- "
                "one signed-in account may make the engine rebuild the graph and scan the store "
                "through them as fast as it answers",
            )
        )
    elif _window(
        "monitoring_read_rate_limit_window_seconds",
        auth.monitoring_read_rate_limit_window_seconds,
        what="the monitoring-read rate-limit window",
        off=None,
        counts=(auth.monitoring_read_rate_limit_per_actor, auth.monitoring_read_rate_limit_global),
    ):
        _count(
            "monitoring_read_rate_limit_per_actor",
            auth.monitoring_read_rate_limit_per_actor,
            what="the per-account monitoring-read limit",
            so=(
                "one signed-in account may make that many paced monitoring reads per "
                "window before it is refused"
            ),
            off=(
                "there is no per-account monitoring-read limit, so one signed-in account may "
                "drive the graph rebuild and the store scans through the six JSON routes as fast "
                "as the engine answers (only an all-users limit, if one is set, holds)"
            ),
        )

    # --- the admin-write limiter (BACKLOG #193 / #2301, ASVS 2.4.2): per actor, on every non-GET
    # sensitive action. Its window cannot be 0 or less (gt=0 at load), so it has no off value.
    if not auth.admin_write_rate_limit_enabled:
        out.append(
            (
                "admin_write_rate_limit_enabled",
                "state-changing admin actions (purge, replay, config deploy and reload, and every "
                "other non-GET sensitive action) have NO pacing -- neither the per-actor count nor "
                "the minimum gap holds, so a script holding a session may fire them as fast as the "
                "engine answers",
            )
        )
    else:
        _window(
            "admin_write_rate_limit_window_seconds",
            auth.admin_write_rate_limit_window_seconds,
            what="the admin-write rate-limit window",
            off=None,
            # Only the count reads the window: the gap is shorter than it (checked at load), so
            # the last write is never pruned before the gap is measured.
            counts=(auth.admin_write_rate_limit_per_actor,),
        )
        _count(
            "admin_write_rate_limit_per_actor",
            auth.admin_write_rate_limit_per_actor,
            what="the per-actor admin-write limit",
            so=(
                "one actor may make that many state-changing admin writes per window before it "
                "is refused"
            ),
            off=(
                "there is no per-actor admin-write count, so only the minimum gap paces a "
                "scripted run of purges, replays or config deploys"
            ),
        )
        _floor(
            "admin_write_min_interval_seconds",
            auth.admin_write_min_interval_seconds,
            what="the minimum gap between one actor's admin writes",
            so=(
                "a script may spend the per-actor count even faster than the default allows, and "
                "the default already sits just under the fastest keystroke-level write (0.16 s)"
            ),
            off=(
                "there is no minimum gap between one actor's admin writes, so the whole "
                "per-actor count may be spent back to back at machine speed"
            ),
        )

    # --- the second-factor time floor (BACKLOG #2301, ASVS 2.4.2): _second_factor_too_early refuses
    # a code or passkey that completes an MFA-pending session sooner than this after sign-in, and
    # skips the check at 0 or less. It applies to any account with a factor, whether or not
    # [security].require_mfa is on, so it is named whatever require_mfa says.
    #
    # Its entry does NOT quote the configured value, unlike every other floor here. CodeQL's
    # py/clear-text-logging-sensitive-data reads an attribute named mfa_* as a password source, and
    # these entries reach the serve WARNING and `security show` stdout, so quoting the number raised
    # two alerts on PR 1842. The value only picks a literal verdict (_floor_verdict), which carries
    # no data from it. The operator loses nothing they did not set themselves. ADR 0034's 2026-10-03
    # amendment states the wider rule once, for this note and the two below that cite it.
    step_field = "mfa_verify_min_elapsed_seconds"
    step_verdict = _floor_verdict(step_field, auth.mfa_verify_min_elapsed_seconds)
    if step_verdict == "off":
        out.append(
            (
                step_field,
                "there is no least time between sign-in and the second factor, so a script "
                "holding a password may complete the second step with a relayed or scripted code "
                "at once",
            )
        )
    elif step_verdict == "looser":
        out.append(
            (
                step_field,
                "the least time between sign-in and the second factor is shorter than the "
                f"default of {_auth_default(step_field):g} s, so a script holding a password may "
                "complete the second step with a relayed or scripted code sooner after sign-in "
                "than a person could take in the prompt and answer it",
            )
        )

    # --- the federated callback floor (BACKLOG #2301, ASVS 2.4.2): _oidc_callback_too_early refuses
    # a callback sooner than this after its flow started, and skips the check at 0 or less. The
    # flows exist only with OIDC on.
    if auth.oidc_enabled:
        _floor(
            "oidc_callback_min_elapsed_seconds",
            auth.oidc_callback_min_elapsed_seconds,
            what="the least time between a federated sign-in's start and its callback",
            so=(
                "a scripted flow may complete sooner after it starts than a person could answer "
                "the identity provider's prompt"
            ),
            off=(
                "there is no least time between a federated sign-in's start and its callback, "
                "so a scripted flow may complete at machine speed"
            ),
        )
        # BACKLOG #2388: the amr exemption from that floor. Named only while the floor is on, as a
        # part of a limiter is named only while the limiter is built. The text quotes no value.
        exempt = auth.oidc_callback_floor_exempt_amr
        if any(v.strip() for v in exempt) and (auth.oidc_callback_min_elapsed_seconds > 0):
            out.append(
                (
                    "oidc_callback_floor_exempt_amr",
                    "a federated callback whose verified amr names one of these values skips the "
                    "least time between its start and its callback, so such a sign-in or step-up "
                    "may complete at machine speed. The amr proves a device or a stored credential "
                    "answered the identity provider, not that a person acted",
                )
            )

    # --- concurrent sessions (ASVS 7.1.2). 0 means unlimited; the load refuses a negative cap.
    sessions = auth.max_sessions_per_user
    _count(
        "max_sessions_per_user",
        sessions,
        what="the per-user cap on live sessions",
        so=(
            "a user may hold that many sessions at once before the oldest is revoked, and more "
            "stolen or forgotten sessions stay live beside the owner's"
        ),
        off=(
            f"a user may hold any number of live sessions at once ({sessions} means unlimited) "
            "-- signing in again never revokes an old one, so a stolen or forgotten session "
            "stays live beside the owner's"
        ),
    )

    # --- the federated sign-in flow cache. Built only with OIDC on. It refuses at the cap, and the
    # load refuses a cap below 1, so only a cap above the default is looser.
    if auth.oidc_enabled:
        _count(
            "oidc_flow_cache_max",
            auth.oidc_flow_cache_max,
            what="the engine-wide cap on pending federated sign-in flows",
            so=(
                "a flood of abandoned login starts holds that many flows in memory before a new "
                "one is refused, and only the per-address cap bounds it below that"
            ),
            off=None,
        )

    # --- the directory timeouts (vault BACKLOG #2567, ASVS 13.1.3). LdapAuthenticator hands them to
    # every ldap3 Server and Connection, and each directory call runs in a worker thread until it
    # answers or times out. A longer timeout holds that thread longer, so only a value above the
    # default is looser. The load refuses 0, a negative, inf and NaN, so there is no off value.
    # Named only with AD on, as ad_session_recheck_seconds is: with no directory nothing reads them.
    if auth.ad_enabled:
        stalled = (
            "a directory call (at least a sign-in, a step-up and a session recheck) to a domain "
            "controller that has stopped answering holds a worker thread longer before it fails"
        )
        for field, what, so in (
            ("ad_connect_timeout", "the LDAP connect timeout", stalled),
            # auth/ldap.py hands ldap3 this value rounded UP to a whole second.
            (
                "ad_receive_timeout",
                "the LDAP response-read timeout (applied rounded up to a whole second)",
                stalled,
            ),
            # Vault BACKLOG #3696. Each page is still bounded by ad_receive_timeout, so this one
            # holds the thread only while a slow directory keeps answering.
            (
                "ad_group_search_deadline",
                "the nested group search's overall deadline",
                "the paged group search of a directory call (at least a sign-in, a step-up and "
                "a session recheck), against a domain controller that keeps answering slowly, "
                "holds a worker thread longer before it is refused",
            ),
        ):
            if field == "ad_group_search_deadline" and not (
                auth.ad_use_nested_groups and auth.ad_group_search_base
            ):
                continue  # no paged group search runs, so nothing reads it
            value, default = getattr(auth, field), _auth_default(field)
            if value > default:
                out.append(
                    (
                        field,
                        # repr round-trips, so a value one step past the default never prints as it.
                        f"{what} is {value!r} s, above the default of {default:g} s, so {so} -- "
                        "stalled calls then tie up the thread pool that sign-in shares for longer",
                    )
                )

    # --- the three numeric [auth] knobs vault BACKLOG #2600 step 4 names. None is a rate limit;
    # they sit here because each is read the same way, against the shipped default. None is gated:
    # sign-in is always on, a local account may hold a TOTP factor whatever require_mfa says, and
    # an administrator may issue a temporary password on any instance.

    # has_recent_step_up passes a session that re-verified within this many seconds, and
    # _grant_action_step_up ends an action-bound grant this long after it is minted. Longer is looser.
    # 0 or less passes no session and ends every grant at once, which is stricter: not named. The
    # check reads the wall clock, so a backward clock step can pass a session briefly even at 0.
    window, default_window = auth.step_up_max_age_seconds, _auth_default("step_up_max_age_seconds")
    if window > default_window:
        out.append(
            (
                "step_up_max_age_seconds",
                f"the step-up window is {window} s, longer than the default of {default_window} s, "
                "so a session that re-verified its credential (a local sign-in can count) may run "
                "sensitive operations for longer before it is asked again, and an action-bound "
                "proof that was minted and not used stays usable for as long",
            )
        )

    # verify_totp_step accepts the current 30 s step alone at 0, and the load refuses anything
    # outside 0..2, so any value above the default widens the window in which a captured code is
    # accepted. The entry quotes no configured value: totp_* and *password* are names the
    # clear-text-logging query reads as secret sources (ADR 0034's 2026-10-03 amendment), so each
    # value below only picks a literal.
    if auth.totp_skew_steps > _auth_default("totp_skew_steps"):
        out.append(
            (
                "totp_skew_steps",
                "a TOTP code is accepted outside its own 30 s step (the default accepts the "
                "current step only), so a code captured in transit stays usable for at least one "
                "more step than the default allows",
            )
        )

    # initial_credential_deadline returns no deadline at 0 or less, so a temporary password an
    # administrator issued never expires and its reminder never runs. A longer life is looser too.
    expiry_field = "initial_password_expiry_hours"
    if auth.initial_password_expiry_hours <= 0:
        out.append(
            (
                expiry_field,
                "a temporary password an administrator issued NEVER expires, so an unclaimed one "
                "admits whoever learns it for as long as the account exists, and what it permits "
                "includes setting the account's password. No reminder about it is sent either",
            )
        )
    elif auth.initial_password_expiry_hours > _auth_default(expiry_field):
        out.append(
            (
                expiry_field,
                "a temporary password an administrator issued lasts longer than the default of "
                f"{_auth_default(expiry_field)} hours, so an unclaimed one admits whoever learns "
                "it for longer, and what it permits includes setting the account's password",
            )
        )

    # --- the rest of vault BACKLOG #2600 step 4. Each is named in its looser direction only, against
    # the shipped default, and only while the code that reads it is built. The docstring says how
    # each direction was read.

    # Recovery codes are minted at TOTP enrolment, which any account may do. Each one passes the
    # second factor on its own. Neither entry quotes the configured value: mfa_* and *password* are
    # names the clear-text-logging query reads as secret sources (ADR 0034's 2026-10-03 amendment).
    if auth.mfa_recovery_code_count > _auth_default("mfa_recovery_code_count"):
        out.append(
            (
                "mfa_recovery_code_count",
                "more single-use recovery codes are minted at enrolment than the default of "
                f"{_auth_default('mfa_recovery_code_count')}, and any one of them passes the second "
                "factor alone, so a copied or photographed list carries more ways past it and a "
                "guess has more codes to match. Each recovery-code attempt also runs one "
                "password-hash check per code the setting allows, so each costs more",
            )
        )
    # A floor of the time floors' shape, so _floor_verdict reads it and the value picks a literal.
    length_verdict = _floor_verdict("password_min_length", auth.password_min_length)
    if length_verdict == "off":
        out.append(
            (
                "password_min_length",
                "a local password has NO length floor when it is set, so even an empty one passes "
                "the length check, and only the other screens stand in its way",
            )
        )
    elif length_verdict == "looser":
        out.append(
            (
                "password_min_length",
                "a local password may be shorter than the default of "
                f"{_auth_default('password_min_length')} characters when it is set, so a "
                "guessing attack has fewer candidates to try",
            )
        )

    # The [security] session limits. They desugar into these two [auth] fields, whose own spellings
    # the load refuses, so each entry carries the [security] name an operator sets. A value below 1
    # is refused at load (BACKLOG #5772). Read off the [auth] copy; the docstring names the caller
    # that pays for it.
    for switch, field, unit in (
        ("sign_out_after_idle_minutes", "session_idle_timeout_minutes", "minute(s)"),
        ("max_session_hours", "session_absolute_hours", "hour(s)"),
    ):
        value, default = getattr(auth, field), _auth_default(field)
        if value > default:
            out.append(
                (
                    switch,
                    f"[security].{switch} is {value} {unit}, above the default of {default}, so a "
                    "session left open or taken over stays usable for longer before it is signed "
                    "out",
                )
            )

    # The directory session reconciler, named only while it runs: with AD off, or its interval at 0,
    # nothing reads these, and security_loosenings names the 0 interval itself.
    if auth.reconciler_configured:
        late = (
            "a directory account that was disabled or deleted, or whose groups changed, keeps its "
            "live engine sessions for longer before they are revoked"
        )
        interval = auth.ad_session_recheck_seconds
        # A directory outage pages on the pass that brings the count of passes reading it unreachable
        # to this many (BACKLOG #3709), and every such pass revokes nothing. Passes are an interval
        # apart plus each pass's own run, and a pass that asks nothing, or whose every probe failed
        # or faulted with one fault at least (``probe_fault``), neither counts nor ends the run. So
        # (run - 1) intervals after the first such pass is the least time to the page, never its
        # estimate.
        run = auth.ad_reconcile_outage_passes
        window = auth.ad_reconcile_unreached_window
        floor = (
            f"at least {run} passes that read it unreachable, no sooner than "
            f"{(run - 1) * interval} s after the first of them"
        )
        if interval > _auth_default("ad_session_recheck_seconds"):
            out.append(
                (
                    "ad_session_recheck_seconds",
                    f"the directory reconciler runs every {interval} s, less often than the "
                    f"default of {_auth_default('ad_session_recheck_seconds')} s, so {late}. The "
                    f"interval also delays the page about a directory outage, which comes after "
                    f"{floor}, and the page about one account the directory keeps failing for, "
                    f"which comes once {run} of up to that account's last {window} probes "
                    f"fail, at least {(run - 1) * interval} s after its first such probe. The "
                    "longer interval spaces that account's probes further apart, which changes "
                    "which failures that vary over time raise that page, and when, and a failure "
                    "bounded in time can end before it pages at all",
                )
            )
        if run > _auth_default("ad_reconcile_outage_passes"):
            out.append(
                (
                    "ad_reconcile_outage_passes",
                    "the reconciler revokes nothing while the directory is unreachable, and the "
                    "page about that outage waits for more passes than the default of "
                    f"{_auth_default('ad_reconcile_outage_passes')}: it comes after {floor} at the "
                    "configured interval. Until it does, a directory account disabled or deleted "
                    "meanwhile keeps its live engine sessions with only a WARNING and an audit row "
                    "per pass to show for it. The same count bounds one account the directory "
                    f"keeps failing for, at {run} of up to its last {window} probes. A value "
                    "other than the default changes which failure patterns raise that page, and "
                    "when. It does not simply delay it: a pattern that pages at one value may "
                    "never page at another",
                )
            )
        strikes = auth.ad_session_recheck_strikes
        if strikes > _auth_default("ad_session_recheck_strikes"):
            out.append(
                (
                    "ad_session_recheck_strikes",
                    f"the reconciler revokes only after {strikes} passes in a row find an account "
                    "it would revoke for (at least one absent, disabled, or whose account control "
                    "it cannot read), more than the default of "
                    f"{_auth_default('ad_session_recheck_strikes')}, so such an account keeps its "
                    "live engine sessions for longer before they are revoked",
                )
            )
        if auth.ad_session_recheck_max_users < _auth_default("ad_session_recheck_max_users"):
            out.append(
                (
                    "ad_session_recheck_max_users",
                    "a reconciler pass probes fewer accounts than the default of "
                    f"{_auth_default('ad_session_recheck_max_users')}, so a larger estate takes "
                    f"more passes to cover, and {late}. The smaller sample is also the breaker's "
                    "denominator, so a smaller wave of revocations aborts the pass. In an estate "
                    "larger than the sample each account is probed less often, which changes "
                    "which failures that vary over time raise the page about one account the "
                    "directory keeps failing for, and when, since it counts that account's "
                    "probes, and a failure bounded in time can end before it pages at all",
                )
            )
        brake = (
            "so a smaller wave of revocations the directory calls for (offboarded accounts, "
            "demotions) aborts the whole pass, which revokes nothing and keeps aborting while "
            "those accounts stay as they are (each abort is logged and audited)"
        )
        # A budget at or below the cap leaves the breaker unable to trip (breaker_budget_warning),
        # and then neither threshold aborts anything.
        armed = auth.ad_session_recheck_max_users > auth.ad_session_revoke_max
        cap = auth.ad_session_revoke_max
        if armed and cap < _auth_default("ad_session_revoke_max"):
            out.append(
                (
                    "ad_session_revoke_max",
                    f"the mass-revoke circuit breaker's absolute floor is {cap} accounts, below "
                    f"the default of {_auth_default('ad_session_revoke_max')}, {brake}",
                )
            )
        share = auth.ad_session_revoke_max_fraction
        if armed and share < _auth_default("ad_session_revoke_max_fraction"):
            out.append(
                (
                    "ad_session_revoke_max_fraction",
                    f"the mass-revoke circuit breaker's share is {share!r} of the accounts a pass "
                    f"probed, below the default of {_auth_default('ad_session_revoke_max_fraction')}"
                    f", {brake}",
                )
            )

    # Federated sign-in, named only while OIDC is on: with it off nothing reads these.
    if auth.oidc_enabled:
        skew = auth.oidc_clock_skew_seconds
        if skew > _auth_default("oidc_clock_skew_seconds"):
            out.append(
                (
                    "oidc_clock_skew_seconds",
                    f"the clock skew allowed on an id_token is {skew} s, more than the default of "
                    f"{_auth_default('oidc_clock_skew_seconds')} s, so an id_token is accepted up "
                    "to that many seconds past its expiry instead of the default's, and an IdP "
                    "step-up that was not freshly re-authenticated passes the freshness test from "
                    "further back",
                )
            )
        ttl, default_ttl = auth.oidc_jwks_ttl_seconds, _auth_default("oidc_jwks_ttl_seconds")
        withdrawn = (
            "so a signing key the identity provider withdrew, such as one it rotated out after a "
            "compromise, keeps verifying id_tokens for longer"
        )
        if ttl > default_ttl:
            out.append(
                (
                    "oidc_jwks_ttl_seconds",
                    f"the JWKS key cache lifetime is {ttl} s, longer than the default of "
                    f"{default_ttl} s, {withdrawn}",
                )
            )
        refetch = auth.oidc_jwks_min_refetch_seconds
        default_refetch = _auth_default("oidc_jwks_min_refetch_seconds")
        if refetch <= 0:
            out.append(
                (
                    "oidc_jwks_min_refetch_seconds",
                    "there is no least time between two JWKS fetches, so every sign-in callback "
                    "carrying an unknown key id makes the engine fetch the key set from the "
                    "identity provider again",
                )
            )
        elif refetch < default_refetch:
            out.append(
                (
                    "oidc_jwks_min_refetch_seconds",
                    f"the least time between two JWKS fetches is {refetch} s, shorter than the "
                    f"default of {default_refetch} s, so callbacks carrying unknown key ids make "
                    "the engine fetch the key set from the identity provider more often",
                )
            )
        elif refetch > default_ttl:
            # JwksCache serves a cached key past its lifetime until a refetch is allowed again.
            out.append(
                (
                    "oidc_jwks_min_refetch_seconds",
                    f"the least time between two JWKS fetches is {refetch} s, longer than the "
                    f"default JWKS lifetime of {default_ttl} s, and the cache keeps serving a key "
                    f"until it may fetch again, {withdrawn}",
                )
            )
        flow_ttl = auth.oidc_flow_ttl_seconds
        if flow_ttl > _auth_default("oidc_flow_ttl_seconds"):
            out.append(
                (
                    "oidc_flow_ttl_seconds",
                    f"a pending federated sign-in lives {flow_ttl} s, longer than the default of "
                    f"{_auth_default('oidc_flow_ttl_seconds')} s, so its staged state, nonce and "
                    "PKCE verifier stay redeemable for longer, and an abandoned start holds a "
                    "flow-cache slot for longer",
                )
            )
        max_age = auth.oidc_max_age_seconds
        if max_age > _auth_default("oidc_max_age_seconds"):
            out.append(
                (
                    "oidc_max_age_seconds",
                    f"a federated sign-in is accepted up to {max_age} s after the person last "
                    "authenticated at the identity provider, longer than the default of "
                    f"{_auth_default('oidc_max_age_seconds')} s, so an older identity-provider "
                    "session can still mint an engine session",
                )
            )
    return out


def _approvals_loosenings(approvals: ApprovalsSettings) -> list[tuple[str, str]]:
    """The ``[approvals]`` dual-control limits and held list set LOOSER THAN THEIR SHIPPED DEFAULT,
    as ``(switch, risk)`` entries for :func:`security_loosenings` (BACKLOG #2489; ASVS 2.3.5, 2.4.2).

    It reads them as :func:`_auth_limit_loosenings` reads the ``[auth]`` limits: the shipped default
    is the cutoff, a stricter value is never named, and a part of a control is named only while the
    control is built. Dual control ships OFF, so nothing here is named until ``enabled`` is on, and
    its two limits only with at least one operation held. Switching it off again is the shipped
    posture, not a loosening.

    The direction is read from ``ApprovalGate``. Its dwell check skips a ``min_dwell_seconds`` of 0
    and refuses an approve younger than the floor, so a floor below the default is looser. Its
    expiry stamps no deadline at an ``expiry_hours`` of 0 and refuses an approve past the deadline,
    so a longer window is looser and 0 is off. The load refuses a negative value for either.

    Values are quoted at 15 significant digits, so a value just past the default never prints as
    the default itself.

    **The held list is read the same way (vault BACKLOG #3123).** While ``enabled`` is on, an
    ``operations`` list that leaves out an operation the field's own default holds is named as
    ``approvals.operations``, with the operations left out. ``ApprovalGate`` holds an action only
    while its operation is in the list, so each one left out completes on one caller's authority.
    An EMPTY list loads and holds nothing, which is that narrowing at its largest: it gets its own
    wording, and the dwell and expiry are then not named, because they bind no request. Adding an
    operation the default leaves out (``config_reload``) holds more and is not named, and it does
    not make up for a default one left out.

    **A request already held.** ``ApprovalGate.approve`` refuses a request whose operation is no
    longer held (409, ``approval.no_longer_gated``), whether dual control was turned off or the
    operation left the list. So narrowing the list releases nothing already held; it changes what
    the NEXT call does. Each request keeps the deadline stamped when it was made."""
    out: list[tuple[str, str]] = []
    if not approvals.enabled:
        return out
    fields = ApprovalsSettings.model_fields
    held = set(approvals.operations)
    if not held:
        return [
            (
                "approvals.operations",
                "dual control is on and holds no operation. One caller's authority completes "
                "every action with no second approver, as it does with dual control off",
            )
        ]
    # The default is read off the field, so a default that moves is followed and never restated.
    left_out = sorted(set(fields["operations"].get_default(call_default_factory=True)) - held)
    if left_out:
        # The names end the sentence, so nothing after them reads as one more operation.
        one = len(left_out) == 1
        out.append(
            (
                "approvals.operations",
                "dual control is on and its list leaves out the default "
                f"{'operation' if one else 'operations'} {', '.join(left_out)}. "
                f"One caller's authority completes {'it' if one else 'each'} with "
                "no second approver",
            )
        )
    dwell, dwell_default = approvals.min_dwell_seconds, fields["min_dwell_seconds"].default
    if dwell <= 0:
        out.append(
            (
                "min_dwell_seconds",
                "a dual-control request may be released the moment it is made. A script holding "
                "an approver's session can release a held action before anyone reads it",
            )
        )
    elif dwell < dwell_default:
        out.append(
            (
                "min_dwell_seconds",
                f"a dual-control request may be released {dwell:.15g} s after it is made, sooner "
                f"than the default of {dwell_default:g} s. That is less time than an approver needs "
                "to read the held action",
            )
        )
    expiry, expiry_default = approvals.expiry_hours, fields["expiry_hours"].default
    if expiry <= 0:
        out.append(
            (
                "expiry_hours",
                "a dual-control request never expires. A held action stays releasable after what "
                "it acts on has changed",
            )
        )
    elif expiry > expiry_default:
        out.append(
            (
                "expiry_hours",
                f"a dual-control request stays releasable for {expiry:.15g} h, longer than the "
                f"default of {expiry_default:g} h. A stale held action may be released after what it "
                "acts on has changed",
            )
        )
    return out


#: The one sign-in that proves a second factor without an enrolled one, worded once for the MFA
#: advisories here and the exposure texts in ``__main__._serve``. ``_check_mfa_gate`` checks the
#: amr/acr claim, and the OIDC mint stamps the session verified, only while this setting is on.
#: Neither this name nor the helper's below may hold ``mfa`` as a separate word: CodeQL would read it
#: as a password and raise ``py/clear-text-logging-sensitive-data`` on every log line carrying this
#: fixed sentence. See ADR 0034's
#: 2026-10-03 amendment; ``test_no_logged_settings_text_is_named_like_a_password`` guards it.
OIDC_SECOND_FACTOR_CLAIM_EXCEPTION = (
    "an OIDC sign-in carries an amr/acr claim checked while [auth].oidc_require_mfa_claim is on"
)


def oidc_second_factor_claim_exception(auth: AuthSettings) -> str:
    """``", unless <OIDC_SECOND_FACTOR_CLAIM_EXCEPTION>"`` when THIS instance has that exception,
    else ``""``.

    For the startup texts, which describe one running config rather than a switch. With OIDC off, or
    with the claim gate off, every OIDC session mints unverified, so naming the exception there would
    tell an auditor reading the AUDIT line that OIDC users are covered when none are."""
    if auth.oidc_enabled and auth.oidc_require_mfa_claim:
        return f", unless {OIDC_SECOND_FACTOR_CLAIM_EXCEPTION}"
    return ""


#: The alert event types that carry a credential reminder (ASVS 6.4.5): an unclaimed temporary
#: password near its deadline, a certificate near expiry, a secret due for rotation. Each is a member
#: of ``_ALERT_EVENT_TYPES``, so a rule can name it.
CREDENTIAL_REMINDER_EVENT_TYPES: tuple[str, ...] = (
    "initial_credential_expiring",
    "cert_expiry",
    "secret_rotation",
)


def reminder_silencing_rules(alerts: AlertsSettings) -> list[tuple[str, tuple[str, ...]]]:
    """Each ``[[alerts.rules]]`` entry that can send a credential reminder to no transport, as
    ``(label, reminder event types it can match)`` (BACKLOG #2008 step 4, ASVS 6.4.5).

    A rule silences a matching event when it sets ``mute = true`` or ``transports = []``, or when an
    escalate tier sets ``transports = []`` and the occurrence count reaches it
    (``NotifierAlertSink._apply_escalation``). A rule that sets ``min_depth`` or
    ``min_oldest_seconds`` never matches a reminder event (``AlertRuleSet._matches``), so it is
    skipped.

    **It reads each rule alone, and so it can over-report.** A rule whose connection glob or schedule
    excludes every reminder, or one that an earlier rule always shadows (first match wins), is still
    listed. That errs toward naming a rule that silences nothing over missing one that silences a
    reminder. The label is the rule's position, plus its ``id`` quoted with ``repr`` so a control
    character in it cannot reach the log raw."""
    out: list[tuple[str, tuple[str, ...]]] = []
    for i, rule in enumerate(alerts.rules):
        if rule.min_depth is not None or rule.min_oldest_seconds is not None:
            continue
        types = tuple(t for t in CREDENTIAL_REMINDER_EVENT_TYPES if rule.event_type in ("any", t))
        if not types:
            continue
        if rule.mute or rule.transports == [] or any(t.transports == [] for t in rule.escalate):
            label = f"rules[{i}]" if rule.id is None else f"rules[{i}] (id {rule.id!r})"
            out.append((label, types))
    return out


def _reminder_lead(
    switch: str, value: int, default: int, off: str, late: str
) -> list[tuple[str, str]]:
    """One reminder's ``warn_days`` entry: ``off`` at 0, ``late`` (formatted with the value and the
    default) below the shipped default, nothing at or above it."""
    if value == 0:
        return [(switch, off)]
    if value < default:
        return [(switch, late.format(value=value, default=default))]
    return []


def _reminder_cadence(
    section: str, warn_days: int, interval: float, default: float, what: str, extra: str = ""
) -> list[tuple[str, str]]:
    """One reminder's ``check_interval_seconds`` entry: named above the shipped default while the
    reminder is on, nothing otherwise (BACKLOG #2008, #3301; ASVS 6.4.5).

    The runner scans once at start and then once per interval, so a credential that enters its warn
    window after start waits up to one interval plus up to two scans' duration for its first
    reminder. Once the interval reaches ``warn_days + 1`` days, that first reminder can come after
    the credential's deadline, and an
    interval of a year means none until the next restart. **The bound is the shipped default, and
    that is a judgment, not a measured threshold.** It follows BACKLOG #1131, which names a limit
    looser than its default rather than picking a second number. With ``warn_days = 0`` the runner
    does not start, and :func:`_reminder_lead` already names that, so the interval is not named on
    top of it."""
    if warn_days == 0 or interval <= default:
        return []
    # Both runners count the lead in whole days rounded down, so the window opens warn_days + 1 days
    # before the deadline. The gap between scans is the interval plus the pass, so from this bound
    # the clause holds for any pass; below it, it holds only for a pass slower than the shortfall,
    # and the clause is left out there rather than claimed for a duration nothing here knows.
    past_lead = (
        f", which is at least the {warn_days + 1} days between the warn window opening and the "
        f"deadline, since warn_days = {warn_days} counts whole days, so that reminder can come "
        "after the deadline itself"
        if interval >= (warn_days + 1) * 86_400
        else ""
    )
    return [
        (
            f"{section}.check_interval_seconds",
            # repr round-trips, so a value one step past the default never prints as it.
            f"[{section}].check_interval_seconds = {interval!r}, longer than the default of "
            f"{default:g} -- {what} that enters its warn window after start waits up to "
            f"{interval!r} s plus up to two scans' duration for its first "
            f"reminder{past_lead}{extra}",
        )
    ]


def _reminder_loosenings(
    cert_monitor: CertMonitorSettings,
    secret_rotation: SecretRotationSettings,
    alerts: AlertsSettings,
) -> list[tuple[str, str]]:
    """The credential-reminder weakenings :func:`security_loosenings` names (ASVS 6.4.5).

    BACKLOG #2227: each ``warn_days = 0`` turned its reminder off with only a debug line from the
    runner. A lead shorter than the shipped default is named too, as BACKLOG #1131 names a limit
    looser than its default: a reminder one day ahead leaves no time to renew.

    BACKLOG #2008, #3301: each section's ``check_interval_seconds`` above its shipped default is
    named too, while that reminder is on (:func:`_reminder_cadence`).

    BACKLOG #2008 step 4: an ``[[alerts.rules]]`` entry that can send a reminder to no transport
    (:func:`reminder_silencing_rules`)."""
    out = _reminder_lead(
        "cert_monitor.warn_days",
        cert_monitor.warn_days,
        CertMonitorSettings.model_fields["warn_days"].default,
        "[cert_monitor].warn_days = 0 turns the certificate-expiry monitor off -- no "
        "cert_expiry reminder is raised for any certificate or CRL file the monitor watches, so "
        "one can reach its expiry with no warning ahead of it, and a service caller's client "
        "certificate is never flagged as near expiry",
        "[cert_monitor].warn_days = {value}, shorter than the default of {default} -- a "
        "certificate or CRL file the monitor watches, and a service caller's client certificate, "
        "is first flagged only {value} day(s) before it expires, which may leave too little time "
        "to renew it",
    )
    # Not "no secret_rotation alert at all". On a store that tracks the key, under enforce, at least
    # the start-time expiry checks still raise one (reconcile_rotation_meta,
    # enforce_store_key_expiry, enforce_secret_expiry), whatever warn_days is. On a keyless or vault_transit store
    # they find nothing to check. What warn_days = 0 removes is the periodic runner.
    out += _reminder_lead(
        "secret_rotation.warn_days",
        secret_rotation.warn_days,
        SecretRotationSettings.model_fields["warn_days"].default,
        "[secret_rotation].warn_days = 0 turns the periodic secret-rotation reminder off -- "
        "nothing reminds anyone ahead of a due date, or later while a secret runs overdue. The "
        "start-time expiry checks are the only source of a secret_rotation alert left: they run "
        "only under enforcement = enforce, and find something only on a store that tracks its "
        "key",
        "[secret_rotation].warn_days = {value}, shorter than the default of {default} -- a "
        "secret is first flagged only {value} day(s) before it is due, which may leave too "
        "little time to rotate it",
    )
    out += _reminder_cadence(
        "cert_monitor",
        cert_monitor.warn_days,
        cert_monitor.check_interval_seconds,
        CertMonitorSettings.model_fields["check_interval_seconds"].default,
        "a certificate or CRL file the monitor watches",
        # The same setting is the handshake re-alert throttle for a service caller's client
        # certificate (api/security.py), so a longer one delays that repeat alert too.
        ", and a service caller's expiring client certificate is re-alerted no more often than "
        "once per interval",
    )
    out += _reminder_cadence(
        "secret_rotation",
        secret_rotation.warn_days,
        secret_rotation.check_interval_seconds,
        SecretRotationSettings.model_fields["check_interval_seconds"].default,
        "a secret",
    )
    silencing = reminder_silencing_rules(alerts)
    if silencing:
        # ", " between rules and "/" between types: the serve warning joins whole entries with
        # "; ", so an entry must not use that separator inside itself.
        named = ", ".join(f"{label} matches {'/'.join(types)}" for label, types in silencing)
        out.append(
            (
                "alerts.rules",
                f"{len(silencing)} [[alerts.rules]] entr{'y' if len(silencing) == 1 else 'ies'} "
                f"can send a credential reminder to no transport ({named}) -- mute = true, "
                "transports = [], or an escalate tier with transports = [] records the reminder "
                "but notifies nobody, so a temporary password, certificate or secret can reach "
                "its deadline with no one told",
            )
        )
    return out


#: The security-signal counts ``security_loosenings`` names, at 0 or above the default, each with
#: the detector it loosens.
_SECURITY_SIGNAL_COUNTS: Final = (
    ("security_signin_failures", "signin_failure_burst", "refused sign-ins from one address"),
    ("security_denials", "access_denied_burst", "refused requests by one account"),
    ("security_body_views", "body_view_burst", "stored-body reads by one account"),
    ("security_export_messages", "bulk_export", "messages exported by one account"),
    ("security_peer_refusals", "peer_refused_burst", "connections one listener refused"),
)


def _security_signal_loosenings(alerts: AlertsSettings) -> list[tuple[str, str]]:
    """The security-signal layer switched off, or with it on a detector looser than its shipped
    default, as :func:`security_loosenings` entries (vault BACKLOG #2613). Read as
    :func:`_auth_limit_loosenings` reads the ``[auth]`` limits (BACKLOG #1131): a count at 0 is
    off, a count above its default needs a larger burst, and a window shorter than its default
    holds fewer rows. With the layer off, its settings are not named one by one: the layer entry
    already says no detector but the posture one runs."""
    if not alerts.security_signals:
        return [
            (
                "alerts.security_signals",
                "[alerts].security_signals = false switches the security-signal layer off -- a "
                "burst of refused sign-ins, refused requests, stored-body reads, exported "
                "messages or refused connections, and a DEBUG log level, raise no alert. The "
                "first four leave audit rows. A refused connection leaves no audit row, and on "
                "some paths no log line or connection_event row either, so nothing else may "
                "record it. The posture_loosened alert still fires at each start that records "
                "its loosenings",
            )
        ]
    fields = AlertsSettings.model_fields
    out: list[tuple[str, str]] = []
    for field, signal, what in _SECURITY_SIGNAL_COUNTS:
        value, default = getattr(alerts, field), fields[field].default
        if value == 0:
            out.append(
                (
                    f"alerts.{field}",
                    f"[alerts].{field} = 0 switches the {signal} detector off -- a burst of "
                    f"{what} raises no alert",
                )
            )
        elif value > default:
            out.append(
                (
                    f"alerts.{field}",
                    f"[alerts].{field} = {value}, above the default of {default} -- the "
                    f"{signal} detector needs a larger burst of {what} before it raises",
                )
            )
    window, default_window = (
        alerts.security_window_seconds,
        fields["security_window_seconds"].default,
    )
    # Only while some counting detector runs, since none other reads the window.
    if window < default_window and any(
        getattr(alerts, field) > 0 for field, _signal, _what in _SECURITY_SIGNAL_COUNTS
    ):
        out.append(
            (
                "alerts.security_window_seconds",
                f"[alerts].security_window_seconds = {window:g}, shorter than the default of "
                f"{default_window:g} -- each counting detector sees fewer rows at once, so a "
                "burst spread past the window raises no alert",
            )
        )
    return out


def security_loosenings(
    sec: SecuritySettings,
    store: StoreSettings,
    auth: AuthSettings,
    alerts: AlertsSettings,
    secret_rotation: SecretRotationSettings,
    *,
    cleartext_hops: Sequence[str],
    expiry_relaxed_hops: Sequence[str],
    hostname_unchecked_hops: Sequence[str],
    query_credential_hops: Sequence[str],
    unverified_db_hops: Sequence[str],
    attested_hops: Sequence[str],
    revocation_attested_hops: Sequence[str],
    path_form_fhir_hops: Sequence[str],
    ech_cleartext_sidecar_hops: Sequence[str],
    api: ApiSettings,
    approvals: ApprovalsSettings,
    cert_monitor: CertMonitorSettings,
    backup: BackupSettings,
    secrets: SecretsSettings,
    ai: AiSettings,
    store_privilege: StorePrivilegePosture | None,
    audit_chain_unkeyed: bool | None,
    remote_debug: RemoteDebugPosture | None,
    startup: StartupPosture | None,
    service_env: ServiceEnvPosture | None,
    listener_trusted_proxy_hops: Sequence[str],
) -> list[tuple[str, str]]:
    """The ``[security]`` switches at their INSECURE value, plus the enumerated deviations outside that
    section, as ``(switch, plain-language risk)``.

    **Scope, stated precisely so the gap is visible rather than implied.** This registry covers *every*
    ``[security]`` switch — pinned by a completeness floor in ``tests/test_security_posture_defaults.py``
    that iterates ``SecuritySettings.model_fields`` and fails on an unreported, unexempted one — plus an
    ENUMERATED set of deviations that live elsewhere: ``[store].aad_bind``,
    ``[store].allow_unmarked_ciphertext`` (#1169), ``[store].secure_delete`` on a file-backed
    SQLite store (vault BACKLOG #2619),
    ``[auth].ad_session_recheck_seconds``, ``[auth].admin_new_ip_step_up`` (#288),
    ``[auth].require_action_step_up`` and the three ``[auth].password_check_*`` screens (vault
    BACKLOG #2600), the ``[auth]`` settings :func:`_auth_limit_loosenings` lists, each named only
    when set looser than its shipped default (#1131, vault BACKLOG #2600 step 4): at least the
    sign-in, PHI-read and admin-write limiters, the lockout, the time floors, the session cap, the
    ``[security]`` session limits (read off their ``[auth]`` copies), the step-up window, TOTP
    skew, temporary-password life, recovery-code count, password length floor, AD timeouts, the
    directory reconciler and federated sign-in (that function's docstring reads each field, and
    the numeric census in ``tests/test_security_posture_defaults.py`` is the field list, red on a
    numeric ``[auth]`` field neither named nor exempt with a reason, so these groups name no
    field to fall behind), the ``[approvals]`` dwell and expiry :func:`_approvals_loosenings`
    lists, read the same way
    (#2489), an ``[approvals].operations`` list that leaves out a default operation (vault BACKLOG
    #3123), any ``[api].trusted_proxies`` entry covering more than one address, with its own
    wording where the entries together cover every peer of a family (#1131),
    ``[api].plaintext_upstream_hop_acknowledged`` (#1179), ``[api].expose_docs`` (vault BACKLOG
    #2385, which also put the ``[api]`` bools under a floor of their own in the same test file),
    ``[api].tls_min_version`` below its shipped ``"1.3"`` where the engine serves TLS (#8725),
    ``[backup].allow_unencrypted`` (vault BACKLOG #2302),
    ``[store].vault_revocation_attested`` and ``[secrets].vault_revocation_attested`` (vault BACKLOG
    #2983), ``[alerts].email_tls_revocation_attested`` and
    ``[alerts].webhook_tls_revocation_attested`` (BACKLOG #2193),
    ``[ai].endpoint_revocation_attested`` (BACKLOG #2193 slice (e)),
    ``[alerts].email_use_tls``/``email_tls_verify`` (#323
    layer 3), ``[secret_rotation].enforce_store_key_expiry`` (#1004), the two credential-reminder
    leads ``[cert_monitor].warn_days`` and ``[secret_rotation].warn_days``, their two
    ``check_interval_seconds`` above the default (#2008), and an
    ``[[alerts.rules]]`` entry that can silence a reminder (#2227, #2008), the per-connection
    deviations — ``cleartext_accepted``, ``tls_allow_expired``, ``tls_check_hostname=false`` (ASVS
    12.3.2), an endpoint ``url`` with a credential in its query string (ASVS 14.2.1), a generic-ODBC
    ``DATABASE`` hop
    with TLS unenforced (#333), ``tls_hop_attested`` (owner ruling 2026-09-24),
    ``tls_revocation_attested`` (ADR 0173), a ``FHIR()`` outbound set to
    ``update_url_form="path"`` (vault BACKLOG #2571) and a ``REST`` outbound sending through an
    ``http://`` ECH sidecar (ADR 0139) -- the store principal's OBSERVED privilege posture
    (#1008), the OBSERVED keying of the audit chain (#1905), the OBSERVED remote-debugging state of
    the engine process (vault BACKLOG #2700), the OBSERVED launch flags and start-up code of its
    interpreter (vault BACKLOG #2701), the OBSERVED environment of its own Windows service (vault
    BACKLOG #2595), and
    ``[store].schema_management = auto`` on a server backend (#305). It is NOT yet
    an exhaustive registry of every security-relevant switch in every section; ``[store]``/``[auth]``
    carry others (``encrypt``, ``trust_server_certificate``, ``ad_tls_verify``,
    ``oidc_require_mfa_claim``, ``notify_security_events``) that are not reported here. Most are
    gated elsewhere. ``oidc_require_mfa_claim`` has no serve-time refusal of its own: turned off, it mints
    every OIDC session with no factor met, and while ``require_mfa`` is on that session owes an
    engine factor. The parenthetical list above is enumerated in the floor test's exemption set so
    the gap is a written decision that a new switch cannot silently join. That set also holds at
    least two switches this registry DOES report. One is ``require_mfa``: a loaded config reports it
    as the ``[security]`` switch below, and its ``[auth]`` field is only the desugared copy (an
    embedder that builds ``AuthSettings`` itself with it off is not reported). The other was
    ``ad_allow_insecure_ldap``, until vault BACKLOG #3533 removed it: a plain ``ldap://`` bind is
    now refused at load, so there is nothing to report.

    **``[auth].initial_password_expiry_hours`` is reported since vault BACKLOG #2600 step 4.**
    BACKLOG #1245 made it load-bearing: it is the ONLY bound on an admin-issued temporary password,
    so 0 unbounds every such credential. :func:`_auth_limit_loosenings` names it at 0 or less and
    above its default. This paragraph once recorded it as unreported.

    **Two entries are read from the PROCESS (vault BACKLOG #3411):** ``recovery_key_unproved`` and
    ``key_custody_non_local_account``, from what this process's latest open of a key custody host
    blob found (:func:`messagefoundry.custody_posture.observed_key_custody`), and only under
    ``[store].key_provider = 'host'``. A process that opened none, ``messagefoundry security show``
    among them, names neither. ``store_id_not_pinned`` is read from ``store``.

    **One entry is read from the process environment and from no argument:**
    ``MEFOR_ALLOW_INSECURE_CONFIG_SOURCE`` (vault BACKLOG #2599), named while
    :func:`insecure_config_source_escape_permitted` says the loader honours it. It reports the
    environment of the process that renders the list. For ``serve`` and ``GET /security/posture``
    that is the engine's own. ``messagefoundry security show`` reads the shell it runs in, which may
    not be the service's, and its scope marker says so. Other process-wide variables are still
    unreported here; ``docs/SECURITY-LOOSENING.md`` names them, under *The switches*.

    ``api`` is a settings section like the five before it, but it sits in the keyword-only group, so
    every call site names it. It carries the BACKLOG #1179 acknowledgement. ``approvals`` sits beside
    it for the same reason and carries the dual-control dwell and expiry (BACKLOG #2489) and the
    held list (vault BACKLOG #3123).
    ``cert_monitor`` joins them for its ``warn_days`` (BACKLOG #2227) and its
    ``check_interval_seconds`` (BACKLOG #2008). ``backup`` joins them for
    ``[backup].allow_unencrypted`` (vault BACKLOG #2302). ``secrets`` joins them for
    ``[secrets].vault_revocation_attested`` (vault BACKLOG #2983). ``ai`` joins them for
    ``[ai].endpoint_revocation_attested`` (BACKLOG #2193 slice (e)).

    **The security-signal layer (vault BACKLOG #2613).** ``[alerts].security_signals = false``, or
    with it on a count at ``0`` or above its default, or a window below its default while
    some count is above ``0``
    (:func:`_security_signal_loosenings`).

    **The credential reminders (ASVS 6.4.5, BACKLOG #2227 and #2008 step 4).** At least these
    settings silence one or more of them with no refusal, and each is named here, so the serve-time
    warning says so: ``[cert_monitor].warn_days`` and ``[secret_rotation].warn_days`` at ``0`` or
    below their defaults, each section's ``check_interval_seconds`` above its default while that
    reminder is on, and an ``[[alerts.rules]]`` entry that can send a reminder event to no
    transport (:func:`_reminder_loosenings`). Not every way is named.
    ``[auth].initial_password_expiry_hours = 0`` also stops a reminder, and its entry says so
    (vault BACKLOG #2600 step 4).
    ``[alerts].security_notifications_required = false`` with no recipient sends every reminder to
    the log alone; serve audits that waiver, and this registry does not list it.

    Every parameter is REQUIRED, not optional, and deliberately so. There is exactly ONE shipped posture
    and an operator may only loosen from it, so a deviation that this registry cannot see is a second
    posture by the back door. An optional parameter is a detector that silently fails to fire; a required
    one makes omission a type error at every call site. Everything after ``secret_rotation`` is
    keyword-only: the connection-scoped sequences all share the type ``Sequence[str]``, so a
    positional call could pass one set in another's slot and still type-check.

    ``store_privilege`` is the store-principal privilege OBSERVATION (#1008, ASVS 13.2.2), for the same
    reason and in the same plain shape: it is what the principal actually holds, produced by the
    serve-time probe in ``store/privilege.py`` and passed in as a
    :class:`StorePrivilegePosture` so this module never imports the store package. ``None`` means THIS
    CALL SITE has no probe result (no store is open — ``messagefoundry security show``, or a posture
    read on an engine that never ran the preflight), and the caller SAYS SO in its own output. It is not
    a clean result and this registry never renders it as one. Note the switch that acts on the finding
    — ``[store].require_least_privilege`` — is a HARDENING, so it is not itself reported here; the
    DEVIATION is what the observation found, exactly as with the connection-scoped entries.

    ``audit_chain_unkeyed`` is the second store OBSERVATION (BACKLOG #1905), from the open store's
    ``audit_chain_unkeyed()``: the store holds a key, yet its audit chain does not open with a
    genesis row naming that key, so it holds keyless rows. Nothing re-keys existing rows.
    ``None`` has the same meaning as for ``store_privilege`` -- no store is open at this call site, so
    nothing was observed -- and is never read as a clean result.

    ``remote_debug`` is a PROCESS observation (vault BACKLOG #2700), from
    :func:`messagefoundry.remotedebug.remote_debug_posture`: whether the interpreter of the engine
    process accepts a script another process injects (PEP 768), and whether the engine's refusal
    hook is installed. It is a fact about one process, so only a caller running IN the engine
    process passes a reading (``serve``, ``GET /security/posture``). ``None`` means this call site
    is some other process (``messagefoundry security show``), which says so in its own output.

    ``startup`` is the second PROCESS observation (vault BACKLOG #2701), from
    :func:`messagefoundry.startupcode.startup_posture`: whether the interpreter was started in
    isolated mode, the start-up code (``.pth`` import lines, ``sitecustomize``) it does not know,
    and whether the engine's own account can write the directories that code is read from.
    ``None`` has the meaning it has for ``remote_debug``, for the same reason.

    ``service_env`` is the third PROCESS observation (vault BACKLOG #2595, #2601), from
    :func:`messagefoundry.serviceenv.service_env_posture`: whether the engine runs under an NSSM
    Windows service, whether its registry-held environment lists could be read, and whether a
    store key reaches it through its environment. An engine secret or any ``MEFOR_VALUE_*``
    variable in those lists refuses the
    start of ``serve`` and ``supervise``, and the build of ``create_app`` and
    ``create_managed_app``, which never reach this registry then; a caller that reads it with no
    refusal of its own gets what they refuse as ``secret_in_service_environment``, where the
    engine finds its service. Another engine secret that reaches the service from outside those
    lists is named here as ``secret_from_outside_service_lists``; one the machine-wide
    environment sets refuses them under ``enforce``. ``None`` has the meaning it has for
    ``remote_debug``.

    The sequence parameters are the CONNECTION-scoped deviations, each a list of connection NAMES:
    ``cleartext_hops`` declares ``cleartext_accepted`` (ADR 0153), ``expiry_relaxed_hops`` declares
    ``tls_allow_expired`` (#129 / ADR 0094), ``hostname_unchecked_hops`` declares
    ``tls_check_hostname=false`` (ASVS 12.3.2), ``query_credential_hops`` is an outbound or
    ``FhirLookup`` whose ``url`` carries a credential-like query parameter (ASVS 14.2.1), read as
    ``config.wiring.query_credential_hops`` says,
    ``unverified_db_hops`` is a
    generic-ODBC ``DATABASE``
    connection whose ``odbc_params`` set no usable TLS mode its driver family reads, or set one to
    a no-TLS value, as ``transports.database.generic_odbc_tls_unenforced`` judges it (#66 / ADR
    0092's amendment, BACKLOG #5053). An ``odbc_driver`` off the generic driver allowlist is not
    one: the build refuses it on every posture (BACKLOG #5041).
    Since BACKLOG #1178 an enforcing instance refuses such a hop off-loopback unless it declares
    ``tls_hop_attested`` or, outbound only, ``cleartext_accepted``; a non-enforcing instance builds
    it with a WARNING. And
    ``attested_hops`` declares ``tls_hop_attested`` (ADR 0092, owner ruling 2026-09-24),
    ``revocation_attested_hops`` declares ``tls_revocation_attested`` (ADR 0173), and
    ``path_form_fhir_hops`` is an outbound ``FHIR()`` connection that sets
    ``update_url_form="path"``, or may through an ``env()`` value (vault BACKLOG #2571), and
    ``ech_cleartext_sidecar_hops`` is a ``REST`` outbound whose ECH sidecar is an ``http://`` URL
    (ADR 0139), and ``listener_trusted_proxy_hops`` is an inbound ``Http()`` listener with a
    non-empty ``trusted_proxies`` (BACKLOG #5525), read by ``listener_trusted_proxy_hops``, which
    walks the ``HTTP`` inbounds. Like its siblings it has no default, so a caller with no graph
    passes it empty. They arrive as plain names rather than a ``Registry`` so ``config.settings`` never has to know the graph type; the
    caller resolves them through the shared readers in ``config.wiring``
    (``accepted_cleartext_hops``, which walks both outbound connections and ``FhirLookup`` read
    connections; ``expiry_relaxed_hops``, which walks outbound and the inbound REMOTEFILE pollers;
    ``hostname_unchecked_hops``, which walks inbound as well as outbound; ``query_credential_hops``,
    which walks outbound and ``FhirLookup``; ``unverified_generic_db_hops``, which walks inbound as well as
    outbound; ``attested_secure_hops``, which walks every carrier a hop gate reads;
    ``revocation_attested_hops``, which walks inbound, outbound and ``FhirLookup``;
    ``path_form_fhir_updates``, which walks the ``FHIR()`` outbounds;
    ``ech_cleartext_sidecar_hops``, which walks the ``REST`` outbounds). At least the path-form,
    ECH and generic-DATABASE names can carry a ``possibly`` marker in parentheses after the name,
    where the caller could not resolve an ``env()`` value, so an entry is not always a bare
    connection name. A caller that
    genuinely has no graph — ``messagefoundry security show``, which reads a
    settings file and never loads the connection config — passes empty sequences and SAYS SO in its
    output, rather than reporting a subset as if it were everything.

    Shared by the serve-time loosening warning (``__main__``, ADR 0118 AC-4) and the read-only posture
    view (``GET /security/posture``, AC-5), so the two share one wording. They read at different points
    of the start, so they can name different switches: docs/SECURITY-LOOSENING.md's retention entry
    gives the case. This is advisory only — it names what a deliberate opt-out gives up; the posture
    GATES (which still refuse a production-PHI weakening) are unchanged.

    ``audit_all_authorization_decisions`` CHANGED SIDES, and the old sentence is quoted here rather than
    deleted so nobody re-derives it. It read: *"``audit_all_authorization_decisions=false`` is the
    owner-confirmed SECURE default, so it is NOT a loosening."* That was true while ``false`` shipped.
    BACKLOG #1277 flipped the default to ``true`` (delegated by the owner to the Console on 2026-09-02;
    decided by the Console), so ``false`` is now the switch at its insecure value and this registry
    reports it. See ``docs/SECURITY-LOOSENING.md``."""
    out: list[tuple[str, str]] = []
    if sec.enforcement is SecurityEnforcement.WARN:
        out.append(
            (
                "enforcement",
                "[security].enforcement = warn — posture weakenings (cleartext/verify-off "
                "hops, keyless PHI, open egress, single-factor sign-in at exposure) are WARNED "
                "and permitted to continue rather than refused, and MEFOR_ALLOW_INSECURE_TLS / "
                "--allow-insecure-bind escapes are honored, where the gate reads this dial; "
                "at least the plaintext proxy hop, API revocation and /ui refusals read none "
                "and still refuse (docs/SECURITY.md: Plaintext proxy hop, API revocation gate, "
                "Off-loopback browser console)",
            )
        )
    # Vault BACKLOG #2599: the config-source escape, named whenever it is LIVE. It is an environment
    # variable and not a setting, so it is read from this process's environment, by the predicate the
    # loader itself asks. Under enforce that predicate is False, the escape is inert, and nothing is
    # named. Not a parameter, on purpose: every parameter here is required so that a call site cannot
    # leave a detector out, and a direct read cannot be left out either.
    if insecure_config_source_escape_permitted():
        out.append(
            (
                INSECURE_CONFIG_SOURCE_ESCAPE_ENV,
                "the config-source check is downgraded to a warning -- if the config directory or "
                "a module in it is writable by a broad or low-privilege principal, or its access "
                "list cannot be read, the engine loads and runs it as its own account anyway, so "
                "anyone who can write there would run code as that account at the next start, "
                "reload or worker respawn (this names the switch, not an observed writable "
                "directory)",
            )
        )
    if not sec.local_access_only:
        out.append(("local_access_only", "the operator API/console is reachable off this machine"))
    # Deliberately CONDITIONAL, unlike every other entry here: the function's contract is "every switch
    # currently at its INSECURE value", and an EMPTY allow-list on the default loopback bind is the
    # SECURE position (no restriction is needed when nothing off-box can reach the socket). It becomes a
    # loosening only once the surface is actually exposed. Gated on EXPOSURE, not on the bind: the
    # RECOMMENDED off-box topology keeps local_access_only=true (loopback bind) behind a reverse proxy
    # that faces the network, so a `not local_access_only` test alone would never fire in the
    # most-exposed supported posture. Residual (documented, not fixed): a JSON-only off-box deployment
    # behind a proxy declares no web_console_public_address, and [security] carries no other signal of an
    # upstream proxy, so it still won't trip this.
    if (
        not sec.local_access_only or bool(sec.web_console_public_address)
    ) and not sec.allowed_client_networks:
        out.append(
            (
                "allowed_client_networks",
                "the operator API/console is exposed off this machine with NO source-network "
                "allow-list — every host that can route to the bind (or to the proxy in front of it) "
                "may reach the sign-in page",
            )
        )
    if not sec.require_encryption_for_remote:
        out.append(
            (
                "require_encryption_for_remote",
                "off-machine access is permitted with no operator certificate — the API serves "
                "on its self-signed placeholder, which no trust store vouches for, and inbound "
                "listeners without tls bind in cleartext (still refused under enforcement=enforce)",
            )
        )
    if not sec.external_link_interstitial:
        out.append(
            (
                "external_link_interstitial",
                "the console navigates OFF-SITE with no notification and no cancel — an operator can be "
                "sent to a third-party site (including an identity provider) with no chance to stop it "
                "(ASVS 3.7.3)",
            )
        )
    if sec.external_link_allowlist:
        # Reported even though the switch is a LIST rather than a bool, because the completeness floor
        # only pins bools and an exempted list would be an unreported loosening by omission. Entries
        # are named individually: a count would say "3 destinations are exempt" without saying which,
        # which is the shape that lets an entry nobody intended survive a posture review.
        out.append(
            (
                "external_link_allowlist",
                "these destinations are exempt from the off-site interstitial and are navigated to "
                "with no notification and no cancel: "
                + ", ".join(sec.external_link_allowlist)
                + " (ASVS 3.7.3)",
            )
        )
    # Vault BACKLOG #2798: each text names only the accounts its switch frees; the tests say why.
    if not sec.require_mfa:
        out.append(
            (
                "require_mfa",
                "an account with no second factor enrolled is single-factor, so a Kerberos session "
                "enters on a ticket that asserts no strength. An enrolled account owes its factor "
                "only while it keeps one, and its holder may remove the last. Where "
                f"{OIDC_SECOND_FACTOR_CLAIM_EXCEPTION}, that claim counts as the second factor, whether or "
                "not one is enrolled",
            )
        )
    elif sec.require_mfa_scope != "every_local_account":
        # Not a refusal: "administrators" is the pre-ASVS-6.3.3 posture, and refusing to boot on it
        # would be the fleet-wide breaking upgrade the owner declined. Advisory read-out only.
        out.append(
            (
                "require_mfa_scope",
                "a local account without the Administrator role is single-factor until it enrolls "
                "a second factor. Administrators and directory accounts still owe one, unless "
                f"{OIDC_SECOND_FACTOR_CLAIM_EXCEPTION}",
            )
        )
    if sec.allow_single_factor_admin_when_exposed:
        out.append(
            (
                "allow_single_factor_admin_when_exposed",
                "an EXPOSED instance under enforcement = enforce may start with "
                "[security].require_mfa off, on an audited warning instead of the refusal. Every "
                "account with no second factor enrolled is then single-factor over the network, "
                f"unless {OIDC_SECOND_FACTOR_CLAIM_EXCEPTION}",
            )
        )
    if not sec.encrypt_stored_data:
        out.append(
            (
                "encrypt_stored_data",
                # BACKLOG #1906: this read "a PHI instance still refuses unless allow_unencrypted_phi
                # is also set". The desugar sets [store].allow_unencrypted_phi from EITHER key, so the
                # two keys are one opt-out and the text must say so.
                "a PHI instance may start keyless — PHI stored UNENCRYPTED at rest (the same opt-out "
                "as allow_unencrypted_phi; a configured key still encrypts)",
            )
        )
    if sec.allow_unencrypted_phi:
        out.append(
            (
                "allow_unencrypted_phi",
                "a PHI instance may start keyless — PHI stored UNENCRYPTED at rest",
            )
        )
    if sec.allow_unencrypted_phi_under_strict_enforcement:
        out.append(
            (
                "allow_unencrypted_phi_under_strict_enforcement",
                "a PHI instance may start keyless under strict enforcement — PHI stored UNENCRYPTED at rest",
            )
        )
    if not sec.block_unlisted_outbound:
        out.append(
            (
                "block_unlisted_outbound",
                "outbound egress is allow-any — a transform may send PHI to any destination",
            )
        )
    if sec.delete_message_bodies_after_days == 0:
        out.append(
            (
                "delete_message_bodies_after_days",
                "message bodies are kept indefinitely (enforcement = enforce refuses an explicit 0 "
                "unless allow_keeping_phi_indefinitely is set)",
            )
        )
    if sec.allow_keeping_phi_indefinitely:
        out.append(("allow_keeping_phi_indefinitely", "unbounded PHI retention is permitted"))
    # BACKLOG #1967: the per-tier retention acknowledgements, read off the classification so a tier
    # given a switch there is reported here without a second list to keep in step.
    for window in PHI_RETENTION_WINDOWS:
        if window.acknowledged_by is not None and window.is_acknowledged(sec):
            out.append(
                (
                    window.acknowledged_by,
                    f"the {window.level} tier {window.setting} may start with no retention window "
                    "and accumulate without bound",
                )
            )
    if not sec.audit_all_authorization_decisions:
        # BACKLOG #1277. Stated as what the SITE loses rather than as "a setting is off", because the
        # loss is silent and unrecoverable: no row is written, so nothing later reports the gap and no
        # read history can be reconstructed. PHI access is audited either way — say so, or this reads
        # as a bigger deviation than it is.
        out.append(
            (
                "audit_all_authorization_decisions",
                "only the sensitive/state-changing surface leaves an authorization-grant row — every "
                "authenticated READ is authorized and NOT recorded, so what an account reached cannot "
                "be reconstructed afterwards (PHI access itself is still always audited)",
            )
        )
    # --- switches outside [security] that are still posture deviations (ADR 0148: one posture, loosen
    # only). They live in [store]/[auth] for cohesion, but an operator turning either off is loosening the
    # shipped posture, so they belong in the same registry rather than a parallel one that could drift.
    if not store.aad_bind:
        out.append(
            (
                "aad_bind",
                "at-rest values are NOT bound to their (table, column, row) cell — a ciphertext moved "
                "between cells decrypts instead of failing its auth tag (no effect without a store key)",
            )
        )
    # BACKLOG #1169 (ASVS 11.3.3). The substitution limb has a tag to fail; a downgrade to plaintext has
    # none, and only the refusal this switch turns off protects it.
    if store.allow_unmarked_ciphertext:
        out.append(
            (
                "allow_unmarked_ciphertext",
                "an UNMARKED value in an encrypted column reads back as plaintext instead of being "
                "refused — anyone who can write the store can strip a ciphertext's marker or plant a "
                "plaintext row and have the engine accept it as that row's content, and the next "
                "rotate-key seals it as genuine ciphertext. It also serves a plaintext uploaded file: "
                "anyone who can write [store].uploads_dir, with no store access at all, can drop a "
                "sidecar with a chosen uploader and have it listed, browsed and resent "
                "(no effect without a store key)",
            )
        )
    # Vault BACKLOG #2619. Off, SQLite leaves what a delete frees in the file as it was, so a purge
    # blanks a body without removing it. Only a file-backed SQLite store has such a file: the server
    # backends ignore the switch, and an in-memory store leaves nothing behind.
    if (
        not store.secure_delete
        and store.backend is StoreBackend.SQLITE
        and store.path != ":memory:"
    ):
        out.append(
            (
                "secure_delete",
                "a deleted row or a retention-purged body is NOT overwritten in the SQLite file -- "
                "its old bytes stay in the file's free space, readable by anyone who can read the "
                "file (and, for a sealed body, holds the key), until SQLite reuses the page or a "
                "VACUUM rebuilds the file",
            )
        )
    # BACKLOG #1004 (ASVS 13.3.4). Stated as what the SITE gives up rather than "a setting is off": the
    # engine keeps starting on a key past its documented cadence, and the only remaining signal is an
    # alert nobody has to answer. Named here because a silent opt-out from a refusal is indistinguishable
    # from the refusal never having been built — which is the defect the refusal replaced.
    if not secret_rotation.enforce_store_key_expiry:
        out.append(
            (
                "enforce_store_key_expiry",
                "the store data-encryption key's CALENDAR expiry does not stop anything — a DEK past "
                "its max age plus grace, or one whose age cannot be determined, still starts the "
                "engine and keeps encrypting PHI at rest, with an alert as the only signal (the same "
                "key's 2**32-encrypt usage ceiling still refuses unconditionally)",
            )
        )
    # --- the credential reminders (ASVS 6.4.5; BACKLOG #2227 and #2008 step 4). Owner answer to
    # #2006 (a): a silent weakening keeps the cell at partial. _reminder_loosenings says what each
    # entry covers.
    out.extend(_reminder_loosenings(cert_monitor, secret_rotation, alerts))
    # Vault BACKLOG #2613: the security-signal layer off, or with it on a count at 0 or above its
    # default, or a shorter window while any count is above 0, is a loosening too.
    out.extend(_security_signal_loosenings(alerts))
    # Conditional on ad_enabled, like allowed_client_networks above: with no directory there is nothing to
    # reconcile against, so 0 is not a weaker choice, it is the only meaningful one.
    if auth.ad_enabled and not auth.ad_session_recheck_seconds:
        out.append(
            (
                "ad_session_recheck_seconds",
                "directory revocation does NOT propagate — an AD account disabled or deleted keeps its "
                "live engine sessions until they expire on their own",
            )
        )
    # BACKLOG #288: the new-client-IP step-up defaults ON.
    if not auth.admin_new_ip_step_up:
        out.append(
            (
                "admin_new_ip_step_up",
                "a session token used from a NEW client address can perform a sensitive admin action "
                "without a fresh step-up -- nothing audits, notifies or challenges the address change "
                "mid-session",
            )
        )
    # Vault BACKLOG #2600: action-bound step-up ships ON. Off, its routes fall back to the
    # session-wide step-up window, which a sign-in can seed.
    if not auth.require_action_step_up:
        out.append(
            (
                "require_action_step_up",
                "the routes that need a fresh proof bound to one action (docs/CONFIGURATION.md "
                "lists them) accept the session-wide step-up window instead -- a session taken over "
                "inside that window ([auth].step_up_max_age_seconds, which at least some sign-ins "
                "open) can, with no fresh proof, at least bind an authenticator, disable MFA "
                "where [security].require_mfa does not refuse it, end "
                "the account's other sessions, reset another account's password or factor, "
                "inject a message, export bodies in bulk, purge a queue or reload config",
            )
        )
    # Vault BACKLOG #2600: the three local-password screens ship ON, and no gate refuses one off.
    if not auth.password_check_breached:
        out.append(
            (
                "password_check_breached",
                "a local password is not screened against a common and breached password list "
                "when it is set -- neither the bundled list nor a site list in "
                "[auth].password_breach_corpus_file -- so a known-breached password is accepted",
            )
        )
    if not auth.password_check_context:
        out.append(
            (
                "password_check_context",
                "a local password is not screened for context words when it is set -- neither the "
                "shipped terms nor [auth].password_extra_context_words",
            )
        )
    if not auth.password_check_username:
        out.append(
            (
                "password_check_username",
                "a local password may contain the account's own username",
            )
        )
    # BACKLOG #1131, owner ruling 2026-09-27 (#2006): a silent weakening of an anti-automation control
    # keeps its ASVS cell at partial. Every such limit LOOSER THAN ITS SHIPPED DEFAULT is named, not
    # only an off value; _auth_limit_loosenings says why and how each direction was read.
    out.extend(_auth_limit_loosenings(auth))
    # BACKLOG #2489: the dual-control dwell floor and expiry ceiling, read the same way. Vault
    # BACKLOG #3123: and a held list that leaves out a default operation.
    out.extend(_approvals_loosenings(approvals))
    # BACKLOG #1131: trusted_proxies ranges covering every peer of a family (0.0.0.0/0, ::/0, or
    # ranges whose union is that) make uvicorn trust X-Forwarded-For from all of them, which is what
    # the refused "*" does. The load still accepts them; naming them is the fix. Read by the load's
    # own parser, _parse_trusted_proxy, which parses as uvicorn's _TrustedHosts does (__main__ hands
    # it the list plus each IPv4 entry's other spelling, uvicorn_trusted_hosts) and refuses at least
    # a host-bits entry such as "10.1.2.3/0" (BACKLOG #2488) and a zoned one (#3042), so none
    # reaches this check. A mapped entry counts as the IPv4 range it names (#3042), and an IPv4 entry
    # toward IPv6 as its mapped twin, since uvicorn is handed that twin too (#3393). Not gated on
    # sign-in: a forged source address poisons the audit trail either way.
    # A range short of a whole family is named too, with its own wording: any host inside it may
    # forge X-Forwarded-For, which poisons the same three signals for that range's hosts. Every
    # entry covering more than one address counts, /31 and /127 included; the helper says why.
    # It stays ADVISORY: the load refuses none of these (only allowed_client_networks refuses one).
    # CodeQL's name heuristic reads `trusted_proxies` as a secret (main's alert 209 is that source on
    # an INFO line). The entries reach the serve WARNING and stdout below; no flow is reported today,
    # but a refactor of the helper may raise one. The ranges are quoted on purpose: they are the
    # finding. ADR 0034's 2026-10-03 amendment, rule 3, says how to triage such an alert.
    trust_all, ranges = _classify_proxy_entries(api.trusted_proxies)
    forged = (
        "can declare its own source address, poisoning the audit trail, the per-address sign-in "
        "limit and the new-client-IP step-up signal"
    )
    proxy_risks: list[str] = []
    if trust_all:
        proxy_risks.append(
            f"[api].trusted_proxies includes {', '.join(trust_all)}, which together cover every "
            "address of their family, so X-Forwarded-For is trusted from EVERY such peer, as the "
            f"refused '*' would be -- any client {forged}"
        )
    if ranges:
        proxy_risks.append(
            f"[api].trusted_proxies includes {', '.join(ranges)}, each a range of more than one "
            "address rather than a single proxy host, so X-Forwarded-For is trusted from every "
            f"host inside it -- each such host {forged} (list each proxy's exact address)"
        )
    if proxy_risks:
        # Not "; ": the serve WARNING already joins one loosening to the next with "; ".
        out.append(("trusted_proxies", ". Also, ".join(proxy_risks)))
    # Vault BACKLOG #2385: the [api] bools are under a completeness floor now, and this is the one
    # that was a deviation with no entry. create_app registers the documentation routes only when
    # it is on, and none of them asks for sign-in.
    if api.expose_docs:
        out.append(
            (
                "expose_docs",
                "the engine serves its API documentation routes (at least /docs, /redoc and "
                "/openapi.json) with NO sign-in -- anyone who can reach the API socket reads "
                "every route, parameter and response shape the engine has (the schema, not "
                "message data)",
            )
        )
    # BACKLOG #8725: the API's TLS floor below its shipped 1.3. Conditional on the engine serving TLS
    # on that bind at all: behind a declared terminator with no operator certificate the hop is
    # plaintext, the floor governs nothing, and the acknowledgement below names that hop instead.
    if (
        api.tls_min_version != ApiSettings.model_fields["tls_min_version"].default
        and not api.serves_plaintext_upstream_hop
    ):
        out.append(
            (
                "tls_min_version",
                f"the API listener accepts TLS {api.tls_min_version} handshakes as well as TLS "
                "1.3. A TLS 1.2 handshake sends the server certificate unencrypted, and the client "
                "certificate too where [api].tls_client_ca_file asks for one, and on 1.2 it "
                "is the engine's suite list, not the protocol, that rules out a key exchange "
                "without forward secrecy. Keep it only for a client that cannot speak TLS 1.3",
            )
        )
    # BACKLOG #1179, owner ruling 2026-09-27 (#2006 question (a)): a silent weakening keeps ASVS
    # 12.3.3 at partial, so the acknowledgement is named here as well as warned at serve. Conditional
    # on the hop actually being plaintext, by the predicate serve uses: with an operator tls_cert_file
    # the engine serves that hop over TLS and the acknowledgement is inert.
    if api.plaintext_upstream_hop_acknowledged and api.serves_plaintext_upstream_hop:
        out.append(
            (
                "plaintext_upstream_hop_acknowledged",
                "the proxy-to-engine hop behind [api].tls_terminated_upstream is PLAINTEXT and the "
                "engine does nothing to protect it -- the operator has acknowledged that securing "
                "it is the deploying site's job. At least sign-in credentials, session tokens and "
                "PHI reads cross that hop unencrypted; isolating the hop limits who can read them "
                "but encrypts nothing (set [api].tls_cert_file to serve it over TLS instead)",
            )
        )
    # Vault BACKLOG #2302: the cleartext-archive escape. Named whenever it is set, with or without
    # a store key. It relaxes the write-side refusal with no key; with a key it relaxes nothing,
    # since no verify or restore reads it (BACKLOG #5818), and it is named there too so the flag is
    # on record before the key is ever removed. No instance is refused for setting it (a Manager
    # decision recorded on engine PR 2183), so this entry and the `dr_backup` audit row are its
    # records. The name carries its section because [security] has an `allow_unencrypted_phi`.
    if backup.allow_unencrypted:
        out.append(
            (
                "backup.allow_unencrypted",
                "with no store key the backup runner writes its archive in CLEARTEXT "
                "(.mfbak.plain) instead of refusing -- on a SQLite store that archive holds a "
                "full snapshot, message bodies included, so it can hold PHI. With a store key the "
                "archive is still sealed. Nothing refuses this flag, under "
                "enforcement = enforce or otherwise",
            )
        )
    # Vault BACKLOG #2983 (owner ruling 2026-10-13): the two Vault revocation attestations. Named
    # whenever the flag is set, whether or not a Vault provider is selected, so the text says
    # "wherever the refusal would apply" and claims no hop. The reason is in the entry on purpose:
    # the entry is the record a reviewer reads, and the serve-time warning prints it.
    out.extend(
        (
            switch,
            f"revocation of the Vault server certificate on {hops} is attested as covered outside "
            f"the engine (reason: {reason}) -- the engine verifies that certificate but its own "
            "handshake checks no CRL and no OCSP, and the attestation adds no check. Wherever the "
            "revocation refusal would apply to that hop it is lifted, so a revoked certificate is "
            "caught only if what the reason names really covers it. No CRL lever is built for "
            "these hops. It never lifts a cleartext or verify-off refusal",
        )
        for switch, hops, reason in vault_revocation_attestations(store, secrets)
    )
    # BACKLOG #2193 (owner ruling 2026-10-27): the [alerts] SMTP login and webhook attestations,
    # named whenever the flag is set, as the Vault pairs are, with the reason in the entry.
    out.extend(
        (
            switch,
            f"revocation of the certificate of {hop} is attested as covered outside the engine "
            f"(reason: {reason}) -- the engine verifies that certificate but its own handshake "
            f"checks no OCSP, {crl}. The attestation adds no check. "
            "Wherever the revocation refusal would apply to that hop it is lifted, so a revoked "
            "certificate is caught only if what the reason names really covers it. It never lifts "
            "a cleartext or verify-off refusal",
        )
        for switch, hop, crl, reason in alert_revocation_attestations(alerts)
    )
    # BACKLOG #2193 slice (e), on the ADR 0173 section 12 pattern: the AI endpoint's revocation
    # attestation. Named whenever the flag is set, whatever [ai].mode is, so the text claims no hop
    # is dialled. The reason is in the entry for the same reason as the Vault pairs above.
    # BACKLOG #5527: the CRL clause states the three conditions a CRL check needs, and names the
    # paths that check none, and stays static. Whether the [tls] section reached the app is a fact
    # of the app (app.state.tls_settings: create_app stashes its tls_settings argument, None unless
    # passed, and create_managed_app's lifespan stashes its own at start), not of these arguments.
    # Loopback could be read off ai.endpoint, but the app half would still be static, so both stay
    # named.
    if ai.endpoint_revocation_attested:
        out.append(
            (
                "ai.endpoint_revocation_attested",
                "revocation of the [ai].endpoint server certificate is attested as covered outside "
                f"the engine (reason: {ai.endpoint_revocation_attested_reason}) -- the AI broker "
                "verifies that certificate but its own handshake checks no OCSP, and checks no CRL "
                "unless all three hold: [tls].crl_file is set, the [tls] section reaches the app "
                "serving POST /ai/chat (messagefoundry serve hands it, an embedder's "
                "create_managed_app holds none unless it passes tls_settings, and a direct "
                "create_app none unless it passes tls_settings or sets app.state.tls_settings), "
                "and the endpoint host does not read as loopback, as "
                "config.tls_policy.is_loopback_hop_host reads the host "
                "config.tls_policy.hop_url_host takes from the URL, lowercased and without the "
                "brackets of an IPv6 host. Under that reading at least an endpoint URL holding "
                "127.0.0.1, [::1] or the bare name localhost reads as loopback, and at least the "
                "name localhost with a "
                "trailing dot reads as remote, so it gets the CRL where the other two conditions "
                "hold. So "
                "at least "
                "a loopback endpoint, and an app the [tls] section never reached, check no CRL "
                "whatever [tls].crl_file says. The "
                "attestation adds no check. Where no CRL is checked, the revocation refusal is "
                "lifted wherever it would apply to that hop, so a revoked certificate is caught "
                "there only if what the reason "
                "names really covers it. It never lifts a cleartext refusal",
            )
        )
    # --- the [alerts] SMTP hop (#323 layer 3). Two SEPARATE entries, deliberately: the deviation and the
    # acknowledgment of it are different facts and an operator can hold either without the other. A hop
    # with verification off under enforcement=warn needs no acknowledgment to run, so keying the report
    # on the switch alone would leave the actual weakening invisible — which is the failure mode this
    # registry exists to prevent. Reported at every call site (unlike cleartext_accepted, this is
    # settings-scoped, so `security show` and a graphless GET /security/posture see it completely).
    # Neither names a login, which cannot load beside either shape
    # (AlertsSettings._refuse_a_login_over_an_unauthenticated_hop).
    if alerts.email_smtp_host and alerts.email_from:
        if not alerts.email_use_tls:
            out.append(
                (
                    "email_use_tls",
                    "the [alerts] SMTP hop is CLEARTEXT — operator alert bodies and every per-user "
                    "security-event email (lockout, password/roles change) cross it unencrypted and "
                    "readable by anything on the path",
                )
            )
        elif not alerts.email_tls_verify:
            out.append(
                (
                    "email_tls_verify",
                    "the [alerts] SMTP hop is encrypted but UNAUTHENTICATED — it accepts any "
                    "certificate, so an on-path attacker presenting one reads the alert bodies and "
                    "the per-user security-event email",
                )
            )
    if sec.allow_unverified_alert_smtp_tls:
        out.append(
            (
                "allow_unverified_alert_smtp_tls",
                "an unauthenticated [alerts] SMTP hop with no login is permitted to start an "
                "enforcing PHI instance — the serve gate that would otherwise refuse it is "
                "acknowledged away",
            )
        )
    if sec.allow_over_granted_store_principal:
        out.append(
            (
                "allow_over_granted_store_principal",
                "a store login holding more than the documented least-privilege grant is permitted "
                "to start an enforcing instance (ADR 0199) — the refusal the startup privilege "
                "preflight would otherwise raise is acknowledged away",
            )
        )
    if sec.allow_over_granted_vault_token:
        out.append(
            (
                "allow_over_granted_vault_token",
                "a Vault token holding a grant in the refusing class (the root policy, or a grant "
                "on an administrative path or on a Transit key's control, export, backup or "
                "restore path, or one that creates, rewrites or deletes a Transit key) is permitted to start an enforcing instance (ADR 0216) — the refusal the startup "
                "Vault privilege preflight would otherwise raise is acknowledged away",
            )
        )
    if sec.allow_remote_debugging:
        out.append(REMOTE_DEBUG_ACCEPTANCE_LOOSENING)  # vault BACKLOG #2700
    # BACKLOG #1182: while the opt-in static-credential refusal is ON, each per-hop opt-out is a
    # deliberate departure from it, so the opt-outs are the loosening. With the refusal OFF (the shipped
    # default, owner decision 2026-09-23) nothing is refused and an opt-out is inert, so it is not
    # reported; the static-credential inventory itself is GET /security/posture's
    # `static_credential_hops` and `messagefoundry check`'s static-credentials line.
    if sec.require_nonstatic_credentials and sec.static_credential_accepted:
        named = ", ".join(sorted(sec.static_credential_accepted))
        out.append(
            (
                "static_credential_accepted",
                f"{len(sec.static_credential_accepted)} opt-out(s) from the static-credential refusal "
                f"are declared ({named}) — each named hop that exists runs on an unchanging "
                "credential or none, which ASVS 13.2.1 asks backend hops not to do (the serve log "
                "names any opt-out that matches no hop)",
            )
        )
    # --- the CONNECTION-scoped deviations (ADR 0153 decision 2; #333). None is a [security] switch, but
    # each is a declared departure from the one shipped posture, so they belong in the one registry an
    # operator reads — a deviation the registry cannot see is a second posture by the back door.
    if cleartext_hops:
        named = ", ".join(sorted(cleartext_hops))
        out.append(
            (
                "cleartext_accepted",
                f"{len(cleartext_hops)} connection(s) cross a CLEARTEXT hop by declaration "
                f"({named}) — the payload, and any credential the connection carries, ride those hops "
                "unencrypted and readable by anything on the path, except an HTTP-family credential "
                "other than a forward-proxy login, which is still refused to a host off this machine "
                "(vault BACKLOG #3533 item 4)",
            )
        )
    if expiry_relaxed_hops:
        named = ", ".join(sorted(expiry_relaxed_hops))
        # BOTH halves, deliberately. Stating only the risk would overstate it (this is not verify-off:
        # ADR 0094 ORs one flag, X509_V_FLAG_NO_CHECK_TIME) and stating only the mitigation would be the
        # compensating-control-on-a-false-premise shape. An operator deciding whether to keep a bridge
        # open needs to know exactly which check is off and that nothing expires it.
        out.append(
            (
                "tls_allow_expired",
                f"{len(expiry_relaxed_hops)} connection(s) accept an EXPIRED server "
                f"certificate ({named}) — indefinitely, with nothing that expires the relaxation or "
                "re-checks it, and at least the validity periods of the intermediates and the "
                "trust anchor, and a CRL's own validity window, go unchecked too; the chain's "
                "signatures and key usage are still verified, and so is the hostname match unless "
                "the same connection also sets tls_check_hostname=false (listed under its own "
                "entry), so this is narrower than verify-off",
            )
        )
    if hostname_unchecked_hops:
        named = ", ".join(sorted(hostname_unchecked_hops))
        # BOTH halves, for the reason tls_allow_expired gives above. The chain IS verified, so this
        # is not verify-off; the name is NOT, so a certificate for any host that chains to the
        # anchor is accepted. Stating only the first half would be the false-premise shape.
        out.append(
            (
                "tls_check_hostname",
                f"{len(hostname_unchecked_hops)} connection(s) declare tls_check_hostname=false "
                f"({named}) — on a verifying hop that dials out, the chain is still verified, but "
                "any certificate that chains to the trust anchor is accepted whatever host it "
                "names, so anyone holding one could impersonate the peer and read the payload. An "
                "env() value is listed because it cannot be read before it resolves",
            )
        )
    if query_credential_hops:
        named = ", ".join(sorted(query_credential_hops))
        out.append(
            (
                "url_query_credential",
                f"{len(query_credential_hops)} connection(s) carry a credential in the "
                f"endpoint url's query string ({named}) — it rides the request line, so the "
                "partner's and any proxy's access log holds it; the engine's own log lines drop the "
                "query, its settings views withhold the URL, and on an https hop TLS still encrypts "
                "it on the wire",
            )
        )
    if unverified_db_hops:
        named = ", ".join(sorted(unverified_db_hops))
        out.append(
            (
                "generic_odbc_tls_unenforced",
                f"{len(unverified_db_hops)} generic-ODBC database connection(s) set no usable TLS "
                f"mode their driver family reads in odbc_params, or set one to a no-TLS value "
                f"({named}) — MessageFoundry cannot "
                "introspect an arbitrary driver's TLS, so these hops are judged by the cleartext-hop "
                "gate, not the SQL Server weakened-TLS refusal. An enforcing instance refuses each "
                "one at construction unless it is on-box, declares tls_hop_attested, or (outbound "
                "only) declares cleartext_accepted; a non-enforcing instance builds it with a "
                "WARNING. A blank, padded or boolean mode value is refused at build on any "
                "posture, and no declaration lifts that. A hop that is built may carry the rows, "
                "and the DSN credential, in plaintext. A name marked possibly generic has an env() "
                "dialect this reading could not resolve, and the above holds of it only if it "
                "resolves to generic. A name marked possibly delegated has an env() odbc_driver "
                "this reading could not resolve, and the above holds of it only if that driver's "
                "family does not count its mode",
            )
        )
    # Owner ruling 2026-09-24: the one per-hop declaration that ALLOWs rather than WARNs, so it is the
    # one an audit most needs to see. The engine takes the operator's word that the hop is secure.
    if attested_hops:
        named = ", ".join(sorted(attested_hops))
        out.append(
            (
                "tls_hop_attested",
                f"{len(attested_hops)} connection(s) are ATTESTED secure by means the engine cannot "
                f"see ({named}) — the engine stops protecting those hops and ALLOWs a cleartext or "
                "verify-off crossing it would otherwise refuse; if an attestation is false, the payload "
                "and any credential cross in the clear, except an HTTP-family credential, which is "
                "still refused over cleartext http off this machine or with verification off",
            )
        )
    if revocation_attested_hops:
        named = ", ".join(sorted(revocation_attested_hops))
        # BOTH halves, for the reason tls_allow_expired gives above, and each stated only as far as
        # it is true. The attestation relaxes ONE refusal (revocation) wherever it would apply; it
        # does not claim the hop verifies a chain, because authoring checks only the flag/reason
        # pair and cannot know the hop's TLS shape. What it cannot do is reach a cleartext or
        # verify-off hop, whose own refusals it never lifts -- that is the true mitigation.
        out.append(
            (
                "tls_revocation_attested",
                f"{len(revocation_attested_hops)} connection(s) attest that certificate revocation "
                f"is checked outside the engine ({named}) — wherever the posture-keyed revocation "
                "refusal would apply to those hops it is lifted, so a revoked certificate is caught "
                "only if that external PKI control works; the attestation never lifts a cleartext "
                "or verify-off refusal",
            )
        )
    # Vault BACKLOG #2571: the FHIR path-form update, relaxing owner ruling R3 (ASVS 14.2.1). Advisory,
    # like tls_allow_expired: no gate keys on it. What is in the URL is the resource id, so the
    # text says where that id is written down and makes no claim about what the id is.
    if path_form_fhir_hops:
        named = ", ".join(sorted(path_form_fhir_hops))
        out.append(
            (
                "update_url_form",
                f"{len(path_form_fhir_hops)} FHIR connection(s) send updates in the PATH form, "
                f"or may where marked possibly ({named}) — each such update puts the message's "
                "resource id in the request URL, so the receiving server's access log, and any "
                "proxy log on the path, holds it; an id can be a medical record number or "
                "another identifier. The shipped transaction form keeps the id out of the URL. "
                "A name marked possibly has an env() value this reading could not resolve",
            )
        )
    # ADR 0139: the engine-to-sidecar hop of an ECH connection. docs/SECURITY-LOOSENING.md,
    # `ech_sidecar`, says why it is listed although it is loopback.
    if ech_cleartext_sidecar_hops:
        named = ", ".join(sorted(ech_cleartext_sidecar_hops))
        out.append(
            (
                "ech_sidecar",
                f"{len(ech_cleartext_sidecar_hops)} REST connection(s) send through an ECH sidecar "
                f"at an http:// URL ({named}) — the engine-to-sidecar hop on this host is "
                "CLEARTEXT, and it carries the request body and every request header, any "
                "credential included, and on a SMART or OAuth2 connection the token-endpoint "
                "request with its client credential. A process on this host that can capture "
                "loopback traffic, or that binds the sidecar's port first, reads them. An https "
                "sidecar listener encrypts the hop. A name marked possibly has an env() value this "
                "reading could not resolve, and the above holds of it only if it resolves to an "
                "http:// sidecar with ech_egress on",
            )
        )
    # BACKLOG #5525, owner ruling 2026-11-10: an HTTP listener that keys its failed-attempt budget
    # on the client a listed proxy forwards. Reported for any non-empty list, as [api] ranges are
    # for theirs: each listed proxy may key the budget on any address it writes.
    if listener_trusted_proxy_hops:
        named = ", ".join(sorted(listener_trusted_proxy_hops))
        out.append(
            (
                "listener_trusted_proxies",
                f"{len(listener_trusted_proxy_hops)} HTTP listener(s) key the failed-attempt budget "
                f"on the client address a listed proxy writes in X-Forwarded-For ({named}) -- "
                "each listed proxy, and every host inside a listed range, may write any address "
                "there and so hold a fresh per-peer budget per address (for most IPv6, per /64). Guessing "
                "through it is then bounded by the global budget, plus the per-peer budget of each "
                "address it writes that authenticated recently, which the global budget exempts; "
                "writing a partner's address also spends that partner's budget. A name marked "
                "range lists a "
                "range; a name marked possibly has an env() value this reading could not resolve",
            )
        )
    # --- the STORE PRINCIPAL's observed privilege posture (#1008, ASVS 13.2.2). An OBSERVATION, like
    # the connection-scoped entries above and unlike every switch: the deviation is what the
    # engine's own database credential turns out to hold, which no [store] flag declares. Both arms are
    # reported and they read DIFFERENTLY on purpose — "could not observe" is the ABSENCE of a clean
    # result, and collapsing it into silence would make this registry assert a posture nobody checked.
    if store_privilege is not None:
        if store_privilege.status is StorePrivilegeStatus.UNOBSERVABLE:
            out.append(
                (
                    "store_principal_privileges_unobserved",
                    "the store principal's EFFECTIVE privileges could not be read "
                    f"({store_privilege.detail}) — the least-privilege grant both server-DB runbooks "
                    "prescribe is UNVERIFIED on this instance, so an over-granted database credential "
                    "would not be detected here; this is the absence of a clean result, not one",
                )
            )
        elif store_privilege.excess:
            named = ", ".join(store_privilege.excess)
            not_read = (
                "; these grants were not read, so the list may be incomplete: "
                f"{', '.join(store_privilege.unread)}"
                if store_privilege.unread
                else ""
            )
            out.append(
                (
                    "store_principal_over_granted",
                    f"the store principal holds {len(store_privilege.excess)} privilege(s) BEYOND the "
                    f"least-privilege grant docs/DEPLOY-SERVER-DB.md prescribes ({named}) — the "
                    "engine's own database credential can reach data and administrative operations "
                    f"its runbook says it must not{not_read}",
                )
            )
    # --- the AUDIT CHAIN's observed keying (BACKLOG #1905). An observation, like the entry above: no
    # switch declares it. A store that holds a key but opened onto a chain that holds keyless rows
    # carries rows a writer with no key could have recomputed, and nothing else in this registry
    # would say so -- the at-rest entries report a MISSING key, and here the key is present.
    if audit_chain_unkeyed:
        out.append(
            (
                "audit_chain_unkeyed",
                "the audit chain holds keyless rows although a store key is configured -- it does "
                "not open with a genesis row naming its key. A store that holds a key requires "
                "every audit row keyed, so `messagefoundry audit-verify` reports this chain as "
                "broken, and no command converts the earlier rows. If the store was first started "
                "without its key, start a new store with the key configured; otherwise treat the "
                "chain as altered",
            )
        )
    # --- the engine PROCESS's observed remote-debugging state (vault BACKLOG #2700). An observation
    # like the two above: no setting declares it, it follows from how the interpreter was started.
    # The wording lives beside the hook, in one place for this registry and `supervise`.
    if remote_debug is not None and (entry := remote_debug_loosening(remote_debug)) is not None:
        out.append(entry)
    # --- the engine PROCESS's observed launch and start-up code (vault BACKLOG #2701). The same
    # kind of observation, with its wording beside its reader for the same reason.
    if startup is not None:
        out.extend(startup_loosenings(startup))
    # --- the engine PROCESS's own Windows service environment (vault BACKLOG #2595, #2601;
    # key-custody slice S2a). A store key reaching a service through its environment, an engine
    # secret in the service's registry-held NSSM list, and a list that could not be read.
    if service_env is not None:
        out.extend(service_env_loosenings(service_env))
    # --- the store key's custody (vault BACKLOG #3411, key custody slice S3). `store_id_not_pinned`
    # is read from the settings; the other two from what this process's own open of a host blob
    # found, read from the process as the docstring says, with their wording beside that record.
    from messagefoundry.custody_posture import key_custody_loosenings, observed_key_custody

    out.extend(
        key_custody_loosenings(
            key_provider=store.key_provider,
            cipher_provider=store.cipher_provider,
            observed=observed_key_custody(),
        )
    )
    # --- [store].schema_management = auto on a server backend (#305, ASVS 13.2.2). External is the
    # server-DB default; auto hands the schema DDL back to the runtime principal, which then needs
    # standing DDL rights. SQLite resolves to auto by construction and is never reported.
    if (
        store.backend is not StoreBackend.SQLITE
        and store.resolved_schema_management() is SchemaManagement.AUTO
    ):
        out.append(
            (
                "schema_management",
                "the engine runs its own schema DDL at open ([store].schema_management = 'auto'), so "
                "its runtime database principal must hold standing DDL rights (db_ddladmin on SQL "
                "Server, CREATE on the schema on Postgres) that steady-state operation never uses",
            )
        )
    return out


def settings_error_detail(exc: Exception) -> str:
    """Return a :func:`load_settings` failure as text, WITHOUT pydantic's ``input``.

    Each message is returned as written, so what a message quotes is still in the text.

    WHY ``str(exc)`` WAS NOT SAFE. Pydantic gives every error an ``input``, and for an ``after``-mode
    model validator that is the whole section's input mapping. The secrets in ``_FILE_SECRET_KEYS``
    come from the environment (``MEFOR_STORE_PASSWORD`` and siblings) and are in that mapping, so one
    missing ``[store].server`` rendered the store password into whatever the caller did with the
    string. A long value is not safer: pydantic abbreviates a long ``input_value`` repr from the
    middle, so a 32-character password loses its head and discloses its tail.

    SINCE BACKLOG #296 THE SETTINGS MODELS STRIP THE INPUT THEMSELVES. Every ``_Section`` and
    :class:`ServiceSettings` re-raises each error with its input replaced by :data:`HIDDEN_INPUT`
    (``_InputHidingModel``), so ``str(exc)``, ``exc.errors()`` and ``exc.json()`` carry the
    placeholder, never the refused mapping.

    THE CLI ARMS THAT PRINT A WHOLE-FILE LOAD FAILURE ARE MEANT TO RENDER IT HERE TOO (vault
    BACKLOG #2760), so neither layer rests on the other: a model added later outside
    ``_InputHidingModel`` still prints no input through them. Most reach it through
    ``__main__._load_service_settings``, including the post-write ``validate`` callback of
    ``security set`` and ``alert add``/``remove``, whose reload is the whole file plus the
    environment layer and not the JSON the operator typed. ``tests/test_cli_settings_error_render.py``
    holds at least the arms it lists to this; a new arm belongs there. Some arms print ``str(exc)``
    on purpose, at least the operator-input prechecks (``invalid [security] value``, ``invalid alert
    rule``) and ``security show``'s read of the file's own ``[security]`` table: none of those
    reads the environment.

    THE MESSAGE IS NOT HIDDEN, AND THIS FUNCTION RETURNS IT. A validator that quotes the value it
    refused still shows it, here and in ``str(exc)``: at least the ``[api].trusted_proxies`` entry
    refusals do, and several path and enum refusals. A URL can carry a credential, so a validator
    message must name the setting and never quote a secret value. Callers print the returned text
    to at least stderr, a service log and ``security show``'s JSON. At least the ``[backup]`` and
    ``[dr]`` URL refusals quote no part of the URL for that reason, the text in front of ``://``
    included, because that text is the value's own and not a known word (vault BACKLOG #2850,
    :func:`_is_local_or_unc_path`).

    NOT COVERED: A MESSAGE NO VALIDATOR WROTE. At least the ``AuthSettings`` OIDC endpoint loop lets
    the ``ValueError`` from ``urlsplit`` pass, and that message quotes the URL's netloc, its
    userinfo included.

    THIS IS STILL THE RENDERER TO REACH FOR. Field path plus message is shorter than pydantic's text,
    is capped at ``_ERROR_DETAIL_ROWS``, and drops the ``input`` of a ``ValidationError`` from a model
    that is not a settings model, such as an ``[[alerts.rules]]`` rule.
    """
    from pydantic import ValidationError

    if isinstance(exc, ValidationError):
        errors = exc.errors(include_url=False)
        rows = [
            f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}"
            for err in errors[:_ERROR_DETAIL_ROWS]
        ]
        extra = (
            ""
            if len(errors) <= _ERROR_DETAIL_ROWS
            else f" (+{len(errors) - _ERROR_DETAIL_ROWS} more)"
        )
        return "; ".join(rows) + extra
    # Any other exception is returned as its own text: at least a plain ValueError from the loader,
    # with whatever text it was raised with, and FileNotFoundError/OSError, which carry a path.
    return str(exc)


def settings_file_path(config_path: str | Path | None) -> Path:
    """The settings file :func:`load_settings` reads for ``config_path``: that path, else
    ``./messagefoundry.toml``, which it reads only when it exists. One rule, so the ``serve`` start
    check vets the file the load read (vault BACKLOG #2626)."""
    return Path(config_path) if config_path is not None else Path(_DEFAULT_FILE)


def load_settings(
    *,
    config_path: str | Path | None = None,
    cli: Mapping[str, Mapping[str, Any]] | None = None,
    environ: Mapping[str, str] | None = None,
    default_file: bool = True,
) -> ServiceSettings:
    """Resolve settings with CLI > secrets directory > env > file > default precedence.

    The secrets directory supplies only the secret-class settings, and only when
    ``MEFOR_SECRETS_DIRECTORY`` names one (vault BACKLOG #2595, ADR 0214).

    ``config_path`` reads that TOML file (error if it's missing); when ``None``, ``./messagefoundry.toml``
    is used **only if it exists**. ``cli`` is a nested ``{section: {key: value}}`` of explicitly-provided
    CLI overrides (omit a key to fall through). ``environ`` defaults to ``os.environ``.

    ``default_file=False`` with no ``config_path`` reads no file at all: settings come from the
    environment, ``cli`` and the defaults. ``messagefoundry check`` needs that for an instance declared
    in the environment alone, whose settings must not pick up a stray ``messagefoundry.toml`` in
    whatever directory the gate runs from (vault BACKLOG #2355).
    """
    environ = os.environ if environ is None else environ
    data: dict[str, dict[str, Any]] = {}
    file_data: Mapping[str, Any] = {}

    path = settings_file_path(config_path)
    if config_path is not None and not path.exists():
        raise FileNotFoundError(f"service config not found: {path}")
    if (config_path is not None or default_file) and path.exists():
        with path.open("rb") as fh:
            file_data = tomllib.load(fh)
        _warn_file_secrets(file_data, path)
        _merge(data, file_data)

    _merge(data, _env_overrides(environ))

    # ADR 0118: the [security] section is the canonical home for the posture switches. Reject the legacy
    # keys in their old sections (file+env), then desugar [security] into the internal fields it replaces
    # — BEFORE the CLI merge, so a --host/--db override still wins over a [security] value.
    #
    # First, what the env refusal below lets through and still looks like a setting nothing will
    # read (vault BACKLOG #2600): a warning, because the engine cannot know every MEFOR_* name
    # another tool owns. Names only, no value. Logged before every refusal here, so a refused key
    # does not hide a mistyped variable until the next start.
    for line in _unread_env_lines(environ, data):
        _log.warning("%s", line)
    _reject_relocated_keys(data)
    # After _reject_relocated_keys so a MOVED key keeps its specific "moved to [security].X" message, and
    # over `file_data` rather than `data` so it never sees a key the env overlay or the desugar wrote.
    _reject_unknown_file_keys(file_data)
    # The same refusal for the environment layer (vault BACKLOG #2600). After the relocated-key
    # check, so a moved or removed key keeps its own message. Before the model is built, so a
    # typo that causes a validation error is named. Over `environ` itself, so it reports the
    # variable as the operator spelled it; `data` is read for what the settings name.
    _reject_unknown_env_keys(environ, data)
    # The secrets directory (vault BACKLOG #2595, ADR 0214), after the unread-variable warnings and
    # the refusals above, so a directory it refuses does not hide a mistyped variable or key
    # until the next start. It writes only secret values, which nothing above reads.
    _merge(data, _secrets_directory_overrides(environ))
    _desugar_security(data)

    if cli:
        _merge(data, cli)

    settings = ServiceSettings.model_validate(data)
    _reject_passed_secret_references(settings, data)
    # AFTER the CLI merge, so a `--host` that moved the socket off-box is reported as the posture
    # loosening it is. One-way: it only ever ADDS a loosening. See the helper for why.
    _reconcile_effective_bind(settings)
    if settings.cluster.vip.enabled:
        # Configuration only in this build (ADR 0056). Say so, or an operator who switched it on finds
        # out at the first failover that the address never moved.
        _log.warning(
            "[cluster.vip].enabled is true, but this build has no engine-managed VIP controller: nothing "
            "binds, releases or announces %s. Keep the external floating VIP or load balancer in front "
            "of the cluster (ADR 0056).",
            settings.cluster.vip.address,
        )
    return settings


#: The settings that refuse running a store with NO key (BACKLOG #1905, #1916). Each value names the
#: setting an operator changes, so a caller can say which one refused without restating the rule.
KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION = "[store].require_encryption"
KEYLESS_REFUSED_BY_NO_OPT_OUT = "[security].allow_unencrypted_phi"
KEYLESS_REFUSED_BY_NO_STRICT_ACK = "[security].allow_unencrypted_phi_under_strict_enforcement"
#: A key IS set, but the pinned built-in ``[store].key_provider`` does not read it (BACKLOG #2077),
#: or a retired key is set with no active key, an active key of blanks only counting as none
#: (BACKLOG #5310, #5308). Not an opt-out question in either case, so no opt-out waives it: the
#: settings name a key the store would not use. ``keyless_opt_out_refusal`` never returns this;
#: ``__main__._keyless_store_gate`` does, and ``store.base._checked_active_key`` refuses the same
#: cases at open for every other command. The value names ``[store].key_provider``, which is not the
#: retired case's setting, so no caller prints it: each prints ``__main__._unread_key_text``, which
#: names the cause (BACKLOG #8269).
KEYLESS_REFUSED_BY_UNREAD_KEY = "[store].key_provider"


def keyless_opt_out_refusal(store: StoreSettings, security: SecuritySettings) -> str | None:
    """Which setting refuses running this store with no key, or ``None`` when the audited opt-out applies.

    The at-rest opt-out rule, stated once. ``serve`` and ``provision-admin`` apply it before they open
    anything; ``open_store`` applies it to every command at the one moment it matters -- a fresh store
    with no keying secret, whose first audit row would start a chain that stays keyless.

    It does not ask whether a key is CONFIGURED, on purpose. A key named in the settings that the key
    provider does not resolve still opens the store keyless, and that must be refused exactly as an
    absent key is. (A pinned built-in provider that ignores the key that is set is refused earlier,
    when the key resolves, since BACKLOG #2077; this rule stays the backstop for anything else.)
    ``[store].require_encryption`` wins over the opt-out; under ``[security].enforcement = enforce``
    the opt-out needs its second acknowledgment (ADR 0140)."""
    if store.require_encryption:
        return KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION
    if not store.allow_unencrypted_phi:
        return KEYLESS_REFUSED_BY_NO_OPT_OUT
    if (
        security.enforcement is SecurityEnforcement.ENFORCE
        and not security.allow_unencrypted_phi_under_strict_enforcement
    ):
        return KEYLESS_REFUSED_BY_NO_STRICT_ACK
    return None


#: Directory settings whose WHOLE tree the engine owns (BACKLOG #1188): an archive inside one is
#: refused as well as one that is or holds it. ``base_dir`` is the config-repo root, which commonly
#: holds watch directories, so it is guarded as a directory only.
_OWNED_TREE_NAMES: frozenset[str] = frozenset({"destination"})
_NOT_A_TREE: frozenset[str] = frozenset({"base_dir"})


def engine_owned_dirs(
    models: Iterable[object],
    *,
    dirs: Iterable[str | Path | None] = (),
    trees: Iterable[str | Path | None] = (),
    files: Iterable[str | Path | None] = (),
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """The engine's own directories, which no ``.processed`` archive sweep may reach (BACKLOG #1188),
    as ``(dirs, trees)``: an archive directory that is, or holds, any of either is refused, and one
    inside a tree is refused too.

    Read from every settings model given, recursively, by field name, so a setting added later is
    covered without a list to keep: at least a ``*_file``, ``*_files`` or ``*_path`` setting (and the
    store's ``path`` and ``[logging].file``) contributes its parent directory, and a ``*_dir`` setting or the backup
    ``destination`` contributes a tree (``base_dir``, the config-repo root, only a directory). A value
    that names a URL is skipped. ``dirs``, ``trees`` and ``files`` add paths the settings models do
    not hold, the config directory or the served TLS certificate say. Relative paths are taken
    against the working directory, as the engine opens them."""
    out_dirs: list[Path] = []
    out_trees: list[Path] = []

    def usable(value: object) -> str | None:
        if isinstance(value, Path):
            value = str(value)
        if not isinstance(value, str) or not value.strip() or "://" in value:
            return None
        return value

    def add_file(value: object) -> None:
        if (v := usable(value)) is not None:
            out_dirs.append(Path(os.path.abspath(v)).parent)

    def walk(model: object, seen: set[int]) -> None:
        if not isinstance(model, BaseModel) or id(model) in seen:
            return
        seen.add(id(model))
        for name in type(model).model_fields:
            value = getattr(model, name, None)
            if isinstance(value, BaseModel):
                walk(value, seen)
            elif name.endswith("_url") or "redirect" in name:
                continue
            elif name.endswith("_files") and isinstance(value, list | tuple):
                for item in value:
                    add_file(item)
            elif name.endswith(("_file", "_path")) or name in ("path", "file"):
                add_file(value)
            elif (name.endswith("_dir") or name in _OWNED_TREE_NAMES) and (
                v := usable(value)
            ) is not None:
                target = out_dirs if name in _NOT_A_TREE else out_trees
                target.append(Path(os.path.abspath(v)))

    seen: set[int] = set()
    for model in models:
        walk(model, seen)
    for d in dirs:
        if (v := usable(d)) is not None:
            out_dirs.append(Path(os.path.abspath(v)))
    for d in trees:
        if (v := usable(d)) is not None:
            out_trees.append(Path(os.path.abspath(v)))
    for f in files:
        add_file(f)
    return tuple(dict.fromkeys(out_dirs)), tuple(dict.fromkeys(out_trees))
