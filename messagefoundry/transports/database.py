# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""DATABASE transport: a SQL destination that runs one parameterized statement per payload.

The **destination** executes the operator-declared ``statement`` (an INSERT/UPDATE or a stored-procedure
call) against an outbound database, binding the payload's fields to the statement's ``:name``
parameters. The transport rides **``aioodbc``** (ADR 0003) — the ``[sqlserver]`` extra
(``pip install 'messagefoundry[sqlserver]'``), **lazily imported** so SQLite-only installs never touch it.

**Two dialects (#66).** ``dialect='sqlserver'`` (default) is the **SQL Server preset** — the Microsoft ODBC
Driver 18, T-SQL-flavoured DSN with the ``Encrypt``/``TrustServerCertificate`` TLS posture and its
weakened-TLS refusal (:func:`_build_dsn`); **production / supported**, exercised by the CI SQL Server
job. ``dialect='generic'`` is a **generic ODBC path** decoupled from Driver-18/T-SQL: the operator names
an OS-installed ODBC driver that reads ``SERVER`` (PostgreSQL / MySQL) + supplies driver keywords via ``odbc_params``
(:func:`_build_odbc_dsn`), so no new Python DB-driver dependency is needed. ``odbc_params`` takes a fixed
list of keywords (:data:`_ODBC_PARAM_ALLOWLIST`): the list is hand-chosen, no keyword is on it in order to
name a host, and a file keyword's value is screened separately: by its spelling, and on Windows
by a best-effort check of where the path leads (:func:`names_another_host`).
``[egress].allowed_db`` reads the host from the ``server`` setting (vault BACKLOG #2577). The list covers
keywords only, and relies on at least a driver named on the escape list reading the ``}}`` escape in a
braced password (:func:`_odbc_password`), and the driver reading ``SERVER`` as its target
(docs/CONNECTIONS.md, *Accepted ``odbc_params`` keywords*). On the generic path TLS is the operator's responsibility (configured through
the driver's own keyword) — MessageFoundry
cannot introspect an arbitrary driver's TLS posture, so the SQL-Server weakened-TLS refusal does not apply.
Construction logs the delegation as a fail-safe (a WARNING when no TLS mode is set, or one says no TLS — see
:func:`_warn_generic_tls_unenforced`) and **gates it**: a generic hop whose ``odbc_params`` say TLS is not
required, or set no mode, goes through the shared cleartext-hop authority like every other cleartext transport, so an
enforcing instance refuses it off-loopback rather than crossing in the clear (BACKLOG #1178 — see
:func:`generic_cleartext_hop_guard`). The live aioodbc round-trip is exercised by the CI SQL Server service-container job
(``tests/test_database_connector_integration.py``); the connector logic is also unit-tested with a
faked driver. The SQL Server *store* backend is a **separate** (also production) layer — this
connector does not depend on it.

**Parameters.** The Handler produces a **JSON object** body; the connector binds its keys to the
``:name`` placeholders in ``statement`` (translated to positional ODBC ``?`` — always parameterized,
never string-built, so a value can't inject SQL). A ``:name`` must not appear inside a quoted string
literal in the statement (bind dynamic strings as parameters, which is the correct practice anyway).

**Error mapping.** A *transient* DB failure (connection drop / deadlock / timeout — SQLSTATE class
``08``/``40`` or ``HYTxx``) → :class:`DeliveryError` (the lane retries). A *permanent* failure
(constraint / data / syntax) and a payload that doesn't match the statement → :class:`NegativeAckError`
(``permanent=True``) → dead-letter, since a retry can't fix it.

**Idempotency.** Delivery is at-least-once, so a retry **re-executes** the statement. Use an idempotent
write (``MERGE``/upsert on a natural key, or a de-dup) so a retry doesn't double-apply. See
docs/CONNECTIONS.md.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import errno
import json
import logging
import ntpath
import os
import re
import sys
import weakref
from collections.abc import Awaitable, Callable, Coroutine, Generator, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from functools import cache, partial
from itertools import islice
from typing import Any, NamedTuple, TypeGuard, cast

from messagefoundry.auth.anchor_path import (
    LINK,
    SHARE_CAUSE,
    WinProbe,
    _win_probe,
    query_drive_target,
    walk_name_cause,
    windows_chain,
)
from messagefoundry.auth.trust_anchors import (
    _CONNECTION_ANCHOR_KEYS,
    ENCRYPTION_HEADER_SCOPE,
    PRIVATE_KEY_SCOPE,
    AnchorReadFault,
    AnchorSettingRefused,
    TrustAnchorError,
    has_encryption_header_bytes,
    has_private_key_label_bytes,
    inbound_lane_reads_ca,
    read_if_regular,
    refuse_lane_anchor_at_connect,
    unread_ca_reason,
)
from messagefoundry.config.db_lookup import DbLookupError
from messagefoundry.config.models import (
    DEFAULT_DB_CONNECT_TIMEOUT,
    DEFAULT_DB_STATEMENT_TIMEOUT,
    ConnectorType,
    Destination,
    Source,
    bool_setting,
    check_db_connect_timeout,
    flag_from_settings,
    hop_attestation_from_settings,
    whole_seconds,
)
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    EgressSettings,
)
from messagefoundry.config.tls_policy import (
    HOP_ATTESTATION_LEVER,
    HopPosture,
    InsecureHopRefused,
    current_hop_posture,
    hop_name_prefix,
)
from messagefoundry.config.wiring import _is_text_codec
from messagefoundry.connection_names import db_lookup_record_name, inbound_record_name
from messagefoundry.controlchars import has_control_char
from messagefoundry.hostlist import names_no_host
from messagefoundry.keywrap import KeyWrapRefused, refuse_weak_key_wrap
from messagefoundry.odbc_call_gate import (
    CallGate,
    UngatedConnectionError,
    call_gate,
    close_one_shot,
    drop_handle,
    raw_cursor,
    report_once,
    require_call_gate,
)
from messagefoundry.odbc_dsn import odbc_brace, odbc_connection_string
from messagefoundry.odbc_env import disable_driver_manager_pooling, is_odbc_connect
from messagefoundry.path_reach import UNREACHABLE_WINERRORS
from messagefoundry.redaction import (
    UNDER_A_DRIVER_ERROR,
    args_hold_a_message,
    is_a_sqlite_error,
    known_driver_error,
    prints_a_codec_error,
    raised_by_a_driver,
    safe_exc,
    safe_text,
    sqlite_errorname_of,
    sqlstate_text,
)
from messagefoundry.restricted_file import WINERROR_ACCESS_DENIED
from messagefoundry.sqlserver_roles import (
    SQLSERVER_FIXED_DATABASE_ROLES,
    SQLSERVER_FIXED_SERVER_ROLES,
    probed_grant,
)
from messagefoundry.transports.base import (
    DEFAULT_MAX_ITEMS_PER_POLL,
    POLL_STOP_GRACE_S,
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    InboundHandler,
    NegativeAckError,
    PollStopGuard,
    SourceConnector,
    count_setting,
    float_setting,
    insecure_hop_refused,
    intake_open,
    poll_interval,
    port_setting,
    positive_cap,
    register_destination,
    register_source,
    resolve_poll_ceiling,
)
from messagefoundry.transports.db_endpoint import (
    COMMA_PORT_FAMILIES,
    GENERIC_DRIVER_FAMILIES,
    GENERIC_DRIVER_REFUSAL,
    SQLSERVER_DEFAULT_DRIVER,
    SQLSERVER_DEFAULT_PORT,
    generic_driver_family,
    generic_hop_endpoint,
    is_remote_spelling,
    odbc_keyword_name,
    odbc_param,
    sqlserver_preset_refusal,
)
from messagefoundry.transports.framing import declared_encoding
from messagefoundry.transports.mllp import InsecureHopGuard

__all__ = [
    "AutocommitNotConfirmed",
    "DatabaseDestination",
    "DatabaseLookupExecutor",
    "DatabaseSource",
    "LoginRoleReading",
    "LoginRoleVerdict",
    "classify_login_roles",
    "probe_login_roles",
]

logger = logging.getLogger(__name__)

# A `:name` parameter, but not `::` (a PostgreSQL-style cast) and not a `:` preceded by a word char
# (so a time literal like '12:30' inside the SQL is left alone). String-literal colons are otherwise
# the operator's responsibility — bind dynamic strings as parameters, not inline literals.
_PARAM_RE = re.compile(r"(?<![:\w]):(\w+)")

# SQLSTATE classes that are worth retrying: 08 = connection exception, 40 = transaction rollback /
# deadlock (40001); plus the ODBC connect/operation timeouts.
_TRANSIENT_PREFIXES = ("08", "40")
_TRANSIENT_STATES = frozenset({"HYT00", "HYT01"})
# BACKLOG #5713: connect-time states that are the connection's fault, not the message's
# (:func:`_classify_db_error`). Class 28 is "invalid authorization specification"; class IM is the
# ODBC driver manager's own; 01000 is how unixODBC reports a driver library it could not load.
_CREDENTIAL_PREFIXES = ("28",)
# BACKLOG #5748: SQLSTATE class 08 is "connection exception": the link failed, not the statement,
# so the connection is discarded rather than lent again (:func:`_connection_lost`).
_CONNECTION_LOST_PREFIXES = ("08",)
_CONFIG_PREFIXES = ("IM",)
_CONFIG_STATES = frozenset({"01000"})
# BACKLOG #5714: nextset() states that end the walk rather than fail the write. IM001 and HYC00
# are a driver with no SQLMoreResults; HY007 is what pyodbc's own source records the SQL Server
# driver returning after a batch of successful statements.
_NO_NEXTSET_STATES = frozenset({"IM001", "HYC00", "HY007"})
# A fetch state that is the client failing to convert a value, not the statement failing.
_CLIENT_FETCH_STATES = frozenset({"07006"})


def _weakened_tls_permitted(*, attested: bool) -> bool:
    """Whether a weakened (verify-off) customer-DB TLS posture may be used (#200, ADR 0092).

    Only a per-connection ``tls_hop_attested`` ALLOWs it (the operator affirms the hop is secure by
    other means: a proxy-terminated or trusted-segment DB link). Otherwise this is a **STRICT
    verify-off cell** (decision 5), refused at every posture. The connection's login would cross the
    hop, so ``MEFOR_ALLOW_INSECURE_TLS`` does not permit it, even on an instance at
    ``[security].enforcement = warn`` (owner ruling 2026-11-14, vault BACKLOG #3533 item 2). It used
    to take a posture, and the escape on such an instance let the login cross."""
    return attested


def _audit_attested_weakened_tls(cell: str, *, connection: str | None = None) -> None:
    """Loud-log a per-connection attestation that suppresses a weakened-TLS refusal (#200 decision 3 —
    attestation is AUDITED when it crosses a hop that would otherwise be refused).

    It logs at every posture, because the refusal it suppresses holds at every posture: without the
    attestation :func:`_weakened_tls_permitted` refuses the hop even at ``[security].enforcement =
    warn`` (owner ruling 2026-11-14, vault BACKLOG #3533 item 2). It used to log only while
    enforcing, when ``MEFOR_ALLOW_INSECURE_TLS`` could permit the hop at ``warn`` instead."""
    logger.warning(
        "%s%s: weakened TLS permitted by per-connection tls_hop_attested (operator attests the hop is "
        "secure by other means)",
        hop_name_prefix(connection),
        cell,
    )


def _assert_send_hop(
    *,
    weakened: bool,
    attested: bool,
    connection: str | None = None,
) -> None:
    """Zero-I/O byte-crossing re-assertion (#200 decision 4): before a payload crosses a weakened-TLS
    DB hop, re-confirm :func:`_weakened_tls_permitted` still permits it. Raises
    :class:`InsecureHopRefused` (a ``ValueError``) otherwise — a fail-closed tripwire behind the
    construction-time gate. No-op for a non-weakened (verifying-TLS) hop."""
    if weakened and not _weakened_tls_permitted(attested=attested):
        raise InsecureHopRefused(
            f"{hop_name_prefix(connection)}DATABASE destination: refusing to put a payload on a "
            "weakened-TLS database hop "
            "(#200)"
        )


def _build_dsn(
    s: dict[str, Any],
    *,
    read_only: bool = False,
    attested: bool = False,
    connection: str | None = None,
) -> str:
    """Build the ODBC connection string for SQL Server from the connection settings.

    It refuses settings under which the driver might not read ``SERVER={server},{port}`` as one
    host and its port (:func:`~messagefoundry.transports.db_endpoint.sqlserver_preset_refusal`,
    BACKLOG #4873), and a ``server`` that :func:`~messagefoundry.hostlist.names_no_host` reads,
    whatever the posture or declaration (BACKLOG #5512).

    Quoting and the TLS tail: :mod:`messagefoundry.odbc_dsn` (BACKLOG #3714). It sends no
    ``ServerCertificate`` pin. A weakened TLS posture is **refused** (:func:`_weakened_tls_permitted`,
    #200) at every posture, even with ``MEFOR_ALLOW_INSECURE_TLS`` set at
    ``[security].enforcement = warn`` (vault BACKLOG #3533 item 2); ``attested`` (the per-connection ``tls_hop_attested``) is the surgical, audited per-hop opt-in.

    ``read_only`` (the db_lookup pool and, since BACKLOG #2617, the ``DatabaseRef`` sync set it;
    destination/source omit it, keeping their DSN byte-identical) appends ``ApplicationIntent=ReadOnly``
    so the connection advertises read-only intent. Against an Always On availability-group listener
    with read-only routing, that intent sends the connection to a readable secondary, whose data can
    lag the primary's. It is defense-in-depth for the ADR 0010 read-only carve-out, layered with the
    statement guard in :func:`_require_read_only`. **Neither layer is read-only authority.**
    ApplicationIntent is read at least by an Always On availability group, where read-only routing
    or a replica's ``ALLOW_CONNECTIONS`` setting acts on it and a primary set to ``READ_WRITE``
    refuses it, and by Azure SQL read scale-out, which sends it to a read-only replica. Where nothing
    reads it, it changes nothing. A statement guard is a shape test on text. The control that
    actually refuses a write is the privilege of the account this DSN dials, which only the operator
    can set (``docs/CONNECTIONS.md``, BACKLOG #1574)."""
    where = hop_name_prefix(connection)
    # BACKLOG #5512: `str(None)` is the host name `None`, which no check below reads as unnamed,
    # and the DatabaseRef path has no required-setting check ahead of this build.
    if s.get("server", "") is None:
        raise InsecureHopRefused(
            f"{where}DATABASE server names no host; name the host to connect to"
        )
    refusal = sqlserver_preset_refusal(s)
    if refusal is not None:
        raise ValueError(f"{where}DATABASE {refusal}")
    # BACKLOG #5512: after the preset's refusals, so a value holding a comma keeps their remedy,
    # and before the weakened-TLS check, at every posture, as on the generic dialect. `,{port}` is
    # added to whatever `server` holds, so one that names no host reaches the driver as
    # `SERVER=,1433`. No declaration speaks for a hop with no named destination.
    if names_no_host(str(s.get("server", ""))):
        raise InsecureHopRefused(
            f"{where}DATABASE server names no host; name the host to connect to"
        )
    encrypt = bool_setting(s, "encrypt", default=True)
    # Strict: bool("false") is True, so on an attested hop "false" sent TrustServerCertificate=yes
    # (vault BACKLOG #3234).
    trust = flag_from_settings(s, "trust_server_certificate")
    if (trust or not encrypt) and not _weakened_tls_permitted(attested=attested):
        raise ValueError(
            f"{where}DATABASE connection TLS is weakened "
            "(trust_server_certificate=true or encrypt=false), "
            "which is MITM-able, and the connection's login would cross it. Use a trusted server "
            f"certificate with encrypt=true, or set {HOP_ATTESTATION_LEVER} on the connection if the "
            "hop is secure by other means (a proxy-terminated or isolated segment; reported as a "
            f"loosening). {INSECURE_TLS_ESCAPE_ENV}=1 does not permit it, even on an instance at "
            "[security].enforcement = warn."
        )
    auth = str(s.get("auth", "sql")).lower()
    if auth not in ("sql", "integrated", "entra"):
        raise ValueError(f"{where}DATABASE auth must be sql|integrated|entra, got {auth!r}")
    # SERVER must be emitted UNBRACED so the driver parses the ",port" suffix and resolves the host for
    # the TLS handshake — a brace-quoted "SERVER={host},port" is malformed ODBC (content after the
    # closing brace) and breaks certificate handling against a real SQL Server. So the host is
    # *validated* for connection-string metacharacters instead of brace-quoted (the guard used for every
    # other free-text value), exactly like the store backend's connection_string.
    server = str(s["server"])
    # Not printable covers a newline, a tab and a NUL, which a driver manager may read as the end
    # of the string, dropping the port and the TLS tail after it.
    if any(ch in server for ch in ";{}=") or not server.isprintable():
        raise ValueError(
            f"{where}DATABASE server must not contain ';', '{{', '}}', '=', or a control "
            "character (ODBC injection risk)"
        )
    port = port_setting(
        s.get("port", SQLSERVER_DEFAULT_PORT), transport=f"{where}DATABASE connection"
    )
    parts = [
        f"DRIVER={odbc_brace(str(s.get('odbc_driver', SQLSERVER_DEFAULT_DRIVER)))}",
        f"SERVER={server},{port}",
        f"DATABASE={odbc_brace(str(s['database']))}",
        # No login-timeout keyword here, on purpose: see :func:`_login_timeout` (BACKLOG #2089).
        f"APP={odbc_brace(str(s.get('app_name', 'messagefoundry')))}",
    ]
    if auth == "sql":
        parts.append(f"UID={odbc_brace(str(s.get('username') or ''))}")
        parts.append(f"PWD={odbc_brace(str(s.get('password') or ''))}")
    elif auth == "integrated":
        parts.append("Trusted_Connection=yes")
    else:  # entra
        parts.append("Authentication=ActiveDirectoryDefault")
    if read_only:
        # Advertise read-only intent; the docstring says who asks for it. Not a TLS keyword, so it
        # goes in the head, before the TLS tail (messagefoundry.odbc_dsn).
        parts.append("ApplicationIntent=ReadOnly")
    dsn = odbc_connection_string(parts, encrypt=encrypt, trust_server_certificate=trust)
    # Last, once every refusal above has passed, so a connection this builder refuses leaves no
    # audit line saying its weakened hop was permitted.
    if (trust or not encrypt) and attested:
        _audit_attested_weakened_tls("DATABASE connection", connection=connection)
    return dsn


# A valid ODBC connection-string keyword: a letter then letters/digits/spaces/underscores. Rejecting the
# metacharacters (`; { } =`) and newlines is the STORE-5 guard for the operator-supplied generic keys
# (the VALUES are checked by _odbc_literal), so message-influenced data can't smuggle extra keywords.
_ODBC_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 _]*$")

# The ONLY keywords ``odbc_params`` may set on the generic dialect (vault BACKLOG #2577), in the form
# :func:`odbc_keyword_name` compares them in.
#
# WHY A LIST OF WHAT IS ACCEPTED. ``[egress].allowed_db`` is checked against the ``server`` setting, so
# that check means something only while a keyword cannot hand the driver another host. Every ODBC
# driver has its own keywords for a host, an address, a data source name, a socket or a whole option
# string, and a new driver release can add another. A list of refused names would always trail the
# drivers. Here the list is hand-chosen, no keyword is on it in order to name a host,
# and a file keyword's value is screened separately: by its spelling, and on Windows by a
# best-effort check of where the path leads (:func:`names_another_host`).
# :func:`_build_odbc_dsn` refuses everything else when the connection is built.
#
# WHAT EARNS A PLACE. A keyword whose value is a port, a TLS mode, a local file the driver verifies or
# authenticates with, or a session setting. Nothing that names a host, a service, a data source or a
# socket, and nothing that hands the driver an option string, SQL to run or a library to load. The
# connector's own typed settings (driver, server, database, the two credentials) are absent as well:
# a second copy here would leave the driver to choose between the two. A keyword whose only use is
# to stop certificate verification is absent too.
#
# WHAT THE LIST DOES NOT SETTLE. It is a rule about keywords, and relies on at least a driver named
# on the escape list reading the ``}}`` escape in a braced password, and the driver reading
# ``SERVER`` as its target (docs/CONNECTIONS.md, *Accepted ``odbc_params`` keywords*). Which driver ``odbc_driver`` names,
# and what that driver does with the keywords it is sent, are outside it.
#
# ``port`` is here because the generic dialect has no other way to send one. It moves the port and
# never the host.
#
# docs/CONNECTIONS.md prints this list, and tests/test_generic_odbc_param_allowlist.py fails when the
# two differ. Adding a keyword is a reviewed code change, on purpose.
_ODBC_PARAM_ALLOWLIST = frozenset(
    {
        "port",
        # TLS mode, and the local files a driver verifies or authenticates with.
        "sslmode",
        "sslca",
        "sslcapath",
        "sslcert",
        "sslkey",
        "sslpassword",
        "sslcipher",
        "encrypt",
        # Session behaviour.
        "charset",
        "readonly",
        "readtimeout",
        "writetimeout",
        "fetch",
        "usedeclarefetch",
        "boolsaschar",
        "keepalivetime",
        "keepaliveinterval",
    }
)

# The keywords ``odbc_user_key`` / ``odbc_password_key`` may name. Those two settings choose the
# keyword a credential is sent under, so a free name there would be a free keyword with an
# operator-chosen value, which is what the list above exists to refuse.
_ODBC_USER_KEYS = frozenset({"uid", "user", "username", "user id"})
_ODBC_PASSWORD_KEYS = frozenset({"pwd", "password"})

# The listed keywords whose value is a file or directory path, which :func:`_refuse_remote_path`
# screens. A path keyword added to the list above belongs here too; a test holds this a subset.
_ODBC_PATH_KEYS = frozenset({"sslca", "sslcapath", "sslcert", "sslkey"})

# Names an odbc_params keyword as about TLS at all (anything ssl/tls/encrypt-ish). A name says nothing
# about the hop, so presence is never ownership: this picks which keywords' values are read against
# :data:`_ODBC_NO_TLS_VALUES`, and tells "no TLS keyword" from "no TLS mode" in the reason an operator
# reads. Since BACKLOG #1178 a no-TLS value found this way also gates the hop, so this is not
# report-only. It can never clear a hop.
_ODBC_TLS_HINT_RE = re.compile(r"ssl|tls|encrypt", re.IGNORECASE)

# The VALUES of a TLS-ish keyword that mean TLS is NOT REQUIRED on the hop, so the connection may cross
# in plaintext (#333). Matching the key alone was the whole detector, which read `SSLmode=disable` — the
# explicit *no TLS* spelling — as "the operator has taken TLS ownership" and dropped the reminder to
# DEBUG. A deny-list, not an allow-list, and deliberately so: an arbitrary driver's verifying spellings
# are unbounded (`verify-full`, `VERIFY_IDENTITY`, `yes`, `1`, a numeric level), so demanding a known
# GOOD value would warn on every legitimate driver this path exists to support. The known BAD values are
# few, stable and vendor-documented:
#   psqlODBC `sslmode`  : disable (never) / allow (plaintext first) / prefer (opportunistic, silent fallback)
#   MySQL    `SSLMODE`  : DISABLED / PREFERRED (same two shapes)
#   assorted `Encrypt`  : no / 0 / false / off
#   Microsoft ODBC `Encrypt` : optional (version 18 documents it as a synonym for `no`)
#
# Since BACKLOG #5053 and #5035 a mode counts only on the keyword the driver family reads, and for
# psqlODBC and MySQL only at one of that family's own spellings (_DRIVER_FAMILIES), so this list's
# open end matters only for `encrypt` on Microsoft's driver.
#
# KNOWN RESIDUAL, written down rather than implied: an ENCRYPTED-BUT-UNVERIFIED value — psqlODBC
# `require`, MySQL `REQUIRED`, `Encrypt=yes` beside a trust-everything keyword — is NOT on this list and
# stays in the DEBUG branch. It is a real weakening, but a different one: the payload is not in
# plaintext, so the warning's own sentence ("so PHI is not sent in plaintext") would not be true of it,
# and the per-driver spellings for "verified" vs "encrypted only" are not consistent enough to classify
# without guessing. The generic path delegates TLS to the operator by design (ADR 0092); this detector
# exists to make the PLAINTEXT case impossible to miss, not to grade the operator's cipher policy.
_ODBC_NO_TLS_VALUES: tuple[str, ...] = (
    "disable",
    "disabled",
    "allow",
    "prefer",
    "preferred",
    "no",
    "optional",
    "off",
    "false",
    "0",
)


def _no_tls_label(value: object) -> str | None:
    """The word from :data:`_ODBC_NO_TLS_VALUES` that ``value`` spells, matched case-insensitively
    as the earlier regex did, or ``None``. Returns the table's own string, never the caller's."""
    spelled = str(value).strip()
    return next((w for w in _ODBC_NO_TLS_VALUES if re.fullmatch(w, spelled, re.IGNORECASE)), None)


# A keyword that carries a SECRET, never a TLS mode, although `ssl` in its name matches the hint
# (libpq `sslpassword`, BACKLOG #1352). It is not a TLS keyword for either question below: its
# value is never classified or rendered, and its presence is not TLS ownership. Before this, a
# passphrase spelled `off` or `0` was rendered as `sslpassword=off` into the warning, the refusal
# text and every posture report that quotes the classifier's reason.
# Same words as config.wiring._SECRET_ODBC_SUBSTRINGS, which masks these keywords in /metadata.
_ODBC_SECRET_KEY_RE = re.compile(
    r"password|passwd|passphrase|pwd|secret|token|credential", re.IGNORECASE
)


def _is_tls_keyword(name: str) -> bool:
    """True for an ``odbc_params`` keyword about TLS: it matches the TLS hint and is not a
    secret-bearing keyword. Being one sets no mode; :func:`_sets_tls_mode` asks that."""
    return bool(_ODBC_TLS_HINT_RE.search(name)) and not _ODBC_SECRET_KEY_RE.search(name)


def _sets_tls_mode(params: Mapping[str, Any], family: str) -> bool:
    """True when the keyword ``family`` reads as its TLS mode (:data:`_DRIVER_FAMILIES`) has a
    non-blank string value with no blank at either end, and, where that table lists the family's
    spellings, one of them exactly. Anything else sets nothing: the engine has no evidence of how
    the driver reads it, and :func:`_no_tls_label` cannot see a no-TLS word inside a list. Whether
    a counted value is a good one is :func:`generic_odbc_no_tls_params`'s question, not this one.

    The spellings are checked here as well as at build (:func:`_refuse_unread_sslmode`), because
    the posture readers classify specs that were never built (BACKLOG #5035).

    A padded value does not count because a driver that does not trim would read something other
    than the word judged here: psqlODBC switches on the first character, so ``" require"`` would
    select its default. Since BACKLOG #2705 :func:`_build_odbc_dsn` refuses a blank, padded or
    boolean value outright, on any posture, so this matters for the posture readers, which classify
    specs that were never built. :func:`_odbc_keyword` refuses a padded keyword for the same reason.

    Every key is read, not the first spelling of each, so the answer for a table that names a mode
    keyword twice in different case does not depend on key order. The build refuses such a table;
    the posture readers classify specs that were never built."""
    entry = _DRIVER_FAMILIES[family]
    spellings = entry.tls_spellings
    return any(
        odbc_keyword_name(str(key)) == entry.tls_keyword
        and _usable_mode_value(value)
        and (spellings is None or value in spellings)
        for key, value in params.items()
    )


def _usable_mode_value(value: object) -> TypeGuard[str]:
    """Whether ``value`` is a non-blank string with no blank at either end: the only shape a mode
    value can count in (:func:`_sets_tls_mode` says why)."""
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def generic_odbc_no_tls_params(params: Mapping[str, Any]) -> list[str]:
    """Every ``odbc_params`` TLS keyword that is set to a value meaning "TLS not required", as
    ``["KEY=value", ...]`` (#333). Empty when the operator set no such value. The value is rendered
    as the lower-case constant from :data:`_ODBC_NO_TLS_VALUES` it matched, never as supplied, and a
    keyword :data:`_ODBC_SECRET_KEY_RE` names is skipped. What a report can carry is therefore a
    keyword name and one of those words; a secret keyword that regex does not name could still
    be reported as ``KEY=<word>`` when its value is one of them.

    One half of :func:`generic_odbc_tls_unenforced`, the verdict shared by this module's
    construction-time reminder (:func:`_warn_generic_tls_unenforced`) and by the posture readers that
    report the hop to an operator (``config.wiring.unverified_generic_db_hops`` ->
    ``security_loosenings`` / ``GET /security/posture`` / ``messagefoundry check``). One definition, so a
    surface can never report a hop as clean that the log warns about, or the reverse.

    Pure — it reads a mapping and touches nothing else."""
    found: list[str] = []
    for key, value in params.items():
        name = str(key)
        if not _is_tls_keyword(name):
            continue
        label = _no_tls_label(value)
        if label is not None:
            found.append(f"{name}={label}")
    return found


#: The reason a hop gets when its ``odbc_driver`` name places no driver family (BACKLOG #5053).
#: Short, because it rides in a refusal ahead of the host, and a stored failure keeps about 200
#: characters.
UNPLACED_DRIVER_REASON = "odbc_driver names no driver family whose TLS keyword the engine reads"


def generic_odbc_tls_unenforced(params: Mapping[str, Any], *, driver: object) -> str | None:
    """Why this generic-ODBC hop may cross in plaintext, or ``None`` when :func:`_sets_tls_mode`
    finds a usable mode value for the family ``driver`` names and no TLS keyword holds a no-TLS
    word. A blank, padded or non-string mode value is not usable, so it does not clear the hop.

    ``driver`` is the ``odbc_driver`` setting, as written; :func:`_driver_family` places it. It is
    required, so no caller can judge a keyword without saying which driver reads it (BACKLOG #5053).

    Four ways to be at risk, and they read differently to an operator, so they are reported
    differently: a TLS keyword pinned to a no-TLS value (this names the offenders), a driver name
    the engine cannot place, so no keyword counts (BACKLOG #5053), a TLS keyword with no mode the
    family reads beside it, such as a lone ``sslcert``, a blank ``sslmode``, or ``Encrypt=yes`` on
    psqlODBC (BACKLOG #2483, #5053), or no TLS keyword at all. Only the keyword
    :data:`_DRIVER_FAMILIES` names for the family can clear a hop. Shares
    :func:`generic_odbc_no_tls_params` with the construction reminder — see the comment above
    :data:`_ODBC_NO_TLS_VALUES` for why a value deny-list, and for the encrypted-but-unverified residual
    this deliberately does not classify. That deny-list reads every TLS keyword whatever the family,
    since it can only add a reason. For psqlODBC and MySQL Connector/ODBC a mode value must be one
    of the family's own spellings to count; Microsoft's ``Encrypt`` value stays delegated, judged
    by the deny-list alone.

    Since BACKLOG #1178 this predicate also decides whether the hop is GATED, not just reported: a
    non-``None`` reason is what builds :func:`generic_cleartext_hop_guard`. Same single definition, so
    the log line, the operator report and the refusal can never disagree about which hops are at risk —
    but widening it now widens a refusal, which the deny-list's deliberate narrowness should be read
    against."""
    return _family_tls_verdict(params, _driver_family(driver))


def generic_odbc_tls_unenforced_unread(params: Mapping[str, Any]) -> str | None:
    """:func:`generic_odbc_tls_unenforced` for a driver name the caller has not read, such as an
    unresolved ``env()`` ``odbc_driver``: ``None`` when at least one driver family the engine
    places would clear ``params``, so the hop is possibly delegated, and otherwise the reason every
    such family gives. Where the families give different reasons, none of which clears the hop,
    the reason says no family reads the mode set. So a hop at risk on every driver is never
    labelled possibly delegated."""
    verdicts = {_family_tls_verdict(params, family) for family in _DRIVER_FAMILIES}
    if None in verdicts:
        return None
    if len(verdicts) == 1:
        return verdicts.pop()
    return "no TLS mode is set in odbc_params that any driver family the engine places reads"


def _family_tls_verdict(params: Mapping[str, Any], family: str | None) -> str | None:
    """:func:`generic_odbc_tls_unenforced` for the family key ``family``. ``family`` is ``None``
    for a name the engine cannot place, and that never returns ``None``: it returns the no-TLS
    reason when a TLS keyword holds a no-TLS word, and :data:`UNPLACED_DRIVER_REASON` otherwise,
    so an unplaced name can never clear the guard (BACKLOG #5053)."""
    disabling = generic_odbc_no_tls_params(params)
    if disabling:
        return "TLS is explicitly not required: " + ", ".join(sorted(disabling))
    if family is None:
        return UNPLACED_DRIVER_REASON
    if _sets_tls_mode(params, family):
        return None
    if any(
        odbc_keyword_name(str(k)) in _ODBC_TLS_MODE_KEYWORDS and _usable_mode_value(v)
        for k, v in params.items()
    ):
        # A value that would count on another family's keyword or spelling: say which one this
        # driver reads, since the value itself is not what is wrong.
        entry = _DRIVER_FAMILIES[family]
        spelled = ", at its own spellings" if entry.tls_spellings is not None else ""
        return f"a TLS mode is set that this driver does not read; it reads {entry.tls_keyword}{spelled}"
    if any(_is_tls_keyword(str(k)) for k in params):
        return "a TLS keyword is set in odbc_params, but no TLS mode has a usable value"
    return "no TLS keyword is set in odbc_params"


def _odbc_keyword(key: str, *, what: str, connection: str | None = None) -> str:
    """Validate an ODBC keyword token (STORE-5) and return it, or raise a clear ValueError.

    ``fullmatch``, not ``match``: ``$`` also matches before a trailing line break, so ``match`` let a
    keyword ending in one through.

    A blank at the end, or two in a row, is refused as well. The keyword is sent as the operator
    spelled it, and not every driver trims it. One that does not would ignore a keyword the engine
    had read and judged, so the engine only accepts a spelling that needs no trimming."""
    if not _ODBC_KEY_RE.fullmatch(key) or key != " ".join(key.split()):
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE {what} {key!r} is not a valid ODBC keyword "
            "(letters, digits, underscores and single spaces; must start with a letter and must "
            "not end with a space)"
        )
    return key


def generic_odbc_param(settings: Mapping[str, Any], keyword: str) -> object | None:
    """The value a generic-dialect connection's ``odbc_params`` gives ``keyword``, a name in the
    form :func:`odbc_keyword_name` gives, or ``None`` (vault BACKLOG #3090, step 7).

    ``None`` too for the SQL Server preset, which sends no ``odbc_params``, and for a table that is
    not a mapping, which the build refuses. The keyword is matched in any case and spacing, as the
    build matches it, and the build refuses a keyword given twice, so the first match is the copy
    the driver reads."""
    if str(settings.get("dialect", "sqlserver")).lower() != "generic":
        return None
    params = settings.get("odbc_params")
    return odbc_param(params, keyword) if isinstance(params, Mapping) else None


def generic_odbc_tls_off(settings: Mapping[str, Any]) -> bool:
    """Whether a generic-dialect connection's ``sslmode`` turns TLS off, so its driver reads no CA:
    libpq's ``disable`` or MySQL's ``DISABLED``, as :func:`_no_tls_label` spells them, in any case.
    ``allow`` and ``prefer`` may still go to TLS, so they do not count (vault BACKLOG #3090)."""
    mode = generic_odbc_param(settings, "sslmode")
    return mode is not None and _no_tls_label(mode) in ("disable", "disabled")


def _odbc_credential_keyword(
    value: object, setting: str, allowed: frozenset[str], *, connection: str | None
) -> str:
    """The keyword ``setting`` names for a credential, or a ValueError when it is not one of
    ``allowed`` (vault BACKLOG #2577). Returned as the operator spelled it."""
    key = _odbc_keyword(str(value), what=setting, connection=connection)
    name = odbc_keyword_name(key)
    if name not in allowed:
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE {setting} must be one of "
            f"{', '.join(sorted(allowed))} (in any case), got '{name}'"
        )
    return key


def _odbc_unsafe_text(text: str, refused: str) -> bool:
    """True when ``text`` is not printable ASCII, or holds a ``refused`` character.

    WHY ASCII ONLY. pyodbc hands the connection string to the driver manager as Unicode. For a driver
    built on the narrow ODBC interface the manager converts it, and how it converts depends on the
    platform, the code page and the manager. Some conversions turn a non-ASCII character into an
    ASCII delimiter, after this builder has finished quoting. ASCII goes through every one of them
    unchanged, so that is the only alphabet whose delimiters this builder can account for."""
    return not text.isascii() or has_control_char(text) or any(ch in refused for ch in text)


def _refuse_unsafe_text(text: str, *, what: str, connection: str | None, refused: str) -> None:
    """A ValueError when ``text`` is not printable ASCII or holds a ``refused`` character
    (vault BACKLOG #2577). The refusal names the setting and never the value."""
    if _odbc_unsafe_text(text, refused):
        # repr, so a quote character prints readably: ';' stays ';', and ' prints as "'".
        listed = ", ".join(repr(ch) for ch in refused)
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE {what} must hold only printable ASCII characters"
            + (f", and none of {listed}" if refused else "")
        )


def _refuse_none(value: object, *, what: str, connection: str | None) -> None:
    """A ValueError when ``value`` is ``None`` (BACKLOG #2705). An unbraced setting is sent as its
    ``str()``, so a ``None`` would reach the driver as the four letters ``None`` rather than as no
    value. An unset ``database``, ``username`` or ``password`` is left out of the string instead,
    and an ``odbc_params`` keyword with no value should be left out of the table."""
    if value is None:
        raise ValueError(f"{hop_name_prefix(connection)}DATABASE {what} must not be None")


def _refuse_boolean(
    value: object, *, what: str, connection: str | None, remedy: str = "write the value as a string"
) -> None:
    """A ValueError when ``value`` is a boolean (BACKLOG #2705, #5033). ``str()`` would send the text
    ``True`` or ``False``, which no driver is known to spell its own way (psqlODBC reads
    ``SSLmode=True`` as disable). A TOML boolean on any of these settings, an ``odbc_params`` entry
    included, is refused at load, so one reaches here only from code-first config or, on
    ``server``, ``database`` and ``username``, an ``env()`` bool cast."""
    if isinstance(value, bool):
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE {what} must not be a boolean; {remedy}"
        )


# The characters a value sent WITHOUT braces must not hold (BACKLOG #2705): the three that end a
# value or open a braced one, ``=``, and both quote characters. The quotes sat inside braces on
# main, and how a driver reads one in a plain value has not been measured.
_ODBC_UNBRACED_REFUSED = ";{}=\"'"


def _odbc_literal(value: object, *, what: str, connection: str | None) -> str:
    """``value`` as the generic connection string sends it, WITHOUT braces, or a ValueError (BACKLOG
    #2705). Used for ``database``, ``username`` and every ``odbc_params`` value.

    Braced values were measured to be misread (psqlODBC ran ``SSLmode={verify-full}`` with no TLS).
    A plain value cannot be quoted, so at least these are refused instead: the characters in
    :data:`_ODBC_UNBRACED_REFUSED`, a value that is not printable ASCII, ``None``, a boolean, and an
    empty, blank or padded value. docs/CONNECTIONS.md, *Values on the generic dialect*, holds the
    rules, the reasons and the measurements; this docstring does not restate them.

    The refusal names the setting and never the value. A password follows its own rule
    (:func:`_odbc_password`), and the driver name stays braced."""
    _refuse_none(value, what=what, connection=connection)
    _refuse_boolean(value, what=what, connection=connection)
    text = str(value)
    _refuse_unsafe_text(text, what=what, connection=connection, refused=_ODBC_UNBRACED_REFUSED)
    if not text or text != text.strip():
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE {what} must not be empty, blank, "
            "or start or end with a space"
        )
    return text


def odbc_param_text(name: str, value: object, *, connection: str | None) -> str:
    """The text the generic build sends for the ``odbc_params`` keyword ``name`` (in the form
    :func:`odbc_keyword_name` gives), or a ValueError naming the keyword and never the value: for
    ``None``, a boolean, and anything :func:`_odbc_literal` refuses. The one judgement the build and
    the lane check (``auth.trust_anchors.database_ca_anchor_spec``) both run, so the lane check
    refuses what the build refuses, in the build's words (vault BACKLOG #5197)."""
    what = f"odbc_params value for '{name}'"
    # Ahead of _odbc_literal's own boolean check, for the remedy that fits a driver keyword.
    _refuse_boolean(
        value,
        what=what,
        connection=connection,
        remedy="write the driver's own spelling as a string",
    )
    return _odbc_literal(value, what=what, connection=connection)


# The ``sslmode`` values psqlODBC reads: libpq's six modes, exactly, in lower case (BACKLOG #2705).
# psqlODBC's source reads an ``SSLmode`` value by its first byte, and only a lower case one names a
# mode, so ``Require``, ``VERIFY-FULL``, ``REQUIRED``, ``on`` or ``1`` would mean disable to it,
# while the gate would count each as TLS addressed. Only these spellings mean the same thing to both.
_LIBPQ_SSL_MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")

# The ``SSLMODE`` values MySQL Connector/ODBC documents, in the documented upper case (BACKLOG
# #5035). Per engine PR 2691, a value it does not recognize leaves the driver at ``PREFERRED``,
# which can fall back to plaintext. No MySQL driver was run for this list: whether the driver reads
# another case was not measured, so only the documented spelling is accepted.
_MYSQL_SSL_MODES = ("DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY")


class _DriverFamily(NamedTuple):
    """What the engine knows of one driver family on the generic driver allowlist
    (:data:`~messagefoundry.transports.db_endpoint.GENERIC_DRIVER_FAMILIES`), placed from the
    ``odbc_driver`` name."""

    #: The keyword the family reads as its TLS mode, in the form :func:`odbc_keyword_name` gives.
    tls_keyword: str
    #: The values of that keyword that count as a mode, or ``None`` where any usable value counts
    #: and the deny-list alone judges it.
    tls_spellings: frozenset[str] | None
    #: The verifying mode a warning gives as its example, as its keyword and value, so it never
    #: names a spelling this family would ignore (BACKLOG #5029). Kept apart and joined only where
    #: the warning is rendered, so this table holds no connection-string part: odbc_dsn is the one
    #: module that writes those (tests/test_odbc_dsn.py).
    tls_example: tuple[str, str]
    #: Whether the family is on the escape list: its password is always sent braced, with the ODBC
    #: ``}}`` escape (:func:`_odbc_password`). Its own field, so placing a family for its TLS
    #: keyword does not put the family on the escape list.
    brace_escape: bool


# What the engine knows of each family on the generic driver allowlist, keyed as
# ``GENERIC_DRIVER_FAMILIES`` keys it (BACKLOG #2705, #5029, #5053, #5041). The allowlist and its
# names are in ``transports.db_endpoint``, and why each family is on it is in docs/CONNECTIONS.md;
# the build refuses any other name, so every hop that is built places one of these. A change here is
# a change to the TLS gate and the password rule, and is reviewed as one.
#
# psqlODBC's keyword parser and MySQL Connector/ODBC's parameter page have no ``encrypt``, and
# Microsoft's ODBC Driver for SQL Server reads no ``sslmode``, so each family counts one keyword
# (BACKLOG #5053).
#
# The escape list is the families with ``brace_escape`` set, whose password is always sent braced
# with the ODBC ``}}`` escape (:func:`_odbc_password`, BACKLOG #2705): psqlODBC and MySQL, measured
# on 2026-10-30 to read that escape, and Microsoft's, which the SQL Server preset and the store also
# rely on. A test on the hosted ``sql server (store + connector)`` leg measures Microsoft's for ODBC
# Driver 18 on Linux (``msodbcsql18`` under unixODBC):
# tests/test_sqlserver_store.py::test_microsoft_odbc_driver_reads_the_braced_password_escape.
# That leg installs whichever ``msodbcsql18`` build apt resolves. Unmeasured: at least other Driver
# 18 builds, Windows ``msodbcsql18.dll``, macOS, every other major the family accepts, and every
# driver the SQL Server preset accepts outside this family.
_DRIVER_FAMILIES: dict[str, _DriverFamily] = {
    "psqlodbc": _DriverFamily(
        "sslmode",
        frozenset(_LIBPQ_SSL_MODES),
        ("SSLmode", "verify-full"),
        brace_escape=True,
    ),
    "mysql": _DriverFamily(
        "sslmode",
        frozenset(_MYSQL_SSL_MODES),
        ("SSLMODE", "VERIFY_IDENTITY"),
        brace_escape=True,
    ),
    "msodbc": _DriverFamily(
        "encrypt",
        None,
        ("Encrypt", "yes"),
        brace_escape=True,
    ),
}

# The ONLY keywords the engine counts as setting a generic hop's TLS mode (BACKLOG #2483), each
# only on the family that reads it. A key, certificate or CA file, or a cipher list, does not
# count. docs/CONNECTIONS.md records what the drivers read so far do with one.
_ODBC_TLS_MODE_KEYWORDS = frozenset(family.tls_keyword for family in _DRIVER_FAMILIES.values())

# Fail at import, not with a KeyError mid-build, if a family is on one table and not the other.
if set(_DRIVER_FAMILIES) != set(GENERIC_DRIVER_FAMILIES):
    raise RuntimeError("_DRIVER_FAMILIES and GENERIC_DRIVER_FAMILIES must name the same families")

#: The one classifier of a generic ``odbc_driver`` name, shared with the ``[egress].allowed_db``
#: check (BACKLOG #5041): the key in :data:`_DRIVER_FAMILIES` of the family the name places, or
#: ``None`` for a name off the allowlist. The name is read trimmed and in any case, as
#: :func:`_build_odbc_dsn` reads it, never the library it loads.
_driver_family = generic_driver_family


def _refuse_unread_sslmode(text: str, *, family: str, connection: str | None) -> None:
    """A ValueError when an ``sslmode`` value is not one the driver family ``family`` reads,
    exactly (BACKLOG #2705, #5029, #5035). The keyword is matched in any case, as the build matches
    every keyword; the value is not.

    ``family`` is the key :func:`_driver_family` places from the ``odbc_driver`` name; the build
    refuses a name it places in none before this runs (BACKLOG #5041). MySQL Connector/ODBC takes
    only :data:`_MYSQL_SSL_MODES`, and psqlODBC only :data:`_LIBPQ_SSL_MODES`. Microsoft's driver
    reads no ``sslmode``, so on that name any value is refused and the refusal says to set
    ``Encrypt``. Each refusal leads with what an operator needs, as a stored failure keeps about
    its first 200 characters, and none quotes the value given.

    The MySQL list is joined with ``or``: two upper case words joined by a comma or a blank are a
    name run to the log redaction, which would blank them."""
    entry = _DRIVER_FAMILIES[family]
    # The table decides, as it does for the gate: a family takes its own sslmode spellings, or
    # none when it reads another keyword.
    if entry.tls_keyword == "sslmode" and text in (entry.tls_spellings or ()):
        return
    database = f"{hop_name_prefix(connection)}DATABASE"
    where = f"{database} odbc_params value for 'sslmode'"
    see = "(see Generic ODBC in docs/CONNECTIONS.md)"
    if family == "msodbc":
        raise ValueError(
            f"{database} 'sslmode' is not read by Microsoft's driver for SQL Server, which "
            f"odbc_driver names or defaults to; name your driver, or set Encrypt {see}"
        )
    if family == "mysql":
        mysql = " or ".join(_MYSQL_SSL_MODES)
        raise ValueError(f"{where} must be one of {mysql}, in upper case, for MySQL {see}")
    libpq = ", ".join(_LIBPQ_SSL_MODES)
    raise ValueError(f"{where} must be one of {libpq}, in lower case {see}")


def _odbc_password(password: object, *, family: str, connection: str | None) -> str:
    """``password`` as the generic connection string sends it, or a ValueError (BACKLOG #2705).

    ``family`` is the key :func:`_driver_family` places from ``odbc_driver``; the build refuses a
    name it places in none before this runs (BACKLOG #5041). For a family on the escape list, which
    today is every family, it is ALWAYS braced, with the ``}}`` escape, whatever it holds. psqlODBC URL-decodes an unbraced ``PWD`` (``+`` becomes a space and
    ``%XX`` a byte; ``dlg_specific.c``, ``decode_or_remove_braces``) and takes a braced one
    literally, so only the braced form sends the password as written.

    A family off the escape list would get it plain, and only when it holds none of ``;``, ``{``,
    ``}`` or a quote character and has no leading or trailing space: a driver that reads no braces
    (the Access driver) takes it only that way, and one that does not read the escape would end a
    braced value at the first ``}`` and read the rest as further keywords. Any other password is
    refused for such a family.

    A password must be printable ASCII whatever the driver. A refusal names the setting and never
    describes the value beyond saying the driver cannot carry it."""
    text = str(password)
    _refuse_unsafe_text(text, what="password", connection=connection, refused="")
    if _DRIVER_FAMILIES[family].brace_escape:
        return odbc_brace(text)
    if not any(ch in ";{}\"'" for ch in text) and text == text.strip():
        return text
    raise ValueError(
        f"{hop_name_prefix(connection)}DATABASE password cannot be carried by this odbc_driver; "
        "change the password (see Generic ODBC in docs/CONNECTIONS.md)"
    )


#: ``GetDriveTypeW`` answers: a mapped network drive, no volume at that letter, and an unknown type.
_DRIVE_REMOTE = 4
_DRIVE_NO_ROOT_DIR = 1
_DRIVE_UNKNOWN = 0


class _LeavesHost(Exception):
    """Raised through :func:`~messagefoundry.auth.anchor_path.windows_chain` by a reader that met
    another host: a network drive, a link to a share, or a share Windows could not reach. Not an
    ``OSError``, which the walk would catch and report as a cause. ``kind`` names the check that
    found it and never the path, for the WARNING :func:`_not_cleared` logs."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class _PathEnds(Exception):
    """Raised through the walk where a component, or the drive, does not exist yet: nothing past it
    is a link, so the rest of the path is local text. Not an ``OSError``, for the same reason."""


def _windows_drive_type(root: str) -> int:
    """``GetDriveTypeW``'s answer for a volume root. Raises ``OSError`` off Windows."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the drive type is read only on Windows")
    return int(_get_drive_type()(root))


@cache
def _get_drive_type() -> Callable[[str], int]:
    """``GetDriveTypeW`` from a private ``kernel32`` handle, typed once: a walk asks it for each
    volume it meets, and an ``sslcapath`` folder can walk many entries. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("GetDriveTypeW exists only on Windows")
    import ctypes

    query = ctypes.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    query.argtypes = [ctypes.c_wchar_p]
    query.restype = ctypes.c_uint
    return cast("Callable[[str], int]", query)


def _windows_path_verdict(
    path: str,
    *,
    probe: WinProbe,
    drive_type: Callable[[str], int],
    drive_target: Callable[[str], str | None],
    cwd: str | Callable[[], str],
    unread: dict[str, str] | None = None,
) -> bool | None:
    """The best-effort verdict on whether a Windows ``path`` leads off this host, from a walk of it
    with :func:`~messagefoundry.auth.anchor_path.windows_chain`. ``True``: the walk found the path
    leads to another host. ``None``: the walk could not finish; a path-free class of its cause is
    logged at WARNING and the whole cause, which can name the path, at DEBUG (:func:`_not_cleared`).
    ``True`` is logged the same way, naming the check that found the other host, so a refusal that
    points the operator at the server log finds a reason there (engine PR 2815, hold F1).
    ``False``: the walk found nothing that leads off the host, which is not proof the path is
    local. ``probe``, ``drive_type``, ``drive_target`` and ``cwd`` are the walk's inputs, passed in
    so a test can stand in for the file system. ``docs/CONNECTIONS.md``, Generic ODBC, states the
    check's limits.

    A walk that reaches a share (``anchor_path.SHARE_CAUSE``), such as through a ``subst`` drive
    onto one, is ``True`` (vault BACKLOG #5197 item 11). A link whose target is rooted with no drive
    is ``None``, as ``windows_chain`` answers it (item 9).

    When the walk stops because the system could not read a name, ``unread``, if given, maps
    ``path`` to the walk's path-free cause, so a caller can say the file could not be read rather
    than that it names another host. Nothing past that name was walked, so that is no proof the
    path is local."""

    def volume_cause(root: str) -> str | None:
        kind = drive_type(root)
        if kind == _DRIVE_REMOTE:
            raise _LeavesHost("the path is on a network drive")
        if kind == _DRIVE_NO_ROOT_DIR:
            raise _PathEnds  # no volume at that letter here: left to the driver, as a missing file is
        if kind == _DRIVE_UNKNOWN:
            return "the type of this volume could not be read"
        return None

    stopped_unread = False

    def probing(part: str) -> tuple[str, str | None]:
        nonlocal stopped_unread
        try:
            kind, target = probe(part)
        except (FileNotFoundError, NotADirectoryError) as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror in UNREACHABLE_WINERRORS:
                raise _LeavesHost("the path is on a share Windows could not reach") from None
            if isinstance(exc, NotADirectoryError) or winerror in _MISSING_WINERRORS:
                raise _PathEnds from None
            # Another not-found code, at least 161 or 206, may come from a name that is there,
            # so the walk stops on it with a cause, as on any read it could not make.
            stopped_unread = True
            raise
        except OSError as exc:
            # windows_chain ends the walk here with a cause the verdict below reads as None. Only
            # a failure the system reported counts as unread, not _win_probe's own refusal of a
            # reparse point it does not follow, which carries no errno.
            if exc.errno is not None:
                stopped_unread = True
            raise
        if target is not None:
            text = target.strip()
            if is_remote_spelling(text) and not _LOCAL_DEVICE_TARGET.match(text):
                raise _LeavesHost("a link on the path leads to a share or a device path")
        return kind, target

    try:
        # A missing folder clears the value here (_PathEnds), so a reserved-name text is refused
        # as written rather than walked into, where a missing folder would clear it (vault
        # BACKLOG #5197).
        _chain, cause = windows_chain(
            path,
            cwd,
            probing,
            volume_cause=volume_cause,
            drive_target=drive_target,
            walk_reserved=False,
        )
    except _LeavesHost as leaves:
        _not_cleared(leaves.kind, path)
        return True
    except _PathEnds:
        return False
    except OSError as exc:  # a reader the walk does not guard: cwd, or the drive type
        _not_cleared(
            f"the working directory or a volume's type could not be read: {type(exc).__name__}",
            exc,
        )
        return None
    if cause is not None and cause.kind == SHARE_CAUSE:
        # The walk reached a share, as through a subst drive onto \??\UNC\host\share.
        _not_cleared(cause.kind, path)  # the cause's text is its kind, so DEBUG gets the path
        return True
    if cause is not None:
        if unread is not None and stopped_unread:
            unread[path] = cause.kind
        _not_cleared(cause.kind, cause)
        return None
    return False


#: The setting whose path a walk is judging, naming the connection and the keyword in its
#: caller's spelling (:func:`judging_file_keyword`), or ``None`` outside such a judgement.
_JUDGED_SETTING: ContextVar[str | None] = ContextVar("database_judged_setting", default=None)


@contextlib.contextmanager
def judging_file_keyword(setting: str) -> Iterator[None]:
    """Name ``setting`` on every line :func:`_not_cleared` logs inside the block, so the WARNING
    says which connection and keyword it is about (vault BACKLOG #5197, engine PR 2738 finding 3).
    ``setting`` names no path."""
    token = _JUDGED_SETTING.set(setting)
    try:
        yield
    finally:
        _JUDGED_SETTING.reset(token)


def _not_cleared(kind: str, detail: object) -> None:
    """Log why the walk did not clear a file keyword path, or what it found leads off the host:
    ``kind``, which names no path, at WARNING, so the operator who meets the refusal sees a reason,
    and ``detail``, which can name the path, at DEBUG only (``docs/PHI.md``; vault BACKLOG #5197
    item 22). Inside :func:`judging_file_keyword`, both lines name the setting it was given."""
    setting = _JUDGED_SETTING.get()
    about = f" for {setting}" if setting else ""
    logger.warning(
        "DATABASE file keyword path not cleared%s: %s (the path, if any, is logged at DEBUG)",
        about,
        kind,
    )
    logger.debug("DATABASE file keyword path not cleared%s: %s", about, detail)


#: A link target :func:`is_remote_spelling` matches that :func:`_windows_path_verdict` does not
#: count as leading off the host: two separators, ``?`` or ``.``, a separator, then a drive letter
#: or ``Volume{``. Any other link target :func:`is_remote_spelling` matches is counted as leading
#: off the host.
_LOCAL_DEVICE_TARGET = re.compile(r"[\\/]{2}[?.][\\/](?:[A-Za-z]:|[Vv]olume\{)")


def _path_verdict(text: str) -> bool | None:
    """:func:`_windows_path_verdict` for ``text`` on Windows, and ``None`` for an ``OSError`` or
    ``ValueError`` it raises. ``False`` on POSIX, where nothing past the spelling is checked
    (``docs/CONNECTIONS.md``, Generic ODBC). :data:`_WALKS_BEYOND_SPELLING` is the one gate."""
    return _noted_path_verdict(text, None)


def _noted_path_verdict(text: str, unread: dict[str, str] | None) -> bool | None:
    """:func:`_path_verdict`, passing ``unread`` to the walk (:func:`_windows_path_verdict`)."""
    if not _WALKS_BEYOND_SPELLING:
        return False
    try:
        return _windows_path_verdict(
            text,
            probe=_win_probe,
            drive_type=_windows_drive_type,
            drive_target=query_drive_target,
            cwd=os.getcwd,
            unread=unread,
        )
    except (OSError, ValueError) as exc:
        _not_cleared(f"the check could not run: {type(exc).__name__}", type(exc).__name__)
        return None


#: A file keyword's verdicts: each spelling a driver may be given, as sent and trimmed, with its
#: :func:`_path_verdict`. Computed ONCE per judgement (:func:`file_keyword_verdicts`) and passed
#: to every reader of it, so the refusal and the checks that read the file cannot disagree.
FileVerdicts = Mapping[str, bool | None]


def _sent_text(value: object) -> str:
    """The text the build sends for a file keyword's ``value``: its ``str()``, so ``0`` is judged
    and read as the ``"0"`` the driver gets, where truthiness skipped it (vault BACKLOG #5197 item
    15). Empty for ``None``, which the build refuses rather than sends."""
    return "" if value is None else str(value)


def file_keyword_verdicts(value: object, unread: dict[str, str] | None = None) -> FileVerdicts:
    """:data:`FileVerdicts` for ``value``, empty when no text is sent (:func:`_sent_text`). A
    spelling the spelling check refuses is ``True`` and is not walked. Given ``unread``, each walk
    records in it a name it could not read (:func:`_windows_path_verdict`)."""
    raw = _sent_text(value)

    def verdict(p: str) -> bool | None:
        return _path_verdict(p) if unread is None else _noted_path_verdict(p, unread)

    return {
        p: True if is_remote_spelling(p) else verdict(p)
        for p in dict.fromkeys((raw, raw.strip()))
        if p
    }


def names_another_host(value: object, verdicts: FileVerdicts | None = None) -> bool:
    """Whether a file keyword's ``value`` must be refused. ``True`` when any spelling's verdict is
    ``True``, or the trimmed spelling's verdict is ``None``. ``False`` otherwise, including for a
    value that sends no text (:func:`_sent_text`) and for a padded spelling whose verdict alone is
    ``None``. ``False`` is not proof the path is local. ``verdicts`` are this value's
    (:func:`file_keyword_verdicts`) when the caller already has them; otherwise they are computed
    here. ``docs/CONNECTIONS.md``, Generic ODBC, states the check's limits."""
    sent = _sent_text(value)
    if not sent:
        return False
    if verdicts is None:
        verdicts = file_keyword_verdicts(value)
    trimmed = sent.strip()
    return True in verdicts.values() or (bool(trimmed) and verdicts.get(trimmed) is None)


def driver_file_spellings(value: object, verdicts: FileVerdicts | None = None) -> tuple[str, ...]:
    """The spellings of a driver file keyword's value the engine checks: as sent, then trimmed,
    since a driver may trim it. Empty for a value that sends no text (:func:`_sent_text`) and for
    a value :func:`names_another_host` refuses; otherwise every spelling in ``verdicts``. A returned spelling is not proof the path is
    local (``docs/CONNECTIONS.md``, Generic ODBC). Any value, a ``Path`` too, is read as its
    ``str()``, the text the build sends.

    ``verdicts`` are the value's, from the judgement that decided whether it is refused; pass them
    whenever there is one, so the path is judged once. Without them they are computed here, and a
    caller must treat an empty answer for a set value as its own refusal."""
    if not _sent_text(value):
        return ()
    if verdicts is None:
        verdicts = file_keyword_verdicts(value)
    if names_another_host(value, verdicts):
        return ()
    return tuple(verdicts)  # names_another_host is False for these verdicts


def _refuse_remote_path(
    value: object, verdicts: FileVerdicts, *, name: str, connection: str | None
) -> None:
    """Raise ``ValueError`` when ``value`` breaks a rule :func:`driver_file_rule` names for the
    file keyword ``name`` and its ``verdicts`` (BACKLOG #2705); otherwise return. The message names
    the keyword, not the value. ``docs/CONNECTIONS.md``, Generic ODBC, states the check's limits."""
    rule = driver_file_rule(name, value, verdicts)
    if rule is not None:
        raise ValueError(
            f"{hop_name_prefix(connection)}DATABASE odbc_params value for '{name}' {rule}"
        )


def _refuse_remote_paths(
    named: Mapping[str, Any], *, connection: str | None
) -> dict[str, FileVerdicts]:
    """Compute the verdicts of each file keyword in ``named``, in sorted keyword order, and raise
    ``ValueError`` (:func:`_refuse_remote_path`) at the first that breaks a rule, in every
    ``sslmode``. Otherwise return the verdicts for the checks that read the files: one entry per
    file keyword ``named`` holds, set or not. ``docs/CONNECTIONS.md``, Generic ODBC, states the
    check's limits."""
    verdicts: dict[str, FileVerdicts] = {}
    for name in sorted(_ODBC_PATH_KEYS & named.keys()):
        value = named[name]
        with judging_file_keyword(f"{hop_name_prefix(connection)}odbc_params {name}"):
            verdicts[name] = file_keyword_verdicts(value)
            _refuse_remote_path(value, verdicts[name], name=name, connection=connection)
    return verdicts


#: Whether the remote-path check reads anything beyond the spelling: on Windows only, the one gate
#: for :func:`_path_verdict` and for listing an ``sslcapath`` folder.
_WALKS_BEYOND_SPELLING = sys.platform == "win32"
#: What a refused driver file value must be, after the setting's name, for the build and the lane
#: check alike (:func:`driver_file_rule`). Neither names a path.
#: Kept short: a stored failure keeps about the first 200 characters, and the build's prefix and
#: the connection name come first.
#: Where only the spelling is checked (:data:`_WALKS_BEYOND_SPELLING`), the rule names what that
#: refuses, a path that starts with two separators or a device prefix
#: (:func:`~messagefoundry.transports.db_endpoint.is_remote_spelling`), and no network drive
#: (vault BACKLOG #8153, item 25). Read once, at import: a test that flips the gate keeps the
#: platform's wording.
REMOTE_PATH_RULE = (
    "must be a plain local path on this host: not a share, a network drive, a link to one, or a "
    "path the check cannot read"
    if _WALKS_BEYOND_SPELLING
    else "must be a plain local path on this host: not a network path or a device path"
)
#: The entry rule covers a folder that cannot be listed or is past the entry cap too, so it points
#: at the WARNING, which names the cause's kind.
CAPATH_ENTRY_RULE = (
    "must name a folder it can list, whose entries are plain local paths on this host; the "
    "server log says which check failed"
)


def driver_file_rule(keyword: str, value: object, verdicts: FileVerdicts) -> str | None:
    """The rule a driver file keyword's ``value`` breaks, given its ``verdicts``, or ``None``:
    :data:`REMOTE_PATH_RULE` when :func:`names_another_host` refuses it, and
    :data:`CAPATH_ENTRY_RULE` when an entry of an ``sslcapath`` folder must be refused
    (:func:`_capath_entries_leave_host`). The one judgement the build and the lane check
    (``auth.trust_anchors.database_ca_anchor_spec``) both run, so the two refuse alike (vault
    BACKLOG #5197)."""
    if names_another_host(value, verdicts):
        return REMOTE_PATH_RULE
    if keyword == "sslcapath" and _capath_entries_leave_host(value, verdicts):
        return CAPATH_ENTRY_RULE
    return None


#: How many entries of an ``sslcapath`` folder :func:`_capath_entries_leave_host` judges. A folder
#: holding more is refused rather than judged in part, which bounds the time a build or a lane
#: check spends listing it. A serving engine builds a connector, and runs the lane check, in a
#: worker thread (``pipeline.wiring_runner``; engine PR 2815, hold F2). A connector the executor
#: never began is built on a thread of its own, or on the event loop where ``_build_off_loop``
#: says, where the bound also bounds the loop's stall (BACKLOG #5747). A
#: CA folder holds a few hundred at most (one file and one link per CA), and a plain entry costs
#: one ``lstat`` (:func:`_capath_entry_clear`).
_MAX_CAPATH_ENTRIES = 4096


def _capath_entries_leave_host(value: object, verdicts: FileVerdicts) -> bool:
    """Whether an entry of the ``sslcapath`` folder that ``value`` names must be refused (vault
    BACKLOG #5197, closing step 4). The driver's TLS library opens a ``<hash>.0`` entry there by
    name at a handshake, so a link there onto a share leads the CA lookup off the host, as the
    folder itself would. ``verdicts`` are the folder's own (:func:`file_keyword_verdicts`). A value
    they refuse answers ``True`` here too, so the answer never clears a folder that its own walk
    did not.

    Each spelling :func:`driver_file_spellings` gives that is a folder is listed, and every entry
    in it, not only the hash-named ones, is judged by :func:`_capath_entry_clear`, and one it does
    not clear refuses, as the trimmed spelling of a file keyword does. So does a folder that cannot
    be listed, whether at open or partway through, or one holding more than
    :data:`_MAX_CAPATH_ENTRIES`. A spelling that names no folder, or a file, is left to the driver,
    as a missing file is. Entries are not walked into: the driver reads none below the folder.
    ``False`` where only the spelling is checked (:data:`_WALKS_BEYOND_SPELLING`), with nothing
    listed. Like the rest of the check, it judges
    where an entry leads, not who can write it, and an entry added after the check is not judged
    (``docs/CONNECTIONS.md``, Generic ODBC)."""
    if names_another_host(value, verdicts):
        return True  # driver_file_spellings answers no spelling for it, which would read as clear
    if not _WALKS_BEYOND_SPELLING:
        return False
    return any(not _capath_folder_clear(p) for p in driver_file_spellings(value, verdicts))


def _capath_folder_clear(folder: str) -> bool:
    """Whether ``folder`` is clear for :func:`_capath_entries_leave_host`: missing or not a folder
    at the open, or listed within :data:`_MAX_CAPATH_ENTRIES` with each entry cleared by
    :func:`_capath_entry_clear`. A reason it is not is logged as the walk logs one
    (:func:`_not_cleared`).

    A folder whose own last name is a DOS device name is refused unlisted: the folder's walk read
    that name as the device, the caller's own last name, where the driver passes through it to an
    entry (vault BACKLOG #5515, #5197). The name is the one that walk ends on before any link, the
    folder joined to the working directory when relative and normalized, so ``..`` is judged as
    the folder it names. A link or ``subst`` drive onto such a name, the walk refuses itself."""
    try:
        text = folder
        if not ntpath.isabs(text) and text[:2].replace("/", "\\") != "\\\\":
            text = ntpath.join(os.getcwd(), text)
    except OSError as exc:  # the working directory
        _not_cleared(f"the working directory could not be read: {_why(exc)}", exc)
        return False
    name_cause = walk_name_cause(ntpath.basename(ntpath.normpath(text)), text, device=True)
    if name_cause is not None:
        _not_cleared(name_cause.kind, name_cause)
        return False
    try:
        # Not found and not a folder are tolerated at the open only. Raised while the folder is
        # listed, they leave part of it unjudged, so they refuse below as any listing error does.
        try:
            listing = os.scandir(folder)
        except (FileNotFoundError, NotADirectoryError) as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror in UNREACHABLE_WINERRORS:
                # A share Windows could not reach, which CPython raises as not found, read as the
                # walk's own probe reads it (_windows_path_verdict): the folder leads off the host.
                _not_cleared("an sslcapath folder is on a share Windows could not reach", exc)
                return False
            if isinstance(exc, FileNotFoundError) and winerror not in _MISSING_WINERRORS:
                # CPython raises other Windows codes as not found too, at least 161
                # ERROR_BAD_PATHNAME and 206 ERROR_FILENAME_EXCED_RANGE, where a folder may be
                # there. Nothing in it was judged, so it is refused as an unlistable folder is.
                _not_cleared(f"an sslcapath folder could not be listed: {_why(exc)}", exc)
                return False
            # No folder at this spelling: left to the driver, as a missing file is. The reason
            # only, since the exception's text names the path.
            logger.debug(
                "sslcapath gave no folder listing at open, so it is left to the driver: %s",
                _why(exc),
            )
            return True
        with listing:
            names = [entry.name for entry in islice(listing, _MAX_CAPATH_ENTRIES + 1)]
    except (OSError, ValueError) as exc:
        _not_cleared(f"an sslcapath folder could not be listed: {_why(exc)}", exc)
        return False
    if len(names) > _MAX_CAPATH_ENTRIES:
        _not_cleared(f"an sslcapath folder holds more than {_MAX_CAPATH_ENTRIES} entries", folder)
        return False
    return all(_capath_entry_clear(os.path.join(folder, name), name) for name in names)


def _why(exc: Exception) -> str:
    """A reason ``exc`` gives that names no path: its ``strerror``, or failing that its type."""
    return exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__


def _capath_entry_clear(path: str, name: str) -> bool:
    """Whether the ``sslcapath`` entry ``name``, at ``path`` in a folder whose own walk cleared it,
    is clear. A link, an entry the probe cannot read, and a name ``anchor_path.walk_name_cause``
    stops at take the full walk (:func:`_path_verdict`). Any other entry is cleared by one
    ``lstat`` rather than a walk from the volume root, so the walk's checks do not run on it."""
    if walk_name_cause(name, path, device=True) is None:
        try:
            kind, _target = _win_probe(path)
        except OSError as exc:
            # The full walk below probes again and reports its own cause; this one stays at DEBUG,
            # where the path may be logged, so a failure the second probe does not meet is seen.
            logger.debug("sslcapath entry probe failed, so the entry takes the full walk: %s", exc)
        else:
            if kind != LINK:
                return True
    return _path_verdict(path) is False


def _refuse_weak_driver_key(
    named: Mapping[str, Any],
    *,
    connection: str | None = None,
    verdicts: Mapping[str, FileVerdicts] | None = None,
) -> None:
    """Check a driver client key's passphrase wrap before the connection string reaches the driver
    (BACKLOG #1352, #1171).

    libpq's ``sslkey`` names a private key file, and ``sslpassword`` its passphrase; MySQL's ODBC
    driver takes ``SSLKEY`` too. The DRIVER decrypts it, so the engine cannot choose the derivation,
    but it hands the key over, so it reads the wrap first and refuses a weak one exactly as the TLS
    loaders do. An encrypted key with no ``sslpassword`` is refused too: libpq would otherwise fall
    back to OpenSSL's terminal prompt.

    ``named`` maps each keyword, in the form :func:`odbc_keyword_name` gives, to its value. The
    builder has already refused a keyword given twice, so the copy read here is the copy the driver
    reads. This binds only a driver that reads ``sslkey`` itself. psqlODBC takes a client key only
    through ``pqopt``, which the builder refuses, so there libpq finds the key on its own (at least
    ``PGSSLKEY``, a service file, or its default path) and no key is checked (BACKLOG #2423).

    The file is read at each spelling :func:`driver_file_spellings` gives (vault BACKLOG #3090), so
    a padded value is checked as a driver may trim it, and a pipe named here is never read: it is
    refused, as anything that is not a regular file is, on its stat, or on its descriptor if it
    was swapped in after that stat (:func:`~messagefoundry.auth.trust_anchors.read_if_regular`)."""
    _refuse_weak_driver_wrap(
        named, "sslkey", "key file", connection, leave_irregular=False, verdicts=verdicts
    )


def _refuse_weak_driver_cert(
    named: Mapping[str, Any],
    *,
    connection: str | None = None,
    verdicts: Mapping[str, FileVerdicts] | None = None,
) -> None:
    """Check the key wrap of a driver's client certificate file before the driver loads it (vault
    BACKLOG #3090, step 5).

    ``sslcert`` names the client certificate a driver loads with its own TLS library, and with no
    ``sslkey`` a PEM there may carry the private key too. A certificate-chain load is the one that
    can prompt for a passphrase, so the file takes :func:`_refuse_weak_driver_key`'s wrap check. A
    plain certificate, PEM or DER, holds no key and passes. The private-key-label refusal a CA file
    takes (BACKLOG #3745) does not apply: a client certificate file may hold its own key.

    With ``sslkey`` set, the key comes from that file, which its own check reads, so ``sslcert`` is
    not read here. That is the rule
    :func:`~messagefoundry.keywrap.refuse_weak_cert_chain_key` follows. It runs when the
    connection is built, not at each connect. docs/CONNECTIONS.md, under the generic dialect, says
    what it does not cover. ``sslkey`` counts as set by the text the build sends
    (:func:`_sent_text`), so ``0`` is a key file, not an unset key (vault BACKLOG #5197)."""
    if not _sent_text(named.get("sslkey")).strip():
        _refuse_weak_driver_wrap(
            named, "sslcert", "certificate file", connection, verdicts=verdicts
        )


def _refuse_weak_driver_wrap(
    named: Mapping[str, Any],
    keyword: str,
    what: str,
    connection: str | None,
    *,
    leave_irregular: bool = True,
    verdicts: Mapping[str, FileVerdicts] | None = None,
) -> None:
    """Refuse a weak or unlockable key wrap in the ``keyword`` file, with ``sslpassword`` as its
    passphrase, through :func:`~messagefoundry.keywrap.refuse_weak_key_wrap`. A file the check
    cannot read is refused as :class:`~messagefoundry.keywrap.KeyWrapRefused`, as
    :func:`~messagefoundry.keywrap.refuse_weak_key_file` refuses it. ``leave_irregular`` is
    :func:`_read_driver_file`'s. A passphrase counts as given by the text the build sends
    (:func:`_sent_text`): the driver unlocks with ``sslpassword=0`` (vault BACKLOG #5197)."""
    for setting, data in _driver_file_spellings(
        named,
        keyword,
        connection,
        what,
        "its wrap",
        error=KeyWrapRefused,
        leave_irregular=leave_irregular,
        verdicts=verdicts,
    ):
        refuse_weak_key_wrap(
            data,
            setting=setting,
            unlock_setting="odbc_params sslpassword",
            passphrase_given=bool(_sent_text(named.get("sslpassword"))),
        )


#: How much of an ``sslca``, ``sslcert`` or ``sslkey`` file :func:`_read_driver_file` reads: 1 MiB,
#: the cap :mod:`messagefoundry.keywrap` puts on a key file (vault BACKLOG #3090, step 8). A CA
#: bundle is tens or hundreds of KiB, and a client certificate with its key a few KiB. The read
#: runs when the connection is built, in a worker thread on a serving engine, or, when the
#: executor never began the build, on a thread of its own, or on its event loop where
#: ``pipeline.wiring_runner._build_off_loop`` says, so the cap bounds that stall too
#: (BACKLOG #5747).
_MAX_DRIVER_CA_FILE_BYTES = 1 << 20
#: ``ERROR_INVALID_NAME``: Windows' answer for a path it cannot spell, such as one with a leading
#: space before the drive letter.
_WINDOWS_INVALID_NAME = 123
#: The not-found answers that mean no file or folder is there: 2 ``ERROR_FILE_NOT_FOUND`` and 3
#: ``ERROR_PATH_NOT_FOUND``, and ``None``, a ``FileNotFoundError`` with no ``winerror``, as ENOENT
#: is off Windows. Read at an ``sslcapath`` folder's open (:func:`_capath_folder_clear`), by the
#: walk's probe (:func:`_windows_path_verdict`) and at a driver file's read
#: (:func:`_names_no_file`). CPython raises other Win32 codes as ``FileNotFoundError`` too, at
#: least 15, 18, 161 and 206, and none of those is read as a missing name where CPython sets the
#: code. A failure it raises with no ``winerror`` counts as ``None`` whatever caused it, at least
#: an ``os.open`` on Windows, which reports through the C runtime's errno. Measured on Windows 11
#: with CPython 3.14 (vault BACKLOG #5197): ``lstat`` and ``scandir`` gave only 2 or 3 for at least a
#: missing file, a missing folder, a path through a file, a drive letter with no volume, a missing
#: volume GUID and a missing ``\\?\GLOBALROOT`` device.
_MISSING_WINERRORS = frozenset({None, 2, 3})
#: The ``errno`` values of a failed ``stat`` that :func:`_libpq_cannot_stat_either` leaves to
#: libpq off Windows. ENOENT and ENOTDIR: no such file. ENAMETOOLONG: a name the filesystem cannot
#: hold. ELOOP: a link loop no ``stat`` resolves. EACCES and EPERM, which raise
#: ``PermissionError``: libpq, as the same identity, is denied too, though a denial on a Kerberos
#: network mount can clear once a ticket renews. At least EIO, ETIMEDOUT, ESTALE, EHOSTDOWN and
#: ENOTCONN on a network mount are not in it.
_LIBPQ_STAT_LEFT_ERRNOS = frozenset(
    {errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG, errno.ELOOP, errno.EACCES, errno.EPERM}
)
#: The same set on Windows, by ``winerror``, since CPython maps every Win32 code it has no errno
#: for to EINVAL and maps the unreachable-share codes 53 and 67 to ENOENT. With CPython's errno for
#: each (measured on Windows 11): 2 ``ERROR_FILE_NOT_FOUND``, 3 ``ERROR_PATH_NOT_FOUND``, 15
#: ``ERROR_INVALID_DRIVE`` and 161 ``ERROR_BAD_PATHNAME`` (ENOENT); 267 ``ERROR_DIRECTORY``
#: (ENOTDIR, a path through a file); 123 ``ERROR_INVALID_NAME`` (EINVAL); 206
#: ``ERROR_FILENAME_EXCED_RANGE`` (ENOENT, the ENAMETOOLONG case); 1921
#: ``ERROR_CANT_RESOLVE_FILENAME`` (EINVAL, the ELOOP case); and 5 ``ERROR_ACCESS_DENIED``
#: (EACCES), the only Windows ``PermissionError`` left. A network fault Windows reports as one of
#: these codes is left too, and may clear before a later connect. Codes not in it include at
#: least 53 and 67 (:data:`~messagefoundry.path_reach.UNREACHABLE_WINERRORS`), 59
#: ``ERROR_UNEXP_NET_ERR``, 64 ``ERROR_NETNAME_DELETED``, 121 ``ERROR_SEM_TIMEOUT`` and 1231
#: ``ERROR_NETWORK_UNREACHABLE``, all EINVAL but 53 and 67, and the ``PermissionError`` faults
#: 21 ``ERROR_NOT_READY``, 23 ``ERROR_CRC``, 31 ``ERROR_GEN_FAILURE``, 32
#: ``ERROR_SHARING_VIOLATION``, 33 ``ERROR_LOCK_VIOLATION`` and 65 ``ERROR_NETWORK_ACCESS_DENIED``,
#: on a directory too. This set judges the file's own ``stat``. Before it, the
#: :func:`names_another_host` walk has refused at least a code other than a missing name met on a
#: folder in the path, 5, 123 and 1921 among them, so on a folder those are refused, not left.
#: The walk's probe also reads the file's own name, and refuses there a code other than 2 and 3
#: (:data:`_MISSING_WINERRORS`, vault BACKLOG #5197), so the others are met at the ``stat`` only
#: where the walk's refusal did not cover them. At least two such cases are reachable (vault
#: BACKLOG #8153, item 7): 123 for a ``PGSSLROOTCERT`` with a leading space, whose padded
#: spelling alone the walk stopped on, which :func:`names_another_host` does not refuse (measured
#: on Windows 11 with CPython 3.14), and any of them for a path changed after the walk.
_LIBPQ_STAT_LEFT_WINERRORS = frozenset(
    {2, 3, WINERROR_ACCESS_DENIED, 15, _WINDOWS_INVALID_NAME, 161, 206, 267, 1921}
)


#: What a CA file's read checks it for, as its refusals word it.
_CA_CHECKED_FOR = "it for an encryption header or a private key"


def _refuse_encrypted_driver_ca(
    named: Mapping[str, Any],
    *,
    connection: str | None = None,
    verdicts: Mapping[str, FileVerdicts] | None = None,
) -> None:
    """Refuse an ``sslca`` CA file with an encryption header before the driver loads it (BACKLOG
    #3090).

    MySQL's ODBC driver takes its CA file as ``SSLCA`` and loads it with its own TLS library, so
    the engine never reads it otherwise. Python's ``ssl`` was measured refusing an encrypted block
    in a CA file at once (``tests/test_encrypted_pem_cafile_pin.py``); a driver's own library was
    not. So the file goes through
    :func:`~messagefoundry.auth.trust_anchors.has_encryption_header_bytes` first. The refusal names
    the setting and never the file's content. A file past :data:`_MAX_DRIVER_CA_FILE_BYTES` is
    refused rather than read in part, since a header past the cut would pass unseen. A file with a
    private-key label is refused too, through
    :func:`~messagefoundry.auth.trust_anchors.has_private_key_label_bytes` (BACKLOG #3745).

    :func:`_driver_file_spellings` says which paths are left to the driver, and which spellings
    are read. A value :func:`names_another_host` refuses is refused unread in every ``sslmode``,
    including a share Windows could not reach during that check. A path that check cleared, whose
    read then reports it as not found because Windows could not reach the share, is refused too,
    unless ``sslmode`` turns TLS off (:func:`generic_odbc_tls_off`): then the driver reads no CA,
    so it never meets that file.

    **It runs when the connection is built, not at each connect.** What checks the file after
    that, and what does not, is ``auth.trust_anchors`` module item 12: at least the lane check, and
    each pool connect's re-check of the spelling the driver is handed (:class:`_CaGatedExecutor`),
    which takes these content checks too."""
    for setting, data in _driver_file_spellings(
        named,
        "sslca",
        connection,
        "CA file",
        _CA_CHECKED_FOR,
        leave_unreachable=generic_odbc_tls_off({"dialect": "generic", "odbc_params": named}),
        verdicts=verdicts,
    ):
        _refuse_ca_content(setting, data, refusing="refusing to hand it over")


def _refuse_ca_content(setting: str, data: bytes, *, refusing: str) -> None:
    """Raise ``ValueError`` when the CA file ``data`` holds an encryption header or a private-key
    label. The message names ``setting`` and ends with ``refusing``, never the file's content."""
    if has_encryption_header_bytes(data):
        raise ValueError(
            f"{setting}: the CA file {ENCRYPTION_HEADER_SCOPE}. The driver loads it with its "
            f"own TLS library, which can wait for a password on an encrypted block; {refusing} "
            "(BACKLOG #3090)"
        )
    if has_private_key_label_bytes(data):
        raise ValueError(
            f"{setting}: the CA file {PRIVATE_KEY_SCOPE}. A CA file is public trust material, "
            f"so a private key does not belong in it; {refusing} (BACKLOG #3745)"
        )


#: libpq's root certificate file name under its home directory (``ROOT_CERT_FILE`` in libpq).
_LIBPQ_ROOT_CERT = "root.crt"
#: Who may write the folder of a copy libpq loads as its root certificate, as a refusal's remedy
#: names it: the copy is a trust anchor no ACL check covers (vault BACKLOG #8153, item 25).
_LIBPQ_COPY_FOLDER = (
    "a local folder only administrators and the service account can write"
    if sys.platform == "win32"
    else "a local folder only root and the service account can write"
)
#: The remedy the refusals worded in :func:`_refuse_encrypted_libpq_root_cert` and
#: :func:`_refuse_libpq_root_cert_file` give, after the connection, ``DATABASE:`` and a cause of a
#: few words, and before the setting and the full cause, so a stored failure, which keeps about the
#: first 200 characters (``redaction.safe_exc``), keeps the cause and this remedy for a connection
#: name of 40 characters (vault BACKLOG #8153, items 6, 24 and 31). Where the host refusal adds
#: :data:`_LIBPQ_CHECK_FOLDERS` after it, that second remedy can be cut from the stored failure for
#: such a name; the raised error keeps it. The refusals the file's read and content checks give
#: (:func:`_read_driver_file`, :func:`_refuse_ca_content`) name the setting first and carry no such
#: remedy.
_LIBPQ_REMEDY = f"set PGSSLROOTCERT to a copy in {_LIBPQ_COPY_FOLDER}"
#: The host refusal's second remedy, where the walk read the folders (:data:`_WALKS_BEYOND_SPELLING`).
_LIBPQ_CHECK_FOLDERS = (
    ", or check the path and the folders above it" if _WALKS_BEYOND_SPELLING else ""
)


def _libpq_root_certs() -> list[tuple[str, str]]:
    """The ``(setting, path)`` of each root certificate the installed libpq could read from the
    engine's environment when no ``sslrootcert`` is given, which the generic dialect never gives
    (BACKLOG #3090, step 3), for the caller to refuse on any of them: ``PGSSLROOTCERT`` when it
    is set and not empty, else ``root.crt`` in each of :func:`_libpq_homes`.

    Empty for ``system``: the engine then checks no root-certificate file. libpq 16 and later load
    at least OpenSSL's default CA file and directory for it, which ``SSL_CERT_FILE`` and
    ``SSL_CERT_DIR`` can redirect, and a libpq older than 16 opens a file named ``system`` in its
    working directory; none of these is checked. Empty too when libpq names no home, as when the
    effective user has no password-file entry and ``HOME`` is unset: libpq then reads no default
    file. Raises ``OSError`` when the engine cannot ask which home libpq names, as when ``pwd``,
    ``ctypes`` or the shell call cannot be loaded or made, and :class:`_UnholdableShellFolder`
    for a ``?`` in the Windows folder (:func:`_libpq_homes`)."""
    named = os.environ.get("PGSSLROOTCERT")
    if named:
        # Not "DATABASE PGSSLROOTCERT": the log redaction scrubs two adjacent ALL-CAPS tokens.
        return [] if named == "system" else [("libpq root certificate PGSSLROOTCERT", named)]
    return [
        (f"libpq's default root certificate{label}", os.path.join(home, _LIBPQ_ROOT_CERT))
        for label, home in _libpq_homes()
    ]


class _UnholdableShellFolder(ValueError):
    """:func:`_libpq_homes` met a ``?`` the ANSI call wrote into the roaming folder's name."""


def _libpq_homes() -> list[tuple[str, str]]:
    """``(label, directory)`` for each directory a libpq version reads its default files from.
    The label words a refusal, and is empty when only one directory is named.

    On Windows, ``postgresql`` in the roaming application-data folder the shell names, which every
    version asks for. Elsewhere, ``.postgresql`` in ``HOME``, or in the effective user's
    password-file home when ``HOME`` is unset or empty, as libpq 15 and later find it; and in the
    password-file home alone, as libpq 14 and older find it (``pqGetHomeDirectory``). When the two
    differ, both are named, so a check of one cannot clear a file libpq loads from the other.
    Empty when no directory can be named, as libpq then reads no default file.

    On Windows, a ``?`` past the drive of the shell's ANSI folder raises
    :class:`_UnholdableShellFolder`, which the build refuses: the ANSI call writes ``?`` for a
    character its code page cannot hold, so the engine cannot say which file libpq reads there.
    Best-fit maps other such characters to other characters, and that path is named and checked
    like any other; one mapped to a character no Windows name holds, at least ``*`` for a
    fullwidth asterisk, makes the check's walk refuse the build.

    An empty folder or password-file home still names one: libpq joins it as ``'%s/%s'``, so it
    reads ``/.postgresql/root.crt``, or ``/postgresql/root.crt`` on Windows (``pqGetHomeDirectory``
    and ``initialize_SSL`` in libpq 17). Raises ``OSError`` when the Windows shell call cannot be
    made (:func:`_windows_roaming_appdata`), or off Windows when ``pwd`` cannot be imported."""
    if sys.platform == "win32":
        appdata = _windows_roaming_appdata()
        if appdata is None:
            return []
        if "?" in os.path.splitdrive(appdata)[1]:
            # The refusal names the cause, never the path, which holds the account's name.
            logger.debug("libpq's roaming folder holds a substituted '?': %s", appdata)
            raise _UnholdableShellFolder(
                "the ANSI code page cannot hold the roaming folder's name, so the folder libpq "
                "reads could not be checked"
            )
        return [("", os.path.join(appdata or os.sep, "postgresql"))]
    try:
        import pwd
    except ImportError as exc:
        raise OSError("the password file could not be read to name libpq's home") from exc

    # Keyed by the joined directory, so the same spelling of one home is named once. No lexical
    # normpath: past a link, its ".." names another directory than the system resolves.
    named: dict[str, str] = {}
    env_home = os.environ.get("HOME")
    if env_home:
        named[os.path.join(env_home, ".postgresql")] = " in HOME"
    try:
        password_home = pwd.getpwuid(os.geteuid()).pw_dir
    except KeyError:
        logger.debug("no password-file entry for this user, so libpq 14 and older name no home")
    else:
        named.setdefault(
            os.path.join(password_home or os.sep, ".postgresql"), " in the password-file home"
        )
    return [(label if len(named) > 1 else "", home) for home, label in named.items()]


#: ``CSIDL_APPDATA``: the roaming application-data folder libpq asks the Windows shell for.
_CSIDL_APPDATA = 0x1A


def _windows_roaming_appdata() -> str | None:
    """``SHGetFolderPathA``'s ``CSIDL_APPDATA`` folder, the call libpq makes, rather than the
    ``APPDATA`` variable, which a service's environment may not carry. libpq is built without
    ``UNICODE``, so it calls the ANSI export and stats the ANSI path it gets back; for a folder
    the code page cannot hold, that names a different file than the wide export would. The bytes
    are decoded in that code page (``mbcs``). OpenSSL then opens the file by trying the bytes as
    UTF-8 first and the ANSI path only when that finds no file, so for bytes that are also valid
    UTF-8 it can load a file other than the one checked here.

    ``None`` when the call reports a failure, as libpq then reads no default file, and possibly
    empty when it succeeds. Raises ``OSError`` off Windows, and when ``ctypes``, ``shell32`` or its
    export cannot be loaded, the call cannot be made, or its bytes do not decode: then the engine
    cannot say which folder libpq reads, so its caller refuses rather than read nothing."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the application-data folder is read only on Windows")
    try:
        import ctypes
    except ImportError as exc:
        raise OSError("ctypes could not be loaded to ask for SHGetFolderPathA") from exc
    try:
        get_folder = _shell_get_folder_path_a()
        buf = ctypes.create_string_buffer(260)  # MAX_PATH, the size the call is documented to take
        failed = get_folder(None, _CSIDL_APPDATA, None, 0, buf) != 0
    except (OSError, AttributeError, ctypes.ArgumentError) as exc:
        raise OSError("SHGetFolderPathA could not be loaded from shell32 or called") from exc
    if failed:
        return None
    try:
        return buf.value.decode("mbcs")
    except UnicodeDecodeError:
        # The error holds the folder's bytes, the account's name among them, so it ends with the
        # handler and the raise below carries no cause or context (encode_wire_body in base.py).
        pass
    raise OSError("SHGetFolderPathA gave a folder its code page does not decode")


@cache
def _shell_get_folder_path_a() -> Callable[..., int]:
    """``SHGetFolderPathA`` from ``shell32``, typed once rather than loaded at every build (vault
    BACKLOG #8153, item 19), as :func:`_get_drive_type` keeps ``GetDriveTypeW``. A load that
    raises is not kept, so the next build tries again. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("SHGetFolderPathA exists only on Windows")
    import ctypes

    get_folder = ctypes.WinDLL("shell32").SHGetFolderPathA
    get_folder.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
    ]
    get_folder.restype = ctypes.c_long
    return cast("Callable[..., int]", get_folder)


def _refuse_encrypted_libpq_root_cert(
    named: Mapping[str, Any], *, family: str, connection: str | None = None
) -> None:
    """Refuse a psqlODBC connection whose libpq would load a root certificate with an encryption
    header or a private key (BACKLOG #3090, step 3), as :func:`_refuse_encrypted_driver_ca`
    refuses an ``sslca``.

    psqlODBC hands libpq no ``sslrootcert``, since the generic dialect refuses that keyword and
    ``pqopt``, so libpq takes a file :func:`_libpq_root_certs` names, each of which
    :func:`_refuse_libpq_root_cert_file` judges and refuses on its own. libpq 17's
    ``initialize_SSL`` loads that file at every TLS attempt whose ``stat`` of it succeeds, whatever
    the mode, and only a ``verify`` mode fails the connect when the ``stat`` fails. So the check
    runs for the psqlODBC family whenever ``sslmode`` asks libpq for TLS, erring wide on ``allow``
    and ``prefer``, which may not go to TLS. It reads nothing when ``sslmode`` is ``disable`` or
    unset: psqlODBC sends ``disable`` to libpq when no mode is given (``DEFAULT_SSLMODE`` in its
    ``dlg_specific.h``), and a DSN-less connection reads no registered DSN's mode.

    A path that names another host (:func:`names_another_host`) is refused unread, and on Windows
    that check's walk reads each name of the path before the file is judged; a walk stopped by a
    name the system could not read is refused as unread. The file's own ``stat`` is then left or
    refused as :func:`_libpq_cannot_stat_either` says. Past the ``stat``, the path takes
    :func:`_read_driver_file`'s read, as an ``sslca`` does: a directory is left to libpq, and a
    file that cannot be opened or read, or one past :data:`_MAX_DRIVER_CA_FILE_BYTES`, is refused.
    Off Windows, libpq 17's source fails the connect on a file whose ``stat`` passes and whose load
    fails (read, not measured). On Windows, libpq's ``stat`` opens the file and CPython's needs
    only its attributes, so libpq may skip a file whose read is denied rather than fail on it, which
    was not measured; the refusal errs on the side of refusing there (vault BACKLOG #8153, items 5
    and 29). The refusals worded here and in :func:`_refuse_libpq_root_cert_file` open with a
    short cause and the remedy (:data:`_LIBPQ_REMEDY`), which says what a stored failure keeps.

    **It reads the environment of the process that builds the connection**, so ``messagefoundry
    check`` and a dry run judge their own machine's file, not the service's. **It runs when the
    connection is built, not at each connect**, as the build's ``sslca`` content check does, and
    the file is no lane anchor: no ACL, change or audit check covers it, and unlike an ``sslca``,
    no pool connect checks it again (:class:`_CaGatedExecutor`). Nor is a ``sslrootcert`` read that a
    libpq service file, or a DSN registered with the driver manager, names."""
    if (
        family != "psqlodbc"
        or "sslmode" not in named
        or generic_odbc_tls_off({"dialect": "generic", "odbc_params": named})
    ):
        return
    try:
        found = _libpq_root_certs()
    except OSError as exc:
        raise ValueError(
            f"{_libpq_lead(connection, _LIBPQ_HOME_UNKNOWN)}; libpq's default "
            "root certificate: the folder libpq reads it from could not be named, so it was not "
            f"read to check {_CA_CHECKED_FOR}"
        ) from exc
    except _UnholdableShellFolder as exc:
        raise ValueError(
            f"{_libpq_lead(connection, 'folder outside the code page')}; libpq's default "
            f"root certificate: {exc}"
        ) from exc
    for source, path in found:
        _refuse_libpq_root_cert_file(connection, source, path)


#: The short cause of a refusal that could not name the folder libpq reads.
_LIBPQ_HOME_UNKNOWN = "libpq's home is unknown"


def _libpq_lead(connection: str | None, cause: str) -> str:
    """The head of a libpq root-certificate refusal: the connection, ``DATABASE:``, a ``cause`` of
    a few words, then :data:`_LIBPQ_REMEDY`, ahead of the setting, which can be long."""
    return f"{hop_name_prefix(connection)}DATABASE: {cause}; {_LIBPQ_REMEDY}"


def _refuse_libpq_root_cert_file(connection: str | None, source: str, path: str) -> None:
    """:func:`_refuse_encrypted_libpq_root_cert`'s judgement of one file libpq could load, named
    ``source``: the host check, then the file's own ``stat``, left or refused as
    :func:`_libpq_cannot_stat_either` says, then :func:`_read_driver_file`'s read. The ``stat`` is
    made here, where libpq's rule is known, and
    :func:`~messagefoundry.auth.trust_anchors.read_if_regular` makes its own again, since it takes
    none from its caller."""
    setting = f"{hop_name_prefix(connection)}DATABASE {source}"
    what = "root certificate file"
    unread: dict[str, str] = {}
    with judging_file_keyword(setting):
        verdicts = file_keyword_verdicts(path, unread)
    if names_another_host(path, verdicts):
        cause = unread.get(path.strip())
        if cause is not None and True not in verdicts.values():
            # The walk stopped at a name the system could not read, before anything showed the
            # path leads off the host, so this refusal names the walk's cause, which the general
            # one below does not.
            raise ValueError(
                f"{_libpq_lead(connection, 'could not be read')}{_LIBPQ_CHECK_FOLDERS}; "
                f"{source}: the {what} could not be read to check "
                f"{_CA_CHECKED_FOR}: {cause}"
            )
        # Where the walk ran, it may have stopped on a local path it could not finish, so the
        # cause says only that the check did not clear it, and the remedy cannot be only to name a
        # local path (round-2 review, finding 5).
        raise ValueError(
            f"{_libpq_lead(connection, 'not cleared as a local path')}{_LIBPQ_CHECK_FOLDERS}; "
            f"{source}: the {what} {REMOTE_PATH_RULE}, so it was not read to check "
            f"{_CA_CHECKED_FOR}"
        )
    try:
        os.stat(path)
    except ValueError:
        # A path os.stat cannot take, such as one holding a NUL: libpq cannot load it either.
        logger.debug("%s: no file at this spelling, so the engine does not check it", setting)
        return
    except OSError as exc:
        if not _libpq_cannot_stat_either(exc):
            raise ValueError(
                f"{_libpq_lead(connection, 'its stat failed')}, or retry once the fault clears; "
                f"{source}: the {what} could not be stat'ed to check {_CA_CHECKED_FOR}: "
                f"{_why(exc)}"
            ) from exc
        # The class and codes, never the path, which can name the account. A missing name
        # (_names_no_file) is the ordinary case; anything else left is worth an operator's look.
        missing = isinstance(exc, NotADirectoryError) or (
            isinstance(exc, FileNotFoundError) and _names_no_file(exc)
        )
        logger.log(
            logging.DEBUG if missing else logging.INFO,
            "%s: left to libpq, which loads no file it cannot stat: %s (errno %s, winerror %s)",
            setting,
            type(exc).__name__,
            exc.errno,
            getattr(exc, "winerror", None),
        )
        return
    data = _read_driver_file(path, setting, what, _CA_CHECKED_FOR)
    if data is not None:
        _refuse_ca_content(
            setting, data, refusing="refusing to build a connection libpq loads it on"
        )


def _driver_file_spellings(
    named: Mapping[str, Any],
    keyword: str,
    connection: str | None,
    what: str,
    checked_for: str,
    *,
    error: type[ValueError] = ValueError,
    leave_irregular: bool = True,
    leave_unreachable: bool = False,
    verdicts: Mapping[str, FileVerdicts] | None = None,
) -> Iterator[tuple[str, bytes]]:
    """``(setting, bytes)`` for each spelling of the ``keyword`` file
    (:func:`driver_file_spellings`) that :func:`_read_driver_file` reads, for the caller to check.
    Nothing when the keyword is unset, and nothing more once a spelling is left to the driver as
    an unreached share: another spelling of it would wait out the same network timeout.

    Raises ``error`` for a set value :func:`names_another_host` refuses. ``verdicts`` are the
    build's (:func:`_refuse_remote_paths`), and the spellings read come from them; a map that lacks
    a set ``keyword`` raises ``KeyError``, since that is a caller's bug. Without a map the verdicts
    are computed here."""
    setting = f"{hop_name_prefix(connection)}DATABASE odbc_params {keyword}"
    value = named.get(keyword)
    if not _sent_text(value):
        return
    if verdicts is None:
        with judging_file_keyword(setting):
            given = file_keyword_verdicts(value)
    else:
        given = verdicts[keyword]
    if names_another_host(value, given):
        raise error(
            f"{setting}: the {what} {REMOTE_PATH_RULE}, so it was not read to check {checked_for}"
        )
    for path in driver_file_spellings(value, given):
        try:
            data = _read_driver_file(
                path,
                setting,
                what,
                checked_for,
                error=error,
                leave_irregular=leave_irregular,
                leave_unreachable=leave_unreachable,
            )
        except _UnreachedShare:
            return
        if data is not None:
            yield setting, data


class _UnreachedShare(Exception):
    """:func:`_read_driver_file` could not reach the share a spelling names, and its caller said
    the driver will not read the file, so no spelling of it is read."""


def _read_driver_file(
    path: str,
    setting: str,
    what: str,
    checked_for: str,
    *,
    error: type[ValueError] = ValueError,
    leave_irregular: bool = True,
    leave_unreachable: bool = False,
) -> bytes | None:
    """The bytes of one spelling of a file a driver loads, for the engine to check first, or
    ``None`` when the file is left to the driver. ``what`` and ``checked_for`` word a refusal, and
    ``error`` is its type.

    Like :func:`~messagefoundry.keywrap.refuse_weak_key_file`, a path that does not exist is left
    to the driver, which reports it. With ``leave_irregular``, so is anything that is not a regular
    file: a directory, which is loaded as before, and a device or pipe, which the engine does not
    read because reading one could itself wait. Without it, as for ``sslkey``, those are refused
    unread, as ``refuse_weak_key_file`` refused a directory. Any other read failure is refused,
    because a file the check cannot read is one it cannot clear, and so is a file past
    :data:`_MAX_DRIVER_CA_FILE_BYTES`. That includes a share Windows could not reach
    (:func:`_names_no_file`), unless ``leave_unreachable`` says the driver will not read the file
    either: then :class:`_UnreachedShare` is raised.

    The file is read by :func:`~messagefoundry.auth.trust_anchors.read_if_regular`, which says
    how a device or pipe is judged without being read, or waited on."""
    try:
        data = read_if_regular(path, _MAX_DRIVER_CA_FILE_BYTES + 1)
    except ValueError:
        # A path os.stat cannot take, such as one holding a NUL: the driver cannot load it either.
        logger.debug("%s: no file at this spelling, so the engine does not check it", setting)
        return None
    except OSError as exc:
        # read_if_regular returns None for a directory it stats. One swapped in after that stat
        # can fail the open instead, as PermissionError on Windows, so the path is looked at
        # again after that failure alone: on a share Windows could not reach, a second look would
        # wait out the same network timeout again. A path through a file names
        # no file either. POSIX reports it as NotADirectoryError, which keywrap refused, so sslkey
        # still does; Windows reports it as a missing name, left to the driver.
        if isinstance(exc, NotADirectoryError) or (
            isinstance(exc, (PermissionError, IsADirectoryError)) and os.path.isdir(path)
        ):
            _irregular(setting, what, checked_for, error, leave_irregular)
            return None
        if _names_no_file(exc):
            logger.debug("%s: no file at this spelling, so the engine does not check it", setting)
            return None
        if leave_unreachable and getattr(exc, "winerror", None) in UNREACHABLE_WINERRORS:
            logger.debug(
                "%s: the share was not reached, and the driver reads no such file", setting
            )
            raise _UnreachedShare from exc
        raise error(
            f"{setting}: the {what} could not be read to check {checked_for}: "
            f"{exc.strerror or type(exc).__name__}"
        ) from exc
    if data is None:  # a directory, device or pipe: judged by its stat, never read
        _irregular(setting, what, checked_for, error, leave_irregular)
        return None
    if len(data) > _MAX_DRIVER_CA_FILE_BYTES:
        raise error(
            f"{setting}: the {what} is larger than the {_MAX_DRIVER_CA_FILE_BYTES // 2**20} MiB "
            f"the engine reads to check {checked_for}"
        )
    return data


def _names_no_file(exc: OSError) -> bool:
    """Whether a failure to read one spelling of a driver file says no file is there, so the
    driver cannot load it either, rather than that a file is there the engine cannot check.

    A missing name counts: :data:`_MISSING_WINERRORS`, or ENOENT off Windows. Another code
    Windows raises as not found does not (vault BACKLOG #5197): 53 and 67, a share it could not
    reach (as :mod:`messagefoundry.config.key_file_access` reads them), where the driver may reach
    that file at a later connect, and at least 161 and 206, which may come from a file that is
    there. That holds only where the failure carries its ``winerror``: an ``os.open`` failure
    carries none on Windows, so any not-found it raises counts as a missing name, as on main.
    Windows' ``ERROR_INVALID_NAME`` counts too, a padded path for one, and only
    by that Win32 code: CPython maps every Win32 error it has no errno for to EINVAL, so testing
    errno would leave a real read failure unchecked. On POSIX an EINVAL is refused too, even from
    a filesystem that rejects a padded spelling with it, because errno cannot tell that from a
    failed read; that refuses the build rather than check the trimmed spelling."""
    winerror = getattr(exc, "winerror", None)
    if isinstance(exc, FileNotFoundError):
        return winerror in _MISSING_WINERRORS
    return winerror == _WINDOWS_INVALID_NAME


def _libpq_cannot_stat_either(exc: OSError) -> bool:
    """Whether a failed ``stat`` of libpq's root certificate is left to libpq, the one statement of
    that rule (vault BACKLOG #8153, item 9). libpq 17's ``initialize_SSL`` loads the file only
    when its ``stat`` succeeds, so a failure that says no file is there, or that libpq, running as
    the same identity, could not ``stat`` it either, loads nothing and is left:
    :data:`_LIBPQ_STAT_LEFT_WINERRORS` by ``winerror`` where Windows set one, so a Windows
    ``PermissionError`` is left only as ``ERROR_ACCESS_DENIED``; else any ``PermissionError``, or
    :data:`_LIBPQ_STAT_LEFT_ERRNOS` by ``errno``. Every other failure refuses the build with no
    second look for a directory (:func:`_refuse_libpq_root_cert_file`), since libpq stats again at
    every connect and may load the file once the fault clears, when the check does not run again,
    and a second look would wait out the same device or network fault."""
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _LIBPQ_STAT_LEFT_WINERRORS
    return isinstance(exc, PermissionError) or exc.errno in _LIBPQ_STAT_LEFT_ERRNOS


def _irregular(
    setting: str, what: str, checked_for: str, error: type[ValueError], leave: bool
) -> None:
    """:func:`_read_driver_file`'s answer for a path that names no regular file."""
    if not leave:
        raise error(
            f"{setting}: the {what} could not be read to check {checked_for}: not a regular file"
        )
    logger.debug("%s: not a regular file, so the engine does not check it", setting)


def _build_odbc_dsn(s: dict[str, Any], *, connection: str | None = None) -> str:
    """Build a GENERIC ODBC connection string (``dialect='generic'``, #66) — decoupled from the ODBC
    Driver 18 / T-SQL preset so a DB reached through its own ODBC driver (PostgreSQL, MySQL) works. The
    operator installs the target ODBC driver at the OS level and names it here.

    The operator supplies the ODBC ``odbc_driver`` name + an ``odbc_params`` mapping of driver keywords
    (PORT, SSLmode, …). ``server`` (the ``[egress].allowed_db`` allowlist key) is emitted as the
    near-universal ``SERVER`` keyword and ``database`` as ``DATABASE`` when set; credentials come from the
    top-level ``username``/``password`` settings (``env()``-resolved + secret-redacted) under the
    ``odbc_user_key``/``odbc_password_key`` keyword names (default ``UID``/``PWD``).

    **The keyword lists cover keywords only, and rely on at least a driver named on the escape list
    reading the ``}}`` escape in a braced password, and the driver reading ``SERVER`` as its target**
    (vault BACKLOG #2577, BACKLOG #2705; docs/CONNECTIONS.md, *Accepted ``odbc_params`` keywords*). An ``odbc_params`` keyword
    must be on :data:`_ODBC_PARAM_ALLOWLIST`, and a credential keyword that is sent on its own short list, or
    the build is refused with the keyword and the connection named. An ``odbc_params`` keyword given
    twice is refused. A driver may take its target under a keyword other than ``SERVER``, which
    the engine cannot see, so ``odbc_driver`` must name a family on the generic driver allowlist,
    each documented to read ``SERVER``, or the build is refused (BACKLOG #5041; the list and its
    evidence are in :data:`~messagefoundry.transports.db_endpoint.GENERIC_DRIVER_FAMILIES`). The
    egress check runs outside this builder, at least in ``build_source`` and ``build_destination``
    (``transports.base``), and refuses the same names. This builder sends ``server`` as written.

    Every value must be printable ASCII (STORE-5 injection guard). ``database``, ``username`` and
    every ``odbc_params`` value are sent WITHOUT braces (:func:`_odbc_literal`, BACKLOG #2705), so
    they refuse at least ``;``, ``{``, ``}``, ``=``, a quote, a blank value and a leading or trailing
    space; an empty ``odbc_params`` value is refused too. ``server`` refuses the same characters, a leading or trailing space,
    and a ``server`` that :func:`~messagefoundry.hostlist.names_no_host` reads is refused whatever
    the posture or declaration (BACKLOG #5512). ``server`` and every ``odbc_params`` value refuse
    ``None``; an unset or empty ``database`` or ``username`` is left out instead. All four refuse a boolean,
    ``False`` included (BACKLOG #5033), and ``sslmode`` takes only the spellings
    :func:`_refuse_unread_sslmode` accepts for the driver. ``odbc_driver`` is braced and
    refuses ``;``, ``{`` and ``}``, and must be on the generic driver allowlist. ``password`` is
    always braced with the ``}}`` escape (:func:`_odbc_password`; the comment above
    :data:`_DRIVER_FAMILIES` says which drivers were measured to read it).

    **TLS is the operator's responsibility on this path.** MessageFoundry cannot introspect an arbitrary
    driver's TLS posture the way it reads SQL Server's ``Encrypt``/``TrustServerCertificate``, so the
    weakened-TLS refusal (:func:`_build_dsn`) does not apply here — configure verifying TLS via the
    driver's own keyword in ``odbc_params`` (e.g. psqlODBC ``SSLmode=verify-full``, MySQL
    ``SSLMODE=VERIFY_IDENTITY``). Because that delegation is otherwise invisible, construction logs it
    (:func:`_warn_generic_tls_unenforced`): a **WARNING** when ``odbc_params`` set no TLS mode or pin
    one to a no-TLS value, DEBUG otherwise.

    Delegating TLS is not the same as declining to gate the hop. A connection whose ``odbc_params`` say
    TLS is **not required**, or set no mode its driver family reads, is refused off-loopback on an
    enforcing instance by :func:`generic_cleartext_hop_guard` (BACKLOG #1178), which the connectors
    call beside this builder. A mode counts only on the keyword the family :func:`_driver_family`
    places reads, and for psqlODBC and MySQL only at that family's own spellings (BACKLOG #5053,
    :func:`generic_odbc_tls_unenforced`); a name off the allowlist is refused above. What
    stays delegated is the case this path genuinely cannot judge: the family's mode keyword IS set,
    and the engine cannot tell whether its value verifies anything. See docs/CONNECTIONS.md."""
    driver = str(s.get("odbc_driver") or "").strip()
    where = hop_name_prefix(connection)
    if not driver:
        raise ValueError(f"{where}DATABASE generic dialect requires an 'odbc_driver' setting")
    # SERVER is emitted UNBRACED (validated, not brace-quoted) so a driver that parses a ",port"/":port"
    # suffix in SERVER can resolve the host — mirrors the SQL Server preset's rationale.
    _refuse_none(s["server"], what="server", connection=connection)
    _refuse_boolean(s["server"], what="server", connection=connection)
    server = str(s["server"])
    if _odbc_unsafe_text(server, _ODBC_UNBRACED_REFUSED):
        raise ValueError(
            f"{where}DATABASE server must not contain ';', '{{', '}}', '=', a quote, a control "
            "character or a non-ASCII character (ODBC injection risk)"
        )
    # BACKLOG #5512: here and not in the cleartext guard, which stands down on a TLS mode. Neither
    # tls_hop_attested nor cleartext_accepted can speak for a hop with no named destination.
    if names_no_host(server):
        raise InsecureHopRefused(
            f"{where}DATABASE server names no host; name the host to connect to"
        )
    # BACKLOG #5033: after the no-host check, which already refuses an empty or blank server. A
    # padded one names a host, but a driver may trim the space or keep it as part of the name.
    if server != server.strip():
        raise ValueError(
            f"{where}DATABASE server must not start or end with a space; remove the space"
        )
    # The driver name stays braced: names hold spaces and parentheses, and no probe found a driver
    # manager that reads a braced DRIVER wrongly. The delimiters are still refused, not escaped.
    _refuse_unsafe_text(driver, what="odbc_driver", connection=connection, refused=";{}")
    # BACKLOG #5041: before anything reads the driver for its family, so every check below sees a
    # family on the allowlist.
    family = _driver_family(driver)
    if family is None:
        raise ValueError(f"{where}DATABASE {GENERIC_DRIVER_REFUSAL}")
    parts = [f"DRIVER={odbc_brace(driver)}", f"SERVER={server}"]
    # A boolean is checked even when false (BACKLOG #5033): an unset value is left out of the string,
    # but a False was set, and _odbc_literal refuses it rather than leaving it out.
    database = s.get("database")
    if database or isinstance(database, bool):
        parts.append(f"DATABASE={_odbc_literal(database, what='database', connection=connection)}")
    username = s.get("username")
    if username or isinstance(username, bool):
        user_key = _odbc_credential_keyword(
            s.get("odbc_user_key", "UID"), "odbc_user_key", _ODBC_USER_KEYS, connection=connection
        )
        parts.append(
            f"{user_key}={_odbc_literal(username, what='username', connection=connection)}"
        )
    password = s.get("password")
    if password:
        pwd_key = _odbc_credential_keyword(
            s.get("odbc_password_key", "PWD"),
            "odbc_password_key",
            _ODBC_PASSWORD_KEYS,
            connection=connection,
        )
        secret = _odbc_password(password, family=family, connection=connection)
        parts.append(f"{pwd_key}={secret}")
    params = s.get("odbc_params") or {}
    if not isinstance(params, Mapping):
        raise ValueError(f"{where}DATABASE odbc_params must be a mapping of ODBC keyword -> value")
    named: dict[str, Any] = {}
    for key, value in params.items():
        k = _odbc_keyword(str(key), what="odbc_params key", connection=connection)
        name = odbc_keyword_name(k)
        if name not in _ODBC_PARAM_ALLOWLIST:
            raise ValueError(
                # `;` after the keyword, never `:` or `=`: the log scrub reads `<credential word>: x`
                # as a credential pair, and a refused keyword may end in such a word. Kept short:
                # a stored failure keeps about the first 200 characters.
                f"{where}DATABASE odbc_params must not set '{name}'; it is not an accepted keyword "
                "(see Generic ODBC in docs/CONNECTIONS.md). The host comes from 'server'."
            )
        if name in named:
            raise ValueError(
                f"{where}DATABASE odbc_params names {name} more than once "
                "(keywords are case-insensitive); give it once"
            )
        # Before anything reads the value: the remote-path screen reads its str() too.
        literal = odbc_param_text(name, value, connection=connection)
        named[name] = value
        if name == "sslmode":
            _refuse_unread_sslmode(literal, family=family, connection=connection)
        parts.append(f"{k}={literal}")
    # After the loop on purpose: these open the key and CA files, so the keywords are settled first.
    # Each file keyword is judged once, here, and every check below reads that judgement.
    verdicts = _refuse_remote_paths(named, connection=connection)
    _refuse_weak_driver_key(named, connection=connection, verdicts=verdicts)
    _refuse_weak_driver_cert(named, connection=connection, verdicts=verdicts)
    _refuse_encrypted_driver_ca(named, connection=connection, verdicts=verdicts)
    _refuse_encrypted_libpq_root_cert(named, family=family, connection=connection)
    _warn_generic_tls_unenforced(params, family=family, connection=connection)
    return ";".join(parts) + ";"


def _warn_generic_tls_unenforced(
    params: Mapping[str, Any], *, family: str, connection: str | None = None
) -> None:
    """Fail-safe visibility for the generic ODBC dialect (#66 review): unlike the SQL Server preset, this
    path **cannot introspect the driver's TLS posture**, so the weakened-TLS refusal
    (#200 / ADR 0092) does not apply and :func:`_build_connection` reports the hop as non-weakened. That
    is a deliberate operator-owned-TLS model.

    So at construction we log the delegation: a **WARNING** when :func:`generic_odbc_tls_unenforced`
    says the hop may cross in plaintext — no TLS mode in ``odbc_params``, or one pinned to a no-TLS
    value like ``SSLmode=disable`` — dropped to **DEBUG** when that function returns ``None``.

    **This line is visibility, not the control.** It never gates or changes the connection, and until
    BACKLOG #1178 it was the whole of what stood between a generic PHI connection with no TLS keyword
    and a plaintext crossing. The refusal now lives in :func:`generic_cleartext_hop_guard`, which puts
    the same classifier's verdict through the shared hop authority. This still fires beside that gate.
    An unstamped posture, such as a direct embedding or test build, does not bypass the gate: it is
    judged as enforcing there (BACKLOG #4527).

    ``connection`` names the declaring connection (#333). Without it a site running several generic DB
    connections gets a line it cannot act on — the remedy is per-connection, so the report must be too.
    It stays optional because :func:`_build_odbc_dsn` is also called directly (tests, DSN-shape checks)
    where there is no connection to name; every engine construction path supplies it.

    ``family`` is the key :func:`_driver_family` placed; the build refuses a name it places in
    none before this runs (BACKLOG #5041). The remedy's example is that family's own spelling, so
    the line never steers a driver to a value it ignores (BACKLOG #5029)."""
    where = (
        f"DATABASE connection {connection!r} (generic ODBC dialect)"
        if connection
        else "DATABASE generic ODBC dialect"
    )
    reason = _family_tls_verdict(params, family)
    if reason is None:
        logger.debug(
            "%s: TLS is delegated to the driver (a TLS mode is set in odbc_params); "
            "MessageFoundry does not enforce or verify it on this path",
            where,
        )
        return
    keyword, value = _DRIVER_FAMILIES[family].tls_example
    logger.warning(
        "%s: TLS verification is NOT enforced by MessageFoundry on this path and %s — configure "
        "verifying TLS %s so PHI is not sent in plaintext; tls_hop_attested is only for a hop "
        "secured by other means",
        where,
        reason,
        f"via the driver's own keyword (e.g. {keyword}={value})",
    )


# --- the generic-ODBC dialect's cleartext hop, GATED (BACKLOG #1178) ---------------------------
#
# :func:`_warn_generic_tls_unenforced` above is visibility, not a control — it logs and returns. Before
# this gate the generic dialect reached no TLS gate of any family: :func:`_build_connection` reports it
# non-weakened, which also disarms the :func:`_assert_send_hop` tripwire, and the SQL Server preset's
# refusal never runs on this path. A deploying site would put a DB hop on the wire in the clear with
# nothing refusing it — cleartext by absence, not by a signed per-connection relaxation.
#
# The arm is routed through the SAME shared authority every other cleartext transport consumes
# (:class:`~messagefoundry.transports.mllp.InsecureHopGuard` ->
# :func:`~messagefoundry.config.tls_policy.insecure_hop_disposition`), exactly as ``TcpDestination`` and
# ``X12Destination`` do. One owner-ratified gradient, applied in one place, never re-forked. It can only
# refuse or warn where the shipped code was silent, so ADR 0092 decision 5 (no-loosen) holds by
# construction.
#
# SCOPE IS DELIBERATE: the generic dialect only, and only when the classifier returns a reason. The SQL
# Server preset keeps its own weakened-TLS refusal (:func:`_build_dsn`) — moving that arm
# onto this gradient would ADD the loopback and ``cleartext_accepted`` relaxations to a path that
# refuses today, which is a loosening.


def generic_cleartext_hop_guard(
    settings: Mapping[str, Any],
    *,
    cell: str,
    attested: bool,
    attested_reason: str | None,
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    connection: str | None,
) -> InsecureHopGuard | None:
    """The cleartext-hop guard for a generic-ODBC ``DATABASE`` connection, or ``None`` when there is
    nothing on this arm to gate (BACKLOG #1178).

    ``None`` covers two different situations. A non-``generic`` dialect is not this arm at all — the SQL
    Server preset keeps its own weakened-TLS refusal in :func:`_build_dsn`. A generic
    connection returns ``None`` when :func:`generic_odbc_tls_unenforced` does, because it found no reason to think the hop crosses in plaintext; the
    engine still cannot VERIFY an arbitrary driver's keyword, and that residual is unchanged and
    written down above :data:`_ODBC_NO_TLS_VALUES`.

    Otherwise the hop is decided by the one shared authority, identically to every other cleartext
    transport: an on-box hop ALLOWs, a per-connection ``tls_hop_attested`` ALLOWs (audited),
    ``cleartext_accepted`` WARNs (audited), a non-enforcing instance WARNs, and an enforcing instance
    REFUSES. The authority reads no data label — ADR 0153 removed ``is_phi`` from it — so an enforcing
    instance refuses this hop whether or not it is declared PHI-carrying.

    ``cleartext_accepted`` is an outbound-only declaration on the config model, so an inbound
    ``DatabasePoll`` reaches the gate with the attestation as its only per-connection relaxation. That
    asymmetry is inherited, not introduced here.

    Pure — it reads the settings plus the ambient hop posture, and touches nothing else."""
    if str(settings.get("dialect", "sqlserver")).lower() != "generic":
        return None
    params = settings.get("odbc_params") or {}
    if not isinstance(params, Mapping):
        # A malformed odbc_params is :func:`_build_odbc_dsn`'s own ValueError, not a hop decision —
        # guessing a disposition off a value that will not load would report the wrong cause.
        return None
    reason = generic_odbc_tls_unenforced(params, driver=settings.get("odbc_driver"))
    if reason is None:
        return None
    # generic_hop_endpoint says why ``host,port`` is split only for a family that reads it, and
    # read whole for every other driver (BACKLOG #4874).
    family = _driver_family(settings.get("odbc_driver"))
    host, port = generic_hop_endpoint(
        str(settings.get("server") or ""),
        params,
        reads_comma_port=family in COMMA_PORT_FAMILIES,
    )
    return InsecureHopGuard.capture(
        host=host,
        port=port,
        cell=cell,
        # The classifier's reason rides in the description so the refusal names WHAT is unset, not just
        # that something is: the remedy is a specific driver keyword.
        # Not "ODBC DATABASE": the log redaction scrubs two adjacent ALL-CAPS tokens.
        description=f"cleartext generic-ODBC hop to a database ({reason})",
        attested=attested,
        attested_reason=attested_reason,
        cleartext_accepted=cleartext_accepted,
        cleartext_reason=cleartext_reason,
        connection=connection,
    )


def _build_connection(
    s: dict[str, Any],
    *,
    attested: bool = False,
    read_only: bool = False,
    connection: str | None = None,
) -> tuple[str, bool]:
    """Dispatch on ``dialect`` and return ``(dsn, weakened_tls)`` (#66). ``dialect='sqlserver'`` (default)
    runs the byte-identical SQL Server preset (:func:`_build_dsn`, weakened-TLS refusal + optional
    read-only intent); ``dialect='generic'`` runs :func:`_build_odbc_dsn` (operator-owned TLS, so never
    reported weakened — a construction-time WARNING flags the unenforced-TLS delegation instead).

    ``weakened_tls`` is the SQL-Server-preset flag only, and a ``False`` from the generic arm has never
    meant "this hop is safe" — it means "this preset's TLS keywords are not what governs it". The
    generic arm's own refusal is :func:`generic_cleartext_hop_guard`, called by the connectors beside
    this dispatcher rather than from inside it, so a direct DSN-shape caller (tests, checks) still gets
    a string back without a hop decision it did not ask for. The exception is a generic ``server``
    that :func:`~messagefoundry.hostlist.names_no_host` matches, which
    :func:`_build_odbc_dsn` refuses at every posture (BACKLOG #5512).

    ``connection`` names the declaring connection. On the generic path it names that WARNING (#333).
    On the SQL Server arm it is passed to :func:`_build_dsn`, which uses it to name its refusals and
    the WARNING it logs when an attested weakened hop is permitted."""
    dialect = str(s.get("dialect", "sqlserver")).lower()
    if dialect == "sqlserver":
        # After _build_dsn, so its server-shape refusals still come before a flag refusal.
        dsn = _build_dsn(s, read_only=read_only, attested=attested, connection=connection)
        weakened = flag_from_settings(s, "trust_server_certificate") or not bool_setting(
            s, "encrypt", default=True
        )
        return dsn, weakened
    if dialect == "generic":
        return _build_odbc_dsn(s, connection=connection), False
    raise ValueError(f"DATABASE dialect must be 'sqlserver' or 'generic', got {dialect!r}")


# One bare SQL word token. A LEADING T-SQL sigil (`@var`, `@@ROWCOUNT`, `#temp`) is part of the token,
# so `#delete` reads as one identifier rather than as the `DELETE` keyword. A sigil INSIDE a word
# starts a new token (BACKLOG #5259): `INTO#x` is `INTO` then `#x`, so the keyword is seen. That is
# this gate's fail-closed choice, not a claim about how any server lexes `INTO#x`: whichever way a
# lexer reads it, the statement is refused. A sigil followed by a digit (`#1tmp`, `@1x`) is NOT taken
# as one name, though T-SQL allows it: on the generic dialect `#` and `@` can be operators, and there
# `@1INTO` is `@`, `1`, `INTO`. The digit goes to the number scan, whose glue refusal refuses the
# statement on every dialect.
_SQL_WORD_RE = re.compile(r"[@#]{0,2}[A-Za-z_][A-Za-z0-9_$]*")
# The same word under MySQL's comment model, where `#` starts a comment and so never opens a name:
# `@#x` is `@`, then a comment.
_SQL_WORD_RE_MYSQL = re.compile(r"@{0,2}[A-Za-z_][A-Za-z0-9_$]*")

# Characters other than LF that a lexer may end a line comment at. A `--` comment ends at an LF here,
# and one holding any of these before that LF is refused (BACKLOG #5259), whatever lexer reads it:
# SQL lexers can disagree about which of them end a line comment, and either guess lets a write
# through. Ending at a CR admits `--x\r' <LF> DELETE ... --'`, where the quote swallows a DELETE that
# a lexer ending at the LF runs; ending at the LF admits `--x\rDELETE`. A CR right before the LF is a
# CRLF ending and is not refused. The set holds at least Python's `str.splitlines` breaks less LF,
# and NUL, at which MySQL's comment loop stops. Nothing proves it holds every character some lexer
# ends a comment at; one outside it is a miss.
_SQL_OTHER_LINE_BREAKS = frozenset("\x00\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")

# Write/authority keywords refused anywhere outside a string literal, a quoted identifier or a comment.
# `INTO` is here because `SELECT ... INTO copy` writes a table while still opening with `SELECT`; the
# CTE-terminal forms (`WITH c AS (...) DELETE ...`) fall to the same scan. DDL is included for the
# reason a chained `DROP` is refused: a lookup has no business carrying it. `RECEIVE` dequeues a
# Service Broker message (a bare one needs a `;` before it, per the T-SQL docs, but one inside
# `WAITFOR (RECEIVE ...)` needs none) and `UPDATETEXT`/`WRITETEXT` write a text column. `BEGIN` is refused as a
# bare word, which covers every `BEGIN TRAN` form: `SELECT 1 BEGIN TRAN` would leave
# `@@TRANCOUNT` at 1 on a pooled autocommit connection. An unquoted name spelled like one of these
# words is refused too, failing closed: at least a PostgreSQL column `begin` on the generic dialect,
# and on any dialect a column `receive`, which T-SQL does not reserve.
#
# BACKLOG #5346 extended this DENYLIST rather than narrowing the gate to an allowlist of read tokens:
# a SELECT names arbitrary tables, columns and functions, so an allowlist of words cannot be written,
# and a grammar-level allow shape is a SQL parser, which this gate says it is not. The extension
# covers at least these T-SQL verbs that can follow a SELECT with no `;` and change state on the
# pooled autocommit connection or beyond it: `SET` (`SET IMPLICIT_TRANSACTIONS ON` would leave every
# later lookup on that connection in an open transaction), `USE` and `SETUSER` (session database and
# identity), `REVERT`, `COMMIT`/`ROLLBACK`/`SAVE` (transaction control, as `BEGIN` is),
# `DECLARE`/`OPEN`/`CLOSE`/`DEALLOCATE` (a global cursor, or an opened symmetric or master key, would
# outlive the lookup on the pooled connection), `RAISERROR` (`WITH LOG` writes the server error log),
# `SEND` and `MOVE` (Service Broker), `BACKUP`, `RESTORE`, `KILL`, `SHUTDOWN`, `DBCC`, `RECONFIGURE`,
# `CHECKPOINT`, `ADD` (`ADD SIGNATURE`) and `ENABLE`/`DISABLE` (`... TRIGGER`). It is not proved to be
# every such verb; one it lacks passes. `OPENROWSET`, `OPENDATASOURCE` and `OPENQUERY` are refused
# too, though they sit inside a read's FROM: each sends a pass-through query this scan cannot read to
# another server or provider, and `OPENROWSET(BULK ...)` reads a server-side file. PostgreSQL and
# MySQL need a `;` between statements, which rule 3 refuses, so their own statement verbs are not
# listed. Fail-closed costs at least a read through `OPENQUERY` or `OPENROWSET`, a T-SQL
# `OPTION (USE HINT(...))`, `USE PLAN` or `DISABLE EXTERNALPUSHDOWN` hint, a MySQL `USE INDEX`
# hint, a MySQL `CHARACTER SET` cast, and any unquoted name spelled like one of these words: at
# least `send`, `move`, `enable` and `disable`, which T-SQL does not reserve, and on the generic
# dialect `open` and `close`, which PostgreSQL and MySQL do not reserve. SQL Server reserves `OPEN`
# and `CLOSE`, so it needs those two quoted whatever this gate does. Quote such a name.
_SQL_WRITE_KEYWORDS = frozenset(
    {
        "ADD",
        "ALTER",
        "BACKUP",
        "BEGIN",
        "CHECKPOINT",
        "CLOSE",
        "COMMIT",
        "CREATE",
        "DBCC",
        "DEALLOCATE",
        "DECLARE",
        "DELETE",
        "DENY",
        "DISABLE",
        "DROP",
        "ENABLE",
        "EXEC",
        "EXECUTE",
        "GRANT",
        "INSERT",
        "INTO",
        "KILL",
        "MERGE",
        "MOVE",
        "OPEN",
        "OPENDATASOURCE",
        "OPENQUERY",
        "OPENROWSET",
        "RAISERROR",
        "RECEIVE",
        "RECONFIGURE",
        "RESTORE",
        "REVERT",
        "REVOKE",
        "ROLLBACK",
        "SAVE",
        "SEND",
        "SET",
        "SETUSER",
        "SHUTDOWN",
        "TRUNCATE",
        "UPDATE",
        "UPDATETEXT",
        "USE",
        "WRITETEXT",
    }
)

# Keywords that are also ordinary scalar FUNCTIONS in a dialect the generic ODBC path can reach, so a
# `(` IMMEDIATELY after one means a call rather than a statement: MySQL has `INSERT(str,pos,len,new)`
# and `TRUNCATE(n,d)`. Requiring the `(` right after the name, with no space, is this gate's own
# fail-closed choice, not a MySQL rule: MySQL accepts `TRUNCATE (1.2, 2)`, and the gate refuses it.
# Only `dialect='generic'` gets the exemption. The SQL Server preset never does: SQL Server has no
# native function of either name, and an ODBC scalar escape (`{fn TRUNCATE(x, 2)}`), which its
# driver does translate, is refused with the rest, failing closed. The generic dialect can still
# reach SQL Server (its default `odbc_driver` is the SQL Server driver), so the exemption there must
# not admit a T-SQL write. A T-SQL statement CAN put a `(` straight after `INSERT`: the column list of
# `MERGE ... WHEN NOT MATCHED THEN INSERT(cols) VALUES (...)`, read from the documented T-SQL grammar
# and not run against a server. The exemption is still safe there because `MERGE` is itself in
# `_SQL_WRITE_KEYWORDS` and gets no exemption, so the statement is refused at its `MERGE` whatever
# its `INSERT(` reads as. A standalone T-SQL `INSERT` takes `TOP (n)`, `INTO` or a target name first,
# and `TRUNCATE` takes `TABLE`. "Immediately" is the raw text, not the next surviving token: a quoted identifier or a comment
# between the keyword and the `(` is dropped by the scan, and `INSERT [patients](mrn) VALUES (1)`
# must not read as a call.
# `EXEC`/`EXECUTE` are deliberately NOT here — T-SQL `EXEC('...')` is dynamic SQL, the exact shape
# this gate exists to refuse.
_SQL_FUNCTION_FORM_KEYWORDS = frozenset({"INSERT", "TRUNCATE"})

# A numeric literal as SQL Server lexes one: a binary constant (`0x`, then hex digits, `0x` alone
# being the empty binary constant), or digits with an optional fraction and exponent. The lexer ends
# it at the first character that cannot continue it and needs no space before the next token, so
# `SELECT 1e1INTO copy` is `1e1` then `INTO`. :func:`_scan_sql_tokens` refuses any literal glued to a
# word character, wherever this pattern's boundary falls, so the gate does not rest on matching a
# lexer it cannot run. "A word character" there is any Unicode letter or digit or one of `_$#@`, a
# superset of what `_SQL_WORD_RE` continues a word with.
_SQL_NUMBER_RE = re.compile(r"0[xX][0-9A-Fa-f]*|[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?")


class _SqlToken(NamedTuple):
    """One token of :func:`_scan_sql_tokens`: ``kind`` is ``"word"`` (text upper-cased), ``"number"``
    or ``"other"`` (one character, ``;`` included); ``end`` indexes the raw statement just past it."""

    kind: str
    text: str
    end: int


def _read_only_message(subject: str) -> str:
    """The refusal :func:`_require_read_only` raises, naming whose statement it refused."""
    return (
        f"{subject} must be a read-only SELECT/WITH query "
        "(no writes, no EXEC, no multiple statements)"
    )


def _scan_sql_tokens(
    statement: str, *, subject: str = "db_lookup statement", mysql_comments: bool = False
) -> list[_SqlToken]:
    """Tokenize ``statement`` into :class:`_SqlToken` values, dropping comments and the contents of string
    literals and quoted identifiers.

    Single-quoted strings and double-quoted / ``[...]``-bracketed / backtick-quoted identifiers are
    consumed whole, doubled-delimiter escapes included, so a keyword *inside* one is data and never a
    token.

    ``mysql_comments`` picks the comment model (BACKLOG #5259). Off, it is the T-SQL one, which
    PostgreSQL shares: ``--`` always starts a comment, block comments nest, so the scan tracks depth,
    and ``#`` is a sigil. On, it is MySQL's: ``--`` starts a comment only when an ASCII space or
    control character, DEL included, follows it (``5 --1`` is ``5 - -1``), and a non-ASCII character
    after it is refused, since the connection's character set decides what that is; ``#`` starts a
    comment and never opens a name; block comments do not nest; and a ``/*!`` or MariaDB ``/*M!``
    comment is refused, since a server may run its body or read it as a plain comment.
    :func:`_require_read_only` says which caller gets which. Quoting is the same in both.

    An unterminated literal or comment raises :class:`DbLookupError`: the rest of such a statement
    cannot be read, and guessing at it is how a shape-based gate gets bypassed. So does a line comment
    holding a line break other than LF, or a NUL, before the LF that ends it
    (:data:`_SQL_OTHER_LINE_BREAKS` says why), and a ``--(*`` ODBC vendor escape on either model. So
    does a numeric literal with a word character glued to its end
    (:data:`_SQL_NUMBER_RE`): SQL Server reads ``0xUPDATE`` as ``0x`` then ``UPDATE`` and
    ``1e1INTO`` as ``1e1`` then ``INTO``. Those refusals, and the split of a word at an internal
    sigil (:data:`_SQL_WORD_RE`), also catch valid reads, at least an Oracle ``1.5f``, a MySQL name
    that starts with a digit (``2024_orders``), a MySQL ``0b101``, a T-SQL ``#1tmp``, ``@1x`` or
    ``t#1x``, a ``:1st`` placeholder, a line comment in a statement with CR-only line endings, and a
    name such as ``update#n`` whose part before an internal ``#`` or ``@`` is a write keyword. The
    MySQL model adds at least a ``--`` comment with no space after the dashes or with a non-ASCII
    character right after them, any ``/*!`` or ``/*M!`` comment (``/*!40001 SQL_NO_CACHE */``
    included), a nested block comment's tail holding a write keyword or a lone quote, and a T-SQL
    ``#temp`` name whose line ends inside a multi-line quoted literal. It fails closed on purpose.
    ``subject`` names whose statement it is in that refusal."""
    refusal = _read_only_message(subject)
    tokens: list[_SqlToken] = []
    i, n = 0, len(statement)
    while i < n:
        ch = statement[i]
        if ch.isspace():
            i += 1
            continue
        # MySQL makes `--` a comment only when a space or control character follows it, ASCII DEL
        # included; `--x` is two minus signs, so the rest of its line is code and falls through to the
        # one-character token below. Whether a non-ASCII character there is a space or a control
        # depends on the connection's character set, which the gate cannot see, so that is refused.
        after = statement[i + 2 : i + 3] if mysql_comments and statement.startswith("--", i) else ""
        if after > "\x7f":
            raise DbLookupError(f"{refusal}; a '--' is followed by a non-ASCII character")
        if (statement.startswith("--", i) and not " " < after < "\x7f") or (
            mysql_comments and ch == "#"
        ):
            if statement.startswith("--(*", i):
                # The ODBC long-form escape, `--(*vendor(Microsoft),product(ODBC) call p *)--`, which
                # the ODBC spec has a driver translate: a comment to the T-SQL scan, a call to a driver.
                raise DbLookupError(f"{refusal}; found an ODBC vendor escape")
            nl = statement.find("\n", i)
            end = n if nl == -1 else nl
            if not _SQL_OTHER_LINE_BREAKS.isdisjoint(statement[i:end].rstrip("\r")):
                raise DbLookupError(
                    f"{refusal}; a line comment holds a line break other than LF, or a NUL"
                )
            i = end + 1
            continue
        if mysql_comments and statement.startswith(("/*!", "/*M!"), i):
            # MySQL runs an executable comment's body, but reads it as a plain comment when its version
            # prefix is above the server's, and MySQL itself reads `/*M!` that way. Two readings the
            # gate cannot choose between, so it refuses.
            raise DbLookupError(f"{refusal}; found a MySQL executable comment")
        if statement.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if statement.startswith("/*", i) and not mysql_comments:
                    depth, i = depth + 1, i + 2
                elif statement.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth:
                raise DbLookupError(f"{refusal}; unterminated block comment")
            continue
        if ch in "'\"[`":
            closer = "]" if ch == "[" else ch
            i += 1
            while True:
                if i >= n:
                    raise DbLookupError(f"{refusal}; unterminated quoted text")
                if statement[i] == closer:
                    if i + 1 < n and statement[i + 1] == closer:  # doubled = an escaped delimiter
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # `[0-9]+` always matches at a digit, so a digit never reaches the word scan below.
        if "0" <= ch <= "9" and (num := _SQL_NUMBER_RE.match(statement, i)):
            end = num.end()
            if end < n and (statement[end].isalnum() or statement[end] in "_$#@"):
                raise DbLookupError(f"{refusal}; a number runs into a word")
            tokens.append(_SqlToken("number", num.group(0), end))
            i = end
            continue
        m = (_SQL_WORD_RE_MYSQL if mysql_comments else _SQL_WORD_RE).match(statement, i)
        if m:
            tokens.append(_SqlToken("word", m.group(0).upper(), m.end()))
            i = m.end()
            continue
        tokens.append(_SqlToken("other", ch, i + 1))
        i += 1
    return tokens


def _require_read_only(
    statement: str, *, subject: str = "db_lookup statement", dialect: str = "sqlserver"
) -> None:
    """Test a db_lookup statement's shape for the ADR 0010 read-only carve-out. Defence in depth only,
    like ``ApplicationIntent=ReadOnly``. A read-only login is the control (``docs/CONNECTIONS.md``).

    A ``DatabaseRef`` statement goes through the same test (BACKLOG #2617), with ``subject`` naming it
    in the refusal. So a stored-procedure ``DatabaseRef`` is refused, as a stored-procedure lookup is.

    The statement is tokenized (:func:`_scan_sql_tokens`), so comments, string literals and quoted
    identifiers are skipped, and then three rules apply:

    1. it must *begin* (after comments and whitespace) with the word ``SELECT`` or ``WITH``;
    2. no keyword :data:`_SQL_WRITE_KEYWORDS` lists (at least ``INSERT``/``UPDATE``/``DELETE``/
       ``MERGE``/``INTO``/``EXEC``, DDL and the ``BEGIN`` of ``BEGIN TRAN``) may appear outside a
       literal or a comment; a write or transaction-control verb it does not list passes;
    3. nothing may follow a ``;`` (no chained second statement); a trailing one is fine.

    Rule 2 also refuses a ``CALL`` word inside an open ODBC ``{`` escape (``{call p}``,
    ``{?= call p(?)}``, ``{:r = call p}``), anywhere in the statement, on every dialect. Rule 1 alone refused only a
    leading one (BACKLOG #5259). On every dialect but ``sqlserver`` it refuses a bare ``CALL`` too,
    since MySQL and PostgreSQL run one; SQL Server has no ``CALL`` statement, so there a ``call``
    name is still admitted. Rule 1 also refuses a leading ``SELECT`` or ``WITH`` glued to a ``#``
    or ``@``, which was one name before :data:`_SQL_WORD_RE` split words at a sigil.

    One exception to rule 2: on ``dialect="generic"`` only, ``INSERT`` or ``TRUNCATE`` with a ``(``
    as the very next character is MySQL's scalar function, not a statement
    (:data:`_SQL_FUNCTION_FORM_KEYWORDS`). Every other dialect value gets no exception.
    ``db_lookup`` and ``DatabaseRef`` are SQL Server only and pass none, so they get the
    ``sqlserver`` default. ``DatabasePoll`` passes its own dialect, and while that dialect is an
    ``env()`` value it tests the poll as ``generic`` when declared and again with the resolved
    dialect when the source is built; ``DatabaseSource`` passes the dialect it was built with.

    Every dialect but ``sqlserver`` is tokenized twice, once with each comment model of
    :func:`_scan_sql_tokens`, and the three rules apply to each token list: the generic path can
    reach at least SQL Server, PostgreSQL and MySQL, which disagree about comments. The aim is that a
    statement one of them reads as a write is refused whichever one is behind the connection; it is
    an aim, not a proof, and at least a write hidden in a MySQL backslash escape, a PostgreSQL
    ``E'...'`` escape or dollar quote, or behind a comment a lexer ends at a character
    :data:`_SQL_OTHER_LINE_BREAKS` lacks still passes. The generic test refuses everything the
    ``sqlserver`` test does, less the function-form exception, and can refuse reads the
    ``sqlserver`` test admits.

    Rule 2 is what makes this a read-only test rather than a leading-token test. Opening with ``SELECT``
    or ``WITH`` never implied the rest was a read: ``SELECT * INTO copy FROM patients`` writes a table,
    ``WITH c AS (...) DELETE FROM patients`` writes through a CTE, and T-SQL needs no ``;`` between
    statements, so ``SELECT 1 UPDATE patients SET mrn='X'`` is two statements that rule 3 cannot see.
    All three passed the former leading-token gate (BACKLOG #1574, #1658).

    This is still a lightweight gate and not a SQL parser, and a statement test is not read-only
    *authority*: it refuses ``OPENQUERY``, ``OPENROWSET`` and ``OPENDATASOURCE`` outright, since it
    cannot read their pass-through literal, but a keyword scan cannot follow a write executed on a
    linked server another way, so the account itself should be read-only (``docs/CONNECTIONS.md``). Raises
    :class:`DbLookupError` on violation. The message stays PHI-free — it never echoes statement text,
    and any keyword it names comes from the fixed vocabulary above, never from operator data."""
    refusal = _read_only_message(subject)
    preset = dialect == "sqlserver"
    # The T-SQL model runs first on every dialect, so a refusal it raises reads as it always did.
    for mysql_comments in (False,) if preset else (False, True):
        tokens = _scan_sql_tokens(statement, subject=subject, mysql_comments=mysql_comments)
        _check_read_only_tokens(statement, tokens, refusal, dialect=dialect)
    return None


def _check_read_only_tokens(
    statement: str, tokens: list[_SqlToken], refusal: str, *, dialect: str
) -> None:
    """Apply :func:`_require_read_only`'s three rules to one scan's ``tokens``, raising on a miss."""
    preset = dialect == "sqlserver"
    function_forms = dialect == "generic"
    if (
        not tokens
        or tokens[0].kind != "word"
        or tokens[0].text not in ("SELECT", "WITH")
        or statement.startswith(("#", "@"), tokens[0].end)
    ):
        raise DbLookupError(refusal)
    last = len(tokens) - 1
    for index, (kind, text, end) in enumerate(tokens):
        if kind != "word":
            # A ';' is tolerated only as the final token (a statement terminator); anything after one
            # is a second statement, whatever that statement starts with.
            if text == ";" and index != last:
                raise DbLookupError(refusal)
            continue
        if text == "CALL" and (not preset or _inside_odbc_escape(tokens, index)):
            raise DbLookupError(f"{refusal}; found a 'CALL' keyword")
        if text not in _SQL_WRITE_KEYWORDS:
            continue
        if (
            function_forms
            and text in _SQL_FUNCTION_FORM_KEYWORDS
            and statement.startswith("(", end)
        ):
            continue  # a scalar function call that shares the keyword's name, not a statement
        raise DbLookupError(f"{refusal}; found a '{text}' keyword")


def _inside_odbc_escape(tokens: list[_SqlToken], index: int) -> bool:
    """Whether ``tokens[index]`` sits inside an open ODBC ``{`` escape, at any nesting depth.

    Not only a ``{`` with ``?=`` between: ``db_lookup`` tests the statement before
    :func:`_parse_named_params` turns a ``:name`` into ``?``, so ``{:r = call p}`` reaches the driver
    as ``{? = call p}``, and a ``CALL`` after a nested ``{fn ...}`` closes is still inside the outer
    ``{``. Any ``CALL`` inside an open ``{`` is refused, a false refusal of at least a ``call`` name
    inside a ``{fn ...}`` escape included."""
    depth = 0
    for kind, text, _ in reversed(tokens[:index]):
        if kind == "other" and text == "}":
            depth += 1
        elif kind == "other" and text == "{":
            if not depth:
                return True
            depth -= 1
    return False


def _parse_named_params(statement: str) -> tuple[str, list[str]]:
    """Translate ``:name`` placeholders to positional ``?`` and return ``(sql, ordered_names)``."""
    names: list[str] = []

    def repl(m: re.Match[str]) -> str:
        names.append(m.group(1))
        return "?"

    return _PARAM_RE.sub(repl, statement), names


def _bind_params(payload: str, names: list[str]) -> tuple[Any, ...]:
    """Bind a JSON-object payload to the statement's ``names`` (positional order).

    A payload that isn't a JSON object, or that's missing a parameter, is a **permanent** data error
    (a retry can't fix it) → :class:`NegativeAckError`."""
    # No chain: the decode error holds the whole payload (BACKLOG #2085). json's own text is a fixed
    # reason and a position, so the stored detail keeps it. json's RecursionError is a permanent
    # payload refusal here too, not an escape.
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        refused: str | None = str(exc)
    except RecursionError:
        refused = "nested too deeply to parse"
    else:
        refused = None
    if refused is not None:
        raise NegativeAckError(
            f"DATABASE payload is not valid JSON: {refused}", code="payload", permanent=True
        )
    if not isinstance(data, dict):
        raise NegativeAckError(
            "DATABASE payload must be a JSON object mapping parameter names to values",
            code="payload",
            permanent=True,
        )
    try:
        return tuple(data[n] for n in names)
    except KeyError as exc:
        raise NegativeAckError(
            f"DATABASE payload is missing parameter {exc}", code="payload", permanent=True
        ) from exc


def _is_transient(sqlstate: str) -> bool:
    return sqlstate[:2] in _TRANSIENT_PREFIXES or sqlstate in _TRANSIENT_STATES


# The native error code an ODBC driver appends to its own message text, ANCHORED on the trailing
# ``(SQLFunctionName)`` the driver always writes after it — ``... (2627) (SQLExecDirectW)``. Both the
# SQL Server driver and psqlODBC use this shape, which is why :func:`_driver_code` can share one
# pattern with :func:`messagefoundry.store.sqlserver._is_lock_timeout`'s substring convention.
#
# THE ANCHOR AND THE DIGIT BOUND ARE THE WHOLE POINT, not tidiness (BACKLOG #1661). A bare
# ``\((\d+)\)`` lifts ``(900123456)`` straight out of ``The duplicate key value is (900123456).`` —
# it would re-introduce, through the extractor, exactly the leak this function stopped interpolating.
# So: at most six digits, an ODBC function name required immediately after, and the LAST match wins
# (the driver's suffix is always last, so a crafted value earlier in the text cannot outrank it).
# *Residual:* a partner-supplied value ending in a literal ``) (SQLx`` could still present 1-6 of its
# own digits here. It is self-chosen, bounded to six characters, and no real driver text ends that
# way; the alternative — dropping the code — costs the operator the only field that separates a PK
# violation (2627) from a unique-index violation (2601) under one generic SQLSTATE.
_DRIVER_CODE_RE = re.compile(r"\((\d{1,6})\)\s*\(SQL[A-Za-z]+\)")


def _driver_code(message: str) -> str | None:
    """The driver's native error number from ``message``, or ``None`` when it carries none."""
    found = _DRIVER_CODE_RE.findall(message)
    return str(found[-1]) if found else None


def _send_refusal(sqlstate: str | None, exc: BaseException) -> DeliveryError:
    """A destination send's error for ``exc``: :func:`_classify_db_error` for a SQLSTATE, and for
    a ``UnicodeEncodeError`` with none a permanent rejection naming its type alone. A parameter
    the driver's codec cannot encode fails on this message's data, not on the code, so it is
    dead-lettered rather than raised as an internal error, as it was on main for a codec whose name
    read as a SQLSTATE (vault BACKLOG #1661, added item 2). A ``UnicodeDecodeError``, text the
    driver returned, is not this message's, and the caller raises it as an internal error."""
    if sqlstate is not None:
        return _classify_db_error(sqlstate, str(exc), shown=_shown_state(sqlstate, exc))
    return NegativeAckError(
        f"database driver could not encode the message's text ({type(exc).__name__})",
        code="db",
        permanent=True,
    )


def _classify_db_error(
    sqlstate: str, message: str, *, shown: str | None, connecting: bool = False
) -> DeliveryError:
    """Map a DB error's SQLSTATE to a transient :class:`DeliveryError` (retry) or a permanent
    :class:`NegativeAckError` (dead-letter), with **PHI-free** text.

    ``connecting`` says the error came from opening the connection, or from allocating the
    statement's cursor on it, before the statement ran, so no message can be at fault (BACKLOG
    #5713, #5749). There a refused login (class ``28``) is a
    ``credential_fault`` and a missing driver or DSN (class ``IM``, or unixODBC's ``01000``) a
    ``config_fault``, so the delivery worker stops the lane and keeps the queue (ADR 0095) rather
    than dead-letter every queued row on the same refusal. Any other permanent state there is
    retried, never a per-message reject: a server in recovery or failing over may refuse a login
    under ``42000`` or ``HY000``, and stopping the lane on that would need an operator to resume it.

    ``message`` is read for its SQLSTATE and native error number and is **never interpolated**
    (BACKLOG #1661). Driver text embeds the offending value on exactly the failures this connector
    meets most — SQL Server 2627/2601 (``The duplicate key value is (...)``) and PostgreSQL 23505
    (``Key (mrn)=(...) already exists``) — and the returned error is persisted to ``queue.last_error``
    and ``message_events.detail`` and rendered into the ``connection_error`` alert, so interpolating
    it would carry a partner's identifier into all three on a first deployment. The same rule the
    ``db_lookup`` arm already follows: name the SQLSTATE, never the statement, params or rows.

    ``shown`` is what the text and ``code`` name, :func:`_shown_state`'s answer for the error,
    which says when a state may be named; ``sqlstate`` classifies the error and is not printed
    (vault BACKLOG #1661, engine PR 3163). ``None`` or empty, at least for an error that is no
    driver's or whose state was read from asyncpg's message, still classifies the error, but the
    text and ``code`` name neither a state nor a native number read from ``message``."""
    code = _driver_code(message) if shown else None
    detail = (f"[{shown}]" if shown else "[SQLSTATE withheld]") + (
        f" driver error {code}" if code else ""
    )
    sqlstate_code = shown or "db"
    if _is_transient(sqlstate):
        return DeliveryError(f"database transient error {detail}")
    if connecting:
        if sqlstate[:2] in _CREDENTIAL_PREFIXES:
            return NegativeAckError(
                f"database refused the login {detail}",
                code=sqlstate_code,
                permanent=True,
                credential_fault=True,
            )
        if sqlstate[:2] in _CONFIG_PREFIXES or sqlstate in _CONFIG_STATES:
            return NegativeAckError(
                f"database connection refused by its configuration {detail}",
                code=sqlstate_code,
                permanent=True,
                config_fault=True,
            )
        return DeliveryError(f"database connect failed {detail}")
    return NegativeAckError(
        f"database rejected the statement {detail}",
        code=sqlstate_code,
        permanent=True,
    )


def _sqlstate(exc: BaseException) -> str | None:
    """The 5-character SQLSTATE ``exc`` carries in ``args[0]``, the shape pyodbc/aioodbc's error
    has, or ``None`` if ``exc`` isn't shaped like a DB error, letting a genuine bug propagate as an
    internal error rather than being misread as a transport failure. It CLASSIFIES the failure, by
    shape: a non-driver error shaped like one, such as ``KeyError('MRN42')``, is classified the same
    way, but its state may be a value, so only a driver's own error names it in text
    (:func:`_shown_state`; vault BACKLOG #1661, engine PR 3150 finding 1). Never for a
    ``UnicodeError``, whose first argument is the codec name, nor for a SQLite error, whose
    ``args[0]`` is its message. An asyncpg error is classified by the same shape, though its
    ``args[0]`` is its message; for one, :func:`_shown_state` names a state only from the error's
    own ``sqlstate`` attribute, and only when that equals the state read. What this returns is an
    exact ``str`` copy (:func:`~messagefoundry.redaction.sqlstate_text`). It reads no attribute but
    ``args``, with ``getattr`` and a default, and reads the class with ``type()``, since
    ``isinstance`` falls back to ``exc.__class__``, which a class can define to raise (engine PR
    3163). That is a bound, not a guarantee that it never raises: an ``args`` that raises other
    than ``AttributeError`` when read, or a tuple subclass whose item read raises, propagates, and
    a caller that runs it before its cleanup skips that cleanup."""
    if issubclass(type(exc), UnicodeError) or is_a_sqlite_error(exc):
        return None
    return _shaped_state(getattr(exc, "args", ()))


def _log_sqlstate(exc: BaseException) -> str | None:
    """:func:`_sqlstate`, read first from asyncpg's ``sqlstate`` attribute when that is a SQLSTATE,
    for the arms that classify an error a PostgreSQL store's driver may raise. Past an attribute
    that is absent, None or no SQLSTATE it reads ``args[0]`` by shape, as :func:`_sqlstate` does,
    an asyncpg error's included, whose ``args[0]`` is its message; for one, :func:`_shown_state`
    names a state only from the error's own ``sqlstate`` attribute, and only when that equals the
    state read. What this returns is an exact ``str`` copy
    (:func:`~messagefoundry.redaction.sqlstate_text`), the attribute's or ``args[0]``'s. Never
    for a ``UnicodeError`` or an exception that holds one, whose text a codec name can make read
    like a SQLSTATE. Like :func:`_sqlstate`, it classifies, and reads the class with ``type()``;
    :func:`_shown_state` says what text names."""
    if issubclass(type(exc), UnicodeError) or is_a_sqlite_error(exc) or prints_a_codec_error(exc):
        return None
    state = sqlstate_text(getattr(exc, "sqlstate", None))
    return state if state is not None else _shaped_state(getattr(exc, "args", ()))


def _shaped_state(args: object) -> str | None:
    """``args[0]`` as :func:`~messagefoundry.redaction.sqlstate_text` returns it, when ``args`` is
    a tuple whose first item reads like a SQLSTATE."""
    return sqlstate_text(args[0] if isinstance(args, tuple) and args else None)


def _shown_state(state: str | None, exc: BaseException) -> str | None:
    """``state`` as text may name it: a driver's own error's SQLSTATE, and ``None`` for any other
    error's, whose first argument may be a value such as ``KeyError('MRN42')``'s (engine PR 3150,
    finding 1). The failure is still classified by ``state``; only its text is withheld. A class
    whose driver test raises names nothing (:func:`~messagefoundry.redaction.known_driver_error`).
    Nor does an asyncpg error whose ``state`` is not its ``sqlstate`` attribute: that state was
    read from ``args[0]``, which is asyncpg's message, such as ``MRN42``
    (:func:`~messagefoundry.redaction.args_hold_a_message`). An attribute that raises when read or
    compared names nothing.

    What it returns is an exact ``str`` copy of a SQLSTATE's data
    (:func:`~messagefoundry.redaction.sqlstate_text`), never a ``str`` subclass, whose
    ``__str__`` could print a value however its data reads (engine PR 3163): for an asyncpg
    error, a copy of the ``sqlstate`` attribute it vetted, and for any other driver's, a copy of
    ``state``."""
    if state is None or not known_driver_error(exc):
        return None
    if not args_hold_a_message(exc):
        return sqlstate_text(state)
    try:
        attribute = sqlstate_text(getattr(exc, "sqlstate", None))
        # Compared by str's own method on the exact copy: ``==`` would run a str subclass's
        # reflected __eq__ in ``state`` first, and that could say yes to anything.
        if attribute is not None and str.__eq__(attribute, state) is True:
            return attribute
    except Exception:  # noqa: BLE001 - an unreadable attribute names nothing, as the docstring says
        return None
    return None


def _connection_lost(exc: BaseException | None) -> bool:
    """Whether ``exc``, or an exception in the chain a traceback would print under it, is a driver
    error of SQLSTATE class 08, a connection exception (BACKLOG #5748).

    Such a connection's handle is usually dead: a dropped link, a failover, a server that ended
    the session. Returned to its pool, it would be lent again and fail the next poll, mark,
    lookup or send the same way, until a restart. The chain is walked as ``traceback`` walks it,
    ``__cause__`` first, then ``__context__`` unless suppressed, because every borrow site in this
    module raises its own error ``from`` the driver's. A spurious match discards a live connection,
    which costs one reconnect."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        state = _log_sqlstate(exc)
        if state is not None and state[:2] in _CONNECTION_LOST_PREFIXES:
            return True
        exc = (
            exc.__cause__
            if exc.__cause__ is not None
            else (None if exc.__suppress_context__ else exc.__context__)
        )
    return False


#: :func:`~messagefoundry.redaction.raised_by_a_driver`, the one test of a driver's error that
#: this module and the log chain's traceback both read (vault BACKLOG #1661, added item 3). A
#: builtin exception a driver raises does not count, though its cause chain is withheld under a
#: driver error that holds it (:func:`_redacted_copy`).
_raised_by_a_driver = raised_by_a_driver


def _withheld(exc: BaseException) -> str:
    """``<type> [driver message withheld]``, for a driver error with no SQLSTATE, with SQLite's
    result-code name inside the brackets when it has one, since SQLite has no SQLSTATE and that
    name is its only PHI-free diagnostic."""
    name = sqlite_errorname_of(exc)
    code = f" {name}" if name is not None else ""
    return f"{type(exc).__name__} [driver message withheld{code}]"


def _safe_db_error(
    exc: BaseException, *, withhold: bool = False, driver: bool | None = None
) -> str:
    """A PHI-free rendering of a failure for a LOG line, the log-side twin of
    :func:`_classify_db_error` (BACKLOG #1661).

    A driver error renders as its type, SQLSTATE and native error number — the message is read, never
    quoted. ``safe_exc``'s patterns alone were NOT enough, and the difference was measured: fed the
    SQL Server 2627 text, they kept ``Cannot insert duplicate key ... The duplicate key value is
    (4242`` because ``redact`` sees no HL7 delimiters and no name run, and the 200-character bound
    cuts the identifier in the middle rather than removing it. ``safe_exc`` now withholds a driver
    error's message too (vault BACKLOG #8153, item 23), but names no native error number. asyncpg's
    errors, from a PostgreSQL store, count too: their ``str()`` appends a ``DETAIL`` that quotes
    the key. A driver error with no
    SQLSTATE (:func:`_raised_by_a_driver`), such as asyncpg's client-side ``DataError``, which quotes
    the argument it could not encode, renders as ``<type> [driver message withheld]``, with SQLite's
    result-code name inside the brackets when it has one (:func:`_withheld`; engine PR 2658, finding
    4). Under ``withhold``, which says ``exc`` is held by a driver error as a link of its chain
    (:func:`_redacted_copy`), an error no driver raised renders as ``<type>
    [message withheld under a driver error]`` before any state is read, a label that does not call
    its text a driver's (vault BACKLOG #8153, item 21). ``driver`` is
    :func:`_raised_by_a_driver`'s answer for ``exc`` where the caller already holds it.
    Otherwise, an error whose state :func:`_shown_state`
    does not name renders as ``<type> [message withheld]`` when no driver raised it, at least an
    error that is no known driver's own, and as :func:`_withheld` renders it when a driver did, at
    least a class whose driver test raises and an error whose state was read from its message, so
    a withheld message never says whether it had a SQLSTATE's shape (vault BACKLOG #1661); and
    anything else with no SQLSTATE keeps the ``safe_exc``
    rendering, which is the more useful text for a bug or an unreachable host. That is a bound,
    not a guarantee:
    an error a driver raises as a builtin type with any other arguments, or wraps in another
    library's, is printed as ``safe_exc`` prints it.

    Only a driver's own error names a SQLSTATE (:func:`_shown_state`), since ``args[0]`` of five
    letters or digits on any other error may be a value.

    A Unicode error, or a non-driver exception holding one, takes ``safe_exc`` or, under
    ``withhold``, the withheld label, so this never prints a codec error's text;
    ``tests/test_unicode_error_log_paths.py`` counts it among the safe renderers for that reason.

    It never raises. Its callers are error arms and helpers documented never to raise, and an
    exception whose ``__str__`` raises renders as its type and a fixed note instead."""
    try:
        if driver is None:
            driver = _raised_by_a_driver(exc)
        if withhold and not driver:
            return f"{type(exc).__name__} {UNDER_A_DRIVER_ERROR}"
        state = _log_sqlstate(exc)
        if state is None:
            return _withheld(exc) if driver else safe_exc(exc)
        shown = _shown_state(state, exc)
        if shown is None:  # its arguments may carry a value: name no state
            # A driver's error reads as it reads with no SQLSTATE at all, so the line does not say
            # that the message it withholds had a SQLSTATE's shape (vault BACKLOG #1661).
            return _withheld(exc) if driver else f"{type(exc).__name__} [message withheld]"
        code = _driver_code(str(exc))
    except Exception as failure:  # noqa: BLE001 - see docstring
        return (
            f"{type(exc).__name__} [message withheld: {type(failure).__name__} while rendering it]"
        )
    return f"{type(exc).__name__} [{shown}]" + (f" driver error {code}" if code else "")


class RedactedDbError(Exception):
    """Stands in for one exception of a logged chain: the original's frames, and
    :func:`_poll_log_line`'s line as its message (BACKLOG #1661, #5348). Never raised. Unprefixed because
    its name prints on every line it stands in for."""


class RedactedDbErrorGroup(ExceptionGroup[RedactedDbError], RedactedDbError):
    """:class:`RedactedDbError` for an exception group: its members are their own copies, so the
    traceback prints each member's frames and line, as it prints the original's (vault BACKLOG
    #1661, added item 6). Never raised."""


def _safe_db_exc_info(exc: BaseException) -> RedactedDbError:
    """An ``exc_info`` for ``exc`` that keeps every frame and cause but no driver message.

    ``logger.exception`` ends each exception of the chain with its ``str()``, and a driver error's
    ``str()`` is the text that embeds the offending value: a 2627 duplicate key, a 245 conversion.
    So each link is copied as a :class:`RedactedDbError` whose message is :func:`_poll_log_line`'s
    line, with the original's traceback and its cause, context and suppression wired the same way.
    The record then takes the logging chain's own path: ``prepare_log_record`` renders it into
    ``exc_text`` with the stdlib's walker, and the control-character scrub keeps its line breaks.

    An exception group is copied as a :class:`RedactedDbErrorGroup` holding its members' copies.
    What the copy loses: any ``__notes__``, the stdlib's extra hints
    (``Did you mean``, a ``SyntaxError``'s location), each link's module name, and the text of
    every link :func:`_poll_log_line` withholds; ``safe_exc``'s 200-character bound applies to
    every non-driver line it keeps, and :data:`_ENGINE_TEXT_LIMIT` to the engine's fixed text.

    It never raises, because it runs in the poll loop's error arm, which must not kill the poller.
    A copy that fails gives one :class:`RedactedDbError` with no frames, whose message names the
    failure, as ``prepare_log_record`` names its own."""
    try:
        return _redacted_copy(exc, {})
    except Exception as failure:  # noqa: BLE001 - see docstring: the poller outlives a failed render
        return RedactedDbError(
            f"[traceback withheld: {type(failure).__name__} while rendering {type(exc).__name__}]"
        )


def _redacted_copy(
    exc: BaseException, made: dict[tuple[int, bool], RedactedDbError], *, under: bool = False
) -> RedactedDbError:
    """``exc`` and its chain as :class:`RedactedDbError` copies. ``made`` closes a cycle.

    Every link under a driver error (:func:`_raised_by_a_driver`) is withheld as one, since a
    driver raises its own error from the builtin one its codec raised, as asyncpg's client-side
    ``DataError`` does, and that builtin's message can quote the value too. ``under`` carries that
    down the chain, ``__context__`` included, which errs on withholding (vault BACKLOG #8153, item
    21). ``made`` is keyed by the link and ``under`` together, so a link reached both from outside
    a driver error and from under one gets a copy for each, and the one under it is withheld
    (item 8). ``under`` only ever turns on down a chain, so a link is copied at most twice and a
    cycle still closes."""
    key = (id(exc), under)
    found = made.get(key)
    if found is not None:
        return found
    driver = _raised_by_a_driver(exc)
    line = _poll_log_line(exc, under=under, driver=driver)
    below = under or driver
    members = exc.exceptions if isinstance(exc, BaseExceptionGroup) else ()
    if members:
        # A group's members exist before the group does, so a member whose chain leads back to the
        # group meets this stand-in, which closes the cycle with the group's line and frames.
        made[key] = RedactedDbError(line).with_traceback(exc.__traceback__)
        copies = [_redacted_copy(member, made, under=below) for member in members]
        copy: RedactedDbError = RedactedDbErrorGroup(line, copies)
    else:
        copy = RedactedDbError(line)
    copy = copy.with_traceback(exc.__traceback__)
    made[key] = copy
    if exc.__cause__ is not None:
        copy.__cause__ = _redacted_copy(exc.__cause__, made, under=below)
    if exc.__context__ is not None:
        copy.__context__ = _redacted_copy(exc.__context__, made, under=below)
    copy.__suppress_context__ = exc.__suppress_context__  # set last: a cause assignment sets it
    return copy


def _poll_log_line(exc: BaseException, *, under: bool, driver: bool | None = None) -> str:
    """One link's line in the poll-failure traceback: :func:`_safe_db_error`'s, except that a link
    with no SQLSTATE is named by its type alone, unless it is one of :data:`_ENGINE_FIXED_TEXT` (a
    ``NegativeAckError`` included), the missing-extra error, an ``ImportError`` or a
    ``UnicodeError`` (BACKLOG #5348).

    The poll arm meets connect failures, and a connect error can carry DSN attributes, the server
    and the credentials among them, so the rule :func:`_lookup_connect_failure` states applies here
    too: ``safe_exc``'s bounded, redacted text is not credential-free. A ``DeliveryError`` keeps
    its text on :func:`_credential_free_cause`'s premise, which is why :func:`_connect` and
    :func:`_probe_db` no longer quote a no-SQLSTATE error: the pool-acquire timeout and the
    ``statement_timeout`` refusal keep their remedies. The missing-extra error's text is a fixed
    install hint, and an ``ImportError``'s names the module or shared library that failed to load,
    which no DSN reaches; ``safe_exc`` renders a ``UnicodeError`` from its codec, position and
    reason, never its text. What this costs is the text of any other error with no SQLSTATE, a
    bug's message included; the frames still locate it, and their source lines still print. An
    error with no arguments has no text to
    withhold and is named by its type alone. ``driver`` is :func:`_raised_by_a_driver`'s answer
    for ``exc`` where the caller already holds it. It never raises: a link whose classification
    raises is named by its type and a fixed note."""
    try:
        if driver is None:
            driver = _raised_by_a_driver(exc)
        if under or driver:
            return _safe_db_error(exc, withhold=under, driver=driver)
        if isinstance(exc, _ENGINE_FIXED_TEXT):
            return safe_exc(exc, limit=_ENGINE_TEXT_LIMIT)  # the call-gate remedy is its tail
        if isinstance(exc, (_DriverMissingError, ImportError, UnicodeError)):
            return _safe_db_error(exc)
        if not exc.args:
            return type(exc).__name__
    except Exception as failure:  # noqa: BLE001 - see docstring: one link must not cost the chain
        return (
            f"{type(exc).__name__} [message withheld: {type(failure).__name__} while rendering it]"
        )
    return f"{type(exc).__name__} [message withheld]"


class _DriverMissingError(RuntimeError):
    """The ``[sqlserver]`` extra is not installed. A ``RuntimeError`` as before, named so a
    ``db_lookup`` can say so without quoting any error text (BACKLOG #2062)."""


def _import_aioodbc() -> Any:
    """Import the optional ``aioodbc`` driver, raising a clear install hint if the ``[sqlserver]`` extra
    isn't present — so a SQLite-only install never touches it until a DATABASE connector is actually used."""
    try:
        import aioodbc
    except ImportError as exc:
        raise _DriverMissingError(
            "DATABASE connector requires the 'sqlserver' extra: "
            "pip install 'messagefoundry[sqlserver]' (plus the Microsoft ODBC Driver 18)"
        ) from exc
    return aioodbc


def _login_timeout(s: Mapping[str, Any], label: str) -> int:
    """The login timeout, in seconds, for a DATABASE connection's pool: its ``connect_timeout``
    setting, for either dialect (BACKLOG #2089, #2705). Pool sites take it from here.

    **Why it is not in the DSN.** ODBC Driver 18 ignores a login-timeout keyword in the connection
    string; the comment in ``store/sqlserver.py::connection_string`` records the #1626
    measurement. The driver reads pyodbc's ``timeout=`` argument instead, and :func:`_make_pool`
    passes the value there.

    The ``generic`` dialect gets the same value since BACKLOG #2705; the ``connect_timeout`` row in
    docs/CONNECTIONS.md says which drivers were measured to honour it.

    ``connect_timeout`` is checked by :func:`check_db_connect_timeout` whatever the dialect, and
    ``label`` names the declaration in its refusal. The destination, poll source and lookup executor
    call this at construction, so ``serve`` and ``messagefoundry check`` refuse a bad value at start.
    ``DatabaseRef`` checks a literal value when it is declared; an ``env()`` value is checked here,
    at each sync, once resolved."""
    return check_db_connect_timeout(s.get("connect_timeout", DEFAULT_DB_CONNECT_TIMEOUT), label)


#: The largest ``statement_timeout`` pyodbc's ``Connection.timeout`` takes on every platform.
_MAX_STATEMENT_TIMEOUT = 2**31 - 1

#: The generic driver families (:data:`~messagefoundry.transports.db_endpoint.GENERIC_DRIVER_FAMILIES`)
#: an unset ``statement_timeout`` defaults to 30 on, because the driver is known to take pyodbc's
#: ``Connection.timeout`` setter, which writes ``SQL_ATTR_CONNECTION_TIMEOUT`` (BACKLOG #5756).
#:
#: * ``msodbc``, Microsoft's ODBC Driver for SQL Server: the SQL Server store sets
#:   ``[store].command_timeout`` through the same setter on the same driver
#:   (``store/sqlserver.py``, ``SqlServerStore._statement_timeout``). That is a reading of this
#:   repository's code, not a measurement of the driver.
#:
#: Not listed, so they default to ``0``: ``psqlodbc``, whose source is reported to refuse the
#: attribute (``HYC00``), and ``mysql``, for which nothing here shows either way. A family is
#: added only with evidence that its driver takes the setter.
_TIMEOUT_DEFAULT_FAMILIES = frozenset({"msodbc"})


def _statement_timeout(s: Mapping[str, Any], label: str) -> int:
    """A DATABASE connection's ``statement_timeout`` setting, in whole seconds, ``0`` for no limit
    (BACKLOG #5756). Parsed as :func:`check_db_connect_timeout` parses ``connect_timeout``: a bool
    and a fractional number are refused, and the refusal names the setting, never the value.

    :func:`_make_pool` records it on the pool and :func:`_acquire` applies it to every borrow, as
    pyodbc's ``Connection.timeout``, the ODBC ``SQL_ATTR_QUERY_TIMEOUT`` of each cursor made on the
    connection after it. A statement that runs past it fails with ``HYT00``, a transient error, so a
    hung statement no longer holds its connection, its lane, its poll or a stop without bound.

    **Unset, the default depends on the driver.** It is
    :data:`~messagefoundry.config.models.DEFAULT_DB_STATEMENT_TIMEOUT` on the SQL Server preset
    and on a generic connection whose ``odbc_driver`` is in :data:`_TIMEOUT_DEFAULT_FAMILIES`,
    Microsoft's, and ``0``, no limit, on every other generic connection, psqlODBC and MySQL
    among them. A value the operator sets is applied whatever the
    driver, and a driver that refuses it fails the borrow as a ``config_fault``
    (:func:`_apply_statement_timeout`)."""
    value = s.get("statement_timeout")
    if value is None:
        if str(s.get("dialect", "sqlserver")).lower() != "generic":
            return DEFAULT_DB_STATEMENT_TIMEOUT
        family = generic_driver_family(s.get("odbc_driver"))
        return DEFAULT_DB_STATEMENT_TIMEOUT if family in _TIMEOUT_DEFAULT_FAMILIES else 0
    return whole_seconds(
        value,
        f"{label} statement_timeout must be a whole number of seconds, 0 for no limit, at most "
        f"{_MAX_STATEMENT_TIMEOUT} (value withheld)",
        minimum=0,
        maximum=_MAX_STATEMENT_TIMEOUT,
    )


class AutocommitNotConfirmed(RuntimeError):
    """A connection from an autocommit pool could not be put in autocommit mode (BACKLOG #2148).

    The borrow is refused, and the connection goes back to its pool unconfirmed, so no statement runs
    on it until a later borrow has set the mode. A setter that raises a driver error raises that
    error instead, and its connection goes back unconfirmed the same way, unless the error is a
    connection failure (class 08), which discards it (BACKLOG #5748). The text names neither
    the DSN nor the server."""


class CaRefusedAtConnect(Exception):
    """A new pool connection of a generic DATABASE lane was refused before it dialled, because its
    ``odbc_params`` ``sslca`` failed the lane's trust-anchor check at that connect (vault BACKLOG
    #3090, step 7; :class:`_CaGatedExecutor`). Its text is fixed: the refused setting and a
    pointer to the server log, never the path or the refusal's own text, which name the CA's
    folders and its SHA-256 and so go to the server log only, as a build refusal's do.

    ``transient`` marks a read of the found CA file that failed with a fault the next read may not
    repeat (``trust_anchors.AnchorReadFault``, never a denied read): the connect is still
    refused, but :func:`_connect` retries it rather than stop the lane."""

    def __init__(self, text: str, *, transient: bool = False) -> None:
        super().__init__(text)
        self.transient = transient


#: Errors the engine raises with fixed text and no driver message, so a credential-free renderer
#: may print it, remedy included (BACKLOG #5348): every ``DeliveryError`` and ``NegativeAckError``
#: this module builds (:func:`_credential_free_cause` states the bound), the two borrow
#: refusals, whose texts are literals naming neither the DSN nor the server, and the connect-time
#: ``sslca`` refusal, whose text names only the setting.
_ENGINE_FIXED_TEXT: tuple[type[BaseException], ...] = (
    DeliveryError,
    AutocommitNotConfirmed,
    UngatedConnectionError,
    CaRefusedAtConnect,
)

#: The bound on an engine error's text where :func:`_credential_free_cause` and
#: :func:`_poll_log_line` print it. ``safe_exc``'s default of 200 cuts the call-gate refusal,
#: about 235 characters whose remedy is its tail, and about 275 inside a connect failure's prefix
#: and a type name; this keeps that whole with room. It also bounds every other ``DeliveryError``,
#: one another module built included, so it is kept no longer than that needs.
_ENGINE_TEXT_LIMIT = 400


def _thread_settled[T](
    fn: Callable[[], T], *, gate: CallGate | None = None, pool: Any = None
) -> asyncio.Future[T]:
    """Run ``fn`` on a worker thread and return a future that the THREAD resolves, once ``fn`` has
    returned or raised.

    ``asyncio.to_thread`` gives back a coroutine whose cancellation says nothing about the thread:
    cancelled, it ends at once while ``fn`` runs on. This future is not a task, so no task cancel
    reaches it, loop teardown's cancel-every-task included. Its completion is therefore proof that
    ``fn`` is no longer running, which is what decides when a connection ``fn`` uses may go back to
    its pool (PR 2593 review). If the loop is closed before ``fn`` ends, nothing is left to tell.

    **With ``gate``, ``fn`` runs inside that connection's call gate** (BACKLOG #2394), so it never
    runs beside another pyodbc call on the connection. When a call is running there, as after a
    cancelled ``execute``, ``fn`` is handed to that call, which runs it on its own thread as it
    returns. So no second thread waits for a statement that may have no timeout. Otherwise ``fn``
    goes to a worker thread through the gate, as before.

    **With ``pool``, that worker thread is the pool's own executor** (:func:`_make_pool`, BACKLOG
    #5756), so a hung close or set holds a thread of that pool, never one of the event loop's
    default executor. A pool with no tracked executor, and no ``pool``, use the default one. A
    pool's executor is shut down once a close of the pool has ended, and a call submitted after
    that raises ``RuntimeError`` here, as one on a shut-down default executor does."""
    loop = asyncio.get_running_loop()
    executor = None if pool is None else _tracked(_POOL_EXECUTORS, pool)
    settled: asyncio.Future[T] = loop.create_future()

    def _resolve(value: T | None, error: BaseException | None) -> None:
        if settled.done():
            return
        if error is not None:
            settled.set_exception(error)
        else:
            settled.set_result(value)  # type: ignore[arg-type]

    def _work() -> None:
        value: T | None = None
        error: BaseException | None = None
        try:
            value = fn()
        except BaseException as exc:  # noqa: BLE001 - handed to the awaiting side, not swallowed
            error = exc
        try:
            loop.call_soon_threadsafe(_resolve, value, error)
        except RuntimeError:
            # The loop closed before the call ended, so nobody is left to settle its connection.
            # Logged from this thread, without the call's result or error text (CLAUDE.md
            # section 6): the connection is not returned, and that is all an operator needs.
            logger.warning(
                "DATABASE: a worker-thread database call ended after the event loop closed; its "
                "connection was not returned to its pool"
            )

    if gate is None:
        loop.run_in_executor(executor, _work)
    elif not gate.run_after_running_call(_work):
        loop.run_in_executor(executor, partial(gate.run, _work))
    return settled


def _driver_connection(conn: Any) -> Any:
    """``conn``'s pyodbc connection (aioodbc 0.5.0's ``_conn``), or :class:`AutocommitNotConfirmed`
    when it has none, since a connection whose mode cannot be set is refused rather than trusted."""
    raw = getattr(conn, "_conn", None)
    if raw is None:
        raise AutocommitNotConfirmed(
            "DATABASE: a pooled connection exposes no driver connection, so it cannot be put in "
            "autocommit mode; refusing to run a statement on it"
        )
    return raw


def _set_and_read_autocommit(raw: Any) -> bool:
    """Set autocommit on a pyodbc connection, then read it back (BACKLOG #2148). Runs on a worker
    thread, through :func:`_thread_settled`; ``False`` means the set did not take.

    Follows ``store/sqlserver.py``'s ``_assert_autocommit``, and adds the read-back and the refusal.
    ``autocommit=True`` at pool creation is not enough on its own: pyodbc sends
    ``SQL_ATTR_AUTOCOMMIT`` only to turn autocommit OFF, and otherwise trusts the driver's default.
    Setting it here sends it to the driver every time. A driver that rejects the set raises its own
    error from the setter.

    **What the read-back proves is narrow.** It reads pyodbc's own record of the mode, which pyodbc
    writes only after the driver accepted the set. So with pyodbc it cannot come back False; it
    guards the binding (a ``_conn`` that is not pyodbc's, or a later pyodbc that stops recording the
    mode), not the server session. The control is the set itself.

    Setting ``SQL_AUTOCOMMIT_ON`` is valid on every ODBC driver, including one with no transaction
    support, for which ON is the only valid value (the ODBC ``SQLSetConnectAttr`` reference)."""
    raw.autocommit = True
    return bool(raw.autocommit)


def _unwinding_a_cancel() -> bool:
    """Whether the caller is unwinding a cancellation now: the exception in flight through the
    ``finally`` that awaits this is a ``CancelledError``, or another ``BaseException`` that is not
    an ``Exception``. A statement whose await was cancelled may still be running on its worker
    thread, and every caller's ``except Exception`` rollback was skipped.

    **Read from the exception in flight, not from ``Task.cancelling()``** (BACKLOG #5004). That
    count has no baseline here. A task that once absorbed a cancel without ``uncancel()`` keeps it
    above zero, so every later borrow in that task took the cancel path: an extra rollback, a
    detached return and a held-back count. An ``uncancel()`` before the ``finally`` brought it back
    to zero while the cancel still unwound, so the close waited, through ``shield``, on a statement
    with no time limit. The exception in flight is this borrow's own, whatever the count says.

    **What this does not see, at least.** A borrow made inside an ``except CancelledError`` handler
    reads that handler's cancellation as its own. A cancellation a call site turns into an ordinary
    exception before its ``finally``, as ``asyncio.timeout`` does, reads as that exception. The one
    known case in this module or ``pipeline/reference_sync.py`` is an ``Exception`` raised by
    :func:`_cancel_running_statement`, which replaces the cancellation the sync was unwinding."""
    exc = sys.exc_info()[1]
    return exc is not None and not isinstance(exc, Exception)


async def _return_to_pool(pool: Any, conn: Any) -> None:
    """Hand ``conn`` back to ``pool`` where no borrower holds it any more. Call it only once no
    worker thread can still be using ``conn`` (the rule :func:`_return_when_settled` enforces).
    Never raises: the caller, if any, is already raising its own reason.

    A connection whose autocommit was not confirmed is returned, not closed; a caller whose set
    failed with a connection failure calls :func:`_discard_to_pool` instead (BACKLOG #5748), since
    this function never discards. It is not marked
    confirmed, so its next borrow sets autocommit again before any statement runs on it, and refuses
    again if the driver still rejects the set. Closing it would add nothing to that rule, and
    aioodbc's own release of an open connection is what wakes a borrower waiting for a free slot.
    A connection discarded after a failed rollback is returned closed, and :func:`_release` wakes
    the pool for it (BACKLOG #5010)."""
    try:
        await _release(pool, conn)
    except Exception as exc:  # noqa: BLE001 - no borrower is left to tell
        # WARNING, not DEBUG: a failed return leaks a pool slot, and main logged it so (PR 2560).
        logger.warning("DATABASE: returning a pooled connection failed: %s", _safe_db_error(exc))


async def _release(pool: Any, conn: Any) -> None:
    """``pool.release(conn)``, then, for a connection already closed, wake the pool as aioodbc's
    release does for an open one (BACKLOG #5010).

    aioodbc 0.5.0's ``Pool.release`` drops a closed connection from its in-use set and wakes
    nobody, so a borrower waiting for a free slot, or a ``wait_closed``, would sleep on although
    the slot is free. A closed connection reaches here at least when this module discarded it after
    a failed rollback (:func:`_close_and_release`, :func:`_close_after_a_cancel`), and when a borrow
    found it with no driver handle (:func:`_driver_connection`); each frees a slot, so each wakes.
    ``closed`` is read before the release, because aioodbc closes an open connection released into
    a closing pool and wakes the pool itself then. Only a literal ``True`` counts, so a stand-in
    whose ``closed`` is some other object is not read as closed.

    **A wake that fails or is cancelled counts as holding a connection back, for good**, as a pool
    with no ``_wakeup`` does in :func:`_wake`: nothing else will wake a ``wait_closed`` already
    asleep on the freed slot, so the count lets :func:`_close_pool_bounded` stop at its bound. A
    failed wake is logged, not raised, since this runs in callers' ``finally`` blocks and must not
    mask their outcome; a cancellation still propagates."""
    discarded = getattr(conn, "closed", False) is True
    await pool.release(conn)
    if not discarded:
        return
    try:
        await _wake(pool)
    except Exception as exc:  # noqa: BLE001 - the release succeeded; nobody is left to raise to
        _hold_back(pool)
        logger.warning(
            "DATABASE: waking the pool for a closed connection failed; a waiting borrower waits "
            "until its acquire_timeout, and a close of the pool stops at its bound: %s",
            _safe_db_error(exc),
        )
    except BaseException:
        _hold_back(pool)
        raise


async def _wake(pool: Any) -> None:
    """Wake one waiter on ``pool``, as aioodbc 0.5.0's own release does, through its
    ``Pool._wakeup`` (a private name; ``pyproject.toml`` pins aioodbc for it, BACKLOG #5005).

    **A pool with no ``_wakeup`` is counted as holding a connection back, for good.** Nothing then
    wakes a ``wait_closed`` on it, so :func:`_close_pool_bounded` would wait for ever; the count
    makes that close stop at its bound instead. A borrower waiting for a slot still waits until its
    ``acquire_timeout``, then retries, and that retry opens a new connection. Logged at ERROR once
    per process for the aioodbc pool's type, never the :class:`_AutocommitPool` wrapper's
    (:func:`~messagefoundry.odbc_call_gate.report_once`)."""
    wakeup = getattr(pool, "_wakeup", None)
    if callable(wakeup):
        await wakeup()
        return
    _hold_back(pool)
    report_once(
        "_wakeup",
        _pool_key(pool),
        "odbc: the connection pool %s has no _wakeup, so a connection discarded after a failed "
        "rollback wakes no waiter; a close of such a pool stops waiting at its bound, and a "
        "waiting borrower at its acquire_timeout",
    )


#: Connections returned after their borrower stopped waiting. The loop holds a task only weakly
#: (ruff RUF006), so this set keeps each one alive until it ends.
_DETACHED_SETTLES: set[asyncio.Task[None]] = set()


def _detach(coro: Coroutine[Any, Any, None]) -> None:
    """Run ``coro`` with no awaiting caller, kept alive in :data:`_DETACHED_SETTLES` until it ends."""
    task = asyncio.ensure_future(coro)
    _DETACHED_SETTLES.add(task)
    task.add_done_callback(_DETACHED_SETTLES.discard)


#: How many connections each pool counts as held back. At least two kinds count. One is a
#: connection held back behind a cancelled borrow (BACKLOG #2394): one :func:`_return_when_settled`
#: or an abandoned autocommit set keeps out of the pool until a driver call returns, counted until
#: it goes back. The other is a connection discarded after a failed rollback whose wake never came
#: (BACKLOG #5010): a pool with no ``_wakeup``, or a wake that failed or was cancelled
#: (:func:`_release`, :func:`_wake`). Nothing would then wake a ``wait_closed`` for the freed slot,
#: so that count is never taken back. Keyed by the aioodbc pool itself, never the :class:`_AutocommitPool` wrapper, so a
#: borrow and a close of one pool read one count whichever object each holds (:func:`_pool_key`).
#: Weak, so a pool nothing else holds drops out. :func:`_close_pool_bounded` stops waiting at a bound
#: only while this is above zero.
_HELD_BACK: weakref.WeakKeyDictionary[Any, int] = weakref.WeakKeyDictionary()


def _pool_key(pool: Any) -> Any:
    """The aioodbc pool under ``pool``: the object :data:`_HELD_BACK` counts against."""
    return pool._pool if isinstance(pool, _AutocommitPool) else pool


def _adjust_held(pool: Any, delta: int) -> None:
    """Move ``pool``'s held-back count by ``delta``, dropping its entry at zero."""
    key = _pool_key(pool)
    try:
        left = _HELD_BACK.get(key, 0) + delta
        if left > 0:
            _HELD_BACK[key] = left
        else:
            _HELD_BACK.pop(key, None)
    except TypeError:
        # A pool that cannot be weakly keyed is not counted, so its close waits unbounded, as
        # before BACKLOG #2394. Logged once per hold, since that wait can outlast a hung statement.
        if delta > 0:
            logger.warning("DATABASE: a held-back connection could not be counted against its pool")


def _hold_back(pool: Any) -> None:
    """Count one more connection of ``pool`` held back (:data:`_HELD_BACK` says which count)."""
    _adjust_held(pool, 1)


def _settle_held(pool: Any) -> None:
    """Count one connection of ``pool`` no longer held back: it went back, or its return ended."""
    _adjust_held(pool, -1)


def _holds_back(pool: Any) -> int:
    """How many connections of ``pool`` are counted as held back now (:data:`_HELD_BACK`)."""
    try:
        return _HELD_BACK.get(_pool_key(pool), 0)
    except TypeError:
        return 0


async def _return_held(pool: Any, conn: Any) -> None:
    """Return a held-back ``conn`` to ``pool``, then take it off the count, even if the return is
    itself cancelled, so a later close of the pool waits as it would have before the cancel."""
    try:
        await _return_to_pool(pool, conn)
    finally:
        _settle_held(pool)


async def _discard_to_pool(pool: Any, conn: Any) -> None:
    """Close ``conn``, whose handle is presumed dead, and give it back to ``pool`` closed (BACKLOG
    #5748). Call it only once no worker thread can still be using ``conn``. Never raises an
    ``Exception``, as :func:`_return_to_pool` never does: the caller, if any, is already raising
    its own reason, and a failed return is logged as one."""
    try:
        await _close_and_release(pool, conn, None, discard=True)
    except Exception as exc:  # noqa: BLE001 - no borrower is left to tell
        logger.warning("DATABASE: discarding a pooled connection failed: %s", _safe_db_error(exc))


async def _discard_held(pool: Any, conn: Any) -> None:
    """:func:`_discard_to_pool` for a held-back ``conn``, then take it off the count as
    :func:`_return_held` does."""
    try:
        await _discard_to_pool(pool, conn)
    finally:
        _settle_held(pool)


def _return_when_settled(
    pool: Any,
    conn: Any,
    work: asyncio.Future[Any],
    what: str,
    *,
    discard_on: Callable[[BaseException], bool] | None = None,
) -> None:
    """Once ``work`` is done, return ``conn`` to ``pool``, but only if ``work`` ending proves the
    worker thread it waited on has finished with ``conn`` (PR 2593 review).

    Until then ``conn`` counts as held back (:func:`_hold_back`), so a close of ``pool`` stops
    waiting at :data:`_POOL_CLOSE_TIMEOUT_S` instead of waiting as long as the call runs. A
    connection this keeps out for good stays counted, since its pool can then never finish closing.

    **Never return a connection while a worker thread may still be using it.** A thread inside a
    pyodbc call on a connection the pool hands to the next borrower is concurrent use of one ODBC
    handle, the crash shape BACKLOG #2049 recorded. A ``work`` the thread resolved
    (:func:`_thread_settled`) proves it, and is never cancelled, so on that path the connection
    always goes back. Only the fallback for a cursor with no raw pyodbc cursor (a test double, or an
    aioodbc that renamed ``_impl``) passes a task, and a CANCELLED task proves nothing: loop
    teardown cancels every task and leaves the thread running. That connection is kept out of the
    pool, and logged. Not closed either, since that is the same crash. It then holds any
    ``wait_closed`` on its pool, so this fallback is a known cost, logged when it happens.

    **A ``work`` that failed is logged, and one whose failure ``discard_on`` accepts discards the
    connection rather than returning it** (BACKLOG #5748): by default a connection failure, class
    08, whose handle is presumed dead (:func:`_connection_lost`). No borrower is left to raise
    either to."""
    discards = _connection_lost if discard_on is None else discard_on

    def _done(finished: asyncio.Future[Any]) -> None:
        if finished.cancelled():
            logger.warning(
                "DATABASE: %s was cancelled before its worker thread was known to have ended, so the "
                "connection is kept out of the pool rather than handed to another borrower",
                what,
            )
            return
        failure = finished.exception()
        if failure is not None and discards(failure):
            logger.warning(
                "DATABASE: %s failed after its borrower left (%s); the connection is discarded "
                "rather than returned to its pool",
                what,
                _safe_db_error(failure),
            )
            _detach(_discard_held(pool, conn))
            return
        if failure is not None:
            logger.warning(
                "DATABASE: %s failed after its borrower left (%s); the connection goes back",
                what,
                _safe_db_error(failure),
            )
        _detach(_return_held(pool, conn))

    _hold_back(pool)
    work.add_done_callback(_done)


class _ConfirmedAcquire:
    """What :meth:`_AutocommitPool.acquire` returns: awaitable, like aioodbc's own acquire, and an
    async context manager that releases on exit, so ``async with pool.acquire()`` keeps working."""

    __slots__ = ("_conn", "_pool")

    def __init__(self, pool: _AutocommitPool) -> None:
        self._pool = pool
        self._conn: Any = None

    def __await__(self) -> Generator[Any, None, Any]:
        return self._pool._acquire_confirmed().__await__()

    async def __aenter__(self) -> Any:
        self._conn = await self._pool._acquire_confirmed()
        return self._conn

    async def __aexit__(self, *exc_info: object) -> None:
        conn, self._conn = self._conn, None
        await self._pool.release(conn)


class _AutocommitPool:
    """An aioodbc pool whose every borrowed connection has passed :func:`_set_and_read_autocommit`
    (BACKLOG #2148). :func:`_make_pool` returns one for ``autocommit=True``, which covers the poll
    source's mark pool, the ``db_lookup`` pools and the ``DatabaseRef`` sync pool. The check is in the
    borrow, so a call site cannot skip it. Everything else passes through.

    **Once per physical connection, not once per borrow.** A connection that passed is remembered,
    weakly, and later borrows of it skip the driver call. Nothing the engine runs on these pools
    turns autocommit off, so the mode pyodbc set holds while the connection sits in the pool. An
    operator statement that changes the session's own transaction mode is outside this check. A
    connection object that cannot be held weakly is confirmed on every borrow instead.

    **A borrower that stops waiting leaves the connection alone until the driver call returns.** The
    call runs on a worker thread and may still be inside the driver when ``acquire_timeout`` expires
    or the task is cancelled. Releasing or closing the connection then would let another call reach
    it, or free handles the running call is using, the crash shape BACKLOG #2049 recorded. So the call
    runs on :func:`_thread_settled`, whose future only the thread resolves, and is shielded: the
    borrower leaves at once, so ``acquire_timeout`` still bounds the borrow, and the connection goes
    back to the pool only once the call has returned. No task cancel can decide that early, loop
    teardown's included (PR 2593 review). The call also runs through the connection's call gate,
    installed at the borrow (BACKLOG #2394), so no other pyodbc call on that connection, a close
    included, runs beside it.

    **What that does not bound.** Until a hung call returns, its connection is still in use, so a
    close of this pool waits for it. Every close of this pool goes through
    :func:`_close_pool_bounded`, which stops waiting at a bound only while a connection is held back
    behind a cancelled borrow (BACKLOG #2394), and the source's stop after a cancel always does.
    Otherwise the close waits for the call to return: that wait is the price of never freeing a
    connection under a running driver call."""

    def __init__(self, pool: Any) -> None:
        self._pool = pool
        self._confirmed: weakref.WeakSet[Any] = weakref.WeakSet()

    def acquire(self) -> _ConfirmedAcquire:
        return _ConfirmedAcquire(self)

    def _mark_confirmed(self, conn: Any) -> None:
        # Not weakly referenceable: it is confirmed on every borrow instead.
        with contextlib.suppress(TypeError):
            self._confirmed.add(conn)

    async def _acquire_confirmed(self) -> Any:
        conn = await self._pool.acquire()
        # BACKLOG #2394: here, not only in _acquire, because a DatabaseRef sync borrows through
        # acquire_pooled, and because the set below goes through the gate. One the gate cannot
        # wrap is refused before that set, its first call.
        await _require_gate_or_discard(self._pool, conn)
        if conn in self._confirmed:  # False, not an error, for an object with no weak reference
            return conn
        try:
            # No driver call has run on it before this succeeds: _thread_settled raises at once
            # if the pool's executor is already shut down, and neither starts a thread then.
            raw = _driver_connection(conn)
            # Through the gate (BACKLOG #2394): the set uses the raw handle, which aioodbc's gated
            # _execute never sees.
            work = _thread_settled(
                partial(_set_and_read_autocommit, raw), gate=call_gate(conn), pool=self._pool
            )
        except (AutocommitNotConfirmed, RuntimeError):
            await _return_to_pool(self._pool, conn)
            raise
        try:
            kept = await asyncio.shield(work)
        except BaseException as exc:
            if work.done() and isinstance(exc, Exception):
                # The thread resolved ``work`` with a driver error, so no call is running on it.
                # Returned open, not closed: a close here is itself a worker-thread call that a
                # cancellation could abandon, and a driver error on a set does not leave a
                # transaction open the way a failed rollback can (BACKLOG #5010). A connection-class
                # failure (class 08) is the exception: that handle is presumed dead, so it is
                # closed rather than lent again, as every other borrow site does (BACKLOG #5748).
                if _connection_lost(exc):
                    await _discard_to_pool(self._pool, conn)
                else:
                    await _return_to_pool(self._pool, conn)
            else:
                # The borrower left (a cancel, or the coroutine closed) while the thread may still
                # be inside the setter. Settled when the thread resolves ``work``, never sooner,
                # and with no await here, so GeneratorExit is let through too. Counted as held
                # back meanwhile, so a close of this pool does not wait out a hung set.
                _hold_back(self._pool)
                work.add_done_callback(partial(self._settle_detached, conn))
            raise
        if not kept:
            await _return_to_pool(self._pool, conn)
            raise AutocommitNotConfirmed(
                "DATABASE: a pooled connection did not keep autocommit mode after it was set; "
                "refusing to run a statement on it"
            )
        self._mark_confirmed(conn)
        return conn

    def _settle_detached(self, conn: Any, work: asyncio.Future[bool]) -> None:
        """Settle ``conn`` once the thread has resolved a set its borrower abandoned: marked
        confirmed and returned if it passed, otherwise logged (no borrower is left to raise to,
        CLAUDE.md section 6) and returned unconfirmed, so its next borrow sets it again, or
        discarded when the set failed with a connection failure (BACKLOG #5748). A done
        callback, so it never raises. ``work`` is a :func:`_thread_settled` future, which only
        its thread completes, so this runs only once the setter has returned (PR 2593 review)."""
        if work.cancelled():  # nothing cancels a _thread_settled future; refuse to guess if one is
            logger.warning(
                "DATABASE: an abandoned autocommit set was cancelled before its worker thread was "
                "known to have ended, so the connection is kept out of the pool"
            )
            return
        failure = work.exception()
        if failure is None and work.result():
            self._mark_confirmed(conn)
            _detach(_return_held(self._pool, conn))
            return
        if failure is not None and _connection_lost(failure):
            logger.warning(
                "DATABASE: an abandoned borrow's autocommit set failed with a connection failure "
                "(%s); the connection is discarded rather than returned to its pool",
                _safe_db_error(failure),
            )
            _detach(_discard_held(self._pool, conn))  # BACKLOG #5748
            return
        logger.warning(
            "DATABASE: an abandoned borrow's autocommit set did not pass (%s); the connection goes "
            "back unconfirmed and is set again on its next borrow",
            "not kept" if failure is None else _safe_db_error(failure),
        )
        _detach(_return_held(self._pool, conn))

    async def release(self, conn: Any) -> None:
        await self._pool.release(conn)

    def close(self) -> None:
        self._pool.close()

    async def wait_closed(self) -> None:
        await self._pool.wait_closed()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)


async def _make_pool(
    dsn: str,
    pool_max: int,
    *,
    autocommit: bool,
    login_timeout: int,
    connect_check: Callable[[], None] | None = None,
) -> Any:
    """Create an aioodbc connection pool for ``dsn`` (lazy driver import). The destination wraps
    execute+commit itself (``autocommit=False``); the source marks each row in its own auto-committed
    statement (``autocommit=True``).

    ``login_timeout`` is required, and callers take it from :func:`_login_timeout`, so no pool site
    can quietly go without one. aioodbc forwards ``timeout=`` to every ``pyodbc.connect`` the pool
    makes, for the SQL Server preset and the generic dialect alike (BACKLOG #2705).

    **An ``autocommit=True`` pool is wrapped in :class:`_AutocommitPool`** (BACKLOG #2148), so every
    connection it hands out has autocommit set and read back first. The suspected cause is mostly
    closed already, and the set is kept anyway. The suspicion was ODBC driver-manager pooling handing
    back a physical connection a manual-commit pool had left in that mode, which pyodbc would not
    correct. :func:`disable_driver_manager_pooling` (BACKLOG #2049) turns that pooling off, so each
    ``pyodbc.connect`` opens a fresh physical connection, and a fresh ODBC connection starts in
    autocommit. It comes back only where the driver manager pools by its own configuration
    (unixODBC's ``Pooling = Yes`` in ``odbcinst.ini``), which the engine cannot switch off. The
    mechanism was never reproduced, and the set holds whichever way that falls. A manual-commit pool
    is returned unwrapped: pyodbc sets autocommit OFF itself, explicitly.

    **Each pool runs its driver calls on its own executor (BACKLOG #5756),** sized as the SQL
    Server store sizes its own (``store/sqlserver.py::_build_pool_executor`` says why), so a hung
    statement holds a thread of its own pool, never one of the event loop's default executor that
    every other connector, build and ``to_thread`` hop shares. The executor is shut down once a
    close of the pool has ended (:func:`_pool_closing`), or when the pool is collected unclosed.
    A caller with a ``statement_timeout`` records it with :func:`_bound_statements`.

    **With ``connect_check``, every connection the pool opens runs it first** (vault BACKLOG #3090,
    step 7): the executor is then a :class:`_CaGatedExecutor`, which says when the check runs and
    what it refuses. :func:`_sslca_connect_check` builds the check a generic lane that names a
    driver file keyword takes; every other pool passes ``None`` and gets a plain executor."""
    aioodbc = _import_aioodbc()
    disable_driver_manager_pooling()  # BACKLOG #2049; why is in messagefoundry/odbc_env.py
    size = max(1, pool_max)
    workers, prefix = size + 4, "mefor-database"
    executor = (
        ThreadPoolExecutor(max_workers=workers, thread_name_prefix=prefix)
        if connect_check is None
        else _CaGatedExecutor(connect_check, max_workers=workers, thread_name_prefix=prefix)
    )
    try:
        pool = await aioodbc.create_pool(
            dsn=dsn,
            minsize=1,
            maxsize=size,
            autocommit=autocommit,
            timeout=login_timeout,
            executor=executor,
        )
    except BaseException:
        # Nothing holds the executor if the pool never came up (a refused login, a cancel).
        executor.shutdown(wait=False)
        raise
    _register_executor(pool, executor)
    return _AutocommitPool(pool) if autocommit else pool


class _CaGatedExecutor(ThreadPoolExecutor):
    """A generic DATABASE pool's executor, which runs the lane's ``sslca`` check before each
    ``pyodbc.connect`` the pool makes (vault BACKLOG #3090, step 7). The pool opens connections
    itself, at its first fill and as it grows or replaces one, and the driver reads the ``sslca``
    file at each of those connects. aioodbc 0.5.0, pinned exactly, runs each through this executor
    as a ``functools.partial`` of ``pyodbc.connect``, the shape the SQL Server store pin's
    ``_PinGatedExecutor`` keys on (:func:`~messagefoundry.odbc_env.is_odbc_connect`), so this is
    where a pool connect can be checked before it dials. Every other call runs as before.

    **The check runs on the worker thread, right before ``pyodbc.connect``,** not in ``submit``,
    which the event loop calls: it reads the file and, on Windows, runs ``icacls``, so it must not
    block the loop. The store pin's gate refuses in ``submit``, since it reads only a hold kept in
    memory. A check that raises is the connect's failure: the connect never runs.

    **The gate depends on that shape**, as the store pin's does: an aioodbc that stopped handing
    this executor to its connects, dialled off it, or wrapped the connect in another callable
    would dial with no check. ``tests/test_database_sslca_per_connect.py`` drives the installed
    aioodbc's own ``create_pool`` over a stub ``pyodbc.connect`` where the ``sqlserver`` extra is
    installed, and fails if the connect is not checked. No CI leg runs it yet: the one leg with
    that extra runs named files, and adding this one widens that leg's path gate. The store
    pin's canary in that leg pins the same aioodbc shape."""

    def __init__(self, check: Callable[[], None], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._connect_check = check

    def submit[**P, T](self, fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> Future[T]:
        if is_odbc_connect(fn):
            return super().submit(_checked_connect, self._connect_check, fn, *args, **kwargs)
        return super().submit(fn, *args, **kwargs)


def _checked_connect[**P, T](
    check: Callable[[], None], fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    """Run ``check``, then ``fn``, on the pool's worker thread (:class:`_CaGatedExecutor`)."""
    check()
    return fn(*args, **kwargs)


def _built_ca_setting(direction: str, name: str, settings: Mapping[str, Any]) -> str | None:
    """The ``setting`` the lane CA spec names when this build finds an ``sslca`` file
    (``auth.trust_anchors.database_ca_anchor_spec`` picks the same spelling), or ``None`` when it
    finds none, or the driver reads no CA. Only the ``sslca`` value is walked, not the other file
    keywords, so an ``sslcapath`` folder is not listed a second time at build. A value that does
    not judge cleanly gives ``None``: the build refuses it first, and the connect check refuses it
    again on its own."""
    value = generic_odbc_param(settings, "sslca")
    if not _sent_text(value):
        return None
    setting = f"{direction} connection '{name}' odbc_params sslca"
    try:
        if unread_ca_reason(settings) is not None:  # as the spec reads it
            return None
        with judging_file_keyword(setting):
            verdicts = file_keyword_verdicts(value)
        found = any(
            os.path.exists(p) and not os.path.isdir(p)
            for p in driver_file_spellings(value, verdicts)
        )
    except (ValueError, OSError):
        return None
    return setting if found else None


def _sslca_connect_check(
    direction: str, name: str | None, settings: Mapping[str, Any]
) -> Callable[[], None] | None:
    """The check each new pool connection of this DATABASE lane runs before the driver reads its
    ``sslca`` (vault BACKLOG #3090, step 7), or ``None`` for a lane whose lane check reads no
    driver file (:func:`~messagefoundry.auth.trust_anchors.inbound_lane_reads_ca`), the SQL Server
    preset included, and for an unnamed connection, which no lane check names either.

    It is the lane check's own judgement, run with no store
    (:func:`~messagefoundry.auth.trust_anchors.refuse_lane_anchor_at_connect`): the build's
    remote-path rules on every driver file keyword, then the ACL, path and content checks of the
    ``sslca`` spelling the driver is handed. ``direction`` and ``name`` are the lane check's, so a
    refusal names the setting it names. The ``[security].enforcement`` dial is read now, at
    construction, from the posture the runner stamps (``current_hop_posture``); an unstamped build
    counts as enforcing, as an unproven posture never relaxes a hop. A refused file, and one the
    check cannot read, raise :class:`CaRefusedAtConnect`, marked ``transient`` for a read fault
    the next read may not repeat; the refusal's own text goes to the server log at WARNING, once
    for each new refusal and at DEBUG while it repeats.

    The settings are copied at construction, ``odbc_params`` included, so the check judges the
    values the DSN was built from even if the mapping is edited later. Which CA file the build
    found is read then too (:func:`_built_ca_setting`), so a connect that finds it gone refuses.
    That read stats the file, as the build's own ``sslca`` read just did."""
    if name is None or not inbound_lane_reads_ca(ConnectorType.DATABASE, settings):
        return None
    enforcing = (current_hop_posture() or HopPosture.fail_closed(enforcing=None)).enforcing
    # Only the keys the lane check reads, so the closure holds no statement and no top-level
    # credential. odbc_params is copied whole, though, so it can hold sslpassword or another
    # credential keyword the allowlist admits, for as long as the pool's executor lives.
    frozen = {k: settings[k] for k in _CONNECTION_ANCHOR_KEYS if k in settings}
    if isinstance(params := frozen.get("odbc_params"), Mapping):
        frozen["odbc_params"] = dict(params)
    built_with = _built_ca_setting(direction, name, frozen)
    last: str | None = None

    def check() -> None:
        nonlocal last
        refused: CaRefusedAtConnect | None = None
        try:
            refuse_lane_anchor_at_connect(
                direction, name, frozen, enforcing=enforcing, built_with=built_with
            )
        except (TrustAnchorError, AnchorSettingRefused) as exc:
            text = str(exc)
            level = logging.DEBUG if text == last else logging.WARNING
            last = text
            logger.log(level, "DATABASE %s connection %r: %s", direction, name, text)
            # A refused setting names the keyword only in its own text, so it is named broadly.
            setting = (
                getattr(exc, "setting", None) or f"{direction} connection {name!r} odbc_params"
            )
            refused = CaRefusedAtConnect(
                f"{setting}: a new pool connection was refused before it dialled, because a "
                "driver file failed the engine's check at connect; the server log names why",
                transient=isinstance(exc, AnchorReadFault) and exc.transient,
            )
        else:
            last = None
        if refused is not None:
            # Raised outside the handler, so the chain carries no refusal text naming the path.
            raise refused

    return check


#: Each pool's executor, and the statement timeout its borrows carry (BACKLOG #5756). Keyed by the
#: aioodbc pool itself (:func:`_pool_key`), as :data:`_HELD_BACK` is, and weak, so a pool nothing
#: else holds drops out.
_POOL_EXECUTORS: weakref.WeakKeyDictionary[Any, ThreadPoolExecutor] = weakref.WeakKeyDictionary()
_STATEMENT_TIMEOUTS: weakref.WeakKeyDictionary[Any, int] = weakref.WeakKeyDictionary()


def _register_executor(pool: Any, executor: ThreadPoolExecutor) -> None:
    """Record ``pool``'s executor, and shut it down if the pool is collected before a close of it
    retired the executor (:func:`_retire_executor`)."""
    try:
        _POOL_EXECUTORS[pool] = executor
    except TypeError:
        logger.warning("DATABASE: a pool's executor could not be tracked; it shuts down at exit")
        return
    weakref.finalize(pool, executor.shutdown, wait=False)


def _bound_statements(pool: Any, seconds: int) -> Any:
    """Record ``seconds`` (:func:`_statement_timeout`) as the statement timeout every borrow from
    ``pool`` carries (:func:`_apply_statement_timeout`), and return ``pool``. A pool site that does
    not call it carries none on its borrows."""
    try:
        _STATEMENT_TIMEOUTS[_pool_key(pool)] = seconds
    except TypeError:
        logger.warning(
            "DATABASE: a pool could not be tracked, so its statement_timeout is not applied"
        )
    return pool


def _tracked[T](table: weakref.WeakKeyDictionary[Any, T], pool: Any) -> T | None:
    try:
        return table.get(_pool_key(pool))
    except TypeError:
        return None


async def _apply_statement_timeout(pool: Any, conn: Any, *, timeout: float) -> None:
    """Set ``pool``'s statement timeout on a connection just borrowed from it (BACKLOG #5756).

    pyodbc's ``Connection.timeout`` is set on each cursor as it is made, as the ODBC query timeout.
    aioodbc exposes it read-only, so it is set on the pyodbc connection (``_conn``). pyodbc's
    setter also hands the value to the driver as a connection attribute, so the write runs on the
    pool's own executor, inside the connection's call gate (:func:`_thread_settled`), never on the
    event loop. The read of the current value is pyodbc's own record of it and stays on the loop.
    The write is skipped when the connection already holds the value: a connection lent before,
    and ``0`` on a fresh one. A borrower cancelled during the write leaves at once, and the
    connection goes back only once the write has returned (:func:`_return_when_settled`), or is
    discarded if the write then failed with a transient state.

    **A driver that refuses the value fails the borrow closed.** The connection goes back to
    ``pool`` first, since a refused write leaves the handle usable and no statement ran on it, and
    a ``config_fault`` naming the setting is raised,
    so the lane stops rather than running with a bound the operator believes is set.

    **A transient driver state from the setter, class 08 or ``HYT00`` among them, is the
    connection's failure, not a refusal.** It is classified as a connect failure is
    (:func:`_classify_db_error`), and the connection is discarded, not lent again. A read of the
    current value that raises, as pyodbc does on a closed handle, discards the connection and
    retries too, so the pool slot is never left held.

    A connection with no driver handle to write to is left to the call gate, which refuses it,
    and a driver connection with no ``timeout`` at all, not pyodbc's shape, is used as is, with
    one warning per pool."""
    seconds = _tracked(_STATEMENT_TIMEOUTS, pool)
    raw = getattr(conn, "_conn", None)
    if seconds is None or raw is None:
        return
    try:
        current = getattr(raw, "timeout", None)
    except Exception as exc:  # noqa: BLE001 - a driver's own error class too; re-raised classified
        if not _raised_by_a_driver(exc):
            # A bug is not misread as a transport failure: the connection goes back, since no
            # call ran on it, and the exception propagates unchanged, as _cursor_refused's does.
            await _return_to_pool(pool, conn)
            raise
        await _discard_to_pool(pool, conn)
        raise DeliveryError(
            f"DATABASE connection unusable reading its statement timeout: {_safe_db_error(exc)}"
        ) from exc
    if current is None:
        if seconds:  # a pool that asked for no limit loses nothing here
            _warn_no_driver_timeout(pool)
        return
    if current == seconds:
        return
    try:
        work = _thread_settled(
            partial(_set_driver_timeout, raw, seconds), gate=call_gate(conn), pool=pool
        )
    except RuntimeError:  # the pool's executor is shut down: no thread started, nothing ran
        await _return_to_pool(pool, conn)
        raise
    try:
        await asyncio.wait_for(asyncio.shield(work), timeout)
    except BaseException as exc:
        if not (work.done() and isinstance(exc, Exception)):
            # The borrower left (a cancel, or the bound) while the thread may still be inside the
            # setter: the connection goes back only once the thread has resolved ``work``, as a
            # cursor close's does, and is discarded if the write failed as the arm below would.
            _return_when_settled(
                pool, conn, work, "a statement_timeout write", discard_on=_transient_driver_error
            )
            if isinstance(exc, TimeoutError):
                raise DeliveryError(
                    "DATABASE statement_timeout write did not finish within the borrow's "
                    "acquire_timeout"
                ) from exc
            raise
    failure = work.exception()  # done here; the thread resolved it, so it is never cancelled
    if failure is None:
        return
    state = _log_sqlstate(failure)
    if state is not None and _is_transient(state):  # _transient_driver_error's test
        await _discard_to_pool(pool, conn)
        raise _classify_db_error(
            state, str(failure), connecting=True, shown=_shown_state(state, failure)
        ) from failure
    await _return_to_pool(pool, conn)
    shown = _shown_state(state, failure)
    raise NegativeAckError(
        "database driver refused statement_timeout"
        + (f" [{shown}]" if shown else f" ({type(failure).__name__})")
        + "; set statement_timeout = 0 on this connection if it cannot take one",
        code=shown or "db",
        permanent=True,
        config_fault=True,
    ) from failure


def _transient_driver_error(exc: BaseException) -> bool:
    """Whether ``exc`` carries a SQLSTATE this connector retries (:func:`_is_transient`)."""
    state = _log_sqlstate(exc)
    return state is not None and _is_transient(state)


def _set_driver_timeout(raw: Any, seconds: int) -> None:
    """On a worker thread: write ``seconds`` to pyodbc's ``Connection.timeout``, whose setter hands
    it to the driver (BACKLOG #5756), so a driver slow to take it holds no event-loop time."""
    raw.timeout = seconds


#: Pools already warned that their driver connection has no ``timeout`` (BACKLOG #5756), so the
#: warning is logged once per pool, not on every borrow.
_NO_DRIVER_TIMEOUT_WARNED: weakref.WeakKeyDictionary[Any, bool] = weakref.WeakKeyDictionary()


def _warn_no_driver_timeout(pool: Any) -> None:
    try:
        key = _pool_key(pool)
        if _NO_DRIVER_TIMEOUT_WARNED.get(key):
            return
        _NO_DRIVER_TIMEOUT_WARNED[key] = True
    except TypeError:
        pass  # an untrackable pool warns on each borrow rather than never
    logger.warning(
        "DATABASE: a pooled connection has no driver timeout to set, so its statements run "
        "with no statement_timeout"
    )


def _retire_executor(pool: Any, closing: asyncio.Future[None]) -> None:
    """Shut ``pool``'s executor down once a close of it has ended (BACKLOG #5756). A close that
    failed or was cancelled is retried, and its connections may still need the executor, so the
    executor is kept for that retry."""
    if closing.cancelled() or closing.exception() is not None:
        return
    executor = _tracked(_POOL_EXECUTORS, pool)
    if executor is not None:
        executor.shutdown(wait=False)


# WP-L3-07 (ASVS 13.1.2/13.2.6): bound a pooled-connection borrow. One delivery/poll worker per
# connection means pool_max is never legitimately exhausted, so an acquire that can't be satisfied
# within the timeout means the pool is wedged or the DB is unresponsive — fail it transiently rather
# than block the worker forever (which would let the queue back up unbounded). Override per connection
# with the ``acquire_timeout`` setting.
_DEFAULT_DB_ACQUIRE_TIMEOUT = 30.0


async def _acquire(pool: Any, timeout: float) -> Any:
    """Acquire a connection from ``pool`` within ``timeout`` seconds, or raise a transient
    :class:`DeliveryError` with a clear, PHI-free message. Wraps the driver's own ``acquire`` so a
    hung/exhausted pool surfaces as a retryable failure instead of an unbounded await.

    The connection comes back with the call gate installed (BACKLOG #2394), so a cancelled call
    cannot free its handles under a running statement, the native crash BACKLOG #2049 recorded. A
    real aioodbc connection the gate cannot wrap is refused and discarded instead, before any call
    runs on it (:func:`_require_gate_or_discard`). It also carries the pool's statement timeout
    (:func:`_apply_statement_timeout`, BACKLOG #5756)."""
    try:
        conn = await asyncio.wait_for(pool.acquire(), timeout)
    except TimeoutError as exc:
        raise DeliveryError(
            f"DATABASE pool acquire timed out after {timeout:g}s (pool exhausted or DB unresponsive)"
        ) from exc
    await _require_gate_or_discard(pool, conn)
    await _apply_statement_timeout(pool, conn, timeout=timeout)
    return conn


async def _require_gate_or_discard(pool: Any, conn: Any) -> None:
    """Gate a connection just borrowed from ``pool``, or refuse it (BACKLOG #2394).

    Call it before the first pyodbc call on ``conn``, with no await between the borrow and it. A
    real aioodbc connection the call gate cannot wrap
    (:func:`~messagefoundry.odbc_call_gate.require_call_gate`) has no safe cancellation exit, so
    it is closed here, while no call runs on it.
    :class:`~messagefoundry.odbc_call_gate.UngatedConnectionError` then propagates, and each caller
    classifies it as it does any other failure to borrow. A stand-in the gate cannot wrap is not
    refused, as ``require_call_gate`` leaves it alone.

    **Its handle is dropped before any await**, so the pool never lends it again, and given back
    closed at once. The close of that handle runs on a worker thread, and the refusal does not wait
    for it, as the store's refusal does not: nothing runs on the connection, so the close can race
    nothing, and the borrow is not held behind a busy executor or a slow disconnect. Where the
    pool's executor is already shut down, once a close of the pool has ended (or the default
    executor at loop teardown, for a pool with none tracked), no thread can take the close, and
    the handle is freed as this refusal unwinds, on the event loop thread.

    **A connection with no ``_conn``** (an aioodbc that renamed it, as it renamed ``_execute``) has
    no handle to drop, so it is closed through its own ``close()``
    (:func:`~messagefoundry.odbc_call_gate.close_one_shot`), and goes back to ``pool`` only once
    that close has returned, through :func:`_return_when_settled` when a cancellation lands
    meanwhile. So the pool can neither lend it nor close it again while that close runs. On this
    path the borrow does wait for the close, and nothing bounds that wait. A close that failed
    leaves it open: it goes back open, and the next borrow refuses and closes it again."""
    try:
        require_call_gate(conn)
    except UngatedConnectionError:
        raw = drop_handle(conn)  # first, and await-free: the pool never lends it again
        if raw is not None:
            try:
                asyncio.get_running_loop().run_in_executor(
                    _tracked(_POOL_EXECUTORS, pool), _close_refused, raw
                )
            except RuntimeError as exc:  # the executor is shut down; see the docstring
                logger.debug("DATABASE: refused connection not closed, executor shut down: %s", exc)
        else:
            closing = asyncio.ensure_future(close_one_shot(conn, None))
            # The loop holds a task only weakly; keep this one alive until it ends, since on a
            # cancellation only _return_when_settled's callback is left waiting on it.
            _DETACHED_SETTLES.add(closing)
            closing.add_done_callback(_DETACHED_SETTLES.discard)
            try:
                await asyncio.shield(closing)
            except BaseException:
                _return_when_settled(pool, conn, closing, "a refused connection's close")
                raise
        await _return_to_pool(pool, conn)
        raise


def _close_refused(raw: Any) -> None:
    """On a worker thread: close the driver connection of a borrow the call gate refused. No call
    ever ran on it, so no transaction can be open. Never raises."""
    try:
        raw.close()
    except Exception as exc:  # noqa: BLE001 - every driver fault; nobody is left to raise to
        logger.warning("DATABASE: closing a refused connection failed: %s", _safe_db_error(exc))


async def _close_cursor(cur: Any) -> None:
    """Close a cursor BEFORE its connection goes back to the pool (BACKLOG #1104).

    aioodbc/pyodbc keep the ODBC statement handle open until the cursor is closed, and a connection
    released with an open handle is handed to the NEXT caller still busy. That caller's first command
    then fails with ``HY000 Connection is busy with results for another command`` — a failure with no
    relationship to the statement it lands on, which is what made this hard to attribute. An ``UPDATE``
    leaves a row count pending, so the DATABASE source's ``mark`` is the usual victim, and a failed
    mark **re-emits the row as a DUPLICATE** (see ``_ingest_row``). So this is delivery semantics, not
    tidiness.

    Never raises. A close failure must not mask the caller's real error, and must not skip the pool
    release that follows it — leaking a connection to save a cursor would be the worse trade.
    """
    if cur is None:
        return
    try:
        await cur.close()
    except Exception as exc:  # noqa: BLE001 - hygiene only; the caller's outcome always wins
        if logger.isEnabledFor(logging.DEBUG):  # render only a line kept (vault BACKLOG #1661)
            logger.debug("DATABASE: cursor close failed, ignored: %s", _safe_db_error(exc))


async def _close_and_release(
    pool: Any,
    conn: Any,
    cur: Any,
    *,
    discard: bool = False,
    settles: list[asyncio.Future[Any]] | None = None,
) -> None:
    """Close ``cur``, then return ``conn`` to ``pool``, and never return it while the close may
    still be running on its worker thread (PR 2593 Lander hold).

    aioodbc closes a cursor on a worker thread, and a cursor close can take a while, since the
    driver may discard unread rows. A cancellation that lands during it ends the await and leaves
    the thread running. Releasing then, as a ``finally`` did, hands the connection to the next
    borrower while another thread is still inside the driver on it. So the close runs on
    :func:`_thread_settled` against aioodbc's raw pyodbc cursor (read by
    :func:`~messagefoundry.odbc_call_gate.raw_cursor`, as the store's pooled cursor reads it), and
    is shielded: the caller's cancellation goes through at once, and the connection
    goes back only when the thread has resolved the close. No task cancel can resolve it, loop
    teardown's included, so the connection always does go back, and a later ``wait_closed`` waits
    only for the close itself.

    **A cancellation during ``execute`` or a fetch does not free the cursor under it (BACKLOG
    #2394).** That call may still be running on its worker thread when this function is reached.
    The close runs inside the connection's call gate (:func:`_thread_settled`), handed to the
    running call, so it runs only once that call has returned, and the connection goes back only
    after the close. On that path the same job then rolls back what the cancelled statement may
    have left open (:func:`_close_after_a_cancel`), since the caller's own ``except Exception``
    rollback never ran. The cancelled task waits for none of it: while a cancellation unwinds
    through the caller (:func:`_unwinding_a_cancel`, BACKLOG #5004), the return is handed to
    :func:`_return_when_settled` at once. Until the running call returns,
    the connection keeps its pool slot, and counts as held back, so a close of the pool stops
    waiting for it at a bound (:func:`_close_pool_bounded`). The connection's
    ``statement_timeout`` bounds that time, unless at least it is ``0``, the pool set none, or
    the driver connection carries no timeout, where nothing bounds it (BACKLOG #5756; a
    ``DatabaseRef`` sync's pool sets one since BACKLOG #5891. That sync's wall-clock deadline
    abandons such a call, issues ``SQLCancel`` against it where it can, which a driver may ignore,
    and discards the connection, so it shortens the call at most and bounds nothing; ADR 0159,
    amendment of 2026-10-30, recorded the connector before it had one).

    **The cancel paths the gate itself closes (BACKLOG #2394).** A cancellation during
    ``conn.cursor()`` reaches this function with no cursor. On a gated connection the rollback
    alone is handed to that call, so the connection goes back only once it has returned, and the
    gate closes the cursor it made as it returns. A cancellation that lands after a call was handed
    to the connection's executor but before that call entered the gate leaves a call that never
    runs (:class:`~messagefoundry.odbc_call_gate.CallGate`), so no close races it. A real aioodbc
    connection the gate cannot wrap does not reach here through this module's borrows, which refuse
    and discard it before its first call (:func:`_require_gate_or_discard`); a connection taken
    from a plain aioodbc pool some other way, such as ``acquire_pooled`` on a pool that is not an
    :class:`_AutocommitPool`, is not checked. A connection with no gate, a test double or one that
    came that other way, has nothing to hand a close to, so a cancellation drops its handle
    and closes nothing: the pool gets it back closed, and its unclosed handles are freed where
    their last reference drops, rather than under the call.

    **What this does not cover, at least.** A cursor with no raw pyodbc cursor (a test double, or
    an aioodbc that renamed ``_impl``, which :func:`~messagefoundry.odbc_call_gate.raw_cursor` logs
    once) is closed through its own ``close()`` as a task, and a teardown cancel of that task keeps
    the connection out of the pool (:func:`_return_when_settled`). A cancellation that lands after
    a ``cursor()`` call returned on its thread, but before the loop delivered the result, leaves
    that cursor for the collector.

    **``discard`` closes the connection instead of returning it open (BACKLOG #5010).** A caller
    whose own rollback failed passes it, since the transaction may still be open on a live session
    and the next borrower's commit would commit it. A ``DatabaseRef`` sync whose wall-clock bound
    fired before its cursor close, in the statement or the ``cursor()`` call, passes it too
    (BACKLOG #5891): that connection is closed with no rollback, once the abandoned call, and any
    ``SQLCancel`` issued against it
    (:meth:`~messagefoundry.odbc_call_gate.CallGate.cancel_running`), has returned. The handle is
    dropped here, before any await, so no path below can lend the connection again; the job that
    closes the cursor then closes the handle, and the pool gets the connection back closed
    (:func:`_release`). Where the executor is shut down, no job runs, and the handle is left for
    pyodbc to close when it is collected.

    **A connection-class failure discards the connection too (BACKLOG #5748).** When the exception
    in flight through the caller's ``finally`` carries SQLSTATE class 08 (:func:`_connection_lost`),
    the handle is presumed dead, so it is closed rather than lent to the next borrower. A caller
    that has already handled its exception, as the login role probe does, passes ``discard``
    itself.

    **``settles`` receives the future of the close job this call starts** (BACKLOG #5891), as soon
    as it is started, on the cancel path too, where this function does not wait for it. That
    future is done only once the job has ended: the cursor close, and with ``discard`` the
    connection close, run after any call still running on ``conn`` has returned. On the fallback
    for a cursor with no raw pyodbc cursor it is a task, which loop teardown can cancel before
    the job ends. Nothing is appended where no job starts: with no cursor and nothing to close or
    roll back, on an ungated connection's cancel path, and where the pool's executor is shut
    down."""
    cancelled = _unwinding_a_cancel()
    if not discard and not cancelled and _connection_lost(sys.exc_info()[1]):
        discard = True
        logger.warning(
            "DATABASE: a connection failure (SQLSTATE class 08) discards the connection rather "
            "than returning it to its pool"
        )
    gate = call_gate(conn)
    hand_to_gate = cancelled and gate is not None
    if cancelled and gate is None and getattr(conn, "_conn", None) is not None:
        # No gate to hand a close to, so any close here would run beside a call that may still be
        # running. Drop the handle and close nothing (BACKLOG #2394), with ``discard`` or without.
        drop_handle(conn)
        logger.debug("DATABASE: a cancelled borrow on an ungated connection discarded it unclosed")
        await _release(pool, conn)
        return
    dropped = drop_handle(conn) if discard else None  # first: no await may come before it
    if cur is None and dropped is None and not hand_to_gate:
        await _release(pool, conn)
        return
    raw_cur = None if cur is None else raw_cursor(cur)
    work: asyncio.Future[Any]
    if raw_cur is not None or cur is None:
        if dropped is not None:
            close = partial(_close_and_discard, raw_cur, dropped)
        elif hand_to_gate:
            # Only inside a gate: on an ungated connection a rollback would run beside the statement.
            # With no cursor the job is the rollback alone, handed to a cursor() call still running.
            close = partial(_close_after_a_cancel, conn, raw_cur)
        else:
            close = partial(_close_raw_cursor, raw_cur)
        try:
            work = _thread_settled(close, gate=gate, pool=pool)
        except RuntimeError as exc:
            # The executor is shut down: no close thread started, so none runs on it.
            # Not raised: this runs in callers' finally blocks, and must not mask their outcome.
            # A dropped handle is left for pyodbc to close when it is collected.
            logger.debug("DATABASE: cursor close not run, executor shut down: %s", exc)
            await _release(pool, conn)
            return
    else:
        work = asyncio.ensure_future(
            _close_cursor(cur)
            if dropped is None
            else _close_cursor_then_drop(cur, dropped, gate, pool)
        )
        # The loop holds a task only weakly; keep this one alive until its done-callback has run.
        _DETACHED_SETTLES.add(work)
        work.add_done_callback(_DETACHED_SETTLES.discard)
    if settles is not None:
        settles.append(work)
    if cur is not None:
        what = "a cursor close"
    else:
        what = "a connection close" if dropped is not None else "a rollback after a cancel"
    if cancelled:
        # The close may be waiting for a cancelled statement; the cancellation must not.
        _return_when_settled(pool, conn, work, what)
        return
    try:
        await asyncio.shield(work)
    except BaseException:
        _return_when_settled(pool, conn, work, what)
        raise
    await _release(pool, conn)


def _cancel_running_statement(conn: Any, cur: Any) -> bool:
    """Cancel the statement running on ``cur``, with ``SQLCancel``, and say whether a cancel thread
    was started (BACKLOG #5891); one that started may find the call returned and cancel nothing.
    Never waits for the cancel. It can raise: a ``BaseException`` that is not an ``Exception``,
    from starting the cancel's thread, is raised again, and an ``Exception`` such as a
    ``MemoryError`` outside that start, in the reads before it or in its failure log, is not
    caught. So a caller runs its cleanup in a ``finally``, which discards the connection but, after
    such an ``Exception``, does not keep the caller's wall-clock bound: :func:`_close_and_release`
    then waits for the abandoned call, with no bound of its own, and the sync records no cap for
    it unless an outside cancel ends that wait first.
    ``False`` does not mean nothing is running, nor that no cancel runs
    (:meth:`~messagefoundry.odbc_call_gate.CallGate.cancel_running`).

    pyodbc 5.3.0's ``Cursor.cancel`` calls ``SQLCancel`` and is made to be called from another
    thread while that cursor's call runs; aioodbc 0.5.0's ``Cursor`` has no ``cancel`` of its own,
    so it is reached on the raw pyodbc cursor (:func:`~messagefoundry.odbc_call_gate.raw_cursor`).
    It runs through ``conn``'s call gate (:meth:`~messagefoundry.odbc_call_gate.CallGate.cancel_running`),
    on a thread of its own, only while a call aioodbc submitted, other than a close, is running
    there and has not yet returned; no close frees the statement handle until a cancel that thread
    claimed has ended. Call it only where the call running on ``conn`` is ``cur``'s.

    Nothing is cancelled with no gate, no cursor, or no ``cancel`` on the raw cursor (a test
    double), and where no such call is running. A driver that ignores the cancel, or a call that
    is not interruptible, still runs to its end, so a caller must not count on it: it shortens an
    abandoned call where the driver honours it, and bounds nothing."""
    gate = call_gate(conn)
    raw_cur = None if cur is None else raw_cursor(cur)
    cancel = getattr(raw_cur, "cancel", None)
    if gate is None or not callable(cancel):
        return False
    return gate.cancel_running(cancel)


async def _close_cursor_then_drop(cur: Any, raw: Any, gate: CallGate | None, pool: Any) -> None:
    """The discard for a cursor with no raw pyodbc cursor: close it through its own ``close()``,
    then close the dropped handle on a worker thread, through the gate. Never raises."""
    await _close_cursor(cur)
    try:
        closing = _thread_settled(partial(_close_dropped, raw), gate=gate, pool=pool)
    except RuntimeError as exc:  # the executor is shut down: pyodbc closes it when collected
        logger.debug("DATABASE: discarded connection not closed, executor shut down: %s", exc)
        return
    await closing


def _close_raw_cursor(raw_cur: Any) -> None:
    """On a worker thread: close a pyodbc cursor. Never raises, as :func:`_close_cursor` never
    does: a close failure must not mask the caller's outcome or skip the release."""
    try:
        raw_cur.close()
    except Exception as exc:  # noqa: BLE001 - hygiene only; the caller's outcome always wins
        if logger.isEnabledFor(logging.DEBUG):  # render only a line kept (vault BACKLOG #1661)
            logger.debug("DATABASE: cursor close failed, ignored: %s", _safe_db_error(exc))


def _close_after_a_cancel(conn: Any, raw_cur: Any) -> None:
    """On a worker thread, inside ``conn``'s call gate: close the cursor a cancelled borrow left,
    then roll back what its statement may have left open (BACKLOG #2394, ADR 0159).

    A cancellation skips every caller's ``except Exception: rollback``. On the destination's
    manual-commit pool the connection would otherwise go back holding the cancelled INSERT
    uncommitted, with its locks, for the next send's commit or rollback to settle. On an autocommit
    connection the rollback has nothing to undo. Never raises.

    **A failed rollback discards the connection (BACKLOG #5010).** A rollback usually fails because
    the session is gone, and its transaction with it, but not always. Before #5010 the connection
    went back to the pool anyway, and on a session still alive the next send's commit would have
    committed the cancelled INSERT with its own, a row the engine counts as not sent and whose
    retry would write it again. It is dropped and closed here, still inside the gate,
    and the return that follows hands the pool a closed connection, which :func:`_release` wakes
    the pool for. The close need not end the server's session; :func:`_close_dropped` says what
    that leaves.

    ``raw_cur`` is ``None`` when the cancellation landed before the borrow had a cursor, during
    ``conn.cursor()`` included: the job is then the rollback alone, and a cursor that call made is
    closed by the gate as the call returns (BACKLOG #2394)."""
    if raw_cur is not None:
        _close_raw_cursor(raw_cur)
    raw = getattr(conn, "_conn", None)
    if raw is None:
        return
    try:
        raw.rollback()
    except Exception as exc:  # noqa: BLE001 - every driver fault; nobody is left to raise to
        logger.warning(
            "DATABASE: rollback after a cancelled statement failed; the connection is discarded "
            "rather than returned to its pool: %s",
            _safe_db_error(exc),
        )
        _close_dropped(drop_handle(conn))


def _close_and_discard(raw_cur: Any, raw: Any) -> None:
    """On a worker thread, inside the connection's call gate when it has one: close the cursor,
    if there is one, then the driver connection :func:`drop_handle` took off it: because its
    transaction could not be rolled back (BACKLOG #5010), or because a ``DatabaseRef`` sync's
    wall-clock bound abandoned its statement, which it closes with no rollback (BACKLOG #5891).
    Never raises."""
    if raw_cur is not None:
        _close_raw_cursor(raw_cur)
    _close_dropped(raw)


def _close_dropped(raw: Any) -> None:
    """On a worker thread, with no other pyodbc call running on its connection: close a driver
    connection :func:`~messagefoundry.odbc_call_gate.drop_handle` took off it; ``None`` is a no-op.

    **What the discard guarantees, and what it does not.** No later borrower can commit on this
    connection, so no later send commits the abandoned INSERT with its own: that is the BACKLOG
    #5010 fix. It does not guarantee the server drops the transaction. pyodbc's close rolls back
    before it disconnects, but here a rollback has just failed; per ODBC a disconnect with an open
    transaction fails, and pyodbc ignores both failures, so the session, with its transaction and
    locks, can stay open until the server ends it (ADR 0159, the 2026-10-30 residual). A retry on
    a fresh connection can wait on those locks, for at most its ``statement_timeout`` (BACKLOG
    #5756) unless that is ``0``. A
    close that does raise is logged, not raised; pyodbc's own close is not expected to."""
    if raw is None:
        return
    try:
        raw.close()
    except Exception as exc:  # noqa: BLE001 - every driver fault; nobody is left to raise to
        logger.warning(
            "DATABASE: closing a discarded connection failed; the server may hold its transaction "
            "until the session ends: %s",
            _safe_db_error(exc),
        )


async def _close_pool_bounded(pool: Any, what: str, *, bound: float | None = None) -> None:
    """Close ``pool``. Wait for its connections in use as an unbounded ``wait_closed`` would, but
    stop waiting once a connection of it is counted as held back (BACKLOG #2394): behind a
    cancelled borrow, or discarded with no wake to come (BACKLOG #5010; :data:`_HELD_BACK`).

    **The bound applies only while that count is above zero** (:func:`_holds_back`), read at the end
    of each tick of :data:`_POOL_CLOSE_TIMEOUT_S`: a close that starts with one held back waits one
    tick, and one held back mid-wait ends the wait at the end of its tick. Such a connection goes back only once its
    cancelled call returns, which only the connection's ``statement_timeout`` bounds, and nothing
    at least when that is ``0``, its pool set none, or its driver connection carries no timeout
    (BACKLOG #5756, #5891; ADR 0159, amendment of 2026-10-30), so
    a stop or a reload
    would otherwise wait as long as that call runs. With no connection held back, an
    in-flight call is an ordinary one, and the close waits for it as it did before #2394, however
    long it takes. ``bound`` instead stops the wait at that many seconds whatever the count: the
    source's stop after a cancel (BACKLOG #1620), or after it cut a blocked poll (BACKLOG #4685),
    passes it.

    **Stopping the wait frees nothing.** The close is waited on through :func:`asyncio.wait`, which
    never cancels it, so a close cut halfway never leaves a connection's handle for aioodbc's
    ``__del__`` to free; it goes on by itself, and the held connection is still released only once
    its call has returned, to a pool already closing. A caller that then opens a new pool has two
    open beside each other until that call returns, the trade the source's stop after a cancel
    already makes. A close that fails while waited on raises, as before; one that fails after the
    wait has stopped is logged.

    **A retried close waits on the close already in flight** (:func:`_pool_closing`), never a
    second ``wait_closed`` beside it: aioodbc wakes one waiter per returned connection, so a second
    waiter on the same pool might never be woken."""
    pool.close()
    closing = _pool_closing(pool)
    loop = asyncio.get_running_loop()
    started = loop.time()
    tick = _POOL_CLOSE_TIMEOUT_S if bound is None else bound
    try:
        while True:
            done, _pending = await asyncio.wait({closing}, timeout=tick)
            # Re-read each tick: a cancelled borrow can be held back after the close began.
            held = _holds_back(pool)
            if done or held or bound is not None:
                break
    except BaseException:  # a cancelled caller: the close goes on, and a failure is still logged
        closing.add_done_callback(partial(_log_late_pool_close, what))
        raise
    if done:
        closing.result()
        return
    closing.add_done_callback(partial(_log_late_pool_close, what))
    waited = loop.time() - started
    if held:
        logger.warning(
            "%s pool did not close in %.1fs of waiting; %d connection(s) counted as held back, "
            "behind a cancelled call that goes back when it returns or discarded with no wake to "
            "come, and the close goes on meanwhile",
            what,
            waited,
            held,
        )
    else:  # only a caller's own bound ends the wait with nothing held back
        logger.warning(
            "%s pool did not close in %.1fs of waiting; the close goes on, and a connection still "
            "in use closes when its borrower returns it",
            what,
            waited,
        )


#: The close in flight for each pool, keyed as :data:`_HELD_BACK` is (:func:`_pool_closing`).
_CLOSING: weakref.WeakKeyDictionary[Any, asyncio.Future[None]] = weakref.WeakKeyDictionary()


def _pool_closing(pool: Any) -> asyncio.Future[None]:
    """``pool``'s ``wait_closed``, run detached: the one already in flight if a close that stopped
    waiting, or was cancelled, left one, otherwise a new one. A finished one, a failed close
    included, is not reused, so a retry after a failure closes again."""
    key = _pool_key(pool)
    try:
        closing = _CLOSING.get(key)
    except TypeError:
        # Logged, not swallowed: a retried close of such a pool waits on a second wait_closed.
        logger.warning("DATABASE: a pool close could not be tracked against its pool")
        closing, key = None, None
    if closing is not None and not closing.done():
        return closing
    fresh: asyncio.Task[None] = asyncio.ensure_future(pool.wait_closed())
    _DETACHED_SETTLES.add(fresh)
    fresh.add_done_callback(_DETACHED_SETTLES.discard)
    fresh.add_done_callback(partial(_retire_executor, pool))  # BACKLOG #5756
    if key is not None:
        _CLOSING[key] = fresh
        # Dropped once done: a failed close's traceback holds the pool, which would keep the weak
        # key alive through its own value.
        fresh.add_done_callback(partial(_forget_close, key))
    return fresh


def _forget_close(key: Any, closing: asyncio.Future[None]) -> None:
    if _CLOSING.get(key) is closing:
        del _CLOSING[key]


def _log_late_pool_close(what: str, closing: asyncio.Future[None]) -> None:
    error = None if closing.cancelled() else closing.exception()
    if error is not None:
        logger.warning(
            "%s pool close failed after its caller stopped waiting: %s",
            what,
            _safe_db_error(error),
        )


async def _connect(get_pool: Callable[[], Any], timeout: float) -> tuple[Any, Any]:
    """The pool and a connection borrowed from it, with a failure to connect classified.

    Opening the pool or a pooled connection logs in, so a refused login, a missing ODBC driver or
    the missing ``sqlserver`` extra surfaces here (BACKLOG #5713). A driver error is classified as
    a connect failure (:func:`_classify_db_error`), and the missing extra is a ``config_fault``.
    Any other failure, with no SQLSTATE, is a transient :class:`DeliveryError`, as the acquire
    timeout already is: nothing has run, so no message can be at fault."""
    try:
        pool = await get_pool()
        return pool, await _acquire(pool, timeout)
    except DeliveryError:
        raise
    except CaRefusedAtConnect as exc:
        # A refused driver file is a config_fault, as a build that refuses it fails the lane
        # (vault BACKLOG #3090, step 7); a read fault the next read may not repeat is retried.
        if exc.transient:
            raise DeliveryError(str(exc)) from exc
        raise NegativeAckError(str(exc), code="db", permanent=True, config_fault=True) from exc
    except _DriverMissingError as exc:
        raise NegativeAckError(str(exc), code="db", permanent=True, config_fault=True) from exc
    except Exception as exc:
        state = _log_sqlstate(exc)  # never a codec name read as a SQLSTATE
        if state is None:
            # Type alone, never the text: a connect error can carry DSN attributes (#5348).
            raise DeliveryError(f"DATABASE connect failed: {_credential_free_cause(exc)}") from exc
        raise _classify_db_error(
            state, str(exc), connecting=True, shown=_shown_state(state, exc)
        ) from exc


#: Cursor-allocation states that are the driver refusing the query timeout ``statement_timeout``
#: sets, ``SQL_ATTR_QUERY_TIMEOUT``: "optional feature not implemented" and "invalid attribute"
#: (BACKLOG #5756). Static, so the lane stops on them rather than retrying for ever.
_QUERY_TIMEOUT_REFUSED_STATES = frozenset({"HYC00", "HY092"})


def _carries_query_timeout(conn: Any) -> bool:
    """Whether ``conn``'s driver handle holds a non-zero query timeout, the one pyodbc hands each
    cursor it makes. A handle with none, or one whose read raises (logged), holds none to refuse."""
    try:
        return bool(getattr(getattr(conn, "_conn", None), "timeout", 0))
    except Exception as exc:  # noqa: BLE001 - a driver's own error class too; read as "none set"
        logger.warning("DATABASE: a driver timeout read raised %s", type(exc).__name__)
        return False


def _cursor_refused_the_timeout(state: str | None, pool: Any, conn: Any) -> bool:
    """Whether a ``conn.cursor()`` that failed with ``state`` is the driver refusing the query
    timeout (BACKLOG #5756, #5891): a refused state, on a pool that set a non-zero
    ``statement_timeout``, on a handle that holds one. With no timeout on the handle, none reached
    the cursor for the driver to refuse. The one reading, for the connector and the ``DatabaseRef``
    sync alike."""
    if state not in _QUERY_TIMEOUT_REFUSED_STATES:
        return False
    seconds = _tracked(_STATEMENT_TIMEOUTS, pool)
    return bool(seconds) and _carries_query_timeout(conn)


def _cursor_refused(
    exc: Exception, pool: Any, conn: Any, *, refused_timeout: bool | None = None
) -> DeliveryError | None:
    """The classified error for a ``conn.cursor()`` that raised ``exc``, or ``None`` when ``exc``
    is no driver error, which the caller re-raises unchanged (BACKLOG #5749).

    A cursor the driver cannot allocate is the connection's failure, before any statement ran, so
    it is classified as a connect failure is: retried, or a stopped lane, never a dead-lettered
    message. pyodbc sets the connection's query timeout on each cursor as it makes it, so a driver
    that refuses that attribute refuses every cursor; that is a ``config_fault`` naming the
    setting, not a retry, read by :func:`_cursor_refused_the_timeout`, or given as
    ``refused_timeout`` by a caller that has already read it, so it is read once.

    The same states on a pool that set a timeout, from a handle that holds none, are still static,
    so they stop the lane too (BACKLOG #5891), but as a ``config_fault`` that does not blame the
    timeout: none reached that cursor. Neither is retried or discarded."""
    state = _log_sqlstate(exc)  # never a codec name read as a SQLSTATE, as _connect reads it
    if state is None:
        return None
    shown = _shown_state(state, exc)
    if refused_timeout is None:
        refused_timeout = _cursor_refused_the_timeout(state, pool, conn)
    if refused_timeout:
        return NegativeAckError(
            f"database driver refused a cursor [{shown or 'SQLSTATE withheld'}]; if it cannot take "
            "the ODBC query timeout, set statement_timeout = 0 on this connection",
            code=shown or "db",
            permanent=True,
            config_fault=True,
        )
    if state in _QUERY_TIMEOUT_REFUSED_STATES:
        seconds = _tracked(_STATEMENT_TIMEOUTS, pool)
        if seconds:
            return NegativeAckError(
                f"database driver refused a cursor [{shown or 'SQLSTATE withheld'}] as an "
                "unsupported feature or attribute; no query timeout reached it, so check the "
                "ODBC driver and its version",
                code=shown or "db",
                permanent=True,
                config_fault=True,
            )
    return _classify_db_error(state, str(exc), connecting=True, shown=shown)


def _cursor_refusal_discards(refused: DeliveryError) -> bool:
    """Whether a borrow whose cursor :func:`_cursor_refused` classified as ``refused`` discards its
    connection (BACKLOG #5749): every refusal but a static one, a ``config_fault`` or a
    ``credential_fault``, which a fresh connection would meet the same way, so a discard would
    only add a login per borrow. At least the poll, mark, lookup, ``DatabaseRef`` sync and login
    role probe use it; at least ``send()`` and :func:`_probe_db` discard on every refusal."""
    return not (
        isinstance(refused, NegativeAckError) and (refused.config_fault or refused.credential_fault)
    )


async def _probe_db(
    get_pool: Callable[[], Any], *, timeout: float = _DEFAULT_DB_ACQUIRE_TIMEOUT
) -> None:
    """Open the pool and run ``SELECT 1`` — a no-data, no-write reachability probe shared by the
    DATABASE source and destination's ``test_connection``. A driver error is mapped via
    :func:`_classify_db_error` (transient vs permanent, through :func:`_connect` at connect); any
    other non-driver failure (e.g. an unreachable host before any SQLSTATE) becomes a transient
    :class:`DeliveryError`. Triggers the connector's lazy pool;
    the caller closes it with ``aclose()``."""
    pool, conn = await _connect(get_pool, timeout)
    cur: Any = None
    discard = False
    try:
        try:
            cur = await conn.cursor()
        except Exception as exc:
            refused = _cursor_refused(
                exc, pool, conn
            )  # classified as send() classifies it (BACKLOG #5749)
            if refused is None:
                raise
            discard = True  # every refusal, as send() discards (BACKLOG #5749)
            raise refused from exc
        await cur.execute("SELECT 1")
    except DeliveryError:
        raise
    except Exception as exc:
        state = _sqlstate(exc)
        raise (
            _classify_db_error(state, str(exc), shown=_shown_state(state, exc))
            if state
            else DeliveryError(f"DATABASE probe failed: {_credential_free_cause(exc)}")
        ) from exc
    finally:
        await _close_and_release(pool, conn, cur, discard=discard)


def _json_default(value: Any) -> Any:
    """JSON-serialize DB column types ``json.dumps`` can't handle natively (dates, ``Decimal``, bytes),
    so a polled row becomes a JSON-object body. An unknown type raises ``TypeError``, which
    :meth:`DatabaseSource._select` skips and reports as ``row_undecodable``, rather than silently
    dropping data."""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    raise TypeError(
        f"DATABASE source cannot serialize a {type(value).__name__} column value to JSON"
    )


async def _fetch_result_set(cur: Any) -> list[Any] | None:
    """The rows of ``cur``'s current result set, or ``None`` when the statement produced none.

    "None" is read from ``cur.description`` (DB-API 2.0), never from a failed fetch (BACKLOG
    #5714): pyodbc raises *No results* from a fetch in exactly that state. A driver error from the
    fetch, one carrying a SQLSTATE, is the statement's own, such as a deadlock or a procedure's
    error, and propagates so the caller's write is rolled back rather than committed and recorded
    as delivered. An error with none, or with a client conversion state
    (:data:`_CLIENT_FETCH_STATES`), is the client failing to read what it was sent, such as
    pyodbc's *ODBC SQL type -155 is not yet supported* or a decode error, and is raised as
    :class:`_ResultUnreadable`, a capture problem that leaves the write alone."""
    if cur.description is None:
        return None
    try:
        rows: list[Any] = await cur.fetchall()
    except Exception as exc:
        state = _log_sqlstate(exc)
        if state is None:
            raise _ResultUnreadable(type(exc).__name__) from exc
        if state in _CLIENT_FETCH_STATES:
            shown = _shown_state(state, exc)
            raise _ResultUnreadable(type(exc).__name__ + (f" [{shown}]" if shown else "")) from exc
        raise
    return rows


class _ResultUnreadable(Exception):
    """A result set the client could not read, named by the error type alone (never its text)."""


async def _next_result_set(advance: Callable[[], Awaitable[Any]]) -> bool:
    """Whether ``nextset()`` reached another result set (BACKLOG #5714).

    A driver error there is a later statement's own failure and propagates, as from a fetch. A
    state in :data:`_NO_NEXTSET_STATES`, or a client error with no SQLSTATE, ends the walk with
    what was read, as before, and is logged by state or type alone."""
    try:
        return bool(await advance())
    except Exception as exc:
        state = _log_sqlstate(exc)
        if state in _NO_NEXTSET_STATES:
            logger.debug(
                "DATABASE: nextset() ended the capture walk with [%s]",
                _shown_state(state, exc) or "SQLSTATE withheld",
            )
            return False
        if state is None:
            logger.warning(
                "DATABASE: nextset() failed in the client (%s); the capture keeps the result "
                "sets read so far",
                type(exc).__name__,
            )
            return False
        raise


class DatabaseDestination(DestinationConnector):
    """Execute one parameterized statement per payload against a SQL database (SQL Server today)."""

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # `database` is required only for the SQL Server preset; the generic ODBC dialect (#66) may omit
        # it: not every driver takes a DATABASE keyword.
        self._dialect = str(s.get("dialect", "sqlserver")).lower()
        required = (
            ("server", "statement")
            if self._dialect == "generic"
            else ("server", "database", "statement")
        )
        for req in required:
            if not s.get(req):
                raise ValueError(f"DATABASE destination requires a {req!r} setting")
        # Per-connection insecure-hop attestation (#200) — surfaced to _build_dsn and captured for the
        # send-time byte-crossing re-assertion below.
        self._hop_attested = config.tls_hop_attested
        self._connection_name = config.name
        self._dsn, self._weakened_tls = _build_connection(
            s, attested=self._hop_attested, connection=config.name
        )  # fail fast on a weakened-TLS / bad-auth / bad-generic config
        # BACKLOG #1178: the generic dialect's cleartext arm, which reaches none of the refusals above.
        # Built AFTER _build_connection so a malformed server/keyword keeps reporting its own shape
        # error rather than a TLS refusal — the operator's first fix is the one that will not load.
        self._cleartext_guard = generic_cleartext_hop_guard(
            s,
            cell="DATABASE outbound",
            attested=self._hop_attested,
            attested_reason=config.tls_hop_attested_reason,
            cleartext_accepted=config.cleartext_accepted,
            cleartext_reason=config.cleartext_reason,
            connection=config.name,
        )
        if self._cleartext_guard is not None:
            self._cleartext_guard.enforce_construction()
        self._sql, self._param_names = _parse_named_params(str(s["statement"]))
        # vault BACKLOG #3090 step 7: each pool connect re-checks the sslca, as the lane check does.
        self._connect_check = _sslca_connect_check("outbound", config.name, s)
        self._login_timeout = _login_timeout(s, f"DATABASE connection {config.name!r}")
        self._statement_timeout = _statement_timeout(s, f"DATABASE connection {config.name!r}")
        self._pool_max = count_setting(
            s.get("pool_max", 5), knob="pool_max", transport="DATABASE destination"
        )
        self._acquire_timeout = float_setting(
            s.get("acquire_timeout", _DEFAULT_DB_ACQUIRE_TIMEOUT),
            knob="acquire_timeout",
            transport="DATABASE destination",
        )
        self._pool: Any = None
        self._pool_lock = asyncio.Lock()
        # ADR 0013: capture the statement's result-set (its RETURNING/OUTPUT rows). Default False →
        # returns None, byte-identical. Capture MUST be a RETURNING/OUTPUT clause of the write itself
        # (fetched from the SAME cursor BEFORE commit) — a separate post-commit SELECT would re-run on a
        # crash-replay against changed state. Wiring rejects a capturing statement with no RETURNING/
        # OUTPUT. The result-set is JSON-serialized and bounded by row/byte caps (over-cap →
        # outcome='unparseable' with an empty body, never an unbounded blob).
        # #67 (ADR 0013 amendment): capture a stored-proc call's OUT parameters + scalar RETURN value
        # (not just a RETURNING/OUTPUT result-set). It is read back pre-commit from the SAME cursor via a
        # trailing readback SELECT in the proc batch (pyodbc/aioodbc do not support native ODBC
        # output-param binding), so it inherits the same re-run-stability as the result-set path.
        # Setting it IMPLIES capture (the connector self-consistently captures when OUT params are
        # requested, regardless of whether the wiring gate ran). Default False → byte-identical.
        self.capture_out_params: bool = bool(s.get("capture_out_params", False))
        self.capture_response: bool = (
            bool(s.get("capture_response", False)) or self.capture_out_params
        )
        self._capture_max_rows = count_setting(
            s.get("capture_max_rows", 100),
            knob="capture_max_rows",
            transport="DATABASE destination",
        )
        self._capture_max_bytes = count_setting(
            s.get("capture_max_bytes", 256 * 1024),
            knob="capture_max_bytes",
            transport="DATABASE destination",
        )

    async def _get_pool(self) -> Any:
        if self._pool is not None:
            return self._pool
        async with self._pool_lock:
            if self._pool is None:
                self._pool = _bound_statements(
                    await _make_pool(
                        self._dsn,
                        self._pool_max,
                        autocommit=False,
                        login_timeout=self._login_timeout,
                        connect_check=self._connect_check,
                    ),
                    self._statement_timeout,
                )
        return self._pool

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | None:  # metadata (#68): unused — no per-message header knob here
        # #200 decision 4: zero-I/O byte-crossing re-assertion of the hop decision, so a
        # payload never crosses a weakened-TLS DB hop _weakened_tls_permitted would refuse. Defense-in-depth
        # BEHIND the construction-time _build_dsn gate (which already refused an unattested weakened hop),
        # catching a reload / build that reached send() around it. Fixed DSN target → this only ever
        # fires as a tripwire.
        #
        # Both refusals are raised classified, as the lane-stopping configuration fault, not a bare
        # ValueError the worker would file as an internal error (BACKLOG #8214 item 22).
        try:
            _assert_send_hop(
                weakened=self._weakened_tls,
                attested=self._hop_attested,
                connection=self._connection_name,
            )
        except InsecureHopRefused as exc:
            raise insecure_hop_refused(exc, connector="DATABASE") from exc
        # BACKLOG #1178: the generic dialect's twin of the line above. That tripwire is keyed on
        # `weakened`, which the generic path never sets, so this arm needed its own re-assertion at the
        # byte crossing. None when there is no cleartext arm to re-assert.
        if self._cleartext_guard is not None:
            self._cleartext_guard.assert_delivery(connector="DATABASE")
        params = _bind_params(payload, self._param_names)  # NegativeAckError(permanent) on bad data
        pool, conn = await _connect(self._get_pool, self._acquire_timeout)
        cur: Any = None
        discard = False
        try:
            try:
                cur = await conn.cursor()
            except Exception as exc:
                refused = _cursor_refused(exc, pool, conn)
                if refused is None:
                    raise  # not a DB driver error, so an internal/code error, as below
                # BACKLOG #5749: a handle that cannot make a cursor is not lent again, whatever
                # the refusal (_cursor_refusal_discards says where a static one keeps it).
                discard = True
                raise refused from exc
            try:
                await cur.execute(self._sql, params)
                # Capture the RETURNING/OUTPUT rows from the SAME cursor BEFORE commit (re-run-stable:
                # a separate post-commit SELECT could read changed state on a crash-replay). A capture
                # problem never rolls back the write, but a driver error reading the result is the
                # statement's own failure and rolls it back like one (BACKLOG #5714).
                captured = await self._capture(cur) if self.capture_response else None
                await conn.commit()
            except Exception as exc:
                state = _sqlstate(exc)
                try:
                    await conn.rollback()
                except Exception as rollback_exc:
                    # BACKLOG #5010: the INSERT may still be open on a live session, and the next
                    # send's commit would commit it with its own, so the connection is closed
                    # instead of returned.
                    discard = True
                    logger.warning(
                        "DATABASE: rollback after a failed send failed; the connection is "
                        "discarded rather than returned to its pool: %s",
                        _safe_db_error(rollback_exc),
                    )
                    if state is None and not isinstance(exc, UnicodeEncodeError):
                        raise  # the send's failure is no driver error: the rollback's propagates
                    # Classified by the send's own error, as it would be had the rollback passed,
                    # never by the rollback's: the send's error is the best evidence of the
                    # message's fate, and a transient rollback state overriding a permanent one
                    # would retry a poison message for as long as the retry budget lasts. A
                    # dead-letter can be replayed. The rollback's error stays the context.
                    raise _send_refusal(state, exc) from exc
                if state is None and not isinstance(exc, UnicodeEncodeError):
                    raise  # not a DB driver error → an internal/code error, let the runner handle it
                raise _send_refusal(state, exc) from exc
        finally:
            await _close_and_release(pool, conn, cur, discard=discard)
        return captured

    def check_send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        """The payload refusal :meth:`send` makes before it borrows a connection: a body that is
        not a JSON object holding every statement parameter (vault BACKLOG #2829)."""
        _bind_params(payload, self._param_names)

    async def _capture(self, cur: Any) -> DeliveryResponse:
        """Serialize the statement's RETURNING/OUTPUT result-set to a bounded JSON body (ADR 0013).

        A capture problem never un-succeeds the write: a missing result set / over-cap / an
        unserializable value becomes ``no_reply`` / ``unparseable`` with an empty body. A driver
        error from the fetch propagates (:func:`_fetch_result_set`). Generated ids in a RETURNING are
        only as stable as the write's idempotency — a non-idempotent INSERT re-derives a new id on a
        crash-re-send (the standing 'outbounds must be idempotent' requirement; see the connector docs).

        With ``capture_out_params`` (a stored-proc call, #67) it delegates to :meth:`_capture_merged`,
        which walks EVERY result set so a proc's OUT/return readback SELECT isn't dropped."""
        if self.capture_out_params:
            return await self._capture_merged(cur)
        try:
            rows = await _fetch_result_set(cur)
        except _ResultUnreadable as exc:
            return DeliveryResponse(
                body="", outcome="unparseable", detail=f"result-set not readable ({exc})"
            )
        if rows is None:
            return DeliveryResponse(body="", outcome="no_reply", detail="no result set")
        if not rows:
            return DeliveryResponse(body="", outcome="no_reply", detail="0 rows")
        if len(rows) > self._capture_max_rows:
            return DeliveryResponse(
                body="",
                outcome="unparseable",
                detail=f"result-set exceeded capture_max_rows={self._capture_max_rows}",
            )
        try:
            cols = [d[0] for d in cur.description]
            data = [dict(zip(cols, tuple(row))) for row in rows]  # noqa: B905
            body = json.dumps(data, default=_json_default)
        except Exception as exc:  # noqa: BLE001 - an unserializable column type must NOT fail the write
            # _json_default raises TypeError on a column type it can't encode; serializing must never
            # propagate (it runs pre-commit and would roll back an otherwise-successful write).
            return DeliveryResponse(
                body="",
                outcome="unparseable",
                detail=f"result-set not serializable ({type(exc).__name__})",
            )
        if len(body.encode("utf-8")) > self._capture_max_bytes:
            return DeliveryResponse(
                body="",
                outcome="unparseable",
                detail=f"result-set exceeded capture_max_bytes={self._capture_max_bytes}",
            )
        return DeliveryResponse(body=body, outcome="accepted", detail=f"{len(rows)} row(s)")

    async def _capture_merged(self, cur: Any) -> DeliveryResponse:
        """Capture a stored-proc call's OUT parameters + scalar RETURN value (BACKLOG #67, ADR 0013
        amendment).

        A proc can emit data result-set(s) **and** a trailing readback SELECT of its OUT/return values
        (``DECLARE @rv INT; EXEC @rv = dbo.proc :mrn; SELECT @rv AS status;``), so this walks EVERY
        result set (``cursor.nextset()``) and merges each set's rows into one bounded JSON body — reading
        only the first set (as :meth:`_capture` does) would drop the OUT/return values. Read pre-commit
        from the same cursor, so it is re-run-stable to the same degree as the write's idempotency (see
        the atomicity caveat for a proc that COMMIT/ROLLBACKs internally). Bounded by
        ``capture_max_rows``/``capture_max_bytes`` like the single-set path.

        A capture problem never un-succeeds the write: it degrades to ``no_reply``/``unparseable``
        with an empty body. A driver error from a fetch (:func:`_fetch_result_set`) or from
        ``nextset()`` (:func:`_next_result_set`), where a later statement's error surfaces,
        propagates (BACKLOG #5714)."""
        merged: list[dict[str, Any]] = []
        spoiled: str | None = None  # why the capture is unparseable, once it is
        advance = getattr(cur, "nextset", None)
        while True:
            if spoiled is None:
                try:
                    rows = await _fetch_result_set(cur)
                except _ResultUnreadable as exc:
                    spoiled, rows = f"result-set not readable ({exc})", None
                if rows:
                    try:
                        cols = [d[0] for d in cur.description]
                        merged.extend(dict(zip(cols, tuple(row))) for row in rows)  # noqa: B905
                    except Exception:  # noqa: BLE001 - malformed description → skip this set, keep the write
                        pass
                    if len(merged) > self._capture_max_rows:
                        spoiled = f"result-set exceeded capture_max_rows={self._capture_max_rows}"
            # Once spoiled the walk still advances, fetching nothing (nextset() discards the rows in
            # the driver), so an error a later statement raises still reaches send() rather than
            # being left unread under the commit.
            if advance is None or not await _next_result_set(advance):
                break  # no nextset() (a single-set driver/cursor), or the last set
        if spoiled is not None:
            return DeliveryResponse(body="", outcome="unparseable", detail=spoiled)
        if not merged:
            return DeliveryResponse(
                body="", outcome="no_reply", detail="no OUT params / return value"
            )
        try:
            body = json.dumps(merged, default=_json_default)
        except Exception as exc:  # noqa: BLE001 - an unserializable column type must NOT fail the write
            return DeliveryResponse(
                body="",
                outcome="unparseable",
                detail=f"result-set not serializable ({type(exc).__name__})",
            )
        if len(body.encode("utf-8")) > self._capture_max_bytes:
            return DeliveryResponse(
                body="",
                outcome="unparseable",
                detail=f"result-set exceeded capture_max_bytes={self._capture_max_bytes}",
            )
        return DeliveryResponse(body=body, outcome="accepted", detail=f"{len(merged)} row(s)")

    async def test_connection(self) -> None:
        await _probe_db(self._get_pool, timeout=self._acquire_timeout)

    async def aclose(self) -> None:
        """Close the pool. It waits for an in-flight send, as before, but not for a connection a
        cancelled send's statement still holds, bounded only by ``statement_timeout`` (BACKLOG #2394,
        :func:`_close_pool_bounded`)."""
        if self._pool is not None:
            await _close_pool_bounded(self._pool, "DATABASE destination")
            self._pool = None


#: How many rows that cannot become a body ONE poll will step past before it stops fetching and defers the rest
#: (BACKLOG #1662). A flat number rather than a multiple of ``poll_max_rows``, so it holds for a
#: ceiling of 1 as well as the shipped 500: one poll pulls at most ``poll_max_rows + 64`` rows out of
#: the driver, and logs at most 64 skip lines, which is already fewer than the 500 the shipped code
#: could log for one misconfigured column.
#:
#: **A stop rule re-creates the starvation it was written against whenever the poison run is longer
#: than the bound**, so the bound alone is not the answer and is not asked to be: the dominant case,
#: a ``body_column`` that names no selected column, is caught once per poll before any row is read,
#: and never reaches this budget at all, nor does a codec fault that is no conversion failure, which
#: ends the poll. What is left here is per-row (an undecodable BLOB, an unserializable column type, a
#: body the configured ``encoding`` cannot carry), where a run of more than 64 in front of the good rows means a
#: table one poll cannot repair — and the operator gets 64 ``row_undecodable`` events saying so.
_MAX_SKIPPED_ROWS_PER_POLL = 64

#: How long a cancelled DatabaseSource.stop() lets a row's hand-off and mark finish before it cuts
#: them (BACKLOG #1620). It bounds the cancel; a step that outlasts it is hung and is cut, and its
#: row re-emits as the at-least-once duplicate a failed mark already makes.
_ROW_STEP_GRACE_S = 2.0
#: How long a DatabaseSource.stop() waits for the poll task it cut to finish, after a cancel
#: (BACKLOG #1620) or after an ordinary stop's grace (BACKLOG #4685). A cut task can still be held
#: by a driver call on an executor thread, such as a cursor close behind a hung statement; stop()
#: then returns with the task still referenced, so the next stop() joins it before closing the pool
#: under it.
_CUT_JOIN_TIMEOUT_S = 2.0
#: How long a pool close waits once it has a reason to stop waiting (:func:`_close_pool_bounded`).
#: A pool waits for every connection in use to come back, so one a hung driver call holds would make
#: it wait forever. A cancelled DatabaseSource.stop() waits this long whatever its pool holds
#: (BACKLOG #1620), and so does an ordinary one that cut its poll task (BACKLOG #4685). Every other
#: close of a DATABASE pool, the source's other ordinary stops, the destination's, the db_lookup
#: executor's and a DatabaseRef sync's teardown, waits this long only
#: while a connection is held back behind a cancelled borrow (BACKLOG #2394), and otherwise waits
#: for its in-flight calls without a bound.
_POOL_CLOSE_TIMEOUT_S = 2.0
#: How often the row grace re-reads leadership, so a demotion during it ends it (BACKLOG #1620).
_LEADER_RECHECK_S = 0.05


class _PolledBatch(NamedTuple):
    """What one poll took from ``poll_statement``.

    ``rows`` are ``(record, raw)`` pairs whose body decoded and then encoded in the configured
    ``encoding``, ``raw`` being the bytes the handler gets; ``skipped`` carries one PHI-free reason
    per row that could not become those bytes; ``skip_budget_spent`` says this poll stopped fetching
    early because it hit :data:`_MAX_SKIPPED_ROWS_PER_POLL`. Reasons are carried out rather than
    reported in place so the pool connection is released before anything is logged or emitted."""

    rows: list[tuple[dict[str, Any], bytes]]
    skipped: list[str]
    skip_budget_spent: bool


def _read_only_poll_refusal(statement: str, *, dialect: str = "sqlserver") -> str | None:
    """Why a DATABASE source ``poll_statement`` is refused, or None when it passes (BACKLOG #2178).

    The poll runs on the autocommit pool, so a write in it commits at execute, before any row reaches
    the handler. A poll that claims rows, such as ``UPDATE ... RETURNING``, would mark every row it
    matches, but :meth:`DatabaseSource._select` hands off at most ``poll_max_rows`` of them, so the
    rows past the ceiling would be marked and never ingested, and so would at least a row whose
    handler failed, the rows behind it when a ``mark_statement`` is set
    (:meth:`DatabaseSource._poll_once` then stops the batch there, BACKLOG #4921) and the rows a
    stop leaves behind. That is accept-and-drop. Only the per-row
    ``mark_statement``, run after the handler returns, may mark a row.

    The test is :func:`_require_read_only`, the one ``db_lookup`` uses, applied whatever
    ``poll_max_rows`` is; its docstring says what it refuses. ``dialect`` is the poll's own, so a
    ``generic`` poll admits MySQL's scalar ``INSERT(...)``/``TRUNCATE(...)``, which ``db_lookup``,
    always on the SQL Server preset, refuses, and is also scanned with MySQL's comment model. A locking ``FOR UPDATE`` read is refused
    with the rest (``UPDATE`` is a keyword), and on this autocommit connection its lock ends with the
    statement, so refusing it loses nothing. **It reads the statement's shape only**, so at least a
    ``SELECT`` that calls a function which writes, and a T-SQL second statement with no ``;`` whose
    verb is not in :data:`_SQL_WRITE_KEYWORDS`, pass it. With a ``mark_statement`` the login must be
    able to write, so it cannot backstop the poll; a feed with no mark can use a read-only login.

    ``DatabasePoll`` tests a literal statement when declared, so ``messagefoundry check`` refuses it
    without a build; ``DatabaseSource`` tests every statement, an ``env()`` value included, at
    construction. The text is the fixed refusal vocabulary, never the statement. It is returned, not
    raised, so each caller raises its own type with no ``DbLookupError`` chain."""
    try:
        _require_read_only(statement, subject="DATABASE source poll_statement", dialect=dialect)
    except DbLookupError as exc:
        return (
            f"{exc}. A poll must only read: it runs on an autocommit connection, so a write in it, "
            "such as UPDATE ... RETURNING or OUTPUT, would commit before any row is handed off, "
            "and at least the rows it marked past poll_max_rows, a row whose hand-off failed, "
            "and the rows left behind a stop would never be ingested. Poll with a SELECT and mark "
            "each handled row with mark_statement. A stored-procedure poll (EXEC, {CALL ...}) is "
            "refused even when the procedure only reads, because this test cannot see its body. "
            "At least a second statement and a FOR UPDATE locking read (whose lock ends with the "
            "statement here) are refused too"
        )
    return None


class DatabaseSource(SourceConnector):
    """Poll a SQL table on an interval, hand each row to the pipeline handler, then mark it processed.

    The File source's *process-then-mark-done* shape (at-least-once), with a query instead of a
    directory: a cooperatively-cancellable background loop runs the operator-declared ``poll_statement``
    (a read-only ``SELECT`` of the next batch; at least a poll of a writing shape is refused at
    construction, BACKLOG #2178, but not every writing poll: at least a ``SELECT`` that calls a
    function which writes, and a T-SQL second statement with no ``;`` whose verb the test does not
    list, pass, see :func:`_read_only_poll_refusal`), hands each row to the
    handler as a body, and — **only after the handler returns** — runs the optional
    ``mark_statement`` (an ``UPDATE``/``DELETE`` bound from that row's columns) so the row isn't
    re-read. A crash before the mark re-emits the row next poll
    (at-least-once); the downstream pipeline must tolerate duplicates. Poll errors are logged-not-fatal
    (a bad poll never kills the poller, mirroring the File source).

    **Body shape (payload-agnostic ingress, ADR 0004).** With ``body_column`` set, the body is that one
    column's value verbatim (e.g. a queue column holding an HL7 message → pair with ``content_type``
    ``hl7v2`` and it flows through the full HL7 path); unset, the body is the whole row as a JSON object
    ``{column: value}`` (pair with ``content_type=json`` so the Handler can ``.json()`` it).

    **Under ``[cluster].enabled`` (multi-node)** this source is leader-gated (only the leader polls,
    Track B Step 4b) — but unlike the File/RemoteFile sources, where the engine owns the atomic rename
    that bounds the leadership-transition duplicate window, the engine can't enforce row claim/mark
    atomicity here: it's on the operator's SQL. The claim is ``mark_statement``, run per row after the
    handler returns, so a row both nodes read in the brief transition window is a duplicate, the same
    at-least-once class as a crash mid-poll, and not a loss, **provided** ``poll_statement`` writes
    nothing and ``mark_statement`` marks only the row it was bound from. A poll that claims rows as
    it reads them can lose a row it claimed and never handed off. ``poll_statement`` must not claim; see
    :func:`_read_only_poll_refusal`.
    """

    polls_shared_resource = True  # a DB table is a shared external resource — leader-gate it

    def __init__(self, config: Source) -> None:
        s = config.settings
        # `database` is required only for the SQL Server preset; the generic ODBC dialect (#66) may omit it.
        self._dialect = str(s.get("dialect", "sqlserver")).lower()
        required = (
            ("server", "poll_statement")
            if self._dialect == "generic"
            else ("server", "database", "poll_statement")
        )
        for req in required:
            if not s.get(req):
                raise ValueError(f"DATABASE source requires a {req!r} setting")
        # Before the hop is built: a refused poll must not leave a hop-crossing audit line behind.
        refusal = _read_only_poll_refusal(str(s["poll_statement"]), dialect=self._dialect)
        if refusal is not None:
            raise ValueError(refusal)
        # Per-connection insecure-hop attestation (#200): the customer-DB poll link rides the same
        # verify-off refusal as the destination (a read still crosses the wire).
        self._dsn, _ = _build_connection(
            s,
            attested=config.tls_hop_attested,
            connection=None if config.name is None else inbound_record_name(config.name),
        )  # fail fast on a weakened-TLS / bad-auth / bad-generic config
        # BACKLOG #1178: the poll link dials OUT on the same generic-dialect hop the destination does,
        # with the same credential in the same DSN, so it is gated identically. Construction only —
        # there is no per-payload byte crossing here to backstop, and `_run` swallows-and-retries a poll
        # failure, so raising per tick would produce log noise rather than a second control. `Source`
        # carries no `cleartext_accepted`, so an inbound's only per-connection relaxation is the
        # attestation.
        self._cleartext_guard = generic_cleartext_hop_guard(
            s,
            cell="DATABASE inbound poll",
            attested=config.tls_hop_attested,
            attested_reason=config.tls_hop_attested_reason,
            connection=None if config.name is None else inbound_record_name(config.name),
        )
        if self._cleartext_guard is not None:
            self._cleartext_guard.enforce_construction()
        self._poll_sql = str(s["poll_statement"])
        # vault BACKLOG #3090 step 7: each pool connect re-checks the sslca, as the lane check does.
        self._connect_check = _sslca_connect_check("inbound", config.name, s)
        mark = s.get("mark_statement")
        # mark_statement is optional (a read-only/idempotent feed may omit it); its :name params bind
        # from the polled row's columns, reusing the destination's named-parameter translation.
        self._mark_sql: str | None
        self._mark_sql, self._mark_names = _parse_named_params(str(mark)) if mark else (None, [])
        self._body_column: str | None = s.get("body_column") or None
        self._poll_seconds = poll_interval(s, default=5.0, transport="DATABASE source")
        # Per-tick row ceiling, SHIPPED ON (DEFAULT_MAX_ITEMS_PER_POLL — the number and the reason a
        # poll source may default this on are stated once, in transports/base.py). Caps how many rows
        # ONE poll takes from poll_statement's result set; the rest stay in the table and the next poll
        # takes them. None/0 (in any spelling) disables the cap, matching the file sources' knobs.
        self._poll_max_rows: int | None = resolve_poll_ceiling(
            s.get("poll_max_rows", DEFAULT_MAX_ITEMS_PER_POLL),
            knob="poll_max_rows",
            transport="DATABASE source",
        )
        self._encoding: str = declared_encoding(s.get("encoding"))
        # Refused here, when the source is built, by the probe config load uses (BACKLOG #2431). Each
        # polled row is encoded with this name, so an unusable one would otherwise surface per row.
        # Config load refuses an env() inbound encoding and a literal naming no codec (BACKLOG #2431),
        # so this is a backstop for a graph built past load.
        if not _is_text_codec(self._encoding):
            raise ValueError("DATABASE source 'encoding' names no usable text codec")
        label = f"DATABASE connection {None if config.name is None else inbound_record_name(config.name)!r}"
        self._login_timeout = _login_timeout(s, label)
        self._statement_timeout = _statement_timeout(s, label)  # BACKLOG #5756
        self._pool_max = count_setting(
            s.get("pool_max", 5), knob="pool_max", transport="DATABASE source"
        )
        self._acquire_timeout = float_setting(
            s.get("acquire_timeout", _DEFAULT_DB_ACQUIRE_TIMEOUT),
            knob="acquire_timeout",
            transport="DATABASE source",
        )
        self._pool: Any = None
        self._pool_lock = asyncio.Lock()
        self._handler: InboundHandler | None = None
        # Leader-gate (Track B Step 4b): when set, the poll table (a shared external resource) is
        # polled/marked only while the gate returns True, so in a cluster exactly one node ingests
        # its rows. None = always poll (single-node / direct callers / tests) — byte-identical.
        self._leader_gate: Callable[[], bool] | None = None
        self._skipping = False  # whether the last tick was gated out (for a single transition log)
        # Whether this run of full polls with no mark_statement has already been warned about.
        self._unmarked_ceiling_warned = False
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        # The poll task inside a row's hand-off and mark; a cancelled stop() gives it a grace.
        self._row_step_task: asyncio.Task[Any] | None = None
        # The poll task inside a hand-off, which an ordinary stop() never cuts (BACKLOG #4685).
        self._stop_guard = PollStopGuard()

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        self._handler = handler
        self._leader_gate = leader_gate
        self._stop.clear()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        """Stop polling and close the pool.

        **A cancelled stop() lets a row's hand-off and mark finish first, for a bounded time**
        (BACKLOG #1620, ADR 0157 Amendment B). Once the handler has committed a row to the store,
        only the mark keeps it from re-emitting, so cutting the task between the two makes a
        duplicate. So when the cancel lands while the task is inside that step, stop() waits up to
        :data:`_ROW_STEP_GRACE_S` for it: ``_stop`` is set, so the task marks the row and exits at
        its next stop check. A step still running after that is cut, as is one a second cancel
        reaches, including a second cancel coalesced with the first. A cancel anywhere else cuts at
        once. The grace also ends as soon as this node is not the leader, whether it was not when
        the cancel landed or stops being one during the grace, so a demoted node stops waiting on
        writes to the shared poll table (ADR 0157).

        **Every wait after a cancel is bounded.** The cut task is joined for at most
        :data:`_CUT_JOIN_TIMEOUT_S`, and the pool close waits at most :data:`_POOL_CLOSE_TIMEOUT_S`,
        so a driver call hung on a thread cannot hold a cancelled stop(). The pool is closed even
        when the cut task is still running: a connection the task still holds is closed when the
        task releases it, and a close that stops waiting goes on by itself. That task stays
        referenced, and the next stop() joins it. A close failure after a cancel is logged, never
        raised over it.

        **An ordinary stop() gives up on a blocked driver call after** :data:`POLL_STOP_GRACE_S`
        (BACKLOG #4685), as ``FileSource.stop()`` does on a blocked share call. The poll task sees
        ``_stop`` between rows and between polls, so it usually returns at once. At least a select,
        a pool borrow or a mark hung on an unresponsive server is cut after the grace, logged, and
        from then on handled as a cut after a cancel: the join and the pool close are bounded as
        above. A cut ends only the await: a mark already running on its driver thread can still
        commit there. A row whose mark does not commit re-emits on the next start, the duplicate a
        failed mark makes.
        **This bound never cuts a hand-off**; :class:`PollStopGuard` says how long stop() then
        waits. A cancelled stop() can, as above.

        **An ordinary stop() the poll task finished in time waits for the pool as before, unless a
        borrow was cancelled.** It waits for an in-flight call without a bound, but stops at
        :data:`_POOL_CLOSE_TIMEOUT_S` once a connection is held back behind a cancelled borrow
        (BACKLOG #2394), such as a ``test_connection`` probe whose ``SELECT 1`` was cancelled while
        it hung.
        """
        self._stop.set()
        task = self._task
        cut = False
        try:
            if task is not None:
                cut = await self._join_poll(task)
        except (asyncio.CancelledError, Exception):
            await self._finish_stop(task, interrupted=True)
            raise
        await self._finish_stop(task, interrupted=cut)

    async def _finish_stop(self, task: asyncio.Task[None] | None, *, interrupted: bool) -> None:
        """Clear a finished poll task, log its fault, and close the pool, bounded if interrupted."""
        fault: BaseException | None = None
        if task is not None and task.done():
            # A faulted poll task must not re-raise here — stop() runs during reload quiesce,
            # outside its rollback (mirrors the File source). It is logged instead, once, by the
            # stop() that clears it; reading it in every stop() keeps it from going unretrieved.
            done_fault = None if task.cancelled() else task.exception()
            if self._task is task:
                self._task = None
                fault = done_fault
        # False when a later start() made a new poll task: the pool is now that task's.
        owns_pool = task is None or self._task is None or self._task is task
        try:
            if fault is not None:
                try:
                    logger.warning(
                        "DATABASE source poll task failed: %s", _credential_free_cause(fault)
                    )
                except Exception as failure:  # noqa: BLE001 - a fixed line in its place
                    try:
                        logger.warning(
                            "DATABASE source poll task failed: %s [message withheld: %s while "
                            "rendering it]",
                            type(fault).__name__,
                            type(failure).__name__,
                        )
                    except Exception:
                        # Logging itself is failing. Under a cancel it must not replace the
                        # CancelledError stop() re-raises, as a close failure does not.
                        if not interrupted:
                            raise
        finally:
            # The pool closes whatever the log line did: stop() runs during reload quiesce.
            if owns_pool:
                try:
                    await self.aclose(timeout=_POOL_CLOSE_TIMEOUT_S if interrupted else None)
                except Exception as exc:
                    if not interrupted:
                        raise
                    logger.warning(
                        "DATABASE source pool close failed after a cancel or a cut: %s",
                        _safe_db_error(exc),
                    )

    async def _join_poll(self, task: asyncio.Task[None]) -> bool:
        """Wait for the poll task, bounded outside a hand-off; on a cancel, apply stop()'s row-step
        grace, then cut and join. Returns whether an ordinary stop() gave up on the task and cut it."""
        current = asyncio.current_task()
        # Read before the wait, so a cancel this task already carried does not count as a second.
        before = current.cancelling() if current is not None else 0
        try:
            # A cancelled join leaves the task alone, so the arm below decides.
            if await self._stop_guard.join(task, POLL_STOP_GRACE_S):
                return False
        except asyncio.CancelledError:
            try:
                again = current is not None and current.cancelling() - before > 1
                if self._row_step_task is task and not again:
                    await self._row_grace(task)
            finally:
                await self._cut(task, "a cancelled stop()")
            raise
        logger.warning(
            "DATABASE source poll task did not stop within %.1fs, most likely a driver call "
            "blocked on an unresponsive server; cancelled it. A row it had handed off whose mark "
            "does not then commit re-emits on the next start.",
            POLL_STOP_GRACE_S,
        )
        await self._cut(task, "an ordinary stop()")
        return True

    async def _cut(self, task: asyncio.Task[None], by: str) -> None:
        """Cancel the poll task and join it for at most :data:`_CUT_JOIN_TIMEOUT_S`."""
        task.cancel()  # a no-op once the task has finished
        if self._row_step_task is task:
            # Cut: a later cancelled stop() must not grant this task a grace again while it only
            # finishes a cursor close.
            self._row_step_task = None
        # wait, not gather: a further cancel is not forwarded into the task, and the timeout bounds
        # a task a driver call holds.
        await asyncio.wait({task}, timeout=_CUT_JOIN_TIMEOUT_S)
        if not task.done():
            logger.warning(
                "DATABASE source poll task still running %.1fs after %s cut it; it stays "
                "registered and the next stop() joins it",
                _CUT_JOIN_TIMEOUT_S,
                by,
            )

    async def _row_grace(self, task: asyncio.Task[None]) -> None:
        """Wait up to :data:`_ROW_STEP_GRACE_S` for the row step, while this node leads.

        Leadership is re-read every :data:`_LEADER_RECHECK_S`, so a demotion during the grace ends
        it within that interval."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _ROW_STEP_GRACE_S
        while not task.done() and self._leads_or_cut():
            left = deadline - loop.time()
            if left <= 0:
                return
            await asyncio.wait({task}, timeout=min(left, _LEADER_RECHECK_S))

    def _leads_or_cut(self) -> bool:
        """:meth:`_leads` for the row grace: a gate that raises ends the grace rather than
        replacing the cancel stop() is handling."""
        try:
            return self._leads()
        except Exception as exc:  # noqa: BLE001 - the cancel in flight is the outcome that matters
            logger.warning(
                "DATABASE source leader gate failed; cutting the row step: %s", _safe_db_error(exc)
            )
            return False

    async def _get_pool(self) -> Any:
        if self._pool is not None:
            return self._pool
        async with self._pool_lock:
            if self._pool is None:
                # autocommit: each mark is its own committed statement, giving per-row mark durability.
                self._pool = _bound_statements(
                    await _make_pool(
                        self._dsn,
                        self._pool_max,
                        autocommit=True,
                        login_timeout=self._login_timeout,
                        connect_check=self._connect_check,
                    ),
                    self._statement_timeout,
                )
        return self._pool

    async def _run(self) -> None:
        while not self._stop.is_set():
            try:
                # BACKLOG #290 slice 2: a paused engine skips the whole tick, so poll_statement does
                # not run and no row is selected or marked; the rows wait in the table.
                if intake_open(self.intake_gate) and self._may_poll():
                    await self._poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # A poll error (connection drop, a bad poll_statement, a codec fault) must
                # NOT kill the poller — that would silently stop the connection from receiving while it
                # still reports running. Log and retry on the next interval (mirrors the File source).
                # Not logger.exception: its traceback ends in the driver's text, which quotes the
                # offending value, such as a 245 conversion error naming the column value it could not
                # convert. The frames are kept and each exception line is _poll_log_line's (#1661),
                # which also withholds a no-SQLSTATE error's text, as a DSN can sit in it (#5348).
                logger.error(
                    "DATABASE source poll failed; retrying next interval",
                    exc_info=_safe_db_exc_info(exc),
                )
            try:  # noqa: SIM105
                await asyncio.wait_for(self._stop.wait(), self._poll_seconds)
            except TimeoutError:
                pass  # poll interval elapsed; poll again

    def _leads(self) -> bool:
        """Whether this node may touch the shared poll table: no gate, or the gate says leader."""
        return self._leader_gate is None or self._leader_gate()

    def _may_poll(self) -> bool:
        """Whether this tick may run poll_statement (and mark rows). False on a follower (leader-
        gated, Step 4b): a non-leader must NOT execute poll_statement or mark any rows, since the
        table is shared and two nodes polling it would duplicate intake. The loop still ticks, so a
        node that becomes leader polls on its next tick (reactive-by-polling, no restart). When the
        gate is None or True, behaves exactly as before. Logged once on each transition (never per
        skipped tick — that would spam a follower's log every poll interval)."""
        if self._leads():
            if self._skipping:
                self._skipping = False
                logger.debug("DATABASE source resuming polling (now leader)")
            return True
        if not self._skipping:
            self._skipping = True
            logger.debug("DATABASE source skipping polling (not leader; another node ingests it)")
        return False

    async def _emit_event(self, kind: str, *, reason: str | None = None) -> None:
        """Fire one connection event (ADR 0021) to the runner-injected sink, **fail-soft**: an event
        problem must never wedge the poll loop (pure observer). No-op when the sink is unset — capture
        off, or a direct caller / test — so that path stays byte-identical.

        No ``peer_host``: a poll source dials OUT to an operator-configured server, so there is no
        peer address to report and the column stays ``NULL``, unlike the listen sources."""
        sink = self.on_connection_event
        if sink is None:
            return
        try:
            await sink(kind, None, reason)
        except Exception as exc:  # noqa: BLE001 - observer only; a capture bug can't stop ingest
            logger.warning("DATABASE connection-event emit failed: %s", _safe_db_error(exc))

    async def _poll_once(self) -> None:
        assert self._handler is not None
        batch = await self._select()
        for reason in batch.skipped:
            # A row that cannot become a body is skipped, and the shipped code said so ONLY to the
            # logger — no handler call, no mark, no store row, no event — so an operator watching the
            # console saw a silent connection (BACKLOG #1662). The event is the visibility half.
            #
            # It is still NOT marked, and that stays deliberate: mark_statement is an operator-authored
            # UPDATE, so marking a row that never became a message would record data DONE that was
            # never ingested. There is no store disposition to record either — a row the source could
            # not read was never a received message, the same reading the file sources apply to an
            # oversize or unscannable drop.
            logger.error("DATABASE source: %s; skipping row", reason)
            await self._emit_event("row_undecodable", reason=reason)
        if batch.skip_budget_spent:
            logger.error(
                "DATABASE source skipped %d rows it could not turn into a body in one poll and "
                "stopped fetching; the rest of the result set is deferred to the next poll (nothing "
                "dropped or marked)",
                len(batch.skipped),
            )
        me = asyncio.current_task()
        for record, raw in batch.rows:
            if self._stop.is_set():
                break  # shutting down — leave the rest unmarked for the next start (at-least-once)
            # A cancelled stop() gives the hand-off and mark a grace. Keyed by task, so a cut task
            # unwinding late cannot clear the flag of a task a later start() made.
            self._row_step_task = me
            try:
                go_on = await self._ingest_row(record, raw)
            finally:
                if self._row_step_task is me:
                    self._row_step_task = None
            if not go_on:
                # BACKLOG #4921. Stop at the first handler failure: no later row of this poll is
                # handed off or marked. A high-water-mark mark_statement would otherwise run on the
                # next row and move the cursor past the failed one, which the next poll would then
                # never select. That holds only while poll_statement returns rows in cursor order
                # over a unique cursor column; an earlier row with a higher or equal key has
                # already moved the cursor. The failed row and
                # every row behind it wait for the next poll, so a row that fails every time holds
                # back the rows behind it (head-of-line). With no mark_statement no mark can move
                # past the failed row, so stopping would not make it any likelier to be read again,
                # and the batch goes on.
                break

    async def _ingest_row(self, record: dict[str, Any], raw: bytes) -> bool:
        """Hand one row's encoded body to the pipeline, then mark the row. Returns whether the batch
        goes on: False only when the handler raised and a ``mark_statement`` is set; True when the
        row was handed off, whether or not its mark then failed. A body the configured ``encoding``
        cannot carry never gets here: :meth:`_select` skips it as it skips an undecodable row. A
        cancelled stop() lets this step run for up to :data:`_ROW_STEP_GRACE_S` before it cuts it,
        so the step is NOT atomic under shutdown."""
        assert self._handler is not None
        try:
            with self._stop_guard.store_call():  # an ordinary stop() never cuts it (#4685)
                await self._handler(raw)
        except Exception as exc:
            # The handler records every message-level outcome itself (parse/route → ERROR) and
            # returns, so an exception here is usually an infrastructure failure (the durable store
            # write failed), but it can be row-specific too, such as SQL Server's 2628 truncation in
            # the store write. Leave the row UNMARKED so the next poll re-emits it (at-least-once) —
            # marking it now would drop a received-but-unrecorded message (mirrors the File source's
            # M-15). The event makes the stall visible when the row fails every time (#4921).
            # _safe_db_error: on a server store the handler's write is itself a driver call, and a
            # rejection quotes the value it refused, as SQL Server's 2628 truncation and asyncpg's
            # DETAIL line do (#1661).
            reason = _safe_db_error(exc)
            stops = self._mark_sql is not None
            outcome = "row left unmarked and poll stopped" if stops else "row left unmarked"
            logger.warning(
                "DATABASE source handler failed (%s, will retry next poll): %s", outcome, reason
            )
            # The fixed outcome leads, so the store's bound on a reason cuts the error text, never it.
            await self._emit_event("handler_error", reason=f"{outcome}: {reason}")
            return not stops
        try:
            await self._mark(record)
        except Exception as exc:
            # The handler already ingested the message; a mark failure means the row re-emits next
            # poll (a duplicate — at-least-once). Log and move on rather than abort the batch tail.
            # Not safe_exc: a mark is an UPDATE bound from the row's own columns, so the driver's
            # rejection text quotes the bound value straight back, and safe_exc is measured to
            # keep a partial copy of it (BACKLOG #1661). Credential-free, not only _safe_db_error:
            # the mark's borrow can open a connection, and a connect error with no SQLSTATE can
            # carry DSN attributes (#5348).
            logger.warning(
                "DATABASE source mark failed (row will re-emit, a duplicate): %s",
                _credential_free_cause(exc),
            )
        return True

    async def _select(self) -> _PolledBatch:
        """Run ``poll_statement``, turn each row into the bytes the handler gets, and return the rows
        that made them (at most ``poll_max_rows``) plus a PHI-free reason per row that could not. The
        connection is released before the rows are handed to the (possibly slow) handler, so a batch
        never holds a pool connection hostage to downstream store I/O.

        **Decoding and encoding happen HERE, under the open cursor, and that is what lets the ceiling
        count rows that produced something** (BACKLOG #1662). ``_body`` is pure, synchronous and
        cheap — a dict lookup or a ``json.dumps``, then ``str.encode`` — so running it at the fetch
        costs little and means a row the source cannot read, or whose body
        the configured ``encoding`` cannot carry (BACKLOG #4921), is replaced rather than spending a
        ceiling slot on nothing, and counts against the same skip budget. The shipped code
        charged the ceiling at the fetch and skipped the row afterwards, so one undecodable row sorting
        first starved a ``poll_max_rows=1`` feed forever: three polls handled nothing and the good row
        behind it was never reached.

        **The ceiling is still charged at the FETCH, not after it**, and the memory contract it exists
        for is intact: each fetch asks only for what is still missing, so one poll pulls at most
        ``poll_max_rows`` plus :data:`_MAX_SKIPPED_ROWS_PER_POLL` rows out of the driver, never the
        whole result set. This is **not** the file sources' rule and must not be described as parity
        with them: they charge on COMPLETION and can afford to, because a directory listing is already
        in hand, while here the point of the ceiling is that the rest of the result set never leaves
        the driver. What is shared is the reason behind it, which the file source states as *a budget
        can only be charged by something that makes progress*.

        **Undecodable rows are bounded two ways, and the bound is why this is not a log flood.** The
        dominant ``_body`` failure is static — ``body_column`` naming a column ``poll_statement`` does
        not select fails EVERY row — so that one is checked ONCE per poll against the cursor's own
        description and returns immediately with a single reason, where the shipped code logged once
        per row up to the ceiling. Everything else (an undecodable BLOB, an unserializable column type)
        is per-row: it is skipped and replaced, up to :data:`_MAX_SKIPPED_ROWS_PER_POLL`, after which
        this poll stops fetching and leaves the rest for the next one.

        Rows not taken are untouched in the table, so the next poll re-runs ``poll_statement`` and takes
        the next batch; nothing is dropped, errored or marked. Progress depends on the ``mark_statement``
        removing a handled row from ``poll_statement``'s own predicate, which is the shape this connector
        already documents and requires — without a mark the same rows re-emit every poll, ceiling or no
        ceiling, and the rows past a full ceiling are not reached at all, so that case logs a WARNING
        once per run of full polls rather than the deferral line. "Untouched" holds only while
        ``poll_statement`` does not write (:func:`_read_only_poll_refusal` says what is refused).

        A falsy ``poll_max_rows`` disables the ceiling and restores the unbounded ``fetchall``; the skip
        budget still applies there, bounding this poll's log and event volume the same way."""
        pool = await self._get_pool()
        conn = await _acquire(pool, self._acquire_timeout)
        cur: Any = None
        rows: list[tuple[dict[str, Any], bytes]] = []
        skipped: list[str] = []
        budget_spent = False
        ceiling = self._poll_max_rows
        discard = False
        try:
            try:
                cur = await conn.cursor()
            except Exception as exc:
                refused = _cursor_refused(exc, pool, conn)  # BACKLOG #5749, as send() reads it
                if refused is None:
                    raise
                discard = _cursor_refusal_discards(refused)
                raise refused from exc
            await cur.execute(self._poll_sql)
            columns = [d[0] for d in cur.description]
            if self._body_column is not None and self._body_column not in columns:
                # Static: this fails every row in every poll, so say it once and fetch nothing. The
                # reason names the operator's own configured column, never a row value.
                return _PolledBatch(
                    [],
                    [
                        f"body_column {self._body_column!r} is not in the poll_statement result "
                        f"columns"
                    ],
                    False,
                )
            # Only _mark reads a record once its body is made, so the batch need not hold the body
            # twice, once in the record and once as raw, unless the mark binds that column.
            drop_body = self._body_column
            if drop_body is not None and drop_body in self._mark_names:
                drop_body = None
            want = 0
            while True:
                if ceiling is None:
                    batch = list(await cur.fetchall())
                else:
                    # Exactly what is still missing, NOT ceiling+1. The +1 probe is the usual idiom
                    # for "is there more?", and it is wrong here: this connector's rows can carry a
                    # message BODY (`body_column`), so the probe row would marshal a whole payload out
                    # of the driver and discard it on every poll — hundreds of KB every `poll_seconds`
                    # to decide one word in a log line. A full batch is the signal instead: it means
                    # the ceiling bound this poll, and cannot distinguish "exactly N remained" from
                    # "more remain", which is why the message says at least rather than naming a
                    # remainder.
                    want = ceiling - len(rows)
                    batch = list(await cur.fetchmany(want))
                for row in batch:
                    record = dict(zip(columns, row))  # noqa: B905
                    try:
                        raw = self._body(record)
                    except (ValueError, TypeError) as exc:
                        skipped.append(safe_exc(exc))
                        if len(skipped) >= _MAX_SKIPPED_ROWS_PER_POLL:
                            budget_spent = True
                            break
                        continue
                    if drop_body is not None:
                        del record[drop_body]
                    rows.append((record, raw))
                if ceiling is None or budget_spent or len(batch) < want or len(rows) >= ceiling:
                    # A short batch means the driver is out of rows, so there is nothing to top up
                    # with — the ONLY reason to fetch again is a skip, and then only for the shortfall.
                    break
            if ceiling is None or len(rows) < ceiling:
                self._unmarked_ceiling_warned = False  # the run of full polls, if any, is over
            elif self._mark_sql is not None:
                logger.info(
                    "DATABASE source filled poll_max_rows (%s) this poll; any remaining rows are "
                    "left for the next poll (deferred, not dropped)",
                    ceiling,
                )
            elif not self._unmarked_ceiling_warned:
                # With no mark, nothing takes a handled row out of poll_statement's result, so the
                # next poll selects the same first rows again: "deferred" would be false. Once per
                # run of full polls, so a snapshot feed that always fills does not warn every poll.
                self._unmarked_ceiling_warned = True
                logger.warning(
                    "DATABASE source filled poll_max_rows (%s) and has no mark_statement, so each "
                    "poll can select the same first rows again and any rows past the ceiling may "
                    "never be reached; add a mark_statement that takes each handled row out of "
                    "poll_statement's result. Do not disable poll_max_rows for this: with no mark, "
                    "every poll would then re-read and re-ingest the whole table, with no bound on "
                    "the rows held in memory. Logged once until a poll returns fewer rows than the "
                    "ceiling",
                    ceiling,
                )
        finally:
            await _close_and_release(pool, conn, cur, discard=discard)
        return _PolledBatch(rows, skipped, budget_spent)

    def _body(self, record: dict[str, Any]) -> bytes:
        """The bytes the handler gets for one row: a single column verbatim (``body_column``) or the
        whole row as JSON, encoded in the configured ``encoding``. A row that cannot become them
        raises ``ValueError`` or ``TypeError``, which :meth:`_select` skips. That includes a body
        the encoding cannot carry (BACKLOG #4921): :meth:`_through_codec` makes each codec failure
        it lists a ``ValueError``."""
        if self._body_column is not None:
            try:
                value = record[self._body_column]
            except KeyError:
                raise ValueError(
                    f"body_column {self._body_column!r} is not in the poll_statement result columns"
                ) from None
            if isinstance(value, (bytes, bytearray)):
                text = self._through_codec(bytes(value).decode)
            else:
                text = value if isinstance(value, str) else str(value)
        else:
            text = json.dumps(record, default=_json_default)
        return self._through_codec(text.encode)

    def _through_codec[T](self, call: Callable[[str], T]) -> T:
        """Run one ``decode`` or ``encode`` in the configured ``encoding``, so that a codec's failure on
        this row reaches :meth:`_select`'s skip with no row value in it (BACKLOG #4921).

        A ``UnicodeError`` goes through as it is: ``safe_exc`` renders it from its attributes, never
        its message. Any other ``ValueError``, and a ``TypeError`` (a codec returning the wrong
        type), becomes a ``ValueError`` of fixed text naming the step and the class, because a
        third-party codec's message can quote the value it refused, and the ``row_undecodable``
        reason never carries a row value. ``_select`` skips both classes, so neither may leave here
        with the codec's message.

        Anything else propagates and ends the poll (CLAUDE.md section 6): a ``LookupError`` is the
        codec name, not the row, so it fails every row alike and is reported once per poll; and a
        ``RuntimeError``, ``MemoryError`` or ``RecursionError`` is a codec's bug or a resource
        fault, not a row it cannot convert."""
        try:
            return call(self._encoding)
        except UnicodeError:
            raise
        except (ValueError, TypeError) as exc:
            failed = type(exc).__name__
        # Raised outside the handler, so neither __cause__ nor __context__ holds the codec's error;
        # ``from None`` would leave it on __context__ (tests/test_from_none_is_not_redaction.py).
        raise ValueError(f"the configured encoding could not {call.__name__} the row ({failed})")

    async def _mark(self, record: dict[str, Any]) -> None:
        if self._mark_sql is None:
            return
        try:
            params = tuple(record[n] for n in self._mark_names)
        except KeyError as exc:
            # mark_statement references a column the poll_statement didn't select — a static config
            # error. Log loudly and leave the row unmarked (it re-emits) rather than crash the poller.
            logger.error(
                "DATABASE source mark_statement references unknown column %s; row left unmarked",
                exc,
            )
            return
        pool = await self._get_pool()
        conn = await _acquire(pool, self._acquire_timeout)
        cur: Any = None
        discard = False
        try:
            try:
                cur = await conn.cursor()
            except Exception as exc:
                refused = _cursor_refused(exc, pool, conn)  # BACKLOG #5749, as send() reads it
                if refused is None:
                    raise
                discard = _cursor_refusal_discards(refused)
                raise refused from exc
            await cur.execute(self._mark_sql, params)
        finally:
            await _close_and_release(pool, conn, cur, discard=discard)

    async def test_connection(self) -> None:
        await _probe_db(self._get_pool, timeout=self._acquire_timeout)

    async def aclose(self, *, timeout: float | None = None) -> None:
        """Close the pool, waiting at most ``timeout`` seconds when one is given (BACKLOG #1620).
        With none, it waits without a bound, except that it stops at :data:`_POOL_CLOSE_TIMEOUT_S`
        once a connection is held back behind a cancelled borrow (BACKLOG #2394). Either way the
        wait goes through :func:`_close_pool_bounded`, which never cancels the close.

        With no ``timeout`` the reference is kept until the close succeeds, so a stop() retried
        after a failed close finishes it; it is dropped when the wait stops at the bound, as for a
        bounded close. With one, it is dropped before the wait, so neither a cancel nor the timeout
        leaves this source holding a closing pool. In both cases the next :meth:`_get_pool` then
        opens a fresh pool beside the one still closing."""
        pool = self._pool
        if pool is None:
            return
        if timeout is not None:
            self._pool = None
        await _close_pool_bounded(pool, "DATABASE source", bound=timeout)
        if self._pool is pool:
            self._pool = None


register_destination(ConnectorType.DATABASE, DatabaseDestination)
register_source(ConnectorType.DATABASE, DatabaseSource)


def _bind_lookup_params(
    params: Mapping[str, Any], names: list[str], connection: str
) -> tuple[Any, ...]:
    """Bind a params mapping to the statement's ordered ``:name`` placeholders (positional). A missing
    name is a permanent author error → :class:`DbLookupError` (PHI-free: names the key, never its value)."""
    try:
        return tuple(params[n] for n in names)
    except KeyError as exc:
        raise DbLookupError(f"db_lookup on {connection!r}: missing parameter {exc}") from exc


def _lookup_connect_failure(connection: str, exc: Exception) -> str:
    """The PHI-free message for a lookup that could not open or borrow a connection (BACKLOG #2062).

    Names the connection and the failure's type, plus a driver error's SQLSTATE and native number
    (the :func:`_safe_db_error` rendering), and never quotes the failure's text: a connect error can
    carry DSN attributes, and the DSN holds the server and the credentials. That is why an error with
    no SQLSTATE gets its type alone rather than ``_safe_db_error``'s quoted fallback. The one cause
    named in words is a missing driver, because its type would not tell an operator to install the
    ``[sqlserver]`` extra."""
    prefix = f"db_lookup on {connection!r}: could not open a connection"
    if isinstance(exc, _DriverMissingError):
        return f"{prefix}; the 'sqlserver' extra is not installed"
    return f"{prefix} ({_credential_free_detail(exc)})"


def _credential_free_detail(exc: BaseException) -> str:
    """A driver error's SQLSTATE and native number, or its type alone: never its text, which can
    carry DSN attributes (the rule :func:`_lookup_connect_failure` states). An error whose state
    :func:`_shown_state` does not name takes its type alone, whatever its message's shape, so the
    text never says whether the withheld message had a SQLSTATE's shape (vault BACKLOG #1661)."""
    try:
        named = (state := _log_sqlstate(exc)) is not None and _shown_state(state, exc) is not None
    except Exception:  # noqa: BLE001 - _safe_db_error renders a fault while rendering as a fixed note
        named = True
    return _safe_db_error(exc) if named else type(exc).__name__


#: Row ceiling for one ``db_lookup`` call when its ``DatabaseLookup`` sets no ``max_rows``
#: (BACKLOG #1730). The same number as the poll sources' ``DEFAULT_MAX_ITEMS_PER_POLL``, but a
#: different kind of bound. A poll ceiling DEFERS the rows it does not take, and they wait in the table.
#: This one REFUSES the lookup, so the Handler's message goes to ERROR. It sits well above a lookup that
#: shapes one message, such as a patient's orders or identifiers, and below a result that belongs in a
#: synced ``Reference`` instead. ``DatabaseLookup(max_rows=...)`` moves it; ``0`` removes it.
DEFAULT_DB_LOOKUP_MAX_ROWS = 500


async def fetch_at_most(cur: Any, limit: int) -> tuple[list[Any], bool]:
    """Fetch up to ``limit`` rows from an executed cursor, and say whether the result holds more.

    The one ceiling-at-the-fetch loop, for ``db_lookup`` (BACKLOG #1730) and the ``DatabaseRef`` sync
    (BACKLOG #2617); each caller raises its own refusal on ``True``. It asks the driver for at most
    ``limit + 1`` rows in all, never ``fetchall``, so a result far past the ceiling is judged having
    buffered one row more than it. The +1 row is the only way to tell "exactly ``limit``" from "more".
    It loops because a driver may return fewer rows than asked while more remain. When the answer is
    ``True`` the list holds ``limit + 1`` rows, and the caller must not use them as a result."""
    rows: list[Any] = []
    while len(rows) <= limit:
        batch = list(await cur.fetchmany(limit + 1 - len(rows)))
        if not batch:
            break
        rows.extend(batch)
    return rows, len(rows) > limit


def _lookup_max_rows(value: Any, connection: str) -> int | None:
    """Read one lookup connection's ``max_rows``: a positive ceiling, or ``None`` for the documented
    ``0`` opt-out. Unset (``None``) takes :data:`DEFAULT_DB_LOOKUP_MAX_ROWS`.

    An explicit zero in any spelling is the opt-out; an empty value, and anything else but a whole,
    positive number, is refused at construction, which ``serve`` reaches at
    start and ``messagefoundry check`` reaches in its build leg. The rule is :func:`max_rows_setting`."""
    return max_rows_setting(
        value, label=f"DatabaseLookup {connection!r}", default=DEFAULT_DB_LOOKUP_MAX_ROWS
    )


def max_rows_setting(value: Any, *, label: str, default: int) -> int | None:
    """Read a ``max_rows`` row ceiling: a positive ceiling, or ``None`` for the documented ``0``
    opt-out. Unset (``None``) takes ``default``. Shared by ``DatabaseLookup`` and ``DatabaseRef``
    (BACKLOG #1730, #2617), so the two cannot read one spelling two ways.

    Every value but ``None`` is a cap, read by ``transports.base.positive_cap``, so ``max_rows``
    reads a number as every other ``int`` cap does (PR 2593 review). An explicit zero in any
    spelling (``0``, ``"0"``, ``"0.0"``, ``"0_0"``) turns the ceiling off. **An empty value is the
    one exception:** the ``""`` or blank text a set-but-empty ``env()`` gives is refused, where
    every other cap reads it as off, because this ceiling fails closed (Manager ruling, PR 2593). A
    bool, a fraction, a NaN or an infinity, text such as ``"1e-400"`` that only
    rounds to zero, and a negative are refused; ``count_setting``'s docstring holds that rule. The
    refusals name ``label`` and the setting and withhold the value (BACKLOG #1183, #1796)."""
    if value is None:
        return default
    if isinstance(value, str) and not value.strip():
        # Manager ruling, PR 2593: a set-but-empty env() value is a provisioning slip, and a row
        # ceiling fails closed on one. Every other cap reads it as off; this one refuses it, so an
        # empty variable cannot remove the ceiling. Only an explicit zero turns it off.
        raise ValueError(
            f"{label} max_rows is empty; set a whole number of rows, or 0 for no ceiling"
        )
    return positive_cap(
        value, int, knob="max_rows", transport=label, off_hint="or 0 for no ceiling"
    )


# --- the partner-login role probe (BACKLOG #2617) ---------------------------------------------
class LoginRoleVerdict(str, Enum):  # noqa: UP042 - the repo's str-enum convention (see config.settings)
    """What the role probe of one ``db_lookup`` or ``DatabaseRef`` login found. Four answers, so
    "could not read" never reads as "read, and it is fine"."""

    CLEAN = "clean"  # every role read, and none of them can write or administer
    OVER_GRANTED = "over_granted"  # at least one role read as held that can
    CANNOT_JUDGE = "cannot_judge"  # no over-grant read, but a role went unread
    NOT_RUN = "not_run"  # the probe could not run: no borrow, a failed statement, no row


#: The fixed database roles a read-only partner login may hold and still be clean: reading, and the
#: two ``db_deny*`` roles, which only take access away. Every fixed SERVER role, and every other fixed
#: database role, is a finding: each one writes or administers database-wide or wider.
LOOKUP_LOGIN_READ_ROLES: frozenset[str] = frozenset(
    {"db_datareader", "db_denydatareader", "db_denydatawriter"}
)

#: Both closed role sets in one statement, read by name. Each column answers 1, 0 or NULL.
_LOGIN_ROLE_PROBE_ROLES: tuple[tuple[str, str], ...] = tuple(
    [("server", r) for r in SQLSERVER_FIXED_SERVER_ROLES]
    + [("database", r) for r in SQLSERVER_FIXED_DATABASE_ROLES]
)
_LOGIN_ROLE_PROBE_SQL = "SELECT " + ", ".join(
    f"{'IS_SRVROLEMEMBER' if kind == 'server' else 'IS_ROLEMEMBER'}(?) AS r_{i}"
    for i, (kind, _) in enumerate(_LOGIN_ROLE_PROBE_ROLES)
)
_LOGIN_ROLE_PROBE_PARAMS: tuple[str, ...] = tuple(role for _, role in _LOGIN_ROLE_PROBE_ROLES)


@dataclass(frozen=True, slots=True)
class LoginRoleReading:
    """One role probe's result. ``held`` names each role read as held that a read-only login does
    not need, as ``server role <name>`` or ``database role <name>``. ``unread`` names each role that
    :func:`classify_login_roles` could not read. ``cause`` says why a probe did not run. No field holds a DSN, a credential, a server's error text or a row."""

    verdict: LoginRoleVerdict
    held: tuple[str, ...] = ()
    unread: tuple[str, ...] = ()
    cause: str | None = None


def classify_login_roles(row: Sequence[Any]) -> LoginRoleReading:
    """Judge one row of the role probe (BACKLOG #2617). Pure, so every verdict is unit-testable.

    Read three ways by :func:`~messagefoundry.sqlserver_roles.probed_grant`, the function the SQL
    Server store preflight reads its own login with (BACKLOG #6015): ``1`` held, ``0`` not held, NULL
    **not read**. Only an int or a bool that is 0 or 1 reads, so any other value, such as the text
    ``"1"``, ``1.0`` or ``2``, is not read either. Not even a ``1`` of another type reads as held,
    because a held ``db_denydatawriter`` takes a finding away.
    ``IS_SRVROLEMEMBER`` and ``IS_ROLEMEMBER`` answer NULL for a name that does not resolve for this
    login, and a NULL folded to "not a member" would be a false clean. A role read as held is still
    reported when another is not read. An unread role can hide an over-grant, and an unread
    ``db_denydatawriter`` beside a held ``db_datawriter`` reports that writer as an over-grant
    rather than clearing it, though the deny may have taken it back.

    "Clean" means **no database-wide write role**: none of the classic fixed server roles, and no
    fixed database role but ``db_datareader`` and the two ``db_deny*`` roles. It reads role
    membership only: a permission granted directly at any scope (``INSERT`` on one table,
    ``CONTROL SERVER``), a user-defined role, a ``##MS_...##`` server role or a role in another
    database reads clean (``docs/CONNECTIONS.md`` lists them).
    ``db_datawriter`` held with ``db_denydatawriter`` is not a finding, since the deny takes back the
    table writes that role grants."""
    if len(row) != len(_LOGIN_ROLE_PROBE_ROLES):
        return LoginRoleReading(
            LoginRoleVerdict.NOT_RUN,
            cause=f"the probe returned {len(row)} columns, not {len(_LOGIN_ROLE_PROBE_ROLES)}",
        )
    held: list[tuple[str, str]] = []
    unread: list[str] = []
    for (kind, role), value in zip(_LOGIN_ROLE_PROBE_ROLES, row, strict=True):
        grant = probed_grant(value)
        if grant is None:
            unread.append(f"{kind} role {role}")
        elif grant:
            held.append((kind, role))
    allowed = set(LOOKUP_LOGIN_READ_ROLES)
    if ("database", "db_denydatawriter") in held:
        allowed.add("db_datawriter")
    findings = tuple(
        f"{kind} role {role}" for kind, role in held if kind == "server" or role not in allowed
    )
    if findings:
        verdict = LoginRoleVerdict.OVER_GRANTED
    elif unread:
        verdict = LoginRoleVerdict.CANNOT_JUDGE
    else:
        verdict = LoginRoleVerdict.CLEAN
    return LoginRoleReading(verdict, held=findings, unread=tuple(unread))


def _probe_failure_cause(exc: Exception) -> str:
    """A PHI-free, credential-free cause: the engine's own pool-timeout text, a driver error's
    SQLSTATE and native number, or the type alone. Never a driver message, which can carry DSN
    attributes (the rule :func:`_lookup_connect_failure` states)."""
    return _credential_free_cause(exc)


def _credential_free_cause(exc: BaseException) -> str:
    """The text of an error in :data:`_ENGINE_FIXED_TEXT`, else :func:`_credential_free_detail`
    (BACKLOG #5348).

    Every ``DeliveryError`` and ``NegativeAckError`` this module builds holds fixed text, a
    SQLSTATE and native number, a type name or a setting, never a driver message: at least
    :func:`_connect` and :func:`_probe_db` build theirs with this function. One another module
    raises is printed too, so that is a bound and not a guarantee. Either way the text is
    redacted and cut at :data:`_ENGINE_TEXT_LIMIT` by ``safe_text``, with no type prefix; one
    whose ``str()`` would print a codec error takes :func:`_credential_free_detail` instead,
    and one with no text is named by its type.

    It never raises, as the ``_safe_db_error`` it replaced at the mark-failure log and in
    ``_finish_stop`` never did: an error whose rendering raises is named by its type and a
    fixed note."""
    try:
        if not isinstance(exc, _ENGINE_FIXED_TEXT) or prints_a_codec_error(exc):
            return _credential_free_detail(exc)
        return safe_text(str(exc), limit=_ENGINE_TEXT_LIMIT) or type(exc).__name__
    except Exception as failure:  # noqa: BLE001 - see docstring: its callers are error arms
        return (
            f"{type(exc).__name__} [message withheld: {type(failure).__name__} while rendering it]"
        )


def _log_login_role_reading(reading: LoginRoleReading, label: str) -> None:
    """One log line per probe. Only a clean read is INFO; every other answer WARNS, and none refuses."""
    if reading.verdict is LoginRoleVerdict.CLEAN:
        logger.info(
            "%r: login role probe: none of the classic fixed server roles and no database-wide "
            "write role in this database (role membership only; at least permission grants at "
            "any scope, user-defined roles, ##MS_...## server roles and other databases are not "
            "read)",
            label,
        )
    elif reading.verdict is LoginRoleVerdict.OVER_GRANTED:
        logger.warning(
            "%r: the login this partner hop dials holds %s, which can write or administer beyond "
            "reading; give it SELECT on what it reads and nothing else. Warning only: nothing is "
            "refused%s",
            label,
            ", ".join(reading.held),
            f" (also not read: {', '.join(reading.unread)})" if reading.unread else "",
        )
    elif reading.verdict is LoginRoleVerdict.CANNOT_JUDGE:
        logger.warning(
            "%r: login role probe cannot judge this login: %s read NULL, or a value that is "
            "not an integer 0 or 1. A NULL means the name did not resolve for it, not that it is "
            "not a member. No write role read as held",
            label,
            ", ".join(reading.unread),
        )
    else:
        logger.warning(
            "%r: login role probe did not run (%s); this login's roles are unjudged, and the hop "
            "goes ahead",
            label,
            reading.cause,
        )


async def probe_login_roles(pool: Any, *, label: str, acquire_timeout: float) -> LoginRoleReading:
    """Read the role membership of the login ``pool`` dials, log the answer, and return it (BACKLOG
    #2617). The ``db_lookup`` executor runs it when a connection's pool first opens, and the
    ``DatabaseRef`` sync when a set's pool first opens for its DSN.

    **It never refuses, and never raises an** ``Exception``. An over-granted login warns, and the hop
    goes ahead. A probe that cannot run, because the partner went unreachable after the pool opened,
    the statement failed or no row came back, warns and returns :attr:`LoginRoleVerdict.NOT_RUN`. A
    cancellation is let through.

    The borrow is bounded by ``acquire_timeout``, as a lookup's is. The statement is bounded by the
    pool's ``statement_timeout`` where it set one, as a lookup's pool does (BACKLOG #5756)."""
    reading = await _read_login_roles(pool, acquire_timeout)
    _log_login_role_reading(reading, label)
    return reading


async def _read_login_roles(pool: Any, acquire_timeout: float) -> LoginRoleReading:
    """The probe's read, unlogged. Every failure is a :attr:`LoginRoleVerdict.NOT_RUN` reading."""
    try:
        conn = await _acquire(pool, acquire_timeout)
    except Exception as exc:
        return LoginRoleReading(LoginRoleVerdict.NOT_RUN, cause=_probe_failure_cause(exc))
    cur: Any = None
    lost = False
    try:
        try:
            cur = await conn.cursor()
        except Exception as exc:
            refused = _cursor_refused(exc, pool, conn)
            # BACKLOG #5749: a handle that cannot make a cursor is not lent to the next borrower.
            lost = refused is not None and _cursor_refusal_discards(refused)
            raise
        await cur.execute(_LOGIN_ROLE_PROBE_SQL, _LOGIN_ROLE_PROBE_PARAMS)
        row = await cur.fetchone()
    except Exception as exc:
        # Handled here, so the release below cannot see it (#5748).
        lost = lost or _connection_lost(exc)
        reading = LoginRoleReading(LoginRoleVerdict.NOT_RUN, cause=_probe_failure_cause(exc))
    except BaseException:  # a cancellation: the connection still goes back, then it propagates
        await _close_and_release(pool, conn, cur)
        raise
    else:
        reading = (
            LoginRoleReading(LoginRoleVerdict.NOT_RUN, cause="the probe returned no row")
            if row is None
            else classify_login_roles(tuple(row))
        )
    # Outside a finally, so a release that raises (a pool aclose() is closing, say) cannot escape
    # the never-raises promise; the reading it already holds still stands.
    try:
        await _close_and_release(pool, conn, cur, discard=lost)
    except Exception as exc:
        logger.warning(
            "login role probe: its connection did not go back to the pool cleanly (%s)",
            _credential_free_detail(exc),
        )
    return reading


class DatabaseLookupExecutor:
    """Pooled executor for handler-callable **live** lookups (``db_lookup``, ADR 0010).

    Built by the :class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner` from the graph's
    ``DatabaseLookup`` specs (``env()``-resolved + ``[egress].allowed_db``-checked by the runner). Lazily
    opens one autocommit ``aioodbc`` pool per named connection; :meth:`query` runs on the engine loop,
    while ``db_lookup`` bridges to it from the handler's worker thread via ``run_coroutine_threadsafe``.
    Reuses the DATABASE connector's DSN build / named-parameter translation / SQLSTATE extraction.

    **Read-only here is a statement test, not read-only authority, and the difference is load-bearing.**
    Two layers sit in front of a lookup: :func:`_require_read_only` refuses a statement that does not
    open with SELECT/WITH or that carries a write/EXEC keyword or a chained statement, and the pool DSN
    carries ``ApplicationIntent=ReadOnly`` (``_build_dsn(read_only=True)``). Neither is authority.
    :func:`_build_dsn` says which servers act on ApplicationIntent and how; it grants no authority
    anywhere. Pools here are opened **autocommit**, so a write that
    got past the statement test would commit rather than be rolled back. What actually bounds this connection is the
    privilege of the account it dials, which only the operator can set — see ``docs/CONNECTIONS.md``
    (BACKLOG #1574). The engine can detect a role-level over-grant, and does: when a connection's
    pool first opens, :func:`probe_login_roles` reads the login's fixed-role membership and warns on
    a database-wide write role, without refusing (BACKLOG #2617). ADR 0010's *Scope* consequence says this executor never commits; a dated
    correction beneath it (BACKLOG #1791) records why that is false and supersedes it.

    Pools are autocommit because each lookup is a single self-contained read; T-SQL has no
    ``SET TRANSACTION READ ONLY``, so there is no read-only transaction to open in its place.

    Production / supported (SQL Server via the ``[sqlserver]`` extra), like the DATABASE connector.
    ``db_lookup`` is SQL-Server-only: ``__init__`` calls :func:`_build_dsn` directly rather than the
    :func:`_build_connection` dialect dispatcher, so the ``generic`` ODBC dialect the DATABASE connector
    accepts is not reachable from here (ADR 0010, "SQL Server backend only")."""

    def __init__(
        self, connections: Mapping[str, Mapping[str, Any]], *, egress: EgressSettings
    ) -> None:
        # connections: name -> already-env-resolved settings (the runner substitutes env() first).
        # `egress` is required and every server is checked against it here, before any DSN is built,
        # so no caller can construct an executor that dials an unchecked host (vault BACKLOG #2605).
        from messagefoundry.transports.egress import check_lookup_allowed

        for cname, s in connections.items():
            check_lookup_allowed(cname, s, egress)
        self._dsn: dict[str, str] = {}
        self._pool_max: dict[str, int] = {}
        self._login_timeout: dict[str, int] = {}
        self._statement_timeout: dict[str, int] = {}
        self._acquire_timeout: dict[str, float] = {}
        self._max_rows: dict[str, int | None] = {}
        for cname, s in connections.items():
            for req in ("server", "database"):
                if not s.get(req):
                    raise ValueError(f"DatabaseLookup {cname!r} requires a {req!r} setting")
            # Per-connection insecure-hop attestation (#200), honoured here as the DATABASE
            # destination and poll source honour theirs: a live read crosses the same wire a write
            # does, so dropping it refused a hop the operator had attested. The mapping is the only
            # carrier this cell has (no Source/Destination model); DatabaseLookup() writes it there
            # from its own tls_hop_attested parameter — see :func:`hop_attestation_from_settings`.
            attested = hop_attestation_from_settings(s)
            # read_only=True: advertise ApplicationIntent=ReadOnly on the lookup pool (ADR 0010). Fail
            # fast on weakened-TLS / bad-auth config.
            self._dsn[cname] = _build_dsn(
                dict(s),
                read_only=True,
                attested=attested,
                # Named as the loosening reports name a lookup, so a refusal matches its row.
                connection=db_lookup_record_name(cname),
            )
            self._pool_max[cname] = count_setting(
                s.get("pool_max", 5), knob="pool_max", transport=f"DatabaseLookup {cname!r}"
            )
            self._login_timeout[cname] = _login_timeout(s, f"DatabaseLookup {cname!r}")
            self._statement_timeout[cname] = _statement_timeout(s, f"DatabaseLookup {cname!r}")
            self._acquire_timeout[cname] = float_setting(
                s.get("acquire_timeout", _DEFAULT_DB_ACQUIRE_TIMEOUT),
                knob="acquire_timeout",
                transport=f"DatabaseLookup {cname!r}",
            )
            self._max_rows[cname] = _lookup_max_rows(s.get("max_rows"), cname)
        self._pools: dict[str, Any] = {}
        self._role_readings: dict[str, LoginRoleReading] = {}
        self._locks: dict[str, asyncio.Lock] = {c: asyncio.Lock() for c in self._dsn}

    @property
    def connections(self) -> frozenset[str]:
        """The declared lookup connection names."""
        return frozenset(self._dsn)

    async def _get_pool(self, connection: str) -> Any:
        pool = self._pools.get(connection)
        if pool is not None:
            return pool
        async with self._locks[connection]:
            if connection in self._pools:
                return self._pools[connection]
            pool = await _make_pool(
                self._dsn[connection],
                self._pool_max[connection],
                autocommit=True,
                login_timeout=self._login_timeout[connection],
            )
            _bound_statements(pool, self._statement_timeout[connection])
            # Kept before the probe runs, so aclose() closes it whatever the probe does.
            self._pools[connection] = pool
            # BACKLOG #2617: once, when the pool first opens, since start does not dial
            # lookups. It warns and never raises; a pool that failed to open is not probed,
            # and the next lookup opens and probes it again.
            self._role_readings[connection] = await probe_login_roles(
                pool,
                label=db_lookup_record_name(connection),
                acquire_timeout=self._acquire_timeout[connection],
            )
        # The local, not a re-read: an aclose() that ran during the probe has removed the entry.
        return pool

    @property
    def role_readings(self) -> Mapping[str, LoginRoleReading]:
        """The role probe's reading for each connection whose pool has opened (BACKLOG #2617)."""
        return dict(self._role_readings)

    async def query(
        self, connection: str, statement: str, params: Mapping[str, Any] | None
    ) -> list[dict[str, Any]]:
        """Run ``statement`` against ``connection`` and return rows as ``{column: value}`` dicts.

        Always parameterized (``:name`` → positional ``?``, bound from ``params`` — a value can never
        inject SQL) and statement-gated: the text must pass :func:`_require_read_only` (a SELECT/WITH
        query carrying no write keyword and no second statement) before anything executes. That gate is
        a statement test, not read-only authority — see this class's docstring for what actually bounds
        the connection. Raises :class:`DbLookupError` (PHI-free) on an unknown connection, a
        non-read-only statement, a missing parameter, a result larger than the connection's
        ``max_rows``, a failure to open or borrow a connection, or a DB/driver error — the transform
        worker turns it into that message's ``ERROR`` / dead-letter disposition. Runs on the engine
        loop (the handler thread bridges in via ``run_coroutine_threadsafe``), so a slow query never
        blocks the loop, only its own worker thread.

        The row ceiling is charged at the fetch, not after it (BACKLOG #1730). The driver is asked for at
        most ``max_rows + 1`` rows, so a statement whose predicate matches far more than a Handler can
        use is refused having buffered one row past the ceiling, never the whole result set. The result
        is never truncated: a Handler that got the first ``max_rows`` rows of a larger set would shape
        its message from a partial answer and nothing would say so."""
        if connection not in self._dsn:
            known = ", ".join(sorted(self._dsn)) or "(none declared)"
            raise DbLookupError(
                f"db_lookup: no DatabaseLookup connection named {connection!r} (declared: {known})"
            )
        # ADR 0010: run the statement-layer read-only test before anything executes. A write/EXEC
        # the test recognises then never reaches the autocommit pool. That pool would silently
        # commit it and re-apply it on a crash-replay of the transform. PHI-free — never echoes the
        # statement.
        _require_read_only(statement)
        sql, names = _parse_named_params(statement)
        bound = _bind_lookup_params(params or {}, names, connection)
        try:
            # Opening the pool dials the database at once (minsize=1), and an acquire can dial again.
            # Either one failing is a lookup failure, not a Handler crash (BACKLOG #2062).
            pool = await self._get_pool(connection)
            conn = await _acquire(pool, self._acquire_timeout[connection])
        except DeliveryError as exc:
            # Map the transient pool-timeout onto the lookup's own PHI-free error type so the transform
            # worker dead-letters/errors this message consistently with other lookup failures.
            raise DbLookupError(f"db_lookup on {connection!r}: {exc}") from exc
        except Exception as exc:
            raise DbLookupError(_lookup_connect_failure(connection, exc)) from exc
        cur: Any = None
        discard = False
        try:
            try:
                cur = await conn.cursor()
            except Exception as exc:
                refused = _cursor_refused(exc, pool, conn)  # BACKLOG #5749, as send() reads it
                if refused is None:
                    raise
                discard = _cursor_refusal_discards(refused)
                # A failure to borrow a usable connection, mapped as the acquire's is above.
                raise DbLookupError(f"db_lookup on {connection!r}: {refused}") from exc
            await cur.execute(sql, bound)
            columns = [d[0] for d in cur.description] if cur.description else []
            limit = self._max_rows[connection]
            rows: list[Any] = []
            if limit is None:
                rows = list(await cur.fetchall())
            else:
                # The source poll avoids the +1 row because its rows can carry a whole message body,
                # but here the extra row is read only on the way to refusing the lookup.
                rows, over = await fetch_at_most(cur, limit)
                if over:
                    # PHI-free: the connection and the ceiling only, never the statement or a row.
                    raise DbLookupError(
                        f"db_lookup on {connection!r} returned more than max_rows={limit} rows; "
                        "narrow the statement, or raise max_rows on this DatabaseLookup"
                    )
        except DbLookupError:
            raise
        except Exception as exc:
            state = _shown_state(_sqlstate(exc), exc)
            # PHI-free: name the connection + SQLSTATE (if any) only — never the statement/params/rows.
            raise DbLookupError(
                f"db_lookup query on {connection!r} failed" + (f" [{state}]" if state else "")
            ) from exc
        finally:
            await _close_and_release(pool, conn, cur, discard=discard)
        return [dict(zip(columns, row)) for row in rows]  # noqa: B905

    async def aclose(self) -> None:
        """Close every opened pool (idempotent; safe if no pool was ever opened). Each close stops
        waiting at a bound only while a cancelled lookup holds a connection back, as the
        destination's does (BACKLOG #2394, :func:`_close_pool_bounded`)."""
        pools = list(self._pools.items())  # a snapshot: a lookup may open a pool meanwhile
        outcomes = await asyncio.gather(
            *(_close_pool_bounded(pool, f"DatabaseLookup {name!r}") for name, pool in pools),
            return_exceptions=True,
        )
        failures: list[BaseException] = []
        for (name, pool), outcome in zip(pools, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                failures.append(outcome)  # kept, as before, so a later aclose() closes it again
            elif self._pools.get(name) is pool:  # not a pool a lookup opened under it meanwhile
                del self._pools[name]
        for failure in failures[1:]:  # the first is raised; nothing else would report these
            logger.warning("DatabaseLookup pool close failed: %s", _safe_db_error(failure))
        if failures:
            raise failures[0]
