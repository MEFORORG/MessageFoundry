# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""DATABASE destination connector (ADR 0003): param binding, error classification, DSN/TLS, egress.

The aioodbc/pyodbc driver is never imported — the pool is faked, and error classification is duck-typed
on the SQLSTATE, so the full logic is unit-tested without a real SQL Server. The live aioodbc round-trip
is exercised separately by the gated integration suite (test_database_connector_integration.py).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import json
import logging
import sys
import types
from collections.abc import Awaitable, Callable
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, NoReturn

import pytest

from messagefoundry import odbc_call_gate
from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture, active_hop_posture
from messagefoundry.config.wiring import Database, DatabasePoll, WiringError
from messagefoundry.logging_setup import _install_phi_filters, _make_formatter
from messagefoundry.odbc_call_gate import UngatedConnectionError, require_call_gate
from messagefoundry.redaction import safe_exc
from messagefoundry.transports import build_destination, build_source
from messagefoundry.transports import database as database_module
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from messagefoundry.transports.database import (
    _ODBC_NO_TLS_VALUES,
    _ODBC_PARAM_ALLOWLIST,
    _ODBC_TLS_MODE_KEYWORDS,
    UNPLACED_DRIVER_REASON,
    DatabaseDestination,
    DatabaseSource,
    _bind_params,
    _build_connection,
    _build_dsn,
    _build_odbc_dsn,
    _classify_db_error,
    _driver_code,
    _is_tls_keyword,
    _is_transient,
    _lookup_connect_failure,
    _parse_named_params,
    _safe_db_error,
    _sqlstate,
    generic_odbc_no_tls_params,
    generic_odbc_tls_unenforced,
)
from messagefoundry.transports.egress import check_egress_allowed, check_source_allowed
from tests._fake_dbapi_driver import DriverError
from tests.test_poll_source_tick_ceilings import _CapturingSink

INSERT = "INSERT INTO obs (mrn, val) VALUES (:mrn, :val)"


def _dest(**over: Any) -> DatabaseDestination:
    base: dict[str, Any] = dict(server="sql.example.com", database="MFDB", statement=INSERT)  # noqa: C408
    base.update(over)
    d = build_destination(
        Destination(name="OB_DB", type=ConnectorType.DATABASE, settings=Database(**base).settings),
        egress=EgressSettings(deny_by_default=False),
    )
    assert isinstance(d, DatabaseDestination)
    return d


# --- pure helpers ------------------------------------------------------------


def test_parse_named_params_translates_to_positional() -> None:
    sql, names = _parse_named_params(INSERT)
    assert sql == "INSERT INTO obs (mrn, val) VALUES (?, ?)"
    assert names == ["mrn", "val"]


def test_parse_named_params_skips_literals_and_casts() -> None:
    # A time literal '12:30' and a ::cast must NOT be mistaken for parameters.
    sql, names = _parse_named_params("SELECT x::int WHERE t = '12:30' AND id = :id")
    assert sql == "SELECT x::int WHERE t = '12:30' AND id = ?"
    assert names == ["id"]


def test_bind_params_orders_values() -> None:
    assert _bind_params('{"mrn": "1", "val": "x"}', ["mrn", "val"]) == ("1", "x")


@pytest.mark.parametrize("payload", ["not json", "[1, 2]", '{"mrn": "1"}'])
def test_bind_params_bad_payload_is_permanent(payload: str) -> None:
    with pytest.raises(NegativeAckError) as ei:
        _bind_params(payload, ["mrn", "val"])
    assert ei.value.permanent is True


def test_is_transient_by_sqlstate() -> None:
    assert _is_transient("08S01") and _is_transient("40001") and _is_transient("HYT00")
    assert not _is_transient("23000") and not _is_transient("42000")


def test_classify_db_error() -> None:
    assert (
        type(_classify_db_error("08S01", "x", shown="08S01")) is DeliveryError
    )  # transient → retry
    permanent = _classify_db_error("23000", "constraint", shown="23000")
    assert isinstance(permanent, NegativeAckError) and permanent.permanent is True


# The two driver texts BACKLOG #1661 measured, with a synthetic identifier standing in for the
# offending column value. 424242 is six digits on purpose: that is the longest a native error code
# can be, so an extractor that is not anchored on the driver's own `(SQLFunctionName)` suffix would
# lift it and report it as the error number.
_SYNTHETIC_ID = "424242"
_SQLSERVER_DUP = (
    "[23000] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Violation of PRIMARY KEY "
    "constraint 'PK_obs'. Cannot insert duplicate key in object 'dbo.obs'. The duplicate key "
    f"value is ({_SYNTHETIC_ID}). (2627) (SQLExecDirectW)"
)
_POSTGRES_DUP = (
    '[23505] ERROR: duplicate key value violates unique constraint "ix_obs_mrn";\n'
    f"Error while executing the query: Key (mrn)=({_SYNTHETIC_ID}) already exists. (7) "
    "(SQLExecDirectW)"
)


def _driver_exc(sqlstate: str, message: str) -> Exception:
    """A pyodbc-shaped error: ``args == (sqlstate, message)``, so ``str(exc)`` is the tuple repr the
    connector's call sites actually hand to :func:`_classify_db_error`."""
    return DriverError(sqlstate, message)


@pytest.mark.parametrize(
    ("state", "message"), [("23000", _SQLSERVER_DUP), ("23505", _POSTGRES_DUP)]
)
def test_classify_db_error_never_carries_the_driver_message(state: str, message: str) -> None:
    """BACKLOG #1661: the driver's text, and the value it embeds, stay out of the delivery error.

    Both shapes here keep their identifier through ``safe_exc`` — it is neither HL7-delimited nor
    name-shaped, and it sits well inside the 200-character truncation — so redaction downstream is
    not a control for this. The only control is not interpolating the message in the first place.

    Red mutation: restore the ``: {message}`` suffix on either branch. Both arms red.
    """
    err = _classify_db_error(state, str(_driver_exc(state, message)), shown=state)
    assert _SYNTHETIC_ID not in str(err)
    assert "duplicate key" not in str(err).lower()
    assert "Key (mrn)" not in str(err)


def test_classify_db_error_keeps_the_sqlstate_and_the_driver_error_number() -> None:
    """The extraction the row asks for: enough to tell 2627 from 2601 under one generic SQLSTATE.

    Red mutation: drop ``_driver_code`` from the detail — the second assertion reds while the
    PHI-freedom tests above stay green, so the two properties are pinned independently.
    """
    permanent = _classify_db_error(
        "23000", str(_driver_exc("23000", _SQLSERVER_DUP)), shown="23000"
    )
    assert "[23000]" in str(permanent)
    assert "driver error 2627" in str(permanent)
    link_down = str(_driver_exc("08S01", "[08S01] link failure (10054) (SQLDriverConnect)"))
    transient = _classify_db_error("08S01", link_down, shown="08S01")
    assert isinstance(transient, DeliveryError) and "driver error 10054" in str(transient)


def test_driver_code_will_not_lift_a_parenthesised_column_value() -> None:
    """The anchor, not the digit bound, is what makes the extraction safe.

    ``The duplicate key value is (424242).`` is indistinguishable from a native error code by shape
    alone; only the driver's trailing ``(SQLFunctionName)`` separates them, and the driver always
    writes its own suffix last.

    Red mutation: relax ``_DRIVER_CODE_RE`` to a bare ``\\((\\d+)\\)`` — the first assertion reds
    with the synthetic identifier reported as the error number.
    """
    assert _driver_code(_SQLSERVER_DUP) == "2627"  # the suffix, not the embedded value
    assert _driver_code(_POSTGRES_DUP) == "7"
    assert _driver_code(f"The duplicate key value is ({_SYNTHETIC_ID}).") is None
    assert _driver_code("no driver code here at all") is None


def test_sqlstate_extraction() -> None:
    assert _sqlstate(DriverError("08S01", "msg")) == "08S01"
    assert (
        _sqlstate(ValueError("some bug")) is None
    )  # not SQLSTATE-shaped → propagates as a code bug
    assert _sqlstate(Exception("123", "x")) is None  # wrong length


def test_build_dsn_secure_defaults() -> None:
    dsn = _build_dsn(
        {"server": "sql.example.com", "database": "MFDB", "username": "u", "password": "p"}
    )
    # SERVER is emitted UNBRACED (validated, not brace-quoted) so the driver parses the ",port" suffix
    # and the TLS handshake resolves the host — a brace-quoted "SERVER={host},port" is malformed ODBC
    # and breaks certificate handling against a real SQL Server (mirrors the store's connection_string).
    assert "SERVER=sql.example.com,1433" in dsn
    assert "SERVER={" not in dsn  # never brace the host
    assert "DATABASE={MFDB}" in dsn
    assert "UID={u}" in dsn and "PWD={p}" in dsn
    assert dsn.rstrip(";").endswith("Encrypt=yes;TrustServerCertificate=no")  # security flags last


def test_build_dsn_braces_neutralize_injection() -> None:
    dsn = _build_dsn({"server": "s", "database": "MFDB", "password": "p};DROP", "username": "u"})
    assert "PWD={p}};DROP}" in dsn  # the inner } is doubled, so it can't close the brace early


@pytest.mark.parametrize("bad", ["host;DROP", "host}xx", "host{xx", "a=b", "host\nx"])
def test_build_dsn_rejects_server_injection(bad: str) -> None:
    # The SERVER value is unbraced, so it is *validated* (not brace-quoted) to carry no ODBC
    # connection-string metacharacters — an attacker-influenced host can't inject extra keywords.
    with pytest.raises(ValueError, match="server must not contain"):
        _build_dsn({"server": bad, "database": "d", "username": "u", "password": "p"})


def test_build_dsn_an_explicit_none_encrypt_takes_the_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #3230: ``encrypt = None`` read as off, so without the escape this build was
    refused as a weakened hop. It now takes the default, as absence does."""
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    dsn = _build_dsn({"server": "s", "database": "d", "encrypt": None})
    assert dsn.rstrip(";").endswith("Encrypt=yes;TrustServerCertificate=no")


def test_build_dsn_weak_tls_refused_without_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with pytest.raises(ValueError):
        _build_dsn({"server": "s", "database": "d", "encrypt": False})


def test_build_dsn_weak_tls_refused_with_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    # The escape on a known non-enforcing posture used to permit this; it no longer reaches the hop
    # (vault BACKLOG #3533 item 2). The attestation is the one way across.
    monkeypatch.setenv("MEFOR_ALLOW_INSECURE_TLS", "1")
    with (
        active_hop_posture(HopPosture(enforcing=False)),
        pytest.raises(ValueError, match="weakened"),
    ):
        _build_dsn({"server": "s", "database": "d", "encrypt": False})
    with active_hop_posture(HopPosture(enforcing=False)):
        weak = {"server": "s", "database": "d", "encrypt": False}
        assert "Encrypt=no" in _build_dsn(weak, attested=True)


def test_build_dsn_bad_auth() -> None:
    with pytest.raises(ValueError):
        _build_dsn({"server": "s", "database": "d", "auth": "kerberos"})


# --- generic ODBC dialect (#66) ---------------------------------------------


def test_build_connection_sqlserver_is_byte_identical() -> None:
    # The default dialect must be byte-identical to the SQL Server preset (_build_dsn) + report weakened.
    s = {"server": "sql.example.com", "database": "MFDB", "username": "u", "password": "p"}
    dsn, weakened = _build_connection(dict(s))
    assert dsn == _build_dsn(dict(s))
    assert weakened is False


def test_build_connection_dispatches_generic() -> None:
    s = {"dialect": "generic", "odbc_driver": "PostgreSQL Unicode", "server": "db.example"}
    dsn, weakened = _build_connection(dict(s))
    assert dsn == _build_odbc_dsn(dict(s))
    # Generic path never reports weakened — TLS is the operator's responsibility on this path.
    assert weakened is False


def test_build_connection_rejects_unknown_dialect() -> None:
    with pytest.raises(ValueError, match="dialect must be"):
        _build_connection({"dialect": "mongo", "server": "s"})


def test_build_odbc_dsn_postgres_shape() -> None:
    dsn = _build_odbc_dsn(
        {
            "odbc_driver": "PostgreSQL Unicode",
            "server": "db.example",
            "database": "mefor",
            "username": "svc",
            "password": "pw",
            "odbc_params": {"PORT": 5432, "SSLmode": "verify-full"},
        }
    )
    assert "DRIVER={PostgreSQL Unicode}" in dsn
    assert "SERVER=db.example" in dsn and "SERVER={" not in dsn  # host unbraced, like the SS preset
    # BACKLOG #2705: values are sent unbraced. psqlODBC kept braces on UID and DATABASE, did not
    # honour a braced SSLmode (no TLS at all), and refused a braced PORT.
    assert "DATABASE=mefor;" in dsn
    assert "UID=svc;" in dsn and "PWD={pw};" in dsn  # default credential keywords
    assert "PORT=5432;" in dsn and "SSLmode=verify-full;" in dsn
    # Only the driver name and, for psqlODBC, the password are braced: psqlODBC URL-decodes an
    # unbraced PWD.
    assert dsn.count("{") == 2 and dsn.count("}") == 2
    # No SQL-Server TLS keywords are forced onto the generic path.
    assert "Encrypt=" not in dsn and "TrustServerCertificate=" not in dsn


def test_build_odbc_dsn_no_weak_tls_refusal() -> None:
    # A generic DSN with no TLS keyword is NOT refused (unlike the SQL Server preset with encrypt=false)
    # — MessageFoundry cannot introspect an arbitrary driver's TLS posture; the operator owns it.
    dsn = _build_odbc_dsn({"odbc_driver": "MySQL ODBC 8.0 Unicode Driver", "server": "db.example"})
    assert dsn.startswith("DRIVER={MySQL ODBC 8.0 Unicode Driver};SERVER=db.example")


def test_generic_dsn_warns_when_no_tls_keyword(caplog: pytest.LogCaptureFixture) -> None:
    # Fail-safe visibility (#66 review): the generic path can't enforce/introspect TLS, so with no
    # ssl/tls/encrypt keyword in odbc_params it must WARN loudly rather than silently cross in plaintext.
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        _build_odbc_dsn({"odbc_driver": "PostgreSQL Unicode", "server": "db.example"})
    assert any("TLS verification is NOT enforced" in r.getMessage() for r in caplog.records)


def test_generic_dsn_no_warn_when_a_mode_is_outside_the_deny_list(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A mode keyword at a value the deny-list does not name is delegated → no WARNING (DEBUG).
    # The other half of the pair is below: a TLS keyword at a NO-TLS value must still WARN. Before #333
    # the detector matched the regex against KEYS ONLY, so this test passed for `disable` too — which is
    # why the pair, not this test alone, is the control.
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        _build_odbc_dsn(
            {
                "odbc_driver": "PostgreSQL Unicode",
                "server": "db.example",
                "odbc_params": {"SSLmode": "verify-full"},
            }
        )
    assert not any("TLS verification is NOT enforced" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SSLmode", "disable"),  # psqlODBC: explicit NO TLS
        ("SSLmode", "allow"),  # psqlODBC: plaintext first, TLS only on refusal
        ("SSLmode", "prefer"),  # psqlODBC: opportunistic, silently falls back to plaintext
        ("SSLMODE", "DISABLED"),  # MySQL Connector/ODBC
        ("SSLMODE", "PREFERRED"),  # MySQL Connector/ODBC: opportunistic
        ("Encrypt", "no"),
        ("Encrypt", "Optional"),  # Microsoft ODBC 18 documents this as a synonym for `no`
        ("Encrypt", "0"),
        ("Encrypt", "false"),
        ("Encrypt", "OFF"),  # value classification tolerates case
    ],
)
def test_generic_dsn_warns_when_tls_keyword_is_at_a_no_tls_value(
    key: str, value: str, caplog: pytest.LogCaptureFixture
) -> None:
    """#333 step 1 — the detector must read the VALUE, not just the key.

    ``_ODBC_TLS_HINT_RE`` matched against ``params`` KEYS only, so ``odbc_params={"SSLmode": "disable"}``
    — psqlODBC's explicit *no TLS* spelling — was read as "the operator has taken TLS ownership" and the
    reminder dropped to DEBUG. That is the worst real case reported as the quiet one, and every surface
    built on top of it inherits the false negative."""
    # MySQL's upper case modes need a MySQL driver name: any other driver takes libpq's spellings
    # only (BACKLOG #2705).
    mysql = value in ("DISABLED", "PREFERRED")
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        _build_odbc_dsn(
            {
                "odbc_driver": "MySQL ODBC 8.0 Unicode Driver" if mysql else "PostgreSQL Unicode",
                "server": "db.example",
                "odbc_params": {key: value},
            }
        )
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("TLS verification is NOT enforced" in m for m in warned), warned
    # It must name the offending keyword AND its value: "a TLS keyword is set to a no-TLS value" is not
    # actionable when several are set, and the remedy is per-keyword. The value is the lower-case
    # constant it matched, never the supplied text (BACKLOG #1352: no config value reaches a report).
    assert any(f"{key}={value.strip().lower()}" in m for m in warned), warned


def test_build_odbc_dsn_custom_credential_keywords() -> None:
    dsn = _build_odbc_dsn(
        {
            "odbc_driver": "MySQL ODBC 8.0 Unicode Driver",
            "server": "db.example",
            "username": "svc",
            "password": "pw",
            "odbc_user_key": "USER",
            "odbc_password_key": "PASSWORD",
        }
    )
    assert "USER=svc;" in dsn and "PASSWORD={pw};" in dsn  # MySQL is on the escape list


def test_build_odbc_dsn_requires_driver() -> None:
    with pytest.raises(ValueError, match="requires an 'odbc_driver'"):
        _build_odbc_dsn({"server": "db.example"})


def test_build_odbc_dsn_brace_quotes_values() -> None:
    # An injection attempt in a password can't close the brace early (the inner } is doubled).
    dsn = _build_odbc_dsn(
        {"odbc_driver": "PostgreSQL Unicode", "server": "db.example", "password": "p};DROP"}
    )
    assert "PWD={p}};DROP}" in dsn


@pytest.mark.parametrize("bad", ["host;x", "host{x", "host=x", "host\nx"])
def test_build_odbc_dsn_rejects_server_injection(bad: str) -> None:
    with pytest.raises(ValueError, match="server must not contain"):
        _build_odbc_dsn({"odbc_driver": "PostgreSQL Unicode", "server": bad})


@pytest.mark.parametrize("bad_key", ["a;b", "a=b", "a{b", "1abc", "a\nb"])
def test_build_odbc_dsn_rejects_bad_param_key(bad_key: str) -> None:
    with pytest.raises(ValueError, match="not a valid ODBC keyword"):
        _build_odbc_dsn(
            {"odbc_driver": "PostgreSQL Unicode", "server": "s", "odbc_params": {bad_key: "v"}}
        )


@pytest.mark.parametrize("reserved", ["DRIVER", "server", "Database"])
def test_build_odbc_dsn_rejects_reserved_param_key(reserved: str) -> None:
    with pytest.raises(ValueError, match="must not set"):
        _build_odbc_dsn(
            {"odbc_driver": "PostgreSQL Unicode", "server": "s", "odbc_params": {reserved: "v"}}
        )


def test_generic_destination_builds_without_database() -> None:
    # The generic dialect may omit `database` (not every driver takes one) — the destination still builds.
    # A non-enforcing posture, as serve's runner would stamp at [security].enforcement = warn:
    # unstamped, the generic cleartext hop is now refused at construction (BACKLOG #4527).
    with active_hop_posture(HopPosture(enforcing=False)):
        d = build_destination(
            Destination(
                name="OB_DB_GEN",
                type=ConnectorType.DATABASE,
                settings=Database(
                    server="db.example",
                    dialect="generic",
                    odbc_driver="PostgreSQL Unicode",
                    statement=INSERT,
                    odbc_params={"PORT": "5432"},
                ).settings,
            ),
            egress=EgressSettings(deny_by_default=False),
        )
    assert isinstance(d, DatabaseDestination)
    assert d._dialect == "generic"
    assert d._weakened_tls is False  # generic never crosses the weakened-TLS machinery


def test_generic_destination_warning_names_the_connection(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """#333 step 2 — with several generic DB connections an anonymous line is not actionable."""
    # A non-enforcing posture, as serve's runner would stamp at [security].enforcement = warn:
    # unstamped, the generic cleartext hop is now refused at construction (BACKLOG #4527).
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"),
        active_hop_posture(HopPosture(enforcing=False)),
    ):
        build_destination(
            Destination(
                name="OB_DB_GEN",
                type=ConnectorType.DATABASE,
                settings=Database(
                    server="db.example",
                    dialect="generic",
                    odbc_driver="PostgreSQL Unicode",
                    statement=INSERT,
                    odbc_params={"SSLmode": "disable"},
                ).settings,
            ),
            egress=EgressSettings(deny_by_default=False),
        )
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("'OB_DB_GEN'" in m and "SSLmode=disable" in m for m in warned), warned


_NO_TLS_WORDS = (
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


def test_the_no_tls_word_copy_matches_the_deny_list() -> None:
    # The copy above pins the deny-list's content, and the sslpassword test below runs over it, so a
    # word added to or dropped from either one must fail here rather than leave a word untested.
    assert set(_NO_TLS_WORDS) == set(_ODBC_NO_TLS_VALUES)


#: One registered name per driver family the engine places (BACKLOG #5053). The classifier judges a
#: TLS keyword by the family, so every call names one.
_PSQL = "PostgreSQL Unicode"
_MYSQL = "MySQL ODBC 8.0 Unicode Driver"
_MSODBC = "ODBC Driver 18 for SQL Server"


def _generic_dsn_logs(
    params: dict[str, str], caplog: pytest.LogCaptureFixture, driver: str = _PSQL
) -> str:
    settings = {
        "dialect": "generic",
        "odbc_driver": driver,
        "server": "db.test",
        "odbc_params": params,
    }
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.transports.database"):
        _build_odbc_dsn(settings, connection="OB_DB_GEN")
    return " | ".join(r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("word", _NO_TLS_WORDS)
def test_an_sslpassword_spelled_like_a_no_tls_value_never_reaches_a_report(
    caplog: pytest.LogCaptureFixture, word: str
) -> None:
    """BACKLOG #1352, CodeQL py/clear-text-logging-sensitive-data. `sslpassword` matched the TLS
    keyword hint, so a passphrase spelled like a no-TLS value was rendered as `sslpassword=<value>`
    into the warning, the refusal text and the posture reports. SSLmode=disable is the control: the
    classifier still names a real no-TLS keyword beside it."""
    params = {"SSLmode": "disable", "sslpassword": word}
    assert generic_odbc_no_tls_params(params) == ["SSLmode=disable"]
    assert generic_odbc_tls_unenforced(params, driver=_PSQL) == (
        "TLS is explicitly not required: SSLmode=disable"
    )
    logged = _generic_dsn_logs(params, caplog)
    assert "SSLmode=disable" in logged
    assert "sslpassword" not in logged.lower()


def test_a_sentinel_sslpassword_never_appears_in_the_captured_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sentinel = "Sentinel-PW-8c1e"  # a fixture value, not a secret
    for params in (
        {"SSLmode": "disable", "sslpassword": sentinel},
        {"sslpassword": sentinel},
    ):
        logged = _generic_dsn_logs(dict(params), caplog)
        reason = generic_odbc_tls_unenforced(params, driver=_PSQL) or ""
        assert caplog.records, "the probe logged nothing, so an absence would prove nothing"
        assert sentinel not in logged and sentinel not in reason
    # The classifier alone. `PWD_SSL` is not an accepted odbc_params keyword, so the builder refuses
    # it before anything is logged (vault BACKLOG #2577) and only the classifier can be handed it.
    reason = generic_odbc_tls_unenforced({"PWD_SSL": "off", "Encrypt": "no"}, driver=_MSODBC) or ""
    assert "PWD_SSL" not in reason and "Encrypt=no" in reason


@pytest.mark.parametrize("password", ["0", "off", "hunter2-fixture"])
def test_a_lone_sslpassword_is_not_tls_ownership(password: str) -> None:
    # A passphrase keyword sets no TLS mode, so on its own the hop reads as "no TLS keyword": it is
    # still reported and gated. SSLmode=verify-full beside it is the control that clears the hop.
    assert generic_odbc_tls_unenforced({"sslpassword": password}, driver=_PSQL) == (
        "no TLS keyword is set in odbc_params"
    )
    params = {"sslpassword": password, "SSLmode": "verify-full"}
    assert generic_odbc_tls_unenforced(params, driver=_PSQL) is None


#: Every accepted keyword named like TLS that can set no mode. Read from the allowlist, so a TLS
#: keyword added there later is held to this rule without anyone listing it here.
_TLS_KEYWORDS_WITH_NO_MODE = sorted(
    keyword
    for keyword in _ODBC_PARAM_ALLOWLIST - _ODBC_TLS_MODE_KEYWORDS
    if _is_tls_keyword(keyword)
)
_NO_MODE_REASON = "a TLS keyword is set in odbc_params, but no TLS mode has a usable value"
#: The opening of the reason for a usable mode value on a keyword or spelling the family does not
#: read (BACKLOG #5053); the classifier adds the keyword the family does read.
_UNREAD_MODE = "a TLS mode is set that this driver does not read; it reads"


def test_the_no_mode_table_is_not_empty_and_every_mode_keyword_is_accepted() -> None:
    # Positive control: an empty table would pass every test below. A mode keyword the build refuses
    # would leave no accepted way to clear a hop.
    assert {"sslca", "sslcapath", "sslcert", "sslcipher", "sslkey"} <= set(
        _TLS_KEYWORDS_WITH_NO_MODE
    )
    assert _ODBC_TLS_MODE_KEYWORDS <= _ODBC_PARAM_ALLOWLIST


def test_the_mode_keywords_are_the_two_the_families_read() -> None:
    # BACKLOG #5053: the set is derived from the family table, so a derivation that went empty
    # would leave the no-mode table above holding every TLS keyword and pass every test below.
    assert {"sslmode", "encrypt"} == _ODBC_TLS_MODE_KEYWORDS


@pytest.mark.parametrize("keyword", _TLS_KEYWORDS_WITH_NO_MODE)
def test_a_lone_tls_keyword_that_sets_no_mode_is_not_tls_ownership(keyword: str) -> None:
    """BACKLOG #2483. A key or certificate path with no mode beside it does not count as a mode. A
    real mode beside it is the control."""
    for spelling in (keyword, keyword.upper()):
        assert generic_odbc_tls_unenforced({spelling: "fixture"}, driver=_PSQL) == _NO_MODE_REASON
    for params in ({"sslmode": "require"}, {"SSLmode": "verify-full"}):
        assert generic_odbc_tls_unenforced({keyword: "fixture"} | params, driver=_PSQL) is None
    assert generic_odbc_tls_unenforced({keyword: "fixture", "sslmode": "prefer"}, driver=_PSQL) == (
        "TLS is explicitly not required: sslmode=prefer"
    )


def test_a_lone_sslrootcert_is_not_ownership() -> None:
    # The ledger row names this keyword. The build refuses it (it is not on the allowlist), so the
    # table above never reads it and only the classifier can be handed it.
    assert generic_odbc_tls_unenforced({"sslrootcert": "ca.pem"}, driver=_PSQL) == _NO_MODE_REASON


@pytest.mark.parametrize("driver", [_PSQL, _MYSQL, _MSODBC])
@pytest.mark.parametrize(
    "params",
    [
        {"sslmode": ""},
        {"sslmode": "   "},
        {"Encrypt": ""},
        {"sslmode": None},
        {"SSLmode": "", "sslcert": "c.pem"},
        {"sslmode": "", "Encrypt": "  "},
        {"sslmode": ["disable"]},
        {"Encrypt": ["yes"]},
        {"sslmode": {"mode": "require"}},
        {"Encrypt": True},
        {"sslmode": 1},
    ],
)
def test_a_mode_keyword_with_no_non_blank_string_sets_no_mode(
    params: dict[str, object], driver: str
) -> None:
    # connections.toml refuses a non-string value, so only a code-first table can hand one in.
    assert generic_odbc_tls_unenforced(params, driver=driver) == _NO_MODE_REASON


@pytest.mark.parametrize("value", [" require", "require ", "\tverify-full", "verify-ca\n"])
@pytest.mark.parametrize(("keyword", "driver"), [("sslmode", _PSQL), ("Encrypt", _MSODBC)])
def test_a_padded_mode_value_sets_no_mode(keyword: str, driver: str, value: str) -> None:
    # psqlODBC switches on a value's first character, so a leading blank would select the driver's
    # default. The build refuses a padded value outright since BACKLOG #2705; this pins the
    # classifier the posture readers use on specs that were never built. The unpadded spelling is
    # the control, each keyword on a driver family that reads it.
    assert generic_odbc_tls_unenforced({keyword: value}, driver=driver) == _NO_MODE_REASON
    assert generic_odbc_tls_unenforced({keyword: value.strip()}, driver=driver) is None


def test_a_padded_no_tls_value_is_still_named() -> None:
    # Padding never hides the deny-list: that check reads the value trimmed.
    assert generic_odbc_tls_unenforced({"sslmode": " disable"}, driver=_PSQL) == (
        "TLS is explicitly not required: sslmode=disable"
    )


def test_a_mode_keyword_named_twice_reads_the_same_in_either_order() -> None:
    # The build refuses the duplicate, but the posture readers classify specs never built.
    first: dict[str, object] = {"sslmode": "verify-full", "SSLMODE": ""}
    second: dict[str, object] = {"SSLMODE": "", "sslmode": "verify-full"}
    assert generic_odbc_tls_unenforced(first, driver=_PSQL) is None
    assert generic_odbc_tls_unenforced(second, driver=_PSQL) is None


def test_one_blank_mode_keyword_does_not_void_the_other() -> None:
    assert generic_odbc_tls_unenforced({"sslmode": "", "Encrypt": "yes"}, driver=_MSODBC) is None
    assert (
        generic_odbc_tls_unenforced({"sslmode": "verify-full", "Encrypt": ""}, driver=_PSQL) is None
    )


@pytest.mark.parametrize("value", ["bogus", "1", "mandatory", "strict"])
def test_an_encrypt_value_the_deny_list_does_not_name_stays_delegated(value: str) -> None:
    # A deny-list on purpose (see the comment above _ODBC_NO_TLS_VALUES), for the one family whose
    # mode values the engine does not list: Microsoft's Encrypt.
    assert generic_odbc_tls_unenforced({"Encrypt": value}, driver=_MSODBC) is None


@pytest.mark.parametrize(
    ("driver", "value"),
    [
        (_PSQL, "bogus"),
        (_PSQL, "1"),
        (_PSQL, "VERIFY_IDENTITY"),
        (_PSQL, "Require"),
        (_MYSQL, "verify-full"),
        (_MYSQL, "require"),
        (_MYSQL, "yes"),
        (_MYSQL, "required"),
        (_MYSQL, "Verify_Identity"),
    ],
)
def test_an_sslmode_the_family_does_not_spell_is_no_mode(driver: str, value: str) -> None:
    """BACKLOG #5035, #5053. Red on the previous head, which counted each as TLS addressed: a value
    psqlODBC reads by its first lower case byte, or one MySQL Connector/ODBC does not document,
    which per engine PR 2691 leaves it at PREFERRED. The build refuses these; this pins the
    classifier the posture readers use on specs that were never built. The reason names the
    keyword the family reads, since the value is a real mode spelling for some driver."""
    assert generic_odbc_tls_unenforced({"SSLMODE": value}, driver=driver) == (
        f"{_UNREAD_MODE} sslmode, at its own spellings"
    )


@pytest.mark.parametrize(
    ("driver", "value"),
    [
        (_PSQL, "require"),
        (_PSQL, "verify-full"),
        (_MYSQL, "REQUIRED"),
        (_MYSQL, "VERIFY_CA"),
        (_MYSQL, "VERIFY_IDENTITY"),
        ("mysql odbc 9.1 ansi driver", "VERIFY_IDENTITY"),
        ("PostgreSQL ANSI(x64)", "verify-ca"),
    ],
)
def test_an_sslmode_the_family_spells_is_a_mode(driver: str, value: str) -> None:
    # The control for the test above: same keyword, the family's own spelling.
    assert generic_odbc_tls_unenforced({"SSLMODE": value}, driver=driver) is None


@pytest.mark.parametrize("driver", [_PSQL, _MYSQL, "PostgreSQL", "mysql odbc 9.1 ansi driver"])
@pytest.mark.parametrize("value", ["yes", "strict", "mandatory"])
def test_encrypt_on_a_driver_that_does_not_read_it_is_no_mode(driver: str, value: str) -> None:
    """BACKLOG #5053. psqlODBC's keyword parser and MySQL Connector/ODBC's parameter page have no
    Encrypt keyword, so Encrypt=yes cleared the hop while the driver stayed at its own default. Red
    on the previous head, which counted Encrypt on every driver. Microsoft's driver is the control."""
    assert generic_odbc_tls_unenforced({"Encrypt": value}, driver=driver) == (
        f"{_UNREAD_MODE} sslmode, at its own spellings"
    )
    assert generic_odbc_tls_unenforced({"Encrypt": value}, driver=_MSODBC) is None


def test_sslmode_on_microsofts_driver_is_no_mode() -> None:
    # The mirror: Microsoft's ODBC Driver for SQL Server reads Encrypt and no sslmode.
    params = {"SSLmode": "verify-full"}
    assert generic_odbc_tls_unenforced(params, driver=_MSODBC) == f"{_UNREAD_MODE} encrypt"
    assert generic_odbc_tls_unenforced(params, driver=_PSQL) is None


_UNPLACED = [
    "MySQL",  # RHEL's bare section name for MySQL Connector/ODBC
    "/usr/lib64/libmyodbc8w.so",
    "/usr/lib/x86_64-linux-gnu/odbc/psqlodbcw.so",
    "MariaDB ODBC 3.1 Driver",
    "SQLite3 ODBC Driver",
    "SQL Server",
    "MySQL  ODBC 8.0 Unicode Driver",  # two blanks: not the registered name
    "",
    None,
]


@pytest.mark.parametrize("driver", _UNPLACED)
@pytest.mark.parametrize(
    "params",
    [
        {"SSLmode": "verify-full"},
        {"SSLMODE": "VERIFY_IDENTITY"},
        {"Encrypt": "yes"},
        {"SSLmode": "require", "Encrypt": "yes"},
        {},
        {"sslcert": "c.pem"},
    ],
)
def test_a_driver_the_engine_cannot_place_has_no_mode(
    driver: str | None, params: dict[str, str]
) -> None:
    """BACKLOG #5053, #5029. The engine cannot tell which keyword, or which spelling, such a driver
    reads, so none counts and the hop is reported and gated. Red on the previous head, which cleared
    each table that set a mode, on any name."""
    reason = generic_odbc_tls_unenforced(params, driver=driver)
    assert reason == UNPLACED_DRIVER_REASON


@pytest.mark.parametrize("driver", _UNPLACED)
def test_an_unplaced_driver_still_hears_a_no_tls_value(driver: str | None) -> None:
    # The deny-list reads every TLS keyword whatever the family: it can only add a reason, and the
    # offending keyword is the more useful thing to name.
    assert generic_odbc_tls_unenforced({"SSLmode": "disable"}, driver=driver) == (
        "TLS is explicitly not required: SSLmode=disable"
    )


def test_a_lone_certificate_keyword_warns_and_names_the_remedy(
    caplog: pytest.LogCaptureFixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A relative name in an empty directory: no file can change the outcome, and it stays ASCII.
    monkeypatch.chdir(tmp_path)
    logged = _generic_dsn_logs({"sslcert": "absent.pem"}, caplog)
    assert "TLS verification is NOT enforced" in logged and _NO_MODE_REASON in logged
    assert "SSLmode=verify-full" in logged


@pytest.mark.parametrize(
    ("driver", "example", "absent"),
    [
        (_PSQL, "SSLmode=verify-full", "VERIFY_IDENTITY"),
        (_MYSQL, "SSLMODE=VERIFY_IDENTITY", "verify-full"),
        (_MSODBC, "Encrypt=yes", "verify-full"),
    ],
)
def test_the_warning_names_the_family_s_own_spelling(
    caplog: pytest.LogCaptureFixture, driver: str, example: str, absent: str
) -> None:
    """BACKLOG #5029. The warning's example was psqlODBC's on every driver, so it told a MySQL
    operator to set a value MySQL ignores. Each family now gets its own. A name the engine
    cannot place is refused at build since BACKLOG #5041, so it reaches no warning."""
    logged = _generic_dsn_logs({}, caplog, driver=driver)
    assert "TLS verification is NOT enforced" in logged
    assert example in logged and absent not in logged


@pytest.mark.parametrize(
    ("driver", "params"),
    [
        (_PSQL, {"SSLmode": "require", "sslpassword": "0"}),
        (_PSQL, {"SSLmode": "verify-full", "sslpassword": "off"}),
        (_MSODBC, {"Encrypt": "yes", "SSL_PWD": "no"}),
        (_MSODBC, {"Encrypt": "yes", "ssl_token": "false"}),
    ],
)
def test_a_passphrase_spelling_no_longer_decides_the_hop(
    driver: str, params: dict[str, str]
) -> None:
    # Deliberate, and the one place this change clears a hop the earlier code refused: the refusal
    # was keyed on how a SECRET was spelled, which both leaked it and gated on it. The TLS-mode
    # keyword beside it now decides, exactly as it does for any other passphrase.
    assert generic_odbc_tls_unenforced(params, driver=driver) is None


def test_a_no_tls_value_is_rendered_as_the_constant_it_matched() -> None:
    assert generic_odbc_no_tls_params({"SSLMODE": " DISABLED "}) == ["SSLMODE=disabled"]
    assert generic_odbc_no_tls_params({"SSLmode": "verify-full"}) == []


def test_generic_source_warning_names_the_connection(caplog: pytest.LogCaptureFixture) -> None:
    """The inbound half. `Source` carries no name of its own until the runner fills it (#333), so this
    also pins that the model field exists and reaches the connector — without it the poll link would
    warn anonymously while the destination named itself, which is the drift that makes a report
    untrustworthy."""
    # A non-enforcing posture, as serve's runner would stamp at [security].enforcement = warn:
    # unstamped, the generic cleartext hop is now refused at construction (BACKLOG #4527).
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"),
        active_hop_posture(HopPosture(enforcing=False)),
    ):
        build_source(
            Source(
                name="IB_DB_GEN",
                type=ConnectorType.DATABASE,
                settings=DatabasePoll(
                    server="db.example",
                    dialect="generic",
                    odbc_driver="PostgreSQL Unicode",
                    poll_statement="SELECT 1",
                ).settings,
            ),
            egress=EgressSettings(deny_by_default=False),
        )
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    # `inbound:` prefixed, as every inbound record and the loosening reports spell it.
    assert any("'inbound:IB_DB_GEN'" in m and "no TLS keyword" in m for m in warned), warned


def test_sqlserver_destination_still_requires_database() -> None:
    with pytest.raises(ValueError, match="requires a 'database'"):
        build_destination(
            Destination(
                name="OB_DB_SS",
                type=ConnectorType.DATABASE,
                settings=Database(server="db.example", statement=INSERT).settings,
            ),
            egress=EgressSettings(deny_by_default=False),
        )


def test_generic_destination_dsn_has_no_sqlserver_tls() -> None:
    # A non-enforcing posture, as serve's runner would stamp at [security].enforcement = warn:
    # unstamped, the generic cleartext hop is now refused at construction (BACKLOG #4527).
    with active_hop_posture(HopPosture(enforcing=False)):
        d = _dest(dialect="generic", odbc_driver="PostgreSQL Unicode", database="mefor")
    assert "Encrypt=" not in d._dsn and "DRIVER={PostgreSQL Unicode}" in d._dsn


def test_database_odbc_params_reject_envref() -> None:
    from messagefoundry.config.wiring import env

    with pytest.raises(WiringError, match="may not use env"):
        Database(
            server="db.example",
            dialect="generic",
            odbc_driver="PostgreSQL Unicode",
            statement=INSERT,
            odbc_params={"SSLmode": env("pg_sslmode")},
        )


@pytest.mark.parametrize("missing", ["server", "database", "statement"])
def test_requires_core_settings(missing: str) -> None:
    base: dict[str, Any] = dict(server="s", database="d", statement=INSERT)  # noqa: C408
    base[missing] = ""
    with pytest.raises(ValueError):
        build_destination(
            Destination(name="OB", type=ConnectorType.DATABASE, settings=Database(**base).settings),
            egress=EgressSettings(deny_by_default=False),
        )


# --- send() with a faked pool (no driver) ------------------------------------


class _FakeCursor:
    def __init__(self, exc: Exception | None = None) -> None:
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self._exc = exc

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self.executed.append((sql, params))
        if self._exc is not None:
            raise self._exc


class _FakeConn:
    def __init__(self, cur: _FakeCursor) -> None:
        self._cur = cur
        self.committed = False
        self.rolledback = False

    async def cursor(self) -> _FakeCursor:
        return self._cur

    async def commit(self) -> None:
        self.committed = True

    async def rollback(self) -> None:
        self.rolledback = True


class _FakePool:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn
        self.released: list[_FakeConn] = []

    async def acquire(self) -> _FakeConn:
        return self._conn

    async def release(self, conn: _FakeConn) -> None:
        self.released.append(conn)


async def test_send_executes_and_commits() -> None:
    cur = _FakeCursor()
    conn = _FakeConn(cur)
    dest = _dest()
    dest._pool = _FakePool(conn)
    await dest.send('{"mrn": "1", "val": "x"}')
    assert cur.executed == [("INSERT INTO obs (mrn, val) VALUES (?, ?)", ("1", "x"))]
    assert conn.committed and not conn.rolledback


async def test_send_permanent_db_error_dead_letters() -> None:
    conn = _FakeConn(_FakeCursor(DriverError("23000", "constraint violation")))
    dest = _dest()
    dest._pool = _FakePool(conn)
    with pytest.raises(NegativeAckError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert ei.value.permanent is True
    assert conn.rolledback


async def test_send_transient_db_error_retries() -> None:
    conn = _FakeConn(_FakeCursor(DriverError("08S01", "connection lost")))
    dest = _dest()
    dest._pool = _FakePool(conn)
    with pytest.raises(DeliveryError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert not isinstance(ei.value, NegativeAckError)  # transient → retry, not dead-letter
    assert conn.rolledback


async def test_send_dead_letter_text_carries_no_driver_value() -> None:
    """BACKLOG #1661, the delivery path end to end: a duplicate-key rejection is the routine failure
    on an MRN-keyed index, and its text reaches ``queue.last_error``, ``message_events.detail`` and
    the ``connection_error`` alert. On a first deployment it would carry the partner's identifier
    into all three.

    Red mutation: interpolate ``str(exc)`` at the ``send`` call site again. Reds here while the
    helper-level test above stays green, so the call site is pinned separately from the helper.
    """
    conn = _FakeConn(_FakeCursor(_driver_exc("23000", _SQLSERVER_DUP)))
    dest = _dest()
    dest._pool = _FakePool(conn)
    with pytest.raises(NegativeAckError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    text = str(ei.value)
    assert _SYNTHETIC_ID not in text
    assert "duplicate key" not in text.lower()
    assert "[23000]" in text and "driver error 2627" in text  # still diagnosable
    assert conn.rolledback


async def test_send_non_db_error_propagates() -> None:
    conn = _FakeConn(_FakeCursor(ValueError("a real bug")))  # args[0] not SQLSTATE-shaped
    dest = _dest()
    dest._pool = _FakePool(conn)
    with pytest.raises(ValueError):
        await dest.send('{"mrn": "1", "val": "x"}')
    assert conn.rolledback


class _HangingPool:
    """A pool whose acquire never returns — stands in for an exhausted pool / unresponsive DB."""

    async def acquire(self) -> NoReturn:
        await asyncio.Event().wait()
        raise AssertionError("unreachable: the event is never set")


async def test_send_pool_acquire_timeout_is_transient() -> None:
    # WP-L3-07 (ASVS 13.1.2/13.2.6): a borrow that can't be satisfied within acquire_timeout fails as a
    # transient DeliveryError (retry) instead of blocking the delivery worker forever.
    dest = _dest(acquire_timeout=0.05)
    dest._pool = _HangingPool()
    with pytest.raises(DeliveryError, match="pool acquire timed out"):
        await dest.send('{"mrn": "1", "val": "x"}')


class _RefusingPool:
    """A pool whose acquire fails the way the driver does when it logs in a new connection."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    async def acquire(self) -> NoReturn:
        raise self._exc


# pyodbc's shape for the connect-time refusals BACKLOG #5713 names, with synthetic names in them.
def _login_failed() -> Exception:
    return _driver_exc(
        "28000",
        "[28000] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Login failed for user "
        "'svc_feed'. (18456) (SQLDriverConnect)",
    )


def _no_driver() -> Exception:
    return _driver_exc(
        "IM002",
        "[IM002] [Microsoft][ODBC Driver Manager] Data source name not found and no default driver "
        "specified (0) (SQLDriverConnect)",
    )


def test_classify_db_error_marks_connection_faults() -> None:
    """BACKLOG #5713: a refused login and a missing driver are the connection's fault, so each is
    marked for the lane-stopping arm instead of reading as a per-message reject.

    Red on the old code: every permanent state was a plain reject with neither marker."""
    login = _classify_db_error("28000", str(_login_failed()), connecting=True, shown="28000")
    assert isinstance(login, NegativeAckError) and login.permanent
    assert login.credential_fault and not login.config_fault
    assert "svc_feed" not in str(login) and "[28000]" in str(login)  # #1661 still holds
    no_driver = _classify_db_error("IM002", str(_no_driver()), connecting=True, shown="IM002")
    assert isinstance(no_driver, NegativeAckError) and no_driver.permanent
    assert no_driver.config_fault and not no_driver.credential_fault
    # Off the connect path a permanent state is the statement's own and keeps no marker, so an
    # IM001 one message's parameter shape raises dead-letters that message, not the lane.
    for state in ("42000", "28000", "IM001", "01000"):
        plain = _classify_db_error(state, "x", shown=state)
        assert isinstance(plain, NegativeAckError) and plain.permanent
        assert not plain.credential_fault and not plain.config_fault


def test_classify_db_error_connecting_is_never_a_per_message_reject() -> None:
    """Before the statement runs no message can be at fault. unixODBC's missing driver library
    (``01000``) is a config fault there; any other permanent state retries, since a server in
    recovery or failing over may refuse a login under 42000 or HY000."""
    login = _classify_db_error("28000", "x", connecting=True, shown="28000")
    assert isinstance(login, NegativeAckError) and login.credential_fault
    no_lib = _classify_db_error(
        "01000", "Can't open lib (0) (SQLDriverConnect)", connecting=True, shown="01000"
    )
    assert isinstance(no_lib, NegativeAckError) and no_lib.config_fault
    # Only 01000 of class 01: an invalid connection-string attribute (01S00) is retried.
    for state in ("42000", "HY000", "08001", "01S00"):
        assert type(_classify_db_error(state, "x", connecting=True, shown=state)) is DeliveryError


async def test_connect_codec_error_is_not_read_as_a_sqlstate() -> None:
    """``UnicodeEncodeError``'s first argument is the codec name, five alphanumerics for
    ``ascii``; it is retried as a connect failure, never read as SQLSTATE ``ascii``."""
    dest = _dest()
    dest._pool = _RefusingPool(UnicodeEncodeError("ascii", "x", 0, 1, "bad"))
    with pytest.raises(DeliveryError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert not isinstance(ei.value, NegativeAckError)
    assert "[ascii]" not in str(ei.value)


async def test_send_login_refusal_is_a_credential_fault() -> None:
    """Red on the old code: the pool's error escaped ``send`` unclassified, so the delivery worker
    took its internal-error arm, which dead-letters the row by default and logs in again on the next."""
    dest = _dest()
    dest._pool = _RefusingPool(_login_failed())
    with pytest.raises(NegativeAckError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert ei.value.permanent and ei.value.credential_fault
    assert "svc_feed" not in str(ei.value)


async def test_send_missing_odbc_driver_is_a_config_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _refuse_pool(*_a: Any, **_k: Any) -> NoReturn:
        raise _no_driver()

    monkeypatch.setattr(database_module, "_make_pool", _refuse_pool)
    dest = _dest()
    with pytest.raises(NegativeAckError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert ei.value.permanent and ei.value.config_fault and not ei.value.credential_fault
    assert dest._pool is None  # nothing cached: the next send tries the pool again


async def test_send_missing_sqlserver_extra_is_a_config_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_extra() -> NoReturn:
        raise database_module._DriverMissingError(
            "DATABASE connector requires the 'sqlserver' extra"
        )

    monkeypatch.setattr(database_module, "_import_aioodbc", _no_extra)
    dest = _dest()
    with pytest.raises(NegativeAckError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert ei.value.permanent and ei.value.config_fault


async def test_send_unreachable_server_at_connect_is_transient() -> None:
    dest = _dest()
    dest._pool = _RefusingPool(_driver_exc("08001", "[08001] TCP Provider: timeout (258)"))
    with pytest.raises(DeliveryError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert not isinstance(ei.value, NegativeAckError)


async def test_send_non_driver_error_at_connect_is_transient() -> None:
    """Nothing has run, so no message is at fault: retried, as the probe already did, rather than
    the internal-error arm, which dead-letters the row by default."""
    dest = _dest()
    dest._pool = _RefusingPool(RuntimeError("cannot schedule new futures after shutdown"))
    with pytest.raises(DeliveryError) as ei:
        await dest.send('{"mrn": "1", "val": "x"}')
    assert not isinstance(ei.value, NegativeAckError)


async def test_probe_login_refusal_at_connect_is_a_credential_fault() -> None:
    dest = _dest()
    dest._pool = _RefusingPool(_login_failed())
    with pytest.raises(NegativeAckError) as ei:
        await dest.test_connection()
    assert ei.value.credential_fault


async def test_probe_missing_sqlserver_extra_is_a_config_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The connection test reads the missing extra as ``send`` does, not as a retryable failure."""

    def _no_extra() -> NoReturn:
        raise database_module._DriverMissingError(
            "DATABASE connector requires the 'sqlserver' extra"
        )

    monkeypatch.setattr(database_module, "_import_aioodbc", _no_extra)
    with pytest.raises(NegativeAckError) as ei:
        await _dest().test_connection()
    assert ei.value.permanent and ei.value.config_fault


async def test_lookup_pool_acquire_timeout_is_db_lookup_error() -> None:
    # The handler-callable lookup maps the same timeout onto its PHI-free DbLookupError type.
    from messagefoundry.config.db_lookup import DbLookupError
    from messagefoundry.transports.database import DatabaseLookupExecutor

    ex = DatabaseLookupExecutor(
        {"clarity": {"server": "s", "database": "d", "acquire_timeout": 0.05}},
        egress=EgressSettings(deny_by_default=False),
    )
    ex._pools["clarity"] = _HangingPool()
    with pytest.raises(DbLookupError, match="pool acquire timed out"):
        await ex.query("clarity", "SELECT 1", None)


# --- test_connection() reachability probe (SELECT 1) -------------------------


async def test_probe_runs_select_1() -> None:
    cur = _FakeCursor()
    pool = _FakePool(_FakeConn(cur))
    dest = _dest()
    dest._pool = pool
    await dest.test_connection()  # no raise = reachable
    assert ("SELECT 1", ()) in cur.executed  # a no-param read, never a write
    assert pool.released  # the connection was returned to the pool


async def test_probe_transient_error_is_delivery_error() -> None:
    dest = _dest()
    dest._pool = _FakePool(_FakeConn(_FakeCursor(DriverError("08S01", "connection lost"))))
    with pytest.raises(DeliveryError) as ei:
        await dest.test_connection()
    assert not isinstance(ei.value, NegativeAckError)  # transient → reachability fail


async def test_probe_auth_error_is_permanent() -> None:
    dest = _dest()
    dest._pool = _FakePool(_FakeConn(_FakeCursor(DriverError("28000", "login failed"))))
    with pytest.raises(NegativeAckError):  # bad credentials → permanent (still a test failure)
        await dest.test_connection()


async def test_send_bad_payload_is_permanent_before_any_connection() -> None:
    dest = _dest()  # no pool injected — a bad payload fails before _get_pool is reached
    with pytest.raises(NegativeAckError) as ei:
        await dest.send("not json")
    assert ei.value.permanent is True


# --- egress allowlist --------------------------------------------------------


def _db_dest(server: str, port: int = 1433) -> Destination:
    return Destination(
        name="OB",
        type=ConnectorType.DATABASE,
        settings=Database(server=server, database="d", statement=INSERT, port=port).settings,
    )


def test_egress_blocks_unlisted_server() -> None:
    with pytest.raises(WiringError):
        check_egress_allowed(
            _db_dest("other.example.com"), EgressSettings(allowed_db=["sql.example.com"])
        )


def test_egress_permits_listed_server() -> None:
    check_egress_allowed(
        _db_dest("sql.example.com"), EgressSettings(allowed_db=["sql.example.com"])
    )


def test_egress_host_port_match() -> None:
    egress = EgressSettings(allowed_db=["sql.example.com:1433"])
    check_egress_allowed(_db_dest("sql.example.com", 1433), egress)  # ok
    with pytest.raises(WiringError):
        check_egress_allowed(_db_dest("sql.example.com", 1434), egress)  # wrong port


def test_egress_unrestricted_when_empty() -> None:
    check_egress_allowed(
        _db_dest("anywhere.example"), EgressSettings(deny_by_default=False)
    )  # empty = unrestricted


# === DATABASE source (poll) ==================================================
# Like the destination tests, the driver is never imported — a fake pool/cursor stands in, so the
# poll/mark/body logic is unit-tested without a real SQL Server.

POLL = "SELECT id, payload FROM mf_inbox WHERE status='NEW' ORDER BY id"
MARK = "UPDATE mf_inbox SET status='DONE' WHERE id=:id"


def _src(**over: Any) -> DatabaseSource:
    base: dict[str, Any] = dict(  # noqa: C408
        server="sql.example.com", database="MFDB", poll_statement=POLL, mark_statement=MARK
    )
    base.update(over)
    s = build_source(
        Source(type=ConnectorType.DATABASE, settings=DatabasePoll(**base).settings),
        egress=EgressSettings(deny_by_default=False),
    )
    assert isinstance(s, DatabaseSource)
    return s


class _RecordingHandler:
    """Records each body; raises ``exc`` for every body, or only those in ``fail_on`` when given."""

    def __init__(self, exc: Exception | None = None, *, fail_on: set[bytes] | None = None) -> None:
        self.bodies: list[bytes] = []
        self._exc = exc
        self._fail_on = fail_on

    async def __call__(self, raw: bytes) -> str | None:
        self.bodies.append(raw)
        if self._exc is not None and (self._fail_on is None or raw in self._fail_on):
            raise self._exc
        return None


class _SrcCursor:
    def __init__(
        self,
        columns: list[str],
        rows: list[tuple[Any, ...]],
        *,
        poll_exc: Exception | None = None,
        mark_exc: Exception | None = None,
    ) -> None:
        self.description = [(c,) for c in columns]
        self._rows = rows
        self._poll_exc = poll_exc
        self._mark_exc = mark_exc
        self._position = 0  # DB-API cursor position, so fetchmany/fetchall consume the same set
        self.marks: list[tuple[str, tuple[Any, ...]]] = []

    async def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        if params is None:  # the poll SELECT
            if self._poll_exc is not None:
                raise self._poll_exc
        else:  # a per-row mark
            self.marks.append((sql, params))
            if self._mark_exc is not None:
                raise self._mark_exc

    async def fetchall(self) -> list[tuple[Any, ...]]:
        rows = self._rows[self._position :]
        self._position = len(self._rows)
        return list(rows)

    async def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        """DB-API 2.0 ``fetchmany``: at most ``size`` rows from the current position, advancing it.

        The source's poll path fetches through here whenever ``poll_max_rows`` is on (the shipped
        default), so a fake carrying only ``fetchall`` would model a cursor the connector no longer
        uses."""
        rows = self._rows[self._position : self._position + size]
        self._position += len(rows)
        return list(rows)


class _SrcConn:
    def __init__(self, cur: _SrcCursor) -> None:
        self._cur = cur

    async def cursor(self) -> _SrcCursor:
        return self._cur


class _SrcPool:
    def __init__(self, conn: _SrcConn) -> None:
        self._conn = conn
        self.closed = False

    async def acquire(self) -> _SrcConn:
        return self._conn

    async def release(self, conn: _SrcConn) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        pass


async def _run_poll(
    src: DatabaseSource,
    columns: list[str],
    rows: list[tuple[Any, ...]],
    handler: _RecordingHandler,
    **cur_kw: Any,
) -> _SrcCursor:
    cur = _install_cursor(src, columns, rows, handler, **cur_kw)
    await src._poll_once()
    return cur


def _install_cursor(
    src: DatabaseSource,
    columns: list[str],
    rows: list[tuple[Any, ...]],
    handler: _RecordingHandler,
    **cur_kw: Any,
) -> _SrcCursor:
    """Give ``src`` a faked pool over one :class:`_SrcCursor`, and ``handler``."""
    cur = _SrcCursor(columns, rows, **cur_kw)
    src._pool = _SrcPool(_SrcConn(cur))
    src._handler = handler
    return cur


async def test_source_polls_each_row_and_marks_processed() -> None:
    src = _src(body_column="payload")
    h = _RecordingHandler()
    cur = await _run_poll(src, ["id", "payload"], [(1, "AAA"), (2, "BBB")], h)
    assert h.bodies == [b"AAA", b"BBB"]  # one body per row, verbatim (body_column)
    assert (
        cur.marks
        == [  # :id translated to ?, bound from each row — only AFTER the handler returned
            ("UPDATE mf_inbox SET status='DONE' WHERE id=?", (1,)),
            ("UPDATE mf_inbox SET status='DONE' WHERE id=?", (2,)),
        ]
    )


async def test_source_json_body_is_whole_row() -> None:
    src = _src(body_column=None, mark_statement=None)
    h = _RecordingHandler()
    await _run_poll(src, ["id", "val"], [(1, "x")], h)
    assert json.loads(h.bodies[0]) == {"id": 1, "val": "x"}


async def test_source_json_serializes_dates_decimal_bytes() -> None:
    src = _src(body_column=None, mark_statement=None)
    h = _RecordingHandler()
    await _run_poll(
        src, ["t", "amt", "blob"], [(datetime(2026, 6, 12, 8, 30), Decimal("1.50"), b"\x00\x01")], h
    )
    obj = json.loads(h.bodies[0])
    assert obj["t"] == "2026-06-12T08:30:00"
    assert obj["amt"] == "1.50"  # Decimal → str (no float rounding)
    assert obj["blob"] == base64.b64encode(b"\x00\x01").decode("ascii")


async def test_source_body_column_decodes_bytes_verbatim() -> None:
    src = _src(body_column="payload", mark_statement=None)
    h = _RecordingHandler()
    hl7 = b"MSH|^~\\&|A|B"
    await _run_poll(src, ["id", "payload"], [(1, hl7)], h)
    assert h.bodies[0] == hl7  # a column holding an HL7 message round-trips byte-for-byte


async def test_source_handler_failure_leaves_row_unmarked() -> None:
    src = _src(body_column="payload")
    h = _RecordingHandler(exc=RuntimeError("store write failed"))
    cur = await _run_poll(src, ["id", "payload"], [(1, "AAA")], h)
    assert h.bodies == [b"AAA"]  # handler was attempted
    assert cur.marks == []  # but the row is NOT marked → it re-emits next poll (at-least-once)


HWM_POLL = "SELECT id, payload FROM mf_inbox WHERE id > (SELECT last_id FROM mf_cursor) ORDER BY id"
HWM_MARK = "UPDATE mf_cursor SET last_id=:id"


class _HighWaterCursor(_SrcCursor):
    """A table read through a high-water-mark cursor: the poll selects the rows above ``last_id`` in
    id order, and a mark sets ``last_id`` to the marked row's id."""

    def __init__(self, table: list[tuple[int, str]]) -> None:
        super().__init__(["id", "payload"], [])
        self._table = table
        self.last_id = 0

    async def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        await super().execute(sql, params)
        if params is None:
            self._rows = [row for row in self._table if row[0] > self.last_id]
            self._position = 0
        else:
            self.last_id = params[0]


async def test_source_handler_failure_does_not_lose_the_row_under_a_high_water_mark() -> None:
    """BACKLOG #4921. With a high-water-mark ``mark_statement``, a later row's mark used to move the
    cursor past an earlier row whose handler failed, so no later poll selected that row again. A
    handler failure now stops the poll: the row before it is handed off and marked, nothing after
    it is, and the next poll starts at the failed row.

    Red mutation: drop the ``break`` on a failed hand-off in ``_poll_once``. Row 3 is then marked in
    the first poll, the cursor passes row 2, and the second poll selects nothing."""
    src = _src(body_column="payload", poll_statement=HWM_POLL, mark_statement=HWM_MARK)
    h = _RecordingHandler(RuntimeError("store write failed"), fail_on={b"B"})
    cur = _HighWaterCursor([(1, "A"), (2, "B"), (3, "C")])
    src._pool = _SrcPool(_SrcConn(cur))
    src._handler = h
    await src._poll_once()
    assert h.bodies == [b"A", b"B"]  # row 3 is not handed off in the poll where row 2 failed
    assert cur.last_id == 1  # ... and the cursor stays below the failed row
    h._fail_on = set()  # the outage is over
    await src._poll_once()
    assert h.bodies == [b"A", b"B", b"B", b"C"]  # the next poll starts at the failed row
    assert cur.last_id == 3


async def test_source_handler_failure_emits_a_handler_error_event() -> None:
    """BACKLOG #4921, the visibility half. Stopping the batch means one row that fails every time
    holds the feed, so the failure must reach the event log, not only a WARNING. One event per
    poll, NULL peer (a poll source dials out), and a reason that leads with the fixed outcome, which
    is what lets the store's 200-character bound cut the error text rather than the outcome (this
    test reads the sink, not the store), and names the driver error but not the value it quotes.

    Red mutation: delete the ``_emit_event`` call in ``_ingest_row``. Reds here."""
    truncated = (
        "[22001] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]String or binary data would "
        "be truncated in table 'mf.dbo.messages', column 'control_id'. Truncated value: "
        f"'MRN{_SYNTHETIC_ID}'. (2628) (SQLExecDirectW)"
    )
    src = _src(body_column="payload")
    sink = _CapturingSink()
    src.on_connection_event = sink
    h = _RecordingHandler(exc=_driver_exc("22001", truncated))  # every row would fail
    await _run_poll(src, ["id", "payload"], [(1, "A"), (2, "B")], h)
    assert [(kind, peer) for kind, peer, _reason in sink.events] == [("handler_error", None)]
    reason = sink.events[0][2] or ""
    assert reason.startswith("row left unmarked and poll stopped")
    assert "[22001] driver error 2628" in reason
    assert _SYNTHETIC_ID not in reason


async def test_source_mark_failure_does_not_abort_batch_tail() -> None:
    """A row whose mark failed was still ingested, so the batch goes on and no event is emitted;
    only a handler failure stops the poll (BACKLOG #4921)."""
    src = _src(body_column="payload")
    sink = _CapturingSink()
    src.on_connection_event = sink
    h = _RecordingHandler()
    cur = await _run_poll(
        src, ["id", "payload"], [(1, "A"), (2, "B")], h, mark_exc=DriverError("08S01", "deadlock")
    )
    assert h.bodies == [b"A", b"B"]  # both rows handled despite the first mark erroring
    assert len(cur.marks) == 2  # both marks attempted (the error is logged, not fatal)
    assert sink.events == []


async def test_source_handler_failure_without_a_mark_statement_does_not_stop_the_batch() -> None:
    """With no ``mark_statement`` there is no cursor to protect and every row is read again next
    poll anyway, so a handler failure does not hold back the rows behind it (BACKLOG #4921). The
    failure is still reported.

    Red mutation: stop the batch on every handler failure. Row 3 is then not handed off."""
    src = _src(body_column="payload", mark_statement=None)
    sink = _CapturingSink()
    src.on_connection_event = sink
    h = _RecordingHandler(RuntimeError("store write failed"), fail_on={b"B"})
    await _run_poll(src, ["id", "payload"], [(1, "A"), (2, "B"), (3, "C")], h)
    assert h.bodies == [b"A", b"B", b"C"]
    assert [kind for kind, _peer, _reason in sink.events] == ["handler_error"]
    assert (sink.events[0][2] or "").startswith("row left unmarked: ")


async def test_source_row_it_cannot_encode_is_skipped_not_a_stall() -> None:
    """A body the configured ``encoding`` cannot carry fails on every poll and never reaches the
    handler, so it is skipped and reported like an undecodable row rather than stopping the batch
    as a handler failure would (BACKLOG #4921). It is not marked.

    Red mutation: encode inside the handler's ``try`` again. The row then stops the poll, row 2 is
    neither handed off nor marked, and the event is ``handler_error``."""
    src = _src(body_column="payload", encoding="ascii")
    sink = _CapturingSink()
    src.on_connection_event = sink
    h = _RecordingHandler()
    cur = await _run_poll(src, ["id", "payload"], [(1, "caf\xe9"), (2, "B")], h)
    assert h.bodies == [b"B"]
    assert [params for _sql, params in cur.marks] == [(2,)]
    assert [kind for kind, _peer, _reason in sink.events] == ["row_undecodable"]
    reason = sink.events[0][2] or ""
    assert "UnicodeEncodeError" in reason
    assert "caf" not in reason


async def test_source_without_mark_statement_does_not_mark() -> None:
    src = _src(body_column="payload", mark_statement=None)
    h = _RecordingHandler()
    cur = await _run_poll(src, ["id", "payload"], [(1, "A")], h)
    assert h.bodies == [b"A"]
    assert cur.marks == []


async def test_source_missing_body_column_skips_row() -> None:
    src = _src(body_column="nope")
    h = _RecordingHandler()
    cur = await _run_poll(src, ["id", "payload"], [(1, "A")], h)
    assert h.bodies == []  # no body could be built → row skipped, not delivered
    assert cur.marks == []


async def test_source_mark_failure_log_carries_no_driver_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #1661, the source's log limb: a mark is an ``UPDATE`` bound from the row's own
    columns, so the driver quotes the bound value straight back at a rejection.

    Redaction IS applied to this record — ``logging_setup.RedactionFilter`` is a HANDLER filter and
    runs on every record process-wide — and it DOES NOT CATCH THIS: ``redact`` rewrites HL7-delimited
    spans and whitespace-separated name runs, and a bare identifier is neither. So the control has to
    be at the call site, which is what this pins.

    Red mutation: pass the bare ``exc`` to the mark-failure log again. Reds here.
    """
    src = _src(body_column="payload")
    h = _RecordingHandler()
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(
            src,
            ["id", "payload"],
            [(1, "A")],
            h,
            mark_exc=_driver_exc("23000", _SQLSERVER_DUP),
        )
    assert "mark failed" in caplog.text  # the instrument fired
    assert _SYNTHETIC_ID not in caplog.text
    assert "duplicate key" not in caplog.text.lower()


async def test_source_handler_failure_log_carries_no_driver_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #1661: on a SQL Server store the handler's write is itself a pyodbc call, and a 2628
    truncation quotes the value it refused, which ``safe_exc`` keeps.

    Red mutation: render the handler-failure log with ``safe_exc`` again. Reds here.
    """
    truncated = (
        "[22001] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]String or binary data would "
        "be truncated in table 'mf.dbo.messages', column 'control_id'. Truncated value: "
        f"'MRN{_SYNTHETIC_ID}'. (2628) (SQLExecDirectW)"
    )
    src = _src(body_column="payload")
    h = _RecordingHandler(exc=_driver_exc("22001", truncated))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(src, ["id", "payload"], [(1, "A")], h)
    assert "handler failed" in caplog.text  # the instrument fired
    assert "[22001] driver error 2628" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


class _FailingCloseCursor:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def close(self) -> None:
        raise self._exc


async def test_cursor_close_failure_log_carries_no_driver_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The cursor-close debug line took the bare exception, so a DEBUG log printed the driver text.

    Red mutation: pass the bare ``exc`` to ``_close_cursor``'s debug line again. Reds here.
    """
    exc = _driver_exc("23000", _SQLSERVER_DUP)
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.transports.database"):
        await database_module._close_cursor(_FailingCloseCursor(exc))
    assert "cursor close failed" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


async def test_source_handler_failure_log_is_scrubbed_and_bounded(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The handler-failure limb of the same line. The handler is pipeline code that can raise with a
    message built from the body, so an HL7-shaped span in it must not reach the log — and the whole
    rendering is length-bounded whatever its shape.

    ``safe_exc`` is a bound plus HL7-shaped redaction, NOT a guarantee that every identifier is gone.
    This asserts what it really provides — the type is kept, an HL7 span is scrubbed, the line is
    bounded — rather than a stronger claim it would not survive.

    Red mutation: pass the bare ``exc`` to the handler-failure log again. Both assertions red.
    """
    leaky = "PID|1||" + "9" * 400 + "^^^MF|" + "|DOE^JANE"
    src = _src(body_column="payload")
    h = _RecordingHandler(exc=RuntimeError(leaky))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(src, ["id", "payload"], [(1, "A")], h)
    assert "handler failed" in caplog.text  # the instrument fired
    assert "RuntimeError" in caplog.text  # the TYPE survives; safe_exc keeps it deliberately
    assert leaky not in caplog.text
    assert "9" * 400 not in caplog.text  # bounded, so the raw run cannot be reassembled


# A SQL Server 245 conversion error: a poll_statement's SELECT can raise it, and it names the column
# value it could not convert.
_SQLSERVER_CONVERT = (
    "[22018] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Conversion failed when "
    f"converting the nvarchar value 'MRN{_SYNTHETIC_ID}' to data type int. (245) (SQLExecDirectW)"
)


async def _run_one_failed_poll(src: DatabaseSource, poll_exc: Exception) -> None:
    """Run the real ``_run`` loop for one tick whose poll_statement raises ``poll_exc``. Bounded, so
    a loop that never reaches the poll fails the test rather than spinning on a zero interval."""
    _install_cursor(src, ["id", "payload"], [], _RecordingHandler(), poll_exc=poll_exc)
    src._poll_seconds = 0.0
    poll_once = src._poll_once

    async def once() -> None:
        src._stop.set()  # exit the loop after this one iteration
        await poll_once()

    src._poll_once = once  # type: ignore[method-assign]
    await asyncio.wait_for(src._run(), timeout=10)


@pytest.mark.parametrize(
    ("state", "message", "code"),
    [("22018", _SQLSERVER_CONVERT, "245"), ("23000", _SQLSERVER_DUP, "2627")],
)
async def test_source_poll_failure_log_carries_no_driver_value(
    caplog: pytest.LogCaptureFixture, state: str, message: str, code: str
) -> None:
    """BACKLOG #1661, the poll-failure limb: the ``_run`` loop logged a poll error with
    ``logger.exception``, whose traceback ends in the driver's own text and the value it quotes.

    ``caplog.text`` renders a record's ``exc_info`` with the stdlib formatter and no engine filter,
    so a traceback carrying the driver message shows up here. The frames must survive: they are the
    diagnostic. The sink test below runs the engine's own filter chain.

    Red mutation: restore ``logger.exception`` in the ``_run`` loop's poll-error arm. Both arms red.
    """
    src = _src(body_column="payload")
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(src, _driver_exc(state, message))
    assert "poll failed" in caplog.text  # the instrument fired
    assert _SYNTHETIC_ID not in caplog.text
    assert "duplicate key" not in caplog.text.lower()
    assert "Conversion failed" not in caplog.text
    assert f"RedactedDbError: DriverError [{state}] driver error {code}" in caplog.text
    assert "in _select" in caplog.text  # the frames are kept


async def test_source_poll_failure_traceback_renders_a_chained_driver_error_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A driver error wrapped by another, as ``raise X from driver_error``, prints both links with
    the stdlib's banner between them; neither link may print the driver's text.

    Red mutation: copy only the outermost link in ``_redacted_copy``. The banner assertion reds.
    """
    try:
        try:
            raise _driver_exc("23000", _SQLSERVER_DUP)
        except Exception as inner:
            raise RuntimeError("poll step failed") from inner
    except RuntimeError as outer:
        wrapped = outer
    src = _src(body_column="payload")
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(src, wrapped)
    assert "direct cause of the following exception" in caplog.text
    assert "DriverError [23000] driver error 2627" in caplog.text
    # No SQLSTATE and not the engine's own error, so its text is withheld (BACKLOG #5348).
    assert "RedactedDbError: RuntimeError [message withheld]" in caplog.text
    # The frame's source line still shows the literal; the exception line no longer does.
    assert "RuntimeError: poll step failed" not in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


#: A connect failure's text quoting DSN attributes back; synthetic, no real server or credential.
_DSN_ECHO = "login failed for DSN 'SERVER=db.invalid;UID=mefor_svc;PWD=SyntheticSecret1'"


@pytest.mark.parametrize("kind", [OSError, RuntimeError, ValueError])
async def test_source_poll_failure_withholds_a_no_sqlstate_error_text(
    caplog: pytest.LogCaptureFixture, kind: type[Exception]
) -> None:
    """BACKLOG #5348. A poll failure with no SQLSTATE, raised by no driver, logged ``safe_exc``'s
    bounded, redacted text, and a connect error of that shape can quote the DSN. It is named by its
    type alone now, as ``_lookup_connect_failure`` names one; the frames are kept.

    Red mutation: return ``_safe_db_error(exc, withhold=under)`` unconditionally in
    ``_poll_log_line``. The secret prints and every case reds."""
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), kind(_DSN_ECHO))
    assert "poll failed" in caplog.text
    assert f"RedactedDbError: {kind.__name__} [message withheld]" in caplog.text
    assert "SyntheticSecret1" not in caplog.text
    assert "mefor_svc" not in caplog.text
    assert "in _select" in caplog.text  # the frames are kept


@pytest.mark.parametrize("stage", ["connect", "probe"])
async def test_connect_and_probe_errors_carry_no_planted_dsn_credential(stage: str) -> None:
    """#5348, Manager ruling: ``_connect`` and ``_probe_db`` put ``_safe_db_error``'s text in their
    ``DeliveryError``, and for a no-SQLSTATE error that is ``safe_exc``'s, which keeps a DSN echo
    whole. That text would reach last_error, events, the alert and the test_connection detail.
    Red mutation: restore ``_safe_db_error`` in either arm. That stage reds."""
    failure = RuntimeError(_DSN_ECHO)
    dest = _dest()
    if stage == "connect":
        dest._pool = _RefusingPool(failure)
    else:
        dest._pool = _FakePool(_FakeConn(_FakeCursor(failure)))
    with pytest.raises(DeliveryError) as failed:
        await dest.test_connection()
    assert "SyntheticSecret1" not in str(failed.value)
    assert "mefor_svc" not in str(failed.value)
    assert str(failed.value).endswith(": RuntimeError")


async def test_source_mark_failure_log_carries_no_planted_dsn_credential(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """#5348, Manager ruling: the mark's borrow can open a connection, so its WARNING is
    credential-free. Red mutation: restore ``_safe_db_error`` in the mark-failure log. Reds."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(
            _src(body_column="payload"),
            ["id", "payload"],
            [(1, "A")],
            _RecordingHandler(),
            mark_exc=RuntimeError(_DSN_ECHO),
        )
    assert "mark failed (row will re-emit, a duplicate): RuntimeError" in caplog.text
    assert "SyntheticSecret1" not in caplog.text


async def test_source_finish_stop_log_carries_no_planted_dsn_credential(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """#5348, Manager ruling: ``_finish_stop`` logs a faulted poll task's error credential-free.
    Red mutation: restore ``_safe_db_error`` in that log. Reds here."""
    src = _src(body_column="payload")

    async def fault() -> None:
        raise RuntimeError(_DSN_ECHO)

    task = asyncio.ensure_future(fault())
    with contextlib.suppress(RuntimeError):
        await task
    src._task = task
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await src._finish_stop(task, interrupted=False)
    assert "poll task failed: RuntimeError" in caplog.text
    assert "SyntheticSecret1" not in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "DATABASE pool acquire timed out after 5s (pool exhausted or DB unresponsive)",
        "database driver refused statement_timeout (Error); set statement_timeout = 0 on this "
        "connection if it cannot take one",
    ],
)
async def test_source_poll_failure_keeps_the_engines_own_text(
    caplog: pytest.LogCaptureFixture, text: str
) -> None:
    """#5348, Manager ruling: the engine's own ``DeliveryError`` and ``NegativeAckError`` hold no
    driver text, so the poll log keeps their remedy. Red mutation: drop ``DeliveryError`` from
    ``_ENGINE_FIXED_TEXT``. Both red."""
    exc: Exception = (
        DeliveryError(text)
        if "acquire" in text
        else NegativeAckError(text, code="db", permanent=True)
    )
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), exc)
    assert f"RedactedDbError: {type(exc).__name__}: {text}" in caplog.text


_BORROW_REFUSALS = [
    pytest.param(
        database_module.AutocommitNotConfirmed(
            "DATABASE: a pooled connection did not keep autocommit mode after it was set; "
            "refusing to run a statement on it"
        ),
        "did not keep autocommit mode",
        id="autocommit",
    ),
    pytest.param(
        UngatedConnectionError(
            "odbc: aioodbc Connection cannot be wrapped by the call gate; refusing the connection"
        ),
        "cannot be wrapped by the call gate",
        id="ungated",
    ),
]


@pytest.mark.parametrize(("exc", "remedy"), _BORROW_REFUSALS)
async def test_the_engines_borrow_refusals_keep_their_text(
    caplog: pytest.LogCaptureFixture, exc: Exception, remedy: str
) -> None:
    """#5348, Manager ruling: ``AutocommitNotConfirmed`` and ``UngatedConnectionError`` are the
    engine's fixed text, so the poll log, the mark-failure log and the connect error keep it, as
    they keep a ``NegativeAckError``'s. Red mutation: drop the class from ``_ENGINE_FIXED_TEXT``.
    Every stage reds."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), exc)
        await _run_poll(
            _src(body_column="payload"),
            ["id", "payload"],
            [(1, "A")],
            _RecordingHandler(),
            mark_exc=exc,
        )
    assert f"RedactedDbError: {type(exc).__name__}: " in caplog.text
    assert f"a duplicate): {exc}" in caplog.text
    dest = _dest()
    dest._pool = _RefusingPool(exc)
    with pytest.raises(DeliveryError) as failed:
        await dest.test_connection()
    assert remedy in str(failed.value)


@pytest.mark.parametrize(
    ("exc", "kept"),
    [
        (ImportError("libodbc.so.2: cannot open shared object file"), "libodbc.so.2"),
        (database_module._DriverMissingError("install the 'sqlserver' extra"), "sqlserver"),
        (UnicodeDecodeError("utf-16-le", b"\x00", 0, 1, "truncated data"), "truncated data"),
    ],
)
async def test_source_poll_failure_keeps_a_load_failure_text(
    caplog: pytest.LogCaptureFixture, exc: Exception, kept: str
) -> None:
    """Control for #5348: a failed driver load names a library or the extra, and ``safe_exc``
    renders a codec error from its attributes; no DSN reaches any of them, so the text stays.
    Red mutation: drop the exemption in ``_poll_log_line``. Every case reds."""
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), exc)
    assert f"RedactedDbError: {type(exc).__name__}: " in caplog.text
    assert kept in caplog.text.split("RedactedDbError:", 1)[1]


def test_poll_log_line_names_an_error_with_no_arguments_by_type_alone() -> None:
    """#5348, review round 2: an empty ``TimeoutError()`` has no text, so 'withheld' would mislead.
    Red mutation: drop the ``exc.args`` test in ``_poll_log_line``."""
    assert database_module._poll_log_line(TimeoutError(), under=False) == "TimeoutError"


class _UnclassifiableError(DriverError):
    """An error whose ``sqlstate`` property raises something ``getattr`` does not swallow."""

    @property
    def sqlstate(self) -> str:
        raise RuntimeError("no state")


async def test_source_poll_failure_keeps_the_chain_when_one_link_cannot_be_classified(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """#5348, review round 1: ``_poll_log_line`` never raises, so one bad link keeps its frames and
    the rest of the chain. Red mutation: drop its ``try``. The whole traceback is withheld."""
    try:
        try:
            raise _driver_exc("23000", _SQLSERVER_DUP)
        except Exception as inner:
            raise _UnclassifiableError("x") from inner
    except _UnclassifiableError as outer:
        failure = outer
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), failure)
    assert "_UnclassifiableError [message withheld: RuntimeError while rendering it]" in caplog.text
    assert "DriverError [23000] driver error 2627" in caplog.text
    assert "traceback withheld" not in caplog.text


def test_credential_free_cause_never_raises() -> None:
    """#5348, batch 613 review: the mark-failure log and ``_finish_stop`` render through
    ``_credential_free_cause``, and the ``_safe_db_error`` it replaced there never raised. Red
    mutation: drop its ``try``. The ``sqlstate`` property's ``RuntimeError`` escapes."""
    assert database_module._credential_free_cause(_UnclassifiableError("x")) == (
        "_UnclassifiableError [message withheld: RuntimeError while rendering it]"
    )


@pytest.mark.parametrize("broken", ["fault", "render", "logger"])
async def test_finish_stop_closes_the_pool_whatever_the_fault_log_does(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    """#5348, batch 613 review: ``stop()`` runs during reload quiesce, so a faulted poll task's
    log line must not keep the pool open, and should not raise. ``fault``: an error whose
    ``sqlstate`` raises; red when neither ``_credential_free_cause`` nor ``_finish_stop`` guards
    it, since either guard prints the same note (``test_credential_free_cause_never_raises`` pins
    the helper's alone). ``render``: the renderer itself raises; red
    when ``_finish_stop`` does not guard its log line. ``logger``: every warning raises, so the
    raise reaches an ordinary ``stop()``; red when the close is not in a ``finally``. Under a
    cancel it must not replace the ``CancelledError``; red when the fallback's raise is kept."""
    src = _src(body_column="payload")
    fault_exc: Exception = _UnclassifiableError("x") if broken == "fault" else RuntimeError("y")
    if broken == "render":

        def raising(exc: BaseException) -> NoReturn:
            raise RecursionError("too deep")

        monkeypatch.setattr(database_module, "_credential_free_cause", raising)
    if broken == "logger":

        def refusing(*args: Any, **kwargs: Any) -> NoReturn:
            raise OSError("log sink gone")

        monkeypatch.setattr(database_module.logger, "warning", refusing)
    closed: list[float | None] = []

    async def aclose(*, timeout: float | None = None) -> None:
        closed.append(timeout)

    monkeypatch.setattr(src, "aclose", aclose)

    async def fault() -> None:
        raise fault_exc

    task = asyncio.ensure_future(fault())
    with contextlib.suppress(type(fault_exc)):
        await task
    src._task = task
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        if broken == "logger":
            with pytest.raises(OSError, match="log sink gone"):
                await src._finish_stop(task, interrupted=False)
            src._task = task
            closed.clear()
            await src._finish_stop(task, interrupted=True)  # under a cancel it never raises
            assert closed == [database_module._POOL_CLOSE_TIMEOUT_S]
            closed[:] = [None]
        else:
            await src._finish_stop(task, interrupted=False)
    assert closed == [None], "the pool was not closed"
    assert src._task is None
    if broken == "fault":
        assert (
            "poll task failed: _UnclassifiableError [message withheld: RuntimeError while "
            "rendering it]" in caplog.text
        )
    elif broken == "render":
        assert (
            "poll task failed: RuntimeError [message withheld: RecursionError while rendering it]"
            in caplog.text
        )


def _real_ungated_refusal(monkeypatch: pytest.MonkeyPatch) -> UngatedConnectionError:
    """The call gate's own refusal, raised by ``require_call_gate`` on an object it reads as a
    real aioodbc connection it cannot wrap, so its text is the shipped one, not a copy. Its
    once-per-process report set is replaced for the test, so no state leaks to another."""
    monkeypatch.setattr(odbc_call_gate, "_REPORTED", set())
    conn = type("Connection", (), {"__module__": "aioodbc.connection"})()
    with pytest.raises(UngatedConnectionError) as refused:
        require_call_gate(conn)
    return refused.value


def test_credential_free_cause_bounds_the_engines_text() -> None:
    """#5348, batch 613 review: an engine error's text is printed, so it takes a bound, as the
    ``safe_exc`` rendering it replaced did. Red mutation: print ``str(exc)`` unbounded, or cut
    it at a limit outside 300 to 440, or return no text for an error that has none."""
    long = DeliveryError("DATABASE connect failed: " + "word " * 4000)
    out = database_module._credential_free_cause(long)
    assert out.startswith("DATABASE connect failed: word")
    assert 300 <= len(out) <= 440  # 400 and the cut note: the remedy fits, little else does
    assert database_module._credential_free_cause(DeliveryError()) == "DeliveryError"


#: The real statement_timeout refusal ``_apply_statement_timeout`` builds, SQLSTATE form.
_TIMEOUT_REMEDY = (
    "database driver refused statement_timeout [HYC00]; set statement_timeout = 0 on this "
    "connection if it cannot take one"
)


@pytest.mark.parametrize("kind", ["ungated", "nak"])
async def test_the_engines_remedy_survives_whole_on_every_path(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """#5348, batch 613 review: the call-gate refusal is about 235 characters, and its remedy is
    its tail, so a 200-character bound cuts it. Every path keeps it whole: the poll log, alone and
    inside a connect failure, the mark log, the connect error, the probe cause and the stopped
    poll task's log. Red mutation, on ``ungated``: put back ``safe_exc``'s default bound in
    ``_poll_log_line``'s fixed-text arm, or a bound under 260 in ``_credential_free_cause``.
    ``nak`` is a control: its text is under 200 characters, and ``_connect`` re-raises it as it
    stands, so no bound mutation reds it; it shows a ``NegativeAckError`` remedy kept whole."""
    exc: Exception = (
        _real_ungated_refusal(monkeypatch)
        if kind == "ungated"
        else NegativeAckError(_TIMEOUT_REMEDY, code="HYC00", permanent=True, config_fault=True)
    )
    text = str(exc)
    if kind == "ungated":
        assert len(text) > 230 and text.endswith("(BACKLOG #5005)")  # the instrument
    wrapped = DeliveryError(f"DATABASE connect failed: {text}")
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), exc)
        await _run_one_failed_poll(_src(body_column="payload"), wrapped)
        await _run_poll(
            _src(body_column="payload"),
            ["id", "payload"],
            [(1, "A")],
            _RecordingHandler(),
            mark_exc=exc,
        )
    assert f"RedactedDbError: {type(exc).__name__}: {text}\n" in caplog.text
    assert f"RedactedDbError: DeliveryError: DATABASE connect failed: {text}\n" in caplog.text
    assert f"a duplicate): {text}\n" in caplog.text
    dest = _dest()
    dest._pool = _RefusingPool(exc)
    with pytest.raises(DeliveryError) as failed:
        await dest.test_connection()
    assert str(failed.value).endswith(text)
    assert database_module._probe_failure_cause(exc) == text

    src = _src(body_column="payload")

    async def aclose(*, timeout: float | None = None) -> None:
        return None

    monkeypatch.setattr(src, "aclose", aclose)

    async def fault() -> None:
        raise wrapped

    task = asyncio.ensure_future(fault())
    with contextlib.suppress(DeliveryError):
        await task
    src._task = task
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await src._finish_stop(task, interrupted=False)
    assert f"poll task failed: DATABASE connect failed: {text}\n" in caplog.text


@pytest.mark.parametrize("fmt", ["text", "json"])
async def test_source_poll_failure_reaches_a_sink_as_a_multiline_traceback(
    fmt: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the engine's own handler chain, the traceback lands in ``exc_text``, so the text
    sink keeps one physical line per traceback line and the JSON sink has an ``exception`` key.

    A traceback built into the message instead is collapsed onto one line by the control-character
    scrub, which escapes the message's line breaks.

    Red mutation: log the rendered traceback as a ``%s`` argument with no ``exc_info``. Both red.
    """
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(_make_formatter(fmt))
    _install_phi_filters(handler)
    log = logging.getLogger("messagefoundry.transports.database")
    # Pinned, since other tests move these: the record must reach the handler.
    monkeypatch.setattr(logging.root.manager, "disable", logging.NOTSET)
    monkeypatch.setattr(log, "disabled", False)
    monkeypatch.setattr(log, "level", logging.DEBUG)
    log.addHandler(handler)
    try:
        await _run_one_failed_poll(
            _src(body_column="payload"), _driver_exc("22018", _SQLSERVER_CONVERT)
        )
    finally:
        log.removeHandler(handler)
    out = stream.getvalue()
    assert "poll failed" in out
    assert _SYNTHETIC_ID not in out
    if fmt == "json":
        exception = json.loads(out.splitlines()[-1])["exception"]
        assert "DriverError [22018] driver error 245" in exception
    else:
        assert len(out.splitlines()) > 3  # the frames kept their line breaks
        assert "DriverError [22018] driver error 245" in out


class _UnprintableDriverError(DriverError):
    """A driver-shaped error whose ``__str__`` raises."""

    def __str__(self) -> str:
        raise AttributeError("no message")


async def test_source_poll_failure_log_survives_an_unprintable_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The render runs in the poll loop's error arm, so an error that cannot be printed must not
    kill the poller: its line becomes a fixed note and its frames are kept.

    Red mutation: drop the ``try`` in ``_safe_db_error``. The direct call below raises. In the poll
    log ``_poll_log_line``'s own ``try`` (BACKLOG #5348) then prints the same note, so the log
    assertions alone no longer discriminate that mutation.
    """
    exc = _UnprintableDriverError("22018", _SQLSERVER_CONVERT)
    assert _safe_db_error(exc) == (
        "_UnprintableDriverError [message withheld: AttributeError while rendering it]"
    )
    src = _src(body_column="payload")
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(src, exc)
    assert "poll failed" in caplog.text
    assert "message withheld: AttributeError while rendering it" in caplog.text
    assert "in _select" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


async def test_source_poll_failure_log_survives_a_failed_copy(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A copy that fails gives a fixed note naming the failure, and the poller keeps running.

    Red mutation: drop the ``try`` in ``_safe_db_exc_info``. ``_run`` raises here.
    """

    def broken(exc: BaseException, made: dict[int, Any]) -> NoReturn:
        raise RecursionError("too deep")

    monkeypatch.setattr(database_module, "_redacted_copy", broken)
    src = _src(body_column="payload")
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(src, _driver_exc("22018", _SQLSERVER_CONVERT))
    assert "traceback withheld: RecursionError while rendering DriverError" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


class _AsyncpgShapedError(Exception):
    """asyncpg's shape: the SQLSTATE in a class attribute, the message in ``args[0]``, and a
    ``DETAIL`` line in ``str()`` that quotes the key."""

    __module__ = "asyncpg.exceptions._base"
    sqlstate = "23505"

    def __str__(self) -> str:
        return (
            'duplicate key value violates unique constraint "ux_x"\n'
            f"DETAIL:  Key (control_id)=(MRN{_SYNTHETIC_ID}) already exists."
        )


async def test_source_handler_failure_log_names_an_asyncpg_error_by_sqlstate(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """On a PostgreSQL store the handler's write raises asyncpg's error, whose SQLSTATE is not in
    ``args[0]``, and ``safe_exc`` keeps its ``DETAIL`` line.

    Red mutation: drop the ``sqlstate`` attribute read in ``_log_sqlstate``. Reds here.
    """
    src = _src(body_column="payload")
    h = _RecordingHandler(exc=_AsyncpgShapedError("duplicate key value"))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(src, ["id", "payload"], [(1, "A")], h)
    assert "_AsyncpgShapedError [23505]" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


def test_lookup_connect_failure_names_a_unicode_error_by_type_alone() -> None:
    """``_lookup_connect_failure`` promises a type alone for an error with no SQLSTATE. A codec name
    such as ``ascii`` passes ``_sqlstate``'s shape, so a Unicode error must still get its type alone.

    Red mutation: drop the ``UnicodeError`` test in ``_lookup_connect_failure``. Reds here.
    """
    exc = UnicodeEncodeError("ascii", "MRN\xe9", 3, 4, "ordinal not in range(128)")
    assert _lookup_connect_failure("DB_X", exc) == (
        "db_lookup on 'DB_X': could not open a connection (UnicodeEncodeError)"
    )


@pytest.mark.parametrize(
    "exc",
    [
        UnicodeEncodeError("ascii", "MRN\xe9", 3, 4, "ordinal not in range(128)"),
        UnicodeDecodeError("utf-8", b"MRN\xfe", 3, 4, "invalid start byte"),
        RuntimeError(UnicodeEncodeError("ascii", "MRN\xe9", 3, 4, "ordinal not in range(128)")),
        ValueError("ascii", UnicodeEncodeError("ascii", "MRN\xe9", 3, 4, "ordinal not in range")),
    ],
)
def test_safe_db_error_renders_a_unicode_error_as_safe_exc_does(exc: Exception) -> None:
    """``tests/test_unicode_error_log_paths.py`` counts ``_safe_db_error`` as a safe renderer, so it
    must give a Unicode error exactly what ``safe_exc`` gives. ``ascii`` is five alphanumerics, the
    shape ``_sqlstate`` reads as a SQLSTATE, so the first case is the one that needs the guard.

    Red mutation: drop the ``UnicodeError`` guard in ``_safe_db_error``. The ``ascii`` case reds.
    """
    assert _safe_db_error(exc) == safe_exc(exc)


#: The value a driver's own message quotes back, which no rendering below may carry.
_QUOTED_ARGUMENT = f"invalid input for query argument $1: 'MRN{_SYNTHETIC_ID}' (str expected)"


class _ClientSideDataError(Exception):
    """asyncpg's client-side ``DataError`` shape: raised before the server sees the statement, so
    it has no ``sqlstate``, and its message quotes the argument it could not encode."""

    __module__ = "asyncpg.exceptions._base"


class _DbApiError(Exception):
    """A DB-API 2.0 driver's error with no SQLSTATE in ``args[0]``, from :func:`_dbapi_driver`."""

    __module__ = "synthetic_dbapi_driver"


@pytest.fixture
def _dbapi_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    """A module named as :class:`_DbApiError` says, with the DB-API ``apilevel`` marker."""
    module = types.ModuleType("synthetic_dbapi_driver")
    module.apilevel = "2.0"  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "synthetic_dbapi_driver", module)


_NO_SQLSTATE_DRIVER_ERRORS = [
    pytest.param(_ClientSideDataError, id="asyncpg client-side"),
    pytest.param(_DbApiError, id="DB-API driver"),
]


@pytest.mark.usefixtures("_dbapi_driver")
@pytest.mark.parametrize("kind", _NO_SQLSTATE_DRIVER_ERRORS)
def test_safe_db_error_withholds_a_driver_message_with_no_sqlstate(kind: type[Exception]) -> None:
    """BACKLOG #1661, engine PR 2658's finding 4: a driver error with no SQLSTATE took ``safe_exc``,
    which kept the quoted argument. It renders as its type alone now.

    Red mutation: drop the ``_raised_by_a_driver`` arm in ``_safe_db_error``. Both cases red.
    """
    rendered = _safe_db_error(kind(_QUOTED_ARGUMENT))
    assert _SYNTHETIC_ID not in rendered
    assert rendered == f"{kind.__name__} [driver message withheld]"


def test_safe_db_error_keeps_safe_exc_for_an_error_no_driver_raised() -> None:
    """The control: a bug or an unreachable host keeps ``safe_exc``'s text, its diagnostic."""
    exc = ConnectionRefusedError(111, "Connection refused")
    assert _safe_db_error(exc) == safe_exc(exc)
    assert "Connection refused" in _safe_db_error(exc)


@pytest.mark.usefixtures("_dbapi_driver")
@pytest.mark.parametrize("kind", _NO_SQLSTATE_DRIVER_ERRORS)
async def test_source_logs_carry_no_value_from_a_driver_error_with_no_sqlstate(
    caplog: pytest.LogCaptureFixture, kind: type[Exception]
) -> None:
    """The handler-failure arm and the poll-failure traceback (``_safe_db_exc_info``) both render
    through ``_safe_db_error``, so neither carries the quoted value.

    Red mutation: drop the ``_raised_by_a_driver`` arm in ``_safe_db_error``. Both arms red.
    """
    src = _src(body_column="payload")
    h = _RecordingHandler(exc=kind(_QUOTED_ARGUMENT))
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.database"):
        await _run_poll(src, ["id", "payload"], [(1, "A")], h)
        await _run_one_failed_poll(_src(body_column="payload"), kind(_QUOTED_ARGUMENT))
    assert "handler failed" in caplog.text and "poll failed" in caplog.text  # both arms fired
    assert f"{kind.__name__} [driver message withheld]" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


async def test_a_builtin_cause_under_a_driver_error_is_withheld(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """asyncpg raises its client-side ``DataError`` from the codec's builtin error, whose message
    quotes the value too, and a traceback prints that cause first.

    Red mutation: drop ``under`` in ``_redacted_copy``. The cause then renders as
    ``ValueError [message withheld]`` (BACKLOG #5348's rule), not as withheld under a driver error,
    so the assertion reds; ``under`` still decides that a SQLSTATE-shaped ``args[0]`` on such a
    link is not printed.
    """
    try:
        try:
            raise ValueError(f"invalid literal for int() with base 10: 'MRN{_SYNTHETIC_ID}'")
        except ValueError as codec:
            raise _ClientSideDataError(_QUOTED_ARGUMENT) from codec
    except _ClientSideDataError as driver_error:
        failure = driver_error
    with caplog.at_level(logging.ERROR, logger="messagefoundry.transports.database"):
        await _run_one_failed_poll(_src(body_column="payload"), failure)
    assert "direct cause of the following exception" in caplog.text
    assert "RedactedDbError: ValueError [message withheld under a driver error]" in caplog.text
    assert _SYNTHETIC_ID not in caplog.text


@pytest.mark.usefixtures("_dbapi_driver")
def test_a_link_under_a_driver_error_names_no_sqlstate_shaped_value() -> None:
    """Under a driver error, a non-driver link's ``args[0]`` of five alphanumerics may be a value,
    so it is not read as a SQLSTATE.

    Red mutation: drop the ``withhold and not driver`` arm in ``_safe_db_error``. Reds here.
    """
    assert (
        _safe_db_error(KeyError("A4242"), withhold=True)
        == "KeyError [message withheld under a driver error]"
    )
    assert _safe_db_error(_DbApiError("23505"), withhold=True) == "_DbApiError [23505]"


def test_a_sqlite_error_keeps_its_result_code_name() -> None:
    """SQLite has no SQLSTATE, so its result-code name is the one diagnostic left to name."""
    import sqlite3

    exc = sqlite3.OperationalError(f"no such column: MRN{_SYNTHETIC_ID}")
    exc.sqlite_errorname = "SQLITE_ERROR"
    assert _safe_db_error(exc) == "OperationalError [driver message withheld SQLITE_ERROR]"
    exc.sqlite_errorname = f"MRN{_SYNTHETIC_ID}"  # not a result-code name: not printed
    assert _safe_db_error(exc) == "OperationalError [driver message withheld]"


@pytest.mark.usefixtures("_dbapi_driver")
@pytest.mark.parametrize("kind", _NO_SQLSTATE_DRIVER_ERRORS)
@pytest.mark.parametrize("stage", ["connect", "probe"])
async def test_probe_failure_text_carries_no_value_from_a_driver_error_with_no_sqlstate(
    kind: type[Exception], stage: str
) -> None:
    """``_probe_db``'s two no-SQLSTATE arms build the ``DeliveryError`` that ``test_connection``
    raises, so its text is what an operator's connection test shows.

    Red mutation: restore ``safe_exc`` in either arm of ``_probe_db``. That stage reds. Since
    #5348 both arms name a no-SQLSTATE error by its type alone (``_credential_free_detail``).
    """
    failure = kind(_QUOTED_ARGUMENT)
    dest = _dest()
    if stage == "connect":
        dest._pool = _RefusingPool(failure)
    else:
        dest._pool = _FakePool(_FakeConn(_FakeCursor(failure)))
    with pytest.raises(DeliveryError) as failed:
        await dest.test_connection()
    assert _SYNTHETIC_ID not in str(failed.value)
    assert str(failed.value).endswith(f": {kind.__name__}")


async def test_source_run_loop_survives_a_poll_error() -> None:
    src = _src(body_column="payload")
    calls: list[int] = []

    async def boom() -> None:
        calls.append(1)
        src._stop.set()  # exit the loop after this one iteration
        raise RuntimeError("poll blew up")

    src._poll_once = boom  # type: ignore[method-assign]
    src._poll_seconds = 0.0
    await src._run()  # must NOT propagate — a bad poll never kills the poller
    assert calls == [1]


# --- source: leader-gating (Track B Step 4b) --------------------------------


def test_source_declares_polls_shared_resource() -> None:
    # A polled DB table is a shared external resource — the runner reads this flag to leader-gate it.
    assert DatabaseSource.polls_shared_resource is True


async def test_source_run_loop_skips_poll_when_gate_false() -> None:
    # A follower (leader_gate() -> False) must NOT execute poll_statement nor mark any rows: the loop
    # ticks but _poll_once is never reached, so the shared table is untouched (no duplicate intake).
    src = _src(body_column="payload")
    src._leader_gate = lambda: False
    src._poll_seconds = 0.0
    polled = {"n": 0}

    async def spy() -> None:  # would run poll_statement + marks if reached
        polled["n"] += 1
        src._stop.set()
        raise AssertionError("a follower must not poll")

    src._poll_once = spy  # type: ignore[method-assign]
    # Let the loop spin a few ticks, then stop it (a follower never sets _stop itself via the spy).
    runner = asyncio.create_task(src._run())
    await asyncio.sleep(0.02)
    src._stop.set()
    await runner
    assert polled["n"] == 0  # poll_once was gated out every tick


async def test_source_follower_real_poll_issues_no_sql() -> None:
    # Higher-fidelity follower test (matches the FILE source's end-to-end check): let the REAL
    # _poll_once run under a False gate against a pool that counts and refuses every acquire. The
    # gate must short-circuit before any acquire/SELECT/mark, so a regression where _may_poll
    # returns True but _poll_once is reached shows up as a nonzero acquire count.
    #
    # THE COUNT IS THE ASSERTION, and the raise on its own asserts nothing (BACKLOG #1667): _run
    # deliberately catches every Exception so that a poll error cannot kill the poller, and
    # AssertionError is an Exception, so a poisoned acquire is swallowed and logged like any other
    # poll failure. `await runner` returns cleanly whether the gate holds or not.
    acquires = {"n": 0}

    class _PoisonPool:
        async def acquire(self) -> object:
            acquires["n"] += 1
            raise AssertionError("a follower must not acquire a connection / issue any SQL")

    src = _src(body_column="payload")
    src._pool = _PoisonPool()  # already-built pool → _get_pool returns it without reconnecting
    src._handler = _RecordingHandler()
    src._leader_gate = lambda: False
    src._poll_seconds = 0.0
    runner = asyncio.create_task(src._run())
    await asyncio.sleep(0.02)  # several ticks — each must skip the poison pool
    src._stop.set()
    await runner  # must not raise: the gate kept the real _poll_once away from the pool
    assert acquires["n"] == 0  # the gate short-circuited every tick before any SQL was issued


async def test_source_run_loop_polls_when_gate_true() -> None:
    # A leader (leader_gate() -> True) polls exactly as the un-gated default does.
    src = _src(body_column="payload")
    src._leader_gate = lambda: True
    src._poll_seconds = 0.0
    calls: list[int] = []

    async def spy() -> None:
        calls.append(1)
        src._stop.set()  # one iteration then exit

    src._poll_once = spy  # type: ignore[method-assign]
    await src._run()
    assert calls == [1]  # the gate was True → poll_once ran


async def test_source_may_poll_logs_transition_once_then_resumes() -> None:
    # _may_poll is the gate check: False while a follower, True once leader, and it flips its
    # transition flag so it logs once per transition rather than every skipped tick.
    src = _src(body_column="payload")
    leader = {"on": False}
    src._leader_gate = lambda: leader["on"]
    assert src._may_poll() is False and src._skipping is True
    assert src._may_poll() is False and src._skipping is True  # still a follower (no re-flip)
    leader["on"] = True
    assert src._may_poll() is True and src._skipping is False  # became leader → resume


async def test_source_stop_closes_the_pool() -> None:
    src = _src(body_column="payload")
    pool = _SrcPool(_SrcConn(_SrcCursor(["id", "payload"], [])))
    src._pool = pool

    async def handler(raw: bytes) -> str | None:
        return None

    await src.start(handler)
    await src.stop()
    assert src._task is None
    assert pool.closed  # aclose drained the pool


_MARKED_1 = [("UPDATE mf_inbox SET status='DONE' WHERE id=?", (1,))]


class _StepCursor(_SrcCursor):
    """A source cursor that can hold a mark open, hold the cursor close that follows a mark, or hang
    every select from the ``hang_from``-th on, so a test can cancel stop() at a chosen point of the
    poll. With ``hold_through_cancel``, a held mark that is cancelled keeps the task until that
    event is set, then lets the cancel out: a driver call that does not yield to a cancel."""

    def __init__(
        self,
        columns: list[str],
        rows: list[tuple[Any, ...]],
        *,
        mark_gate: asyncio.Event | None = None,
        close_gate: asyncio.Event | None = None,
        hang_from: int | None = None,
        hold_through_cancel: asyncio.Event | None = None,
    ) -> None:
        super().__init__(columns, rows)
        self.mark_gate = mark_gate
        self.hold_through_cancel = hold_through_cancel
        self.in_held_cancel = asyncio.Event()
        self.close_gate = close_gate
        self.hang_from = hang_from
        self.selects = 0
        self.in_mark = asyncio.Event()
        self.in_select = asyncio.Event()
        self.in_close = asyncio.Event()
        self.marking = False

    async def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        if params is None:
            self.selects += 1
            if self.hang_from is not None and self.selects >= self.hang_from:
                self.in_select.set()
                await asyncio.Event().wait()
        else:
            self.in_mark.set()
            self.marking = True  # until the close that follows this mark
            if self.mark_gate is not None:
                try:
                    await self.mark_gate.wait()
                except asyncio.CancelledError:
                    if self.hold_through_cancel is None:
                        raise
                    self.in_held_cancel.set()
                    await self.hold_through_cancel.wait()
                    raise
        await super().execute(sql, params)

    async def close(self) -> None:
        marking, self.marking = self.marking, False
        if self.close_gate is not None and marking:
            self.in_close.set()
            await self.close_gate.wait()  # a driver close on an executor thread, held


class _CountingPool(_SrcPool):
    """Counts the connections in use and, as aioodbc's ``wait_closed`` does, closes only once every
    one is back, so a skipped ``release`` hangs the close instead of passing unseen."""

    def __init__(self, conn: _SrcConn) -> None:
        super().__init__(conn)
        self.in_use = 0
        self._all_back = asyncio.Event()
        self._all_back.set()

    async def acquire(self) -> _SrcConn:
        self.in_use += 1
        self._all_back.clear()
        return self._conn

    async def release(self, conn: _SrcConn) -> None:
        self.in_use -= 1
        if self.in_use == 0:
            self._all_back.set()

    async def wait_closed(self) -> None:
        await self._all_back.wait()


async def _started(
    cur: _StepCursor,
    handler: Callable[[bytes], Awaitable[str | None]],
    *,
    leader_gate: Callable[[], bool] | None = None,
) -> tuple[DatabaseSource, asyncio.Task[None]]:
    src = _src(body_column="payload")
    src._pool = _CountingPool(_SrcConn(cur))
    src._poll_seconds = 0.0
    await src.start(handler, leader_gate=leader_gate)
    assert src._task is not None
    return src, src._task


async def _cancelled_stop(src: DatabaseSource) -> asyncio.Task[None]:
    stop = asyncio.create_task(src.stop())
    await asyncio.sleep(0)  # stop() is now waiting on the poll task
    stop.cancel()
    await asyncio.sleep(0)
    return stop


async def test_a_cancelled_stop_lets_the_row_in_hand_off_mark_itself() -> None:
    """BACKLOG #1620, ADR 0157 Amendment B: a teardown cancelled from outside cuts every inbound
    stop still running after its grace. Cutting a Database poll between the store commit and the
    mark re-emits that row, a duplicate. So a cancelled stop() first lets the row step finish.
    Mutation: join the task with a cancelling ``gather`` again (head 030780600). Red: the
    handler is cut and the row is never marked."""
    cur = _StepCursor(["id", "payload"], [(1, "AAA"), (2, "BBB")])
    entered = asyncio.Event()
    release = asyncio.Event()
    bodies: list[bytes] = []

    async def handler(raw: bytes) -> str | None:
        bodies.append(raw)
        entered.set()
        await release.wait()  # the durable store commit, in flight
        return None

    src, poll = await _started(cur, handler)
    pool = src._pool
    await asyncio.wait_for(entered.wait(), 5.0)
    stop = await _cancelled_stop(src)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.done() and not poll.cancelled()  # joined, and it ended on its own
    assert bodies == [b"AAA"]  # the stop check kept the second row back
    assert cur.marks == _MARKED_1
    assert src._task is None and pool.closed  # a popped source leaks no pool


async def test_a_cancelled_stop_lets_a_mark_in_flight_finish() -> None:
    """The protected step covers the mark, not only the hand-off. Mutation: set the flag around the
    handler call alone. Red: the mark is cut and the committed row re-emits."""
    gate = asyncio.Event()
    cur = _StepCursor(["id", "payload"], [(1, "AAA")], mark_gate=gate)

    async def handler(raw: bytes) -> str | None:
        return None

    src, poll = await _started(cur, handler)
    await asyncio.wait_for(cur.in_mark.wait(), 5.0)
    stop = await _cancelled_stop(src)
    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert not poll.cancelled()
    assert cur.marks == _MARKED_1


async def test_a_hung_row_step_is_cut_after_the_row_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    """The wait for a row step is bounded, so a hung store write or mark cannot make the poll task
    uncuttable. Mutation: wait for the step with no timeout. Red: wait_for times out."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 0.05)
    entered = asyncio.Event()

    async def handler(raw: bytes) -> str | None:
        entered.set()
        await asyncio.Event().wait()
        return None

    cur = _StepCursor(["id", "payload"], [(1, "AAA")])
    src, poll = await _started(cur, handler)
    await asyncio.wait_for(entered.wait(), 5.0)
    stop = await _cancelled_stop(src)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.cancelled()  # cut, and joined before the cancel was re-raised
    assert cur.marks == []
    assert src._task is None


async def test_a_second_cancel_cuts_the_row_step_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second cancel to the stop task, after the first, does not wait out the row grace.
    Mutation: suppress CancelledError around the row-grace wait. Red: wait_for times out."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 60.0)
    entered = asyncio.Event()

    async def handler(raw: bytes) -> str | None:
        entered.set()
        await asyncio.Event().wait()
        return None

    src, poll = await _started(_StepCursor(["id", "payload"], [(1, "AAA")]), handler)
    await asyncio.wait_for(entered.wait(), 5.0)
    stop = await _cancelled_stop(src)
    stop.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.cancelled()


async def test_two_coalesced_cancels_cut_the_row_step_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two cancels in one loop turn reach stop() as one CancelledError; the cancelling() baseline
    still reads them as a second cancel. Mutation: drop the ``again`` check. Red: wait_for times
    out on the row grace."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 60.0)
    entered = asyncio.Event()

    async def handler(raw: bytes) -> str | None:
        entered.set()
        await asyncio.Event().wait()
        return None

    src, poll = await _started(_StepCursor(["id", "payload"], [(1, "AAA")]), handler)
    pool = src._pool
    await asyncio.wait_for(entered.wait(), 5.0)
    stop = asyncio.create_task(src.stop())
    await asyncio.sleep(0)
    stop.cancel()
    stop.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.cancelled()
    assert pool.closed  # the cancel path still closes the pool


async def test_control_a_cancelled_stop_cuts_a_select_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: outside the row step a cancelled stop() cuts at once, with nothing handed off. One
    row is fully handled first, so this also turns red if the flag is not reset after a row
    (mutation: drop the reset), because the cut would then wait out the row grace."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 60.0)
    cur = _StepCursor(["id", "payload"], [(1, "AAA")], hang_from=2)
    bodies: list[bytes] = []

    async def handler(raw: bytes) -> str | None:
        bodies.append(raw)
        return None

    src, poll = await _started(cur, handler)
    pool = src._pool
    await asyncio.wait_for(cur.in_select.wait(), 5.0)
    assert bodies == [b"AAA"] and cur.marks == _MARKED_1
    stop = await _cancelled_stop(src)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.cancelled()
    assert pool.closed and src._task is None


async def test_a_cancel_in_a_cursor_close_still_releases_the_connection() -> None:
    """BACKLOG #1620: ``_close_cursor`` catches ``Exception`` only, so a cancel that lands in the
    close used to skip the ``pool.release`` after it, and the pool then waited for that connection
    forever. The release now waits for the close, which the cancel does not interrupt, so the
    connection never goes back to the pool busy. Red on head 9a719f564: the connection is still
    counted in use after the close has finished."""
    close_gate = asyncio.Event()
    cur = _StepCursor(["id", "payload"], [], close_gate=close_gate)
    src = _src(body_column="payload")
    pool = _CountingPool(_SrcConn(cur))
    src._pool = pool
    mark = asyncio.create_task(src._mark({"id": 1, "payload": "AAA"}))
    await asyncio.wait_for(cur.in_close.wait(), 5.0)
    mark.cancel()
    with pytest.raises(asyncio.CancelledError):
        await mark
    assert pool.in_use == 1  # the close is still running on its driver thread
    close_gate.set()
    await asyncio.wait_for(pool.wait_closed(), 5.0)
    assert pool.in_use == 0


async def _noop(raw: bytes) -> str | None:
    return None


async def _cancelled_in_a_held_mark(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[DatabaseSource, asyncio.Task[None], _CountingPool, asyncio.Task[None], _StepCursor]:
    """Start a poll whose mark never returns and does not yield to the cut until
    ``hold_through_cancel`` is set, then cancel stop() once, so the row grace runs out and the cut
    lands in the mark. Since BACKLOG #2394 a cut task no longer waits for its cursor close, so the
    mark's call is what keeps the task alive past the cut."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 0.05)
    monkeypatch.setattr(database_module, "_POOL_CLOSE_TIMEOUT_S", 0.05, raising=False)
    cur = _StepCursor(
        ["id", "payload"],
        [(1, "AAA")],
        mark_gate=asyncio.Event(),
        hold_through_cancel=asyncio.Event(),
    )
    src, poll = await _started(cur, _noop)
    pool = src._pool
    await asyncio.wait_for(cur.in_mark.wait(), 5.0)
    return src, poll, pool, await _cancelled_stop(src), cur


async def test_a_further_cancel_during_the_cut_cannot_hang_the_pool_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cancel to stop() while the cut poll task is still held by its call is not forwarded into
    the task. stop() returns with the task still registered and the pool closed under it; the held
    connection goes back once the call lets go, and the next stop() joins the task. Red on head
    9a719f564, whose cancelling ``gather`` forwarded the cancel into the task's cleanup, skipped
    the release, and hung in ``wait_closed``."""
    src, poll, pool, stop, cur = await _cancelled_in_a_held_mark(monkeypatch)
    assert cur.hold_through_cancel is not None
    await asyncio.wait_for(cur.in_held_cancel.wait(), 5.0)  # the grace ran out and the mark was cut
    stop.cancel()
    done, _ = await asyncio.wait({stop}, timeout=5.0)  # wait: see the next test
    assert done and stop.cancelled()
    assert src._task is poll and not poll.done() and pool.closed and src._pool is None
    cur.hold_through_cancel.set()
    await asyncio.wait_for(src.stop(), 5.0)
    assert poll.cancelled() and src._task is None
    # The cut mark's connection goes back from a detached step once its close ends (#2394).
    await asyncio.wait_for(pool.wait_closed(), 5.0)
    assert pool.in_use == 0
    assert cur.marks == []


async def test_a_cut_task_a_driver_call_holds_does_not_hold_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The join of the cut task is bounded: a driver call that does not yield to the cut keeps the
    task alive past it, and stop() still returns, with the pool closed so a source nobody stops
    again leaks no connection. Red on head 9a719f564: stop() never returns. ``raising=False`` lets
    the test run, and fail on time, against a head without the bounds."""
    monkeypatch.setattr(database_module, "_CUT_JOIN_TIMEOUT_S", 0.05, raising=False)
    src, poll, pool, stop, cur = await _cancelled_in_a_held_mark(monkeypatch)
    assert cur.hold_through_cancel is not None
    try:
        # wait, not wait_for: on a head without the bound, wait_for's own cancel of the hung stop
        # would hang the test instead of failing it.
        done, _ = await asyncio.wait({stop}, timeout=5.0)
        assert done, "a cancelled stop() did not return behind a held driver call"
        assert stop.cancelled()
        assert src._task is poll and not poll.done() and pool.closed
    finally:
        cur.hold_through_cancel.set()
        await asyncio.wait_for(asyncio.gather(poll, return_exceptions=True), 5.0)
    await asyncio.wait_for(pool.wait_closed(), 5.0)
    assert pool.in_use == 0


async def test_the_pool_close_is_bounded() -> None:
    """aclose() given a timeout waits for the pool no longer, and drops the pool either way, so a
    connection a hung driver call holds cannot hold a cancelled stop(). Red on head 9a719f564,
    whose aclose() takes no bound."""
    src = _src(body_column="payload")
    pool = _CountingPool(_SrcConn(_SrcCursor([], [])))
    src._pool = pool
    await pool.acquire()  # held, never released
    await asyncio.wait_for(src.aclose(timeout=0.05), 5.0)
    assert pool.closed and src._pool is None


async def test_a_failed_unbounded_pool_close_is_retried_by_the_next_stop() -> None:
    """An uncancelled stop() keeps the pool until its close succeeds, so a retried stop() finishes
    the close. Mutation: drop the reference before the unbounded wait. Red: the retry sees no pool
    and the close is never finished."""

    class _FailOnce(_SrcPool):
        def __init__(self, conn: _SrcConn) -> None:
            super().__init__(conn)
            self.attempts = 0

        async def wait_closed(self) -> None:
            self.attempts += 1
            if self.attempts == 1:
                raise RuntimeError("close failed")

    src = _src(body_column="payload")
    pool = _FailOnce(_SrcConn(_SrcCursor([], [])))
    src._pool = pool
    with pytest.raises(RuntimeError):
        await src.stop()
    assert src._pool is pool
    await src.stop()
    assert pool.attempts == 2 and src._pool is None


@pytest.mark.parametrize("leader", [True, False])
async def test_the_row_grace_is_fenced_on_leadership(
    monkeypatch: pytest.MonkeyPatch, leader: bool
) -> None:
    """ADR 0157: a demoted node must not keep writing to the shared poll table, so a cancelled
    stop() gives the row step its grace only while this node leads; a non-leader cuts at once. The
    leader case is the control. Red on head 9a719f564 (leader=False): wait_for times out on the
    row grace."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 60.0)
    leads = [True]
    entered = asyncio.Event()
    release = asyncio.Event()

    async def handler(raw: bytes) -> str | None:
        entered.set()
        await release.wait()  # the durable store commit, in flight
        return None

    cur = _StepCursor(["id", "payload"], [(1, "AAA")])
    src, poll = await _started(cur, handler, leader_gate=lambda: leads[0])
    await asyncio.wait_for(entered.wait(), 5.0)
    leads[0] = leader  # a demotion clears the cached gate before the teardown runs
    stop = await _cancelled_stop(src)
    if leader:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    if leader:
        assert not poll.cancelled() and cur.marks == _MARKED_1
    else:
        assert poll.cancelled() and cur.marks == []


async def test_a_demotion_during_the_row_grace_ends_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Leadership is re-read during the grace, not only when the cancel lands. Mutation: read it
    once. Red: wait_for times out on the row grace."""
    monkeypatch.setattr(database_module, "_ROW_STEP_GRACE_S", 60.0)
    leads = [True]
    entered = asyncio.Event()

    async def handler(raw: bytes) -> str | None:
        entered.set()
        await asyncio.Event().wait()
        return None

    cur = _StepCursor(["id", "payload"], [(1, "AAA")])
    src, poll = await _started(cur, handler, leader_gate=lambda: leads[0])
    await asyncio.wait_for(entered.wait(), 5.0)
    stop = await _cancelled_stop(src)
    await asyncio.sleep(0.1)  # inside the grace, still the leader
    assert not stop.done()
    leads[0] = False
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stop, 5.0)
    assert poll.cancelled() and cur.marks == []


@pytest.mark.parametrize("missing", ["server", "database", "poll_statement"])
def test_source_requires_core_settings(missing: str) -> None:
    base: dict[str, Any] = dict(server="s", database="d", poll_statement=POLL)  # noqa: C408
    base[missing] = ""
    with pytest.raises(ValueError):
        build_source(
            Source(type=ConnectorType.DATABASE, settings=DatabasePoll(**base).settings),
            egress=EgressSettings(deny_by_default=False),
        )


@pytest.mark.parametrize("encoding", ["not-a-real-codec", "base64", "undefined", 8, True])
def test_source_refuses_an_unusable_encoding_when_built(encoding: object) -> None:
    # BACKLOG #2431: each polled row is encoded with this name, so an unusable one is refused when
    # the source is built rather than surfacing per row. The message never renders the name.
    settings = {**DatabasePoll(server="s", database="d", poll_statement=POLL).settings}
    settings["encoding"] = encoding
    with pytest.raises(ValueError, match="names no usable text codec") as ei:
        build_source(
            Source(type=ConnectorType.DATABASE, settings=settings),
            egress=EgressSettings(deny_by_default=False),
        )
    assert str(encoding) not in str(ei.value)


@pytest.mark.parametrize("encoding", [None, "", "latin-1", "UTF_8"])
def test_source_builds_with_a_usable_or_undeclared_encoding(encoding: object) -> None:
    _src(encoding=encoding)


# --- source connect-allowlist ([egress].allowed_db) --------------------------


def _src_cfg(server: str, port: int = 1433) -> Source:
    return Source(
        type=ConnectorType.DATABASE,
        settings=DatabasePoll(server=server, database="d", poll_statement=POLL, port=port).settings,
    )


def test_source_connect_blocks_unlisted_server() -> None:
    with pytest.raises(WiringError):
        check_source_allowed(
            _src_cfg("other.example.com"), "IB_DB", EgressSettings(allowed_db=["sql.example.com"])
        )


def test_source_connect_permits_listed_server() -> None:
    check_source_allowed(
        _src_cfg("sql.example.com"), "IB_DB", EgressSettings(allowed_db=["sql.example.com"])
    )


def test_source_connect_unrestricted_when_empty() -> None:
    check_source_allowed(
        _src_cfg("anywhere.example"), "IB_DB", EgressSettings(deny_by_default=False)
    )


def test_source_connect_ignores_non_database_source() -> None:
    mllp = Source(type=ConnectorType.MLLP, settings={"port": 2575})
    check_source_allowed(mllp, "IB_MLLP", EgressSettings(allowed_db=["sql.example.com"]))
