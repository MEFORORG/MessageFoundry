# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A crafted SPNEGO token is an audited refusal that stores no text from the token.

**BACKLOG #3186.** pyspnego's own Negotiate wrapper is the acceptor on any host without SSPI. Handed
a first ``NegTokenResp``, it raises ``StopIteration`` (no ``supportedMech``) or, on 0.12.4,
``KeyError`` (one naming a mechanism it never set up). ``kerberos_principal`` caught neither, so the exception left
the worker thread. A ``StopIteration`` cannot even cross ``asyncio.to_thread``: the Future turns it
into a ``RuntimeError``. Either way the sign-in wrote no audit row and the client got a 500.

**BACKLOG #3196.** The token errors it did catch became an ``LdapError`` carrying ``str(exc)``, so
the row stored text parsed from the caller's token, and a spray read as a directory outage
(``auth.login_error``). A ``supportedMech`` OID pyspnego does not know is the plain case: 0.12.4's
``ValueError`` quotes it. Now the row is ``auth.login_failed`` with the closed reason
``token_refused`` and the exception's type. Separately, ``POST /auth/negotiate`` wrote no row for a
token that is not base64, while ``GET /ui/sso`` audits it as ``malformed_token``. Both write that
row now.

These tests drive the REAL wrapper (``spnego._negotiate.NegotiateProxy``) with real crafted tokens,
not a stub that raises on cue. The tokens were found by mutating valid SPNEGO tokens against
pyspnego 0.12.4. A first search found ``StopIteration`` and ``KeyError`` outside the old except
tuple, and a second found ``IndexError``, which is why ``kerberos_principal`` now treats ANY
exception from the acceptor's step as a refused token. The directory double fails the test if it is
asked anything: a refused token must never reach it. The pyspnego names imported below are private;
if a release moves them, this file fails at collection, which is the signal to re-derive the tokens.
What guards them is the pyspnego pin in ``uv.lock``, exported to ``constraints.lock``, which at
least the test legs in ``ci.yml`` install under (BACKLOG #3527). The python 3.15 canary resolves the
newest release instead.

pyspnego 0.13.0 still has these names, but checks a ``supportedMech`` against the mechanisms it set
up. So the two tokens naming one it did not set up, Kerberos and an unknown OID, raise
``InvalidTokenError`` there, before the lookups that raised ``KeyError`` and ``ValueError``, and its
message still quotes the caller's OID. ``_MECH_CHECKED`` keys those two expectations on the installed
release. ``InvalidTokenError`` is a ``SpnegoError``, which the pre-#3186 except tuple caught, so on
0.13.0 only the ``StopIteration`` and ``IndexError`` arms still exercise that regression, and no
real token raises a non-``SpnegoError`` whose message quotes the token. The stub acceptor in
``test_a_non_spnego_error_quoting_the_token_logs_only_its_type`` keeps that case on every release.
Once the lock moves to 0.13, drop the 0.12.4 arms.

PHI-free: synthetic tokens and names only.
"""

from __future__ import annotations

import base64
import json
import logging
from collections.abc import AsyncIterator
from importlib.metadata import version
from pathlib import Path
from typing import Any

import httpx
import pytest
import spnego.exceptions
from packaging.version import Version
from spnego._context import GSSMech
from spnego._negotiate import NegotiateProxy
from spnego._spnego import NegTokenInit, NegTokenResp

from messagefoundry.api import create_app
from messagefoundry.auth.ldap import (
    KerberosTokenRefused,
    LdapError,
    LdapReferralError,
    kerberos_principal,
)
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine

#: Stands for text the caller chose. It must never reach an audit row or the refusal's message.
_LEAK = "1.3.6.1.4.1.31337.7"
#: The module docstring says what changes from pyspnego 0.13.0. The release segment, so a 0.13
#: pre-release counts too.
_MECH_CHECKED = Version(version("pyspnego")).release >= (0, 13)
#: A first NegTokenResp with no supportedMech: the wrapper's ``next(iter({}))`` raises StopIteration.
_STOP_ITERATION = NegTokenResp(response_token=b"x").pack()
#: One naming Kerberos, a mechanism the wrapper never set up: 0.12.4's context lookup raises KeyError.
_UNSET_MECH = NegTokenResp(supported_mech=GSSMech.kerberos.value, response_token=b"x").pack()
#: One naming an OID pyspnego does not know: the error's message quotes the caller's OID.
_UNKNOWN_MECH = NegTokenResp(supported_mech=_LEAK, response_token=b"x").pack()
#: What the wrapper raises for it on the installed release.
_UNKNOWN_MECH_ERROR = "InvalidTokenError" if _MECH_CHECKED else "ValueError"
#: A truncated NegTokenResp the mutation search found: pyspnego's ASN.1 reader runs off its buffer.
_INDEX_ERROR = base64.b64decode("oQYwEqADCgECoQsGCSsGAQQBgfRpBw==")
#: A NegTokenInit offering only that OID: the provider refuses it with its own SpnegoError text.
_SPNEGO_ERROR = NegTokenInit(mech_types=[_LEAK], mech_token=b"x").pack()
_CRAFTED = [
    pytest.param(_STOP_ITERATION, "StopIteration", id="StopIteration"),
    pytest.param(
        _UNSET_MECH, "InvalidTokenError" if _MECH_CHECKED else "KeyError", id="unset-up-mech"
    ),
    pytest.param(_UNKNOWN_MECH, _UNKNOWN_MECH_ERROR, id="unknown-mech-quoting-the-token"),
    pytest.param(_INDEX_ERROR, "IndexError", id="IndexError"),
    pytest.param(_SPNEGO_ERROR, "BadMechanismError", id="BadMechanismError"),
]
#: The row both Kerberos routes write for a header that is not base64.
_MALFORMED = {"provider": "ad", "mech": "kerberos", "reason": "malformed_token"}


def _wrapper(_settings: object = None) -> NegotiateProxy:
    """The pure-Python Negotiate acceptor, the one every non-SSPI host signs in through."""
    return NegotiateProxy(usage="accept", protocol="negotiate")


@pytest.fixture
def real_wrapper(monkeypatch: pytest.MonkeyPatch) -> None:
    # Only the engine's own acceptor is replaced. spnego.server stays real, because the wrapper
    # calls it to build its inner mechanisms; none of the tokens here reach that far.
    monkeypatch.setattr("messagefoundry.auth.ldap._kerberos_acceptor", _wrapper)


@pytest.mark.parametrize(("token", "error"), _CRAFTED)
def test_the_real_wrapper_raises_what_the_rows_name(token: bytes, error: str) -> None:
    """The positive control: if pyspnego stops raising these, the tests below prove nothing."""
    with pytest.raises(BaseException) as caught:
        _wrapper().step(token)
    assert type(caught.value).__name__ == error
    if token == _UNKNOWN_MECH:
        assert _LEAK in str(caught.value), "the leak marker no longer reaches the message"


@pytest.mark.parametrize(("token", "error"), _CRAFTED)
def test_kerberos_principal_refuses_a_crafted_token_by_type_only(
    real_wrapper: None, token: bytes, error: str
) -> None:
    with pytest.raises(KerberosTokenRefused) as caught:
        kerberos_principal(token, AuthSettings(kerberos_realm="EXAMPLE.COM"))
    assert caught.value.error_type == error
    assert _LEAK not in str(caught.value)
    # Not merely suppressed: a structured logger or crash reporter reads both attributes directly.
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def _refusal_log_line(token: bytes, caplog: pytest.LogCaptureFixture) -> str:
    with (
        caplog.at_level("WARNING", logger="messagefoundry.auth.ldap"),
        pytest.raises(KerberosTokenRefused),
    ):
        kerberos_principal(token, AuthSettings(kerberos_realm="EXAMPLE.COM"))
    [record] = [r for r in caplog.records if r.name == "messagefoundry.auth.ldap"]
    assert record.levelname == "WARNING"
    return record.getMessage()


def test_an_error_quoting_the_token_logs_its_type_and_none_of_the_token(
    real_wrapper: None, caplog: pytest.LogCaptureFixture
) -> None:
    """The error's message quotes the caller's OID, so the log line names the type and stops. A
    SpnegoError's numeric code follows the name."""
    line = _refusal_log_line(_UNKNOWN_MECH, caplog)
    code = " code=9" if _MECH_CHECKED else ""
    assert line == f"Kerberos sign-in refused the SPNEGO token: {_UNKNOWN_MECH_ERROR}{code}"


def test_a_provider_error_logs_its_code(
    real_wrapper: None, caplog: pytest.LogCaptureFixture
) -> None:
    line = _refusal_log_line(_SPNEGO_ERROR, caplog)
    assert line == "Kerberos sign-in refused the SPNEGO token: BadMechanismError code=1"


class _QuotingServer:
    """An acceptor whose step raises ``error`` with the caller's text in its message."""

    complete = False

    def __init__(self, error: type[Exception]) -> None:
        self._error = error

    def step(self, _token: bytes) -> None:
        raise self._error(f"unknown mechanism {_LEAK}")


@pytest.mark.parametrize("error", [ValueError, KeyError])
def test_a_non_spnego_error_quoting_the_token_logs_only_its_type(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, error: type[Exception]
) -> None:
    """0.12.4's real tokens raised these. From 0.13.0 none does, so a stub keeps the case pinned."""
    monkeypatch.setattr(
        "messagefoundry.auth.ldap._kerberos_acceptor", lambda _s: _QuotingServer(error)
    )
    line = _refusal_log_line(b"token", caplog)
    assert line == f"Kerberos sign-in refused the SPNEGO token: {error.__name__}"
    with pytest.raises(KerberosTokenRefused) as caught:
        kerberos_principal(b"token", AuthSettings(kerberos_realm="EXAMPLE.COM"))
    assert caught.value.error_type == error.__name__
    assert _LEAK not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


class _GssError(Exception):
    """GSSAPI's error shape. Its message names the ticket's service principal, which is cleartext
    in the token, so the caller chose it."""

    def __init__(self) -> None:
        super().__init__(f"Server HTTP/{_LEAK} not found in keytab")
        self.maj_code = 851968
        self.min_code = -1765328203


class _KeytabMissServer:
    complete = False

    def step(self, _token: bytes) -> None:
        raise spnego.exceptions.NoCredentialError(base_error=_GssError())


def test_a_gssapi_error_logs_its_status_codes_and_not_its_text(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A missing keytab entry fails in the step, as a crafted token does. The status codes help an
    operator, but do not prove configuration: the caller names the ticket's principal. Round 1
    logged the provider's text, which quoted the token. The audit row is pinned at the service."""
    monkeypatch.setattr(
        "messagefoundry.auth.ldap._kerberos_acceptor", lambda _s: _KeytabMissServer()
    )
    line = _refusal_log_line(b"token", caplog)
    assert line == (
        "Kerberos sign-in refused the SPNEGO token: NoCredentialError code=7"
        " base=_GssError maj_code=851968 min_code=-1765328203"
    )


# --- where an operator meets it: the service and both routes -----------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "kerberos_refused_token.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


class _UnaskedDirectory:
    """A directory that fails the test if asked: a refused token must never reach it."""

    def resolve_principal(self, username: str, **_: object) -> Any:
        raise AssertionError(f"the directory was asked about {username!r}")


async def _service(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> AuthService:
    async def no_sleep(_deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", no_sleep)
    settings = AuthSettings(
        ad_enabled=True,
        kerberos_enabled=True,
        kerberos_realm="EXAMPLE.COM",
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
        login_rate_limit_enabled=False,
        require_mfa=False,
    )
    service = AuthService(engine.store, settings, ldap=_UnaskedDirectory())  # type: ignore[arg-type]
    await service.initialize()
    return service


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    app = create_app(engine, auth=service, serve_ui=True)
    # A 500 must come back as a response the test can read, not as a raised exception.
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def _rows(engine: Engine, action: str) -> list[dict[str, Any]]:
    return [dict(r) for r in await engine.store.list_audit(action=action)]


async def _assert_refused_rows(engine: Engine, error: str, client: str, count: int) -> None:
    """``count`` token_refused rows, each naming only the type, and no outage row at all."""
    rows = await _rows(engine, "auth.login_failed")
    assert len(rows) == count, rows
    for row in rows:
        assert json.loads(row["detail"]) == {
            "provider": "ad",
            "mech": "kerberos",
            "reason": "token_refused",
            "error": error,
        }
        assert row["client"] == client
        assert _LEAK not in json.dumps(row)
    assert await _rows(engine, "auth.login_error") == []


@pytest.mark.parametrize(("token", "error"), _CRAFTED)
async def test_the_service_audits_a_crafted_token_as_a_refusal(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, real_wrapper: None, token: bytes, error: str
) -> None:
    service = await _service(engine, monkeypatch)
    outcome = await service.authenticate_kerberos(token, client="192.0.2.7")
    assert not outcome.ok
    await _assert_refused_rows(engine, error, "192.0.2.7", count=1)


@pytest.mark.parametrize(("token", "error"), _CRAFTED)
async def test_both_routes_refuse_a_crafted_token_with_a_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, real_wrapper: None, token: bytes, error: str
) -> None:
    """Before #3186 the StopIteration and IndexError arms, and on 0.12.4 the unset-up-mech arm's
    KeyError, were a 500 with no row on both routes."""
    service = await _service(engine, monkeypatch)
    header = {"Authorization": "Negotiate " + base64.b64encode(token).decode()}
    async with _client(engine, service) as c:
        r = await c.post("/auth/negotiate", headers=header)
        assert r.status_code == 401, r.text
        r = await c.get("/ui/sso", headers=header)
        assert r.status_code == 303 and r.headers["location"] == "/ui/login?e=sso_failed"
    # The ASGI transport presents the client as 127.0.0.1.
    await _assert_refused_rows(engine, error, "127.0.0.1", count=2)


@pytest.mark.parametrize("state", ["off", "degraded"])
async def test_negotiate_writes_no_malformed_row_while_sso_is_unavailable(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """``GET /ui/sso`` writes none in either state, and this route takes the same gate."""
    if state == "off":
        service = AuthService(engine.store, AuthSettings(login_rate_limit_enabled=False))
        await service.initialize()
    else:
        service = await _service(engine, monkeypatch)
        service.mark_kerberos_unavailable("synthetic preflight failure")
    async with _client(engine, service) as c:
        r = await c.post("/auth/negotiate", headers={"Authorization": "Negotiate !!!"})
    assert r.status_code == 400, r.text
    assert await _rows(engine, "auth.login_failed") == []


async def test_both_routes_write_the_same_row_for_a_token_that_is_not_base64(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before #3196, ``POST /auth/negotiate`` answered 400 and wrote nothing."""
    service = await _service(engine, monkeypatch)
    header = {"Authorization": "Negotiate !!!not-base64!!!"}
    async with _client(engine, service) as c:
        r = await c.post("/auth/negotiate", headers=header)
        assert r.status_code == 400, r.text
        negotiate_rows = await _rows(engine, "auth.login_failed")
        r = await c.get("/ui/sso", headers=header)
        assert r.status_code == 303 and r.headers["location"] == "/ui/login?e=sso_failed"
    rows = await _rows(engine, "auth.login_failed")
    assert len(negotiate_rows) == 1 and len(rows) == 2, rows
    assert [json.loads(row["detail"]) for row in rows] == [_MALFORMED, _MALFORMED]
    assert [(row["actor"], row["client"]) for row in rows] == [("<kerberos>", "127.0.0.1")] * 2


async def test_the_service_audits_a_keytab_miss_by_type_and_none_of_its_text(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "messagefoundry.auth.ldap._kerberos_acceptor", lambda _s: _KeytabMissServer()
    )
    service = await _service(engine, monkeypatch)
    outcome = await service.authenticate_kerberos(b"token", client="192.0.2.7")
    assert not outcome.ok
    await _assert_refused_rows(engine, "NoCredentialError", "192.0.2.7", count=1)


class _SspiError(OSError):
    """SSPI's raw error shape: an OSError whose status is ``winerror``, on every platform."""

    def __init__(self) -> None:
        super().__init__(f"QueryContextAttributes failed for {_LEAK}")
        self.winerror = -2146893048


class _UnreadablePrincipalServer:
    """A step that accepts the token, then a principal read that fails as SSPI's does."""

    complete = True

    def step(self, _token: bytes) -> None:
        return None

    @property
    def client_principal(self) -> str:
        raise _SspiError()


def test_a_failed_principal_read_logs_its_status_and_keeps_no_chain(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(
        "messagefoundry.auth.ldap._kerberos_acceptor", lambda _s: _UnreadablePrincipalServer()
    )
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.auth.ldap"),
        pytest.raises(LdapError) as caught,
    ):
        kerberos_principal(b"token", AuthSettings(kerberos_realm="EXAMPLE.COM"))
    assert str(caught.value) == "Kerberos principal read failed: _SspiError winerror=-2146893048"
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    lines = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert lines == [
        "Kerberos sign-in could not read the accepted principal: _SspiError winerror=-2146893048"
    ]


async def test_a_failed_principal_read_is_audited_as_an_outage_not_a_500(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pyspnego does not wrap this read, so an arm that caught only its SpnegoError let an OSError
    out of the service, and the route answered an unaudited 500."""
    monkeypatch.setattr(
        "messagefoundry.auth.ldap._kerberos_acceptor", lambda _s: _UnreadablePrincipalServer()
    )
    service = await _service(engine, monkeypatch)
    outcome = await service.authenticate_kerberos(b"token", client="192.0.2.7")
    assert not outcome.ok and outcome.error == "directory unavailable"
    rows = await _rows(engine, "auth.login_error")
    assert len(rows) == 1, rows
    # A closed reason and the type (BACKLOG #3196); the status code is in the WARNING the read
    # logs, which the test above pins.
    assert json.loads(rows[0]["detail"]) == {
        "provider": "ad",
        "mech": "kerberos",
        "reason": "directory_error",
        "error": "LdapError",
    }
    assert _LEAK not in json.dumps(rows[0])
    assert await _rows(engine, "auth.login_failed") == []


#: Planted in a directory error's text after the step accepted the token. It stands for what the
#: caller or the directory chose, and must reach neither the row nor any log line (BACKLOG #3196).
_PLANTED = "CN=planted-3196,DC=attacker.invalid"


class _FailingDirectory:
    """A directory that answers every lookup with ``error``."""

    def __init__(self, error: LdapError) -> None:
        self._error = error

    def resolve_principal(self, username: str, **_: object) -> Any:
        raise self._error


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(LdapError(f"AD directory call failed near {_PLANTED}"), id="LdapError"),
        pytest.param(LdapReferralError(f"referral to ldaps://{_PLANTED}"), id="LdapReferralError"),
    ],
)
async def test_a_directory_error_after_an_accepted_token_stores_no_text(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: LdapError,
) -> None:
    """BACKLOG #3196. The ``LdapError`` arm stored ``str(exc)``. Now the row holds a closed reason
    and the error's type, and the planted text reaches neither the row nor the log, the audit
    tee's INFO line included. RED on the old arm, which stored the text."""
    service = await _service(engine, monkeypatch)
    monkeypatch.setattr("messagefoundry.auth.service.kerberos_principal", lambda _t, _s: "alice")
    service._ldap = _FailingDirectory(error)  # type: ignore[assignment]
    with caplog.at_level(logging.DEBUG):
        outcome = await service.authenticate_kerberos(b"token", client="192.0.2.7")
    assert not outcome.ok and outcome.error == "directory unavailable"
    rows = await _rows(engine, "auth.login_error")
    assert len(rows) == 1, rows
    assert json.loads(rows[0]["detail"]) == {
        "provider": "ad",
        "mech": "kerberos",
        "reason": "directory_error",
        "error": type(error).__name__,
    }
    assert _PLANTED not in json.dumps(rows[0])
    logged = [r.getMessage() for r in caplog.records]
    assert any("auth.login_error" in m for m in logged), "the audit tee's line is the control"
    assert not [m for m in logged if _PLANTED in m], logged
