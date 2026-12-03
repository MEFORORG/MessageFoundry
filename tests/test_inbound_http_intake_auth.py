# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Inbound HTTP intake authentication (ADR 0154 increment A) — the per-inbound peer control.

Deliberately NOT ``tests/test_http_auth.py`` (the existing *outbound* OAuth2/Digest suite) and NOT
``tests/test_inbound_http_source.py`` (which pins the shipped 202 slice).

This module starts with the offline half: every refusal here is raised by the ``Http()`` factory, so it
fires with **no store and no posture** — in ``messagefoundry check``, in dry-run, and identically
through the ``connections.toml`` desugar, which routes through the very same factory. Each case is a
configuration whose failure mode would otherwise be silent or total.
"""

from __future__ import annotations

import asyncio
import datetime
import enum
import inspect
import json
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import Http, WiringError, env
from messagefoundry.pipeline.wiring_runner import _IntakeRateLimiter, check_http_intake_auth
from messagefoundry.pki import IssuerIndex
from messagefoundry.transports.http_listener import HttpRequestError, HttpSource
from messagefoundry.transports.receipt import IngressReceipt, receipt_handler
from tests.test_api_tls import _NOW, _NUL_UPN, _CaPair, _dn, _new_ca, _pem, _upn

KEY = "acme-intake-key"
#: The issuing CA's DN that keys ``intake_client_subjects`` (vault BACKLOG #2287).
PARTNER_CA = "CN=Partner CA"
NEXT_KEY = "acme-intake-key-rotated"


def test_valid_configurations_build() -> None:
    Http(port=8080)  # the default: intake_auth="none", byte-identical to every shipped config
    Http(port=8080, intake_auth="api_key", intake_api_key=env("acme_intake_key"))
    Http(port=8080, intake_auth="bearer", intake_api_key=env("acme_intake_key"))
    Http(
        port=8080,
        intake_auth="api_key",
        intake_api_key=env("acme_intake_key"),
        intake_api_key_next=env("acme_intake_key_next"),  # mid-rotation: both live
    )
    Http(
        port=8443,
        tls=True,
        tls_cert_file="/tmp/server.pem",
        tls_key_file="/tmp/server.key",
        tls_ca_file="/tmp/ca.pem",
        intake_auth="mtls_subject",
        intake_client_subjects={PARTNER_CA: ["CN:partner.example", "SAN:DNS:partner.example"]},
    )


def test_intake_auth_offline_validation_refuses() -> None:
    """AC-7 (intake arm): every unworkable intake-auth shape is refused with no store."""
    # A key mode with no credential would refuse 100 % of traffic. An unset value is not an
    # env-resolution failure, so resolve_env_settings does not catch it — nothing else would.
    for mode in ("api_key", "bearer"):
        with pytest.raises(WiringError, match="needs intake_api_key"):
            Http(port=8080, intake_auth=mode)

    # mtls_subject without tls / without a CA: the SSLContext never REQUESTS a client certificate, so
    # getpeercert() is empty and deny-by-default 403s everything, with no start-time error.
    with pytest.raises(WiringError, match="needs tls=True and tls_ca_file"):
        Http(
            port=8443,
            intake_auth="mtls_subject",
            intake_client_subjects={PARTNER_CA: ["CN:p.example"]},
        )
    with pytest.raises(WiringError, match="needs tls=True and tls_ca_file"):
        Http(
            port=8443,
            tls=True,
            tls_cert_file="/tmp/server.pem",
            intake_auth="mtls_subject",
            intake_client_subjects={PARTNER_CA: ["CN:p.example"]},
        )

    # A CA with no subject list is "any certificate this CA ever signed" — no subject binding at all.
    with pytest.raises(WiringError, match="needs a non-empty intake_client_subjects"):
        Http(
            port=8443,
            tls=True,
            tls_cert_file="/tmp/server.pem",
            tls_ca_file="/tmp/ca.pem",
            intake_auth="mtls_subject",
        )

    # An unqualified subject matches nothing, so it would 403 the very partner it names.
    with pytest.raises(WiringError, match="must be qualified"):
        Http(
            port=8443,
            tls=True,
            tls_cert_file="/tmp/server.pem",
            tls_ca_file="/tmp/ca.pem",
            intake_auth="mtls_subject",
            intake_client_subjects={PARTNER_CA: ["partner.example"]},
        )

    with pytest.raises(WiringError, match="must be one of"):
        Http(port=8080, intake_auth="basic")  # type: ignore[arg-type]
    with pytest.raises(WiringError, match="intake_auth_health"):
        Http(port=8080, intake_auth_health="skip")  # type: ignore[arg-type]


def test_intake_credential_must_be_an_env_reference() -> None:
    # Mirrors File(credential_password=...) (ADR 0132): a secret is never inline, and a fallback
    # credential is a silent credential.
    with pytest.raises(WiringError, match="must be an env\\(\\) reference"):
        Http(port=8080, intake_auth="api_key", intake_api_key="literal-key")  # type: ignore[arg-type]
    with pytest.raises(WiringError, match="must not carry a default="):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k", default="fallback"))
    with pytest.raises(WiringError, match="must not carry a cast="):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k", cast=str))
    # The rotation slot is held to the same rule — it is the same credential class.
    with pytest.raises(WiringError, match="must be an env\\(\\) reference"):
        Http(
            port=8080,
            intake_auth="api_key",
            intake_api_key=env("k"),
            intake_api_key_next="literal-next",  # type: ignore[arg-type]
        )


def test_credential_configured_without_a_mode_is_refused() -> None:
    # Not in the ADR's enumerated list, but the same defect class the gate exists for: a control that
    # is configured but never consulted reads as protection that does not exist. An operator who sets
    # a key and forgets the mode has an unauthenticated listener and a config that says otherwise.
    with pytest.raises(WiringError, match="intake_auth='none'"):
        Http(port=8080, intake_api_key=env("acme_intake_key"))
    with pytest.raises(WiringError, match="intake_auth='none'"):
        Http(port=8080, intake_client_subjects={PARTNER_CA: ["CN:partner.example"]})


@pytest.mark.parametrize(
    "mode",
    ["API_KEY", "apikey", "api-key", "mtls", "basic", " bearer", "a-pasted-credential", False, 0],
)
def test_the_listener_refuses_an_intake_auth_mode_it_does_not_know(mode: object) -> None:
    """A Source built other than through ``Http()`` skips the factory's mode check, and the listener
    read any mode it did not know as no authentication: a typo checked no credential. It refuses
    instead, as the factory does. The whole message is pinned, so no part of the value is in it."""
    with pytest.raises(ValueError) as refused:
        HttpSource(
            Source(
                type=ConnectorType.HTTP,
                name="IB_MODE",
                settings={"host": "127.0.0.1", "port": 0, "intake_auth": mode},
            )
        )
    assert str(refused.value) == (
        "HTTP source IB_MODE: intake_auth must be one of "
        "none/api_key/bearer/mtls_subject (value withheld)"
    )


@pytest.mark.parametrize("mode", [None, ""])
def test_the_listener_refuses_an_explicit_empty_intake_auth(mode: str | None) -> None:
    """Only an absent key reads as ``none``; ``Http()`` refuses an explicit None or empty value."""
    with pytest.raises(ValueError, match="intake_auth must be one of"):
        HttpSource(
            Source(
                type=ConnectorType.HTTP,
                name="IB_MODE",
                settings={"host": "127.0.0.1", "port": 0, "intake_auth": mode},
            )
        )
    with pytest.raises(WiringError, match="intake_auth must be one of"):
        Http(port=8080, intake_auth=mode)  # type: ignore[arg-type]


@pytest.mark.parametrize("mode", ["absent", "none", "api_key", "bearer"])
def test_the_listener_builds_every_intake_auth_mode_it_knows(mode: str) -> None:
    settings: dict[str, Any] = {"host": "127.0.0.1", "port": 0}
    if mode != "absent":
        settings["intake_auth"] = mode
    if mode in ("api_key", "bearer"):
        settings["intake_api_key"] = KEY
    source = HttpSource(Source(type=ConnectorType.HTTP, name="IB_MODE", settings=settings))
    assert source.intake_auth == ("none" if mode == "absent" else mode)


#: Each shape a value equal to a mode can take without being a plain ``str``. The plain strings
#: themselves are built by ``test_the_listener_builds_every_intake_auth_mode_it_knows`` and
#: ``test_valid_configurations_build`` above.
_NOT_PLAIN_STR = {
    "str-enum-member": lambda mode: _Mode(mode),
    "StrEnum-member": lambda mode: _StrMode(mode),
    "str-subclass": lambda mode: _StrSubclass(mode),
}
_PLAIN_STR_REFUSAL = (
    "intake_auth must be one of none/api_key/bearer/mtls_subject, as a plain str: pass the "
    "string itself, such as an enum member's .value (value withheld)"
)


class _Mode(str, enum.Enum):  # noqa: UP042 -- the (str, Enum) shape is the case under test
    NONE = "none"
    API_KEY = "api_key"
    BEARER = "bearer"
    MTLS_SUBJECT = "mtls_subject"


class _StrMode(enum.StrEnum):
    NONE = "none"
    API_KEY = "api_key"
    BEARER = "bearer"
    MTLS_SUBJECT = "mtls_subject"


class _StrSubclass(str):
    pass


@pytest.mark.parametrize("shape", sorted(_NOT_PLAIN_STR))
@pytest.mark.parametrize("mode", ["none", "api_key", "bearer", "mtls_subject"])
def test_an_intake_auth_mode_that_is_not_a_plain_str_is_refused(mode: str, shape: str) -> None:
    """A ``(str, Enum)`` member equal to ``"api_key"`` passed the membership check, but the listener
    stored ``str(mode)``, which is ``"_Mode.API_KEY"``, a mode no authorisation check knows, so the
    source checked no credential (BACKLOG #6979); under ``mtls_subject`` no certificate was checked.
    Both the listener and the factory now refuse any value that is not a plain ``str``, so the
    value checked is the value stored and enforced. A ``StrEnum`` member and a ``str`` subclass
    rendered correctly before; they are refused too, and the refusal names the remedy."""
    value = _NOT_PLAIN_STR[shape](mode)
    assert value == mode and type(value) is not str
    with pytest.raises(ValueError) as refused:
        HttpSource(
            Source(
                type=ConnectorType.HTTP,
                name="IB_MODE",
                settings={
                    "host": "127.0.0.1",
                    "port": 0,
                    "intake_auth": value,
                    "intake_api_key": KEY,
                },
            )
        )
    assert str(refused.value) == f"HTTP source IB_MODE: {_PLAIN_STR_REFUSAL}"
    with pytest.raises(WiringError) as factory_refused:
        Http(port=8080, intake_auth=value, intake_api_key=env("acme_intake_key"))  # type: ignore[arg-type]
    assert str(factory_refused.value) == f"Http {_PLAIN_STR_REFUSAL}"


@pytest.mark.parametrize("shape", sorted(_NOT_PLAIN_STR))
def test_the_peer_control_gate_weighs_the_allowlist_for_a_mode_that_is_not_a_plain_str(
    shape: str,
) -> None:
    """The gate judges a key mode alone only for a value ``Http()`` and the listener accept: a
    ``StrEnum`` member equal to ``"api_key"`` reads as ``"api_key"`` through ``str()``, so the gate
    judged it alone though both refuse it (BACKLOG #6979)."""
    from messagefoundry.pipeline.wiring_runner import _allowlist_weighed

    assert _allowlist_weighed({"intake_auth": _NOT_PLAIN_STR[shape]("api_key")})
    assert not _allowlist_weighed({"intake_auth": "api_key"})


def test_the_listener_accepts_exactly_the_modes_the_factory_accepts() -> None:
    """The listener keeps its own list, the modes it enforces, so a mode added to the factory alone
    is refused rather than served unauthenticated; this pins the two lists equal. ``mtls_subject``
    is built in ``tests/test_inbound_http_mtls_health.py``, which needs a TLS context."""
    from messagefoundry.config.wiring import INTAKE_AUTH_MODES
    from messagefoundry.transports.http_listener import _INTAKE_AUTH_MODES

    assert _INTAKE_AUTH_MODES == INTAKE_AUTH_MODES


def test_settings_are_carried_onto_the_spec() -> None:
    spec = Http(
        port=8080,
        intake_auth="api_key",
        intake_api_key=env("acme_intake_key"),
        intake_api_key_header="x-acme-key",
        intake_auth_rate_limit=25,
    )
    assert spec.settings["intake_auth"] == "api_key"
    assert spec.settings["intake_api_key_header"] == "x-acme-key"
    assert spec.settings["intake_auth_rate_limit"] == 25
    assert spec.settings["intake_auth_rate_limit_global"] == 60  # default
    assert spec.settings["intake_auth_health"] == "require"  # probes are inside the gate by default
    assert spec.settings["intake_api_key_next"] is None  # rotation is opt-in


def test_intake_credentials_are_redacted_and_rotatable() -> None:
    # The secrets must reach /metadata redaction AND the ASVS 13.3.4 rotation fingerprinter. Being in
    # _SECRET_SETTING_KEYS and NOT in _NON_ROTATABLE_SECRET_SETTING_KEYS is what does both; the header
    # NAME is neither a secret nor rotatable.
    from messagefoundry.config.wiring import (
        _NON_ROTATABLE_SECRET_SETTING_KEYS,
        _SECRET_SETTING_KEYS,
    )

    assert "intake_api_key" in _SECRET_SETTING_KEYS
    assert "intake_api_key_next" in _SECRET_SETTING_KEYS
    assert "intake_api_key_header" not in _SECRET_SETTING_KEYS
    assert not {"intake_api_key", "intake_api_key_next"} & _NON_ROTATABLE_SECRET_SETTING_KEYS


# --- the enforcement half (ADR 0154 D6) ---------------------------------------------------------
#
# These drive a real listener over loopback with a trivial handler, so no store is involved. That is
# not a shortcut: every refusal below runs BEFORE the pipeline handler by construction, so "nothing
# was committed" is a property of where the code sits, not of how the test is wired.


class _Audit:
    """Captures what crossed the audit seam, so a test can assert on what was NOT written."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str | None, str | None]] = []

    async def __call__(self, action: str, client: str | None, detail: str | None) -> None:
        self.rows.append((action, client, detail))


class _CountingLimiter:
    """Records every consult and charge, so a test can prove a SUCCESS never charged the budget."""

    def __init__(self, *, allow: bool = True) -> None:
        self.allow = allow
        self.checks: list[str] = []
        self.charges: list[str] = []
        #: The keys whose charge also spent the global window (BACKLOG #5525).
        self.global_charges: list[str] = []
        self.successes: list[str] = []
        #: The own-arm-only consults: MLLP's allowlist and the HTTP mtls_subject arm read it ahead
        #: of the certificate (BACKLOG #6627 item 3); the header modes read ``check``.
        self.peer_checks: list[str] = []

    def check(self, peer: str) -> bool:
        self.checks.append(peer)
        return self.allow

    def check_peer(self, peer: str) -> bool:
        self.peer_checks.append(peer)
        return self.allow

    def charge_failure(self, peer: str, *, charge_global: bool = True) -> None:
        self.charges.append(peer)
        if charge_global:
            self.global_charges.append(peer)

    def note_success(self, peer: str) -> None:
        self.successes.append(peer)


async def _start(**settings: Any) -> HttpSource:
    base: dict[str, Any] = {"host": "127.0.0.1", "port": 0, "intake_api_key_header": "x-api-key"}
    base.update(settings)
    source = HttpSource(Source(type=ConnectorType.HTTP, settings=base))

    async def handler(raw: bytes) -> IngressReceipt:
        return IngressReceipt.accepted("msg-1")  # stands in for the committed ingress message_id

    await source.start(receipt_handler(handler))
    return source


class _Resp:
    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status, self.headers, self.body = status, headers, body


async def _request(
    port: int,
    *,
    method: str = "POST",
    body: bytes = b"{}",
    headers: dict[str, str] | None = None,
    raw: bytes | None = None,
) -> _Resp:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        if raw is not None:
            writer.write(raw)
        else:
            head = [f"{method} /ingest HTTP/1.1", "Host: localhost"]
            if method in ("POST", "PUT", "PATCH"):
                head.append(f"Content-Length: {len(body)}")
            head.extend(f"{k}: {v}" for k, v in (headers or {}).items())
            head.extend(["", ""])
            writer.write("\r\n".join(head).encode("ascii") + body)
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(-1), 5.0)
        except (ConnectionResetError, OSError):
            data = b""
    finally:
        writer.close()
        try:  # noqa: SIM105
            await writer.wait_closed()
        except OSError:
            pass
    head_bytes, _, payload = data.partition(b"\r\n\r\n")
    if not head_bytes:
        # The Windows Proactor loop may reset a refused connection before its 4xx flushes; the
        # refusal is then asserted via the audit side-channel, as this suite's siblings do.
        return _Resp(0, {}, b"")
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    parsed: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            parsed[name.strip().lower()] = value.strip()
    return _Resp(int(lines[0].split(" ", 2)[1]), parsed, payload)


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"POST /ingest HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}", "missing Host header"),
        # A WRONG key, so this row reddens too if the Host check ever moves below authentication:
        # the credential would then be examined first and refused with an audit row.
        (
            b"POST /ingest HTTP/1.1\r\nHost: a\r\nHost: b\r\nx-api-key: wrong\r\n"
            b"Content-Length: 2\r\n\r\n{}",
            "duplicate Host header",
        ),
    ],
)
async def test_a_host_refusal_comes_before_header_mode_authentication(
    raw: bytes, reason: str
) -> None:
    """BACKLOG #1972. The Host rule is part of the head parse, so a header-mode listener refuses
    both shapes as framing before it examines a credential: a 400, and no auth audit row."""
    audit = _Audit()
    limiter = _CountingLimiter()
    events: list[tuple[str, str | None]] = []

    async def sink(kind: str, _peer: str | None, why: str | None) -> None:
        events.append((kind, why))

    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.on_intake_audit = audit
    src.intake_rate_limiter = limiter
    src.on_connection_event = sink
    try:
        resp = await _request(src.sockport, raw=raw)
    finally:
        await src.stop()
    assert resp.status in (400, 0), resp.status  # 0: the Proactor loop reset before the flush
    assert ("framing_error", reason) in events
    assert audit.rows == []
    assert limiter.checks == [] and limiter.charges == []


async def test_missing_wrong_and_empty_credentials_are_indistinguishable_401() -> None:
    """AC-11: one status, one body — no oracle, and nothing committed."""
    audit = _Audit()
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.on_intake_audit = audit
    try:
        responses = [
            await _request(src.sockport),  # no credential at all
            await _request(src.sockport, headers={"x-api-key": "wrong"}),  # wrong value
            await _request(src.sockport, headers={"x-api-key": ""}),  # present but empty
        ]
    finally:
        await src.stop()

    for resp in responses:
        assert resp.status in (401, 0), resp.status
    bodies = {r.body for r in responses if r.status}
    assert len(bodies) <= 1, f"the refusals are distinguishable by body: {bodies}"
    # Deterministic regardless of the Proactor flush race: three refusals, all the same kind.
    assert [row[0] for row in audit.rows] == ["intake.auth_failed"] * 3


async def test_absent_credential_401_and_dual_key_rotation_accepts_both() -> None:
    """AC-12: the sha256(b"") hazard, and the no-outage rotation it must not break."""
    src = await _start(intake_auth="api_key", intake_api_key=KEY)  # intake_api_key_next UNSET
    try:
        # Presenting nothing must NOT match the unconfigured rotation slot.
        assert (await _request(src.sockport)).status in (401, 0)
        assert (await _request(src.sockport, headers={"x-api-key": KEY})).status == 202
    finally:
        await src.stop()

    src = await _start(intake_auth="api_key", intake_api_key=KEY, intake_api_key_next=NEXT_KEY)
    try:
        assert (await _request(src.sockport, headers={"x-api-key": KEY})).status == 202
        assert (await _request(src.sockport, headers={"x-api-key": NEXT_KEY})).status == 202
        assert (await _request(src.sockport)).status in (401, 0)  # still not the empty credential
    finally:
        await src.stop()


async def test_bearer_mode_reads_authorization_and_challenges() -> None:
    src = await _start(intake_auth="bearer", intake_api_key=KEY)
    try:
        assert (
            await _request(src.sockport, headers={"Authorization": f"Bearer {KEY}"})
        ).status == (202)
        # The scheme is case-insensitive; the credential is not.
        assert (
            await _request(src.sockport, headers={"Authorization": f"bearer {KEY}"})
        ).status == (202)
        refused = await _request(src.sockport, headers={"Authorization": "Bearer nope"})
        assert refused.status in (401, 0)
        if refused.status:
            assert refused.headers.get("www-authenticate") == "Bearer"
        # A non-Bearer scheme presents no credential at all.
        assert (await _request(src.sockport, headers={"Authorization": f"Basic {KEY}"})).status in (
            401,
            0,
        )
    finally:
        await src.stop()


def _raw_with(lines: list[str], *, method: str = "POST") -> bytes:
    head = [f"{method} /ingest HTTP/1.1", "Host: localhost"]
    body = b""
    if method == "POST":
        head.append("Content-Length: 2")
        body = b"{}"
    head.extend([*lines, "", ""])
    return "\r\n".join(head).encode("ascii") + body


@pytest.mark.parametrize(
    ("settings", "lines"),
    [
        # BACKLOG #2051's reported shape: a front end reading the FIRST value sees a wrong key, while
        # the listener kept the LAST one and answered 202.
        ({"intake_auth": "api_key"}, ["x-api-key: wrong", f"x-api-key: {KEY}"]),
        # The mirror: the right key first. The old code answered 401.
        ({"intake_auth": "api_key"}, [f"x-api-key: {KEY}", "x-api-key: wrong"]),
        # IDENTICAL values are refused too; a proxy may still split or rewrite them.
        ({"intake_auth": "api_key"}, [f"x-api-key: {KEY}", f"x-api-key: {KEY}"]),
        # Header names are case-insensitive, so two spellings are still one header twice.
        ({"intake_auth": "api_key"}, ["X-Api-Key: wrong", f"x-api-key: {KEY}"]),
        # A front end that folds `_` into `-` (BACKLOG #1913) reads these two as one header twice.
        ({"intake_auth": "api_key"}, ["x_api_key: wrong", f"x-api-key: {KEY}"]),
        # The configurable header name is covered, not only the default.
        (
            {"intake_auth": "api_key", "intake_api_key_header": "x-acme-key"},
            ["x-acme-key: wrong", f"x-acme-key: {KEY}"],
        ),
        # A configured name that itself holds `_` is folded the same way as the request's names.
        (
            {"intake_auth": "api_key", "intake_api_key_header": "x_acme_key"},
            ["x_acme_key: wrong", f"x_acme_key: {KEY}"],
        ),
        # Bearer mode reads Authorization.
        (
            {"intake_auth": "bearer"},
            ["Authorization: Bearer wrong", f"Authorization: Bearer {KEY}"],
        ),
        (
            {"intake_auth": "bearer"},
            [f"Authorization: Bearer {KEY}", f"Authorization: Bearer {KEY}"],
        ),
    ],
)
async def test_a_repeated_credential_header_is_refused_before_any_comparison(
    settings: dict[str, Any], lines: list[str]
) -> None:
    """BACKLOG #2051. The head parse keeps the last of two same-named headers, while a front end may
    authenticate the first. So a listener that reads a credential header refuses a request carrying
    it twice with 400 before any comparison. The refusal is charged and audited like a failed
    attempt, and never echoes a value."""
    audit = _Audit()
    limiter = _CountingLimiter()
    events: list[tuple[str, str | None]] = []

    async def sink(kind: str, _peer: str | None, why: str | None) -> None:
        events.append((kind, why))

    src = await _start(intake_api_key=KEY, **settings)
    src.on_intake_audit = audit
    src.intake_rate_limiter = limiter
    src.on_connection_event = sink
    try:
        resp = await _request(src.sockport, raw=_raw_with(lines))
    finally:
        await src.stop()
    assert resp.status in (400, 0), resp.status  # 0: the Proactor loop reset before the flush
    assert ("intake_auth_failed", "duplicate credential header") in events
    mode = settings["intake_auth"]
    assert audit.rows == [("intake.auth_failed", "127.0.0.1", f"mode={mode}")]
    assert limiter.checks == ["127.0.0.1"] and limiter.charges == ["127.0.0.1"]
    assert limiter.successes == []
    blob = resp.body.decode("latin-1") + json.dumps(events) + json.dumps(audit.rows)
    for leak in (KEY, "wrong"):
        assert leak not in blob
    if resp.status and mode == "bearer":
        assert resp.headers.get("www-authenticate") == 'Bearer error="invalid_request"'


async def test_a_repeated_credential_header_from_a_spent_peer_is_429() -> None:
    """BACKLOG #2051. The limiter runs first, so a peer whose budget is gone cannot keep probing."""
    limiter = _CountingLimiter(allow=False)
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.intake_rate_limiter = limiter
    try:
        raw = _raw_with([f"x-api-key: {KEY}", f"x-api-key: {KEY}"])
        assert (await _request(src.sockport, raw=raw)).status in (429, 0)
    finally:
        await src.stop()
    assert limiter.charges == []


async def test_a_repeated_credential_header_on_a_health_probe() -> None:
    """BACKLOG #2051. A probe inside the gate is held to the rule; an exempt probe reads no credential."""
    raw = _raw_with(["x-api-key: a", "x-api-key: b"], method="GET")
    events: list[tuple[str, str | None]] = []

    async def sink(kind: str, _peer: str | None, why: str | None) -> None:
        events.append((kind, why))

    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.on_connection_event = sink
    try:
        assert (await _request(src.sockport, raw=raw)).status in (400, 0)
    finally:
        await src.stop()
    # The event, not the status, carries the proof: a Proactor reset reads as status 0.
    assert ("intake_auth_failed", "duplicate credential header") in events
    src = await _start(intake_auth="api_key", intake_api_key=KEY, intake_auth_health="allow")
    try:
        assert (await _request(src.sockport, raw=raw)).status == 200
    finally:
        await src.stop()


async def test_a_repeated_header_the_mode_does_not_read_is_still_accepted() -> None:
    """BACKLOG #2051 scope: only the header the active mode reads a credential from is refused."""
    src = await _start(intake_auth="bearer", intake_api_key=KEY)
    try:
        raw = _raw_with([f"Authorization: Bearer {KEY}", "x-api-key: a", "x-api-key: b"])
        assert (await _request(src.sockport, raw=raw)).status == 202
    finally:
        await src.stop()
    src = await _start()  # intake_auth="none" reads no credential at all
    try:
        raw = _raw_with(["x-api-key: a", "x-api-key: b", "Authorization: x", "Authorization: y"])
        assert (await _request(src.sockport, raw=raw)).status == 202
    finally:
        await src.stop()


async def test_successful_auth_never_consumes_rate_budget() -> None:
    """AC-13: the budget bounds guessing; it must not become a throughput cap."""
    limiter = _CountingLimiter()
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.intake_rate_limiter = limiter
    try:
        for _ in range(25):  # far more than the default limit of 10
            assert (await _request(src.sockport, headers={"x-api-key": KEY})).status == 202
    finally:
        await src.stop()
    assert len(limiter.checks) == 25  # consulted every time...
    assert limiter.charges == []  # ... but never charged for a success
    assert len(limiter.successes) == 25


async def test_rate_limited_peer_is_429_before_any_comparison() -> None:
    limiter = _CountingLimiter(allow=False)  # budget already spent
    audit = _Audit()
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.intake_rate_limiter = limiter
    src.on_intake_audit = audit
    try:
        # Even the CORRECT credential is refused once the budget is gone — the limiter is consulted
        # before any comparison, so a spent budget short-circuits regardless of what was presented.
        resp = await _request(src.sockport, headers={"x-api-key": KEY})
    finally:
        await src.stop()
    assert resp.status in (429, 0)
    if resp.status:
        assert resp.headers.get("retry-after") == "60"
    assert [row[0] for row in audit.rows] == ["intake.auth_rate_limited"]
    assert limiter.charges == []  # a rate-limit refusal is not itself a failed attempt


async def test_auth_failure_audited_without_credential_material() -> None:
    """AC-15: the peer and the mode, never the credential — not a prefix, not a length."""
    audit = _Audit()
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    src.on_intake_audit = audit
    try:
        await _request(src.sockport, headers={"x-api-key": "super-secret-guess"})
    finally:
        await src.stop()

    assert len(audit.rows) == 1
    action, client, detail = audit.rows[0]
    assert action == "intake.auth_failed"
    assert (
        client
    )  # the peer IS in scope here — the first engine-internal writer of client= (ADR 0150)
    assert detail == "mode=api_key"
    blob = json.dumps(audit.rows)
    for leak in ("super-secret-guess", "super", "guess", KEY):
        assert leak not in blob, f"credential material {leak!r} reached the audit row"
    assert "18" not in blob  # nor its length


async def test_health_probes_are_inside_the_gate_by_default() -> None:
    src = await _start(intake_auth="api_key", intake_api_key=KEY)
    try:
        assert (await _request(src.sockport, method="GET")).status in (401, 0)
    finally:
        await src.stop()

    # ... and the explicit opt-out lets a load-balancer check through.
    src = await _start(intake_auth="api_key", intake_api_key=KEY, intake_auth_health="allow")
    try:
        assert (await _request(src.sockport, method="GET")).status == 200
        assert (await _request(src.sockport)).status in (401, 0)  # POST still needs the credential
    finally:
        await src.stop()


async def test_intake_auth_none_is_byte_identical() -> None:
    src = await _start()  # the shipped default
    try:
        assert (await _request(src.sockport)).status == 202
        assert (await _request(src.sockport, method="GET")).status == 200
    finally:
        await src.stop()


class _FakeWriter:
    """Stands in for an accepted TLS socket, so the subject binding is testable without a handshake.

    ``leaf_der`` is what ``getpeercert(binary_form=True)`` returns: the listener finds the issuer
    from it (vault BACKLOG #2287). The real-handshake cases are in
    ``tests/test_inbound_http_intake_issuer.py``."""

    def __init__(self, peercert: object, leaf_der: bytes | None = None) -> None:
        self._peercert = peercert
        self._leaf_der = leaf_der

    def get_extra_info(self, name: str) -> Any:
        if name != "ssl_object":
            return None
        cert, der = self._peercert, self._leaf_der

        class _Ssl:
            def getpeercert(self, binary_form: bool = False) -> object:
                return der if binary_form else cert

        return _Ssl()


def _writer(peercert: object, leaf_der: bytes | None = None) -> asyncio.StreamWriter:
    # get_extra_info is the one StreamWriter call _authorize_peer_cert makes, and the fake answers it.
    return _FakeWriter(peercert, leaf_der)  # type: ignore[return-value]


def _peercert(common_name: str) -> dict[str, object]:
    return {"subject": ((("commonName", common_name),),)}


def _leaf_der(ca: _CaPair, san: tuple[x509.GeneralName, ...] = ()) -> bytes:
    """The DER of a leaf ``ca`` signed, with ``san`` as its subjectAltName when given."""
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_dn((NameOID.COMMON_NAME, "any")))
        .issuer_name(ca[0].subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(days=1))
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(san)), critical=False)
    return builder.sign(ca[1], hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _partner_ca_index_and_leaf() -> tuple[IssuerIndex, bytes, bytes]:
    """A real index over a CA named :data:`PARTNER_CA`, the DER of a leaf that CA signed, and the
    DER of a leaf an unloaded CA carrying the SAME name signed."""
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Partner CA")))
    unloaded = _new_ca(_dn((NameOID.COMMON_NAME, "Partner CA")))
    index = IssuerIndex(_pem(ca[0]).decode("ascii"))
    return index, _leaf_der(ca), _leaf_der(unloaded)


def test_an_othername_holding_a_nul_is_403() -> None:
    """BACKLOG #4907: ``ssl`` stops an otherName at its first NUL, so a UPN
    ``victim@acme.example<NUL>evil`` is reported as the listed ``UPN:victim@acme.example`` (the
    rendered dict below, measured in ``tests/test_api_tls.py``). The listener reads the leaf's DER,
    so that certificate is refused; the same text over a whole name is the control."""
    src = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "host": "127.0.0.1",
                "port": 0,
                "intake_auth": "mtls_subject",
                "intake_client_subjects": {PARTNER_CA: ["SAN:othername:UPN:victim@acme.example"]},
            },
        )
    )
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Partner CA")))
    src._issuer_index = IssuerIndex(_pem(ca[0]).decode("ascii"))
    rendered = {
        "subject": ((("commonName", "any"),),),
        "subjectAltName": (("othername", "UPN:victim@acme.example"),),
    }
    cut = _leaf_der(ca, (_upn(_NUL_UPN),))
    denied = src._authorize_peer_cert(_writer(rendered, cut), "10.0.0.1")
    assert isinstance(denied, HttpRequestError)
    assert denied.status == 403
    whole = _leaf_der(ca, (_upn(b"victim@acme.example"),))
    assert src._authorize_peer_cert(_writer(rendered, whole), "10.0.0.2") is None


def test_valid_chain_unlisted_subject_is_403() -> None:
    """AC-14: authorization, not authentication — deliberately distinct from the 401.

    Exercises the subject binding directly rather than through a real handshake: by the time
    ``_authorize_peer_cert`` runs, TLS has already verified the chain against ``tls_ca_file``, and
    what is left to test is the part the CA does **not** give you. Constructing the source without
    ``tls`` keeps this a unit test of that logic — the factory refuses that combination, which
    ``test_intake_auth_offline_validation_refuses`` covers.
    """
    src = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "host": "127.0.0.1",
                "port": 0,
                "intake_auth": "mtls_subject",
                "intake_client_subjects": {PARTNER_CA: ["CN:partner.example"]},
            },
        )
    )
    # Without tls the listener loads no client CA, so it holds no index; give it a real one.
    src._issuer_index, der, foreign = _partner_ca_index_and_leaf()

    # A chain the CA signed, carrying an allow-listed subject: accepted.
    assert src._authorize_peer_cert(_writer(_peercert("partner.example"), der), "10.0.0.1") is None

    # The same CA, a subject nobody listed: 403, NOT 401. A bare tls+tls_ca_file would have accepted
    # this — it means "any certificate this CA ever signed".
    denied = src._authorize_peer_cert(_writer(_peercert("attacker.example"), der), "10.0.0.1")
    assert isinstance(denied, HttpRequestError)
    assert denied.status == 403
    assert denied.kind == "auth_subject_denied"

    # No certificate presented at all is an AUTHENTICATION failure instead.
    missing = src._authorize_peer_cert(_writer(None), "10.0.0.1")
    assert isinstance(missing, HttpRequestError)
    assert missing.status == 401
    assert missing.kind == "intake_auth_failed"

    # A listed subject whose leaf no loaded CA signed names no issuer, so it is refused too.
    unsigned = src._authorize_peer_cert(_writer(_peercert("partner.example"), foreign), "10.0.0.1")
    assert isinstance(unsigned, HttpRequestError)
    assert unsigned.status == 403
    # ... and so is one presenting no leaf bytes at all.
    no_der = src._authorize_peer_cert(_writer(_peercert("partner.example")), "10.0.0.1")
    assert isinstance(no_der, HttpRequestError)
    assert no_der.status == 403

    # A spoofed commonName cannot collide with a pinned SAN — the namespaces are disjoint.
    src._intake_subjects = {PARTNER_CA: {"SAN:DNS:partner.example": "SAN:DNS:partner.example"}}
    spoofed = src._authorize_peer_cert(_writer(_peercert("partner.example"), der), "10.0.0.1")
    assert isinstance(spoofed, HttpRequestError)
    assert spoofed.status == 403


def test_global_limit_trip_does_not_deny_authenticated_peer() -> None:
    """AC-19: one attacker must not be able to 429 a partner that is authenticating correctly."""
    limiter = _IntakeRateLimiter(per_peer=100, glob=2)

    # A partner authenticates, so it is on record as good for this window.
    assert limiter.check("partner")
    limiter.note_success("partner")

    # An attacker burns the whole GLOBAL budget from another address.
    for _ in range(5):
        limiter.charge_failure("attacker")
    assert not limiter.check("attacker")

    # The partner still gets through: the global arm is consulted only for peers with no successful
    # authentication in the window. Without this its next message would be refused 429 PRE-INGRESS
    # and therefore never counted — silent loss, which is the defect this design exists to avoid.
    assert limiter.check("partner")

    # An unknown third peer is correctly subject to the exhausted global arm.
    assert not limiter.check("stranger")


# --- D7: the posture-keyed peer-control gate ----------------------------------------------------

PROD_PHI = HopPosture(enforcing=True)
STAGING_PHI = HopPosture(enforcing=False)  # PHI, but the dial is at warn
# Pre-#1279 this was the synthetic carve-out. It is ENFORCING, so it now refuses like PROD_PHI --
# named for what it was so the arm below reads as the tightening it is.
SYNTHETIC_NOW_ENFORCING = HopPosture(enforcing=True)


def _http_source(**settings: Any) -> Source:
    base: dict[str, Any] = {"host": "0.0.0.0", "port": 8080}
    base.update(settings)
    return Source(type=ConnectorType.HTTP, settings=base)


def test_offloopback_without_effective_peer_control_refused_by_posture() -> None:
    """AC-16, and the live hole this increment exists to close."""
    # THE HOLE: tls=True satisfies check_http_tls_exposure, which returns early on truthy tls, so this
    # binds a PHI intake socket off-loopback with no peer identity requirement at all.
    exposed = _http_source(tls=True, tls_cert_file="/tmp/server.pem")
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(exposed, "IB_HTTP", posture=PROD_PHI)

    # Warn, don't refuse, outside an enforcing posture — and never crash the engine.
    check_http_intake_auth(exposed, "IB_HTTP", posture=STAGING_PHI)
    # The synthetic arm that sat here went with BACKLOG #1279: that posture is enforcing, so it now
    # takes the same refusal PROD_PHI takes above rather than warning past it.
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(exposed, "IB_HTTP", posture=SYNTHETIC_NOW_ENFORCING)
    # posture=None is a direct/embedding call: a NEW refusal must not start firing for those.
    check_http_intake_auth(exposed, "IB_HTTP", posture=None)

    # A loopback bind is untouched — byte-identical start, whatever the posture.
    for host in ("127.0.0.1", "localhost", "::1", "127.0.0.5", ""):
        check_http_intake_auth(_http_source(host=host), "IB_HTTP", posture=PROD_PHI)

    # A non-HTTP source is not this gate's business.
    check_http_intake_auth(
        Source(type=ConnectorType.MLLP, settings={"host": "0.0.0.0"}), "IB", posture=PROD_PHI
    )


def test_a_bare_ca_does_not_satisfy_the_gate() -> None:
    # tls + tls_ca_file means "any certificate this CA ever signed" — no subject binding, so it is not
    # a peer control. It satisfies the CONFIDENTIALITY gate, which is a different question.
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(
            _http_source(tls=True, tls_cert_file="/tmp/s.pem", tls_ca_file="/tmp/ca.pem"),
            "IB_HTTP",
            posture=PROD_PHI,
        )
    # ... and it does once a subject list binds it to someone in particular.
    check_http_intake_auth(
        _http_source(
            tls=True,
            tls_cert_file="/tmp/s.pem",
            tls_ca_file="/tmp/ca.pem",
            intake_auth="mtls_subject",
            intake_client_subjects={PARTNER_CA: ["CN:partner.example"]},
        ),
        "IB_HTTP",
        posture=PROD_PHI,
    )


def test_intake_auth_satisfies_the_gate() -> None:
    for mode in ("api_key", "bearer"):
        check_http_intake_auth(
            _http_source(intake_auth=mode, intake_api_key=KEY), "IB_HTTP", posture=PROD_PHI
        )
    # A mode with no resolved credential is not a control — it would refuse everything, not admit
    # the right peer, and an operator reading the config would think they were protected.
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(
            _http_source(intake_auth="api_key", intake_api_key=None), "IB_HTTP", posture=PROD_PHI
        )


def test_source_ip_allowlist_must_meet_the_prefix_floor() -> None:
    # The floor is what stops an allow-list that allow-lists the internet from reading as a control.
    for permitted in (["10.0.0.0/8"], ["192.168.1.0/24"], ["10.1.2.3"], ["fd00::/32"]):
        check_http_intake_auth(
            _http_source(source_ip_allowlist=permitted), "IB_HTTP", posture=PROD_PHI
        )

    for worthless in (["0.0.0.0/0"], ["::/0"], ["10.0.0.0/7"], ["fd00::/31"]):
        with pytest.raises(WiringError, match="no effective peer control"):
            check_http_intake_auth(
                _http_source(source_ip_allowlist=worthless), "IB_HTTP", posture=PROD_PHI
            )

    # ONE too-wide entry defeats the whole list — otherwise a narrow entry launders a broad one.
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(
            _http_source(source_ip_allowlist=["10.0.0.0/8", "0.0.0.0/0"]),
            "IB_HTTP",
            posture=PROD_PHI,
        )

    # An unparseable entry cannot be SHOWN to restrict anyone, so it does not count as one.
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(
            _http_source(source_ip_allowlist=["not-a-cidr"]), "IB_HTTP", posture=PROD_PHI
        )


def test_the_gate_never_consults_allow_insecure_bind() -> None:
    # Deliberate signature divergence from its four siblings: handing a CLEARTEXT escape hatch the
    # power to also waive AUTHENTICATION is a category error. Asserted structurally so nobody
    # "restores consistency" by adding the parameter later.
    assert "allow_insecure_bind" not in inspect.signature(check_http_intake_auth).parameters


def test_per_peer_arm_still_bounds_an_authenticated_peer() -> None:
    # note_success exempts a peer from the GLOBAL arm only — its own budget still applies, so a
    # credential that leaks cannot then be used for unbounded guessing from that address.
    limiter = _IntakeRateLimiter(per_peer=2, glob=0)
    limiter.note_success("partner")
    limiter.charge_failure("partner")
    limiter.charge_failure("partner")
    assert not limiter.check("partner")


# --- BACKLOG #5677: the failed-attempt budgets are validated, at the factory and at start ----


@pytest.mark.parametrize(
    ("knob", "value"),
    [
        ("intake_auth_rate_limit", -1),
        ("intake_auth_rate_limit_global", -5),
        ("intake_auth_rate_limit", True),
        ("intake_auth_rate_limit_global", 2.5),
        ("intake_auth_rate_limit", "1e3"),
        ("intake_auth_rate_limit", env("budget", default=-1)),
    ],
)
def test_the_factory_refuses_a_budget_that_is_no_count(knob: str, value: object) -> None:
    knobs: dict[str, Any] = {knob: value}
    with pytest.raises(WiringError, match=knob) as exc:
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)
    shown = value.default if hasattr(value, "default") else value
    assert str(shown) not in str(exc.value)  # value withheld


def test_a_refused_env_default_is_named_as_the_default() -> None:
    # The factory reads only an env() budget's default=, so the refusal says that is what it
    # refused; a literal budget's refusal does not mention a default.
    knobs: dict[str, Any] = {"intake_auth_rate_limit": env("budget", default=-1)}
    with pytest.raises(WiringError, match="default= of intake_auth_rate_limit") as exc:
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)
    assert "-1" not in str(exc.value)
    with pytest.raises(WiringError) as literal:
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), intake_auth_rate_limit=-1)
    assert "default=" not in str(literal.value)


def test_the_factory_still_accepts_every_count_and_an_env_reference() -> None:
    for value in (0, None, 7, "10", 10.0, env("budget"), env("budget", default=3)):
        knobs: dict[str, Any] = {"intake_auth_rate_limit": value}
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)


def _budget_runner(**budgets: Any) -> tuple[Any, Any]:
    from messagefoundry.config.settings import EgressSettings
    from messagefoundry.config.wiring import Registry, build_inbound_connection
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    ic = build_inbound_connection(
        "IB_HTTP",
        Http(port=0, intake_auth="api_key", intake_api_key=env("k"), **budgets),
        router="r",
    )
    reg = Registry()
    reg.add_inbound(ic)
    store: Any = object()  # never touched: only the limiter seam is called
    return RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False)), ic


@pytest.mark.parametrize("value", [5, "5"])
def test_the_runner_reads_the_resolved_budget_not_the_env_reference(value: object) -> None:
    from messagefoundry.pipeline.wiring_runner import _source_config, check_intake_budgets

    # The global budget off, so the limiter exists only if the per-peer value read is not zero.
    runner, ic = _budget_runner(
        intake_auth_rate_limit=env("budget"), intake_auth_rate_limit_global=0
    )
    cfg = _source_config(ic, "127.0.0.1", {"budget": value, "k": "synthetic-key"})
    check_intake_budgets(cfg, ic.name, ic.spec.settings)
    assert runner._make_intake_rate_limiter(ic, cfg.settings) is not None
    # Its control: the same wiring with the environment resolving to 0 builds no limiter.
    off = _source_config(ic, "127.0.0.1", {"budget": "0", "k": "synthetic-key"})
    assert runner._make_intake_rate_limiter(ic, off.settings) is None


@pytest.mark.parametrize("value", [-1, True, "abc"])
def test_the_runner_refuses_a_resolved_budget_that_is_no_count(value: object) -> None:
    from messagefoundry.pipeline.wiring_runner import _source_config, check_intake_budgets

    runner, ic = _budget_runner(intake_auth_rate_limit_global=env("budget"))
    cfg = _source_config(ic, "127.0.0.1", {"budget": value, "k": "synthetic-key"})
    for refuse in (
        lambda: check_intake_budgets(cfg, ic.name, ic.spec.settings),
        lambda: runner._make_intake_rate_limiter(ic, cfg.settings),
    ):
        with pytest.raises(WiringError, match="intake_auth_rate_limit_global") as exc:
            refuse()
        assert "IB_HTTP" in str(exc.value) and str(value) not in str(exc.value)


@pytest.mark.parametrize("knob", ["intake_auth_rate_limit", "intake_auth_rate_limit_global"])
def test_an_env_budget_that_resolves_to_no_value_is_refused(knob: str) -> None:
    # BACKLOG #5677: a set-but-empty variable would turn the brute-force bound off with nobody
    # having written None or 0. On main the runner's int() raised a TypeError on every unresolved
    # env() budget, so this branch's resolved read must refuse the empty one itself.
    from messagefoundry.pipeline.wiring_runner import _source_config, check_intake_budgets

    runner, ic = _budget_runner(**{knob: env("budget")})
    cfg = _source_config(ic, "127.0.0.1", {"budget": "", "k": "synthetic-key"})
    for refuse in (
        lambda: check_intake_budgets(cfg, ic.name, ic.spec.settings),
        lambda: runner._make_intake_rate_limiter(ic, cfg.settings),
    ):
        with pytest.raises(WiringError, match=knob + r" \(env 'budget'\) resolved to no value"):
            refuse()
    # Its control: a None or 0 written in the config still disables that budget, and so does a 0
    # the environment resolves to.
    for literal in (None, 0):
        runner, ic = _budget_runner(**{knob: literal})
        cfg = _source_config(ic, "127.0.0.1", {"k": "synthetic-key"})
        check_intake_budgets(cfg, ic.name, ic.spec.settings)
    runner, ic = _budget_runner(**{knob: env("budget")})
    cfg = _source_config(ic, "127.0.0.1", {"budget": "0", "k": "synthetic-key"})
    check_intake_budgets(cfg, ic.name, ic.spec.settings)


@pytest.mark.parametrize("default", [None, ""])
def test_the_factory_refuses_an_env_budget_default_of_no_value(default: object) -> None:
    # The runner refuses an env() budget that resolves to no value, so a default= of None or ""
    # would pass `check` wherever the variable is set and be refused at serve wherever it is not.
    knobs: dict[str, Any] = {"intake_auth_rate_limit": env("budget", default=default)}
    with pytest.raises(WiringError, match="default= of intake_auth_rate_limit is refused"):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)


# A literal "" or other non-digit text must not turn a budget off where an env() "" is refused:
# one rule, however the value arrived (BACKLOG #5677). Before this rule a literal "" (and "0.0")
# loaded with the budget off.
_NOT_PLAIN_DIGITS = ["", "   ", "0.0", " 0 ", "+5", "1_000", "٥", "5\n", "-0"]


@pytest.mark.parametrize("knob", ["intake_auth_rate_limit", "intake_auth_rate_limit_global"])
@pytest.mark.parametrize("text", _NOT_PLAIN_DIGITS)
def test_the_factory_refuses_budget_text_other_than_plain_digits(knob: str, text: str) -> None:
    knobs: dict[str, Any] = {knob: text}
    with pytest.raises(WiringError, match=knob):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)
    # The same text as an env() default= is refused too, named as the default.
    knobs = {knob: env("budget", default=text)}
    with pytest.raises(WiringError, match=f"default= of {knob}"):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **knobs)


@pytest.mark.parametrize("text", [t for t in _NOT_PLAIN_DIGITS if t])
def test_the_runner_refuses_resolved_budget_text_other_than_plain_digits(text: str) -> None:
    from messagefoundry.pipeline.wiring_runner import _source_config, check_intake_budgets

    runner, ic = _budget_runner(intake_auth_rate_limit=env("budget"))
    cfg = _source_config(ic, "127.0.0.1", {"budget": text, "k": "synthetic-key"})
    for refuse in (
        lambda: check_intake_budgets(cfg, ic.name, ic.spec.settings),
        lambda: runner._make_intake_rate_limiter(ic, cfg.settings),
    ):
        with pytest.raises(WiringError, match="intake_auth_rate_limit is text other than plain"):
            refuse()


def test_read_intake_budget_off_set_is_none_zero_and_digit_zero_text() -> None:
    from messagefoundry.config.wiring import read_intake_budget

    for off in (None, 0, "0", "00"):
        assert read_intake_budget(off, "intake_auth_rate_limit", "HTTP") == 0
    assert read_intake_budget("12", "intake_auth_rate_limit", "HTTP") == 12
    assert read_intake_budget(12, "intake_auth_rate_limit", "HTTP") == 12
    # A float zero is not the integer 0, so it is refused rather than read as off.
    for bad in [*_NOT_PLAIN_DIGITS, True, False, 2.5, -1, 0.0, -0.0]:
        with pytest.raises(ValueError, match="intake_auth_rate_limit"):
            read_intake_budget(bad, "intake_auth_rate_limit", "HTTP")
    float_zero: dict[str, Any] = {"intake_auth_rate_limit": 0.0}
    with pytest.raises(WiringError, match="not the integer 0"):
        Http(port=8080, intake_auth="api_key", intake_api_key=env("k"), **float_zero)
