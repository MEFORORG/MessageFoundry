# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The AI broker's endpoint hop runs a revocation guard with an ``[ai]`` attestation pair
(BACKLOG #2193 slice (e), owner ruling 2026-10-27, on the ADR 0173 section 12 pattern).

Every call sends ``[ai].api_key`` over https that verifies the endpoint's certificate, and stdlib
ssl checks no OCSP. It checks no CRL unless ``[tls].crl_file`` is set, the ``[tls]`` section
reaches the app serving ``POST /ai/chat``, and the endpoint host does not read as loopback in
the reading ``ai_broker._refuse_an_unrevoked_ai_hop`` states (an endpoint URL holding ``[::1]``
reads as loopback). So such an endpoint is refused under an enforcing or unknown posture
unless that CRL is checked or ``[ai].endpoint_revocation_attested`` is set with its reason.
Since BACKLOG #5527 the broker resolves the instance ``[tls]`` policy, so
``[tls].internal_ca_file`` under ``augment`` or ``pinned``, and ``[tls].crl_file`` in any mode,
reach its opener; the section "the [tls] policy reaches the broker's opener" pins that.
All endpoints, keys, certificates and CRLs here are synthetic.
"""

from __future__ import annotations

import datetime
import json
import re
import ssl
import urllib.parse
import urllib.request
import weakref
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import NamedTuple

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.api import create_app
from messagefoundry.config import loaded_crls, tls_policy
from messagefoundry.config.ai_policy import AiMode
from messagefoundry.config.settings import (
    AiSettings,
    AlertsSettings,
    ApiSettings,
    ApprovalsSettings,
    AuthSettings,
    BackupSettings,
    CertMonitorSettings,
    EgressSettings,
    SecretRotationSettings,
    SecretsSettings,
    SecurityEnforcement,
    SecuritySettings,
    StoreSettings,
    TlsSettings,
    security_loosenings,
)
from messagefoundry.config.tls_policy import (
    TLS_REVOCATION_ATTESTED_ENV,
    HopPosture,
    TrustAnchorMode,
    TrustAnchorPolicy,
)
from messagefoundry.pipeline import Engine
from messagefoundry.transports import ai_broker as ai_broker_mod
from messagefoundry.transports import rest
from messagefoundry.transports.ai_broker import (
    AiBroker,
    AiBrokerError,
    AiOpenerSlot,
    ai_broker_from_settings,
)
from messagefoundry.transports.rest import _shared_no_redirect_opener, opener_tls_context
from tests._crl_pki import crl_listing, empty_crl
from tests.test_hop_refusal_revocation import (
    _crl_coverage_ca,
    _crl_coverage_server,
    _handshake,
)
from tests.test_revocation_guard_remaining_hops import _guard_log

_ENDPOINT = "https://ai.internal/v1/messages"
_KEY = "synthetic-ai-key-value"
_REASON = "synthetic: the endpoint certificate lives 24 hours"
_PAIR = "[ai].endpoint_revocation_attested"
_ENFORCING = HopPosture(enforcing=True)
_WARN = HopPosture(enforcing=False)
_LOGGER = "messagefoundry.transports.ai_broker"


@pytest.fixture(autouse=True)
def _fresh_crossings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Each test starts with no crossing logged, no CRL load, refusal or unconfirmed signature
    recorded, and no process-wide attestation set. Each is restored after the test. An anchored
    opener is held only in an :class:`AiOpenerSlot` a test makes, so none leaks across tests."""
    # raising=False only so this file fails on its assertions, not in setup, where the set is
    # absent; the once-per-process tests below go red if it is renamed.
    monkeypatch.setattr(ai_broker_mod, "_LOGGED_CROSSINGS", set(), raising=False)
    # The anchored contexts these tests build are recorded here; other suites reset it the same way.
    monkeypatch.setattr(loaded_crls, "_HELD", weakref.WeakKeyDictionary(), raising=True)
    monkeypatch.setattr(loaded_crls, "_REFUSED", {}, raising=True)
    monkeypatch.setattr(loaded_crls, "_UNCONFIRMED", {}, raising=True)
    monkeypatch.delenv(TLS_REVOCATION_ATTESTED_ENV, raising=False)
    yield


def _broker(
    *,
    endpoint: str = _ENDPOINT,
    allowed: tuple[str, ...] = ("ai.internal",),
    posture: HopPosture | None,
    attested: bool = False,
    reason: str | None = None,
    policy: TrustAnchorPolicy | None = None,
    slot: AiOpenerSlot | None = None,
) -> AiBroker:
    return AiBroker(
        endpoint=endpoint,
        api_key=_KEY,
        allowed_endpoints=list(allowed),
        posture=posture,
        revocation_attested=attested,
        revocation_attested_reason=reason,
        trust_anchor_policy=policy,
        opener_slot=slot,
    )


def _managed_ai(**over: object) -> AiSettings:
    kw: dict[str, object] = {
        "mode": AiMode.MANAGED_ENDPOINT,
        "environment": "prod",
        "endpoint": _ENDPOINT,
        "api_key": _KEY,
        "allowed_endpoints": ["ai.internal"],
    }
    kw.update(over)
    return AiSettings(**kw)  # type: ignore[arg-type]


@pytest.fixture
def ai_log() -> Iterator[list[str]]:
    """The WARNING-and-above messages the broker's own logger emits during the test.

    Not the root-level capture fixture, which depends on every logger between the emitter and the
    root staying as this test found it; a test elsewhere on the same xdist worker can change that,
    and an arm that asserts no line would then pass with its records lost. The suite's shared
    capture on the emitting logger, which says what it sets and puts back."""
    with _guard_log(_LOGGER) as log:
        yield log.messages


# --- the guard -----------------------------------------------------------------------------------


@pytest.mark.parametrize("posture", [_ENFORCING, None], ids=["enforcing", "unknown"])
def test_an_off_box_endpoint_with_no_attestation_is_refused(posture: HopPosture | None) -> None:
    """Mutation: delete the ``_refuse_an_unrevoked_ai_hop`` call in ``AiBroker.__init__``. Red:
    DID NOT RAISE. The unknown arm reds alone if ``None`` is read as non-enforcing."""
    with pytest.raises(AiBrokerError) as info:
        _broker(posture=posture)
    message = str(info.value)
    assert "no revocation check" in message
    assert _PAIR in message and "endpoint_revocation_attested_reason" in message
    # It offers only levers that reach this hop. With no [tls] policy handed in, no CRL can
    # reach it, so [tls].crl_file is not offered (BACKLOG #5527); nor is a connection's pair.
    assert "[tls].crl_file" not in message
    assert "tls_revocation_attested=true" not in message
    assert _KEY not in message


def test_the_attestation_crosses_an_enforcing_posture_and_logs_once(
    ai_log: list[str],
) -> None:
    """Mutation: drop ``attested=`` from the disposition call. Red: the refusal raises."""
    broker = _broker(posture=_ENFORCING, attested=True, reason=_REASON)
    assert broker.endpoint_host == "ai.internal"
    lines = ai_log
    assert len(lines) == 1
    assert "on operator attestation" in lines[0]
    assert _PAIR in lines[0]
    assert _REASON in lines[0]
    assert "tls_revocation_attested;" not in lines[0]  # not a connection's declaration
    # The broker is built for every request; the line is written once per process for the host.
    _broker(posture=_ENFORCING, attested=True, reason=_REASON)
    assert len(ai_log) == 1


def test_an_unknown_posture_is_crossed_by_the_attestation_too() -> None:
    broker = _broker(posture=None, attested=True, reason=_REASON)
    assert broker.endpoint_host == "ai.internal"


def test_a_warn_instance_crosses_with_one_warning_that_names_the_pair(
    ai_log: list[str],
) -> None:
    _broker(posture=_WARN)
    _broker(posture=_WARN)
    lines = ai_log
    assert len(lines) == 1
    assert "insecure transport hop permitted" in lines[0]
    assert _PAIR in lines[0]
    assert _KEY not in lines[0]


def test_a_loopback_endpoint_is_on_the_box_and_logs_nothing(
    ai_log: list[str],
) -> None:
    broker = _broker(
        endpoint="https://127.0.0.1:8443/v1/messages", allowed=("127.0.0.1",), posture=_ENFORCING
    )
    assert broker.endpoint_host == "127.0.0.1"
    assert ai_log == []


def test_the_process_wide_attestation_does_not_cross_an_enforcing_posture(
    monkeypatch: pytest.MonkeyPatch, ai_log: list[str]
) -> None:
    """BACKLOG #299's clamp holds here: the blanket variable names no hop."""
    monkeypatch.setenv(TLS_REVOCATION_ATTESTED_ENV, "1")
    with pytest.raises(AiBrokerError, match="no revocation check"):
        _broker(posture=_ENFORCING)
    with pytest.raises(AiBrokerError, match="no revocation check"):
        _broker(posture=None)
    # On a warn instance it crosses, silently, as the authority ranks it.
    _broker(posture=_WARN)
    assert ai_log == []


def test_the_decision_reads_the_context_the_broker_dials_with(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``crl_checked`` is read off the context of the opener the broker dials, never a setting.
    With no ``[tls]`` policy that is the shared opener, which loads no CRL; the last section pins
    the opener a CRL reaches."""
    seen: list[ssl.SSLContext | None] = []

    def checks(ctx: ssl.SSLContext | None) -> bool:
        seen.append(ctx)
        return True

    monkeypatch.setattr(tls_policy, "context_checks_revocation", checks)
    broker = _broker(posture=_ENFORCING)
    expected = opener_tls_context(_shared_no_redirect_opener(), connector="AI endpoint")
    assert seen == [expected]
    # The context judged is the one this broker dials through.
    assert seen[0] is opener_tls_context(broker._opener, connector="AI endpoint")
    assert expected is not None
    assert not expected.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


def test_earlier_refusals_still_win_over_the_revocation_refusal() -> None:
    """The guard runs last: an endpoint refused for another reason is never sent to attest."""
    with pytest.raises(AiBrokerError, match="cleartext http"):
        _broker(endpoint="http://ai.internal/v1/messages", posture=_ENFORCING)
    with pytest.raises(AiBrokerError, match="allowed_endpoints"):
        _broker(allowed=("other.internal",), posture=_ENFORCING)


@pytest.mark.parametrize("reason", [None, "", "   "], ids=["none", "empty", "blank"])
def test_a_broker_built_directly_cannot_attest_without_a_reason(reason: str | None) -> None:
    """The settings load refuses this pair; the constructor is a second way in, so it refuses it
    too. Mutation: delete the reason check in ``_refuse_an_unrevoked_ai_hop``. Red: DID NOT RAISE."""
    with pytest.raises(AiBrokerError, match="endpoint_revocation_attested=true requires"):
        _broker(posture=_ENFORCING, attested=True, reason=reason)


def test_a_broker_built_directly_refuses_a_reason_that_could_forge_a_log_line() -> None:
    with pytest.raises(AiBrokerError, match="must not contain control characters"):
        _broker(posture=_ENFORCING, attested=True, reason="ok\nFORGED: synthetic line")


def test_an_attested_hop_whose_context_checks_a_crl_logs_no_attested_crossing(
    monkeypatch: pytest.MonkeyPatch, ai_log: list[str]
) -> None:
    """That hop crossed on a real check, so a line saying it crossed without one would be false."""
    monkeypatch.setattr(tls_policy, "context_checks_revocation", lambda ctx: True)
    _broker(posture=_ENFORCING, attested=True, reason=_REASON)
    assert ai_log == []


def test_an_attested_hop_whose_context_skips_time_validity_keeps_the_crossing_line(
    monkeypatch: pytest.MonkeyPatch, ai_log: list[str]
) -> None:
    """Such a context accepts a lapsed CRL, so its CRL does not silence the line, as at
    ``RevocationHopGuard.enforce_construction``. The engine never builds this hop's context to skip
    time validity, so the context's two answers are stood in for; the test above is the control."""
    monkeypatch.setattr(tls_policy, "context_checks_revocation", lambda ctx: True)
    monkeypatch.setattr(tls_policy, "skips_validity_period", lambda ctx: True)
    _broker(posture=_ENFORCING, attested=True, reason=_REASON)
    assert len(ai_log) == 1


def test_an_unattested_hop_whose_context_skips_time_validity_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Such a CRL is no check, so it cannot cross an enforcing hop on its own: the broker reads the
    one ``crl_checked`` field the disposition reads (vault BACKLOG #5086). Before that row the
    disposition read the bare CRL flag and this broker constructed. Stood in for as above."""
    monkeypatch.setattr(tls_policy, "context_checks_revocation", lambda ctx: True)
    monkeypatch.setattr(tls_policy, "skips_validity_period", lambda ctx: True)
    with pytest.raises(AiBrokerError, match="no revocation check"):
        _broker(posture=_ENFORCING)


def test_a_truthy_non_bool_attestation_does_not_cross() -> None:
    with pytest.raises(AiBrokerError, match="no revocation check"):
        AiBroker(
            endpoint=_ENDPOINT,
            api_key=_KEY,
            allowed_endpoints=["ai.internal"],
            posture=_ENFORCING,
            revocation_attested="yes",  # type: ignore[arg-type]
            revocation_attested_reason=_REASON,
        )


# --- a context that does not verify the peer (vault BACKLOG #4912) ------------------------------

#: The whole word, so "unverified" and "verifies" do not match.
_VERIFIED_WORD = re.compile(r"\bverified\b", re.IGNORECASE)


def _opener_with(mode: ssl.VerifyMode) -> urllib.request.OpenerDirector:
    """An opener whose https context sets ``mode`` and the CRL-check flag, with no CRL loaded:
    the guard reads the flag, so only the verify mode can take its credit away. The engine never
    builds the broker such an opener; the guard is handed one directly."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    if mode is not ssl.CERT_REQUIRED:
        ctx.check_hostname = False
    ctx.verify_mode = mode
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


def _ai_hop(mode: ssl.VerifyMode, posture: HopPosture, **over: object) -> None:
    kwargs: dict[str, object] = {
        "opener": _opener_with(mode),
        "posture": posture,
        "revocation_attested": False,
        "revocation_reason": None,
        "crl_reachable": True,
    }
    kwargs.update(over)
    ai_broker_mod._refuse_an_unrevoked_ai_hop(_ENDPOINT, **kwargs)  # type: ignore[arg-type]


def test_a_refusal_not_verifying_the_peer_calls_nothing_verified_and_offers_no_crl() -> None:
    """The broker's own refusal on such a context does not say the hop is verified TLS or that
    https verifies the certificate, does not say "no revocation check" in its cell, offers no CRL,
    and names the guard's remedy. Red on 4897142ceb, where the broker wrote its fixed words and
    offered ``[tls].crl_file``."""
    with pytest.raises(AiBrokerError) as info:
        _ai_hop(ssl.CERT_NONE, _ENFORCING)
    message = str(info.value)
    assert message.startswith("[ai] engine AI broker (TLS): "), message
    assert not _VERIFIED_WORD.search(message), message
    assert "verifies its certificate" not in message, message
    assert "crl_file" not in message, message
    assert tls_policy.PEER_NOT_VERIFIED_WAYS_ACROSS in message, message
    assert "does not verify the peer" in message, message


def test_a_cert_optional_context_with_a_crl_crosses_unattested(ai_log: list[str]) -> None:
    """In client mode ``CERT_OPTIONAL`` enforces the chain and a loaded CRL, so its CRL is
    credited and the hop crosses an enforcing posture with no attestation and no line, as on main
    (vault BACKLOG #4912). Red on d119f22c36, which refused it."""
    _ai_hop(ssl.CERT_OPTIONAL, _ENFORCING)
    assert ai_log == []


def test_a_warning_not_verifying_the_peer_calls_nothing_verified_and_offers_no_crl(
    ai_log: list[str],
) -> None:
    _ai_hop(ssl.CERT_NONE, _WARN)
    assert len(ai_log) == 1
    line = ai_log[0]
    assert not _VERIFIED_WORD.search(line), line
    assert "verifies its certificate" not in line, line
    assert "crl_file" not in line, line
    # The attestation still crosses such a hop under enforce, so naming it stays true.
    assert _PAIR in line, line


def test_an_attested_crossing_not_verifying_the_peer_calls_nothing_verified(
    ai_log: list[str],
) -> None:
    """The disposition is unchanged: the attestation still crosses an enforcing posture."""
    _ai_hop(ssl.CERT_NONE, _ENFORCING, revocation_attested=True, revocation_reason=_REASON)
    assert len(ai_log) == 1
    line = ai_log[0]
    assert "on operator attestation" in line, line
    assert not _VERIFIED_WORD.search(line), line
    assert "verifies its certificate" not in line, line


def _relaxed_opener() -> urllib.request.OpenerDirector:
    """An opener whose context verifies the peer, sets the CRL-check flag with no CRL loaded,
    and skips validity-period checks."""
    ctx = ssl.create_default_context()
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    tls_policy.relax_verify_expiry(ctx, host="ai.internal")
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


def test_a_relaxed_context_is_not_said_to_check_no_revocation(ai_log: list[str]) -> None:
    """On a context that skips validity-period checks a CRL, where one is loaded, still refuses a
    leaf it lists, so the broker's refusal and crossing line say the guard credits no check there,
    not that none is performed, and agree with the guard's crossing lead. Red on b8f466b105d,
    which kept the broker's fixed "NO certificate revocation checking" detail there."""
    with pytest.raises(AiBrokerError) as info:
        _ai_hop(ssl.CERT_REQUIRED, _ENFORCING, opener=_relaxed_opener())
    message = str(info.value)
    assert message.startswith("[ai] engine AI broker (verified TLS): "), message
    assert "no revocation check)" not in message, message
    assert "skips validity-period checks" in message, message
    assert "NO certificate revocation checking" not in message, message
    assert "crl_file" not in message, message
    _ai_hop(
        ssl.CERT_REQUIRED,
        _ENFORCING,
        opener=_relaxed_opener(),
        revocation_attested=True,
        revocation_reason=_REASON,
    )
    assert len(ai_log) == 1
    line = ai_log[0]
    assert "skips validity-period checks crossed" in line, line
    assert "NO certificate revocation checking" not in line, line


def test_a_cert_required_context_keeps_the_verified_words_and_the_crl_lever(
    ai_log: list[str],
) -> None:
    """The control: a context that verifies the peer and consults no CRL keeps the verified
    words, and a reachable ``[tls].crl_file`` is offered."""
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    with pytest.raises(AiBrokerError) as info:
        _ai_hop(ssl.CERT_REQUIRED, _ENFORCING, opener=opener)
    message = str(info.value)
    assert "(verified TLS, no revocation check)" in message, message
    assert "verifies its certificate" in message, message
    assert "Set [tls].crl_file" in message, message
    assert tls_policy.PEER_NOT_VERIFIED_WAYS_ACROSS not in message, message


# --- the settings pair and the factory -----------------------------------------------------------


def test_the_factory_threads_the_posture_and_the_pair() -> None:
    with pytest.raises(AiBrokerError, match="no revocation check"):
        ai_broker_from_settings(_managed_ai(), posture=_ENFORCING)
    with pytest.raises(AiBrokerError, match="no revocation check"):
        ai_broker_from_settings(_managed_ai(), posture=None)
    attested = _managed_ai(
        endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON
    )
    assert ai_broker_from_settings(attested, posture=_ENFORCING).endpoint_host == "ai.internal"
    assert ai_broker_from_settings(_managed_ai(), posture=_WARN).endpoint_host == "ai.internal"


@pytest.mark.parametrize(
    ("flag", "reason", "fragment"),
    [
        # Each phrase belongs to one rule only, so a rule answered with another's text reds.
        (True, None, r"endpoint_revocation_attested=true requires"),
        (True, "   ", r"endpoint_revocation_attested_reason must be non-empty"),
        (False, _REASON, r"endpoint_revocation_attested_reason is set without"),
        (True, "line one\nforged line", "must not contain control characters"),
    ],
    ids=["flag-no-reason", "blank-reason", "reason-no-flag", "control-char"],
)
def test_the_pair_is_refused_at_load_unless_it_travels_together(
    flag: bool, reason: str | None, fragment: str
) -> None:
    with pytest.raises(ValueError, match=fragment):
        AiSettings(endpoint_revocation_attested=flag, endpoint_revocation_attested_reason=reason)


def test_the_pair_loads_and_is_off_by_default() -> None:
    assert AiSettings().endpoint_revocation_attested is False
    held = AiSettings(
        endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON
    )
    assert held.endpoint_revocation_attested_reason == _REASON


def _loosenings(ai: AiSettings) -> dict[str, str]:
    return dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=ai,
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )


def test_the_attestation_is_a_named_loosening_that_carries_its_reason() -> None:
    """Mutation: delete the ``[ai]`` entry in ``security_loosenings``. Red: the name is absent."""
    switch = "ai.endpoint_revocation_attested"
    assert switch not in _loosenings(AiSettings())
    named = _loosenings(
        AiSettings(endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON)
    )
    assert switch in named
    assert _REASON in named[switch]
    # BACKLOG #5527: a CRL reaches this hop on some paths now, so the entry says which.
    assert "checks no CRL unless all three hold: [tls].crl_file is set" in named[switch]
    assert "No CRL lever is built" not in named[switch]


# --- the route -----------------------------------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "ai_broker_revocation.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


def _client(app: object) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)  # type: ignore[arg-type]
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def test_the_route_answers_503_for_a_refused_hop_and_200_once_attested(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal is an ``AiBrokerError``, so the route maps it to 503, never a 500, and nothing is
    sent. The route hands the broker the instance posture, enforcing by default."""
    sent: list[str] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        sent.append(prompt)
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    refused = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True)
    async with _client(refused) as c:
        r = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
    assert r.status_code == 503
    assert sent == []
    warned = create_app(
        engine,
        ai_settings=_managed_ai(),
        security_settings=SecuritySettings(enforcement=SecurityEnforcement.WARN),
        allow_no_auth=True,
    )
    async with _client(warned) as c:
        assert (await c.post("/ai/chat", json={"prompt": "warned"})).status_code == 200
    attested = create_app(
        engine,
        ai_settings=_managed_ai(
            endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON
        ),
        allow_no_auth=True,
    )
    async with _client(attested) as c:
        assert (await c.post("/ai/chat", json={"prompt": "attested"})).status_code == 200
    assert sent == ["warned", "attested"]


# --- the reporting surfaces ----------------------------------------------------------------------

_SWITCH = "ai.endpoint_revocation_attested"


async def test_the_posture_route_names_the_pair(engine: Engine) -> None:
    """``GET /security/posture`` reads the ``[ai]`` section ``create_app`` stashed. Mutation:
    pass ``ai=AiSettings()`` in ``_posture_loosenings``. Red: the switch is absent."""

    async def switches(ai: AiSettings) -> list[str]:
        app = create_app(engine, ai_settings=ai, allow_no_auth=True)
        async with _client(app) as c:
            resp = await c.get("/security/posture")
        assert resp.status_code == 200
        return [e["switch"] for e in resp.json()["loosenings"]]

    held = _managed_ai(
        endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON
    )
    assert _SWITCH in await switches(held)
    assert _SWITCH not in await switches(_managed_ai())


def test_security_show_names_the_pair_from_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``security show`` resolves ``[ai]`` from the whole file. Mutation: drop ``_ai = _full.ai``.
    Red: the switch is absent."""
    from messagefoundry.__main__ import main

    toml = tmp_path / "mf.toml"
    toml.write_text(
        "[ai]\nendpoint_revocation_attested = true\n"
        f'endpoint_revocation_attested_reason = "{_REASON}"\n',
        encoding="utf-8",
    )
    assert main(["security", "show", "--service-config", str(toml), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["loosenings_partial"] is False
    entries = {e["switch"]: e["risk"] for e in data["loosenings"]}
    assert _SWITCH in entries
    assert _REASON in entries[_SWITCH]


# --- the [tls] policy reaches the broker's opener (BACKLOG #5527) -------------------------------


class _Pki(NamedTuple):
    """A synthetic internal CA and a CRL it signed, each as a PEM path."""

    ca_file: str
    crl_file: str


_PKI_CN = "mefor-5527-synthetic-internal-ca"


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> _Pki:
    now = datetime.datetime.now(datetime.UTC)
    day = datetime.timedelta(days=1)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _PKI_CN)])
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - day)
        .not_valid_after(now + 30 * day)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now - day)
        .next_update(now + 30 * day)
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("pki5527")
    ca_path = folder / "internal_ca.pem"
    crl_path = folder / "internal_crl.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    return _Pki(ca_file=str(ca_path), crl_file=str(crl_path))


def _context(broker: AiBroker) -> ssl.SSLContext:
    ctx = opener_tls_context(broker._opener, connector="AI endpoint")
    assert ctx is not None
    return ctx


def _anchor_cns(ctx: ssl.SSLContext) -> list[str]:
    """The common name of each root the context trusts, read off the context itself."""
    names: list[str] = []
    for cert in ctx.get_ca_certs():
        for rdn in cert.get("subject", ()):
            names.extend(str(pair[1]) for pair in rdn if pair[0] == "commonName")
    return names


def test_a_tls_crl_reaches_the_broker_and_crosses_an_enforcing_posture(
    pki: _Pki, ai_log: list[str]
) -> None:
    """The row's own failing case. With ``[tls].crl_file`` set, the broker dials an opener of its
    own whose context checks that CRL, so a non-loopback endpoint crosses enforce with no
    attestation and logs no crossing line. Red on the parent commit: the shared opener carried no
    CRL, so the broker refused the hop."""
    broker = _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=pki.crl_file))
    assert broker._opener is not _shared_no_redirect_opener()
    assert _context(broker).verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    assert ai_log == []


def test_a_pinned_internal_ca_is_the_only_root_the_broker_trusts(pki: _Pki) -> None:
    """``pinned`` trusts the internal CA alone, so the opener is the broker's own and its context
    holds no system root. Red on the parent commit: the broker dialled the shared opener on the
    OS trust store whatever ``[tls].internal_ca_file`` named."""
    policy = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned")
    broker = _broker(posture=_WARN, policy=policy)
    assert broker._opener is not _shared_no_redirect_opener()
    ctx = _context(broker)
    assert _anchor_cns(ctx) == [_PKI_CN]
    # No CRL rode along, so the hop still checks none: an internal CA alone is not a revocation
    # lever, and the enforcing refusal still applies.
    assert not ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    with pytest.raises(AiBrokerError, match="no revocation check"):
        _broker(posture=_ENFORCING, policy=policy)


def test_an_augmenting_internal_ca_is_added_to_the_broker_roots(pki: _Pki) -> None:
    policy = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="augment")
    broker = _broker(posture=_WARN, policy=policy)
    assert broker._opener is not _shared_no_redirect_opener()
    assert _PKI_CN in _anchor_cns(_context(broker))


def test_the_internal_ca_and_its_crl_ride_together(pki: _Pki) -> None:
    policy = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned", crl_file=pki.crl_file)
    ctx = _context(_broker(posture=_ENFORCING, policy=policy))
    assert _anchor_cns(ctx) == [_PKI_CN]
    assert ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


@pytest.mark.parametrize(
    "policy",
    [
        None,
        TrustAnchorPolicy(),
        # system mode ignores the internal CA, so nothing narrows and the file is never read.
        TrustAnchorPolicy(internal_ca_file="unused-in-system-mode.pem", mode="system"),
    ],
    ids=["none", "empty", "system-mode-ca"],
)
def test_a_policy_that_narrows_nothing_keeps_the_shared_opener(
    policy: TrustAnchorPolicy | None,
) -> None:
    """The shared opener is reused, never copied or mutated: callers compare it by identity."""
    broker = _broker(posture=_WARN, policy=policy)
    assert broker._opener is _shared_no_redirect_opener()


def test_a_loopback_endpoint_takes_neither_the_internal_ca_nor_the_crl(pki: _Pki) -> None:
    """``resolve_trust_anchor`` exempts a loopback host from both, matching the guard's on-box
    arm, so an on-box gateway under a different local PKI is not broken by the org's CA or CRL."""
    policy = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned", crl_file=pki.crl_file)
    broker = _broker(
        endpoint="https://127.0.0.1:8443/v1/messages",
        allowed=("127.0.0.1",),
        posture=_ENFORCING,
        policy=policy,
    )
    assert broker._opener is _shared_no_redirect_opener()


@pytest.mark.parametrize(
    ("host", "loopback"),
    [("[::1]", True), ("localhost", True), ("localhost.", False), ("127.1", False)],
)
def test_the_url_host_reading_places_the_trust_anchor(pki: _Pki, host: str, loopback: bool) -> None:
    """BACKLOG #5527: the docs say the URL host is read as ``hop_url_host`` gives it, so ``[::1]``
    in a URL reads as loopback and takes neither file, while ``localhost.`` and ``127.1`` read as
    remote and get the anchored opener with the CRL, which then credits the crossing."""
    policy = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned", crl_file=pki.crl_file)
    broker = _broker(
        endpoint=f"https://{host}:8443/v1/messages",
        allowed=(host,),
        posture=_ENFORCING,
        policy=policy,
    )
    assert (broker._opener is _shared_no_redirect_opener()) is loopback


def test_a_broker_handed_a_tls_policy_offers_the_crl_lever(ai_log: list[str]) -> None:
    """Where a ``[tls]`` policy reaches the broker, ``[tls].crl_file`` is a way across, so the
    refusal and the warn line both offer it beside the pair. The control is the first test in this
    file, which hands no policy and is offered no CRL."""
    with pytest.raises(AiBrokerError) as info:
        _broker(posture=_ENFORCING, policy=TrustAnchorPolicy())
    message = str(info.value)
    assert "Set [tls].crl_file" in message
    assert "instance-wide" in message  # the CRL reaches every other hop too
    assert _PAIR in message
    _broker(posture=_WARN, policy=TrustAnchorPolicy())
    assert len(ai_log) == 1
    assert "[tls].crl_file" in ai_log[0]
    assert _PAIR in ai_log[0]


def test_the_anchored_opener_is_held_across_requests(pki: _Pki) -> None:
    """The broker is built per request, but its anchored opener is built once for an anchor in the
    app's slot, so ``crl_reload`` can bring its CRL current and the expiry monitor sees one live
    copy. A changed policy builds a new one."""
    slot = AiOpenerSlot()
    crl = TrustAnchorPolicy(crl_file=pki.crl_file)
    first = _broker(posture=_ENFORCING, policy=crl, slot=slot)
    second = _broker(posture=_ENFORCING, policy=crl, slot=slot)
    assert second._opener is first._opener
    # Held, the context is recorded as a live copy of the CRL, which is what the expiry monitor
    # judges and crl_reload brings current.
    held = _context(first)
    assert any(ctx is held for ctx, _ in loaded_crls.held_contexts())
    # ADR 0135 AC-7: the anchored opener refuses redirects as the shared one does.
    # `handlers` is set in OpenerDirector.__init__ but absent from typeshed's stub.
    handlers = vars(first._opener)["handlers"]
    assert any(isinstance(h, rest._NoRedirectHandler) for h in handlers)
    pinned = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned", crl_file=pki.crl_file)
    third = _broker(posture=_ENFORCING, policy=pinned, slot=slot)
    assert third._opener is not first._opener
    assert _broker(posture=_ENFORCING, policy=pinned, slot=slot)._opener is third._opener


def test_a_tls_file_that_cannot_be_loaded_is_the_brokers_own_error(tmp_path: Path) -> None:
    """Either file failing to load is an ``AiBrokerError``, which the route answers 503, never an
    unhandled 500."""
    missing = str(tmp_path / "gone.pem")
    with pytest.raises(AiBrokerError, match="endpoint opener refused"):
        _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=missing))
    with pytest.raises(AiBrokerError, match=r"endpoint opener refused: \[tls\]\.internal_ca_file"):
        _broker(posture=_WARN, policy=TrustAnchorPolicy(internal_ca_file=missing, mode="pinned"))


async def test_the_route_hands_the_broker_the_instance_tls_policy(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, pki: _Pki
) -> None:
    """``POST /ai/chat`` reads the ``[tls]`` section the managed app stashes, as the alerts test
    send does. With its CRL the unattested hop answers 200 under enforce; the route test above is
    the control that answers 503 without it. Red on the parent commit: 503."""
    seen: list[ssl.SSLContext] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        seen.append(_context(self))
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    app = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True)
    app.state.tls_settings = TlsSettings(crl_file=pki.crl_file)
    async with _client(app) as c:
        r = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
    assert r.status_code == 200
    assert len(seen) == 1
    assert seen[0].verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


async def test_a_tls_stash_of_another_type_answers_503_not_500(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Row #5527 item 21: ``.policy()`` ran outside the ``AiBrokerError`` mapping, so an embedder
    stash of another type was an ``AttributeError`` and a 500. Nothing is sent."""
    sent: list[str] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        sent.append(prompt)
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    app = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True)
    app.state.tls_settings = {"crl_file": "synthetic.crl"}
    async with _client(app) as c:
        r = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
    assert r.status_code == 503
    assert sent == []


async def test_a_direct_create_app_takes_the_tls_section_the_route_hands_the_broker(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, pki: _Pki
) -> None:
    """Row #5527 item 8: ``create_app`` takes ``tls_settings``, so an embedder hands the AI hop the
    ``[tls]`` policy without reaching into ``app.state``, and the route dials the anchored opener
    with the CRL. Red before the fix: ``create_app`` refused the keyword (``TypeError``)."""
    seen: list[ssl.SSLContext] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        seen.append(_context(self))
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    tls = TlsSettings(crl_file=pki.crl_file)
    app = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True, tls_settings=tls)
    assert app.state.tls_settings is tls
    async with _client(app) as c:
        r = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
    assert r.status_code == 200
    assert len(seen) == 1
    assert seen[0].verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


def test_the_managed_app_hands_the_broker_the_tls_section_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pki: _Pki
) -> None:
    """Row #5527 item 8, its first half (and items 18, 28, 36): the lifespan of
    ``create_managed_app`` puts the ``[tls]`` section it is handed where the route reads it, so on
    the ``serve`` path an unattested non-loopback hop crosses enforce on that CRL. Driven through
    the lifespan, end to end; the same app with no ``tls_settings`` is the control, and answers
    503."""
    from starlette.testclient import TestClient

    from messagefoundry.api.app import create_managed_app

    seen: list[ssl.SSLContext] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        seen.append(_context(self))
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    tls = TlsSettings(crl_file=pki.crl_file)
    statuses: list[int] = []
    for name, given in (("with", tls), ("without", None)):
        app = create_managed_app(
            db_path=tmp_path / f"managed-{name}.db",
            ai_settings=_managed_ai(),
            tls_settings=given,
            allow_no_auth=True,
            egress_settings=EgressSettings(deny_by_default=False),
        )
        with TestClient(app) as tc:
            assert tc.app.state.tls_settings is given  # type: ignore[attr-defined]
            statuses.append(tc.post("/ai/chat", json={"prompt": "synthetic prompt"}).status_code)
    assert statuses == [200, 503]
    assert len(seen) == 1
    assert seen[0].verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


def test_an_opener_build_refusal_names_the_ai_hop_not_the_http_family(
    monkeypatch: pytest.MonkeyPatch, pki: _Pki
) -> None:
    """Row #5527 item 9: the anchored opener is built with the AI hop's own label, so a refusal
    raised while its context is asserted names ``[ai]``, not the HTTP-family destinations. The
    assertion is stood in for by one that refuses and quotes the label it was given, as the real
    one does. Red before the fix: the label was REST/FHIR/DICOMweb's."""

    def refuse(ctx: ssl.SSLContext, *, connector: str) -> None:
        raise ValueError(f"{connector}: synthetic cipher assertion refused")

    monkeypatch.setattr(tls_policy, "harden_cipher_suites", refuse)
    pinned = TrustAnchorPolicy(internal_ca_file=pki.ca_file, mode="pinned")
    with pytest.raises(AiBrokerError) as caught:
        _broker(posture=_ENFORCING, policy=pinned)
    text = str(caught.value)
    assert "synthetic cipher assertion refused" in text
    assert "HTTP-family destination" not in text
    assert "endpoint opener refused: AI endpoint: " in text


def test_the_verifying_opener_is_shared_only_with_no_handler_and_no_narrowing_anchor(
    pki: _Pki,
) -> None:
    """Row #5527 item 10: one helper makes the shared-or-own opener choice, which DICOMweb and the
    token hops open-coded. Nothing to narrow and no handler gives the shared opener; a handler or
    a narrowing anchor gives an opener of its own, carrying that anchor's CRL."""
    shared = _shared_no_redirect_opener()
    assert rest._verifying_opener(trust_anchor=tls_policy.SYSTEM_TRUST_ANCHOR) is shared
    proxied = rest._verifying_opener(
        urllib.request.ProxyHandler({}), trust_anchor=tls_policy.SYSTEM_TRUST_ANCHOR
    )
    assert proxied is not shared
    anchor = rest.http_family_trust_anchor(
        {}, url=_ENDPOINT, trust_anchor_policy=TrustAnchorPolicy(crl_file=pki.crl_file)
    )
    assert anchor.narrows
    anchored = rest._verifying_opener(trust_anchor=anchor)
    assert anchored is not shared
    ctx = opener_tls_context(anchored, connector="test")
    assert ctx is not None
    assert ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF


# --- the posture entry claims no CRL check where [tls].crl_file does not reach (#5527) ---------


@pytest.mark.parametrize(
    ("path", "names_the_path"),
    [
        (
            "direct-create-app",
            "a direct create_app none unless it passes tls_settings or sets app.state.tls_settings",
        ),
        ("loopback", "a loopback endpoint"),
    ],
    ids=["direct-create-app", "loopback"],
)
async def test_the_posture_entry_claims_no_crl_check_where_crl_file_does_not_reach(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, pki: _Pki, path: str, names_the_path: str
) -> None:
    """The ``GET /security/posture`` entry must not say a CRL is checked on a path where none is,
    whatever ``[tls].crl_file`` the instance names. Two such paths: a direct ``create_app`` whose
    embedder passed no ``tls_settings`` and set no ``app.state.tls_settings``, so no ``crl_file``
    reaches its route; and a
    loopback endpoint on an app that holds a ``[tls]`` section with a ``crl_file``, as ``serve``
    stashes it, which ``resolve_trust_anchor`` exempts from the CRL. In both arms a ``crl_file``
    is configured where it would matter if reached: the loopback app holds it, and for the direct
    ``create_app`` the process environment names it and the app's own slot already holds the
    anchored opener that CRL builds for this endpoint (another app in the same process holds its
    own slot, which this app's route never reads). Each arm checks
    the context the route really dials with, then reads the entry. Red on 547561b4da: the entry
    said "no CRL unless [tls].crl_file is set", a CRL check on both paths."""
    dialled: list[AiBroker] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        dialled.append(self)
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    if path == "direct-create-app":
        # The embedder passes no tls_settings and sets no app.state.tls_settings, so whatever
        # crl_file the instance's [tls] names has no way into this app. Passing it is the fix
        # test_a_direct_create_app_takes_the_tls_section_the_route_hands_the_broker pins.
        # The instance's [tls] does name a CRL: the process environment carries it.
        monkeypatch.setenv("MEFOR_TLS_CRL_FILE", pki.crl_file)
        ai = _managed_ai(
            endpoint_revocation_attested=True, endpoint_revocation_attested_reason=_REASON
        )
        app = create_app(engine, ai_settings=ai, allow_no_auth=True)
        assert getattr(app.state, "tls_settings", None) is None
        # And the app's slot already holds the CRL-checking opener that policy builds for this
        # very endpoint, so a route that fell back to the environment or reused the held opener
        # would dial a CRL here.
        primed = _broker(
            posture=_ENFORCING,
            policy=TlsSettings(crl_file=pki.crl_file).policy(),
            slot=app.state.ai_opener_slot,
        )
        assert _context(primed).verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
        assert app.state.ai_opener_slot._held is not None
    else:
        ai = _managed_ai(
            endpoint="https://127.0.0.1:8443/v1/messages",
            allowed_endpoints=["127.0.0.1"],
            endpoint_revocation_attested=True,
            endpoint_revocation_attested_reason=_REASON,
        )
        app = create_app(engine, ai_settings=ai, allow_no_auth=True)
        app.state.tls_settings = TlsSettings(crl_file=pki.crl_file)
    async with _client(app) as c:
        chat = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
        posture = await c.get("/security/posture")
    assert chat.status_code == 200
    assert len(dialled) == 1
    assert not _context(dialled[0]).verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    if path == "direct-create-app":
        # Not the held anchored opener: the route dialled the shared one, on the OS trust store.
        assert dialled[0]._opener is _shared_no_redirect_opener()
    assert posture.status_code == 200
    risk = {e["switch"]: e["risk"] for e in posture.json()["loosenings"]}[_SWITCH]
    assert "unless [tls].crl_file is set" not in risk
    assert "check no CRL whatever [tls].crl_file says" in risk
    assert names_the_path in risk


# --- a real handshake through the broker's own context (BACKLOG #5527 item 8) --------------------
#
# The tests above read the opener's context (its roots, its flags). These drive a TLS handshake,
# in memory, against that same context, the one the broker dials ``[ai].endpoint`` with, so what
# the [tls] policy does to a peer is measured rather than inferred from a flag. The endpoint host
# is _ENDPOINT's, which does not read as loopback, so both [tls] files reach the hop.

_AI_HOST = urllib.parse.urlsplit(_ENDPOINT).hostname or ""


def _pem(path: Path, *items: x509.Certificate | x509.CertificateRevocationList) -> str:
    path.write_bytes(b"".join(item.public_bytes(serialization.Encoding.PEM) for item in items))
    return str(path)


def _endpoint_server(
    ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate, directory: Path
) -> tuple[ssl.SSLContext, int]:
    """A server context presenting a leaf for :data:`_AI_HOST` under ``ca``, and that leaf's
    serial. ``directory`` is the leaf's own, since the helper names its files by host."""
    directory.mkdir()
    server = _crl_coverage_server(ca_key, ca, _AI_HOST, directory)
    leaf = x509.load_pem_x509_certificate((directory / f"{_AI_HOST}.crt").read_bytes())
    return server, leaf.serial_number


def _os_roots(monkeypatch: pytest.MonkeyPatch, path: Path, *roots: x509.Certificate) -> None:
    """Trust ``roots`` as stand-in OS roots for this test, through ``SSL_CERT_FILE``, which the
    default context's root load reads. On Linux OpenSSL that file replaces the default bundle file,
    but the default certificate directory is still read, so real roots linked there may stay
    trusted; on Windows the default load also reads the system store. rest.py's shared opener is
    emptied for the test too, so one built while the stand-in roots are set is dropped at teardown
    rather than reused."""
    monkeypatch.setenv("SSL_CERT_FILE", _pem(path, *roots))
    monkeypatch.setattr(rest, "_shared_opener", None)


@pytest.mark.parametrize("mode", ["pinned", "augment", "system"])
def test_a_tls_crl_that_lists_the_endpoint_leaf_refuses_the_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: TrustAnchorMode
) -> None:
    """The row's claim, measured on a handshake in each mode: with ``[tls].crl_file`` listing the
    endpoint's leaf, the context the broker dials with refuses it, so the key is never sent.
    ``pinned`` trusts the CA as ``[tls].internal_ca_file``; ``augment`` takes it from that file
    too, but this test also trusts the CA as a stand-in OS root in every mode, so adding it to the
    real OS roots under ``augment`` is not exercised here; ``system`` trusts it only as that root, the CRL-only shape a public-CA endpoint would take.
    ``pinned`` and the other two build their contexts on different branches. The control is a
    leaf the CRL does not list, which completes, so the refusal is the CRL's and not a context
    that refuses everything. The broker is built on warn, so a context with no CRL still reaches
    the handshake rather than being refused at construction. Mutation: skip
    ``_harden_outbound_crl`` in ``build_verifying_client_context``. Red, measured: the pinned
    arm's revoked leaf is accepted (and the missing-issuer test's uncovered leaf too). Skip it in
    ``build_anchored_https_handler``'s OS-roots branch instead: the augment and system arms go red."""
    ca_key, ca = _crl_coverage_ca(f"mefor-5527-item8-{mode}-ca")
    revoked, revoked_serial = _endpoint_server(ca_key, ca, tmp_path / "revoked")
    good, _ = _endpoint_server(ca_key, ca, tmp_path / "good")
    _os_roots(monkeypatch, tmp_path / "os_roots.pem", ca)
    policy = TrustAnchorPolicy(
        internal_ca_file=None if mode == "system" else _pem(tmp_path / "ca.pem", ca),
        mode=mode,
        crl_file=_pem(tmp_path / "ca.crl.pem", crl_listing(ca_key, ca, revoked_serial)),
    )
    ctx = _context(_broker(posture=_WARN, policy=policy))
    assert _handshake(ctx, good, _AI_HOST) == "accepted"
    assert _handshake(ctx, revoked, _AI_HOST) == "certificate revoked"


def test_a_revoked_leaf_is_accepted_where_no_tls_crl_is_set(tmp_path: Path) -> None:
    """The gap the row names, measured: with no ``[tls].crl_file`` the context checks no CRL, so a
    revoked, unexpired leaf completes the handshake. That is why such a hop is refused under
    enforce unless it is attested, and crosses on warn (the guard tests above). The control, in
    this test, is the same leaf against the same CA with the CRL that lists it set, which
    refuses it, so the acceptance is the missing CRL and not a harness that accepts all."""
    ca_key, ca = _crl_coverage_ca("mefor-5527-item8-no-crl-ca")
    server, serial = _endpoint_server(ca_key, ca, tmp_path / "leaf")
    ca_file = _pem(tmp_path / "ca.pem", ca)
    crl_file = _pem(tmp_path / "ca.crl.pem", crl_listing(ca_key, ca, serial))
    unchecked = _context(
        _broker(posture=_WARN, policy=TrustAnchorPolicy(internal_ca_file=ca_file, mode="pinned"))
    )
    checked = _context(
        _broker(
            posture=_WARN,
            policy=TrustAnchorPolicy(internal_ca_file=ca_file, mode="pinned", crl_file=crl_file),
        )
    )
    assert not unchecked.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    assert _handshake(unchecked, server, _AI_HOST) == "accepted"
    assert _handshake(checked, server, _AI_HOST) == "certificate revoked"


def test_a_tls_crl_that_misses_the_endpoint_issuer_fails_the_handshake_closed(
    tmp_path: Path,
) -> None:
    """Item 2's cost, measured: ``[tls].crl_file`` is instance-wide, so an endpoint whose issuer has
    no CRL in that file fails its handshake rather than crossing unchecked, even where the hop is
    attested. Both CAs are trusted, and the control is a leaf under the CA the CRL covers, which
    completes through the same context, so the failure is the missing CRL for this issuer.
    Mutation: issue the CRL from a third CA. Red, measured: the control leaf is refused too."""
    listed_key, listed = _crl_coverage_ca("mefor-5527-item2-listed-ca")
    other_key, other = _crl_coverage_ca("mefor-5527-item2-unlisted-ca")
    covered, _ = _endpoint_server(listed_key, listed, tmp_path / "covered")
    uncovered, _ = _endpoint_server(other_key, other, tmp_path / "uncovered")
    policy = TrustAnchorPolicy(
        internal_ca_file=_pem(tmp_path / "both.pem", listed, other),
        mode="pinned",
        crl_file=_pem(tmp_path / "listed.crl.pem", empty_crl(listed_key, listed)),
    )
    ctx = _context(_broker(posture=_ENFORCING, attested=True, reason=_REASON, policy=policy))
    assert _handshake(ctx, covered, _AI_HOST) == "accepted"
    assert _handshake(ctx, uncovered, _AI_HOST) == "unable to get certificate CRL"


@pytest.mark.parametrize(
    ("mode", "verdict"),
    [("augment", "accepted"), ("pinned", "unable to get local issuer certificate")],
    ids=["augment-control", "pinned"],
)
def test_a_pinned_internal_ca_refuses_an_endpoint_under_an_os_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: TrustAnchorMode, verdict: str
) -> None:
    """Item 1, measured: the AI hop has no CA override of its own, so under ``pinned`` an endpoint
    under an OS-trusted root, the stand-in for a public CA, fails its handshake. The ``augment``
    arm is the control: the same endpoint completes there, so the stand-in really is an OS root,
    and only ``pinned`` drops it. A leaf under the pinned CA completes in both modes.
    Mutation: load the OS roots under ``pinned`` too. Red, measured: the pinned arm accepts."""
    pinned_key, pinned = _crl_coverage_ca("mefor-5527-item1-pinned-ca")
    os_key, os_root = _crl_coverage_ca("mefor-5527-item1-os-root")
    under_pinned, _ = _endpoint_server(pinned_key, pinned, tmp_path / "pinned")
    under_os_root, _ = _endpoint_server(os_key, os_root, tmp_path / "os")
    _os_roots(monkeypatch, tmp_path / "os_roots.pem", os_root)
    policy = TrustAnchorPolicy(internal_ca_file=_pem(tmp_path / "ca.pem", pinned), mode=mode)
    ctx = _context(_broker(posture=_WARN, policy=policy))
    assert _handshake(ctx, under_pinned, _AI_HOST) == "accepted"
    assert _handshake(ctx, under_os_root, _AI_HOST) == verdict
