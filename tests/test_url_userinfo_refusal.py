# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1793: a password written into an HTTP-family endpoint URL must not reach a stored error.

THE DEFECT. An endpoint ``url`` carrying userinfo and no explicit port -- ``http://svc:PW@host/x``, the
ordinary shape -- never worked: urllib hands ``svc:PW@host`` to ``http.client`` as the host, which
reads ``PW@host`` as the port and raises ``InvalidURL("nonnumeric port: 'PW@host'")``. With an
explicit port the lookup fails on a host string that still holds the password. Either way urllib never
turns URL userinfo into an ``Authorization`` header. But the ``InvalidURL`` text kept the password, and
``safe_exc`` kept the text, so it reached ``queue.last_error``/``messages.error`` and the
test-connection reply (gated only by ``connections:test``).

THREE LAYERS, each tested here, then two sites the construction refusal does not reach first:

1. Construction refuses userinfo (and a port that is not a number, which is what a password holding
   an unencoded ``/`` looks like to ``urlsplit``) in every endpoint URL at least these sites read:
   REST/SOAP/FHIR/DICOMweb ``url``, the FhirLookup ``url``, ``oauth2_token_url``, ``smart_token_url``
   and ``[ai].endpoint``. The refusal names the setting and never echoes the secret.
2. ``redaction.redact`` drops the userinfo from the ``nonnumeric port`` shape, so ``safe_exc``,
   ``safe_text``, the installed log filter chain and the support-bundle redactor all lose it.
3. DICOMweb and SOAP classify an ``InvalidURL`` (send and probe) instead of letting it escape.
4. The ``[alerts].webhook_url`` sink, built in the app lifespan, gets the same refusal, and no refusal
   there prints the URL.
5. The ``[egress]`` allowlist, which runs BEFORE connector construction, neither raises with nor
   echoes a credential.
6. BACKLOG #2686: a constructor that reads the scheme before the credential screen refuses a URL
   ``urlsplit`` cannot parse without echoing it, and the ``[egress]`` HTTP-family and
   ``[ai].allowed_endpoints`` allowlist refusals withhold a host that may be a userinfo head.

Synthetic values only. Nothing here opens a socket: ``http.client`` raises ``InvalidURL`` before it
connects.
"""

from __future__ import annotations

import http.client
import logging
import sys
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import ConnectionSpec, OutboundConnection, Registry, WiringError
from messagefoundry.logging_setup import _install_phi_filters, _make_formatter
from messagefoundry.pipeline.alert_sinks import WebhookTransport
from messagefoundry.pipeline.wiring_runner import build_check_registry
from messagefoundry.redaction import redact, safe_exc, safe_text
from messagefoundry.support.redact import redact_log_line
from messagefoundry.transports.ai_broker import AiBroker, AiBrokerError
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from messagefoundry.transports.dicomweb import DicomWebDestination
from messagefoundry.transports.egress import (
    check_egress_allowed,
    check_fhir_lookup_allowed,
    http_egress_allowed,
)
from messagefoundry.transports.fhir import FhirDestination, FhirLookupExecutor
from messagefoundry.transports.http_auth import HttpAuthError, OAuth2ClientCredentialsProvider
from messagefoundry.transports.rest import (
    ProxyConfig,
    RestDestination,
    _redact_url,
    ech_sidecar_url_from_settings,
    proxy_config_from_settings,
    refuse_url_credentials,
)
from messagefoundry.transports.smart import SmartAuthError, SmartBackendTokenProvider
from messagefoundry.transports.soap import SoapDestination
from tests.test_dicomweb import _FakeOpener

SECRET = "S3CRETPW"

#: The shapes a password takes inside an endpoint URL. Every one must be refused without echoing it.
#:
#: * ``plain`` -- the ordinary shape, and the one that raised ``nonnumeric port``.
#: * ``port`` -- an explicit port. urllib fails on DNS instead, but the password is still in the URL.
#: * ``user_only`` -- no password. Not secret, but it never works, so it is refused for the same reason.
#: * ``encoded_at`` -- ``%40`` in place of ``@``. urllib UNQUOTES the host, so it reaches
#:   ``http.client`` as ``svc:PW@host`` and leaks exactly like ``plain``.
#: * ``slash_in_pw`` -- an unencoded ``/`` in the password. ``urlsplit`` stops the authority there, so it
#:   sees no ``@`` at all and reads the password's HEAD as a port: ``nonnumeric port: 'S3CRETPW'``.
#: * ``colon_slash_in_pw`` -- the same, where the head ENDS in ``:``. ``urlsplit`` reads the port as
#:   ``S3CRETPW:``, which is not empty, so it must not pass as the empty-port form ``host:/``.
#: * ``numeric_head_*`` -- a password whose head before the ``/``, ``?`` or ``#`` is a NUMBER, so the
#:   port check passes and only the ``@`` after the port gives it away (BACKLOG #2686).
#: * ``empty_head_slash`` -- a password that STARTS with ``/``: an empty port, which also passes.
#: * ``encoded_colon_*`` -- ``%3A`` for the ``:``. urllib unquotes the host, so it dials the head
#:   as a port exactly as if the colon were written plain.
_USERINFO_SHAPES = {
    "plain": f"https://svc:{SECRET}@endpoint.example.invalid/x",
    "port": f"https://svc:{SECRET}@endpoint.example.invalid:8443/x",
    "user_only": f"https://{SECRET}@endpoint.example.invalid/x",
    "encoded_at": f"https://svc%3A{SECRET}%40endpoint.example.invalid/x",
    "slash_in_pw": f"https://svc:{SECRET}/tail@endpoint.example.invalid/x",
    "colon_slash_in_pw": f"https://svc:{SECRET}:/tail@endpoint.example.invalid/x",
    "numeric_head_slash": f"https://svc:4821/{SECRET}@endpoint.example.invalid/x",
    "numeric_head_query": f"https://svc:4821?{SECRET}@endpoint.example.invalid/x",
    "numeric_head_fragment": f"https://svc:4821#{SECRET}@endpoint.example.invalid/x",
    "empty_head_slash": f"https://svc:/{SECRET}@endpoint.example.invalid/x",
    "encoded_colon_numeric_head": f"https://svc%3A4821/{SECRET}@endpoint.example.invalid/x",
    "encoded_colon_slash_in_pw": f"https://svc%3A{SECRET}/tail@endpoint.example.invalid/x",
    # ``%5D`` in the head: unquoted, it reads as an IPv6 literal's end and hides the port from the
    # dialling reader, so the raw reader must still see it.
    "encoded_bracket_head": f"https://svc:ab%5Dc/{SECRET}@endpoint.example.invalid/x",
    # ``%3A`` then ``%5D``: neither reader sees a port, so only the encoded colon gives it away, and
    # ``hostname`` is the username and the password head (BACKLOG #2686).
    "encoded_colon_bracket_head": f"https://svc%3A{SECRET}%5D/tail@endpoint.example.invalid/x",
}


#: The [alerts] revocation guards count no posture as enforcing (ADR 0173 section 12), so an
#: off-box hop built here to test something else is built on a warn posture.
_NOT_ENFORCING = HopPosture(enforcing=False)


def _dest(ctype: ConnectorType, url: str, **extra: Any) -> Destination:
    return Destination(name="OB_1793", type=ctype, settings={"url": url, **extra})


# --- 1. construction refuses a credential in an endpoint URL ----------------------------------------

_DESTINATIONS: list[tuple[str, Any]] = [
    ("REST", lambda url: RestDestination(_dest(ConnectorType.REST, url))),
    ("SOAP", lambda url: SoapDestination(_dest(ConnectorType.SOAP, url, soap_action="urn:x"))),
    ("FHIR", lambda url: FhirDestination(_dest(ConnectorType.FHIR, url))),
    ("DICOMweb", lambda url: DicomWebDestination(_dest(ConnectorType.DICOMWEB, url))),
    (
        "FhirLookup",
        lambda url: FhirLookupExecutor(
            {"FL_1793": {"url": url}}, egress=EgressSettings(deny_by_default=False)
        ),
    ),
]


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
@pytest.mark.parametrize(("label", "build"), _DESTINATIONS, ids=[d[0] for d in _DESTINATIONS])
def test_a_destination_refuses_a_credential_in_its_url(label: str, build: Any, shape: str) -> None:
    with pytest.raises(ValueError) as exc:
        build(_USERINFO_SHAPES[shape])
    message = str(exc.value)
    assert SECRET not in message, message
    assert "'url'" in message, message  # names the setting, so the operator knows what to fix


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_oauth2_token_url_refuses_a_credential(shape: str) -> None:
    with pytest.raises(HttpAuthError) as exc:
        OAuth2ClientCredentialsProvider(
            token_url=_USERINFO_SHAPES[shape], client_id="cid", client_secret="csecret"
        )
    assert SECRET not in str(exc.value)
    assert "oauth2_token_url" in str(exc.value)


def test_the_oauth2_token_url_is_refused_through_the_rest_settings_too() -> None:
    """The verifier's own shape: the token URL arrives as a REST setting, and the connector build is
    where ``check`` / dry-run / start see it."""
    with pytest.raises(ValueError) as exc:
        RestDestination(
            _dest(
                ConnectorType.REST,
                "https://api.example.invalid/x",
                oauth2_token_url=_USERINFO_SHAPES["plain"],
                oauth2_client_id="cid",
                oauth2_client_secret="csecret",
            )
        )
    assert SECRET not in str(exc.value)


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_smart_token_url_refuses_a_credential(shape: str) -> None:
    with pytest.raises(SmartAuthError) as exc:
        SmartBackendTokenProvider(
            token_url=_USERINFO_SHAPES[shape], client_id="cid", private_key="unused-before-refusal"
        )
    assert SECRET not in str(exc.value)
    assert "smart_token_url" in str(exc.value)


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_ai_endpoint_refuses_a_credential(shape: str) -> None:
    with pytest.raises(AiBrokerError) as exc:
        AiBroker(
            endpoint=_USERINFO_SHAPES[shape],
            api_key="k",
            allowed_endpoints=["endpoint.example.invalid", "svc"],
        )
    assert SECRET not in str(exc.value)
    assert "[ai].endpoint" in str(exc.value)


def test_the_refusal_leaves_ordinary_urls_alone() -> None:
    """The control half. A screen that refuses every URL would pass everything above. An ``@`` in the
    PATH or QUERY is legitimate and must survive, and so must an explicit empty port, which
    ``http.client`` reads as the default port. With a port, an ``@`` in a query value after a real
    path survives, and so does a percent-encoded one in the path (BACKLOG #2686)."""
    for url in (
        "https://api.example.invalid/x",
        "https://api.example.invalid:8443/x",
        "https://api.example.invalid/users/@me?who=a@b",
        "https://api.example.invalid:8443/x?who=a@b",
        "https://api.example.invalid:8443/users/%40me",
        "https://api.example.invalid:08443/x",  # a leading zero: urlsplit and http.client accept it
        "https://api.example.invalid:/x",
        "https://[::1]:8443/x",
        "https://[::1]:8443/x?who=a@b",
    ):
        RestDestination(_dest(ConnectorType.REST, url))
        # A DICOMweb base url refuses any query on its own (vault BACKLOG #5358), so it takes the
        # query-free urls only; the path and port cases above still reach it.
        if "?" not in url:
            DicomWebDestination(_dest(ConnectorType.DICOMWEB, url))


# --- 2. the redaction layer drops the userinfo from the InvalidURL shape ------------------------------

#: The exact text ``http.client`` raises for ``http://svc:S3CRETPW@127.0.0.1/x``.
_LEAK = f"nonnumeric port: '{SECRET}@127.0.0.1'"


def test_safe_exc_drops_the_password_from_an_invalid_url() -> None:
    rendered = safe_exc(http.client.InvalidURL(_LEAK))
    assert SECRET not in rendered, rendered
    # The type and the host survive: the operator still sees what failed and where.
    assert rendered.startswith("InvalidURL: ")
    assert "@127.0.0.1" in rendered


def test_safe_text_drops_the_password() -> None:
    """The test-connection reply renders a ``DeliveryError`` through ``safe_text``, not ``safe_exc``."""
    assert SECRET not in safe_text(f"InvalidURL: {_LEAK}")


@pytest.mark.parametrize(
    "tail",
    [
        f"{SECRET}@127.0.0.1",
        f"p@{SECRET}@127.0.0.1",  # an '@' inside the password (a decoded %40): the LAST '@' ends it
        f"pa'{SECRET}@127.0.0.1",  # http.client quotes with '%s', not repr, so a quote is literal
        f"pa {SECRET}@127.0.0.1",  # a decoded %20
    ],
    ids=["plain", "at_in_pw", "quote_in_pw", "space_in_pw"],
)
def test_redact_drops_every_password_shape(tail: str) -> None:
    out = redact(f"nonnumeric port: '{tail}'")
    assert SECRET not in out, out
    assert out.endswith("@127.0.0.1'")


def test_redact_leaves_a_non_credential_invalid_url_alone() -> None:
    """The control: a bad port that carries no '@' has nothing to hide, and the diagnostic stays."""
    assert redact("nonnumeric port: 'abc'") == "nonnumeric port: 'abc'"


def test_the_redaction_is_idempotent() -> None:
    """``safe_text`` re-applies ``redact`` at the store-layer chokepoint, so it must be a fixed point."""
    once = redact(_LEAK)
    assert redact(once) == once


def test_the_support_bundle_redactor_drops_the_password() -> None:
    """``redact_log_line`` feeds the support archive and ``GET /logs/tail``. It delegates its PHI pass
    to ``redaction.redact``, which is what reaches this shape."""
    out = redact_log_line(f"2026-09-18T00:00:00Z WARNING x: internal error: InvalidURL: {_LEAK}")
    assert SECRET not in out, out


def test_the_installed_log_filter_chain_drops_the_password() -> None:
    """The write-time chain every handler carries, built by ``_install_phi_filters`` rather than listed
    here, over both the rendered message and a traceback. ``RedactionFilter`` runs first and calls
    ``redaction.redact``; the credential-label filters behind it do not know this shape."""
    try:
        raise http.client.InvalidURL(_LEAK)
    except http.client.InvalidURL:
        record = logging.LogRecord(
            "mefor.t", logging.ERROR, __file__, 1, "send failed: %s", (_LEAK,), sys.exc_info()
        )
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    for scrub in handler.filters:
        assert isinstance(scrub, logging.Filter)
        scrub.filter(record)
    rendered = _make_formatter("text").format(record)
    assert "InvalidURL" in rendered  # the traceback is really there, so the check can see it
    assert SECRET not in rendered, rendered


def test_redact_url_never_echoes_a_port_that_is_not_a_number() -> None:
    """``_redact_url`` is what every classified arm prints. A password head read as a port must not
    come back through it, and it must not RAISE there -- a raise inside an ``except`` arm escapes
    unclassified with ``urlsplit``'s own message, which quotes the port. Since vault BACKLOG #4784
    the host goes with it: before a port that is not a number sits a user name, not a host."""
    assert _redact_url("http://127.0.0.1:abc/x") == "http://<redacted>"
    assert _redact_url("http://127.0.0.1:8080/x") == "http://127.0.0.1:8080/x"


@pytest.mark.parametrize(
    "url",
    [
        # Every shape whose userinfo urlsplit does not see. The three it does see keep their host.
        *(v for k, v in _USERINFO_SHAPES.items() if k not in {"plain", "port", "user_only"}),
        f"https://svc:{SECRET}?tail@h.example.invalid/x",
        f"https://svc:{SECRET}#tail@h.example.invalid/x",
        # The row's own shape, a proxy URL. Nothing renders a proxy URL through this helper now
        # (ProxyConfig.redacted is gone), so this pins the helper, not a proxy log line.
        f"http://svc:{SECRET}/tail@proxy.example.invalid:3128",
        f"http://svc:4821/{SECRET}@proxy.example.invalid:3128",
        # The refusal's own %40 advice, followed for a credential: it constructs, so this is its guard.
        f"https://svc:4821/{SECRET}%40endpoint.example.invalid/x",
    ],
)
def test_redact_url_withholds_every_part_of_a_password_cut_short(url: str) -> None:
    """BACKLOG #2686. A password holding an unencoded ``/``, ``?`` or ``#`` ends the authority early:
    the username is read as the host and the password's tail, with the real host, as the path. The
    old rendering kept both, as ``https://svc/tail@h.example.invalid/x``."""
    out = _redact_url(url)
    assert out == f"{url.partition('://')[0]}://<redacted>", out
    for part in ("svc", SECRET, "tail", "4821"):
        assert part not in out, out


def test_redact_url_withholds_the_host_for_any_at_after_the_authority() -> None:
    """The control half. An ``@`` that is only an email looks the same to a parser as a password
    tail, so it names no host either, as ``_peer_label`` does. With no ``@`` the URL keeps its host,
    port and path, and still drops the query."""
    assert _redact_url("https://api.example.invalid/users/@me") == "https://<redacted>"
    assert _redact_url("https://api.example.invalid:8443/x?who=a@b") == "https://<redacted>"
    assert _redact_url("https://api.example.invalid:8443/x?q=1#f") == (
        "https://api.example.invalid:8443/x"
    )
    # A userinfo urlsplit does see is dropped, and the real host kept.
    assert _redact_url(_USERINFO_SHAPES["port"]) == "https://endpoint.example.invalid:8443/x"


def test_an_at_after_a_port_is_refused_with_the_fix_named() -> None:
    """The cost of closing the numeric-head shape: an ``@`` straight after a port, in the path, is
    refused even when it holds no password, and the message names the fix."""
    with pytest.raises(ValueError, match="%40") as exc:
        RestDestination(_dest(ConnectorType.REST, "https://api.example.invalid:8443/users/@me"))
    assert "@me" not in str(exc.value)


def test_a_url_urlsplit_cannot_parse_is_refused_without_echoing_it() -> None:
    """``urlsplit`` raises a plain ``ValueError`` quoting the whole netloc when a character folds to
    a delimiter under NFKC, here a fullwidth solidus inside the password."""
    with pytest.raises(WiringError) as exc:
        refuse_url_credentials(
            f"https://svc:{SECRET}／q@endpoint.example.invalid/x", "'url'", error=WiringError
        )
    assert SECRET not in str(exc.value)
    assert exc.value.__context__ is None  # raised after the handler, so no chain carries it


def test_the_proxy_config_repr_carries_no_credential() -> None:
    """``ProxyConfig.redacted`` is gone, and the dataclass repr is what a traceback or an assertion
    diff would print. The URL and the Basic header stay out of it, as the digest recipe's do.

    Built directly: ``proxy_config_from_settings`` now refuses a credential in the URL (vault
    BACKLOG #3007), and this holds for a config however it was made."""
    url = f"https://u:{SECRET}@proxy.example.invalid:3128"
    cfg = ProxyConfig(
        proxies=(("http", url), ("https", url)),
        use_default=False,
        bypass=(),
        auth_header=(("Proxy-Authorization", f"Basic {SECRET}"),),
        digest=None,
        connection="OB_2686",
    )
    assert SECRET not in repr(cfg), repr(cfg)
    assert "Basic" not in repr(cfg), repr(cfg)


# --- 3. DICOMweb and SOAP classify an InvalidURL instead of letting it escape --------------------------


#: A URL that ``http.client`` refuses before connecting: a space in the path. The ``InvalidURL`` it
#: raises is REAL, not faked, and carries no credential. Construction refuses it since BACKLOG #5911,
#: so each test below builds on a clean URL and sets this one after the build, to reach the
#: send-time arm it pins.
_SPACE_URL = "http://127.0.0.1/dicom web"


def _dicomweb_with_space_url() -> DicomWebDestination:
    dest = DicomWebDestination(_dest(ConnectorType.DICOMWEB, "http://127.0.0.1/dicomweb"))
    dest.base_url = _SPACE_URL
    dest._target_url = dest._resolve_target_url()
    return dest


def _soap_with_space_url() -> SoapDestination:
    dest = SoapDestination(_dest(ConnectorType.SOAP, "http://127.0.0.1/ws", soap_action="urn:x"))
    dest.url = "http://127.0.0.1/ws x"
    return dest


def test_dicomweb_post_classifies_a_real_invalid_url() -> None:
    dest = _dicomweb_with_space_url()
    with pytest.raises(NegativeAckError) as exc:
        dest._post(b"\x00" * 16)
    assert exc.value.permanent is True
    assert exc.value.code == "bad-request-value"


def test_dicomweb_post_does_not_carry_an_invalid_url_message() -> None:
    dest = DicomWebDestination(_dest(ConnectorType.DICOMWEB, "http://127.0.0.1/dicomweb"))
    dest._opener = _FakeOpener(http.client.InvalidURL(_LEAK))  # type: ignore[assignment]
    with pytest.raises(NegativeAckError) as exc:
        dest._post(b"\x00" * 16)
    assert str(exc.value) == "DICOMweb http://127.0.0.1/dicomweb rejected an invalid request value"


async def test_dicomweb_probe_classifies_a_real_invalid_url() -> None:
    dest = _dicomweb_with_space_url()
    with pytest.raises(DeliveryError) as exc:
        await dest.test_connection()
    assert "rejected an invalid request value" in str(exc.value)


async def test_soap_send_classifies_a_real_invalid_url() -> None:
    dest = _soap_with_space_url()
    with pytest.raises(NegativeAckError) as exc:
        await dest.send("<a/>")
    assert exc.value.permanent is True
    assert exc.value.code == "bad-request-value"


async def test_soap_send_does_not_carry_an_invalid_url_message() -> None:
    dest = SoapDestination(_dest(ConnectorType.SOAP, "http://127.0.0.1/ws", soap_action="urn:x"))
    dest._opener = _FakeOpener(http.client.InvalidURL(_LEAK))  # type: ignore[assignment]
    with pytest.raises(NegativeAckError) as exc:
        await dest.send("<a/>")
    assert str(exc.value) == "SOAP http://127.0.0.1/ws rejected an invalid request value"


async def test_soap_send_classifies_a_value_error_too() -> None:
    """The arm's other limb. SOAP had neither, so a urllib ``ValueError`` escaped as well."""
    dest = SoapDestination(_dest(ConnectorType.SOAP, "http://127.0.0.1/ws", soap_action="urn:x"))
    dest._opener = _FakeOpener(ValueError("Invalid header value"))  # type: ignore[assignment]
    with pytest.raises(NegativeAckError) as exc:
        await dest.send("<a/>")
    assert exc.value.code == "bad-request-value"


async def test_soap_probe_classifies_a_real_invalid_url() -> None:
    dest = _soap_with_space_url()
    with pytest.raises(DeliveryError) as exc:
        await dest.test_connection()
    assert "rejected an invalid request value" in str(exc.value)


# --- the same classification on the REST and FHIR probes and the FhirLookup read ----------------------
#
# After layer 1 no credential can reach these, so these arms classify rather than stop a leak: the
# reply names the redacted URL instead of carrying urllib's own text.


async def test_rest_probe_classifies_a_real_invalid_url() -> None:
    # BACKLOG #5911: construction now refuses this URL, so it is set after the build.
    dest = RestDestination(_dest(ConnectorType.REST, "http://127.0.0.1/api"))
    dest.url = "http://127.0.0.1/api x"
    with pytest.raises(DeliveryError) as exc:
        await dest.test_connection()
    assert str(exc.value) == "REST http://127.0.0.1/api x rejected an invalid request value"


async def test_fhir_probe_classifies_a_real_invalid_url() -> None:
    # BACKLOG #5911: construction now refuses this URL, so it is set after the build to reach the
    # send-time arm this test pins.
    dest = FhirDestination(_dest(ConnectorType.FHIR, "http://127.0.0.1/fhir"))
    dest.base_url = "http://127.0.0.1/fhir x"
    with pytest.raises(DeliveryError) as exc:
        await dest.test_connection()
    assert "rejected an invalid request value" in str(exc.value)


async def test_fhir_lookup_read_and_probe_classify_a_real_invalid_url() -> None:
    from messagefoundry.config.fhir_lookup import FhirLookupError

    executor = FhirLookupExecutor(
        {"FL_1793": {"url": "http://127.0.0.1/fhir"}},
        egress=EgressSettings(deny_by_default=False),
    )
    executor._base["FL_1793"] = "http://127.0.0.1/fhir x"  # refused at build since BACKLOG #5911
    with pytest.raises(FhirLookupError) as exc:
        await executor.read("FL_1793", "Patient/1")
    assert "rejected an invalid request value" in str(exc.value)
    with pytest.raises(FhirLookupError) as exc:
        executor._probe("FL_1793")
    assert "rejected an invalid request value" in str(exc.value)


# --- 4. the alert webhook screens its URL and never echoes it -----------------------------------------
#
# ``[alerts].webhook_url`` is built in the app lifespan, outside the connector gate, so layer 1 never
# saw it. Its cleartext-http refusal also printed ``{url!r}``: the whole password for the userinfo
# shapes, and a Slack-style secret path token for an ordinary hook. ``redact()`` keeps both.


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_alert_webhook_refuses_a_credential_in_its_url(shape: str) -> None:
    with pytest.raises(ValueError) as exc:
        WebhookTransport(_USERINFO_SHAPES[shape])
    assert SECRET not in str(exc.value), str(exc.value)
    assert "[alerts].webhook_url" in str(exc.value)


def test_the_cleartext_webhook_refusal_never_echoes_the_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Slack-style path token IS the credential, so the cleartext refusal must not print the URL."""
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)
    with pytest.raises(ValueError) as exc:
        WebhookTransport(f"http://hooks.example.invalid/services/{SECRET}")
    assert SECRET not in str(exc.value), str(exc.value)
    assert "[alerts].webhook_url" in str(exc.value)


def test_the_webhook_scheme_and_allowlist_refusals_name_their_settings() -> None:
    """Neither of these echoed a credential before, since a scheme cannot hold one and the host is
    screened at construction. They name the setting so every refusal in the sink reads the same way."""
    with pytest.raises(ValueError, match=r"\[alerts\]\.webhook_url must be https"):
        WebhookTransport(f"ftp://hooks.example.invalid/{SECRET}")
    # The allowlist refusal fires at the build since BACKLOG #5088, and again at every POST.
    with pytest.raises(ValueError) as exc:
        WebhookTransport(
            f"https://hooks.example.invalid/services/{SECRET}",
            allowed_hosts=("ok.example",),
            posture=_NOT_ENFORCING,
        )
    assert SECRET not in str(exc.value)
    assert "[alerts].webhook_allowed_hosts" in str(exc.value)
    sink = WebhookTransport(
        "https://ok.example/hook", allowed_hosts=("ok.example",), posture=_NOT_ENFORCING
    )
    sink.url = f"https://hooks.example.invalid/services/{SECRET}"
    with pytest.raises(ValueError) as exc:
        sink._post({"type": "t", "connection": "c"})
    assert SECRET not in str(exc.value)
    assert "[alerts].webhook_allowed_hosts" in str(exc.value)


def test_the_webhook_screen_leaves_an_ordinary_hook_alone() -> None:
    """The control half: a secret PATH token is how Slack and Teams hooks authenticate, so it must
    still construct. So must an ``@`` in the path or query."""
    for url in (
        f"https://hooks.example.invalid/services/{SECRET}",
        "https://hooks.example.invalid:8443/x",
        "https://hooks.example.invalid/users/@me?who=a@b",
        "https://hooks.example.invalid:8443/x?who=a@b",
    ):
        assert WebhookTransport(url, posture=_NOT_ENFORCING).url == url


# --- 5. the [egress] allowlist neither raises with nor echoes a credential ----------------------------
#
# ``check_egress_allowed`` runs BEFORE ``build_destination`` on every path that builds a connector:
# build-check (``check``, reload, connection upsert), test-connection, start and resume. So the
# construction refusal above never got the chance. Two leaks sat in front of it:
#
# * ``http_egress_allowed`` read ``urlsplit(url).port``, which raises ``Port could not be cast to
#   integer value as '<head>'`` for the ``slash_in_pw`` shape once an allow entry pins a port and names
#   the parsed host. ``redact()`` does not match that text.
# * every arm echoed ``urlsplit(url).hostname`` in its refusal, and for ``encoded_at`` that hostname
#   holds the whole password.
#
# Every allowlist below lists the real host AND ``svc:443``. The pinned-port entry naming ``svc`` is
# what drove the ``slash_in_pw`` shape into the port read before the fix; it keeps these tests able to
# reproduce that leak if the screen in front of the match is ever removed.

_EGRESS_HOSTS = ["endpoint.example.invalid", "svc:443"]


def test_the_http_egress_match_never_raises_on_a_port_that_is_not_a_number() -> None:
    assert http_egress_allowed(_USERINFO_SHAPES["slash_in_pw"], _EGRESS_HOSTS) is False
    # The control half: an ordinary URL still matches, with or without a pinned port.
    assert http_egress_allowed("https://endpoint.example.invalid/x", _EGRESS_HOSTS) is True
    assert http_egress_allowed("https://svc:443/x", _EGRESS_HOSTS) is True


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_egress_gate_refuses_a_credential_in_the_data_url(
    shape: str, caplog: pytest.LogCaptureFixture
) -> None:
    egress = EgressSettings(allowed_http=_EGRESS_HOSTS)
    with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
        check_egress_allowed(_dest(ConnectorType.REST, _USERINFO_SHAPES[shape]), egress)
    assert SECRET not in str(exc.value), str(exc.value)
    assert "'url'" in str(exc.value)
    assert SECRET not in caplog.text


@pytest.mark.parametrize("key", ["oauth2_token_url", "smart_token_url"])
@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_egress_gate_refuses_a_credential_in_a_token_url(
    shape: str, key: str, caplog: pytest.LogCaptureFixture
) -> None:
    egress = EgressSettings(allowed_http=_EGRESS_HOSTS)
    dest = _dest(
        ConnectorType.REST, "https://endpoint.example.invalid/v1", **{key: _USERINFO_SHAPES[shape]}
    )
    with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
        check_egress_allowed(dest, egress)
    assert SECRET not in str(exc.value), str(exc.value)
    assert key in str(exc.value)
    assert SECRET not in caplog.text


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_the_fhir_lookup_egress_gate_refuses_a_credential(
    shape: str, caplog: pytest.LogCaptureFixture
) -> None:
    egress = EgressSettings(allowed_http=_EGRESS_HOSTS)
    with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
        check_fhir_lookup_allowed("FL_1793", {"url": _USERINFO_SHAPES[shape]}, egress)
    assert SECRET not in str(exc.value), str(exc.value)
    assert "'url'" in str(exc.value)
    assert SECRET not in caplog.text


def test_the_proxy_egress_refusal_never_echoes_a_credential(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``proxy_url`` is deliberately NOT screened for userinfo: a forward proxy legitimately carries
    its own. So it gets only the two leak fixes: an unreadable port is not allowed, and a host holding
    an ``@`` once unquoted is withheld from the message instead of printed."""
    egress = EgressSettings(
        allowed_http=["endpoint.example.invalid"],
        allowed_proxy=["proxy.example.invalid:3128", "svc:3128"],
    )
    for proxy in (
        f"http://svc%3A{SECRET}%40proxy.example.invalid:3128",  # encoded_at: hostname holds it
        f"http://svc:{SECRET}/tail@proxy.example.invalid:3128",  # slash: head read as the port
    ):
        dest = _dest(ConnectorType.REST, "https://endpoint.example.invalid/x", proxy_url=proxy)
        with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
            check_egress_allowed(dest, egress)
        assert SECRET not in str(exc.value), str(exc.value)
        assert "allowed_proxy" in str(exc.value)
    assert SECRET not in caplog.text
    # The control half: the ordinary credentialed proxy shape is still accepted.
    check_egress_allowed(
        _dest(
            ConnectorType.REST,
            "https://endpoint.example.invalid/x",
            proxy_url=f"http://svc:{SECRET}@proxy.example.invalid:3128",
        ),
        egress,
    )


@pytest.mark.parametrize("shape", sorted(_USERINFO_SHAPES))
def test_build_check_never_carries_the_password(shape: str) -> None:
    """End to end on the ``messagefoundry check`` / reload path. Before the fix, ``slash_in_pw`` came
    back as ``connector build failed: Port could not be cast to integer value as 'S3CRETPW'``, and
    ``encoded_at`` as ``rest host 'svc%3AS3CRETPW%40endpoint.example.invalid' is not in ...``."""
    registry = Registry()
    registry.add_outbound(
        OutboundConnection(
            "OB_1793", ConnectionSpec(ConnectorType.REST, {"url": _USERINFO_SHAPES[shape]})
        )
    )
    with pytest.raises(WiringError) as exc:
        build_check_registry(
            registry,
            inbound_bind_host="127.0.0.1",
            env_values={},
            egress=EgressSettings(allowed_http=_EGRESS_HOSTS),
        )
    assert SECRET not in str(exc.value), str(exc.value)


# --- 6. BACKLOG #2686: the egress label and the scheme read before the credential screen -------------


#: ``urlsplit`` raises a ``ValueError`` quoting the whole netloc when a character folds to a
#: delimiter under NFKC; here a fullwidth solidus in the password.
_UNPARSEABLE = f"https://svc:{SECRET}／q@endpoint.example.invalid/x"


def _no_secret(text: str) -> None:
    # Case-blind: ``hostname`` lower-cases the text before its first ``%``, so a password with no
    # ``%`` in front of it would come back lower-cased.
    assert SECRET.lower() not in text.lower(), text


def test_the_hidden_port_shape_is_refused_naming_the_encoded_colon() -> None:
    """The ``encoded_colon_bracket_head`` shape above is in every parametrized refusal; this pins
    which refusal speaks, since only the encoded colon gives it away."""
    with pytest.raises(ValueError, match="%3A") as exc:
        RestDestination(_dest(ConnectorType.REST, _USERINFO_SHAPES["encoded_colon_bracket_head"]))
    _no_secret(str(exc.value))


def test_the_proxy_egress_label_withholds_a_host_that_hides_its_port(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``proxy_url`` is not screened at construction, so the label is what stands in front of it."""
    egress = EgressSettings(
        allowed_http=["endpoint.example.invalid"],
        allowed_proxy=["proxy.example.invalid:3128"],
    )
    for proxy in (
        f"http://svc%3A{SECRET}%5D/tail@proxy.example.invalid:3128",
        f"http://svc:4821/{SECRET}@proxy.example.invalid:3128",  # the username, port read as 4821
        f"http://svc:{SECRET}%40proxy.example.invalid:3128",  # the %40 lands in the port field
    ):
        dest = _dest(ConnectorType.REST, "https://endpoint.example.invalid/x", proxy_url=proxy)
        caplog.clear()
        with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
            check_egress_allowed(dest, egress)
        _no_secret(str(exc.value))
        assert "svc" not in str(exc.value), str(exc.value)
        assert "withheld" in str(exc.value)
        assert "egress denied" in caplog.text  # captured, so the absence check means something
        _no_secret(caplog.text)
        assert "svc" not in caplog.text, caplog.text


#: Shapes ``refuse_url_credentials`` PASSES whose ``hostname`` is still a username or a token head:
#: an ``@`` with no port, and one in a query after a real path. Each maps to that head.
_PASSING_USERINFO_HEADS = {
    "token_head_no_port": ("https://Tok9Head/RestOfToken@endpoint.example.invalid/x", "tok9head"),
    "query_after_port": ("https://svc:12/a?b@endpoint.example.invalid/x", "svc"),
    "token_head_query": ("https://Tok9Head?RestOfToken@endpoint.example.invalid/x", "tok9head"),
    "token_head_fragment": ("https://Tok9Head#RestOfToken@endpoint.example.invalid", "tok9head"),
    # Not a credential at all, and still withheld: an email in a query looks the same to a parser.
    "email_in_query": ("https://Tok9Head.example.invalid/x?who=a@b", "tok9head"),
}


@pytest.mark.parametrize("shape", sorted(_PASSING_USERINFO_HEADS))
def test_no_allowlist_refusal_prints_the_head_of_a_userinfo_the_screen_passes(
    shape: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Hold finding on engine PR 2591. A label that trusted the screen printed these heads in the
    WiringError and the WARNING, and in the AI allowlist refusal. Every arm must withhold them."""
    url, head = _PASSING_USERINFO_HEADS[shape]
    refuse_url_credentials(url, "'url'")  # the premise: the construction screen lets it through
    egress = EgressSettings(allowed_http=["other.example.invalid"])
    ok = "https://other.example.invalid/x"
    arms: list[tuple[str, Any]] = [
        ("data", lambda: check_egress_allowed(_dest(ConnectorType.REST, url), egress)),
        (
            "token",
            lambda: check_egress_allowed(
                _dest(ConnectorType.REST, ok, oauth2_token_url=url), egress
            ),
        ),
        (
            "smart",
            lambda: check_egress_allowed(
                _dest(ConnectorType.REST, ok, smart_token_url=url), egress
            ),
        ),
        ("lookup", lambda: check_fhir_lookup_allowed("FL_2686", {"url": url}, egress)),
    ]
    for arm, run in arms:
        caplog.clear()
        with caplog.at_level(logging.DEBUG), pytest.raises(WiringError) as exc:
            run()
        assert "withheld" in str(exc.value), (arm, str(exc.value))
        assert head not in str(exc.value).lower(), (arm, str(exc.value))
        assert "denied" in caplog.text, arm  # captured, so the absence check means something
        assert head not in caplog.text.lower(), (arm, caplog.text)
    with pytest.raises(AiBrokerError) as ai_exc:
        AiBroker(endpoint=url, api_key="k", allowed_endpoints=["other.example.invalid"])
    assert "withheld" in str(ai_exc.value), str(ai_exc.value)
    assert head not in str(ai_exc.value).lower(), str(ai_exc.value)


def test_redact_url_never_raises_on_a_url_urlsplit_cannot_parse() -> None:
    assert _redact_url(_UNPARSEABLE) == "<redacted>"


def test_the_egress_label_keeps_an_ordinary_host_and_an_ipv6_literal() -> None:
    """The control half. ``::1`` holds ``:``, so the IPv6 exemption is what keeps it."""
    egress = EgressSettings(allowed_http=["other.example.invalid"])
    for url, host in (
        ("https://endpoint.example.invalid:8443/x", "endpoint.example.invalid"),
        ("https://[::1]:8443/x", "::1"),
    ):
        with pytest.raises(WiringError) as exc:
            check_egress_allowed(_dest(ConnectorType.REST, url), egress)
        assert f"host {host!r}" in str(exc.value), str(exc.value)


def test_the_ech_sidecar_refusals_never_echo_the_url() -> None:
    for sidecar in (_UNPARSEABLE, f"ftp://svc:{SECRET}@127.0.0.1:8123"):
        with pytest.raises(ValueError) as exc:
            ech_sidecar_url_from_settings({"ech_egress": True, "ech_sidecar": sidecar})
        _no_secret(str(exc.value))
        assert "ech_sidecar" in str(exc.value)
        assert exc.value.__context__ is None


_SCHEME_READERS: list[tuple[str, type[ValueError], str, Any]] = [
    *((label, ValueError, "'url'", build) for label, build in _DESTINATIONS),
    (
        "SMART",
        SmartAuthError,
        "smart_token_url",
        lambda url: SmartBackendTokenProvider(
            token_url=url, client_id="cid", private_key="unused-before-refusal"
        ),
    ),
    (
        "OAuth2",
        HttpAuthError,
        "oauth2_token_url",
        lambda url: OAuth2ClientCredentialsProvider(
            token_url=url, client_id="cid", client_secret="csecret"
        ),
    ),
    (
        "proxy",
        ValueError,
        "proxy_url",
        lambda url: proxy_config_from_settings(
            {"proxy_url": url}, dest_scheme="https", connection=None
        ),
    ),
    (
        "AI",
        AiBrokerError,
        "[ai].endpoint",
        lambda url: AiBroker(
            endpoint=url, api_key="k", allowed_endpoints=["endpoint.example.invalid"]
        ),
    ),
]


@pytest.mark.parametrize(
    ("label", "error", "setting", "build"), _SCHEME_READERS, ids=[r[0] for r in _SCHEME_READERS]
)
def test_a_constructor_refuses_an_unparseable_url_before_reading_its_scheme(
    label: str, error: type[ValueError], setting: str, build: Any
) -> None:
    """Each constructor read the scheme with a bare ``urlsplit`` before ``refuse_url_credentials``
    ran, so urlsplit's own error, netloc and all, came out first."""
    with pytest.raises(error) as exc:
        build(_UNPARSEABLE)
    _no_secret(str(exc.value))
    assert setting in str(exc.value), str(exc.value)
    assert exc.value.__context__ is None  # raised after the handler, so no chain carries it
    assert exc.value.__cause__ is None


def test_the_proxy_egress_arm_refuses_an_unparseable_proxy_without_echoing_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The proxy arm has no ``refuse_url_credentials`` in front. It says the URL cannot be parsed,
    rather than reporting an allowlist miss that no entry could clear, and it still writes the
    ``egress denied`` WARNING this arm's allowlist refusals write (hold finding on engine PR 2591)."""
    egress = EgressSettings(
        allowed_http=["endpoint.example.invalid"], allowed_proxy=["proxy.example.invalid:3128"]
    )
    proxy = _UNPARSEABLE.replace("https://", "http://").replace("endpoint.", "proxy.")
    dest = _dest(ConnectorType.REST, "https://endpoint.example.invalid/x", proxy_url=proxy)
    with (
        caplog.at_level(logging.DEBUG),
        pytest.raises(WiringError, match="proxy_url is not a URL that can be parsed") as exc,
    ):
        check_egress_allowed(dest, egress)
    _no_secret(str(exc.value))
    assert exc.value.__context__ is None
    denied = [r for r in caplog.records if r.getMessage().startswith("egress denied")]
    assert len(denied) == 1, caplog.text
    assert denied[0].levelno == logging.WARNING
    _no_secret(caplog.text)
