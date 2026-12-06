# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the ECH SNI-hiding send-path (transports/rest.py, ADR 0139, ASVS 12.1.5).

An `ech_egress` REST connection re-addresses each request to a loopback **terminating** sidecar
(operator-supplied; contract in `samples/ech-sidecar/README.md`) over cleartext http with the real
destination in the `Host` header; the sidecar re-originates the https + ECH connection (hiding the
SNI). These tests cover the resolver
(`ech_sidecar_url_from_settings`), the fail-closed refusal on non-REST connectors
(`egress_route_from_settings`), the connector wiring (`_ech_request` / opener / mutual exclusion), and a
**stub-sidecar `_post` behavioral test** proving the request actually lands on the sidecar naming the
upstream in `Host`.

Scope limit, stated so it is not mistaken for more: **nothing here originates or observes ECH.** The
far end is always a stub. A Go re-originator was proven by hand against a live ECH endpoint and then
retired from the tree on 2026-08-10 (`git show 62fd628d:tools/ech-sidecar/`, ADR 0139); no automated
check has ever re-run that proof, before or after the retirement.
"""

from __future__ import annotations

import io
import json
import logging
import threading
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture, active_hop_posture
from messagefoundry.config.wiring import (
    DICOM,
    FHIR,
    MLLP,
    X12,
    ConnectionSpec,
    DICOMweb,
    Email,
    File,
    Rest,
    Soap,
    Tcp,
)
from messagefoundry.transports import base as transport_base
from messagefoundry.transports import build_destination, build_source
from messagefoundry.transports.base import (
    ECH_UNSUPPORTED_DESTINATION_MSG,
    ECH_UNSUPPORTED_SOURCE_MSG,
    DestinationConnector,
)
from messagefoundry.transports.rest import (
    ProxyConfig,
    RestDestination,
    ech_sidecar_url_from_settings,
    egress_route_from_settings,
)
from tests._egress_policy import permitting


@pytest.fixture(scope="module")
def rsa_pem() -> str:
    """A synthetic signing key for the SMART token-provider tests (generated per run, never a real one)."""
    return (
        rsa.generate_private_key(public_exponent=65537, key_size=3072)
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode("ascii")
    )


def _rest(url: str = "https://partner.example/ingest", **extra: object) -> RestDestination:
    settings = Rest(url=url).settings
    settings.update(extra)
    d = build_destination(
        Destination(name="OB_REST", type=ConnectorType.REST, settings=settings),
        egress=permitting(settings),
    )
    assert isinstance(d, RestDestination)
    return d


# --- resolver: ech_sidecar_url_from_settings ------------------------------------------------------


def test_no_ech_egress_is_none_byte_identical() -> None:
    assert ech_sidecar_url_from_settings({}) is None
    assert ech_sidecar_url_from_settings({"ech_egress": False}) is None


def test_ech_sidecar_url_normalized() -> None:
    assert (
        ech_sidecar_url_from_settings({"ech_egress": True, "ech_sidecar": "http://127.0.0.1:8123/"})
        == "http://127.0.0.1:8123"
    )


def test_ech_egress_without_sidecar_fails_closed() -> None:
    with pytest.raises(ValueError, match="ech_sidecar is empty"):
        ech_sidecar_url_from_settings({"ech_egress": True})


def test_ech_sidecar_must_be_loopback() -> None:
    with pytest.raises(ValueError, match="loopback"):
        ech_sidecar_url_from_settings(
            {"ech_egress": True, "ech_sidecar": "http://ech.example.com:8123"}
        )


def test_ech_sidecar_bad_scheme_fails_closed() -> None:
    with pytest.raises(ValueError, match="http"):
        ech_sidecar_url_from_settings(
            {"ech_egress": True, "ech_sidecar": "socks5://127.0.0.1:8123"}
        )


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "[::1]", "127.9.9.9"])
def test_loopback_forms_accepted(host: str) -> None:
    assert (
        ech_sidecar_url_from_settings({"ech_egress": True, "ech_sidecar": f"http://{host}:8123"})
        is not None
    )


# --- egress_route_from_settings fails closed on ech_egress (non-REST connectors) ------------------


def test_egress_route_refuses_ech_egress() -> None:
    # fhir/soap/dicomweb route through this resolver; ech_egress there would silently NOT hide the SNI.
    with pytest.raises(ValueError, match="only on the REST destination"):
        egress_route_from_settings(
            {"ech_egress": True, "ech_sidecar": "http://127.0.0.1:8123"},
            dest_scheme="https",
            connection=None,
        )


def test_egress_route_returns_proxy() -> None:
    route = egress_route_from_settings(
        {"proxy_url": "http://127.0.0.1:3128"}, dest_scheme="https", connection=None
    )
    assert isinstance(route, ProxyConfig)


def test_egress_route_none_when_neither() -> None:
    assert egress_route_from_settings({}, dest_scheme="https", connection=None) is None


# --- connector wiring -----------------------------------------------------------------------------


def test_rest_without_ech_is_unchanged() -> None:
    d = _rest()
    assert d._ech_sidecar is None


def test_rest_ech_sets_sidecar_and_no_proxy() -> None:
    d = _rest(ech_egress=True, ech_sidecar="http://127.0.0.1:8123")
    assert d._ech_sidecar == "http://127.0.0.1:8123"
    assert d._proxy is None  # ECH is the egress path, not a forward proxy


def test_ech_request_readdresses_to_sidecar_with_host() -> None:
    d = _rest(
        url="https://partner.example/fhir/Patient?x=1",
        ech_egress=True,
        ech_sidecar="http://127.0.0.1:8123",
    )
    req = d._ech_request(b"body", {"Content-Type": "application/json"}, "POST")
    assert (
        req.full_url == "http://127.0.0.1:8123/fhir/Patient?x=1"
    )  # sent to the sidecar over loopback
    assert req.get_header("Host") == "partner.example"  # sidecar learns the real upstream
    assert req.get_method() == "POST"


@pytest.mark.parametrize("value", ["false", "False", "0", "true", 1, 0, ""])
def test_a_non_boolean_ech_egress_is_refused_not_read_by_truthiness(value: object) -> None:
    """Vault BACKLOG #6092 and #2707: ``bool("false")`` is True, so a string an uncast ``env()``
    resolves to turned ECH on. Each non-bool is refused, naming the key and never the value, at the
    resolver, the non-REST route and a REST build."""
    sidecar = "http://127.0.0.1:8123"
    with pytest.raises(ValueError, match=r"ech_egress must be true or false") as caught:
        ech_sidecar_url_from_settings({"ech_egress": value, "ech_sidecar": sidecar})
    assert repr(value) not in str(caught.value)
    with pytest.raises(ValueError, match=r"ech_egress must be true or false"):
        egress_route_from_settings(
            {"ech_egress": value, "ech_sidecar": sidecar}, dest_scheme="https", connection=None
        )
    with pytest.raises(ValueError, match=r"ech_egress must be true or false"):
        _rest(ech_egress=value, ech_sidecar=sidecar)


@pytest.mark.parametrize("value", ["false", "", 0])
def test_every_builder_reads_a_non_boolean_ech_egress_alike(value: object) -> None:
    """Review round d6e2cb1651: build_destination read the key by truthiness, so a FHIR connection
    got the ECH-unsupported refusal for "false" and the connector's own strict refusal for "".
    Both builders now refuse every non-bool in the strict words."""
    settings = {**FHIR(url="https://partner.example/fhir").settings, "ech_egress": value}
    with pytest.raises(ValueError, match=r"ech_egress must be true or false"):
        build_destination(
            Destination(name="OB_FHIR", type=ConnectorType.FHIR, settings=settings),
            egress=permitting(settings),
        )
    inbound = {**MLLP(port=2575).settings, "ech_egress": value}
    with pytest.raises(ValueError, match=r"ech_egress must be true or false"):
        build_source(
            Source(name="IB_MLLP", type=ConnectorType.MLLP, settings=inbound),
            egress=EgressSettings(deny_by_default=False),
        )


def test_a_boolean_ech_egress_reads_as_written() -> None:
    """CONTROL for the strict read above: True and False, and an absent or None key, read as before."""
    sidecar = "http://127.0.0.1:8123"
    assert _rest(ech_egress=True, ech_sidecar=sidecar)._ech_sidecar == sidecar
    assert _rest(ech_egress=False, ech_sidecar=sidecar)._ech_sidecar is None
    assert _rest(ech_egress=None)._ech_sidecar is None
    assert (
        egress_route_from_settings({"ech_egress": False}, dest_scheme="https", connection=None)
        is None
    )


def test_ech_with_tls_allow_expired_is_refused_at_construction() -> None:
    """Vault BACKLOG #2707 (added item 2): the sidecar makes the partner TLS connection, so the
    engine has no expiry check to relax and tls_allow_expired would build and be ignored."""
    with pytest.raises(ValueError, match="ech_egress and tls_allow_expired are mutually exclusive"):
        _rest(ech_egress=True, ech_sidecar="http://127.0.0.1:8123", tls_allow_expired=True)
    # CONTROL: each alone builds.
    assert _rest(ech_egress=True, ech_sidecar="http://127.0.0.1:8123")._ech_sidecar is not None
    assert _rest(tls_allow_expired=True)._ech_sidecar is None


def test_ech_and_proxy_mutually_exclusive_at_construction() -> None:
    with pytest.raises(ValueError, match="mutually exclusive"):
        _rest(
            ech_egress=True, ech_sidecar="http://127.0.0.1:8123", proxy_url="http://127.0.0.1:3128"
        )


def _build_attested(posture: HopPosture, **settings: object) -> object:
    """Build a REST destination carrying both attestations, so neither the verify-off gate nor the
    revocation guard is left to refuse it under ``posture``."""
    full = Rest(url="https://partner.example/ingest").settings
    full.update(settings)
    with active_hop_posture(posture):
        return build_destination(
            Destination(
                name="OB_REST",
                type=ConnectorType.REST,
                settings=full,
                tls_hop_attested=True,
                tls_hop_attested_reason="partner cert pinned out of band",
                tls_revocation_attested=True,
                tls_revocation_attested_reason="revocation-checking PKI at the partner edge",
            ),
            egress=permitting(full),
        )


@pytest.mark.parametrize("enforcing", [True, False], ids=["enforce", "warn"])
def test_ech_and_verify_off_refused_at_construction_whatever_attested(
    enforcing: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #2977 item 8. The sidecar, not the engine, makes the TLS connection to the
    destination, so ``verify_tls=false`` turns off no verification the engine does, and it used to
    skip the revocation guard. It is refused in either posture, and neither attestation crosses it,
    as with ``proxy_url``. It is refused before the verify-off gate, so that gate logs no attested
    crossing and no DISABLED warning for a connection that never builds."""
    posture = HopPosture(enforcing=enforcing)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ValueError, match="ech_egress and verify_tls=false are mutually exclusive"):
        _build_attested(
            posture, ech_egress=True, ech_sidecar="http://127.0.0.1:8123", verify_tls=False
        )
    assert "DISABLED" not in caplog.text
    if enforcing:  # the verify-off gate logs an attested crossing only on an enforcing instance
        assert "ATTESTED" not in caplog.text
    # CONTROL 1: the same attested verify-off hop with no sidecar builds and logs the same lines, so
    # the absence above is the refusal's placement and not a log this capture cannot see.
    caplog.clear()
    _build_attested(posture, verify_tls=False)
    assert "DISABLED" in caplog.text
    if enforcing:
        assert "ATTESTED" in caplog.text
    # CONTROL 2: the same ECH hop with verify_tls on builds, so the refusal keys on verify_tls.
    dest = _build_attested(posture, ech_egress=True, ech_sidecar="http://127.0.0.1:8123")
    assert isinstance(dest, RestDestination)
    assert dest._ech_sidecar == "http://127.0.0.1:8123"


# --- behavioral: _post actually routes through the (stub) sidecar ---------------------------------


def _make_stub_sidecar(body: str = "ok") -> tuple[HTTPServer, list[dict[str, str]]]:
    """A loopback stub standing in for the ECH sidecar: records the origin-form path + the Host header
    (the real upstream the engine handed it) and returns 200 with ``body``."""
    seen: list[dict[str, str]] = []
    payload = body.encode()

    class _Handler(BaseHTTPRequestHandler):
        def _record_and_reply(self) -> None:
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length:
                self.rfile.read(length)
            seen.append({"path": self.path, "host": self.headers.get("Host", "")})
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:  # noqa: N802
            self._record_and_reply()

        def log_message(self, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def test_ech_post_routes_through_the_sidecar() -> None:
    srv, seen = _make_stub_sidecar()
    try:
        port = srv.server_address[1]
        d = _rest(
            url="https://partner.example/ingest?q=1",
            ech_egress=True,
            ech_sidecar=f"http://127.0.0.1:{port}",
        )
        body, status, _ = d._post("hello-phi")
        assert status == 200 and body == "ok"
        # The delivery reached the SIDECAR (loopback), re-addressed with the real upstream in Host —
        # the engine never opened a direct SNI-leaking TLS connection to partner.example.
        assert seen and seen[0]["path"] == "/ingest?q=1"
        assert seen[0]["host"] == "partner.example"
    finally:
        srv.shutdown()


# --- BACKLOG #1176: no connector may SILENTLY ACCEPT ech_egress ------------------------------------
#
# The routing half is implemented on REST only. Before #1176 every other connector BUILT with
# `ech_egress = True` and ignored it, so on a first deployment an operator could believe the SNI was
# hidden while the hop stayed an ordinary SNI-leaking handshake. The refusal now lives in the shared
# construction seam (`transports/base.py`), not copied per connector.


_SIDECAR = "http://127.0.0.1:8123"

_NON_ECH_OUTBOUND: list[tuple[str, Callable[[], ConnectionSpec]]] = [
    ("mllp", lambda: MLLP(host="partner.example", port=2575)),
    ("tcp", lambda: Tcp(host="partner.example", port=9100, framing="mllp")),
    ("x12", lambda: X12(host="partner.example", port=9200)),
    ("file", lambda: File(directory="./out")),
    (
        "email",
        lambda: Email(
            host="smtp.example",
            port=587,
            sender="engine@example.org",
            recipients=["ops@example.org"],
            use_tls=True,
        ),
    ),
    (
        "dicom",
        lambda: DICOM(ae_title="MEFOR", host="partner.example", port=104, called_ae_title="PEER"),
    ),
]
_NON_ECH_IDS = [label for label, _ in _NON_ECH_OUTBOUND]


def _dest(spec: ConnectionSpec, label: str, **extra: object) -> DestinationConnector:
    settings = dict(spec.settings)
    settings.update(extra)
    # A non-enforcing posture, as serve's runner would stamp at [security].enforcement = warn, so the
    # cleartext partner hops above build: unstamped they are refused (BACKLOG #4527), which would
    # leave the negative control below unable to attribute a refusal to the ech key alone.
    with active_hop_posture(HopPosture(enforcing=False)):
        return build_destination(
            Destination(name=f"OB_{label.upper()}", type=spec.type, settings=settings),
            egress=permitting(settings),
        )


@pytest.mark.parametrize(("label", "make"), _NON_ECH_OUTBOUND, ids=_NON_ECH_IDS)
def test_outbound_builds_without_any_ech_key(
    label: str, make: Callable[[], ConnectionSpec]
) -> None:
    """Negative control for the refusal below: each spec is COMPLETE on its own, so the paired
    refusal is attributable to the ech key and to nothing else about the settings."""
    assert _dest(make(), label) is not None


@pytest.mark.parametrize(("label", "make"), _NON_ECH_OUTBOUND, ids=_NON_ECH_IDS)
def test_outbound_that_cannot_hide_the_sni_refuses_ech_egress(
    label: str, make: Callable[[], ConnectionSpec]
) -> None:
    with pytest.raises(ValueError, match="only on the REST destination"):
        _dest(make(), label, ech_egress=True, ech_sidecar=_SIDECAR)


def test_rest_is_the_one_exempt_outbound() -> None:
    """Positive control for the parametrized refusal: the connector that DOES implement the routing
    half still builds, so the shared refusal is keyed on the connector and not on the key alone."""
    d = _rest(ech_egress=True, ech_sidecar=_SIDECAR)
    assert d._ech_sidecar == _SIDECAR


#: The connectors that reach BOTH ech refusals: their builders call `egress_route_from_settings`
#: themselves (`soap.py:338`, `fhir.py:345`, `dicomweb.py:217`) AND they are built through the shared
#: `build_destination` seam. Every one of them therefore carries the blind spot below, so the pair of
#: tests is parametrized over all three rather than proving it for SOAP and leaving two unwitnessed.
_DOUBLY_COVERED: list[tuple[str, ConnectorType, Callable[[], ConnectionSpec]]] = [
    (
        "soap",
        ConnectorType.SOAP,
        lambda: Soap(url="https://partner.example/svc", soap_action="urn:x"),
    ),
    ("fhir", ConnectorType.FHIR, lambda: FHIR(url="https://partner.example/fhir")),
    ("dicomweb", ConnectorType.DICOMWEB, lambda: DICOMweb(url="https://partner.example/studies")),
]
_DOUBLY_COVERED_IDS = [label for label, _, _ in _DOUBLY_COVERED]


def _seam_spy(reached: list[str], what: str) -> Callable[[Destination], DestinationConnector]:
    """A stand-in builder that records the name it was handed and then fails loudly.

    ``AssertionError`` deliberately, because ``pytest.raises(ValueError)`` does not catch it: a test
    expecting the seam's ``ValueError`` turns RED rather than swallowing the spy's complaint."""

    def _spy(config: Destination) -> DestinationConnector:
        reached.append(config.name)
        raise AssertionError(f"build_destination let ech_egress reach the {what} builder")

    return _spy


@pytest.mark.parametrize(("label", "kind", "make"), _DOUBLY_COVERED, ids=_DOUBLY_COVERED_IDS)
def test_both_refusal_sites_carry_the_same_message(
    label: str,
    kind: ConnectorType,
    make: Callable[[], ConnectionSpec],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connector can reach BOTH refusals. They must not offer an operator two different explanations
    for one key, so both raise the one constant.

    **The spy is what makes this test witness its own seam, and it is not decoration.** Recorded on
    2026-08-22 and re-measured on 2026-09-06 (BACKLOG #1176): the earlier form of this test PASSED
    under a plant that deleted the ``build_destination`` refusal, because the connector's own builder
    calls :func:`egress_route_from_settings`, so the RESOLVER raised the identical constant and the
    assertion could not tell the two sites apart. Standing a spy in for the registered builder proves
    WHICH site refused -- with the seam present the builder never runs.

    ``monkeypatch.setitem`` on the registry rather than :func:`register_destination`, deliberately:
    the public function has no undo, so restoring the real builder would be a hand-rolled try/finally
    that a raise between register and restore can leak into every later test in the session."""
    reached: list[str] = []
    monkeypatch.setitem(transport_base._DESTINATIONS, kind, _seam_spy(reached, label))
    with pytest.raises(ValueError) as from_seam:
        _dest(make(), label, ech_egress=True, ech_sidecar=_SIDECAR)
    assert reached == []
    with pytest.raises(ValueError) as from_resolver:
        egress_route_from_settings(
            {"ech_egress": True, "ech_sidecar": _SIDECAR}, dest_scheme="https", connection=None
        )
    assert str(from_seam.value) == ECH_UNSUPPORTED_DESTINATION_MSG
    assert str(from_resolver.value) == ECH_UNSUPPORTED_DESTINATION_MSG


@pytest.mark.parametrize(("label", "kind", "make"), _DOUBLY_COVERED, ids=_DOUBLY_COVERED_IDS)
def test_the_spy_reaches_the_builder_without_the_ech_key(
    label: str,
    kind: ConnectorType,
    make: Callable[[], ConnectionSpec],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Positive control for the spy above: with no ``ech_egress`` key, ``build_destination`` runs the
    registered builder. Without this, a spy that was never wired at all would read exactly like a seam
    that refused, and the ``reached == []`` assertion above would pass for the wrong reason."""
    reached: list[str] = []
    monkeypatch.setitem(transport_base._DESTINATIONS, kind, _seam_spy(reached, label))
    with pytest.raises(AssertionError, match=f"reach the {label} builder"):
        _dest(make(), label)
    assert reached == [f"OB_{label.upper()}"]


def test_inbound_builds_without_any_ech_key() -> None:
    """Negative control for the inbound refusal below."""
    spec = MLLP(port=2575)
    src = build_source(
        Source(name="IB_MLLP", type=spec.type, settings=dict(spec.settings)),
        egress=EgressSettings(deny_by_default=False),
    )
    assert src is not None


def test_inbound_refuses_ech_egress() -> None:
    spec = MLLP(port=2575)
    settings = dict(spec.settings)
    settings.update(ech_egress=True, ech_sidecar=_SIDECAR)
    with pytest.raises(ValueError) as exc:
        build_source(
            Source(name="IB_MLLP", type=spec.type, settings=settings),
            egress=EgressSettings(deny_by_default=False),
        )
    assert str(exc.value) == ECH_UNSUPPORTED_SOURCE_MSG


# --- BACKLOG #1176: the token-endpoint hop must follow the same egress route as the payload hop ----
#
# ADR 0126 already rules that the token-endpoint POST traverses the connection's forward proxy. The
# ECH path did not follow that precedent: `ech_egress` forced `_proxy = None` and the bearer provider
# fell back to a direct opener, so an `ech_egress` REST connection with OAuth2 or SMART auth still put
# the AUTHORIZATION SERVER's hostname in a cleartext outer ClientHello.


class _RecordingOpener:
    """Stands in for the provider's opener and records the Request it was handed. No network in
    either direction, so this measures where the request was ADDRESSED, not whether a host answers."""

    def __init__(self) -> None:
        self.req: urllib.request.Request | None = None

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        self.req = req
        return io.BytesIO(json.dumps({"access_token": "t0k", "expires_in": 3600}).encode())


_TOKEN_URL = "https://auth.partner.example/token"


def _oauth2_rest(**extra: Any) -> RestDestination:
    return _rest(
        oauth2_token_url=_TOKEN_URL,
        oauth2_client_id="cid",
        oauth2_client_secret="s3cret",
        **extra,
    )


def _minted_request(d: RestDestination) -> urllib.request.Request:
    provider = d._token_provider
    assert provider is not None
    rec = _RecordingOpener()
    provider._opener = rec  # type: ignore[attr-defined]
    assert provider.access_token() == "t0k"
    assert rec.req is not None
    return rec.req


def test_oauth2_token_request_goes_direct_without_ech() -> None:
    """Control for the two tests below: with no egress route the token POST is addressed straight at
    the authorization server and carries no Host override. This is what the ech case must NOT look
    like."""
    req = _minted_request(_oauth2_rest())
    assert req.full_url == _TOKEN_URL
    assert req.get_header("Host") is None


def test_oauth2_token_request_routes_through_the_ech_sidecar() -> None:
    req = _minted_request(_oauth2_rest(ech_egress=True, ech_sidecar=_SIDECAR))
    assert req.full_url == f"{_SIDECAR}/token"
    assert req.get_header("Host") == "auth.partner.example"


def test_smart_token_request_routes_through_the_ech_sidecar(rsa_pem: str) -> None:
    d = _rest(
        ech_egress=True,
        ech_sidecar=_SIDECAR,
        smart_token_url=_TOKEN_URL,
        smart_client_id="cid",
        smart_private_key=rsa_pem,
    )
    req = _minted_request(d)
    assert req.full_url == f"{_SIDECAR}/token"
    assert req.get_header("Host") == "auth.partner.example"


def test_smart_token_request_goes_direct_without_ech(rsa_pem: str) -> None:
    """Control for the SMART case, mirroring the OAuth2 one."""
    d = _rest(smart_token_url=_TOKEN_URL, smart_client_id="cid", smart_private_key=rsa_pem)
    req = _minted_request(d)
    assert req.full_url == _TOKEN_URL
    assert req.get_header("Host") is None


def test_ech_token_mint_lands_on_the_stub_sidecar() -> None:
    """End-to-end through the real opener: the token POST arrives at the loopback sidecar naming the
    authorization server in Host, so no direct TLS connection to that host is ever opened."""
    srv, seen = _make_stub_sidecar(body=json.dumps({"access_token": "t0k", "expires_in": 3600}))
    try:
        port = srv.server_address[1]
        d = _oauth2_rest(ech_egress=True, ech_sidecar=f"http://127.0.0.1:{port}")
        assert d._token_provider is not None
        assert d._token_provider.access_token() == "t0k"
        assert seen and seen[0]["path"] == "/token"
        assert seen[0]["host"] == "auth.partner.example"
    finally:
        srv.shutdown()


# --- the cleartext engine-to-sidecar hop is named (ADR 0139) ---------------------------------------

#: The construction WARNING's marker, and a credential value that must never reach the log.
_CLEARTEXT_MARKER = "cleartext ECH sidecar hop"
_SYNTHETIC_BEARER = "Bearer SYNTHETIC-ECH-TOKEN-0001"


def _sidecar_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if _CLEARTEXT_MARKER in r.getMessage()]


def test_a_loopback_http_sidecar_warns_at_construction(caplog: pytest.LogCaptureFixture) -> None:
    """A loopback sidecar passes every hop gate, so before this nothing said the hop is cleartext.
    The WARNING names the connection and what crosses the hop, and never a header value.

    Captured at DEBUG from every logger, so a header value logged at any level anywhere would be
    seen. The probe line is the positive control: the capture does see a DEBUG line, and the token
    in it, so the absence asserted after it is not the capture's blindness."""
    rest_logger = "messagefoundry.transports.rest"
    with caplog.at_level(logging.DEBUG), caplog.at_level(logging.DEBUG, logger=rest_logger):
        logging.getLogger(rest_logger).debug("probe %s", _SYNTHETIC_BEARER)
        assert _SYNTHETIC_BEARER in caplog.text
        caplog.clear()
        _rest(
            ech_egress=True,
            ech_sidecar="http://127.0.0.1:8123",
            headers={"Authorization": _SYNTHETIC_BEARER},
        )
    [record] = _sidecar_records(caplog)
    assert record.levelno == logging.WARNING
    message = record.getMessage()
    assert "'OB_REST'" in message
    assert "request body and every request header" in message and "unencrypted" in message
    assert "SYNTHETIC-ECH-TOKEN-0001" not in caplog.text


@pytest.mark.parametrize(
    "extra",
    [{"ech_egress": True, "ech_sidecar": "https://127.0.0.1:8123"}, {}],
    ids=["https-sidecar", "no-ech"],
)
def test_an_https_sidecar_or_no_sidecar_does_not_warn(
    caplog: pytest.LogCaptureFixture, extra: dict[str, Any]
) -> None:
    """The control for the test above: the same connection with an https sidecar, or with no ECH,
    builds and writes no such line."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.transports.rest"):
        _rest(**extra)
    assert _sidecar_records(caplog) == []


_DECLARATIONS: list[dict[str, Any]] = [
    {"cleartext_accepted": True, "cleartext_reason": "synthetic: accepted on a trusted segment"},
    {"tls_hop_attested": True, "tls_hop_attested_reason": "synthetic: stunnel wraps the hop"},
]


@pytest.mark.parametrize("declaration", _DECLARATIONS, ids=["cleartext_accepted", "attested"])
def test_a_non_loopback_sidecar_is_refused_whatever_the_declaration(
    declaration: dict[str, Any],
) -> None:
    """ADR 0092's acknowledgements lift the cleartext-egress refusal on an off-box http hop. The
    sidecar resolver refuses an off-box sidecar first, http or https, and neither declaration
    lifts that, so no acknowledgement can send the sidecar hop off this host."""
    settings = {**Rest(url="https://partner.example/ingest").settings, "ech_egress": True}

    def build(sidecar: str) -> DestinationConnector:
        resolved = {**settings, "ech_sidecar": sidecar}
        return build_destination(
            Destination(name="OB_REST", type=ConnectorType.REST, settings=resolved, **declaration),
            egress=permitting(resolved),
        )

    with pytest.raises(ValueError, match="ech_sidecar must be a loopback address"):
        build("http://sidecar.example.com:8123")
    # Control: the same declaration on a loopback sidecar builds, so the refusal above is the
    # sidecar's host and nothing else about the connection.
    assert isinstance(build("http://127.0.0.1:8123"), RestDestination)
