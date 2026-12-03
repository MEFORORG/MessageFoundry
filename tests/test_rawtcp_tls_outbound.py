# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""TLS on the raw-TCP and X12 OUTBOUND connections (BACKLOG #311).

``Tcp()`` and ``X12()`` had no TLS at all, so an off-loopback delivery could cross only on an
attestation or a ``cleartext_accepted`` declaration. An outbound now takes MLLP's client TLS
settings and builds its context with the same builder, and a verified TLS hop needs no cleartext
declaration. An inbound still has no TLS listener, and a TLS setting on one is refused rather than
ignored.

Each test was red on the code before the change, except where its docstring calls it a control.
All payloads are synthetic.
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import ssl
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.config.models import (
    RAW_CLIENT_TLS_DEFAULTS,
    ConnectorType,
    Destination,
    Source,
    raw_listener_tls_settings,
)
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture, InsecureHopRefused, active_hop_posture
from messagefoundry.config.wiring import (
    X12,
    Tcp,
    WiringError,
    build_inbound_connection,
    build_outbound_connection,
)
from messagefoundry.pipeline.wiring_runner import _dest_config
from messagefoundry.transports.base import DeliveryError
from messagefoundry.transports.tcp import TcpDestination, TcpSource
from messagefoundry.transports.x12 import X12Destination, X12Source

#: A synthetic, PHI-free interchange envelope.
INTERCHANGE = (
    "ISA*00*          *00*          *ZZ*SENDERID       *ZZ*RECEIVERID     *240101*1200*^*00501"
    "*000000001*0*P*:~IEA*1*000000001~"
)
PAYLOAD = "SYNTHETIC-PAYLOAD-311"
REMOTE = "10.0.0.5"  # never dialed: construction only
ENFORCING = HopPosture(enforcing=True)


def _cert(tmp_path: Path) -> tuple[str, str]:
    """A self-signed EC cert for 127.0.0.1 that is its own trust anchor, and its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cp), str(kp)


Serve = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


async def _tls_server(cert: str, key: str, serve: Serve) -> asyncio.Server:
    """A TLS-only peer on loopback, built with the stdlib alone, so the test does not lean on the
    engine's own listener."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)


def _port(server: asyncio.Server) -> int:
    port: int = server.sockets[0].getsockname()[1]
    return port


async def _stop(server: asyncio.Server) -> None:
    server.close()
    await asyncio.wait_for(server.wait_closed(), 5)


def _framing(type_: ConnectorType) -> dict[str, object]:
    """The framing a raw-TCP connector needs and an X12 one takes none of."""
    return {"framing": "stx_etx"} if type_ is ConnectorType.TCP else {}


def _dest(
    type_: ConnectorType, port: int, *, host: str = "127.0.0.1", **settings: object
) -> Destination:
    return Destination(
        name=f"OB_{type_.value.upper()}_TLS",
        type=type_,
        settings={"host": host, "port": port, "timeout_seconds": 5, **_framing(type_), **settings},
    )


# --- the factories --------------------------------------------------------------------------


@pytest.mark.parametrize("factory", [Tcp, X12], ids=["Tcp", "X12"])
def test_the_factories_take_tls(factory: Callable[..., object], tmp_path: Path) -> None:
    """``Tcp()`` and ``X12()`` refused a ``tls`` argument."""
    cert, _ = _cert(tmp_path)
    spec = factory(host="peer", port=1, tls=True, tls_ca_file=cert)
    settings = spec.settings  # type: ignore[attr-defined]
    assert settings["tls"] is True
    assert settings["tls_ca_file"] == cert


@pytest.mark.parametrize("factory", [Tcp, X12], ids=["Tcp", "X12"])
def test_the_factories_write_the_set_the_inbound_refusal_reads(
    factory: Callable[..., object],
) -> None:
    """Every client TLS setting a factory writes is one the inbound refusal reads, at the value an
    unset one has, so a setting added to one and not the other fails here."""
    settings = factory(host="peer", port=1).settings  # type: ignore[attr-defined]
    tls_keys = {key for key in settings if key == "tls" or key.startswith("tls_")}
    assert tls_keys == set(RAW_CLIENT_TLS_DEFAULTS)
    assert {key: settings[key] for key in tls_keys} == dict(RAW_CLIENT_TLS_DEFAULTS)
    assert raw_listener_tls_settings(settings) == []


@pytest.mark.parametrize("factory", [Tcp, X12], ids=["Tcp", "X12"])
def test_a_ca_with_tls_off_is_refused(factory: Callable[..., object], tmp_path: Path) -> None:
    """A ``tls_ca_file`` beside ``tls`` off would never be read, as on ``MLLP()``."""
    cert, _ = _cert(tmp_path)
    with pytest.raises(ValueError, match="tls_ca_file"):
        factory(host="peer", port=1, tls_ca_file=cert)


@pytest.mark.parametrize("factory", [Tcp, X12], ids=["Tcp", "X12"])
def test_an_inbound_refuses_tls(factory: Callable[..., object]) -> None:
    """An inbound has no TLS listener, so a ``tls`` setting on one is refused, not ignored."""
    spec = factory(port=1, tls=True)
    with pytest.raises(WiringError, match="TLS"):
        build_inbound_connection("IB_RAW_TLS", spec, router="r")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("source", "type_"),
    [(TcpSource, ConnectorType.TCP), (X12Source, ConnectorType.X12)],
    ids=["TcpSource", "X12Source"],
)
def test_a_listener_built_directly_refuses_tls(source: type, type_: ConnectorType) -> None:
    """The listener refuses a ``tls`` setting itself too, for a build that skipped the wiring."""
    with pytest.raises(ValueError, match="TLS"):
        source(
            Source(
                type=type_,
                settings={"host": "127.0.0.1", "port": 0, "tls": True, **_framing(type_)},
            )
        )


# --- the hop posture ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("connector", "type_"),
    [(TcpDestination, ConnectorType.TCP), (X12Destination, ConnectorType.X12)],
    ids=["Tcp", "X12"],
)
def test_a_verified_tls_hop_needs_no_cleartext_declaration(
    connector: type, type_: ConnectorType, tmp_path: Path
) -> None:
    """An off-loopback hop with verified TLS is not a cleartext hop, so it builds under an
    enforcing posture with no ``cleartext_accepted``. It still owes the revocation attestation
    every verifying outbound owes there (ADR 0173)."""
    cert, _ = _cert(tmp_path)
    config = Destination(
        name=f"OB_{type_.value.upper()}_TLS",
        type=type_,
        settings={
            "host": REMOTE,
            "port": 5000,
            "tls": True,
            "tls_ca_file": cert,
            **_framing(type_),
        },
        tls_revocation_attested=True,
        tls_revocation_attested_reason="synthetic: the partner PKI checks revocation",
    )
    with active_hop_posture(ENFORCING):
        dest = connector(config)
    assert dest._hop_guard is None


@pytest.mark.parametrize(
    ("connector", "type_"),
    [(TcpDestination, ConnectorType.TCP), (X12Destination, ConnectorType.X12)],
    ids=["Tcp", "X12"],
)
def test_a_verified_tls_hop_still_owes_revocation(
    connector: type, type_: ConnectorType, tmp_path: Path
) -> None:
    """With no revocation attestation the verified hop is refused under an enforcing posture, as a
    verified MLLP hop is."""
    cert, _ = _cert(tmp_path)
    with active_hop_posture(ENFORCING), pytest.raises(InsecureHopRefused, match="revocation"):
        connector(_dest(type_, 5000, host=REMOTE, tls=True, tls_ca_file=cert))


@pytest.mark.parametrize(
    ("connector", "type_"),
    [(TcpDestination, ConnectorType.TCP), (X12Destination, ConnectorType.X12)],
    ids=["Tcp", "X12"],
)
def test_a_cleartext_hop_is_still_refused(connector: type, type_: ConnectorType) -> None:
    """Control: with ``tls`` off the off-loopback hop is refused as before."""
    with active_hop_posture(ENFORCING), pytest.raises(InsecureHopRefused):
        connector(_dest(type_, 5000, host=REMOTE))


# --- real TLS deliveries --------------------------------------------------------------------


@pytest.mark.parametrize("persistent", [False, True], ids=["per-send", "persistent"])
async def test_tcp_delivers_over_verified_tls(tmp_path: Path, persistent: bool) -> None:
    """A framed payload reaches a TLS-only peer, and its framed reply comes back, over a channel
    that verified the peer's certificate and its address."""
    cert, key = _cert(tmp_path)
    received: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            frame = await reader.readuntil(b"\x03")
            received.append(frame)
            writer.write(b"\x02OK\x03")
            await writer.drain()
            await reader.read()  # until the client closes
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    server = await _tls_server(cert, key, serve)
    try:
        dest = TcpDestination(
            _dest(
                ConnectorType.TCP,
                _port(server),
                tls=True,
                tls_ca_file=cert,
                expect_reply=True,
                capture_response=True,
                persistent=persistent,
            )
        )
        try:
            response = await dest.send(PAYLOAD)
        finally:
            await dest.aclose()
    finally:
        await _stop(server)
    assert received == [b"\x02" + PAYLOAD.encode() + b"\x03"]
    assert response is not None and response.body == "OK"


async def test_tcp_presents_its_client_certificate(tmp_path: Path) -> None:
    """``tls_cert_file`` and ``tls_key_file`` reach the handshake: a peer that requires a client
    certificate signed by its CA accepts the delivery, which is what the static-credential census
    counts the hop compliant on."""
    (tmp_path / "server").mkdir()
    (tmp_path / "client").mkdir()
    cert, key = _cert(tmp_path / "server")
    client_cert, client_key = _cert(tmp_path / "client")
    received: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received.append(await reader.readuntil(b"\x03"))
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(client_cert)
    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)
    try:
        dest = TcpDestination(
            _dest(
                ConnectorType.TCP,
                _port(server),
                tls=True,
                tls_ca_file=cert,
                tls_cert_file=client_cert,
                tls_key_file=client_key,
            )
        )
        try:
            await dest.send(PAYLOAD)
        finally:
            await dest.aclose()
    finally:
        await _stop(server)
    assert received == [b"\x02" + PAYLOAD.encode() + b"\x03"]


_RAW_TLS_DESTINATIONS = pytest.mark.parametrize(
    ("connector", "type_", "payload"),
    [
        (TcpDestination, ConnectorType.TCP, PAYLOAD),
        (X12Destination, ConnectorType.X12, INTERCHANGE),
    ],
    ids=["Tcp", "X12"],
)


async def _mtls_peer(
    tmp_path: Path, *, trust_client: bool, received: list[bytes]
) -> tuple[asyncio.Server, str, str, str]:
    """A TLS 1.3-only peer that requires a client certificate and issues no session tickets, so
    only the client's own certificate decides it. With ``trust_client`` false it trusts another
    CA and refuses the client after the client's side of the handshake finished. Returns the
    server, its cert (the client's CA), and the client's cert and key."""
    for part in ("server", "client", "other"):
        (tmp_path / part).mkdir()
    cert, key = _cert(tmp_path / "server")
    client_cert, client_key = _cert(tmp_path / "client")
    other_ca, _ = _cert(tmp_path / "other")

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received.append(await reader.read())  # held open until the client closes
        except OSError:
            pass
        finally:
            writer.close()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.load_cert_chain(cert, key)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(client_cert if trust_client else other_ca)
    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)
    return server, cert, client_cert, client_key


@pytest.mark.parametrize("persistent", [False, True], ids=["per-send", "persistent"])
@_RAW_TLS_DESTINATIONS
async def test_a_rejected_client_certificate_is_not_detected_at_send(
    connector: type, type_: ConnectorType, payload: str, persistent: bool, tmp_path: Path
) -> None:
    """The documented residual (docs/CONNECTIONS.md, *Outbound TLS on Tcp() and X12()*): under
    TLS 1.3 the peer refuses the client's certificate after the client's side of the handshake
    finished, so a send that reads no reply returns before the refusal arrives, and the peer took
    nothing. A send does not wait for that verdict, because a peer that took the payload and then
    closed would read the same, and failing it would deliver twice. ``test_connection`` finds it;
    ``expect_reply`` confirms a delivery."""
    received: list[bytes] = []
    server, cert, client_cert, client_key = await _mtls_peer(
        tmp_path, trust_client=False, received=received
    )
    try:
        dest = connector(
            _dest(
                type_,
                _port(server),
                tls=True,
                tls_ca_file=cert,
                tls_cert_file=client_cert,
                tls_key_file=client_key,
                persistent=persistent,
            )
        )
        try:
            assert await dest.send(payload) is None
        finally:
            await dest.aclose()
    finally:
        await _stop(server)
    assert not any(received)


@_RAW_TLS_DESTINATIONS
async def test_the_connection_test_finds_a_rejected_client_certificate(
    connector: type, type_: ConnectorType, payload: str, tmp_path: Path
) -> None:
    """``test_connection`` waits for the TLS 1.3 peer's verdict and fails when the peer closes
    without accepting the session, naming a rejected client certificate as the likely cause."""
    server, cert, client_cert, client_key = await _mtls_peer(
        tmp_path, trust_client=False, received=[]
    )
    try:
        dest = connector(
            _dest(
                type_,
                _port(server),
                tls=True,
                tls_ca_file=cert,
                tls_cert_file=client_cert,
                tls_key_file=client_key,
            )
        )
        try:
            with pytest.raises(DeliveryError, match="closed without accepting the session"):
                await dest.test_connection()
        finally:
            await dest.aclose()
    finally:
        await _stop(server)


@_RAW_TLS_DESTINATIONS
async def test_the_connection_test_passes_an_accepting_peer_with_no_tickets(
    connector: type, type_: ConnectorType, payload: str, tmp_path: Path
) -> None:
    """Control: a peer that accepts the client's certificate but issues no session ticket gives
    no early verdict, so the test waits out its bound and passes."""
    server, cert, client_cert, client_key = await _mtls_peer(
        tmp_path, trust_client=True, received=[]
    )
    try:
        dest = connector(
            _dest(
                type_,
                _port(server),
                tls=True,
                tls_ca_file=cert,
                tls_cert_file=client_cert,
                tls_key_file=client_key,
            )
        )
        try:
            await dest.test_connection()
        finally:
            await dest.aclose()
    finally:
        await _stop(server)


async def test_x12_delivers_over_verified_tls(tmp_path: Path) -> None:
    """An interchange reaches a TLS-only peer verbatim over a verified channel."""
    cert, key = _cert(tmp_path)
    received: list[bytes] = []
    done = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received.append(await reader.read())  # until the client closes
        except OSError:
            pass
        finally:
            done.set()
            writer.close()

    server = await _tls_server(cert, key, serve)
    try:
        dest = X12Destination(_dest(ConnectorType.X12, _port(server), tls=True, tls_ca_file=cert))
        try:
            await dest.send(INTERCHANGE)
        finally:
            await dest.aclose()
        await asyncio.wait_for(done.wait(), 5)
    finally:
        await _stop(server)
    assert received == [INTERCHANGE.encode()]


@pytest.mark.parametrize(
    ("connector", "type_", "payload"),
    [
        (TcpDestination, ConnectorType.TCP, PAYLOAD),
        (X12Destination, ConnectorType.X12, INTERCHANGE),
    ],
    ids=["Tcp", "X12"],
)
async def test_an_unverified_peer_is_refused_before_any_byte(
    connector: type, type_: ConnectorType, payload: str, tmp_path: Path
) -> None:
    """A peer whose certificate no trusted CA signed fails the handshake, so the delivery fails
    at the dial and the payload never reaches it."""
    cert, key = _cert(tmp_path)
    received: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received.append(await reader.read())
        except OSError:
            pass
        finally:
            writer.close()

    server = await _tls_server(cert, key, serve)
    try:
        dest = connector(_dest(type_, _port(server), tls=True))  # the system store only
        try:
            with pytest.raises(DeliveryError) as failed:
                await dest.send(payload)
        finally:
            await dest.aclose()
    finally:
        await _stop(server)
    assert isinstance(failed.value.__cause__, ssl.SSLCertVerificationError)
    assert "TLS handshake" in str(failed.value)  # added with its fix: no red run before it
    assert not any(received)


@pytest.mark.parametrize(
    ("connector", "type_"),
    [(TcpDestination, ConnectorType.TCP), (X12Destination, ConnectorType.X12)],
    ids=["Tcp", "X12"],
)
async def test_the_connection_test_crosses_the_delivery_tls(
    connector: type, type_: ConnectorType, tmp_path: Path
) -> None:
    """``test_connection`` handshakes over the delivery's own context (#1178): it passes against
    the peer the destination trusts and names the handshake when the peer is not trusted, rather
    than reporting a plaintext connect as reachable."""
    cert, key = _cert(tmp_path)

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await _tls_server(cert, key, serve)
    try:
        trusted = connector(_dest(type_, _port(server), tls=True, tls_ca_file=cert))
        untrusted = connector(_dest(type_, _port(server), tls=True))  # the system store only
        try:
            await trusted.test_connection()
            with pytest.raises(DeliveryError, match="TLS handshake"):
                await untrusted.test_connection()
        finally:
            await trusted.aclose()
            await untrusted.aclose()
    finally:
        await _stop(server)


@pytest.mark.parametrize(
    ("factory", "type_"), [(Tcp, ConnectorType.TCP), (X12, ConnectorType.X12)], ids=["Tcp", "X12"]
)
def test_the_authored_tls_reaches_the_built_destination(
    factory: Callable[..., object], type_: ConnectorType, tmp_path: Path
) -> None:
    """The authoring path, factory to built destination, keeps the TLS settings: the destination
    holds a verifying context and no cleartext guard."""
    cert, _ = _cert(tmp_path)
    spec = factory(host="127.0.0.1", port=5000, tls=True, tls_ca_file=cert)
    built = build_outbound_connection("OB_PEER_TLS", spec)  # type: ignore[arg-type]
    config = _dest_config(built, {}, None, EgressSettings(deny_by_default=False))
    dest = (TcpDestination if type_ is ConnectorType.TCP else X12Destination)(config)
    assert dest._ssl is not None and dest._ssl.verify_mode is ssl.CERT_REQUIRED
    assert dest._hop_guard is None
