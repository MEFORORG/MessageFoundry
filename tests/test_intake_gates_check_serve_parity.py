# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inbound listener gates, read the same way by the offline build check and by listener start,
and the intake failed-attempt budgets behind them (BACKLOG #6026, #6027, #6627, #6774).

* The build check runs the revocation gate and the HTTP peer-control gate on exactly the listeners
  it runs the four exposure gates on: the ones start or reload would bind (#6026).
* A reference set whose ``env()`` values are present but unusable is refused at check, not skipped
  as though it were unprovisioned (#6026 item 1).
* The four exposure gates and the HTTP peer-control gate read one loopback predicate, so one
  spelling of the local box cannot pass one gate and be refused by another (#6027).
* The HTTP ``mtls_subject`` arm judges a listed certificate before the global failed-attempt arm,
  survives a certificate ``ssl`` cannot render, and refuses TLS renegotiation (#6627 items 2, 3).
* The MLLP refusal's header echo survives a codec that raises a bare ``UnicodeError`` and a cut
  through a multibyte character (#6627 item 7 and added item 1).
* The record of recently authenticated peers stays bounded and is pruned as it goes (#6774).

Synthetic values only; every certificate is generated here.
"""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

import pytest
from cryptography.x509.oid import NameOID

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    ReferenceSourceSpec,
    ReferenceSpec,
    Registry,
    WiringError,
    env,
)
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import (
    _IntakeRateLimiter,
    build_check_registry,
    check_http_intake_auth,
    check_inbound_revocation,
    check_inbound_tls_exposure,
)
from messagefoundry.transports.dicom import DicomScpSource
from messagefoundry.transports.http_listener import HttpRequestError, HttpSource
from tests.test_api_tls import _dn, _new_ca, _pem, _self_signed
from tests.test_inbound_http_intake_auth import (
    PARTNER_CA,
    _partner_ca_index_and_leaf,
    _peercert,
    _writer,
)
from tests.test_mllp_sender_allowlist import _UnrenderableCertWriter

_ENFORCING = HopPosture(enforcing=True)
_EGRESS = EgressSettings(deny_by_default=False)


def _check(reg: Registry, *, bind_host: str = "0.0.0.0", env_values: dict[str, Any] | None = None):
    build_check_registry(
        reg,
        inbound_bind_host=bind_host,
        env_values=env_values or {},
        egress=_EGRESS,
        posture=_ENFORCING,
    )


def _registry(ic: InboundConnection) -> Registry:
    reg = Registry()
    reg.add_inbound(ic)
    reg.add_router("r", lambda m: [])
    return reg


# --- #6026: the build check gates the listeners start would bind, and only those --------------------


def test_a_parked_http_listener_with_no_peer_control_still_refuses_the_check() -> None:
    """``auto_start = false`` leaves the listener unbound, but the check refuses its missing peer
    control as ``origin/main`` did, so a config with no peer control never passes check, reload or
    a connection edit on the strength of the listener being parked."""
    parked = InboundConnection(
        "ib", ConnectionSpec(ConnectorType.HTTP, {"port": 0}), router="r", auto_start=False
    )
    with pytest.raises(WiringError, match="no effective peer control"):
        _check(_registry(parked))


def test_a_not_deployed_http_listener_is_skipped_by_the_check() -> None:
    """The control: ``deployed = false`` skips the connection entirely, as on ``origin/main``."""
    shelved = InboundConnection(
        "ib", ConnectionSpec(ConnectorType.HTTP, {"port": 0}), router="r", deployed=False
    )
    _check(_registry(shelved))


def test_a_started_http_listener_with_no_peer_control_still_refuses_the_check() -> None:
    """The control: the same listener, bound at start, is refused at check as start refuses it.
    TLS is on so the exposure gate passes and only the peer-control gate is left to refuse."""
    started = InboundConnection(
        "ib",
        ConnectionSpec(
            ConnectorType.HTTP,
            {"port": 0, "tls": True, "tls_cert_file": "server.pem", "tls_key_file": "server.key"},
        ),
        router="r",
    )
    with pytest.raises(WiringError, match="no effective peer control") as refused:
        _check(_registry(started))
    assert "'ib' would be bound" in str(refused.value)


def _mtls_settings(tmp_path: Path) -> dict[str, Any]:
    cert, key = _self_signed(tmp_path)
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Synthetic Client CA")), key_usage=True)
    ca_file = tmp_path / "client-ca.pem"
    ca_file.write_bytes(_pem(ca[0]))
    return {
        "port": 0,
        "tls": True,
        "tls_cert_file": str(cert),
        "tls_key_file": str(key),
        "tls_ca_file": str(ca_file),
    }


def test_an_mtls_listener_that_checks_no_revocation_is_refused_at_check(tmp_path: Path) -> None:
    """Start refuses an enforcing mTLS listener with no ``tls_crl_file`` and no attestation; the
    check must too, or ``messagefoundry check`` passes a config that serve then refuses."""
    started = InboundConnection(
        "ib", ConnectionSpec(ConnectorType.MLLP, _mtls_settings(tmp_path)), router="r"
    )
    with pytest.raises(WiringError, match="checks no revocation") as refused:
        _check(_registry(started))
    assert "'ib' would be bound" in str(refused.value)


def test_a_parked_mtls_listener_that_checks_no_revocation_passes_the_check(tmp_path: Path) -> None:
    """The control: parked, nothing binds it, so its revocation gate is left to its start."""
    parked = InboundConnection(
        "ib",
        ConnectionSpec(ConnectorType.MLLP, _mtls_settings(tmp_path)),
        router="r",
        auto_start=False,
    )
    _check(_registry(parked))


# --- #6026 item 1: a reference set's unusable env() values are refused, not skipped ----------------

_REF: dict[str, Any] = {
    "server": "db.example.org",
    "database": "d",
    "statement": "SELECT code, value FROM codes",
    "key_column": "code",
}


def _ref_registry(**over: Any) -> Registry:
    reg = Registry()
    source = ReferenceSourceSpec("database", {**_REF, **over})
    reg.references["codes"] = ReferenceSpec(name="codes", source=source)
    return reg


def test_an_uncastable_reference_value_is_refused_at_check() -> None:
    reg = _ref_registry(max_rows=env("MEFOR_TEST_6026_ROWS", cast=int))
    with pytest.raises(WiringError, match="reference set 'codes'.*uncastable") as refused:
        _check(reg, bind_host="127.0.0.1", env_values={"mefor_test_6026_rows": "lots"})
    assert "lots" not in str(refused.value)


def test_the_reference_value_refusal_names_its_remedy() -> None:
    """Item 4 of the hold: the refusal says where to fix the value and what it blocks meanwhile."""
    reg = _ref_registry(max_rows=env("MEFOR_TEST_6026_ROWS", cast=int))
    with pytest.raises(WiringError) as refused:
        _check(reg, bind_host="127.0.0.1", env_values={"mefor_test_6026_rows": "lots"})
    text = str(refused.value)
    assert "environments/<env>.toml" in text
    assert "check, reload, promote and every connection edit are refused" in text


def test_an_uncastable_value_beside_a_missing_one_is_still_refused() -> None:
    reg = _ref_registry(
        server=env("MEFOR_TEST_6026_SERVER"), max_rows=env("MEFOR_TEST_6026_ROWS", cast=int)
    )
    with pytest.raises(WiringError, match="uncastable"):
        _check(reg, bind_host="127.0.0.1", env_values={"mefor_test_6026_rows": "lots"})


def test_an_unprovisioned_reference_set_is_still_left_to_its_sync() -> None:
    """The control: a key with no value and no default is what the skip is for."""
    _check(_ref_registry(server=env("MEFOR_TEST_6026_SERVER")), bind_host="127.0.0.1")


# --- #6027: one loopback reading across the five listener gates -------------------------------------

_GATED_TYPES = (
    ConnectorType.MLLP,
    ConnectorType.DIMSE,
    ConnectorType.TCP,
    ConnectorType.X12,
    ConnectorType.HTTP,
)


@pytest.mark.parametrize("ctype", _GATED_TYPES, ids=lambda t: t.name)
@pytest.mark.parametrize(
    "host", ["127.0.0.2", "LOCALHOST", "::ffff:127.0.0.2", "127.255.255.254", "", None]
)
def test_every_loopback_spelling_passes_every_gate(ctype: ConnectorType, host: str | None) -> None:
    """Each of these binds the local box (a blank or null host binds the listeners' own
    ``127.0.0.1``), so no exposure gate may refuse it while the peer-control gate passes it."""
    source = Source(type=ctype, settings={"host": host, "port": 0})
    check_inbound_tls_exposure(source, "ib", allow_insecure_bind=False, posture=_ENFORCING)
    check_http_intake_auth(source, "ib", posture=_ENFORCING)


@pytest.mark.parametrize("host", ["127.0.0.2", "LOCALHOST", "::ffff:127.0.0.2", ""])
def test_the_dicom_scp_peer_check_reads_loopback_as_the_gates_do(host: str) -> None:
    """The SCP's own construction-time peer-control check must not refuse, as remote, a bind the
    DIMSE exposure gate passed as loopback."""
    source = Source(
        type=ConnectorType.DIMSE, settings={"ae_title": "MF_SCP", "host": host, "port": 0}
    )
    check_inbound_tls_exposure(source, "ib", allow_insecure_bind=False, posture=_ENFORCING)
    DicomScpSource(source)


def test_the_dicom_scp_peer_check_still_refuses_a_remote_bind() -> None:
    source = Source(
        type=ConnectorType.DIMSE, settings={"ae_title": "MF_SCP", "host": "10.0.0.1", "port": 0}
    )
    with pytest.raises(ValueError, match="non-loopback"):
        DicomScpSource(source)


@pytest.mark.parametrize("host", ["localhost.", "[::1]", "10.0.0.1", "0.0.0.0", " 127.0.0.1"])
def test_a_spelling_that_is_not_proven_loopback_is_refused_by_both_http_gates(host: str) -> None:
    """The control: a spelling the shared predicate reads as remote is refused by both HTTP gates."""
    source = Source(type=ConnectorType.HTTP, settings={"host": host, "port": 0})
    with pytest.raises(WiringError, match="POSTed bodies"):
        check_inbound_tls_exposure(source, "ib", allow_insecure_bind=False, posture=_ENFORCING)
    with pytest.raises(WiringError, match="no effective peer control"):
        check_http_intake_auth(source, "ib", posture=_ENFORCING)


def test_the_revocation_refusal_names_no_retired_tier(tmp_path: Path) -> None:
    """#6027 item 1: the refusal keys on the enforcement dial, not a production-PHI tier."""
    source = Source(type=ConnectorType.MLLP, settings=_mtls_settings(tmp_path))
    with pytest.raises(WiringError, match="checks no revocation") as refused:
        check_inbound_revocation(source, "ib", posture=_ENFORCING)
    assert "production-PHI" not in str(refused.value)


# --- #6627 items 2 and 3: the HTTP mtls_subject arm ---------------------------------------------


def _mtls_source(limiter: _IntakeRateLimiter | None = None) -> tuple[HttpSource, bytes]:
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
    src._issuer_index, der, _ = _partner_ca_index_and_leaf()
    src.intake_rate_limiter = limiter
    return src, der


def test_a_listed_sender_is_admitted_when_the_global_arm_is_spent() -> None:
    """Item 3: refusals from other addresses must not lock out a listed certificate."""
    src, der = _mtls_source(_IntakeRateLimiter(per_peer=100, glob=1))
    unlisted = src._authorize_peer_cert(_writer(_peercert("stranger.example"), der), "10.0.0.9")
    assert isinstance(unlisted, HttpRequestError) and unlisted.status == 403
    assert src._authorize_peer_cert(_writer(_peercert("partner.example"), der), "10.0.0.1") is None


def test_a_listed_sender_does_not_exempt_its_address_from_the_global_arm() -> None:
    """A listed certificate is not noted as authenticated, so an unlisted certificate from the same
    address still meets the spent global arm, as the MLLP allowlist reads it."""
    src, der = _mtls_source(_IntakeRateLimiter(per_peer=100, glob=1))
    assert src._authorize_peer_cert(_writer(_peercert("partner.example"), der), "10.0.0.1") is None
    src._authorize_peer_cert(_writer(_peercert("stranger.example"), der), "10.0.0.9")
    same = src._authorize_peer_cert(_writer(_peercert("stranger.example"), der), "10.0.0.1")
    assert isinstance(same, HttpRequestError) and same.status == 429


def test_an_unlisted_sender_still_meets_the_spent_global_arm() -> None:
    """The control: the global arm still bounds refusals from every other address."""
    src, der = _mtls_source(_IntakeRateLimiter(per_peer=100, glob=1))
    src._authorize_peer_cert(_writer(_peercert("stranger.example"), der), "10.0.0.9")
    again = src._authorize_peer_cert(_writer(_peercert("other.example"), der), "10.0.0.8")
    assert isinstance(again, HttpRequestError) and again.status == 429


def test_an_address_that_spent_its_own_arm_is_refused_whatever_it_presents() -> None:
    src, der = _mtls_source(_IntakeRateLimiter(per_peer=1, glob=0))
    src._authorize_peer_cert(_writer(_peercert("stranger.example"), der), "10.0.0.9")
    spent = src._authorize_peer_cert(_writer(_peercert("partner.example"), der), "10.0.0.9")
    assert isinstance(spent, HttpRequestError) and spent.status == 429


def test_a_handshake_not_done_is_an_authentication_failure() -> None:
    """ssl's ``ValueError`` means nothing was verified, so it is the 401 of no certificate, not
    the 403 of a certificate that was read and refused."""
    src, _ = _mtls_source(_IntakeRateLimiter(per_peer=5, glob=0))
    writer = _UnrenderableCertWriter(ValueError("handshake not done yet"))
    refused = src._authorize_peer_cert(writer, "10.0.0.1")  # type: ignore[arg-type]
    assert isinstance(refused, HttpRequestError)
    assert refused.status == 401 and refused.kind == "intake_auth_failed"


def test_a_certificate_ssl_cannot_render_is_a_charged_403() -> None:
    """Item 2: the error must deny through the charged, audited path, never escape."""
    limiter = _IntakeRateLimiter(per_peer=1, glob=0)
    src, _ = _mtls_source(limiter)
    denied = src._authorize_peer_cert(_UnrenderableCertWriter(), "10.0.0.1")  # type: ignore[arg-type]
    assert isinstance(denied, HttpRequestError)
    assert denied.status == 403 and denied.kind == "auth_subject_denied"
    assert not limiter.check_peer("10.0.0.1")  # charged


def test_a_san_that_does_not_decode_is_a_charged_403() -> None:
    """Item 3 of the hold: a ``UnicodeDecodeError`` is a ``ValueError``, but it means a certificate
    was presented and could not be read, so it is the audited 403, not the 401 of no certificate."""
    limiter = _IntakeRateLimiter(per_peer=1, glob=0)
    src, _ = _mtls_source(limiter)
    writer = _UnrenderableCertWriter(
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
    )
    denied = src._authorize_peer_cert(writer, "10.0.0.1")  # type: ignore[arg-type]
    assert isinstance(denied, HttpRequestError)
    assert denied.status == 403 and denied.kind == "auth_subject_denied"
    assert not limiter.check_peer("10.0.0.1")  # charged


def test_an_mtls_subject_listener_refuses_tls_renegotiation(tmp_path: Path) -> None:
    """Item 3: the subject is checked once at accept, so a renegotiation must not swap the
    certificate after it. The control: a bare mTLS listener's context is left as it was."""
    on_dir, off_dir = tmp_path / "on", tmp_path / "off"
    on_dir.mkdir()
    off_dir.mkdir()
    on = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                **_mtls_settings(on_dir),
                "host": "127.0.0.1",
                "intake_auth": "mtls_subject",
                "intake_client_subjects": {PARTNER_CA: ["CN:partner.example"]},
            },
        )
    )
    off = HttpSource(
        Source(type=ConnectorType.HTTP, settings={**_mtls_settings(off_dir), "host": "127.0.0.1"})
    )
    assert on._ssl is not None and off._ssl is not None
    assert on._ssl.options & ssl.OP_NO_RENEGOTIATION
    assert not off._ssl.options & ssl.OP_NO_RENEGOTIATION


# --- #6627 item 7 and added item 1: the MLLP refusal's header echo ---------------------------------


def test_a_codec_that_raises_a_bare_unicode_error_gives_no_echo() -> None:
    assert wiring_runner._header_segment(b"MSH|^~\\&|A|B\rPID|1\r", "undefined") == ""


@pytest.mark.parametrize("codec", ["hex", "base64", "zlib", "rot13", "quopri"])
def test_a_long_header_under_a_non_text_codec_gives_no_echo(codec: str) -> None:
    """An MSH past the scan goes through the incremental decoder, which does not refuse a codec
    that is not a text encoding as bytes.decode does."""
    raw = b"MSH|" + b"A" * wiring_runner._UNLISTED_SENDER_HEADER_SCAN_BYTES
    assert wiring_runner._header_segment(raw, codec) == ""


def test_a_cut_through_a_multibyte_character_keeps_the_echo() -> None:
    """An MSH longer than the scan, cut inside a two-byte character, still echoes its first part."""
    cap = wiring_runner._UNLISTED_SENDER_HEADER_SCAN_BYTES
    head = b"MSH|^~\\&|"
    raw = head + "é".encode() * cap
    if (cap - len(head)) % 2 == 0:
        raw = head + b"x" + "é".encode() * cap
    echo = wiring_runner._header_segment(raw, "utf-8")
    assert echo.startswith("MSH|^~\\&|")
    assert len(echo.encode("utf-8")) == cap - 1


# --- #6774: the record of authenticated peers stays bounded and is pruned as it goes ---------------


def test_the_success_record_never_grows_past_its_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """Full, the record evicts its oldest entry to record a newly authenticated peer, as
    ``origin/main`` always recorded one, so the newest peer is never refused by the global arm."""
    monkeypatch.setattr(wiring_runner, "_INTAKE_SUCCESS_KEEP_MAX", 4)
    limiter = _IntakeRateLimiter(per_peer=100, glob=1)
    for n in range(10):
        limiter.note_success(f"10.0.0.{n}")
    assert list(limiter._succeeded) == [f"10.0.0.{n}" for n in range(6, 10)]
    limiter.charge_failure("attacker")
    assert limiter.check("10.0.0.9")
    assert not limiter.check("10.0.0.0")


def test_a_recorded_peer_is_refreshed_at_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(wiring_runner, "_INTAKE_SUCCESS_KEEP_MAX", 3)
    limiter = _IntakeRateLimiter(per_peer=100, glob=1, clock=lambda: clock[0])
    for peer in ("a", "b", "c"):
        limiter.note_success(peer)
    clock[0] += 30.0
    limiter.note_success("a")
    limiter.note_success("d")  # full: b, the oldest, is evicted
    assert list(limiter._succeeded) == ["c", "a", "d"]
    clock[0] += 31.0  # c has expired; a, refreshed, has not
    limiter.note_success("d")
    assert list(limiter._succeeded) == ["a", "d"]


def test_expired_peers_are_pruned_before_the_cap() -> None:
    clock = [1000.0]
    limiter = _IntakeRateLimiter(per_peer=100, glob=1, window_seconds=60.0, clock=lambda: clock[0])
    limiter.note_success("a")
    limiter.note_success("b")
    clock[0] += 61.0
    limiter.note_success("c")
    assert list(limiter._succeeded) == ["c"]
