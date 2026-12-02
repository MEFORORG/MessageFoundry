# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Config/wiring tests for the DICOM connectors (ADR 0025) — the DICOM()/DICOMweb() factories, the binary
content type, the inbound host-rejection + peer-IP allowlist, the generalized non-loopback bind-guard
(check_dimse_tls_exposure), and the fail-closed egress arms (DIMSE→allowed_tcp, DICOMWEB→allowed_http).
These need NO [dicom] extra (they exercise the config layer; pydicom is only imported when the SCP/SCU
actually opens an association), so they run on every CI leg."""

from __future__ import annotations

import ssl

import pytest

from messagefoundry import DICOM, DICOMweb
from messagefoundry.config.models import ConnectorType, ContentType, Destination, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import WiringError, build_inbound_connection
from messagefoundry.pipeline.wiring_runner import check_dimse_tls_exposure
from messagefoundry.transports import build_destination
from messagefoundry.transports.egress import _allowlist_for, check_egress_allowed


def _dimse_source(host: str, *, tls: bool = False) -> Source:
    return Source(
        type=ConnectorType.DIMSE, settings={"ae_title": "MEFOR_SCP", "host": host, "tls": tls}
    )


def _dimse_dest(host: str, port: int = 104) -> Destination:
    return Destination(
        name="OB", type=ConnectorType.DIMSE, settings={"ae_title": "X", "host": host, "port": port}
    )


def _dicomweb_dest(url: str) -> Destination:
    return Destination(
        name="OB_DCMWEB", type=ConnectorType.DICOMWEB, settings=DICOMweb(url=url).settings
    )


# --- factory + content type --------------------------------------------------


def test_dicom_factory_builds_dimse_spec() -> None:
    spec = DICOM(ae_title="MEFOR_SCP", port=11112, calling_ae_allowlist=["MODALITY1"])
    assert spec.type is ConnectorType.DIMSE
    assert spec.settings["ae_title"] == "MEFOR_SCP"
    assert spec.settings["port"] == 11112
    assert spec.settings["calling_ae_allowlist"] == ["MODALITY1"]
    # No cap written when none is given: each role applies its own default, which
    # tests/test_dicom_scu_abort_bound.py pins for both (vault BACKLOG #4908).
    assert "max_object_bytes" not in spec.settings


def test_content_type_dicom_is_binary() -> None:
    assert ContentType.DICOM.is_binary is True
    assert ContentType("dicom") is ContentType.DICOM


# --- inbound wiring guards ---------------------------------------------------


def test_dicom_inbound_rejects_author_host() -> None:
    # The bind interface is a service setting ([inbound].bind_host); an author host is refused, and the
    # message names the DICOM() factory (not the DIMSE connector kind).
    with pytest.raises(WiringError) as exc:
        build_inbound_connection(
            "IB_DCM",
            # 192.0.2.10 = RFC 5737 TEST-NET-1, a non-routable documentation IP
            DICOM(ae_title="MEFOR_SCP", host="192.0.2.10"),
            router="R",
            content_type="dicom",
        )
    assert "DICOM(port=...)" in str(exc.value)


def test_dicom_inbound_rejects_strict_validation() -> None:
    with pytest.raises(WiringError):
        build_inbound_connection(
            "IB_DCM", DICOM(ae_title="MEFOR_SCP"), router="R", content_type="dicom", strict=True
        )


@pytest.mark.parametrize(
    "content_type",
    [ct for ct in ContentType if not ct.is_binary],
    ids=lambda ct: ct.value,
)
def test_dicom_inbound_refuses_a_text_content_type(content_type: ContentType) -> None:
    """BACKLOG #5102, the Lander's hold on engine PR 2787: a text ``content_type`` decodes each
    object as text, and a Part-10 object never decodes cleanly (binary lengths and NUL bytes), so
    the SCP would refuse every object it receives. The default ``hl7v2`` is one of them, so an
    inbound that forgets the type is refused too. Refused at build, naming the connection."""
    with pytest.raises(WiringError) as exc:
        build_inbound_connection(
            "IB_DCM", DICOM(ae_title="MEFOR_SCP"), router="R", content_type=content_type
        )
    message = str(exc.value)
    assert "'IB_DCM'" in message
    assert repr(content_type.value) in message
    assert 'content_type="dicom"' in message


@pytest.mark.parametrize("content_type", [ContentType.DICOM, ContentType.BINARY])
def test_dicom_inbound_accepts_a_binary_content_type(content_type: ContentType) -> None:
    # Positive control for the refusal above: both binary types are base64-carried, never decoded.
    ic = build_inbound_connection(
        "IB_DCM", DICOM(ae_title="MEFOR_SCP"), router="R", content_type=content_type
    )
    assert ic.content_type is content_type


def test_dicom_inbound_accepts_peer_ip_allowlist() -> None:
    ic = build_inbound_connection(
        "IB_DCM",
        DICOM(ae_title="MEFOR_SCP"),
        router="R",
        content_type="dicom",
        source_ip_allowlist=["10.0.0.0/8", "127.0.0.1"],
    )
    assert ic.content_type is ContentType.DICOM
    assert ic.source_ip_allowlist is not None
    assert tuple(ic.source_ip_allowlist) == ("10.0.0.0/8", "127.0.0.1")


# --- bind-guard: non-loopback cleartext SCP refused (ADR 0025 §9) ------------


def test_bind_guard_refuses_non_loopback_cleartext_scp() -> None:
    with pytest.raises(WiringError):
        check_dimse_tls_exposure(_dimse_source("0.0.0.0"), "IB", allow_insecure_bind=False)


def test_bind_guard_allows_loopback_and_tls_and_escape() -> None:
    check_dimse_tls_exposure(
        _dimse_source("127.0.0.1"), "IB", allow_insecure_bind=False
    )  # loopback
    check_dimse_tls_exposure(_dimse_source("0.0.0.0", tls=True), "IB", allow_insecure_bind=False)
    check_dimse_tls_exposure(_dimse_source("0.0.0.0"), "IB", allow_insecure_bind=True)  # warns, ok


def test_bind_guard_is_noop_for_non_dimse() -> None:
    # The DIMSE guard must not fire on an MLLP source (the MLLP guard handles that one).
    mllp = Source(type=ConnectorType.MLLP, settings={"host": "0.0.0.0"})
    check_dimse_tls_exposure(mllp, "IB", allow_insecure_bind=False)  # no raise


# --- egress arm: DIMSE shares the raw-TCP allowlist -------------------------


def test_allowlist_for_dimse_is_allowed_tcp() -> None:
    egress = EgressSettings(allowed_tcp=["10.0.0.5:104"])
    assert _allowlist_for(ConnectorType.DIMSE, egress) is egress.allowed_tcp


def test_dimse_egress_allows_listed_and_refuses_unlisted() -> None:
    egress = EgressSettings(allowed_tcp=["pacs.partner.org:104", "10.0.0.5"])
    check_egress_allowed(_dimse_dest("pacs.partner.org", 104), egress)  # exact host:port
    check_egress_allowed(_dimse_dest("10.0.0.5", 4242), egress)  # host-only entry → any port
    with pytest.raises(WiringError):
        check_egress_allowed(_dimse_dest("evil.example", 104), egress)


def test_dimse_egress_deny_by_default_refuses_unlisted_transport() -> None:
    egress = EgressSettings(deny_by_default=True)  # no allowed_tcp → DIMSE refused fail-closed
    with pytest.raises(WiringError):
        check_egress_allowed(_dimse_dest("pacs.partner.org", 104), egress)


# --- outbound DIMSE SCU now builds (Phase 2 registered the destination) ------


def test_outbound_dimse_scu_builds() -> None:
    # Before Phase 2 an outbound DICOM connection raised (no destination registered); now it builds.
    from messagefoundry.transports.dicom import DicomScuDestination

    dest = build_destination(
        Destination(
            name="OB_SCU",
            type=ConnectorType.DIMSE,
            settings=DICOM(
                ae_title="MEFOR", host="127.0.0.1", port=11112, called_ae_title="PACS"
            ).settings,
        ),
        egress=EgressSettings(deny_by_default=False),
    )  # loopback: an unstamped off-box cleartext hop is refused (BACKLOG #4527)
    assert isinstance(dest, DicomScuDestination)


def test_outbound_dimse_scu_requires_host() -> None:
    # The SCU dials out, so a host is mandatory (an inbound SCP omits it — bind_host is service-side).
    with pytest.raises(ValueError, match="requires a 'host'"):
        build_destination(
            Destination(
                name="OB_SCU", type=ConnectorType.DIMSE, settings=DICOM(ae_title="MEFOR").settings
            ),
            egress=EgressSettings(deny_by_default=False),
        )


# --- DICOMweb (STOW-RS) factory + HTTP egress arm ----------------------------


def test_dicomweb_factory_builds_spec() -> None:
    spec = DICOMweb(url="https://pacs.example.org/dicom-web", study_uid="1.2.3")
    assert spec.type is ConnectorType.DICOMWEB
    assert (
        spec.settings["url"] == "https://pacs.example.org/dicom-web"
    )  # stored under "url" for the gate
    assert spec.settings["study_uid"] == "1.2.3"


def test_allowlist_for_dicomweb_is_allowed_http() -> None:
    egress = EgressSettings(allowed_http=["pacs.example.org"])
    assert _allowlist_for(ConnectorType.DICOMWEB, egress) is egress.allowed_http


def test_dicomweb_egress_allows_listed_and_refuses_unlisted() -> None:
    egress = EgressSettings(allowed_http=["pacs.partner.org"])
    check_egress_allowed(_dicomweb_dest("https://pacs.partner.org/dicom-web"), egress)
    with pytest.raises(WiringError):
        check_egress_allowed(_dicomweb_dest("https://evil.example/dicom-web"), egress)


def test_dicomweb_egress_deny_by_default_refuses_unlisted_transport() -> None:
    egress = EgressSettings(deny_by_default=True)  # no allowed_http → DICOMWEB refused fail-closed
    with pytest.raises(WiringError):
        check_egress_allowed(_dicomweb_dest("https://pacs.partner.org/dicom-web"), egress)


# --- SCU client TLS context (no [dicom] extra needed — pure ssl) -------------


def test_scu_tls_context_loads_system_trust_store() -> None:
    # tls=true with NO tls_ca_file must load the OS trust store (a bare SSLContext would be empty and
    # reject every server cert); verification stays fail-closed (hostname + CERT_REQUIRED).
    from messagefoundry.transports.dicom import _client_ssl_context

    ctx = _client_ssl_context({"tls": True})
    assert ctx is not None
    assert ctx.cert_store_stats()["x509_ca"] > 0  # system CAs loaded
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_scu_tls_off_returns_none() -> None:
    from messagefoundry.transports.dicom import _client_ssl_context

    assert _client_ssl_context({"tls": False}) is None
