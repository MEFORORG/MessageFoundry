# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The FTPS context builder's three claims under BACKLOG #6102, each adjudicated on its own.

1. An omitted host does NOT select the loopback trust relaxation: ``is_loopback_hop_host("")`` is
   False since BACKLOG #5512, so the hop takes the internal anchor and the CRL like any off-box hop.
   Not a defect at this tree; the test pins it, with ``localhost`` as the control that shows the
   instrument sees the relaxation where it does apply.
2. An unreadable CA file with no trust policy is a named refusal, not a raw ``OSError``: the anchor
   load raises ``CaFileUnreadable`` (an ``OSError`` and a ``ValueError``) naming the setting and the
   connection, since vault BACKLOG #2370. Not a defect at this tree; the test pins it.
3. A connection-level ``tls_ciphers`` WAS ignored: the builder narrowed to the approved default
   whatever the setting said. It now goes through ``apply_connection_tls_ciphers``, as the MLLP and
   DICOM builders do, so a set value is validated by the shared policy and applied.
"""

from __future__ import annotations

import logging
import re
import ssl
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.tls_policy import (
    TrustAnchor,
    TrustAnchorPolicy,
    narrow_to_approved_suites,
)
from messagefoundry.config.wiring import Ftp
from messagefoundry.transports import remotefile
from messagefoundry.transports.remotefile import (
    RemoteFileDestination,
    RemoteFileSource,
    _ftps_ssl_context,
)

#: Two approved suites, strictly narrower than the approved default (as tests/test_connection_tls_ciphers.py).
NARROW = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"


def _suites(ctx: ssl.SSLContext) -> set[str]:
    return {c["name"] for c in ctx.get_ciphers()}


def _tls12(ctx: ssl.SSLContext) -> set[str]:
    # set_ciphers governs TLS 1.2 and below; TLS 1.3 suites are configured apart, so compare these.
    return {c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2"}


# --- claim 1: an omitted host is not loopback ----------------------------------------------------


@pytest.mark.parametrize(
    ("settings", "loopback"),
    [
        pytest.param({}, False, id="host-key-absent"),
        pytest.param({"host": ""}, False, id="host-empty"),
        # Control: the instrument does see the relaxation where it applies.
        pytest.param({"host": "localhost"}, True, id="control-localhost"),
    ],
)
def test_an_omitted_host_never_selects_the_loopback_trust_relaxation(
    monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any], loopback: bool
) -> None:
    seen: list[TrustAnchor] = []

    def _record(anchor: TrustAnchor) -> ssl.SSLContext:
        seen.append(anchor)
        return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    monkeypatch.setattr(remotefile, "build_verifying_client_context", _record)
    policy = TrustAnchorPolicy(
        internal_ca_file="internal-ca.pem", mode="pinned", crl_file="crl.pem"
    )
    _ftps_ssl_context(settings, trust_anchor_policy=policy)
    (anchor,) = seen
    if loopback:
        assert (anchor.cafile, anchor.crl_file) == (None, None)
    else:
        # The internal anchor and the CRL, as on any off-box hop.
        assert (anchor.cafile, anchor.crl_file) == ("internal-ca.pem", "crl.pem")
        assert anchor.load_system_roots is False


# --- claim 2: an unreadable CA file is a named refusal -------------------------------------------


def test_an_unreadable_ca_file_without_a_trust_policy_is_a_named_refusal(tmp_path: Path) -> None:
    missing = tmp_path / "missing-ca.pem"
    with pytest.raises(ValueError) as info:
        _ftps_ssl_context(
            {"host": "ftps.example.invalid", "tls_ca_file": str(missing)}, name="OB_FTPS"
        )
    message = str(info.value)
    assert "tls_ca_file of connection 'OB_FTPS'" in message
    assert "cannot be read" in message
    # The path is withheld, as the anchor load withholds it. The file name is checked, not the
    # path, so a leak in any rendering of the path (repr, forward slashes) is still seen.
    assert missing.name not in message


# --- claim 3: a connection-level tls_ciphers is honoured -----------------------------------------


@pytest.fixture
def _verify_off_permitted(monkeypatch: pytest.MonkeyPatch) -> None:
    # The verify-off arm needs the clamped escape; grant it here so the arm can be built at all.
    monkeypatch.setattr(remotefile, "weakened_tls_escape_permitted_here", lambda: True)


@pytest.mark.parametrize("verify", [True, False], ids=["verify-on", "verify-off"])
def test_a_connection_tls_ciphers_narrows_the_ftps_suite_list(
    request: pytest.FixtureRequest, verify: bool
) -> None:
    if not verify:
        request.getfixturevalue("_verify_off_permitted")
    base = {"host": "ftps.example.invalid", "tls_verify": verify}
    unset = _tls12(_ftps_ssl_context(base))
    narrowed = _tls12(_ftps_ssl_context({**base, "tls_ciphers": NARROW}))
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.set_ciphers(NARROW)
    assert narrowed, "resolved to no TLS 1.2 suite: the comparison is vacuous"
    assert narrowed == _tls12(probe)
    assert narrowed < unset, "setting tls_ciphers did not narrow the suite list"


_REFUSED = [
    pytest.param("AES256-SHA:@SECLEVEL=0", id="static-rsa"),
    pytest.param("ECDHE-RSA-AES256-SHA384", id="not-approved-cbc"),
    pytest.param("this-is-not-a-cipher-string", id="unparseable"),
    # Approved names only, so only the directive refusal can see it (BACKLOG #2106).
    pytest.param(f"{NARROW}:@SECLEVEL=0", id="directive-after-approved-suites"),
]


@pytest.mark.parametrize("spec", _REFUSED)
def test_a_tls_ciphers_the_shared_policy_refuses_is_refused_on_ftps(spec: str) -> None:
    with pytest.raises(ValueError, match=re.escape("remote-file (FTPS) connection")) as info:
        _ftps_ssl_context({"host": "ftps.example.invalid", "tls_ciphers": spec}, name="OB_FTPS")
    message = str(info.value)
    assert "tls_ciphers rejected" in message
    assert "OB_FTPS" in message  # the connection is named, so an operator knows which to fix


@pytest.mark.usefixtures("_verify_off_permitted")
def test_the_verify_off_arm_refuses_a_bad_tls_ciphers_too() -> None:
    with pytest.raises(ValueError, match="tls_ciphers rejected"):
        _ftps_ssl_context(
            {"host": "ftps.example.invalid", "tls_verify": False, "tls_ciphers": "AES256-SHA"}
        )


@pytest.mark.parametrize("direction", ["outbound", "inbound"])
def test_the_ftps_connector_build_fails_on_a_refused_tls_ciphers(direction: str) -> None:
    settings = {**Ftp(host="ftps.example.invalid", remote_dir="/in", tls=True).settings}
    settings["tls_ciphers"] = "ECDHE-RSA-AES256-SHA384"
    with pytest.raises(ValueError, match="tls_ciphers rejected") as info:
        if direction == "outbound":
            RemoteFileDestination(
                Destination(name="FTPS_HOP", type=ConnectorType.REMOTEFILE, settings=settings)
            )
        else:
            RemoteFileSource(
                Source(name="FTPS_HOP", type=ConnectorType.REMOTEFILE, settings=settings)
            )
    assert "FTPS_HOP" in str(info.value)


def test_unset_tls_ciphers_still_narrows_to_the_approved_default() -> None:
    reference = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    narrow_to_approved_suites(reference)
    assert _suites(_ftps_ssl_context({"host": "ftps.example.invalid"})) == _suites(reference)


# --- the order: assert last, every loosening WARNING after every refusal -------------------------
#: The opening of each loosening WARNING the FTPS context can log. Only these are counted, so an
#: unrelated once-per-process WARNING (a kex-group pin or signature-algorithm note) neither reds
#: the negative arm nor satisfies the control.
_LOOSENING_MARKERS = (
    "TLS hostname checking is OFF",
    "TLS certificate verification is DISABLED",
    "TLS certificate expiry validation is RELAXED",
)


def _loosenings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if any(marker in r.getMessage() for marker in _LOOSENING_MARKERS)
    ]


def test_the_cipher_assertion_runs_after_the_cert_chain_load_and_the_verify_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``tls_policy.apply_connection_tls_ciphers`` states the seams' contract: narrow first, assert
    last, on the context the hop will use. Patched in remotefile's namespace, where the names are
    bound at import."""
    calls: list[str] = []

    def _record(attr: str, *, call_real: bool) -> None:
        real = getattr(remotefile, attr)

        def _wrapper(*args: Any, **kwargs: Any) -> Any:
            calls.append(attr)
            return real(*args, **kwargs) if call_real else None

        monkeypatch.setattr(remotefile, attr, _wrapper)

    # The chain load is recorded, not run, so the test needs no certificate on disk.
    _record("load_connection_cert_chain", call_real=False)
    for attr in ("harden_verify_flags", "apply_connection_tls_ciphers", "harden_cipher_suites"):
        _record(attr, call_real=True)
    _ftps_ssl_context(
        {"host": "ftps.example.invalid", "tls_cert_file": "client.pem", "tls_key_file": "k.pem"}
    )
    assert calls == [
        "load_connection_cert_chain",
        "harden_verify_flags",
        "apply_connection_tls_ciphers",
        "harden_cipher_suites",
    ]


@pytest.mark.parametrize(
    "loosening",
    [
        pytest.param({"tls_check_hostname": False}, id="hostname-check-off"),
        pytest.param({"tls_verify": False}, id="verify-off"),
        pytest.param({"tls_allow_expired": True}, id="expiry-relaxed"),
    ],
)
@pytest.mark.usefixtures("_verify_off_permitted")
def test_no_loosening_warning_is_logged_before_a_cipher_refusal(
    caplog: pytest.LogCaptureFixture, loosening: dict[str, Any]
) -> None:
    """A build refused for its cipher string records no loosening that never took effect."""
    settings = {"host": "ftps.example.invalid", **loosening}
    with (
        caplog.at_level(logging.WARNING),
        pytest.raises(ValueError, match="tls_ciphers rejected"),
    ):
        _ftps_ssl_context({**settings, "tls_ciphers": "AES256-SHA"}, name="OB_FTPS")
    assert _loosenings(caplog) == []
    # Control: the same settings with no cipher string do log the loosening.
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        _ftps_ssl_context(settings, name="OB_FTPS")
    assert len(_loosenings(caplog)) == 1


@pytest.mark.parametrize(
    "loosening",
    [
        pytest.param({"tls_check_hostname": False}, id="hostname-check-off"),
        pytest.param({"tls_verify": False}, id="verify-off"),
    ],
)
@pytest.mark.usefixtures("_verify_off_permitted")
def test_no_loosening_warning_is_logged_before_a_cert_chain_refusal(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, loosening: dict[str, Any]
) -> None:
    """The chain load is patched to refuse with a marker, so the refusal the test sees is that load
    and no earlier step."""

    class _ChainRefused(ValueError):
        pass

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise _ChainRefused("chain load refused")

    settings = {"host": "ftps.example.invalid", "tls_cert_file": "client.pem", **loosening}
    monkeypatch.setattr(remotefile, "load_connection_cert_chain", _refuse)
    with caplog.at_level(logging.WARNING), pytest.raises(_ChainRefused):
        _ftps_ssl_context(settings, name="OB_FTPS")
    assert _loosenings(caplog) == []
    # Control: with a chain load that succeeds, the same settings log the loosening.
    monkeypatch.setattr(remotefile, "load_connection_cert_chain", lambda *_a, **_k: None)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        _ftps_ssl_context(settings, name="OB_FTPS")
    assert len(_loosenings(caplog)) == 1
