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
from tests.test_connection_tls_ciphers import NARROW


def _suites(ctx: ssl.SSLContext) -> set[str]:
    return {c["name"] for c in ctx.get_ciphers()}


def _tls12(ctx: ssl.SSLContext) -> set[str]:
    # set_ciphers governs TLS 1.2 and below; TLS 1.3 suites are configured apart, so compare every
    # suite but those. A suite OpenSSL tags TLSv1 or SSLv3 is kept, so a stray CBC-SHA1 suite shows.
    return {c["name"] for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"}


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


# --- order: the build's steps in sequence, and no loosening is logged before a refusal ------------


def _record_calls(monkeypatch: pytest.MonkeyPatch, calls: list[str], *names: str) -> None:
    # Patched in remotefile's namespace, where the builder binds the names at import.
    for fn_name in names:
        real = getattr(remotefile, fn_name)

        def _wrap(*args: Any, _real: Any = real, _name: str = fn_name, **kwargs: Any) -> Any:
            calls.append(_name)
            return _real(*args, **kwargs)

        monkeypatch.setattr(remotefile, fn_name, _wrap)


@pytest.mark.parametrize("verify", [True, False], ids=["verify-on", "verify-off"])
def test_the_suite_assertion_runs_after_the_cert_chain_and_the_verify_flags(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, verify: bool
) -> None:
    """The order of the context build (BACKLOG #6102). The suite assertion runs after
    ``set_ciphers``, the client certificate load, ``harden_verify_flags`` and
    ``harden_kex_groups``. It is not last: ``relax_verify_expiry`` changes the verify flags after
    it, on the verify path only, and never touches the suites the assertion reads."""
    if not verify:
        request.getfixturevalue("_verify_off_permitted")
    calls: list[str] = []
    _record_calls(
        monkeypatch,
        calls,
        "harden_verify_flags",
        "harden_kex_groups",
        "apply_connection_tls_ciphers",
        "harden_cipher_suites",
        "relax_verify_expiry",
    )
    # The chain load itself needs real files; recording the call is what this test measures.
    monkeypatch.setattr(
        remotefile, "load_connection_cert_chain", lambda *a, **k: calls.append("cert_chain")
    )
    _ftps_ssl_context(
        {
            "host": "ftps.example.invalid",
            "tls_verify": verify,
            "tls_cert_file": "client.pem",
            # Set on both arms: the verify-off arm must not relax anything.
            "tls_allow_expired": True,
        }
    )
    expected = ["cert_chain"]
    if verify:
        expected.append("harden_verify_flags")
    expected += ["harden_kex_groups", "apply_connection_tls_ciphers", "harden_cipher_suites"]
    if verify:
        expected.append("relax_verify_expiry")
    assert calls == expected


#: Text that marks each loosening WARNING this builder can log: hostname off, verify off, expiry
#: relaxed. Matched by text, so an unrelated WARNING in the same build cannot fail the test.
_LOOSENINGS = ("hostname checking is OFF", "verification is DISABLED", "RELAXED")


def _loosenings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if any(mark in r.getMessage() for mark in _LOOSENINGS)
    ]


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param({"tls_check_hostname": False}, id="hostname-off"),
        pytest.param({"tls_allow_expired": True}, id="allow-expired"),
        pytest.param({"tls_verify": False}, id="verify-off"),
    ],
)
@pytest.mark.parametrize("refusal", ["cert-chain", "suites", "suite-assertion"])
@pytest.mark.usefixtures("_verify_off_permitted")
def test_no_loosening_warning_is_logged_before_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    settings: dict[str, Any],
    refusal: str,
) -> None:
    """A context build that is refused records no loosening that never took effect (BACKLOG
    #6102). This is the context builder's order; a connector constructor may still refuse after
    the context is built."""
    full = {"host": "ftps.example.invalid", **settings}
    with caplog.at_level(logging.WARNING):
        _ftps_ssl_context(full, name="OB_FTPS")
    assert _loosenings(caplog), "control: these settings log a loosening when the build succeeds"
    caplog.clear()

    if refusal == "cert-chain":

        def _refuse(*_a: Any, **_k: Any) -> None:
            raise ValueError("cert chain refused")

        monkeypatch.setattr(remotefile, "load_connection_cert_chain", _refuse)
        full["tls_cert_file"] = "client.pem"
        expected = "cert chain refused"
    elif refusal == "suites":
        full["tls_ciphers"] = "AES256-SHA"
        expected = "tls_ciphers rejected"
    else:
        # A refusal raised by the assertion itself, past the validator (for example a lowered
        # security level on the client shape), so its place in the order is pinned too.
        def _refuse_suites(*_a: Any, **_k: Any) -> None:
            raise ValueError("suite assertion refused")

        monkeypatch.setattr(remotefile, "harden_cipher_suites", _refuse_suites)
        expected = "suite assertion refused"
    with caplog.at_level(logging.WARNING), pytest.raises(ValueError, match=expected):
        _ftps_ssl_context(full, name="OB_FTPS")
    assert not _loosenings(caplog)
