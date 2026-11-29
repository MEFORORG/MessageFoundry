# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A FhirLookup's SMART token hop behind a Digest web proxy is refused before the proxy
credential's crossing is recorded (BACKLOG #5911, vault #8299 item 5).

Callers that set ``builds_token_hop``, which ``rest.proxy_auth_handler_from_settings``'s
docstring names, already ran this refusal early. The lookup did not: it met the same refusal only when its SMART provider was built, after
``egress_route_from_settings`` had judged the proxy credential's hop and logged an accepted
crossing for a lookup that never builds. Every key below is synthetic; nothing is dialled.

The refusal runs in the build loop, so a lookup built before the refused one can still leave its
own crossing record: that is the #5529 residual vault #8299 item 7 holds, not pinned here.
"""

from __future__ import annotations

import urllib.request
from collections.abc import Iterator

import pytest

from messagefoundry.config.tls_policy import HopPosture, active_hop_posture
from messagefoundry.transports.fhir import FhirLookupExecutor
from messagefoundry.transports.smart import SmartAuthError
from tests._egress_policy import permitting

_DIGEST_PROXY_REFUSED = "token endpoint is https and its web proxy is set up for Digest"
_CROSSING = "web-proxy credential over cleartext http"
_PROXY_SECRET = "ZZPROXYSECRET5911"


@pytest.fixture
def no_bypass(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin urllib's ``proxy_bypass`` off: on Windows it reads the registry's override list."""
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: False)
    yield


@pytest.fixture(scope="module")
def ec_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _lookup(auth: str, ec_pem: str, **extra: object) -> FhirLookupExecutor:
    # A loopback read hop, so the cleartext-bearer refusal (#8299 item 4) does not fire first,
    # and an off-box proxy, so its credential's hop is judged and, when accepted, recorded.
    settings: dict[str, object] = {
        "url": "http://127.0.0.1:9/fhir",
        "proxy_url": "http://10.0.0.9:3128",
        "proxy_user": "pu",
        "proxy_password": _PROXY_SECRET,
        "proxy_auth_type": auth,
        "cleartext_accepted": True,
        "cleartext_reason": "test peer has no TLS",
        "smart_token_url": "https://auth.partner.invalid/token",
        "smart_client_id": "cid",
        "smart_private_key": ec_pem,
        "smart_algorithm": "ES256",
        "smart_scope": "system/*.rs",
        **extra,
    }
    with active_hop_posture(HopPosture(enforcing=False)):
        return FhirLookupExecutor({"epic": settings}, egress=permitting(settings))


def _crossings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if _CROSSING in r.getMessage()]


@pytest.mark.usefixtures("no_bypass")
def test_a_smart_lookup_behind_a_digest_proxy_leaves_no_crossing_record(
    caplog: pytest.LogCaptureFixture, ec_pem: str
) -> None:
    """RED when: the refusal runs only at the SMART provider's build, after the proxy credential's
    accepted crossing was logged."""
    with caplog.at_level("INFO"), pytest.raises(SmartAuthError, match=_DIGEST_PROXY_REFUSED) as ei:
        _lookup("digest", ec_pem)
    assert _crossings(caplog) == []
    assert _PROXY_SECRET not in str(ei.value) and _PROXY_SECRET not in caplog.text


@pytest.mark.usefixtures("no_bypass")
def test_a_smart_lookup_behind_a_basic_proxy_builds_and_records_its_crossing(
    caplog: pytest.LogCaptureFixture, ec_pem: str
) -> None:
    """THE CONTROL: the same lookup with a Basic proxy credential builds, and its accepted
    crossing is recorded, so the empty result above is not a deaf instrument."""
    with caplog.at_level("INFO"):
        ex = _lookup("basic", ec_pem)
    assert ex._token["epic"] is not None
    assert _crossings(caplog)


@pytest.mark.usefixtures("no_bypass")
def test_a_smart_lookup_whose_token_host_the_proxy_bypasses_builds(ec_pem: str) -> None:
    """A token host on ``proxy_no_proxy`` never meets the proxy's CONNECT, so Digest is not
    refused for it, as the outbound's early refusal reads it."""
    ex = _lookup("digest", ec_pem, proxy_no_proxy="auth.partner.invalid")
    assert ex._token["epic"] is not None


@pytest.mark.usefixtures("no_bypass")
def test_oauth2_settings_beside_smart_do_not_skip_the_early_refusal(
    caplog: pytest.LogCaptureFixture, ec_pem: str
) -> None:
    """A lookup builds SMART only, so OAuth2 settings beside it name no provider it builds; the
    early refusal still reads the SMART token hop rather than giving up on both providers."""
    oauth2 = {
        "oauth2_enabled": True,
        "oauth2_token_url": "https://auth.partner.invalid/oauth",
        "oauth2_client_id": "cid",
        "oauth2_client_secret": "s3cr3t",
    }
    with caplog.at_level("INFO"), pytest.raises(SmartAuthError, match=_DIGEST_PROXY_REFUSED):
        _lookup("digest", ec_pem, **oauth2)
    assert _crossings(caplog) == []
