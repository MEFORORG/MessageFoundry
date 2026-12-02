# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Sibling refusals name the setting and what it accepts, and quote no part of the value
(BACKLOG #5111).

The text in front of ``://`` is the value's own, so a scheme refusal that printed it printed
whatever the operator put there, a password included (vault BACKLOG #2850). Each case puts a
canary in the scheme position of a value the refusal rejects, and checks the message.
"""

from __future__ import annotations

import ssl
from collections.abc import Callable

import pytest

from messagefoundry.apiclient.client import ApiError, EngineClient
from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import (
    BackupSettings,
    EgressSettings,
    RetentionSettings,
    StoreSettings,
)
from messagefoundry.config.tls_policy import (
    HopPosture,
    active_hop_posture,
    crl_label,
    harden_crl_check,
)
from messagefoundry.transports import build_destination
from messagefoundry.transports.ai_broker import AiBroker
from messagefoundry.transports.fhir import FhirLookupExecutor
from messagefoundry.transports.http_auth import oauth2_cc_provider_from_settings
from messagefoundry.transports.rest import proxy_config_from_settings
from messagefoundry.transports.smart import SmartBackendTokenProvider, token_provider_from_settings
from messagefoundry.urlscreen import setting_must_be

_CANARY = "canary5111"
#: A value whose scheme is the canary: refused by every scheme check, and quoted by the old text.
_URL = f"{_CANARY}://host.example/x"


def test_the_shared_text_names_the_setting_and_what_it_accepts() -> None:
    assert setting_must_be("[x].url", "http or https") == "[x].url must be http or https"


def _refusal(build: Callable[[], object]) -> str:
    with pytest.raises(ValueError) as caught:
        build()
    return str(caught.value)


def _destination(ctype: ConnectorType) -> Callable[[], object]:
    def build() -> object:
        return build_destination(
            Destination(name="OB", type=ctype, settings={"url": _URL}),
            egress=EgressSettings(deny_by_default=False),
        )

    return build


#: ``case id -> (builder, the text the refusal must hold)``. The text is what keeps a case honest:
#: one that failed for another reason cannot pass.
_CASES: dict[str, tuple[Callable[[], object], str]] = {
    "ai-endpoint": (
        lambda: AiBroker(endpoint=_URL, api_key="k", allowed_endpoints=["host.example"]),
        "[ai].endpoint must be https",
    ),
    "rest-url": (
        _destination(ConnectorType.REST),
        "connection 'OB'; REST destination 'url' must be http or https",
    ),
    "soap-url": (
        _destination(ConnectorType.SOAP),
        "connection 'OB'; SOAP destination 'url' must be http or https",
    ),
    "fhir-url": (
        _destination(ConnectorType.FHIR),
        "connection 'OB'; FHIR destination 'url' must be http or https",
    ),
    "dicomweb-url": (
        _destination(ConnectorType.DICOMWEB),
        "connection 'OB'; DICOMweb destination 'url' must be http or https",
    ),
    "fhir-lookup-url": (
        lambda: FhirLookupExecutor(
            {"lk": {"url": _URL}}, egress=EgressSettings(deny_by_default=False)
        ),
        "FhirLookup 'lk' 'url' must be http or https",
    ),
    "smart-token-url": (
        lambda: token_provider_from_settings({"smart_token_url": _URL, "smart_client_id": "c"}),
        "smart_token_url must be http or https",
    ),
    "smart-token-url-names-its-connection": (
        lambda: SmartBackendTokenProvider._check_token_url(_URL, connection="OB"),
        "connection 'OB'; smart_token_url must be http or https",
    ),
    "oauth2-token-url": (
        lambda: oauth2_cc_provider_from_settings(
            {
                "oauth2_token_url": _URL,
                "oauth2_client_id": "c",
                "oauth2_client_secret": "synthetic",  # nosec B105 - a made-up test value
            }
        ),
        "oauth2_token_url must be http or https",
    ),
    "proxy-url": (
        lambda: proxy_config_from_settings(
            {"url": "https://host.example/x", "proxy_url": _URL},
            dest_scheme="https",
            connection="OB",
        ),
        "connection 'OB'; proxy_url must be 'default' or an http(s):// address",
    ),
    "backup-schedule-at": (
        lambda: BackupSettings(schedule_at=_CANARY),
        "[backup].schedule_at must be empty or 'HH:MM'",
    ),
    "backup-snapshot-method": (
        lambda: BackupSettings(snapshot_method=_CANARY),
        "[backup].snapshot_method must be one of",
    ),
    "retention-vacuum-at": (
        lambda: RetentionSettings(vacuum_at=_CANARY),
        "[retention].vacuum_at must be empty or 'HH:MM'",
    ),
    "store-ssl-root-cert": (
        lambda: StoreSettings(ssl_root_cert=_URL),
        "[store].ssl_root_cert must be the path of an existing file",
    ),
}


@pytest.mark.parametrize("case", list(_CASES))
def test_a_refusal_quotes_no_part_of_the_value(case: str) -> None:
    """Mutation: put ``got scheme {scheme!r}`` or ``got {value!r}`` back on any one refusal. Red:
    that case."""
    build, needle = _CASES[case]
    with active_hop_posture(HopPosture(enforcing=True)):
        text = _refusal(build)
    assert needle in text
    assert _CANARY not in text.casefold()


def test_a_crl_that_is_no_file_is_refused_at_build_without_quoting_it() -> None:
    """A value that is not a file has not been shown to be a path, so the build refusal names the
    setting alone. A label for a file that exists still quotes its path.

    Mutation: refuse with ``crl_label`` again. Red: the first assertion."""
    ctx = ssl.create_default_context()
    with pytest.raises(ValueError) as caught:
        harden_crl_check(ctx, _URL, setting="[tls].crl_file")
    assert "[tls].crl_file names a path that does not exist or is not a file" in str(caught.value)
    assert _CANARY not in str(caught.value).casefold()
    assert _CANARY in crl_label(f"/etc/{_CANARY}.pem", "[tls].crl_file")


def test_the_api_client_refuses_a_base_url_scheme_without_quoting_it() -> None:
    """A base URL with no ``//`` reads its user name as the scheme, so quoting the scheme printed
    it.

    Mutation: quote the scheme again. Red: the canary."""
    with pytest.raises(ApiError) as caught:
        EngineClient(f"{_CANARY}:secret@engine.example:8765")
    assert "refusing a base URL with another scheme" in str(caught.value)
    assert _CANARY not in str(caught.value).casefold()
