# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5959 added item 1: each token hop refuses a zero, negative, non-finite or oversized timeout
when it is built, through its settings reader and when it is constructed directly. Also #5959's
expiry skew: each hop refuses a negative or non-finite ``expiry_skew_seconds`` the same way.

Beside the settings-reader and OAuth2 cases in ``tests/test_cap_setting_spellings.py``, this pins
at least the SMART provider built directly, a non-finite timeout on either provider built directly,
and an infinity on the SMART settings reader."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.transports.base import MAX_REQUEST_TIMEOUT_SECONDS
from messagefoundry.transports.http_auth import (
    HttpAuthError,
    OAuth2ClientCredentialsProvider,
    oauth2_cc_provider_from_settings,
)
from messagefoundry.transports.smart import (
    SmartAuthError,
    SmartBackendTokenProvider,
    token_provider_from_settings,
)

_TOKEN_URL = "https://auth.example.com/token"

#: Each would build a provider whose every token request then failed: urllib reads a zero timeout
#: as a non-blocking socket and refuses a negative one, socket.settimeout raises on nan (ValueError)
#: and on an infinity (OverflowError), and Windows raises OverflowError on any finite timeout above
#: 2147483.647 seconds, as every platform does on one above about 9.2e9.
_BAD = [
    pytest.param(0, id="zero"),
    pytest.param(-1.5, id="negative"),
    pytest.param(math.nan, id="nan"),
    pytest.param(math.inf, id="inf"),
    pytest.param(-math.inf, id="-inf"),
    pytest.param(3e6, id="above-windows-bound"),
    pytest.param(1e10, id="above-every-bound"),
]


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


def _smart(ec_pem: str, timeout: float) -> SmartBackendTokenProvider:
    return SmartBackendTokenProvider(
        token_url=_TOKEN_URL,
        client_id="cid",
        private_key=ec_pem,
        algorithm=SignatureAlgorithm.ES256,
        timeout_seconds=timeout,
    )


def _oauth2(ec_pem: str, timeout: float) -> OAuth2ClientCredentialsProvider:
    del ec_pem
    return OAuth2ClientCredentialsProvider(
        token_url=_TOKEN_URL, client_id="c", client_secret="s", timeout_seconds=timeout
    )


_HOPS = [
    pytest.param(_smart, SmartAuthError, "SMART", id="smart"),
    pytest.param(_oauth2, HttpAuthError, "OAuth2", id="oauth2"),
]


@pytest.mark.parametrize(("build", "error", "label"), _HOPS)
@pytest.mark.parametrize("bad", _BAD)
def test_a_token_hop_built_directly_refuses_a_bad_timeout(
    ec_pem: str,
    build: Callable[[str, float], Any],
    error: type[Exception],
    label: str,
    bad: float,
) -> None:
    match = rf"^{label} token endpoint timeout_seconds .*\(value withheld"
    with pytest.raises(error, match=match) as ei:
        build(ec_pem, bad)
    # The value's repr is absent, and the refusal is raised outside the except block, so no
    # chained exception carries it either.
    assert not re.search(rf"(?<![\w-]){re.escape(repr(bad))}(?!\w)", str(ei.value))
    assert ei.value.__cause__ is None and ei.value.__context__ is None


@pytest.mark.parametrize("build", [_smart, _oauth2], ids=["smart", "oauth2"])
@pytest.mark.parametrize("good", [0.5, 30.0, MAX_REQUEST_TIMEOUT_SECONDS])
def test_control_a_positive_timeout_builds_each_token_hop(
    ec_pem: str, build: Callable[[str, float], Any], good: float
) -> None:
    assert build(ec_pem, good).timeout_seconds == good


_SMART_SETTINGS = {
    "smart_token_url": _TOKEN_URL,
    "smart_client_id": "cid",
    "smart_algorithm": "ES256",
}


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(math.inf, id="float-inf"),
        pytest.param("inf", id="text-inf"),
        pytest.param("-inf", id="text-neg-inf"),
    ],
)
def test_the_smart_settings_reader_refuses_an_infinite_timeout(bad: Any) -> None:
    # A pin rather than a red: float_setting refused these before #5959 (BACKLOG #3432). Zero and
    # negatives on this reader are pinned in tests/test_cap_setting_spellings.py. The reader checks
    # the timeout before it loads the key, so no real key is needed here.
    settings = {**_SMART_SETTINGS, "smart_private_key": "unused", "smart_timeout_seconds": bad}
    with pytest.raises(ValueError, match=r"^SMART smart_timeout_seconds .*\(value withheld") as ei:
        token_provider_from_settings(settings)
    assert not re.search(rf"(?<![\w-]){re.escape(str(bad))}(?!\w)", str(ei.value))
    assert ei.value.__cause__ is None and ei.value.__context__ is None


@pytest.mark.parametrize("good", [0.5, MAX_REQUEST_TIMEOUT_SECONDS])
def test_control_the_smart_settings_reader_builds_a_positive_timeout(
    ec_pem: str, good: float
) -> None:
    settings = {**_SMART_SETTINGS, "smart_private_key": ec_pem, "smart_timeout_seconds": good}
    provider = token_provider_from_settings(settings)
    assert provider is not None and provider.timeout_seconds == good


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        pytest.param("smart_timeout_seconds", 3e6, id="timeout"),
        pytest.param("smart_expiry_skew_seconds", -1, id="skew"),
    ],
)
def test_the_fhir_lookup_preflight_refuses_a_bad_smart_timing(key: str, bad: float) -> None:
    """BACKLOG #5959: the FhirLookup executor runs ``refuse_unusable_smart_settings`` for every
    lookup before any lookup reaches a hop gate, so a bad timing on one lookup is refused before
    another records a crossing."""
    from messagefoundry.transports.smart import refuse_unusable_smart_settings

    settings = {**_SMART_SETTINGS, "smart_private_key": "unused", key: bad}
    with pytest.raises(ValueError, match=rf"^SMART {key} .*\(value withheld"):
        refuse_unusable_smart_settings(settings)
    refuse_unusable_smart_settings({**_SMART_SETTINGS, "smart_private_key": "unused"})


def _smart_skew(ec_pem: str, skew: Any) -> SmartBackendTokenProvider:
    return SmartBackendTokenProvider(
        token_url=_TOKEN_URL,
        client_id="cid",
        private_key=ec_pem,
        algorithm=SignatureAlgorithm.ES256,
        expiry_skew_seconds=skew,
    )


def _oauth2_skew(ec_pem: str, skew: Any) -> OAuth2ClientCredentialsProvider:
    del ec_pem
    return OAuth2ClientCredentialsProvider(
        token_url=_TOKEN_URL, client_id="c", client_secret="s", expiry_skew_seconds=skew
    )


_SKEW_HOPS = [
    pytest.param(_smart_skew, SmartAuthError, "SMART", id="smart"),
    pytest.param(_oauth2_skew, HttpAuthError, "OAuth2", id="oauth2"),
]


@pytest.mark.parametrize(("build", "error", "label"), _SKEW_HOPS)
@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(-1.5, id="negative"),
        pytest.param(math.nan, id="nan"),
        pytest.param(math.inf, id="inf"),
        pytest.param(-math.inf, id="-inf"),
        pytest.param(True, id="bool"),
    ],
)
def test_a_token_hop_built_directly_refuses_a_bad_expiry_skew(
    ec_pem: str,
    build: Callable[[str, Any], Any],
    error: type[Exception],
    label: str,
    bad: Any,
) -> None:
    """BACKLOG #5959: the hop clamped the skew with ``max(0.0, skew)``, so an infinity built a hop
    that cached no token and posted for one on every request, a NaN became zero, and a negative was
    dropped in silence. Each is refused when the provider is built.

    Red before this fix: every case built."""
    match = rf"^{label} token endpoint expiry_skew_seconds .*\(value withheld"
    with pytest.raises(error, match=match) as ei:
        build(ec_pem, bad)
    assert ei.value.__cause__ is None and ei.value.__context__ is None


@pytest.mark.parametrize("build", [_smart_skew, _oauth2_skew], ids=["smart", "oauth2"])
@pytest.mark.parametrize("good", [0, 0.0, 60, 300.5])
def test_control_a_zero_or_positive_expiry_skew_builds_each_token_hop(
    ec_pem: str, build: Callable[[str, Any], Any], good: float
) -> None:
    assert build(ec_pem, good).expiry_skew_seconds == float(good)


_OAUTH2_SETTINGS = {
    "oauth2_token_url": _TOKEN_URL,
    "oauth2_client_id": "c",
    "oauth2_client_secret": "s",
}


@pytest.mark.parametrize(
    ("reader", "label", "key", "settings"),
    [
        pytest.param(
            token_provider_from_settings,
            "SMART",
            "smart_expiry_skew_seconds",
            {**_SMART_SETTINGS, "smart_private_key": "unused"},
            id="smart",
        ),
        pytest.param(
            oauth2_cc_provider_from_settings,
            "OAuth2",
            "oauth2_expiry_skew_seconds",
            _OAUTH2_SETTINGS,
            id="oauth2",
        ),
    ],
)
@pytest.mark.parametrize("bad", [-1, "-0.5", "nan", "inf"])
def test_the_settings_readers_refuse_a_bad_expiry_skew_naming_the_key(
    reader: Callable[[dict[str, Any]], Any],
    label: str,
    key: str,
    settings: dict[str, Any],
    bad: Any,
) -> None:
    """BACKLOG #5959: a negative read through a settings reader is refused naming the settings key.
    Red before this fix for the negatives only: ``float_setting`` already refused the non-finite
    text."""
    with pytest.raises(ValueError, match=rf"^{label} {key} .*\(value withheld"):
        reader({**settings, key: bad})


def test_control_the_oauth2_settings_reader_builds_a_zero_expiry_skew() -> None:
    provider = oauth2_cc_provider_from_settings(
        {**_OAUTH2_SETTINGS, "oauth2_expiry_skew_seconds": 0}
    )
    assert provider is not None and provider.expiry_skew_seconds == 0.0
