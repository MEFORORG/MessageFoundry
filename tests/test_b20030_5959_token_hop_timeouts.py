# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5959 added item 1: each token hop refuses a zero, negative or non-finite timeout when it
is built, through its settings reader and when it is constructed directly.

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
from messagefoundry.transports.http_auth import HttpAuthError, OAuth2ClientCredentialsProvider
from messagefoundry.transports.smart import (
    SmartAuthError,
    SmartBackendTokenProvider,
    token_provider_from_settings,
)

_TOKEN_URL = "https://auth.example.com/token"

#: Each would build a provider whose every token request then failed: urllib reads a zero timeout
#: as a non-blocking socket and refuses a negative one, and socket.settimeout raises on nan
#: (ValueError) and on an infinity (OverflowError).
_BAD = [
    pytest.param(0, id="zero"),
    pytest.param(-1.5, id="negative"),
    pytest.param(math.nan, id="nan"),
    pytest.param(math.inf, id="inf"),
    pytest.param(-math.inf, id="-inf"),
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
def test_control_a_positive_timeout_builds_each_token_hop(
    ec_pem: str, build: Callable[[str, float], Any]
) -> None:
    assert build(ec_pem, 0.5).timeout_seconds == 0.5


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


def test_control_the_smart_settings_reader_builds_a_positive_timeout(ec_pem: str) -> None:
    settings = {**_SMART_SETTINGS, "smart_private_key": ec_pem, "smart_timeout_seconds": 0.5}
    provider = token_provider_from_settings(settings)
    assert provider is not None and provider.timeout_seconds == 0.5
