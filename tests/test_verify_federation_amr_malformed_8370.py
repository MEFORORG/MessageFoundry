# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8370: ``verify --section federation`` on a captured id_token whose ``amr`` is present but
is not an array of strings.

The replay fails the claims rung with ``claim_amr_malformed``, with the MFA gate on and off, with and
without a returned ``acr`` that matches ``oidc_required_acr_values``, and with and without
``--fed-nonce``. The failure carries the fixed remedy exactly once and no text from the token, and no
later rung, the nonce and MFA rungs included, reads PASS. Every value is invented.

The near neighbours: absent, empty and well-formed ``amr`` values keep their outcomes, and a token
refused for its ``aud`` or ``azp`` still fails the claims rung under that reason.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.config.settings import ServiceSettings
from messagefoundry.transports.signing import CompactJwtSigner
from messagefoundry.verify.federation import _RUNGS, run_federation_checks
from messagefoundry.verify.model import CheckResult, Status

REMEDY = (
    "id_token refused: amr is not an array of strings. At the identity provider, send amr as an "
    "array of strings. Leave it out only if oidc_require_mfa_claim is off, or the returned acr "
    "matches oidc_required_acr_values."
)

NONCE = "n-zz8370"
_SUB = "S-1-5-21-zz8370"
_USERNAME_CLAIM = "jdoe@corp.example"
_ACR = "urn:example:acr:zz8370-strong"
_MARK = "zz8370-amr-marker"
_ABSENT = object()
_ORDER = [rid for rid, _, _ in _RUNGS]

_MALFORMED_AMR = [
    pytest.param([_MARK, 7, "mfa"], id="number-element"),
    pytest.param(["mfa", None, _MARK], id="null-element"),
    pytest.param(["mfa", [_MARK]], id="nested-array"),
    pytest.param(["mfa", {"m": _MARK}], id="object-element"),
    pytest.param(["mfa", True, _MARK], id="boolean-element"),
    pytest.param(_MARK, id="bare-string"),
    pytest.param({"mfa": _MARK}, id="object"),
    pytest.param(5, id="number"),
    pytest.param(None, id="null"),
]


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _b64u_uint(v: int) -> str:
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwks_bytes(key: rsa.RSAPrivateKey) -> bytes:
    n = key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": "k1",
        "use": "sig",
        "alg": "RS256",
        "n": _b64u_uint(n.n),
        "e": _b64u_uint(n.e),
    }
    return json.dumps({"keys": [jwk]}).encode()


def _mint(key: rsa.RSAPrivateKey, **over: Any) -> str:
    now = time.time()
    claims: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": "mefor-console",
        "sub": _SUB,
        "exp": now + 600,
        "iat": now,
        "auth_time": now,
        "nonce": NONCE,
        "preferred_username": _USERNAME_CLAIM,
        "amr": ["pwd", "mfa"],
    }
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not _ABSENT}
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return CompactJwtSigner(
        private_key=pem,
        algorithm=SignatureAlgorithm.RS256,
        key_id="k1",
        setting="test_idp_signing_key",
    ).sign(claims)


def _settings(*, require_mfa_claim: bool = True, acr_matches: bool = False) -> ServiceSettings:
    auth: dict[str, Any] = {
        "ad_enabled": True,
        "ad_server": "ldaps://x",
        "ad_user_search_base": "DC=x",
        "ad_bind_dn": "CN=svc,DC=x",
        "ad_bind_password": "x",
        "ad_domain": "corp.example",
        "oidc_enabled": True,
        "oidc_issuer": "https://idp.example",
        "oidc_client_id": "mefor-console",
        "oidc_client_secret": "shhh",
        "oidc_authorization_endpoint": "https://idp.example/authorize",
        "oidc_token_endpoint": "https://idp.example/token",
        "oidc_jwks_uri": "https://idp.example/jwks",
        "oidc_allowed_endpoints": ["idp.example"],
        "oidc_require_mfa_claim": require_mfa_claim,
    }
    if acr_matches:
        auth["oidc_required_acr_values"] = [_ACR]
    return ServiceSettings.model_validate(
        {"auth": auth, "api": {"public_origin": "https://ops.example"}}
    )


def _replay(
    key: rsa.RSAPrivateKey,
    tmp_path: Path,
    settings: ServiceSettings,
    *,
    nonce: str | None,
    **over: Any,
) -> list[CheckResult]:
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(key, **over), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(key))
    return run_federation_checks(settings, id_token_file=str(tok), jwks_file=str(jwks), nonce=nonce)


def _by_id(rows: list[CheckResult]) -> dict[str, CheckResult]:
    return {r.id: r for r in rows}


def _all_text(rows: list[CheckResult]) -> str:
    return "\n".join(f"{r.id} {r.title} {r.detail} {r.evidence}" for r in rows)


@pytest.mark.parametrize("amr", _MALFORMED_AMR)
@pytest.mark.parametrize("require_mfa_claim", [True, False], ids=["gate-on", "gate-off"])
@pytest.mark.parametrize("acr_matches", [True, False], ids=["acr-match", "no-acr"])
@pytest.mark.parametrize("nonce", [NONCE, None], ids=["with-nonce", "no-nonce"])
def test_a_malformed_amr_fails_the_claims_rung_with_the_remedy(
    rsa_key: rsa.RSAPrivateKey,
    tmp_path: Path,
    amr: Any,
    require_mfa_claim: bool,
    acr_matches: bool,
    nonce: str | None,
) -> None:
    over: dict[str, Any] = {"amr": amr}
    if acr_matches:
        over["acr"] = _ACR
    rows = _replay(
        rsa_key,
        tmp_path,
        _settings(require_mfa_claim=require_mfa_claim, acr_matches=acr_matches),
        nonce=nonce,
        **over,
    )
    by_id = _by_id(rows)
    claims = by_id["fed.replay.claims"]
    assert claims.status is Status.FAIL, claims
    assert "reason=claim_amr_malformed" in claims.detail
    assert REMEDY in claims.detail
    text = _all_text(rows)
    assert text.count(REMEDY) == 1
    # Text only the token carries. The acr value is also configuration, which fed.mfa_gate shows.
    for needle in (_MARK, _SUB, _USERNAME_CLAIM):
        assert needle not in text, needle
    for rid in _ORDER[: _ORDER.index("fed.replay.claims")]:
        assert by_id[rid].status is Status.PASS, rid
    for rid in _ORDER[_ORDER.index("fed.replay.claims") + 1 :]:
        assert by_id[rid].status is Status.SKIP, rid
    assert by_id["fed.replay.nonce"].status is not Status.PASS
    assert by_id["fed.replay.mfa"].status is not Status.PASS
    assert "fed.replay.principal" not in by_id


@pytest.mark.parametrize(
    ("amr", "require_mfa_claim", "acr_matches", "failing"),
    [
        pytest.param(_ABSENT, True, False, "fed.replay.mfa", id="absent-gate-on"),
        pytest.param([], True, False, "fed.replay.mfa", id="empty-gate-on"),
        pytest.param(_ABSENT, True, True, None, id="absent-gate-on-acr"),
        pytest.param([], True, True, None, id="empty-gate-on-acr"),
        pytest.param(_ABSENT, False, False, None, id="absent-gate-off"),
        pytest.param([], False, False, None, id="empty-gate-off"),
        pytest.param(["pwd", "mfa"], True, False, None, id="valid-gate-on"),
        pytest.param(["pwd"], False, False, None, id="no-mfa-gate-off"),
    ],
)
def test_an_absent_empty_or_well_formed_amr_keeps_its_outcome(
    rsa_key: rsa.RSAPrivateKey,
    tmp_path: Path,
    amr: Any,
    require_mfa_claim: bool,
    acr_matches: bool,
    failing: str | None,
) -> None:
    over: dict[str, Any] = {"amr": amr}
    if acr_matches:
        over["acr"] = _ACR
    rows = _replay(
        rsa_key,
        tmp_path,
        _settings(require_mfa_claim=require_mfa_claim, acr_matches=acr_matches),
        nonce=NONCE,
        **over,
    )
    by_id = _by_id(rows)
    assert by_id["fed.replay.claims"].status is Status.PASS
    assert by_id["fed.replay.nonce"].status is Status.PASS
    if failing is None:
        assert by_id["fed.replay.username"].status is Status.PASS
    else:
        assert by_id[failing].status is Status.FAIL
        assert by_id[failing].detail == "reason=mfa_claim_missing"
    assert REMEDY not in _all_text(rows)


@pytest.mark.parametrize(
    "over",
    [
        pytest.param({"aud": "someone-else"}, id="aud-other-client"),
        pytest.param({"aud": ["mefor-console", 5], "azp": "mefor-console"}, id="aud-bad-element"),
        pytest.param({"aud": ""}, id="aud-empty-string"),
        pytest.param({"azp": "another-client"}, id="azp-other-client"),
        pytest.param({"aud": ["mefor-console", "another"]}, id="multi-aud-no-azp"),
    ],
)
def test_a_token_refused_for_its_aud_or_azp_still_fails_the_claims_rung(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path, over: dict[str, Any]
) -> None:
    rows = _replay(rsa_key, tmp_path, _settings(), nonce=NONCE, **over)
    claims = _by_id(rows)["fed.replay.claims"]
    assert claims.status is Status.FAIL
    assert claims.detail in ("reason=claim_aud", "reason=claim_azp")
    assert REMEDY not in _all_text(rows)
