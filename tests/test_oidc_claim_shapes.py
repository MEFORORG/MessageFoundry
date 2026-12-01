# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The shape of the ``aud`` and ``amr`` claims, and the detail text each refusal carries.

``aud`` and ``amr`` are both typed by their specs: ``aud`` is a string or an array of strings
(RFC 7519 section 4.1.3), and ``amr`` is an array of strings (OpenID Connect Core section 2). A
claim of any other shape is malformed, and is refused as malformed rather than read as some other
value. This engine also chooses to refuse an empty ``aud`` array and an empty ``aud`` string; no
spec text is cited here as requiring either. These call the claim checks directly with a claim set, so no token is minted. The
signed-token path for a malformed ``amr``, gate on and off, is in ``tests/test_auth_oidc.py``.

Each refusal comes with a near neighbour that must still pass, so a check that refused everything
would fail here too.
"""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.auth import oidc
from messagefoundry.auth.oidc import claims as claims_mod
from messagefoundry.config.models import SignatureAlgorithm

_CLIENT = "mefor-console"
_NOW = 1_000_100
_ABSENT = object()


def _policy(**over: Any) -> oidc.OidcClaimPolicy:
    base: dict[str, Any] = {
        "issuer": "https://idp.example",
        "client_id": _CLIENT,
        "signing_algorithms": [SignatureAlgorithm.RS256],
        "nonce": "n-123",
        "max_age_seconds": 43200,
        "allowed_username_domains": frozenset({"corp.example"}),
    }
    base.update(over)
    return oidc.OidcClaimPolicy(**base)


def _claims(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": _CLIENT,
        "sub": "S-1-5-21-abc",
        "exp": 1_000_300,
        "iat": 1_000_000,
        "auth_time": 1_000_000,
        "nonce": "n-123",
        "amr": ["pwd", "mfa"],
    }
    base.update(over)
    return base


def _core_refusal(claims: dict[str, Any]) -> oidc.ClaimsError:
    with pytest.raises(oidc.ClaimsError) as caught:
        claims_mod._check_core_claims(claims, _policy(), _NOW)
    return caught.value


# --- aud: a top-level value that is neither a string nor an array is malformed ---------------------


@pytest.mark.parametrize(
    "aud",
    [
        pytest.param(5, id="number"),
        pytest.param(1.5, id="float"),
        pytest.param(True, id="boolean"),
        pytest.param(None, id="null"),
        pytest.param({"aud": _CLIENT}, id="object"),
        pytest.param([], id="empty-array"),
    ],
)
def test_a_top_level_aud_of_the_wrong_shape_is_refused_as_malformed(aud: Any) -> None:
    """Each of these used to be read as no audience, so its refusal said the audience did not
    contain the client, which names a membership failure for what is a shape failure. The engine
    chooses to refuse an empty array as malformed, as it already chose for the empty string."""
    err = _core_refusal(_claims(aud=aud))
    assert err.reason == "claim_aud"
    assert str(err) == "aud is malformed"


def test_an_absent_aud_is_refused_as_not_naming_the_client() -> None:
    """Near neighbour: an absent claim is not a malformed one, so it keeps the membership detail."""
    claims = _claims()
    del claims["aud"]
    err = _core_refusal(claims)
    assert err.reason == "claim_aud"
    assert str(err) == "aud does not contain the client_id"


def test_a_well_formed_aud_naming_another_client_keeps_the_membership_detail() -> None:
    err = _core_refusal(_claims(aud=["another-client"]))
    assert err.reason == "claim_aud"
    assert str(err) == "aud does not contain the client_id"


@pytest.mark.parametrize("aud", [_CLIENT, [_CLIENT], [_CLIENT, _CLIENT]])
def test_a_well_formed_aud_naming_the_client_passes(aud: Any) -> None:
    exp, subject, _auth_time = claims_mod._check_core_claims(_claims(aud=aud), _policy(), _NOW)
    assert (exp, subject) == (1_000_300, "S-1-5-21-abc")


# --- azp: the multi-audience refusal names what it saw ---------------------------------------------


def test_the_multi_audience_refusal_says_the_azp_is_absent() -> None:
    """The refusal fires only when ``azp`` is absent: a present ``azp`` that is not the client is
    refused by the check before it, with its own detail. So the text says absent, not unmatched."""
    err = _core_refusal(_claims(aud=[_CLIENT, "another"]))
    assert err.reason == "claim_azp"
    assert str(err) == "multi-aud token without an azp"


def test_a_present_azp_that_is_not_the_client_keeps_its_own_detail() -> None:
    err = _core_refusal(_claims(aud=[_CLIENT, "another"], azp="another"))
    assert err.reason == "claim_azp"
    assert str(err) == "azp does not match the client_id"


# --- amr: an element that is not a string, or a claim that is not an array, is refused -------------


_MALFORMED_AMR = [
    pytest.param(["pwd", 7, "mfa"], id="number-beside-mfa"),
    pytest.param(["mfa", None], id="null-element"),
    pytest.param(["mfa", ["otp"]], id="nested-array"),
    pytest.param(["mfa", {"m": 1}], id="object-element"),
    pytest.param(["mfa", True], id="boolean-element"),
    pytest.param("mfa", id="bare-string"),
    pytest.param({"mfa": True}, id="object"),
    pytest.param(5, id="number"),
    pytest.param(None, id="null"),
]


@pytest.mark.parametrize("amr", _MALFORMED_AMR)
@pytest.mark.parametrize("require_mfa", [True, False], ids=["gate-on", "gate-off"])
def test_a_malformed_amr_is_refused_at_the_core_rung_whether_or_not_the_gate_is_on(
    amr: Any, require_mfa: bool
) -> None:
    """The non-string elements used to be dropped and the rest judged, so ``["pwd", 7, "mfa"]``
    passed the gate on ``mfa`` and the audit recorded an ``amr`` the token did not carry. A claim
    that was not an array read as no ``amr`` at all. Both are refused at the core claims rung,
    which does not read the gate setting, because with the gate off the observed ``amr`` is still
    the evidence the audit records."""
    with pytest.raises(oidc.ClaimsError) as caught:
        claims_mod._check_core_claims(
            _claims(amr=amr), _policy(require_mfa_claim=require_mfa), _NOW
        )
    assert caught.value.reason == "claim_amr_malformed"
    assert caught.value.reason in oidc.REASONS
    assert str(caught.value) == "amr is malformed"


@pytest.mark.parametrize("amr", [["pwd", "mfa"], [], _ABSENT])
def test_a_well_formed_or_absent_amr_passes_the_core_rung(amr: Any) -> None:
    claims = _claims()
    if amr is _ABSENT:
        del claims["amr"]
    else:
        claims["amr"] = amr
    exp, subject, _auth_time = claims_mod._check_core_claims(claims, _policy(), _NOW)
    assert (exp, subject) == (1_000_300, "S-1-5-21-abc")


def test_an_absent_or_empty_amr_with_the_gate_on_is_an_mfa_refusal_not_a_shape_one() -> None:
    """Near neighbour: no ``amr``, or an empty one, is well formed and carries no MFA value, so the
    gate refuses it for that, not for its shape."""
    absent = _claims()
    del absent["amr"]
    for claims in (absent, _claims(amr=[])):
        claims_mod._check_core_claims(claims, _policy(), _NOW)
        with pytest.raises(oidc.ClaimsError) as caught:
            claims_mod._check_mfa_gate(claims, _policy())
        assert caught.value.reason == "mfa_claim_missing"
