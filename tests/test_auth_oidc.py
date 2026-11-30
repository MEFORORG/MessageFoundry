# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Hermetic tests for the OIDC relying-party package (ADR 0142, BACKLOG #274).

No network: id_tokens are minted with the shipped ``CompactJwtSigner`` over throwaway keys, and the
JWKS is served from an in-memory counter. The claim ladder, the key-material floor, the flow-cache
bounds, and the amplification bound are all exercised here; the browser wiring is tested at the
web-console layer.
"""

from __future__ import annotations

import base64
import io
import json
import threading
import traceback
import urllib.error
import uuid
from collections.abc import Callable, Mapping
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from messagefoundry.auth import oidc
from messagefoundry.auth.oidc import claims as claims_mod
from messagefoundry.auth.oidc.jwks import JwksRefreshBusy
from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.config.settings import AuthSettings
from messagefoundry.transports.signing import CompactJwtSigner

# --- helpers ---------------------------------------------------------------------------------------


def _pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _b64u_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _rsa_jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    nums = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _b64u_uint(nums.n),
        "e": _b64u_uint(nums.e),
    }


def _jwks_bytes(*jwks: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(jwks)}).encode()


def _mint(key: rsa.RSAPrivateKey, kid: str, claims: Mapping[str, Any]) -> str:
    # The signer stamps `kid` into the JWS header from key_id — which is exactly what the claims
    # ladder reads to select the verifying key, mirroring a real IdP.
    signer = CompactJwtSigner(
        private_key=_pem(key),
        algorithm=SignatureAlgorithm.RS256,
        key_id=kid,
        setting="test_idp_signing_key",
    )
    return signer.sign(dict(claims))


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _policy(nonce: str = "n-123", **over: Any) -> oidc.OidcClaimPolicy:
    base: dict[str, Any] = {
        "issuer": "https://idp.example",
        "client_id": "mefor-console",
        "signing_algorithms": [SignatureAlgorithm.RS256],
        "nonce": nonce,
        "max_age_seconds": 43200,
        # _good_claims() carries preferred_username "jdoe@corp.example"; stripping is fail-closed
        # without an allow-list, so the suffix has to be attested here.
        "allowed_username_domains": frozenset({"corp.example"}),
    }
    base.update(over)
    return oidc.OidcClaimPolicy(**base)


def _good_claims(nonce: str = "n-123", **over: Any) -> dict[str, Any]:
    now = 1_000_000
    base: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": "mefor-console",
        "sub": "S-1-5-21-abc",
        "exp": now + 300,
        "iat": now,
        # REQUIRED since BACKLOG #1150: the engine always sends max_age, so auth_time must come back.
        "auth_time": now,
        "nonce": nonce,
        "preferred_username": "jdoe@corp.example",
        "amr": ["pwd", "mfa"],
    }
    base.update(over)
    return base


# --- jwks: the key-material floor ------------------------------------------------------------------


def test_rsa_jwk_round_trips(rsa_key: rsa.RSAPrivateKey) -> None:
    key = oidc.jwk_to_public_key(_rsa_jwk(rsa_key, "k1"))
    assert isinstance(key, rsa.RSAPublicKey)


def test_a_2048_bit_idp_key_is_still_accepted() -> None:
    """POSITIVE CONTROL at the JWKS floor, which stays 2048 (BACKLOG #1166: an IdP key is a
    counterparty's). The fixtures above moved to 3072 because they also SIGN through
    CompactJwtSigner, whose floor BACKLOG #300 raised, so without this nothing here would go red if
    verification started refusing the 2048-bit keys common IdPs publish."""
    two_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = oidc.jwk_to_public_key(_rsa_jwk(two_k, "k2048"))
    assert isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048


def test_a_2048_bit_idp_token_verifies_end_to_end() -> None:
    """The full verify path, not just the JWK decode above, still accepts a 2048-bit IdP key.
    ``_mint_with_typ`` signs through the low-level ``_sign``, which has no floor, so it can mint
    what a real IdP publishes; ``CompactJwtSigner`` now refuses to."""
    two_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jws = _mint_with_typ(two_k, "k1", _good_claims(), typ="JWT")
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(two_k), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


def test_undersized_rsa_is_refused() -> None:
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(oidc.JwksError, match="1024 bits; the floor is 2048"):
        oidc.jwk_to_public_key(_rsa_jwk(small, "weak"))


def test_ec_p256_round_trips() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()
    jwk: dict[str, Any] = {
        "kty": "EC",
        "kid": "e1",
        "crv": "P-256",
        "x": _b64u_uint(nums.x),
        "y": _b64u_uint(nums.y),
    }
    assert isinstance(oidc.jwk_to_public_key(jwk), ec.EllipticCurvePublicKey)


def test_unknown_curve_is_refused() -> None:
    with pytest.raises(oidc.JwksError, match="unsupported EC curve"):
        oidc.jwk_to_public_key({"kty": "EC", "kid": "e", "crv": "P-521", "x": "AA", "y": "AA"})


def test_unknown_kty_is_refused() -> None:
    with pytest.raises(oidc.JwksError, match="unsupported JWK kty"):
        oidc.jwk_to_public_key({"kty": "oct", "kid": "s", "k": "AAAA"})


def test_use_enc_is_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    jwk = _rsa_jwk(rsa_key, "k1") | {"use": "enc"}
    with pytest.raises(oidc.JwksError, match="not a signature key"):
        oidc.jwk_to_public_key(jwk)


def test_key_ops_without_verify_is_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    jwk = _rsa_jwk(rsa_key, "k1") | {"key_ops": ["encrypt"]}
    with pytest.raises(oidc.JwksError, match="key_ops does not permit"):
        oidc.jwk_to_public_key(jwk)


def test_duplicate_kid_is_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    body = _jwks_bytes(_rsa_jwk(rsa_key, "dup"), _rsa_jwk(rsa_key, "dup"))
    with pytest.raises(oidc.JwksError, match="two keys with kid"):
        oidc.parse_jwks(body)


def test_one_weak_key_does_not_blank_the_set(rsa_key: rsa.RSAPrivateKey) -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    keys = oidc.parse_jwks(_jwks_bytes(_rsa_jwk(rsa_key, "good"), _rsa_jwk(weak, "weak")))
    assert set(keys) == {"good"}


def test_a_structurally_invalid_key_does_not_blank_the_set(rsa_key: rsa.RSAPrivateKey) -> None:
    """The floor's own checks raise JwksError, but `cryptography`'s final construction step raises a
    bare ValueError for an off-curve EC point or an even RSA exponent. Catching only JwksError let one
    such key abort the whole parse — blanking the set and (because the cache had already stamped its
    fetch attempt) refusing every federated login until the min-refetch floor elapsed."""
    off_curve = {"kty": "EC", "kid": "bad", "crv": "P-256", "x": _b64u_uint(1), "y": _b64u_uint(1)}
    keys = oidc.parse_jwks(_jwks_bytes(off_curve, _rsa_jwk(rsa_key, "good")))
    assert set(keys) == {"good"}

    even_exponent = _rsa_jwk(rsa_key, "bad2") | {"e": _b64u_uint(2)}
    keys = oidc.parse_jwks(_jwks_bytes(even_exponent, _rsa_jwk(rsa_key, "good")))
    assert set(keys) == {"good"}


def test_all_keys_weak_raises() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(oidc.JwksError, match="no usable signing keys"):
        oidc.parse_jwks(_jwks_bytes(_rsa_jwk(weak, "weak")))


# --- jwks cache: TTL + amplification bound ---------------------------------------------------------


class _CountingFetch:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.calls = 0

    def __call__(self) -> bytes:
        self.calls += 1
        return self.body


def test_cache_hit_does_not_refetch(rsa_key: rsa.RSAPrivateKey) -> None:
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    clock = [0.0]
    cache = oidc.JwksCache(fetch, clock=lambda: clock[0])
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)
    assert fetch.calls == 1


def test_unknown_kid_is_throttled_by_the_min_refetch_floor(rsa_key: rsa.RSAPrivateKey) -> None:
    """An unknown kid must not amplify into a fetch per request."""
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    clock = [0.0]
    cache = oidc.JwksCache(fetch, min_refetch_seconds=300.0, clock=lambda: clock[0])
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)  # 1 fetch, warms the cache
    for _ in range(50):
        with pytest.raises(oidc.JwksError):
            cache.get_key("attacker-kid", alg=SignatureAlgorithm.RS256)  # no new fetch: throttled
    assert fetch.calls == 1
    clock[0] = 400.0  # past the floor -> exactly one more fetch is allowed
    with pytest.raises(oidc.JwksError):
        cache.get_key("attacker-kid", alg=SignatureAlgorithm.RS256)
    assert fetch.calls == 2


def test_ttl_expiry_triggers_a_refetch(rsa_key: rsa.RSAPrivateKey) -> None:
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    clock = [0.0]
    cache = oidc.JwksCache(
        fetch, ttl_seconds=100.0, min_refetch_seconds=10.0, clock=lambda: clock[0]
    )
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)
    clock[0] = 200.0
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)
    assert fetch.calls == 2


# --- the claim ladder ------------------------------------------------------------------------------


def _cache_for(rsa_key: rsa.RSAPrivateKey, kid: str = "k1") -> oidc.JwksCache:
    return oidc.JwksCache(_CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, kid))))


def test_happy_path_returns_principal(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims())
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"  # domain stripped
    assert principal.subject == "S-1-5-21-abc"
    assert "mfa" in principal.amr
    # ADR 0142 AC-6: the SIGNATURE-VERIFIED exp is carried out of the ladder so the session cap never
    # has to re-parse the token to find it (that second read is the bug class verify_compact_jws
    # forecloses). 1_000_000 + 300 is _good_claims()'s exp.
    assert principal.expires_at == 1_000_300


def test_verified_exp_is_carried_not_reparsed(rsa_key: rsa.RSAPrivateKey) -> None:
    """The exp on the principal must track the token's own claim, not a fixed default."""
    jws = _mint(rsa_key, "k1", _good_claims(exp=1_002_500))
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.expires_at == 1_002_500


def test_federated_principal_carries_issuer(rsa_key: rsa.RSAPrivateKey) -> None:
    """BACKLOG #1015: the principal carries the pinned ``issuer`` so the relying party can key the local
    account on the non-reassignable ``(issuer, sub)`` tuple, not on the reassignable username. It is the
    policy issuer (already proven equal to the token's ``iss`` by the core-claim rung), not sub-only."""
    jws = _mint(rsa_key, "k1", _good_claims())
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.issuer == "https://idp.example"
    assert principal.subject == "S-1-5-21-abc"


#: (allow-list entry, the suffix a claim carries, whether the login gets past the suffix check).
_UPN_SUFFIXES = [
    # An ASCII suffix still matches without regard to case, and ASCII whitespace still trims.
    ("corp.example", "corp.example", True),
    ("Corp.Example", "CORP.example", True),
    ("corp.example", " corp.example\t", True),
    # A non-ASCII suffix matches as written. The second row is why settings changed with the claim:
    # a fold on one side alone would stop this match.
    ("m\u00fcller.example", "m\u00fcller.example", True),
    ("M\u00dcLLER.Example", "M\u00dcLLER.Example", True),
    # What a whole-string lower-casing let through, in the direction of each row: a claim the
    # allow-list never named. The Kelvin sign lowers to an ASCII k.
    ("korp.example", "\u212aorp.example", False),
    ("\u212aorp.example", "korp.example", False),
    ("m\u00fcller.example", "M\u00dcLLER.EXAMPLE", False),
    ("M\u00fcller.example", "m\u00fcller.example", False),
    # A plain strip() also removed a non-ASCII space from a claim, so the first two passed as
    # corp.example. An entry is operator text, so the last row's pasted padding still goes.
    ("corp.example", "corp.example\u00a0", False),
    ("corp.example", "\u2003corp.example", False),
    ("corp.example\u00a0", "corp.example", True),
]


@pytest.mark.parametrize(("entry", "suffix", "accepted"), _UPN_SUFFIXES)
def test_a_non_ascii_upn_suffix_is_compared_as_written(
    rsa_key: rsa.RSAPrivateKey, entry: str, suffix: str, accepted: bool
) -> None:
    """BACKLOG #3765 item 9. Each entry goes through the settings property, so both sides of the
    compare are the real ones, and the policy holds what the service would give it. The change only
    tightens: every ``False`` row was accepted before it, and no row was refused before it. Docs:
    ``docs/CONFIGURATION.md``, the ``oidc_allowed_username_domains`` row.

    Mutation: ``upn_suffix_key`` lower-cases every suffix. Red: the four False rows before the
    white space ones.
    Mutation: the settings property calls ``d.strip().lower()`` in place of ``upn_suffix_key``.
    Red: the capital non-ASCII True row, and the False rows whose entry is the Kelvin sign or mixed
    case.
    Mutation: ``upn_suffix_key`` calls a plain ``strip()``. Red: the two white space False rows.
    Mutation: the settings property passes an entry unstripped. Red: the last row."""
    allowed = AuthSettings(oidc_allowed_username_domains=[entry]).effective_oidc_username_domains
    jws = _mint(rsa_key, "k1", _good_claims(preferred_username=f"jdoe@{suffix}"))
    policy = _policy(allowed_username_domains=frozenset(allowed))
    if accepted:
        principal = oidc.validate_id_token(
            jws, policy, _cache_for(rsa_key), clock=lambda: 1_000_100
        )
        assert principal.username == "jdoe"
    else:
        with pytest.raises(oidc.ClaimsError) as refused:
            oidc.validate_id_token(jws, policy, _cache_for(rsa_key), clock=lambda: 1_000_100)
        assert refused.value.reason == "username_domain_not_allowed"


@pytest.mark.parametrize("blank", ["   ", chr(0xA0)])
def test_a_blank_ad_domain_is_no_suffix_source(blank: str) -> None:
    """The fallback had no blank filter, so ``ad_domain = "   "`` gave the empty suffix. That passed
    the load refusal, and a claim of ``jdoe@`` then passed the check. BACKLOG #3765 review.

    Mutation: test only ``self.ad_domain``. Red: both values."""
    assert AuthSettings(ad_domain=blank).effective_oidc_username_domains == ()


def test_a_list_of_only_blanks_keeps_the_fallback_out_and_its_env_form_does_not() -> None:
    """A pin of the stated difference, so that changing it is a decision: the TOML form is truthy,
    so it suppresses ``ad_domain``, and the env string form loses its blanks at the split.

    Mutation: test the stripped entries, not the list, in the property. Red: the first assertion."""
    fields = {"ad_domain": "corp.example"}
    toml = AuthSettings.model_validate({**fields, "oidc_allowed_username_domains": ["   "]})
    assert toml.effective_oidc_username_domains == ()
    env = AuthSettings.model_validate({**fields, "oidc_allowed_username_domains": "   "})
    assert env.effective_oidc_username_domains == ("corp.example",)


def test_the_ad_domain_fallback_keeps_a_non_ascii_suffix_as_written() -> None:
    """The allow-list's other source goes through the same compare form, or a suffix written with
    a capital non-ASCII letter would stop matching its own spelling and match only its lower-cased
    one, which the operator did not write.

    Mutation: put ``.lower()`` back on the ``ad_domain`` arm. Red: this test."""
    written = "M\u00dcLLER.example"
    assert AuthSettings(ad_domain=written).effective_oidc_username_domains == (written,)
    assert AuthSettings(ad_domain=" Corp.Example ").effective_oidc_username_domains == (
        "corp.example",
    )


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        ({"iss": "https://evil"}, "claim_iss"),
        ({"aud": "someone-else"}, "claim_aud"),
        ({"exp": 900_000}, "expired"),
        ({"iat": 2_000_000}, "issued_in_future"),
        ({"nonce": "wrong"}, "nonce_mismatch"),
        ({"amr": ["pwd"]}, "mfa_claim_missing"),
        ({"preferred_username": ""}, "username_claim_missing"),
    ],
)
def test_claim_rungs_reject_with_closed_slugs(
    rsa_key: rsa.RSAPrivateKey, mutate: dict[str, Any], reason: str
) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(**mutate))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == reason
    assert exc.value.reason in oidc.REASONS


def test_bad_signature_is_rejected(rsa_key: rsa.RSAPrivateKey) -> None:
    """A token signed by a different key than the JWKS advertises for that kid."""
    other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    jws = _mint(other, "k1", _good_claims())
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "bad_signature"


def test_unknown_kid_rejected(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims())
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(
            jws, _policy(), _cache_for(rsa_key, kid="other"), clock=lambda: 1_000_100
        )
    assert exc.value.reason == "unknown_kid"


def test_multi_aud_without_azp_rejected(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(aud=["mefor-console", "another"]))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "claim_azp"


def test_multi_aud_with_matching_azp_accepted(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(aud=["mefor-console", "another"], azp="mefor-console"))
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


# --- claims: azp is checked whenever present, and a malformed aud array is refused (BACKLOG #5339) --
#
# What is refused, what is still accepted, and the spec items behind it: the comments above the aud
# and azp checks in messagefoundry/auth/oidc/claims.py (_check_core_claims).

_ABSENT = object()


def _aud_azp_claims(aud: Any, azp: Any) -> dict[str, Any]:
    """``_good_claims`` with this aud, and this azp unless it is ``_ABSENT``."""
    return _good_claims(aud=aud) if azp is _ABSENT else _good_claims(aud=aud, azp=azp)


@pytest.mark.parametrize(
    ("aud", "azp"),
    [
        # The single-aud rows were accepted before BACKLOG #5339: azp was read only with 2+ auds.
        ("mefor-console", "another-client"),
        ("mefor-console", ""),
        ("mefor-console", None),
        ("mefor-console", 7),
        ("mefor-console", ["mefor-console"]),
        (["mefor-console"], "another-client"),
        (["mefor-console", "another"], "another"),
    ],
)
def test_an_azp_that_is_not_our_client_is_refused(
    rsa_key: rsa.RSAPrivateKey, aud: Any, azp: Any
) -> None:
    jws = _mint(rsa_key, "k1", _aud_azp_claims(aud, azp))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "claim_azp"
    assert exc.value.reason in oidc.REASONS


@pytest.mark.parametrize(
    ("aud", "azp"),
    [
        ("mefor-console", "mefor-console"),
        (["mefor-console"], "mefor-console"),
        ("mefor-console", _ABSENT),
        (["mefor-console"], _ABSENT),
        (["mefor-console", "mefor-console"], _ABSENT),
    ],
)
def test_a_matching_or_absent_azp_is_accepted(
    rsa_key: rsa.RSAPrivateKey, aud: Any, azp: Any
) -> None:
    jws = _mint(rsa_key, "k1", _aud_azp_claims(aud, azp))
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


@pytest.mark.parametrize(
    "aud",
    [
        ["mefor-console", 5],
        ["mefor-console", None],
        ["mefor-console", ""],
        ["mefor-console", True],
        ["mefor-console", 1.5],
        ["mefor-console", ["x"]],
        ["mefor-console", {"a": 1}],
        "",
    ],
)
def test_a_malformed_aud_is_refused_even_when_it_names_our_client(
    rsa_key: rsa.RSAPrivateKey, aud: Any
) -> None:
    """Each array carries our client_id and a matching azp, so only the malformed element can refuse
    it. Before BACKLOG #5339 the scalar-element cases were accepted; the unhashable ones (a nested
    list, a dict) raised TypeError from ``set()`` and are refused by the same element check now. The
    empty-string aud is refused under the same rule rather than by the membership check."""
    jws = _mint(rsa_key, "k1", _good_claims(aud=aud, azp="mefor-console"))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "claim_aud"
    assert exc.value.reason in oidc.REASONS
    # The detail tells the shape check from the membership check, which also says claim_aud.
    assert str(exc.value) == "aud is malformed"


@pytest.mark.parametrize(
    "aud",
    [
        pytest.param(5, id="number"),
        pytest.param(None, id="null"),
        pytest.param({"aud": "mefor-console"}, id="dict"),
        pytest.param([], id="empty-array"),
        pytest.param(_ABSENT, id="absent"),
    ],
)
def test_an_aud_of_another_type_empty_or_absent_gets_the_membership_detail(
    rsa_key: rsa.RSAPrivateKey, aud: Any
) -> None:
    """BACKLOG #8370 item 6: a PIN of the shipped detail text, which is program output, so that
    changing it is a decision rather than a side effect. It does not say the text is right: these
    shapes are refused as claim_aud with the membership detail, not the "aud is malformed" detail the
    array-element check gives. The reason slug is what the browser layer and the audit row carry."""
    claims = _good_claims()
    if aud is _ABSENT:
        del claims["aud"]
    else:
        claims["aud"] = aud
    jws = _mint(rsa_key, "k1", claims)
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "claim_aud"
    assert str(exc.value) == "aud does not contain the client_id"


# --- claims: a malformed amr is read as none, not as its string elements (BACKLOG #8370 item 7) ----

_MALFORMED_AMRS = [
    pytest.param(["mfa", 5], id="number-element"),
    pytest.param(["mfa", None], id="null-element"),
    pytest.param(["mfa", True], id="bool-element"),
    pytest.param(["mfa", ["x"]], id="nested-array-element"),
    pytest.param(["mfa", {"a": 1}], id="object-element"),
    pytest.param([5, "mfa"], id="first-element"),
    pytest.param(["pwd", "mfa", 5], id="third-element"),
    pytest.param("mfa", id="bare-string"),
    pytest.param(None, id="null"),
    pytest.param({"mfa": True}, id="object"),
    pytest.param(7, id="number"),
]


@pytest.mark.parametrize("amr", _MALFORMED_AMRS)
def test_a_malformed_amr_does_not_satisfy_the_mfa_gate(
    rsa_key: rsa.RSAPrivateKey, amr: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Each array also carries ``mfa``, the default accepted value, so only the malformed part tells
    it from a passing token. Before BACKLOG #8370 the stray element was dropped and the token signed
    in as MFA-verified; the non-array shapes were already read as none and refused here. The detail
    and a WARNING name the malformed amr, and neither carries a claim value."""
    jws = _mint(rsa_key, "k1", _good_claims(amr=amr))
    with (
        caplog.at_level("WARNING", logger="messagefoundry.auth.oidc.claims"),
        pytest.raises(oidc.ClaimsError) as exc,
    ):
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "mfa_claim_missing"
    assert str(exc.value) == (
        "id_token amr is malformed and it carries no configured acr MFA indication"
    )
    assert [r.getMessage() for r in caplog.records] == [
        "OIDC id_token amr is not an array of strings; it is read as no amr. "
        "Make the identity provider send amr as an array of strings"
    ]


@pytest.mark.parametrize(
    "policy_over",
    [
        pytest.param({"require_mfa_claim": False}, id="gate-off"),
        pytest.param({"required_acr_values": ["phr"]}, id="gate-met-by-acr"),
    ],
)
@pytest.mark.parametrize("amr", _MALFORMED_AMRS)
def test_a_malformed_amr_is_observed_as_none_where_the_token_signs_in(
    rsa_key: rsa.RSAPrivateKey, amr: Any, policy_over: dict[str, Any]
) -> None:
    """Where the token signs in without its amr, the principal carries no amr, so the audit row and
    the callback-floor exemption read none of the malformed claim's strings. Before BACKLOG #8370
    they read the element cases' strings, such as ``("mfa",)``."""
    jws = _mint(rsa_key, "k1", _good_claims(amr=amr, acr="phr"))
    principal = oidc.validate_id_token(
        jws, _policy(**policy_over), _cache_for(rsa_key), clock=lambda: 1_000_100
    )
    assert principal.amr == ()


@pytest.mark.parametrize("amr", [["pwd", "mfa"], ["mfa", ""]])
def test_a_well_formed_amr_is_still_observed_whole(
    rsa_key: rsa.RSAPrivateKey, amr: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    """Negative control: an array of strings passes the gate and is carried as sent, a blank
    element included, with no WARNING, so the shape test does not read a good amr as none."""
    jws = _mint(rsa_key, "k1", _good_claims(amr=amr))
    with caplog.at_level("WARNING", logger="messagefoundry.auth.oidc.claims"):
        principal = oidc.validate_id_token(
            jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100
        )
    assert principal.amr == tuple(amr)
    assert caplog.records == []


@pytest.mark.parametrize("amr", [_ABSENT, []], ids=["absent", "empty-array"])
def test_an_absent_or_empty_amr_keeps_the_gate_detail_and_logs_nothing(
    rsa_key: rsa.RSAPrivateKey, amr: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Negative control for the new detail: a token that sent no amr, or an empty array, is not
    reported as malformed."""
    claims = _good_claims()
    if amr is _ABSENT:
        del claims["amr"]
    else:
        claims["amr"] = amr
    jws = _mint(rsa_key, "k1", claims)
    with (
        caplog.at_level("WARNING", logger="messagefoundry.auth.oidc.claims"),
        pytest.raises(oidc.ClaimsError) as exc,
    ):
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "mfa_claim_missing"
    assert str(exc.value) == "id_token carries no configured amr/acr MFA indication"
    assert caplog.records == []


# --- claims: a malformed nonce rejects as an audited ClaimsError, not a 500 (BACKLOG #1016) ---------
#
# The malformed-aud half of #1016 is test_a_malformed_aud_is_refused_even_when_it_names_our_client
# above; its negative control is test_a_matching_or_absent_azp_is_accepted, whose list-aud rows pass
# the element check.


def test_a_non_ascii_nonce_is_a_mismatch_not_a_crash(rsa_key: rsa.RSAPrivateKey) -> None:
    """A non-ASCII token nonce must reject as an audited ``nonce_mismatch``, not an unhandled 500.
    ``hmac.compare_digest`` raises ``TypeError`` on a str carrying non-ASCII, so without the encoding
    guard a hostile ``nonce`` would, on first deployment, surface as a 500 that skips the closed-set
    audit row every other claim rejection emits. The policy nonce is ASCII ``n-123``."""
    jws = _mint(rsa_key, "k1", _good_claims(nonce="n-éé"))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "nonce_mismatch"
    assert exc.value.reason in oidc.REASONS


def test_the_malformed_shape_guards_do_not_over_reject_a_valid_token(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """Negative control (guard-the-guard): the nonce-encoding guard and the aud shape check must not
    reject an ordinary valid token — an ASCII nonce equal to the policy nonce and a plain str aud
    validate byte-identically. The existing ``{"nonce": "wrong"}`` rung already proves an ASCII
    wrong-nonce still routes to ``nonce_mismatch``, so the encoding guard does not swallow real
    mismatches."""
    jws = _mint(rsa_key, "k1", _good_claims())
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"
    assert principal.subject == "S-1-5-21-abc"


def test_mfa_gate_off_accepts_a_password_only_token(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(amr=["pwd"]))
    principal = oidc.validate_id_token(
        jws, _policy(require_mfa_claim=False), _cache_for(rsa_key), clock=lambda: 1_000_100
    )
    assert principal.amr == ("pwd",)


def test_acr_satisfies_the_mfa_gate(rsa_key: rsa.RSAPrivateKey) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(amr=["pwd"], acr="phrh"))
    policy = _policy(mfa_amr_values=[], required_acr_values=["phrh"])
    principal = oidc.validate_id_token(jws, policy, _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.acr == "phrh"


def test_every_reason_slug_is_declared() -> None:
    """The ClaimsError constructor refuses any reason outside the closed set."""
    with pytest.raises(AssertionError):
        claims_mod.ClaimsError("not_a_real_reason")


# --- claims: token-class assertion (ASVS 9.2.2) ----------------------------------------------------

#: Sentinel for "mint this token with NO typ header at all" — distinct from ``typ: null``.
_OMIT_TYP = object()


def _mint_with_typ(
    key: rsa.RSAPrivateKey,
    kid: str,
    claims: Mapping[str, Any],
    typ: Any = _OMIT_TYP,
    *,
    extra_header: Mapping[str, Any] | None = None,
) -> str:
    """Mint a **properly signed** compact JWS carrying an arbitrary ``typ`` header.

    ``CompactJwtSigner.sign`` hardcodes ``{"alg": ..., "typ": "JWT"}``, so the shipped signer cannot
    express the wrong-class token this rung exists to refuse. The signature below is computed over
    the real header bytes, so a refusal proves the **typ assertion** fired — not that a retargeted or
    hand-spliced signature failed to verify, which would make every test here pass for the wrong
    reason and stay green if the assertion were deleted.
    """
    from messagefoundry.transports.signing import _b64u_encode, _sign

    header: dict[str, Any] = {"alg": SignatureAlgorithm.RS256.value, "kid": kid}
    if typ is not _OMIT_TYP:
        header["typ"] = typ
    header.update(extra_header or {})
    header_b64 = _b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    claims_b64 = _b64u_encode(
        json.dumps(dict(claims), separators=(",", ":"), sort_keys=True).encode()
    )
    signature = _sign(key, SignatureAlgorithm.RS256, f"{header_b64}.{claims_b64}".encode("ascii"))
    return f"{header_b64}.{claims_b64}.{_b64u_encode(signature)}"


def test_the_hand_mint_helper_produces_a_genuinely_valid_token(rsa_key: rsa.RSAPrivateKey) -> None:
    """Guard-the-guard: without this, every ``_mint_with_typ`` test could be passing because the
    helper mints garbage rather than because the assertion under test fired."""
    jws = _mint_with_typ(rsa_key, "k1", _good_claims(), typ="JWT")
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


@pytest.mark.parametrize(
    "typ",
    [
        "at+jwt",  # RFC 9068 access token — same issuer, same key, passes every other rung
        "application/at+jwt",  # the RFC 7515 §4.1.9 long form of the same
        "logout+jwt",  # OIDC back-channel logout token
        "secevent+jwt",  # RFC 8417 security event token
        "JOSE",
        "",  # declared-but-empty is a declaration, not an absence
        123,  # non-string
    ],
)
def test_a_declared_non_id_token_typ_is_refused(rsa_key: rsa.RSAPrivateKey, typ: Any) -> None:
    jws = _mint_with_typ(rsa_key, "k1", _good_claims(), typ=typ)
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "wrong_token_type"


def test_an_absent_typ_still_validates(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 7519 §5.1 makes ``typ`` advisory and OIDC Core does not mandate it, so a conforming IdP
    that omits it must still authenticate. Making ``typ`` mandatory is a federation outage."""
    jws = _mint_with_typ(rsa_key, "k1", _good_claims())
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


@pytest.mark.parametrize("typ", ["JWT", "jwt", "application/jwt", "Application/JWT", "  JWT  "])
def test_a_media_type_prefixed_or_differently_cased_typ_still_validates(
    rsa_key: rsa.RSAPrivateKey, typ: str
) -> None:
    """``Application/JWT`` is the case that pins the normalisation ORDER: lower-case must happen
    BEFORE ``removeprefix("application/")``. Swap the two and this value alone still carries the
    prefix, so a conforming token is refused — the other four spellings pass either way."""
    jws = _mint_with_typ(rsa_key, "k1", _good_claims(), typ=typ)
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


# --- claims: the JOSE crit header (RFC 7515 section 4.1.11) -----------------------------------------


@pytest.mark.parametrize(
    "crit",
    [
        ["exp"],  # a well-formed crit naming an extension the engine does not implement
        ["b64"],  # RFC 7797's unencoded payload: real, and not implemented here
        ["exp", "b64"],
        [],  # RFC 7515 forbids an empty list
        ["alg"],  # a registered header name, which crit must not list
        "exp",  # not an array
        [1],  # a non-string entry
        None,  # present as null is present
    ],
)
def test_a_crit_header_is_refused_at_key_selection(rsa_key: rsa.RSAPrivateKey, crit: Any) -> None:
    """BACKLOG #6065. The engine implements no JWS header extension, so a properly signed token
    carrying ``crit`` in any form is invalid. The extensions it names are present in the header too,
    so the refusal cannot come from a crit naming a member the header lacks."""
    extensions = {"crit": crit, "exp": 1_000_300, "b64": True}
    jws = _mint_with_typ(rsa_key, "k1", _good_claims(), typ="JWT", extra_header=extensions)
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), oidc.JwksCache(fetch), clock=lambda: 1_000_100)
    assert exc.value.reason == "unsupported_crit"
    # Refused before the kid lookup, so the token spends no JWKS fetch.
    assert fetch.calls == 0


def test_typ_is_checked_before_crit(rsa_key: rsa.RSAPrivateKey) -> None:
    """The first step of the rung order: a token declaring another class AND carrying crit is
    refused as wrong_token_type, so this test fails if the crit check moves above the typ check."""
    jws = _mint_with_typ(
        rsa_key, "k1", _good_claims(), typ="at+jwt", extra_header={"crit": ["exp"]}
    )
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "wrong_token_type"


@pytest.mark.parametrize(
    ("header", "other_reason"),
    [
        ({"kid": ""}, "unknown_kid"),  # crit before the kid guard
        ({"alg": "ES256"}, "key_rejected"),  # crit before the alg pin (policy pins RS256 only)
    ],
)
def test_crit_is_checked_before_the_kid_guard_and_the_alg_pin(
    rsa_key: rsa.RSAPrivateKey, header: dict[str, Any], other_reason: str
) -> None:
    """The rung order the federation verifier's title states: typ, then crit, then kid, then the alg
    pin. A token failing both crit and a later rung is refused as unsupported_crit, and the same token
    without crit fails that later rung, so each case would catch crit moving below it."""
    claims = _good_claims()
    with pytest.raises(oidc.ClaimsError) as exc:
        jws = _mint_with_typ(rsa_key, "k1", claims, extra_header={"crit": ["exp"], **header})
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "unsupported_crit"
    with pytest.raises(oidc.ClaimsError) as control:
        jws = _mint_with_typ(rsa_key, "k1", claims, extra_header=header)
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert control.value.reason == other_reason


def test_the_crit_positive_control_validates(rsa_key: rsa.RSAPrivateKey) -> None:
    """Guard-the-guard for the crit cases: the same extension members WITHOUT ``crit`` validate, so
    those refusals come from ``crit`` and not from the other members the helper adds."""
    jws = _mint_with_typ(
        rsa_key, "k1", _good_claims(), typ="JWT", extra_header={"exp": 1_000_300, "b64": True}
    )
    principal = oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert principal.username == "jdoe"


def test_a_jwks_with_a_duplicate_kid_is_refused_as_ambiguous_kid(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6065 item 1 (S12-24). The JWKS refuses two usable keys under one kid; the ladder
    records that as ``ambiguous_kid``, an IdP key-set fault, not as the token's ``unknown_kid``."""
    # The refusal is on the kid alone, so the same key twice is enough (and needs no new keygen).
    body = _jwks_bytes(_rsa_jwk(rsa_key, "k1"), _rsa_jwk(rsa_key, "k1"))
    jws = _mint(rsa_key, "k1", _good_claims())
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(
            jws, _policy(), oidc.JwksCache(_CountingFetch(body)), clock=lambda: 1_000_100
        )
    assert exc.value.reason == "ambiguous_kid"


def test_only_the_fetching_lookup_sees_ambiguous_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """Pins the limit the claims.py comment states: a sign-in inside the min-refetch floor after the
    refused fetch gets the cache's throttled refusal, so it is recorded as unknown_kid."""
    body = _jwks_bytes(_rsa_jwk(rsa_key, "k1"), _rsa_jwk(rsa_key, "k1"))
    cache = oidc.JwksCache(_CountingFetch(body), clock=lambda: 0.0)
    jws = _mint(rsa_key, "k1", _good_claims())
    reasons = []
    for _ in range(2):
        with pytest.raises(oidc.ClaimsError) as exc:
            oidc.validate_id_token(jws, _policy(), cache, clock=lambda: 1_000_100)
        reasons.append(exc.value.reason)
    assert reasons == ["ambiguous_kid", "unknown_kid"]


def test_any_other_jwks_fault_is_still_unknown_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    """The ambiguous_kid arm is narrow: a JWKS with no usable key still reads as unknown_kid."""
    jws = _mint(rsa_key, "k1", _good_claims())
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(
            jws,
            _policy(),
            oidc.JwksCache(_CountingFetch(_jwks_bytes())),
            clock=lambda: 1_000_100,
        )
    assert exc.value.reason == "unknown_kid"


def test_a_jwks_wait_that_runs_out_is_recorded_as_jwks_refresh_busy(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6905. A sign-in whose JWKS lookup waited out ``gate_wait_seconds`` behind a refresh
    another sign-in holds is refused ``jwks_refresh_busy``: the IdP was slow, and the token's kid
    was never judged, so ``unknown_kid`` would misstate the cause in the audit row. The test holds
    the cache's gate to stand in for that refresh."""
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    cache = oidc.JwksCache(fetch, gate_wait_seconds=0.1)
    jws = _mint(rsa_key, "k1", _good_claims())
    assert cache._gate.acquire(timeout=10)
    try:
        with pytest.raises(oidc.ClaimsError) as exc:
            oidc.validate_id_token(jws, _policy(), cache, clock=lambda: 1_000_100)
    finally:
        cache._gate.release()
    assert exc.value.reason == "jwks_refresh_busy"
    assert exc.value.reason != "unknown_kid"
    assert fetch.calls == 0, "the busy lookup must not fetch"
    # Once the gate is free the same token verifies, so nothing about the token was refused.
    assert oidc.validate_id_token(jws, _policy(), cache, clock=lambda: 1_000_100) is not None


def test_an_events_bearing_claim_set_is_refused_under_its_own_slug(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """A Security Event Token (RFC 8417) is not an id_token even when the issuer and key match."""
    jws = _mint(
        rsa_key,
        "k1",
        _good_claims(events={"http://schemas.openid.net/event/backchannel-logout": {}}),
    )
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "unexpected_events_claim"


def test_the_events_rejection_precedes_the_nonce_rung(rsa_key: rsa.RSAPrivateKey) -> None:
    """A real back-channel logout token carries ``events`` and NO ``nonce``. If the events check ran
    in ladder order it would be refused as ``nonce_mismatch`` — indicting the browser binding and
    telling the operator the wrong thing about why the login failed."""
    logout_ish = _good_claims(events={"http://schemas.openid.net/event/backchannel-logout": {}})
    del logout_ish["nonce"]
    jws = _mint(rsa_key, "k1", logout_ish)
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "unexpected_events_claim"


@pytest.mark.parametrize(
    ("drop", "reason"),
    [("sub", "claim_sub_missing"), ("iat", "claim_not_numeric")],
)
def test_a_token_missing_a_required_id_token_claim_is_refused(
    rsa_key: rsa.RSAPrivateKey, drop: str, reason: str
) -> None:
    """The positive arm. ``sub`` and ``iat`` are REQUIRED of an id_token by OIDC Core 2. Before this,
    a token with no ``sub`` minted ``FederatedPrincipal(subject="")`` and that empty string was
    written into the ``auth.login_success`` audit as though it were evidence."""
    without = _good_claims()
    del without[drop]
    jws = _mint(rsa_key, "k1", without)
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == reason


@pytest.mark.parametrize("bad_sub", ["", 12345, None])
def test_a_non_string_or_empty_sub_is_refused(rsa_key: rsa.RSAPrivateKey, bad_sub: Any) -> None:
    jws = _mint(rsa_key, "k1", _good_claims(sub=bad_sub))
    with pytest.raises(oidc.ClaimsError) as exc:
        oidc.validate_id_token(jws, _policy(), _cache_for(rsa_key), clock=lambda: 1_000_100)
    assert exc.value.reason == "claim_sub_missing"


# --- flow: PKCE + the flow cache -------------------------------------------------------------------


def test_pkce_challenge_is_s256_of_the_verifier() -> None:
    import hashlib

    verifier, challenge = oidc.generate_pkce()
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    assert challenge == expected.decode()


def test_flow_round_trip_binds_and_is_single_use() -> None:
    cache = oidc.FlowCache(clock=lambda: 0.0)
    flow_id, flow = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    got, consumed = cache.pop_if_state_matches(flow_id, flow.state)
    assert got is not None and got.state == flow.state and consumed
    assert cache.pop_if_state_matches(flow_id, flow.state) == (None, False)  # single-use


def test_a_consumed_flows_age_stops_at_its_consumption() -> None:
    """RED when: ``FlowCache.age`` keeps counting after ``pop_if_state_matches`` consumed the flow
    (vault BACKLOG #3221 item K5). A callback leg reads the age after its own work, such as a store
    read, so that work must not count as time the person spent before the callback arrived."""
    clock = [0.0]
    cache = oidc.FlowCache(clock=lambda: clock[0])
    flow_id, flow = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    assert cache.age(flow) == 0.0 and flow.redeemed is None
    clock[0] = 0.5
    assert cache.age(flow) == 0.5, "an unconsumed flow ages with the clock"
    got, consumed = cache.pop_if_state_matches(flow_id, flow.state)
    assert consumed and got is not None and got.redeemed == 0.5
    clock[0] = 30.0
    assert cache.age(got) == 0.5


def test_a_flow_is_consumed_only_by_its_own_state() -> None:
    """BACKLOG #3198. A missing or wrong ``state`` leaves the flow staged, so a forged callback
    cannot spend the one the real IdP return needs. The matching state consumes it once."""
    cache = oidc.FlowCache(clock=lambda: 0.0)
    flow_id, flow = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    for forged in (None, "", "forged-" + flow.state, "café"):
        got, consumed = cache.pop_if_state_matches(flow_id, forged)
        assert got is not None and not consumed, forged
    got, consumed = cache.pop_if_state_matches(flow_id, flow.state)
    assert got is not None and got.state == flow.state and consumed
    assert cache.pop_if_state_matches(flow_id, flow.state) == (None, False)  # single-use


def test_flow_expires() -> None:
    clock = [0.0]
    cache = oidc.FlowCache(ttl_seconds=100.0, clock=lambda: clock[0])
    flow_id, flow = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    clock[0] = 200.0
    assert cache.pop_if_state_matches(flow_id, flow.state) == (None, False)
    assert cache._entries == {}, "an expired flow found on lookup is dropped"


def test_the_caches_own_ttl_and_clock_set_a_flows_deadline() -> None:
    """BACKLOG #6902. RED when: the deadline comes from a TTL or a clock other than the cache's
    own, such as ``start_flow``'s old defaults of 300 s on ``time.monotonic``. This clock starts far
    from ``time.monotonic`` and the TTL is far from 300 s, so either mistake moves the deadline."""
    clock = [1e9]
    cache = oidc.FlowCache(ttl_seconds=7.0, clock=lambda: clock[0])
    flow_id, flow = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    assert flow.deadline == 1e9 + 7.0
    clock[0] = 1e9 + 6.5
    assert cache.peek(flow_id) is not None, "the flow lives until the cache's own TTL runs out"
    clock[0] = 1e9 + 7.0
    assert cache.peek(flow_id) is None, "the cache's TTL, not the module default, ends it"
    assert cache.pop_if_state_matches(flow_id, flow.state) == (None, False)


def test_put_replaces_a_deadline_set_before_staging() -> None:
    """BACKLOG #6902. A flow handed straight to ``put`` with a deadline of its own is held to the
    cache's TTL on the cache's clock, so no caller can set a deadline the cache then reads on
    another clock."""
    clock = [50.0]
    cache = oidc.FlowCache(ttl_seconds=10.0, clock=lambda: clock[0])
    flow = oidc.PendingFlow(
        state="st",
        nonce="n",
        code_verifier="v",
        return_to="/ui",
        client_ip="10.0.0.1",
        deadline=1e12,
    )
    staged = cache.put("flow-1", flow)
    assert staged.deadline == 60.0 and staged.started == 50.0
    clock[0] = 60.0
    assert cache.peek("flow-1") is None


#: TTLs the cache must refuse, each with the reason it is wrong. The cache's TTL alone sets every
#: deadline, so each of these would keep a flow, holding its cap slot for good, or expire it as it
#: is staged (BACKLOG #6902).
_BAD_FLOW_TTLS: dict[str, object] = {
    "zero": 0.0,
    "negative": -5.0,
    "nan": float("nan"),
    "inf": float("inf"),
    "-inf": float("-inf"),
    # A bool is not a number of seconds; True would have built a one-second TTL.
    "true": True,
    "false": False,
    # Positive, yet too small to move a clock reading of 1e9: the deadline equals the stamp.
    "too-small-to-move-the-clock": 1e-300,
    "below-the-floor": 0.5,
    # Finite, yet past any deadline that ever arrives.
    "huge-finite": 1e300,
    "above-the-ceiling": 86_400.5,
    # math.isfinite raised OverflowError on this rather than a ValueError.
    "int-too-large-for-a-float": 10**400,
    "decimal-nan": Decimal("NaN"),
    "decimal-signalling-nan": Decimal("sNaN"),
    "decimal-that-rounds-to-zero": Decimal("1e-400"),
    "not-a-number": [300],
    # The shared rule reads text, as a setting can arrive; this cache's caller passes a number.
    "text": "300",
}


@pytest.mark.parametrize("ttl", list(_BAD_FLOW_TTLS.values()), ids=list(_BAD_FLOW_TTLS))
def test_a_flow_cache_refuses_a_ttl_outside_its_bounds(ttl: Any) -> None:
    """BACKLOG #6902. RED when: the cache builds with this TTL, or the refusal is not a
    ValueError."""
    with pytest.raises(ValueError, match="FlowCache ttl_seconds") as raised:
        oidc.FlowCache(ttl_seconds=ttl)
    assert "value withheld" in str(raised.value)


@pytest.mark.parametrize(
    "ttl", [1.0, 7, 300.0, 86_400.0, Decimal("300"), Fraction(601, 2)], ids=str
)
def test_a_flow_cache_reads_a_ttl_inside_its_bounds_as_a_float(ttl: Any) -> None:
    """BACKLOG #6902. The control for the refusals above, at both bounds. Each TTL is stored as a
    float, a Decimal or a Fraction included, so ``put`` adds it to a float clock reading."""
    clock = [1e9]
    cache = oidc.FlowCache(ttl_seconds=ttl, clock=lambda: clock[0])
    flow = oidc.PendingFlow(
        state="st", nonce="n", code_verifier="v", return_to="/ui", client_ip="10.0.0.1"
    )
    staged = cache.put("flow-1", flow)
    assert staged.deadline == 1e9 + float(ttl) and staged.deadline > staged.started
    assert type(cache._ttl) is float


@pytest.mark.parametrize("ttl", [86_400.5 + 0.123456789, 0.987654321, 1e300])
def test_a_flow_cache_ttl_refusal_withholds_the_value(ttl: float) -> None:
    """BACKLOG #6902, docs/REVIEW-STANDARDS.md R12. The refusal names the key and the bounds, never
    the value, as the transport setting readers do; nor does anything it chains."""
    with pytest.raises(ValueError) as raised:
        oidc.FlowCache(ttl_seconds=ttl)
    chain = "".join(traceback.format_exception(raised.value))
    for spelling in (repr(ttl), str(ttl), f"{ttl:g}"):
        assert spelling not in chain, spelling


def test_flow_cache_rejects_when_full_never_evicts() -> None:
    """A start-leg flood must be REFUSED, not silently drop an earlier legitimate flow."""
    cache = oidc.FlowCache(global_cap=2, per_ip_cap=99, clock=lambda: 0.0)
    a, _ = oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.1")
    oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.2")
    with pytest.raises(oidc.FlowCacheFullError):
        oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.3")
    assert cache.peek(a) is not None  # the earliest flow survived the flood


def test_per_ip_cap_contains_one_source() -> None:
    cache = oidc.FlowCache(global_cap=99, per_ip_cap=2, clock=lambda: 0.0)
    oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.9")
    oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.9")
    with pytest.raises(oidc.FlowCacheFullError):
        oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.9")
    # a different source is unaffected
    oidc.start_flow(cache, return_to="/ui", client_ip="10.0.0.8")


def test_state_comparison_is_constant_time() -> None:
    assert oidc.state_matches("abc", "abc")
    assert not oidc.state_matches("abc", "abd")


def test_authorization_url_carries_pkce_and_response_mode() -> None:
    import urllib.parse

    url = oidc.build_authorization_url(
        authorization_endpoint="https://idp.example/authorize",
        client_id="mefor-console",
        redirect_uri="http://localhost:8765/ui/oidc/callback",
        state="st",
        nonce="no",
        code_challenge="ch",
        scopes=["openid", "profile"],
        max_age=43200,
    )
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert q["code_challenge_method"] == ["S256"]
    assert q["response_type"] == ["code"]
    assert q["scope"] == ["openid profile"]


# --- exchange_code: hermetic (injected opener) -----------------------------------------------------


class _FakeResp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self, _n: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *_a: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self.request: Any = None

    def open(self, req: Any, timeout: float = 0.0) -> _FakeResp:
        self.request = req
        return _FakeResp(self._body)


def test_exchange_code_posts_pkce_and_returns_payload() -> None:
    opener = _FakeOpener(json.dumps({"id_token": "x.y.z", "token_type": "Bearer"}).encode())
    payload = oidc.exchange_code(
        token_endpoint="https://idp.example/token",
        client_id="mefor-console",
        client_auth=oidc.ClientSecretPost("s3cr3t"),
        code="the-code",
        redirect_uri="http://localhost:8765/ui/oidc/callback",
        code_verifier="the-verifier",
        opener=opener,  # type: ignore[arg-type]
    )
    assert payload["id_token"] == "x.y.z"
    sent = opener.request.data.decode()
    assert "grant_type=authorization_code" in sent
    assert "code_verifier=the-verifier" in sent


def test_exchange_code_without_id_token_raises() -> None:
    opener = _FakeOpener(json.dumps({"access_token": "a"}).encode())
    with pytest.raises(oidc.FlowError, match="no id_token"):
        oidc.exchange_code(
            token_endpoint="https://idp.example/token",
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=opener,  # type: ignore[arg-type]
        )


class _RaisingOpener:
    """An opener that raises whatever it is handed — for the token endpoint's two refusal paths."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def open(self, req: Any, timeout: float = 0.0) -> Any:
        raise self._exc


def test_exchange_code_token_endpoint_errors_leave_no_exception_chain() -> None:
    """Both token-endpoint refusals must sever the chain, not merely suppress it.

    ``FlowError`` reports the RFC 6749 status (or the transport error's class name) and deliberately
    withholds the response body, which can echo this POST's request params — the client secret among
    them. ``raise ... from None`` did NOT deliver that: it clears ``__cause__`` and sets
    ``__suppress_context__``, but LEAVES ``__context__`` populated. The flag stops the default
    traceback printer walking; it does not detach the exception, so the ``HTTPError`` — a readable
    response object — stayed reachable by attribute. Raising outside the handler empties both."""
    http_error = urllib.error.HTTPError(
        "https://idp.example/token",
        400,
        "Bad Request",
        {},  # type: ignore[arg-type]
        io.BytesIO(b'{"error":"invalid_client","hint":"client_secret=SYNTHETIC-SECRET"}'),
    )
    for raised, match in (
        (http_error, "returned HTTP 400"),
        (urllib.error.URLError("connection refused"), "unreachable"),
    ):
        with pytest.raises(oidc.FlowError, match=match) as excinfo:
            oidc.exchange_code(
                token_endpoint="https://idp.example/token",
                client_id="c",
                client_auth=oidc.ClientSecretPost("SYNTHETIC-SECRET"),
                code="x",
                redirect_uri="http://localhost/cb",
                code_verifier="v",
                opener=_RaisingOpener(raised),  # type: ignore[arg-type]
            )
        exc = excinfo.value
        assert exc.__cause__ is None
        assert exc.__context__ is None, (
            f"{type(raised).__name__} is still reachable on __context__ — `from None` only sets "
            "__suppress_context__; raise from outside the `except` block"
        )
        assert "SYNTHETIC-SECRET" not in f"{exc!r}"


@pytest.mark.parametrize(
    ("build_body", "hint"),
    [
        # Unquoted token: a JSONDecodeError, whose `.doc` is the whole reply.
        pytest.param(
            lambda m: b'{"id_token": ' + m, "JSONDecodeError at line 1, column", id="bad-json"
        ),
        # A byte that is not UTF-8: a UnicodeDecodeError, whose `.object` is the whole reply.
        pytest.param(
            lambda m: b'{"id_token": "' + m + b'\xff"}', "(UnicodeDecodeError)", id="bad-utf8"
        ),
    ],
)
def test_exchange_code_unparseable_reply_leaves_it_off_the_exception_chain(
    build_body: Callable[[bytes], bytes], hint: str
) -> None:
    """A token reply that is not JSON must not ride the raised FlowError's chain (BACKLOG #2048).

    The reply carries tokens. ``from exc`` put the decode error on ``__cause__``, and that error
    holds the WHOLE reply (``JSONDecodeError.doc``, ``UnicodeDecodeError.object``). The marker is
    built at run time so ``traceback``'s echoed source lines cannot carry it. The chain asserts are
    the discriminating ones; the rendering check guards against a message that interpolates the
    reply. Frame locals are out of scope: ``exchange_code``'s frame still holds ``body``."""
    marker = ("SYNTH" + uuid.uuid4().hex).encode()
    with pytest.raises(oidc.FlowError, match="not valid JSON") as excinfo:
        oidc.exchange_code(
            token_endpoint="https://idp.example/token",
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=_FakeOpener(build_body(marker)),  # type: ignore[arg-type]
        )
    err = excinfo.value
    assert err.__cause__ is None
    assert err.__context__ is None, "the decode error (and the reply on it) is still on __context__"
    assert hint in str(err)
    assert marker.decode() not in "".join(traceback.format_exception(err))


def test_exchange_code_too_deep_reply_is_a_flow_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """json's depth limit is a ``RecursionError``, which the old ``ValueError`` arm did not reach, so a
    deeply nested reply escaped ``exchange_code`` as a non-FlowError and skipped the audited
    login-failure path. The trigger is a raised ``RecursionError``, not a deep body, because the depth
    where json's C decoder gives out is a property of the runner (BACKLOG #1222)."""
    from messagefoundry import redaction

    def _recursing_loads(*_args: object, **_kwargs: object) -> object:
        raise RecursionError("simulated deep nesting")

    stand_in = SimpleNamespace(loads=_recursing_loads, JSONDecodeError=json.JSONDecodeError)
    monkeypatch.setattr(redaction, "json", stand_in)
    with pytest.raises(oidc.FlowError, match=r"not valid JSON \(RecursionError\)") as excinfo:
        oidc.exchange_code(
            token_endpoint="https://idp.example/token",
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=_FakeOpener(b'{"id_token": "x.y.z"}'),  # type: ignore[arg-type]
        )
    assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None


def _refusing_exchange(status: int, body: bytes = b'{"error":"invalid_grant"}') -> None:
    oidc.exchange_code(
        token_endpoint="https://idp.example/token",
        client_id="c",
        client_auth=oidc.ClientSecretPost("SYNTHETIC-SECRET"),
        code="x",
        redirect_uri="http://localhost/cb",
        code_verifier="v",
        opener=_RaisingOpener(  # type: ignore[arg-type]
            urllib.error.HTTPError(
                "https://idp.example/token",
                status,
                "refused",
                {},  # type: ignore[arg-type]
                io.BytesIO(body),
            )
        ),
    )


@pytest.mark.parametrize(
    ("status", "body"),
    [
        # RFC 6749 section 5.2's answer to a bad code, and the same code on an IdP that uses 403.
        (400, b'{"error":"invalid_grant"}'),
        (403, b'{"error":"invalid_grant"}'),
        # The engine's own faults are 4xx too, and land here on purpose: the audit row's status tells
        # them apart, and no body is read to do it.
        (400, b'{"error":"invalid_client","hint":"client_secret=SYNTHETIC-SECRET"}'),
        (401, b'{"error":"invalid_client"}'),
        (403, b"<html>blocked</html>"),
        (429, b""),
    ],
)
def test_every_4xx_is_the_endpoint_answering(status: int, body: bytes) -> None:
    """BACKLOG #1948. A signed-out caller chooses the ``code``, so an answer to it must be told apart
    from an outage, and stay a FlowError so every existing ``except FlowError`` still catches it. The
    chain is severed as for its parent, and nothing from the body reaches the error."""
    with pytest.raises(oidc.TokenRefusedError, match=f"returned HTTP {status}") as excinfo:
        _refusing_exchange(status, body)
    assert isinstance(excinfo.value, oidc.FlowError)
    assert excinfo.value.status == status
    assert excinfo.value.__context__ is None and excinfo.value.__cause__ is None
    assert "SYNTHETIC-SECRET" not in f"{excinfo.value!r}"
    assert "error" not in str(excinfo.value)


@pytest.mark.parametrize("status", [500, 502, 503, 302])
def test_a_5xx_or_3xx_is_the_endpoint_answering_too(status: int) -> None:
    """BACKLOG #1948's residual, reversed on purpose by the Manager decision of 2026-10-06. This
    test used to pin a 5xx and a 3xx as a plain FlowError that marks the IdP unavailable. A faulty
    IdP may answer a caller's bad code with a 5xx, so that let any caller hide the federated link.
    Every received status is now the endpoint answering, carried with its status."""
    with pytest.raises(oidc.TokenRefusedError, match=f"returned HTTP {status}") as excinfo:
        _refusing_exchange(status)
    assert excinfo.value.status == status
    assert not isinstance(excinfo.value, oidc.TokenEndpointUnreachableError)
    assert excinfo.value.__context__ is None and excinfo.value.__cause__ is None


@pytest.mark.parametrize(
    "raised",
    [
        pytest.param(urllib.error.URLError("connection refused"), id="refused"),
        pytest.param(TimeoutError("timed out"), id="timeout"),
        pytest.param(ConnectionResetError("reset"), id="reset"),
        pytest.param(urllib.error.URLError(OSError("name or service not known")), id="dns"),
    ],
)
def test_a_transport_failure_is_the_only_unreachable_outcome(raised: BaseException) -> None:
    """The control for the arm above: no status arrived, so this is the one outcome that may still
    mark the IdP unavailable."""
    with pytest.raises(oidc.TokenEndpointUnreachableError, match="unreachable") as excinfo:
        oidc.exchange_code(
            token_endpoint="https://idp.example/token",
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=_RaisingOpener(raised),  # type: ignore[arg-type]
        )
    assert not isinstance(excinfo.value, oidc.TokenRefusedError)
    assert excinfo.value.__context__ is None and excinfo.value.__cause__ is None


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (b"not json", "not valid JSON"),
        (b"[1, 2]", "not a JSON object"),
        (b'{"error": "invalid_grant"}', "carries no id_token"),
        (b'{"id_token": 7}', "non-string id_token"),
    ],
)
def test_a_2xx_with_no_usable_token_is_the_endpoint_answering(body: bytes, match: str) -> None:
    """A faulty IdP may answer a bad code with a 2xx that carries no token. The endpoint still
    answered, so this is not an outage either (Manager decision 2026-10-06)."""
    with pytest.raises(oidc.TokenRefusedError, match=match) as excinfo:
        oidc.exchange_code(
            token_endpoint="https://idp.example/token",
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=_FakeOpener(body),  # type: ignore[arg-type]
        )
    assert excinfo.value.status == 200


class _TripwireOpener:
    """An opener that fails the test if it is ever reached — the shape a "refused before the wire"
    claim needs. A stub that returned a body could not tell a refusal apart from a completed POST."""

    def open(self, req: Any, timeout: float = 0.0) -> Any:
        raise AssertionError("an unmeasured token-endpoint request reached the opener")


def test_exchange_code_refuses_an_over_length_token_endpoint() -> None:
    """BACKLOG #1048 (ASVS 4.2.5): the token-exchange POST had no send-time length guard — the whole
    ``auth`` package carried zero length measurement, so the one outbound request the OIDC relying
    party makes was the unmeasured limb of the 4.2.5 partial.

    ``token_endpoint`` is operator-static config (validated https at load), so this is the weaker of
    the two limbs and not attacker-influenced. It still earns the bound: an ``env()`` value that
    resolved to an unexpected blob surfaces here as a clear refusal instead of a wire-level surprise
    on the first federated login.

    Mutation: delete the ``find_outbound_length_violation`` call in ``exchange_code``. Red:
    AssertionError from the tripwire — the over-long request reached the opener."""
    with pytest.raises(oidc.FlowError, match="over the 8192-char limit"):
        oidc.exchange_code(
            token_endpoint="https://idp.example/" + "t" * 9000,
            client_id="c",
            client_auth=None,
            code="x",
            redirect_uri="http://localhost/cb",
            code_verifier="v",
            opener=_TripwireOpener(),  # type: ignore[arg-type]
        )


def test_exchange_code_length_guard_reuses_the_one_outbound_bound() -> None:
    """The limit is not re-declared in ``auth``: the guard calls the same measurement every other
    HTTP egress uses, so there is one definition of "too long" and no third constant to drift.

    Live positive control for the refusal above — it proves the number that test matches is the
    shipped limit rather than a value that merely happens to agree with it."""
    from messagefoundry.transports.rest import MAX_OUTBOUND_URL_LEN

    assert MAX_OUTBOUND_URL_LEN == 8192, (
        "the shared outbound URL bound moved; the OIDC guard follows it automatically but the "
        "message the refusal test matches does not"
    )


def test_exchange_code_still_posts_an_endpoint_that_fits() -> None:
    """Positive control: a normal endpoint must still reach the opener. Without it, a guard that
    refused EVERY token exchange would pass the refusal test above."""
    opener = _FakeOpener(json.dumps({"id_token": "x.y.z"}).encode())
    payload = oidc.exchange_code(
        token_endpoint="https://idp.example/token",
        client_id="c",
        client_auth=None,
        code="x",
        redirect_uri="http://localhost/cb",
        code_verifier="v",
        opener=opener,  # type: ignore[arg-type]
    )
    assert payload["id_token"] == "x.y.z"
    assert opener.request is not None, "the request must have been handed to the opener"


def test_non_ascii_state_is_a_plain_non_match_not_a_crash() -> None:
    """``state`` is raw query-string input, and ``hmac.compare_digest`` RAISES TypeError on a str
    carrying non-ASCII. Comparing directly would turn ``?state=café`` into an unhandled 500 on an
    unauthenticated route — skipping the audited ``state_mismatch`` branch entirely, so a prober
    could evade the closed-set audit trail the ADR requires of every reject path."""
    assert oidc.state_matches("abc123", "café") is False
    assert oidc.state_matches("abc123", "日本語") is False
    assert oidc.state_matches("abc123", "") is False
    # The ASCII path is unchanged — still a real constant-time comparison, not a weakened one.
    assert oidc.state_matches("abc123", "abc123") is True
    assert oidc.state_matches("abc123", "abc124") is False


# --- jwks cache: THREAD SAFETY (BACKLOG: the OIDC concurrent-bind worker crash) ---------------------


class _BlockingFetch:
    """A fetch that parks INSIDE the refresh window, so the race is forced rather than hoped for.

    ``_refresh`` arms the refetch floor, then calls this, then publishes the parsed keys. Parking here
    holds the cache in exactly the state a concurrent reader must survive: floor armed, keys absent.
    """

    def __init__(self, body: bytes, *, first: bytes | None = None) -> None:
        self.body = body
        self.first = first  # when given, answers the first call at once, unparked
        self.calls = 0
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self) -> bytes:
        self.calls += 1
        if self.first is not None and self.calls == 1:
            return self.first
        self.entered.set()
        # Bounded. A missed release must fail the assertion below, never hang the worker: an
        # unbounded wait here is the exact shape that got a pytest-xdist worker killed by the
        # per-test timeout and reported as "worker crashed" with no stack.
        assert self.release.wait(timeout=10), "the test never released the parked fetch"
        return self.body


def test_a_concurrent_reader_is_not_refused_while_the_first_fetch_is_in_flight(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """Two threads, one COLD cache: the second must get the key, not a throttle refusal.

    REDS WITHOUT THE LOCK, and this is the whole point. ``_refresh`` writes
    ``_last_fetch_attempt`` BEFORE it writes ``_state``. A reader arriving between those two writes
    finds ``_state is None`` (so no cached key to serve) and ``_may_fetch`` False (so no fetch
    allowed), and falls through to ``JwksError``. Nothing is torn; the two attributes simply become
    visible in an order that describes a state the cache is never supposed to present.

    WHY THIS IS NOT MERELY A TEST CONCERN. ``get_key`` is reached from ``_exchange_and_validate``
    under ``asyncio.to_thread``, so two concurrent first logins really do arrive on two OS threads.
    Per CLAUDE.md section 0 there are zero deployments, so this is written in the conditional: a
    deploying site WOULD see one of two simultaneous first sign-ins refused ``unknown_kid``.
    """
    body = _jwks_bytes(_rsa_jwk(rsa_key, "k1"))
    fetch = _BlockingFetch(body)
    cache = oidc.JwksCache(fetch, min_refetch_seconds=300.0)

    results: dict[str, object] = {}

    def call(tag: str) -> None:
        try:
            results[tag] = cache.get_key("k1", alg=SignatureAlgorithm.RS256)
        except BaseException as exc:  # noqa: BLE001 - the failure IS the subject; re-raised below
            results[tag] = exc

    first = threading.Thread(target=call, args=("first",), daemon=True)
    first.start()
    assert fetch.entered.wait(timeout=10), "the first caller never reached the fetch"

    # The second caller now arrives with the floor armed and the keys still unpublished. Under the
    # lock it blocks here; without it, it raises immediately.
    second = threading.Thread(target=call, args=("second",), daemon=True)
    second.start()
    second.join(timeout=0.5)  # long enough for the unlocked path to have already raised

    fetch.release.set()
    first.join(timeout=10)
    second.join(timeout=10)
    assert not first.is_alive() and not second.is_alive(), "a caller never finished"

    for tag in ("first", "second"):
        got = results.get(tag)
        assert not isinstance(got, BaseException), f"{tag} caller was refused: {got!r}"

    assert results["first"] is results["second"], "both callers must get the same cached key object"
    # ONE fetch, not two: the loser must wait for the winner rather than re-fetch. Without this the
    # lock could be "fixed" by simply letting both fetch, which reopens the amplification bound that
    # test_unknown_kid_is_throttled_by_the_min_refetch_floor exists to hold.
    assert fetch.calls == 1, f"expected exactly one fetch, got {fetch.calls}"


def _run_lookup(
    cache: oidc.JwksCache, kid: str, results: dict[str, object], tag: str
) -> threading.Thread:
    def call() -> None:
        try:
            results[tag] = cache.get_key(kid, alg=SignatureAlgorithm.RS256)
        except BaseException as exc:  # noqa: BLE001 - the failure IS the subject; asserted on
            results[tag] = exc

    thread = threading.Thread(target=call, daemon=True)
    thread.start()
    return thread


class _Warm:
    """A cache that fetched ``k1`` at 0 s, its clock moved to ``at``, past the 300 s refetch floor,
    so the next miss fetches, and that fetch parks until released. The TTL is the default 3600 s.
    ``ticked`` is set on every clock read, which shows a lookup has entered the cache."""

    def __init__(
        self, rsa_key: rsa.RSAPrivateKey, later: bytes, *, at: float, gate_wait: float = 10.0
    ) -> None:
        self._then: float | None = None
        self._lock = threading.Lock()
        self.fetch = _BlockingFetch(later, first=_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
        self.now = [0.0]
        self.ticked = threading.Event()
        self.cache = oidc.JwksCache(
            self.fetch, min_refetch_seconds=300.0, clock=self._clock, gate_wait_seconds=gate_wait
        )
        self.warm = self.cache.get_key("k1", alg=SignatureAlgorithm.RS256)
        self.now[0] = at

    def then(self, value: float) -> None:
        """Make every clock read after the next one return ``value``. The next read still returns
        the current time, decided inside the read, so no other thread's timing can move it."""
        with self._lock:
            self._then = value

    def _clock(self) -> float:
        with self._lock:
            value = self.now[0]
            if self._then is not None:
                self.now[0], self._then = self._then, None
        self.ticked.set()
        return value


def _warm_cache(
    rsa_key: rsa.RSAPrivateKey, later: bytes, *, at: float = 400.0, gate_wait: float = 10.0
) -> tuple[oidc.JwksCache, _BlockingFetch, object]:
    warm = _Warm(rsa_key, later, at=at, gate_wait=gate_wait)
    return warm.cache, warm.fetch, warm.warm


def test_a_cached_kid_lookup_does_not_wait_on_a_stalled_refresh(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6905. An unknown ``kid`` starts a refresh that stalls on the IdP; a lookup of a kid
    already cached and within its TTL must return at once rather than queue behind the network call.

    REDS when the fast path takes the gate the refresh holds: the cached lookup then waits for the
    release.
    """
    later = _jwks_bytes(_rsa_jwk(rsa_key, "k1"), _rsa_jwk(rsa_key, "k2"))
    # A gate wait far past the join below, so a fast path that took the gate could not return in
    # time through the wait's timeout and its gate-free re-read.
    cache, fetch, warm = _warm_cache(rsa_key, later, gate_wait=60.0)

    results: dict[str, object] = {}
    stalled = _run_lookup(cache, "k2", results, "stalled")
    assert fetch.entered.wait(timeout=10), "the unknown-kid lookup never reached the fetch"
    try:
        cached = _run_lookup(cache, "k1", results, "cached")
        cached.join(timeout=5)
        assert not cached.is_alive(), "a cached-kid lookup waited on the stalled refresh"
        assert results["cached"] is warm
    finally:
        fetch.release.set()
        stalled.join(timeout=10)
    assert not stalled.is_alive(), "the stalled lookup never finished"
    assert not isinstance(results["stalled"], BaseException), results["stalled"]
    assert fetch.calls == 2


def test_a_kid_past_its_ttl_is_not_served_while_the_refresh_withdrawing_it_runs(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6905 keeps this bound. Past the TTL, a lookup of ``k1`` refreshes, and the IdP's new
    key set withdraws ``k1``. A concurrent lookup of ``k1`` made while that refresh is parked must
    not be served the withdrawn key: only a key WITHIN the TTL skips the gate."""
    state = _Warm(rsa_key, _jwks_bytes(_rsa_jwk(rsa_key, "k2")), at=4000.0)
    cache, fetch = state.cache, state.fetch

    results: dict[str, object] = {}
    refreshing = _run_lookup(cache, "k1", results, "refreshing")
    assert fetch.entered.wait(timeout=10), "the expired-kid lookup never reached the fetch"
    state.ticked.clear()  # the refreshing lookup reads the clock no more until it publishes
    concurrent = _run_lookup(cache, "k1", results, "concurrent")
    try:
        assert state.ticked.wait(timeout=10), "the concurrent lookup never entered the cache"
        concurrent.join(timeout=0.5)  # time for a lookup that skips the gate to have returned
        assert concurrent.is_alive(), "the concurrent lookup returned while the refresh was parked"
    finally:
        fetch.release.set()
        refreshing.join(timeout=10)
        concurrent.join(timeout=10)
    assert not refreshing.is_alive() and not concurrent.is_alive(), "a lookup never finished"
    for tag in ("refreshing", "concurrent"):
        assert isinstance(results[tag], oidc.JwksError), f"{tag} was served: {results[tag]!r}"
    assert fetch.calls == 2


@pytest.mark.parametrize("kid", ["k1", "k9"], ids=["past-its-ttl", "unknown"])
def test_a_lookup_waiting_on_a_stalled_refresh_fails_closed_when_its_wait_runs_out(
    rsa_key: rsa.RSAPrivateKey, kid: str
) -> None:
    """BACKLOG #6905. A lookup that must wait for the gate a stalled refresh holds, for a key past
    its TTL or an unknown one, waits at most ``gate_wait_seconds`` and is then refused. It is never
    served the past-TTL key instead, and never left pinned for the length of the stall.

    REDS when the wait is unbounded: the waiter is then still parked when the refresh is released.
    """
    later = _jwks_bytes(_rsa_jwk(rsa_key, "k1"))
    cache, fetch, _ = _warm_cache(rsa_key, later, at=4000.0, gate_wait=0.2)

    results: dict[str, object] = {}
    refreshing = _run_lookup(cache, "k1", results, "refreshing")
    assert fetch.entered.wait(timeout=10), "the expired-kid lookup never reached the fetch"
    waiter = _run_lookup(cache, kid, results, "waiter")
    try:
        waiter.join(timeout=5)
        assert not waiter.is_alive(), "the waiting lookup stayed pinned behind the stalled refresh"
    finally:
        fetch.release.set()
        refreshing.join(timeout=10)
        waiter.join(timeout=10)
    refused = results["waiter"]
    assert isinstance(refused, JwksRefreshBusy), f"the waiter was not refused busy: {refused!r}"
    assert "waited 0.2s for a JWKS refresh" in str(refused)
    assert not isinstance(results["refreshing"], BaseException), results["refreshing"]
    assert fetch.calls == 2


def test_a_lookup_whose_wait_runs_out_serves_a_key_published_meanwhile(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6905. A lookup whose wait for the gate runs out reads the published keys once more
    without it, so a key that became current while it waited is served rather than refused. The
    gate is held by the test, and the clock moving back inside the TTL stands in for a publish.

    The lookup's first clock read returns 4000 s, past the TTL, and every later one 100 s, inside
    it; the clock decides that itself, so the first read always misses and the lookup cannot be
    served before it has waited. REDS without the re-read: the lookup is then refused although the
    key is current."""
    state = _Warm(rsa_key, b"", at=4000.0, gate_wait=0.2)
    cache = state.cache
    results: dict[str, object] = {}
    state.then(100.0)
    assert cache._gate.acquire(timeout=10)  # stands in for a refresh holding it across a fetch
    try:
        waiter = _run_lookup(cache, "k1", results, "waiter")
        waiter.join(timeout=10)
    finally:
        cache._gate.release()
    assert not waiter.is_alive(), "the lookup never finished"
    assert results["waiter"] is state.warm


@pytest.mark.parametrize(
    "value",
    [0, -1.0, float("nan"), float("inf"), threading.TIMEOUT_MAX * 2, True, "10"],
    ids=["zero", "negative", "nan", "inf", "past-timeout-max", "bool", "text"],
)
def test_the_cache_refuses_a_gate_wait_it_cannot_honour(value: float) -> None:
    """BACKLOG #6905. Zero would refuse every lookup that meets a refresh, and past
    ``threading.TIMEOUT_MAX`` ``Lock.acquire`` itself refuses; neither is clamped."""
    with pytest.raises(ValueError, match="gate_wait_seconds") as refused:
        oidc.JwksCache(lambda: b"", gate_wait_seconds=value)
    assert "value withheld" in str(refused.value)


def test_a_cached_kid_waits_once_the_refresh_in_flight_is_as_old_as_the_gate_wait(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #6905. A key within its TTL skips the gate only while the refresh in flight is
    younger than the gate wait. A refresh stalled past that age makes the lookup wait like any other
    and fail closed, so a key that refresh would withdraw does not keep verifying for the whole stall.

    REDS when a key within its TTL always skips the gate: the lookup is then served ``k1``."""
    later = _jwks_bytes(_rsa_jwk(rsa_key, "k2"))  # the stalled refresh would withdraw k1
    cache, fetch, _ = _warm_cache(rsa_key, later, gate_wait=0.2)

    results: dict[str, object] = {}
    stalled = _run_lookup(cache, "k2", results, "stalled")
    assert fetch.entered.wait(timeout=10), "the unknown-kid lookup never reached the fetch"
    try:
        threading.Event().wait(0.4)  # the refresh is now older than the 0.2 s gate wait
        cached = _run_lookup(cache, "k1", results, "cached")
        cached.join(timeout=10)
        assert not cached.is_alive(), "the cached-kid lookup never finished"
    finally:
        fetch.release.set()
        stalled.join(timeout=10)
    refused = results["cached"]
    assert isinstance(refused, JwksRefreshBusy), f"k1 was served past the bound: {refused!r}"


@pytest.mark.parametrize("site", ["first-read", "re-read-after-the-wait"])
def test_a_snapshot_a_refresh_replaces_during_the_skip_check_is_not_served(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, site: str
) -> None:
    """BACKLOG #6905. A stalled refresh that publishes, and clears the time it started, between a
    lookup's read of the snapshot and its skip check makes that check pass, although the snapshot
    read is older than the refresh. The stub skip check performs that publish itself, withdrawing
    ``k1``, so the interleaving happens on every run, at either gate-free read.

    REDS when the skip check is not followed by a check that the snapshot is still the published
    one: the withdrawn ``k1`` is then served from the old snapshot."""
    state = _Warm(rsa_key, b"", at=100.0, gate_wait=0.2)
    cache = state.cache
    publish_on = 1 if site == "first-read" else 2
    calls: list[None] = []

    def skip_check_that_a_publish_overtakes() -> bool:
        calls.append(None)
        if len(calls) < publish_on:
            return False  # a refresh older than the gate wait is in flight
        if len(calls) == publish_on:
            published = cache._state
            assert published is not None
            cache._state = replace(published, keys=MappingProxyType({}))
        return True

    monkeypatch.setattr(cache, "_may_skip_gate", skip_check_that_a_publish_overtakes)
    if site == "first-read":
        with pytest.raises(oidc.JwksError) as refused:
            cache.get_key("k1", alg=SignatureAlgorithm.RS256)
        assert not isinstance(refused.value, JwksRefreshBusy), refused.value
    else:
        # The test holds the gate, standing in for the refresh, so the lookup's wait runs out.
        assert cache._gate.acquire(timeout=10)
        try:
            with pytest.raises(JwksRefreshBusy, match="could not be confirmed current"):
                cache.get_key("k1", alg=SignatureAlgorithm.RS256)
        finally:
            cache._gate.release()
    assert len(calls) == publish_on


@pytest.mark.parametrize("field", ["ttl_seconds", "min_refetch_seconds"])
@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        pytest.param(Decimal("1"), id="decimal"),
        pytest.param("3600", id="text"),
    ],
)
def test_the_cache_refuses_an_interval_the_settings_can_never_produce(
    field: str, value: float
) -> None:
    """BACKLOG #6904. A NaN or infinite floor wedges key rotation after the first fetch, and a bool,
    text or other type is not a number of seconds. The settings produce none of them, so refusing
    them takes no value a site could configure. Each is a ValueError naming the field and
    withholding the value."""
    with pytest.raises(ValueError, match=field) as refused:
        _cache_with(field, value, lambda: b"")
    assert "value withheld" in str(refused.value)


def _cache_with(field: str, value: float, fetch: Callable[[], bytes]) -> oidc.JwksCache:
    if field == "ttl_seconds":
        return oidc.JwksCache(fetch, ttl_seconds=value)
    return oidc.JwksCache(fetch, min_refetch_seconds=value)


@pytest.mark.parametrize("field", ["ttl_seconds", "min_refetch_seconds"])
@pytest.mark.parametrize(
    "value",
    [-1, -0.5, 10**400],
    ids=["negative-int", "negative-float", "int-too-large-for-a-float"],
)
def test_the_cache_refuses_an_interval_the_settings_load_refuses(field: str, value: float) -> None:
    """BACKLOG #6904. The settings load refuses a negative for both knobs (BACKLOG #5318) and an int
    too large for a float, so the cache refuses the same values."""
    with pytest.raises(ValueError, match=field) as refused:
        _cache_with(field, value, lambda: b"")
    assert "value withheld" in str(refused.value)


@pytest.mark.parametrize("field", ["ttl_seconds", "min_refetch_seconds"])
@pytest.mark.parametrize(
    "value",
    [0, 365 * 24 * 3600 + 1, 10**300, 1e300],
    ids=["zero", "past-one-year", "huge-int-within-float-range", "huge-finite"],
)
def test_the_cache_accepts_any_value_the_settings_load_accepts(
    field: str, value: float, rsa_key: rsa.RSAPrivateKey
) -> None:
    """BACKLOG #6904. Every value the settings load accepts still builds the cache, so ``serve``
    does not refuse a value ``check`` and ``verify`` pass. An unknown kid then meets the throttled
    path, which must refuse with JwksError and nothing else."""
    cache = _cache_with(field, value, lambda: _jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    cache.get_key("k1", alg=SignatureAlgorithm.RS256)
    with pytest.raises(oidc.JwksError):
        cache.get_key("k9", alg=SignatureAlgorithm.RS256)


def test_a_zero_refetch_floor_removes_the_bound(rsa_key: rsa.RSAPrivateKey) -> None:
    """BACKLOG #6904. ``min_refetch_seconds`` of ``0`` removes the amplification bound, as the
    security-loosening report says: every unknown-kid lookup fetches."""
    fetch = _CountingFetch(_jwks_bytes(_rsa_jwk(rsa_key, "k1")))
    cache = oidc.JwksCache(fetch, min_refetch_seconds=0, clock=lambda: 0.0)
    for _ in range(3):
        with pytest.raises(oidc.JwksError):
            cache.get_key("k9", alg=SignatureAlgorithm.RS256)
    assert fetch.calls == 3
