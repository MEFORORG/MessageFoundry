# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The `verify --section federation` section (ADR 0142, BACKLOG #274).

The thing worth testing here is the HONESTY contract, not the happy path: a section that reported
PASS for config the settings validators already guarantee would be a wall of green proving nothing,
and a rung that was never reached must never read as passing.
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
from messagefoundry.verify.federation import run_federation_checks
from messagefoundry.verify.model import CheckResult, Status
from messagefoundry.verify.runner import ALL_SECTIONS

NONCE = "n-verify-1"


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _b64u_uint(v: int) -> str:
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwks_bytes(key: rsa.RSAPrivateKey, kid: str = "k1") -> bytes:
    n = key.public_key().public_numbers()
    return json.dumps(
        {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": kid,
                    "use": "sig",
                    "alg": "RS256",
                    "n": _b64u_uint(n.n),
                    "e": _b64u_uint(n.e),
                }
            ]
        }
    ).encode()


def _mint(key: rsa.RSAPrivateKey, **over: Any) -> str:
    now = time.time()
    claims: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": "mefor-console",
        "sub": "S-1-5-21-fed",
        "exp": now + 600,
        "iat": now,
        "auth_time": now,  # REQUIRED since BACKLOG #1150 (max_age is always requested)
        "nonce": NONCE,
        "preferred_username": "jdoe@corp.example",
        "amr": ["pwd", "mfa"],
    }
    claims.update(over)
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


def _mint_raw(key: rsa.RSAPrivateKey, claims: dict[str, Any]) -> str:
    """Sign an EXACT claims dict — needed to omit a claim entirely, which _mint cannot express."""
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


def _settings(**over: Any) -> ServiceSettings:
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
    }
    auth.update(over)
    return ServiceSettings.model_validate(
        {"auth": auth, "api": {"public_origin": "https://ops.example"}}
    )


def _by_id(rows: list[CheckResult]) -> dict[str, CheckResult]:
    return {r.id: r for r in rows}


def test_federation_is_a_runnable_section() -> None:
    assert "federation" in ALL_SECTIONS
    # manual.ad stays: it covers AD/Kerberos sign-in, not federation, and ids are namespaced.
    assert all(not s.startswith("fed") for s in ALL_SECTIONS if s != "federation")


def test_disabled_emits_exactly_one_skip_row() -> None:
    """A non-federated deployment's report gains ONE line and its exit code is unchanged."""
    rows = run_federation_checks(ServiceSettings())
    assert len(rows) == 1
    assert rows[0].id == "fed.enabled"
    assert rows[0].status is Status.SKIP


def test_no_settings_skips_rather_than_erroring() -> None:
    rows = run_federation_checks(None)
    assert [r.status for r in rows] == [Status.SKIP]


def test_config_facts_are_manual_never_pass() -> None:
    """The validators already refuse an unusable [auth].oidc_* combination at load, so a PASS on
    config would be a check that cannot fail. Only genuinely fallible things may PASS."""
    rows = _by_id(run_federation_checks(_settings()))
    for rid in ("fed.enabled", "fed.algorithms", "fed.mfa_gate", "fed.username_binding"):
        assert rows[rid].status is Status.MANUAL, rid
    # The pinned endpoints must be visible as evidence, or the MANUAL row is unactionable.
    assert "idp.example" in rows["fed.enabled"].evidence
    assert "corp.example" in rows["fed.username_binding"].evidence


def test_the_username_rows_say_the_claim_selects_no_account() -> None:
    """Since ADR 0184 the bound (issuer, sub) pair selects the account, in both strip modes, so
    neither row may tell an operator the claim names one (BACKLOG #2155)."""
    for strip in (True, False):
        row = _by_id(run_federation_checks(_settings(oidc_username_strip_domain=strip)))[
            "fed.username_binding"
        ]
        assert "(issuer, sub) pair" in row.detail, strip
        assert "account name" not in row.detail, strip
        assert "name an on-prem account" not in row.detail, strip


def test_a_disabled_mfa_gate_is_reported_not_hidden() -> None:
    rows = _by_id(run_federation_checks(_settings(oidc_require_mfa_claim=False)))
    assert rows["fed.mfa_gate"].status is Status.MANUAL
    assert "DISABLED" in rows["fed.mfa_gate"].detail


def test_the_secret_can_actually_pass() -> None:
    rows = _by_id(run_federation_checks(_settings()))
    assert rows["fed.client_secret"].status is Status.PASS
    assert "shhh" not in rows["fed.client_secret"].detail  # never echo the value


def test_no_anchor_trusts_the_whole_os_store_and_is_not_a_pass() -> None:
    """BACKLOG #1142: with no anchor the IdP hop trusts every root in the OS store. That built
    cleanly, and the row used to call it PASS. A person has to confirm it, so it is MANUAL. The
    anchored rows, PASS included, are in tests/test_trust_anchor_byte_binding.py."""
    row = _by_id(run_federation_checks(_settings()))["fed.idp_tls"]
    assert row.status is Status.MANUAL
    assert "EVERY root" in row.detail
    assert "[auth].oidc_tls_ca_cert_file" in row.detail


def test_an_unreadable_ca_file_fails(tmp_path: Path) -> None:
    rows = _by_id(
        run_federation_checks(_settings(oidc_tls_ca_cert_file=str(tmp_path / "nope.pem")))
    )
    assert rows["fed.idp_tls"].status is Status.FAIL


def test_replay_is_skipped_without_both_inputs() -> None:
    rows = _by_id(run_federation_checks(_settings(), id_token_file="only-one.txt"))
    assert rows["fed.replay"].status is Status.SKIP
    assert "--fed-jwks" in rows["fed.replay"].detail


def test_replay_all_rungs_pass_with_the_real_nonce(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(rsa_key), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    rows = _by_id(
        run_federation_checks(_settings(), id_token_file=str(tok), jwks_file=str(jwks), nonce=NONCE)
    )
    assert rows["fed.jwks"].status is Status.PASS
    for rid in (
        "fed.replay.key",
        "fed.replay.signature",
        "fed.replay.claims",
        "fed.replay.nonce",
        "fed.replay.mfa",
        "fed.replay.username",
    ):
        assert rows[rid].status is Status.PASS, rid
    assert rows["fed.replay.principal"].status is Status.MANUAL
    assert "jdoe" in rows["fed.replay.principal"].evidence
    # The username is a hint only; the bound pair selects the account (ADR 0184, BACKLOG #2155).
    assert "(issuer, sub) pair" in rows["fed.replay.principal"].detail


def test_without_a_nonce_the_binding_rung_skips_and_later_rungs_are_not_claimed_passed(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    """Substituting the token's own nonce would make that rung a check that cannot fail. It must
    SKIP — and everything downstream of it must SKIP too, never PASS: unreached is not passing."""
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(rsa_key), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    rows = _by_id(run_federation_checks(_settings(), id_token_file=str(tok), jwks_file=str(jwks)))
    assert rows["fed.replay.key"].status is Status.PASS
    assert rows["fed.replay.signature"].status is Status.PASS
    assert rows["fed.replay.claims"].status is Status.PASS
    assert rows["fed.replay.nonce"].status is Status.SKIP
    assert rows["fed.replay.mfa"].status is Status.SKIP
    assert rows["fed.replay.username"].status is Status.SKIP
    assert "fed.replay.principal" not in rows


@pytest.mark.parametrize(
    ("over", "failing_rung"),
    [
        ({"iss": "https://evil.example"}, "fed.replay.claims"),
        ({"aud": "someone-else"}, "fed.replay.claims"),
        # ASVS 9.2.2: an RFC 8417 SET verifies its signature and passes key selection, so the report
        # must indict the CLAIMS rung. Mapped to the signature rung instead, `verify` would tell the
        # operator the token was forged.
        (
            {"events": {"http://schemas.openid.net/event/backchannel-logout": {}}},
            "fed.replay.claims",
        ),
        ({"amr": ["pwd"]}, "fed.replay.mfa"),
        ({"preferred_username": "Administrator@attacker.example"}, "fed.replay.username"),
    ],
)
def test_a_bad_token_fails_exactly_the_right_rung(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path, over: dict[str, Any], failing_rung: str
) -> None:
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(rsa_key, **over), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    rows = _by_id(
        run_federation_checks(_settings(), id_token_file=str(tok), jwks_file=str(jwks), nonce=NONCE)
    )
    assert rows[failing_rung].status is Status.FAIL, rows[failing_rung]
    order = [
        rid
        for rid, _, _ in __import__("messagefoundry.verify.federation", fromlist=["_RUNGS"])._RUNGS
    ]
    idx = order.index(failing_rung)
    for rid in order[:idx]:
        assert rows[rid].status is Status.PASS, f"{rid} should have been reached and passed"
    for rid in order[idx + 1 :]:
        assert rows[rid].status is Status.SKIP, f"{rid} was never reached; it must not read as PASS"


def test_a_stale_capture_skips_rather_than_failing(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    """An expired captured token is a stale artefact, not a deployment defect."""
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(rsa_key, exp=time.time() - 10_000), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    rows = _by_id(
        run_federation_checks(_settings(), id_token_file=str(tok), jwks_file=str(jwks), nonce=NONCE)
    )
    assert rows["fed.replay.claims"].status is Status.SKIP
    assert "expired" in rows["fed.replay.claims"].detail


def test_a_bad_jwks_fails_and_no_rung_claims_a_pass(tmp_path: Path) -> None:
    tok = tmp_path / "t.jwt"
    tok.write_text("not.a.token", encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(b"{not json")

    rows = _by_id(run_federation_checks(_settings(), id_token_file=str(tok), jwks_file=str(jwks)))
    assert rows["fed.jwks"].status is Status.FAIL
    assert all(
        rows[rid].status is Status.SKIP
        for rid in ("fed.replay.key", "fed.replay.signature", "fed.replay.claims")
    )


def test_the_section_never_raises_on_a_missing_file() -> None:
    rows = run_federation_checks(
        _settings(), id_token_file="/nonexistent/a.jwt", jwks_file="/nonexistent/b.json"
    )
    assert any(r.status is Status.FAIL for r in rows)


def test_every_closed_set_reason_is_mapped_to_exactly_one_rung() -> None:
    """The per-rung verdict is derived from the reason slug ALONE, so the map must be total and
    unambiguous. An UNMAPPED slug would silently report every rung PASS on a real failure; a slug in
    TWO rungs would blame a rung that passed. Both shipped once — `malformed_token` was raised from
    key selection AND signature verification, and `expired` covered three different faults."""
    from messagefoundry.auth.oidc import REASONS
    from messagefoundry.verify.federation import _RUNGS

    mapped: dict[str, list[str]] = {}
    for rid, _title, reasons in _RUNGS:
        for reason in reasons:
            mapped.setdefault(reason, []).append(rid)

    assert set(mapped) <= REASONS, f"maps slugs not in the closed set: {set(mapped) - REASONS}"
    unmapped = REASONS - set(mapped)
    assert not unmapped, f"reason slugs with no rung (would report every rung PASS): {unmapped}"
    ambiguous = {r: rids for r, rids in mapped.items() if len(rids) > 1}
    assert not ambiguous, (
        f"slugs mapped to more than one rung (would blame a passing rung): {ambiguous}"
    )


def test_a_missing_exp_fails_rather_than_claiming_the_capture_is_stale(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    """An IdP that mints no usable `exp` is a real defect — it is the datum AC-6 caps the session at.
    Reporting it as a stale capture would state something false AND exit 0."""
    base: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": "mefor-console",
        "sub": "S-1-5-21-fed",
        "iat": time.time(),
        "auth_time": time.time(),
        "nonce": NONCE,
        "preferred_username": "jdoe@corp.example",
        "amr": ["pwd", "mfa"],
    }
    cases: list[dict[str, Any]] = [
        dict(base),  # exp omitted entirely
        dict(base, exp="9999999999"),  # exp as a JSON string
        dict(base, exp=True),  # exp as a boolean
    ]
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    for i, claims in enumerate(cases):
        tok = tmp_path / f"t{i}.jwt"
        tok.write_text(_mint_raw(rsa_key, claims), encoding="ascii")
        rows = _by_id(
            run_federation_checks(
                _settings(), id_token_file=str(tok), jwks_file=str(jwks), nonce=NONCE
            )
        )
        row = rows["fed.replay.claims"]
        assert row.status is Status.FAIL, f"case {i}: {row}"
        assert "expired" not in row.detail, f"case {i}: must not claim the capture is stale"


def test_a_disabled_mfa_gate_skips_its_rung_instead_of_passing_it(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    """With the gate off, _check_mfa_gate returns before reading a claim, so PASS would be a verdict
    for a check that cannot fail — and would contradict the DISABLED row in the same report."""
    tok = tmp_path / "t.jwt"
    tok.write_text(_mint(rsa_key, amr=["pwd"]), encoding="ascii")
    jwks = tmp_path / "j.json"
    jwks.write_bytes(_jwks_bytes(rsa_key))

    rows = _by_id(
        run_federation_checks(
            _settings(oidc_require_mfa_claim=False),
            id_token_file=str(tok),
            jwks_file=str(jwks),
            nonce=NONCE,
        )
    )
    assert rows["fed.replay.mfa"].status is Status.SKIP
    assert "disabled" in rows["fed.replay.mfa"].detail.lower()
    assert rows["fed.replay.username"].status is Status.PASS  # the ladder still walked past it


# --- BACKLOG #1923: the OIDC revocation refusal, reported before start ------------------------------
#
# fed.idp_tls fails a CRL file the engine refuses to LOAD. The engine has a second refusal on this hop:
# an off-box leg that checks no revocation, under an enforcing posture (#1887). fed.idp_revocation
# reads that guard's own decision per leg. The FAIL arm alone would pass against a row that always
# fails, so the arms that do NOT fail are the half that proves it reads the right facts.

_LOOPBACK_LEGS: dict[str, Any] = {
    "oidc_token_endpoint": "https://127.0.0.1:8443/token",
    "oidc_jwks_uri": "https://127.0.0.1:8443/jwks",
    "oidc_allowed_endpoints": ["idp.example", "127.0.0.1"],
}


@pytest.fixture(scope="module")
def bare_crl(tmp_path_factory: pytest.TempPathFactory) -> str:
    """A fresh CRL with no certificate in the file: the shape harden_crl_check loads. Synthetic.
    Local rather than imported from another test module, so the two suites stay independent."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mefor-1923-ca")]))
        .last_update(now - datetime.timedelta(days=1))
        .next_update(now + datetime.timedelta(days=30))
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("crl1923") / "crl.pem"
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _revocation_result(settings: ServiceSettings) -> CheckResult:
    return _by_id(run_federation_checks(settings))["fed.idp_revocation"]


def _warn(settings: ServiceSettings) -> ServiceSettings:
    from messagefoundry.config.settings import SecurityEnforcement, SecuritySettings

    return settings.model_copy(
        update={"security": SecuritySettings(enforcement=SecurityEnforcement.WARN)}
    )


def test_an_off_box_idp_with_no_crl_fails_as_the_engine_would_refuse() -> None:
    """The shipped default posture is enforce, and idp.example is off-box, so the engine refuses to
    start. The row must say so in the engine's own words, name the lever for this hop, and name
    BOTH legs: the engine stops at the first, but an operator who fixes only that one would learn
    about the second on the next run."""
    row = _revocation_result(_settings())
    assert row.status is Status.FAIL
    assert "refuses to start" in row.detail
    assert "OIDC token endpoint" in row.detail
    assert "OIDC jwks_uri endpoint" in row.detail
    assert "[auth].oidc_tls_crl_file" in row.detail


def test_on_box_legs_pass_because_the_engine_lets_them_cross() -> None:
    row = _revocation_result(_settings(**_LOOPBACK_LEGS))
    assert row.status is Status.PASS
    assert row.detail.count("is on this host") == 2


def test_an_off_box_jwks_leg_alone_still_fails() -> None:
    """The legs are guarded one by one. A token leg on this host must not carry an off-box JWKS
    leg across, so the row fails and names the JWKS cell."""
    row = _revocation_result(
        _settings(
            oidc_token_endpoint="https://127.0.0.1:8443/token",
            oidc_allowed_endpoints=["idp.example", "127.0.0.1"],
        )
    )
    assert row.status is Status.FAIL
    assert "OIDC jwks_uri endpoint" in row.detail


def test_a_loaded_crl_is_manual_because_its_coverage_cannot_be_read(bare_crl: str) -> None:
    """The engine lets both legs cross on a loaded CRL. Whether that CRL covers each leg's CA is
    not knowable offline (BACKLOG #1925): this CRL covers neither leg, and a PASS would hide that
    every login would then fail. So a person must confirm it."""
    row = _revocation_result(_settings(oidc_tls_crl_file=bare_crl))
    assert row.status is Status.MANUAL
    assert row.detail.count("against [auth].oidc_tls_crl_file") == 2
    # BACKLOG #1925: a PASS on a loaded CRL must not read as "each leg's CA is covered".
    assert row.detail.count("unable to get certificate CRL") == 2


def test_a_warn_posture_is_manual_and_logs_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Under warn the engine starts, so FAIL would be wrong. The off-box legs still cross with no
    revocation check, so PASS would be wrong too. The row reads the decision without acting on it,
    so the engine's warning is not added to the verify output."""
    from messagefoundry.config import tls_policy

    # Recorded on the module logger, not through caplog: see _record_guard_warnings in
    # tests/test_hop_refusal_revocation.py for why caplog is not used for this logger.
    warned: list[str] = []
    monkeypatch.setattr(
        tls_policy.logger, "warning", lambda msg, *args: warned.append(msg % args if args else msg)
    )
    row = _revocation_result(_warn(_settings()))
    assert row.status is Status.MANUAL
    assert row.detail.count("NO certificate revocation checking") == 2
    assert warned == []


def test_on_box_legs_under_warn_still_pass() -> None:
    """The engine allows on-box legs at any posture. A row that keyed on the posture alone would
    call these MANUAL and tell the operator an off-box leg exists."""
    row = _revocation_result(_warn(_settings(**_LOOPBACK_LEGS)))
    assert row.status is Status.PASS


def test_the_blanket_env_under_warn_is_manual_not_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    """The blanket attestation lets a non-enforcing leg cross silently. It is still a leg with no
    revocation check, so a person must confirm it."""
    from messagefoundry.config.tls_policy import TLS_REVOCATION_ATTESTED_ENV

    monkeypatch.setenv(TLS_REVOCATION_ATTESTED_ENV, "1")
    row = _revocation_result(_warn(_settings()))
    assert row.status is Status.MANUAL


def test_a_context_that_does_not_build_skips_the_revocation_row(tmp_path: Path) -> None:
    rows = _by_id(
        run_federation_checks(_settings(oidc_tls_ca_cert_file=str(tmp_path / "nope.pem")))
    )
    assert rows["fed.idp_tls"].status is Status.FAIL
    assert rows["fed.idp_revocation"].status is Status.SKIP
    assert "fed.idp_tls" in rows["fed.idp_revocation"].detail


@pytest.mark.parametrize("writable_folder", [False, True])
def test_a_spelling_refusal_is_not_reported_as_a_replaceable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writable_folder: bool
) -> None:
    """Vault BACKLOG #5197: the ``fed.idp_tls`` row of a definite verdict with a path-wide
    spelling finding (a DOS device name as a folder, a reserved name after a prefix) names the
    move-and-respell fix, never "replaceable through its path", with or without a replaceable
    folder beside it. Red under the row that printed _PATH_WORDS[False] for both."""
    from messagefoundry.auth import trust_anchors as ta
    from messagefoundry.auth.anchor_path import DIRECTORY, PATH, ChainFinding, PathVerdict
    from messagefoundry.verify import federation as fed

    findings = [ChainFinding(r"C:\certs\NUL\ca.pem", PATH, True, "a DOS device name")]
    if writable_folder:
        findings.append(ChainFinding(r"C:\certs", DIRECTORY, True, "Everyone can write to it"))
    check = PathVerdict(False, tuple(findings), "windows", "S-1-5-18")
    verdict = ta.AnchorVerdict("ab" * 32, True, None, False, check)
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"x")
    monkeypatch.setattr(fed, "_idp_opener", lambda _s, **_k: None)
    monkeypatch.setattr(ta, "evaluate_anchor", lambda _spec: verdict)
    row, _opener = fed._tls_row(_settings(oidc_tls_ca_cert_file=str(ca)))
    assert row.status is Status.MANUAL
    for text in (row.detail, row.evidence or ""):
        assert "replaceable" not in text, text
        assert "plain drive path with no device prefix" in text, text
    # The evidence separates its fields with "; ", so the words must not add a field of their own.
    assert row.evidence is not None
    assert len(row.evidence.split("; ")) == 5, row.evidence


def _unconfirmed_check(case: str) -> Any:
    """A POSIX path verdict whose only definite finding the check did not confirm as replaceable
    (vault BACKLOG #6063): a missing entry in a sticky shared folder, or a file the path continues
    past."""
    from messagefoundry.auth.anchor_path import PosixStat, posix_path_verdict

    table = {
        "/": (0, 0o40755),
        "/tmp": (0, 0o41777),
        "/srv": (0, 0o40755),
        "/srv/a.pem": (0, 0o100664),
    }

    def lstat_fn(p: str) -> PosixStat:
        if p not in table:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*table[p])

    anchor = "/tmp/ca.pem" if case == "missing" else "/srv/a.pem/x"
    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ("/", "ext4"),
    )


def _path_part(row: CheckResult) -> tuple[str, str]:
    """The row's path words, from its detail and from its evidence."""
    assert row.evidence is not None
    detail = row.detail.split("path: ", 1)[1].split(". ", 1)[0]
    evidence = next(f for f in row.evidence.split("; ") if f.startswith("path="))
    return detail, evidence


@pytest.mark.parametrize("mode", ["warn", "enforce"])
@pytest.mark.parametrize("case", ["missing", "past-a-file"])
def test_an_unconfirmed_path_finding_is_not_reported_as_a_replaceable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, mode: str
) -> None:
    """Lander hold on vault BACKLOG #6063: for a missing entry in a sticky shared folder, or a path
    that continues past a file, the ``fed.idp_tls`` row does not say the path is replaceable,
    since the check did not confirm that. Its path words describe the condition and never say what
    the engine does (hold 2, item 2); only the outcome, for the mode in force, says that. Red under
    _PATH_WORDS[False], and under path words that said "refused" at warn, where the engine loads
    it."""
    from messagefoundry.auth import trust_anchors as ta
    from messagefoundry.verify import federation as fed

    check = _unconfirmed_check(case)
    assert check.ok is False
    verdict = ta.AnchorVerdict("ab" * 32, True, None, False, check)
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"x")
    monkeypatch.setattr(fed, "_idp_opener", lambda _s, **_k: None)
    monkeypatch.setattr(ta, "evaluate_anchor", lambda _spec: verdict)
    settings = _settings(oidc_tls_ca_cert_file=str(ca))
    row, _opener = fed._tls_row(_warn(settings) if mode == "warn" else settings)
    assert row.status is Status.MANUAL
    for text in (row.detail, row.evidence or ""):
        assert "replaceable" not in text, text
        assert "did not confirm" in text, text
    for words in _path_part(row):
        assert "refus" not in words and "load" not in words, words
    if mode == "warn":
        assert "loads it without refusing" in row.detail, row.detail
    else:
        assert "would refuse" in row.detail and "loads it without" not in row.detail, row.detail
    assert row.evidence is not None
    assert len(row.evidence.split("; ")) == 5, row.evidence


@pytest.mark.parametrize("mode", ["warn", "enforce"])
@pytest.mark.parametrize("path_ok", [True, False], ids=["clean-path", "unconfirmed-path"])
def test_a_pin_mismatch_on_the_second_read_is_never_a_match_or_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, path_ok: bool
) -> None:
    """Lander hold 2, item 2: the row's own read of the anchor can find a file whose digest no
    longer matches the pin, after the engine's read let the context build. The row then never
    says the pin matches, never gives PASS, and never says the engine loads it, since the engine
    refuses a pin mismatch in either mode. It stays MANUAL. Red under ``pin=matches`` for any pin
    that was not ``None``, and under the PASS a clean path and ACL earned."""
    from messagefoundry.auth import trust_anchors as ta
    from messagefoundry.auth.anchor_path import PathVerdict
    from messagefoundry.verify import federation as fed

    check = PathVerdict(True) if path_ok else _unconfirmed_check("missing")
    verdict = ta.AnchorVerdict("ab" * 32, True, False, path_ok, check)
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"x")
    monkeypatch.setattr(fed, "_idp_opener", lambda _s, **_k: None)
    monkeypatch.setattr(ta, "evaluate_anchor", lambda _spec: verdict)
    settings = _settings(oidc_tls_ca_cert_file=str(ca), oidc_tls_ca_cert_pin="cd" * 32)
    row, _opener = fed._tls_row(_warn(settings) if mode == "warn" else settings)
    assert row.status is Status.MANUAL, row
    assert row.evidence is not None and "pin=matches" not in row.evidence, row.evidence
    assert "pin=does not match" in row.evidence, row.evidence
    assert "loads it without refusing" not in row.detail, row.detail
    assert "would refuse" in row.detail, row.detail


@pytest.mark.parametrize("case", ["missing", "past-a-file"])
def test_the_row_does_not_say_the_engine_loads_an_anchor_it_refuses_at_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Lander hold item 3: with a matching pin at enforce, the engine refuses a definite finding,
    so where the row's own read finds one, it must not say the engine loads the anchor. Red under
    "The engine loads it without refusing at this [security].enforcement setting"."""
    from messagefoundry.auth import trust_anchors as ta
    from messagefoundry.verify import federation as fed

    verdict = ta.AnchorVerdict("ab" * 32, True, True, False, _unconfirmed_check(case))
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"x")
    monkeypatch.setattr(fed, "_idp_opener", lambda _s, **_k: None)
    monkeypatch.setattr(ta, "evaluate_anchor", lambda _spec: verdict)
    row, _opener = fed._tls_row(
        _settings(oidc_tls_ca_cert_file=str(ca), oidc_tls_ca_cert_pin="ab" * 32)
    )
    assert "loads it without refusing" not in row.detail, row.detail
    assert "would refuse" in row.detail, row.detail
