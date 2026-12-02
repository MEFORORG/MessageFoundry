# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Federated-SSO (OIDC) verify section — ADR 0142, BACKLOG #274.

Wheel-only and **offline by default**: nothing here opens a socket, so `verify` never makes a
reachable IdP a precondition for an acceptance run (the same constraint the engine itself honours).

The honesty contract from :mod:`messagefoundry.verify.checks` is the hard part of this section, and
the temptation it guards against is specific: almost everything about `[auth].oidc_*` is already
guaranteed by the settings validators, so a check that merely reads config back would emit a wall of
green PASS rows proving nothing. Those facts are reported **MANUAL** with the pinned values as
evidence. ``PASS`` is reserved for things that can actually fail here. They include at least
resolving the client secret, building the pinned TLS context, the engine's OIDC revocation guard,
parsing a JWKS through the key-material floor, and the offline ``id_token`` replay.

The replay reports a **per-rung** verdict without decomposing the ladder or re-parsing the token.
``validate_id_token`` is an ordered ladder that raises on the FIRST failure with a closed-set reason,
so one call is enough: the reason names the rung that failed, every earlier rung necessarily passed,
and every later rung was never reached (reported SKIP, never PASS — an unreached check is not a
passing one).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from messagefoundry.config.settings import ServiceSettings
from messagefoundry.verify.model import (
    DRIVER_DETAIL_LIMIT,
    CheckResult,
    Status,
    safe_exc_detail,
    safe_exc_text,
)

if TYPE_CHECKING:
    import urllib.request

    from messagefoundry.auth.anchor_path import PathVerdict

#: The ladder's rungs, in the order :func:`~messagefoundry.auth.oidc.claims.validate_id_token` walks
#: them, each with the closed-set reason slugs that indict it. Order is load-bearing: it is what lets
#: a single call yield a verdict per rung.
_RUNGS: tuple[tuple[str, str, frozenset[str]], ...] = (
    (
        "fed.replay.key",
        "id_token type + key selection (typ -> crit -> kid -> alg pin -> JWKS -> key fits alg)",
        frozenset(
            {
                "malformed_token",
                # The typ assertion runs at the top of key selection, so a token declaring a
                # non-id_token class indicts THIS rung and no other (ASVS 9.2.2).
                "wrong_token_type",
                # RFC 7515 section 4.1.11: refused right after the typ assertion, before the kid guard.
                "unsupported_crit",
                "unknown_kid",
                "ambiguous_kid",
                # The JWKS lookup's bounded wait for a refresh ran out (BACKLOG #6905).
                "jwks_refresh_busy",
                "key_rejected",
            }
        ),
    ),
    (
        "fed.replay.signature",
        "id_token signature",
        frozenset({"bad_signature", "malformed_payload"}),
    ),
    (
        "fed.replay.claims",
        "token class (events) / iss / aud / azp / exp / iat / nbf / auth_time / sub",
        frozenset(
            {
                # An ``events`` claim means an RFC 8417 SET, not an id_token. Checked at the TOP of
                # this rung, before the nonce compare, so a logout token is not misreported as a
                # browser-binding failure (ASVS 9.2.2).
                "unexpected_events_claim",
                "claim_iss",
                "claim_aud",
                "claim_azp",
                "expired",
                "claim_not_numeric",
                "claim_sub_missing",
                "not_yet_valid",
                "issued_in_future",
                # BACKLOG #1150: auth_time is checked inside this rung, after nbf and before the
                # nonce compare, so both recency slugs indict THIS rung and no other.
                "auth_time_missing",
                "auth_time_stale",
            }
        ),
    ),
    ("fed.replay.nonce", "nonce (browser flow binding)", frozenset({"nonce_mismatch"})),
    ("fed.replay.mfa", "amr / acr MFA gate", frozenset({"mfa_claim_missing"})),
    (
        "fed.replay.username",
        "username claim + UPN suffix allow-list",
        frozenset({"username_claim_missing", "username_domain_not_allowed"}),
    ),
)

#: A nonce that cannot match anything the engine minted, used when the operator supplies no
#: ``--fed-nonce``. The ladder then stops at the nonce rung, which is reported SKIP (not FAIL): a
#: captured token's browser binding is genuinely untestable offline.
_SENTINEL_NONCE = "offline-replay-no-flow-nonce"


def _disabled_row() -> CheckResult:
    return CheckResult(
        "fed.enabled",
        "Federated SSO (OIDC)",
        Status.SKIP,
        "[auth].oidc_enabled is false — federation is off (the shipped default)",
    )


def _config_rows(settings: ServiceSettings) -> list[CheckResult]:
    """Report the pinned posture. MANUAL, not PASS: the settings validators already refuse an
    unusable combination at load, so a PASS here would be a check that cannot fail."""
    auth = settings.auth
    rows = [
        CheckResult(
            "fed.enabled",
            "Federated SSO (OIDC)",
            Status.MANUAL,
            "confirm these pinned endpoints are the intended identity provider",
            evidence=(
                f"issuer={auth.oidc_issuer}; client_id={auth.oidc_client_id}; "
                f"authorize={auth.oidc_authorization_endpoint}; token={auth.oidc_token_endpoint}; "
                f"jwks={auth.oidc_jwks_uri}; redirect={settings.api.public_origin or '<unset>'}"
                f"{auth.oidc_redirect_path}"
            ),
        ),
        CheckResult(
            "fed.algorithms",
            "Accepted id_token signature algorithms",
            Status.MANUAL,
            "confirm this matches what the identity provider signs with",
            evidence=", ".join(auth.oidc_signing_algorithms),
        ),
    ]

    # The #99(g) control. Reported MANUAL either way rather than FAIL: disabling it is config-legal,
    # and failing a legal configuration would be the verifier overriding an operator decision. The
    # detail states plainly what was given up, so a green run cannot be mistaken for MFA enforcement.
    if auth.oidc_require_mfa_claim:
        rows.append(
            CheckResult(
                "fed.mfa_gate",
                "IdP MFA claim gate",
                Status.MANUAL,
                "the engine refuses a login whose verified token carries none of these. It verifies "
                "what the IdP ASSERTS, cryptographically — it CANNOT prove the IdP enforced MFA",
                evidence=(
                    f"amr any-of {list(auth.oidc_mfa_amr_values)}; "
                    f"acr any-of {list(auth.oidc_required_acr_values)}"
                ),
            )
        )
    else:
        rows.append(
            CheckResult(
                "fed.mfa_gate",
                "IdP MFA claim gate",
                Status.MANUAL,
                "DISABLED — oidc_require_mfa_claim is false, so a federated login is accepted with "
                "no MFA assertion at all. This gives up the control BACKLOG #99(g) exists for",
            )
        )

    # BACKLOG #1150. MANUAL for the same reason as the rows above: the validator already bounds the
    # value, and there is no off switch to report. What an operator must confirm is the IdP side,
    # which nothing offline can see: that the IdP honours `max_age` and returns `auth_time`.
    rows.append(
        CheckResult(
            "fed.max_age",
            "IdP authentication recency bound (max_age / auth_time)",
            Status.MANUAL,
            "every authorization request sends this max_age; a token with no auth_time, or one "
            "older than this, is refused, and the session ends this long after the IdP "
            "authentication. Confirm the identity provider honours max_age and returns auth_time: "
            "if it does not, EVERY federated sign-in is refused as auth_time_missing. A replayed "
            "id_token (--fed-id-token / --fed-jwks) answers this only if it was captured from a "
            "request that sent max_age; many IdPs omit auth_time when it was not asked for",
            evidence=f"max_age={auth.oidc_max_age_seconds}s",
        )
    )

    # AC-11. Also MANUAL (the validator refuses an empty source when stripping), but the effective
    # list is exactly what an operator needs to eyeball. Since ADR 0184 the bound (issuer, sub)
    # pair selects the account, so this is defence in depth on the username claim.
    if auth.oidc_username_strip_domain:
        rows.append(
            CheckResult(
                "fed.username_binding",
                "Username UPN-suffix allow-list",
                Status.MANUAL,
                "confirm these are the only UPN suffixes the username claim may carry (defence in "
                "depth: the bound (issuer, sub) pair selects the account, ADR 0184)",
                evidence=(
                    f"claim={auth.oidc_username_claim}; "
                    f"allowed={list(auth.effective_oidc_username_domains)}"
                ),
            )
        )
    else:
        rows.append(
            CheckResult(
                "fed.username_binding",
                "Username UPN-suffix allow-list",
                Status.MANUAL,
                "oidc_username_strip_domain is false — the username claim is kept verbatim; it "
                "selects no account (the bound (issuer, sub) pair does, ADR 0184)",
                evidence=f"claim={auth.oidc_username_claim}",
            )
        )
    return rows


def _client_credential_row(settings: ServiceSettings) -> CheckResult:
    """Resolve the configured client credential as the engine does, except for the posture (see
    below). This CAN fail (a Vault reference that does not resolve, a provider that is unset, and
    under ``private_key_jwt`` an unreadable file, a bad passphrase, a weak RSA key or a wrong
    curve), so it earns a PASS.

    The same construction :class:`~messagefoundry.auth.service.AuthService` runs (BACKLOG #296).
    Nothing is signed or sent to the identity provider, but a ``*_ref`` credential is read from the
    ``[secrets]`` provider, which for Vault is a network read.

    **That read is judged strictly, whatever** ``[security].enforcement`` **says.** The provider is
    built with no posture, and the Vault revocation guard reads ``None`` as enforcing (vault
    BACKLOG #2983). ``verify``'s store opens pass no posture either (vault BACKLOG #2354). So one
    command judges both Vault hops by one rule, and dials an off-box Vault only on its own
    ``vault_revocation_attested`` pair.

    **The posture only classifies that refusal** (vault BACKLOG #3619). :func:`_serve_crossing`
    asks what ``serve`` would decide for the hop the guard refused. Where ``serve`` would cross it,
    on a ``warn`` instance, the row is MANUAL and says so, as :func:`_revocation_row` reports a
    WARN. The credential is then not checked, because nothing was read. That refusal on an
    ``enforce`` instance stays FAIL, and every other outcome keeps the status it had."""
    from messagefoundry.auth.oidc.client_auth import ClientSecretPost
    from messagefoundry.auth.service import oidc_client_auth_from_settings
    from messagefoundry.config.secretprovider import SecretProviderError, resolve_secret_provider

    auth = settings.auth
    if auth.oidc_private_key_jwt:
        rid, title = "fed.client_key", "OIDC private_key_jwt signing key loads"
        if auth.oidc_client_private_key_ref:
            source = "[secrets] provider reference"
        elif "-----BEGIN" in (auth.oidc_client_private_key or ""):
            source = "inline PEM (environment or config file)"
        else:
            source = "PEM file oidc_client_private_key names"
    else:
        rid, title = "fed.client_secret", "OIDC client secret resolves"
        source = "[secrets] provider reference" if auth.oidc_client_secret_ref else "environment"
    try:
        # No posture, on purpose: see the docstring.
        credential = oidc_client_auth_from_settings(auth, resolve_secret_provider(settings.secrets))
    # SigningError is a ValueError; catching the base keeps this module off the signing seam.
    except (SecretProviderError, ValueError) as exc:
        try:
            crossing = _serve_crossing(settings, exc)
        except Exception as err:  # never raise out of a check; keep the read's own failure
            classify = f"the refusal could not be classified: {safe_exc_detail(err, limit=DRIVER_DETAIL_LIMIT)}"
            return CheckResult(rid, title, Status.FAIL, safe_exc_text(exc), evidence=classify)
        if crossing is None:
            return CheckResult(rid, title, Status.FAIL, safe_exc_text(exc))
        return CheckResult(rid, title, Status.MANUAL, crossing, evidence=safe_exc_text(exc))
    except Exception as exc:  # never raise out of a check
        return CheckResult(
            rid, title, Status.ERROR, safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT)
        )
    if isinstance(credential, ClientSecretPost):
        return CheckResult(rid, title, Status.PASS, f"resolved from the {source} (value not shown)")
    return CheckResult(
        rid,
        title,
        Status.PASS,
        f"loaded from the {source} for {auth.oidc_client_assertion_algorithm.value}, "
        f"aud={credential.audience}"
        + (", with an x5t#S256 certificate thumbprint" if auth.oidc_client_certificate else "")
        + " (key not shown; confirm the IdP holds its public half)",
    )


def _serve_crossing(settings: ServiceSettings, exc: Exception) -> str | None:
    """The MANUAL detail for a client-credential read the Vault revocation guard refused where
    ``serve`` would cross the hop, or ``None`` to keep the FAIL (vault BACKLOG #3619).

    Only that guard's own refusal qualifies, as
    :func:`~messagefoundry.transports.strict_requests.is_unrevoked_vault_hop_refusal` decides.
    Its docstring says why :func:`revocation_hop_disposition` on these fixed inputs, with the
    posture ``serve`` derives, is ``serve``'s answer. ALLOW and WARN are crossings and are
    MANUAL, as in :func:`_revocation_row`; any other answer keeps the FAIL, as the guard refuses
    one. ``MEFOR_TLS_REVOCATION_ATTESTED`` is not read: ``serve`` reads the service's
    environment, not ``verify``'s, so the detail names both outcomes.

    The hop and the enforcement dial are the ones ``verify``'s own environment loads, as for
    every other row of this read, and the detail says so. Nothing here dials."""
    from messagefoundry.config.settings import hop_posture_from_ai
    from messagefoundry.config.tls_policy import (
        TLS_REVOCATION_ATTESTED_ENV,
        HopDisposition,
        InsecureHopRefused,
        revocation_hop_disposition,
    )

    # A Vault hop refusal is an InsecureHopRefused, which the base install defines, so the
    # [vault] extra's module is imported only once one is in hand.
    if not isinstance(exc.__cause__, InsecureHopRefused):
        return None
    from messagefoundry.transports.strict_requests import is_unrevoked_vault_hop_refusal

    if not is_unrevoked_vault_hop_refusal(exc.__cause__, "secrets"):
        return None
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    disposition = revocation_hop_disposition(
        enforcing=posture.enforcing,
        is_loopback_hop=False,
        attested=False,
        crl_checked=False,
    )
    if disposition not in (HopDisposition.ALLOW, HopDisposition.WARN):
        return None
    return (
        "not read. The Vault hop this environment names is off the box and checks no "
        "certificate revocation. It is not attested, so verify refuses it at any "
        "[security].enforcement and dials nothing. Under the enforcement this environment loads, "
        "`serve` would dial it and attempt the read. It would log a WARNING, or none where "
        f"{TLS_REVOCATION_ATTESTED_ENV} is set in the service's environment. So this row cannot "
        "say whether the reference resolves, or whether a signing key loads. Confirm both by "
        "hand, or at the first `serve` start. verify reads it only across the hop's own "
        "[secrets].vault_revocation_attested pair"
    )


_ACL_WORDS = {True: "owner-only", False: "writable by a non-owner", None: "could not be read"}
_PATH_WORDS = {
    True: "no untrusted principal can replace it",
    False: "replaceable through its path",
    None: "could not be settled",
}
#: What the row says for a definite finding about the path's spelling
#: (``anchor_path.DEFINITE_CAUSE_KINDS``, vault BACKLOG #5197), beside a replaceable folder or not.
#: No pin and no fix to a folder's access list clears it, so the row names the engine's own fix,
#: to move and respell the anchor. No semicolon: the row's evidence separates its fields with one.
_SPELLING_WORDS = (
    "spelled in a way the check does not read as the file the engine opens, so move it to a "
    "folder only administrators and the engine's account can change, named by a plain drive path "
    "with no device prefix and no DOS device name or other reserved name on the way"
)


#: What the row says for a definite verdict whose every definite finding is one the check marks
#: unconfirmed (vault BACKLOG #6063): at least a missing entry in a sticky shared folder, and a
#: type or write-bit finding on a file the path continues past. It describes the condition only;
#: what the engine does with it is the row's outcome, for the mode in force. No semicolon, as above.
_UNCONFIRMED_WORDS = (
    "has a condition the check treats as unsafe but did not confirm lets anyone replace it, such "
    "as a missing entry in a shared sticky folder, or a file the path continues past that is not a "
    "regular file or that a group or other can write"
)


def _path_words(path_ok: bool | None, check: PathVerdict | None) -> str:
    """The row's words for the path verdict. A definite verdict with any path-wide definite finding
    (kind ``path``) is a spelling refusal, whatever else was found: the engine's fix for it is the
    move and respell, as its own refusal says. One whose definite findings are all unconfirmed
    (``ChainFinding.unconfirmed``) is not called replaceable."""
    from messagefoundry.auth.anchor_path import PATH

    definite = [f for f in check.findings if f.insecure] if check is not None else []
    if path_ok is False and any(f.kind == PATH for f in definite):
        return _SPELLING_WORDS
    if path_ok is False and definite and all(f.unconfirmed for f in definite):
        return _UNCONFIRMED_WORDS
    return _PATH_WORDS[path_ok]


#: The ``fed.idp_tls`` row's id and title.
_TLS_ROW = ("fed.idp_tls", "IdP TLS trust")


def _idp_opener(
    settings: ServiceSettings, *, anchor: bool = True
) -> urllib.request.OpenerDirector | CheckResult:
    """Build the IdP opener with the pin, the CRL file and the enforcement dial the engine uses, or
    return the ``fed.idp_tls`` FAIL or ERROR row that says why it did not build. Reads the anchor
    and CRL files; opens no socket. ``anchor=False`` leaves the anchor and its pin out, for
    :func:`idp_revocation_result` alone."""
    from messagefoundry.auth.oidc_http import build_idp_opener_from_settings
    from messagefoundry.auth.trust_anchors import TrustAnchorError
    from messagefoundry.config.settings import SecurityEnforcement

    try:
        return build_idp_opener_from_settings(
            settings.auth,
            enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
            anchor=anchor,
        )
    except OSError as exc:
        return CheckResult(
            *_TLS_ROW, Status.FAIL, f"could not build the pinned TLS context: {safe_exc_text(exc)}"
        )
    except TrustAnchorError as exc:
        return CheckResult(
            *_TLS_ROW, Status.FAIL, f"the engine refuses this anchor: {safe_exc_text(exc)}"
        )
    except ValueError as exc:  # harden_crl_check: a missing, expired, CRL-less or cert-bearing file
        # Vault BACKLOG #5511: harden_own_crl_check also refuses the CA file under
        # [auth].oidc_tls_crl_check_chain, so with that check built the row does not blame the CRL
        # file alone. The opener builds it only with the anchor. The refusal names the setting.
        chain = anchor and settings.auth.oidc_tls_crl_check_chain
        what = "this CRL file or its chain check" if chain else "this CRL file"
        return CheckResult(
            *_TLS_ROW, Status.FAIL, f"the engine refuses {what}: {safe_exc_text(exc)}"
        )
    except Exception as exc:
        return CheckResult(*_TLS_ROW, Status.ERROR, safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT))


def _tls_row(
    settings: ServiceSettings,
) -> tuple[CheckResult, urllib.request.OpenerDirector | None]:
    """Build the real IdP TLS context, with the pin, the CRL file and the enforcement dial the engine
    uses, and say what it trusts. A bad/unreadable CA path, a pin mismatch, a CRL file the engine
    refuses, or an anchor ``enforce`` refuses fails here rather than at the last hop of a live login.
    No socket is opened.

    **No anchor is MANUAL, never PASS** (BACKLOG #1142). The context then trusts every root in the
    host's OS store, so any of those CAs can issue a certificate the engine accepts for the IdP.
    There is no WARN status, and MANUAL is the one that means "a person must confirm this" without
    failing the run.

    **An anchor reports its ACL and path verdict.** Only owner-only and not replaceable earns PASS,
    and only where this read finds no pin mismatch. The verdict belongs to the account that ran
    ``verify``, not the service account, and the row says so: the path check trusts its own account
    as the engine's.

    **The row reads the anchor a second time, after the engine's read built the context** (vault
    BACKLOG #6063). Where this read is one the engine would refuse in the mode in force, a pin
    mismatch or, at ``enforce``, a definite ACL or path finding, the row stays MANUAL and says the
    engine would refuse it, never that it loads it. A pin is shown as matching only where this read
    matched it.

    Returns the opener too, or ``None`` when it did not build, so ``fed.idp_revocation`` reads the
    same context rather than building and checking the anchor a second time (BACKLOG #1923)."""
    from messagefoundry.auth.trust_anchors import (
        ANCHOR_DIGEST,
        evaluate_anchor,
        oidc_anchor_spec,
        verdict_refusal,
    )
    from messagefoundry.config.settings import SecurityEnforcement

    rid, title = _TLS_ROW
    ca = settings.auth.oidc_tls_ca_cert_file
    pin = settings.auth.oidc_tls_ca_cert_pin
    opener = _idp_opener(settings)
    if isinstance(opener, CheckResult):
        return opener, None
    try:
        # A second read of the file, for the report only: the opener above loaded its own checked
        # bytes, and this verdict is what the row prints. Taking the opener's own verdict would
        # widen build_idp_opener's signature for a diagnostic. The context built, so a failure here
        # is ERROR, never an engine refusal, and the opener still goes to fed.idp_revocation.
        spec = oidc_anchor_spec(ca, pin) if ca else None
        verdict = evaluate_anchor(spec) if spec is not None else None
    except Exception as exc:
        detail = safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT)
        fail = f"the context built, but re-reading the anchor for this report failed: {detail}"
        return CheckResult(rid, title, Status.ERROR, fail), opener
    if verdict is None:
        return CheckResult(
            rid,
            title,
            Status.MANUAL,
            "no anchor set, so the IdP hop trusts EVERY root in this host's OS trust store: any of "
            "those CAs can issue a certificate the engine accepts for the IdP. Confirm that is "
            "intended, or pin the IdP's CA with [auth].oidc_tls_ca_cert_file",
        ), opener
    check = verdict.path_check
    account = check.engine if check is not None and check.engine else "the account running verify"
    pin_words = {None: "not set", True: "matches", False: "does not match"}[verdict.pin_ok]
    evidence = (
        f"{ANCHOR_DIGEST}={verdict.fingerprint}; pin={pin_words}; "
        f"acl={_ACL_WORDS[verdict.acl_ok]}; path={_path_words(verdict.path_ok, check)}; checked as {account}"
    )
    caller = (
        f" Checked as {account}, not as the service account, and the path check trusts the "
        "account it runs as. Run verify as the service account to read the engine's own answer."
    )
    if verdict.acl_ok is True and verdict.path_ok is True and verdict.pin_ok is not False:
        return CheckResult(
            rid,
            title,
            Status.PASS,
            f"pinned to {ca} (that PEM is the ENTIRE trust anchor set); owner-only and not "
            "replaceable through its path." + caller,
            evidence=evidence,
        ), opener
    # The opener built, so the engine's own read passed. Where this second read is one the engine
    # refuses in the mode in force, the row must not say the engine loads it (vault BACKLOG #6063).
    enforcing = settings.security.enforcement is SecurityEnforcement.ENFORCE
    refused = spec is not None and verdict_refusal(spec, verdict, enforcing=enforcing) is not None
    outcome = (
        "On this second read the engine would refuse it at this [security].enforcement setting, "
        "though its own read let the context build, so the file or its path may have changed "
        "between the two reads. A person must confirm it."
        if refused
        else "The engine loads it without refusing at this [security].enforcement setting, so a "
        "person must confirm it."
    )
    return CheckResult(
        rid,
        title,
        Status.MANUAL,
        f"pinned to {ca}, but ACL: {_ACL_WORDS[verdict.acl_ok]}; path: "
        f"{_path_words(verdict.path_ok, check)}. {outcome}" + caller,
        evidence=evidence,
    ), opener


#: The ``fed.idp_revocation`` row's id and title, which :func:`idp_revocation_result` shares.
_REVOCATION_ROW = ("fed.idp_revocation", "IdP hop revocation guard (token + JWKS legs)")


def _revocation_row(
    settings: ServiceSettings,
    opener: urllib.request.OpenerDirector | None,
    *,
    chain: bool | None = None,
) -> CheckResult:
    """Report what the engine's OIDC revocation guard decides for each leg (BACKLOG #1923).

    ``fed.idp_tls`` FAILs a CRL file the engine refuses to load. It says nothing about the other
    refusal on this hop: an off-box leg that checks no revocation, under an enforcing posture
    (BACKLOG #1887, ADR 0173 AC-4). This row captures the engine's own guards
    (:func:`~messagefoundry.auth.service.idp_revocation_guards`) on the opener ``fed.idp_tls`` built,
    with the posture the serve lifespan derives. It keys each leg's status on that guard's own
    decision and never acts on an ALLOW or a WARN, so the engine's warnings stay out of the verify
    output. No socket is opened.

    REFUSE is FAIL, carrying the engine's own refusal text for every refusing leg. WARN is MANUAL.
    ALLOW on this host is PASS. ALLOW on a loaded CRL is MANUAL, because nothing offline can tell
    whether the CRL covers that leg's CA (BACKLOG #1925, recorded at
    :func:`~messagefoundry.auth.oidc_http.build_idp_opener`). Any other ALLOW crosses unchecked and
    is MANUAL. The guards run only where the engine builds them, in the auth service, and ``serve``
    always builds one (vault BACKLOG #2719).

    ``MEFOR_TLS_REVOCATION_ATTESTED`` is read from the environment ``verify`` or ``check`` runs in,
    not the service's. That can change the wording and never the status (BACKLOG #2131). Under ``enforce``
    the variable cannot turn a REFUSE into an ALLOW (BACKLOG #299). Under ``warn`` it turns a WARN
    into an ALLOW, and on an off-box leg with no CRL both are MANUAL.

    This is the ONE place the guards' decisions become a status. ``messagefoundry check`` reaches
    it through :func:`idp_revocation_result` rather than mapping them a second time."""
    from messagefoundry.auth.service import idp_revocation_guards
    from messagefoundry.config.settings import hop_posture_from_ai
    from messagefoundry.config.tls_policy import (
        HopDisposition,
        InsecureHopRefused,
        context_checks_chain_revocation,
        is_loopback_hop_host,
    )
    from messagefoundry.transports.rest import opener_tls_context

    rid, title = _REVOCATION_ROW
    if opener is None:
        return CheckResult(
            rid,
            title,
            Status.SKIP,
            "not reached: the IdP TLS context did not build (see fed.idp_tls)",
        )
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    refusals: list[str] = []
    status = Status.PASS
    notes: list[str] = []
    try:
        # Vault BACKLOG #5511: read off the opener's own context, as each guard's crl_checked is,
        # so the row words the check the engine built rather than the setting. A caller whose
        # opener is not the engine's (`check`, built without the anchor and so without the chain
        # check and its build rules) passes the chain setting instead, and the row then says only
        # that the setting is on.
        chain_from_setting = chain is not None
        if chain is None:
            context = opener_tls_context(opener, connector="OIDC identity provider (token + JWKS)")
            chain = context is not None and context_checks_chain_revocation(context)
        for guard in idp_revocation_guards(settings.auth, opener, posture):
            leg = f"{guard.cell.split(' (', 1)[0]} at {guard.host}"
            disposition = guard.disposition()
            if disposition is HopDisposition.REFUSE:
                try:
                    guard.enforce_construction()  # raises, so the text is the engine's own
                except InsecureHopRefused as exc:
                    refusals.append(safe_exc_text(exc))
                else:  # a REFUSE that did not raise is still a refusal; never drop the leg
                    refusals.append(f"{leg}: refused")
                continue
            if disposition is HopDisposition.WARN:
                status = Status.MANUAL
                note = (
                    "crosses with NO certificate revocation checking and a logged warning, "
                    "because [security].enforcement is not enforce. Set [auth].oidc_tls_crl_file"
                )
            elif guard.crl_checked and chain and chain_from_setting:
                status = Status.MANUAL
                note = "has [auth].oidc_tls_crl_check_chain set"
            elif guard.crl_checked and chain:
                status = Status.MANUAL
                note = (
                    "checks every certificate in its chain against [auth].oidc_tls_crl_file "
                    "([auth].oidc_tls_crl_check_chain). Confirm the file holds a CRL from each "
                    "CA in that chain, the root's and each intermediate's: without one, every "
                    "handshake on it fails with 'unable to get certificate CRL'"
                )
            elif guard.crl_checked:
                status = Status.MANUAL
                note = (
                    "checks the leaf certificate against [auth].oidc_tls_crl_file. Confirm the "
                    "file holds a CRL from this leg's CA: without one, every handshake on it "
                    "fails with 'unable to get certificate CRL'"
                )
            elif is_loopback_hop_host(guard.host):
                note = (
                    "is on this host, so it crosses with no revocation check, as the engine allows"
                )
            else:
                status = Status.MANUAL
                note = "crosses with NO certificate revocation checking. Confirm that is intended"
            notes.append(f"{leg} {note}")
    except Exception as exc:
        return CheckResult(
            rid, title, Status.ERROR, safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT)
        )
    if refusals:
        return CheckResult(
            rid, title, Status.FAIL, "the engine refuses to start: " + "; ".join(refusals)
        )
    return CheckResult(rid, title, status, "; ".join(notes))


def idp_revocation_result(settings: ServiceSettings) -> CheckResult:
    """``fed.idp_revocation`` on its own, for ``messagefoundry check`` (BACKLOG #2131).

    It hands an opener to :func:`_revocation_row`, so the guards' decisions become a status in one
    place. The caller checks ``[auth].oidc_enabled`` first: with federation off the engine builds
    no opener.

    **It reads no anchor.** A leg's decision needs only the hosts, the posture and whether the
    context checks a CRL, and the anchor decides none of them. Whether the anchor loads, and its
    ACL and path, are facts about the host ``serve`` runs on, not the machine running ``check``,
    which may be CI. ``verify``'s ``fed.idp_tls`` row reports them on the host. So the opener here
    loads the CRL file alone. Where that fails with an anchor configured, the failure may be one
    the anchor would prevent, such as a CRL file bundling the anchor's CA, so the row is MANUAL.
    With no anchor, this context is the engine's, so the failure is the engine's refusal."""
    built = _idp_opener(settings, anchor=False)
    if not isinstance(built, CheckResult):
        # The opener left the chain check out with the anchor (vault BACKLOG #5511), so the row
        # reads the setting, and says only that it is on.
        return _revocation_row(settings, built, chain=settings.auth.oidc_tls_crl_check_chain)
    if built.status is Status.FAIL and settings.auth.oidc_tls_ca_cert_file:
        return CheckResult(
            *_REVOCATION_ROW,
            Status.MANUAL,
            f"the CRL file does not load without [auth].oidc_tls_ca_cert_file, which this row "
            f"does not read ({built.detail}). With the anchor the legs would cross on the CRL if "
            "it loads: run `messagefoundry verify --section federation` on the host",
        )
    return CheckResult(
        *_REVOCATION_ROW,
        built.status,
        f"the engine refuses to start: the IdP TLS context does not build ({built.detail})",
    )


def _read(path: str, rid: str, title: str) -> tuple[bytes | None, CheckResult | None]:
    try:
        return Path(path).read_bytes(), None
    except (OSError, ValueError) as exc:
        # ValueError too: a path carrying a NUL raises it from io.open, and this module
        # promises never to raise.
        return None, CheckResult(
            rid, title, Status.FAIL, safe_exc_text(exc, before=f"could not read {path}: ")
        )


def _jwks_row(jwks_bytes: bytes) -> tuple[object | None, CheckResult]:
    """Parse a JWKS through the real key-material floor. Genuinely fallible, so it earns a PASS."""
    from messagefoundry.auth.oidc import JwksError, parse_jwks

    rid, title = "fed.jwks", "JWKS parses through the key-material floor"
    try:
        keys = parse_jwks(jwks_bytes)
    except JwksError as exc:
        return None, CheckResult(rid, title, Status.FAIL, safe_exc_text(exc))
    except Exception as exc:
        return None, CheckResult(
            rid, title, Status.ERROR, safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT)
        )
    return keys, CheckResult(
        rid,
        title,
        Status.PASS,
        f"{len(keys)} key(s) survived the floor: {', '.join(sorted(keys))}",
    )


def _replay_rows(
    settings: ServiceSettings, id_token_file: str, jwks_file: str, nonce: str | None
) -> list[CheckResult]:
    """Drive a captured ``id_token`` through the real ladder and report a verdict per rung."""
    from messagefoundry.auth.oidc import ClaimsError, JwksCache, OidcClaimPolicy, validate_id_token
    from messagefoundry.config.models import SignatureAlgorithm

    rows: list[CheckResult] = []
    token_bytes, err = _read(id_token_file, "fed.replay", "Offline id_token replay")
    if err is not None:
        return [err]
    jwks_bytes, err = _read(jwks_file, "fed.replay", "Offline id_token replay")
    if err is not None:
        return [err]
    assert token_bytes is not None and jwks_bytes is not None

    keys, jwks_result = _jwks_row(jwks_bytes)
    rows.append(jwks_result)
    if keys is None:
        rows += [
            CheckResult(rid, title, Status.SKIP, "not reached — the JWKS did not parse")
            for rid, title, _ in _RUNGS
        ]
        return rows

    auth = settings.auth
    policy = OidcClaimPolicy(
        issuer=auth.oidc_issuer or "",
        client_id=auth.oidc_client_id or "",
        signing_algorithms=[SignatureAlgorithm(a) for a in auth.oidc_signing_algorithms],
        nonce=nonce or _SENTINEL_NONCE,
        max_age_seconds=auth.oidc_max_age_seconds,
        username_claim=auth.oidc_username_claim,
        username_strip_domain=auth.oidc_username_strip_domain,
        allowed_username_domains=frozenset(auth.effective_oidc_username_domains),
        require_mfa_claim=auth.oidc_require_mfa_claim,
        mfa_amr_values=auth.oidc_mfa_amr_values,
        required_acr_values=auth.oidc_required_acr_values,
        clock_skew_seconds=auth.oidc_clock_skew_seconds,
    )
    # The cache's fetch is a closure over the supplied file — no socket, so this stays offline.
    cache = JwksCache(lambda: jwks_bytes)

    failed_reason: str | None = None
    try:
        principal = validate_id_token(token_bytes.decode("ascii", "replace").strip(), policy, cache)
    except ClaimsError as exc:
        failed_reason = exc.reason
        principal = None
    except Exception as exc:
        rows.append(
            CheckResult(
                "fed.replay",
                "Offline id_token replay",
                Status.ERROR,
                safe_exc_detail(exc, limit=DRIVER_DETAIL_LIMIT),  # BACKLOG #5395
            )
        )
        return rows

    # `stopped_because` carries WHY the walk stopped, so a downstream SKIP does not claim "an
    # earlier rung failed" when the nonce rung was merely un-testable offline.
    stopped_because: str | None = None
    for rid, title, reasons in _RUNGS:
        is_nonce_rung = rid == "fed.replay.nonce"
        is_mfa_rung = rid == "fed.replay.mfa"
        if stopped_because is not None:
            rows.append(CheckResult(rid, title, Status.SKIP, f"not reached — {stopped_because}"))
        elif failed_reason is not None and failed_reason in reasons:
            if is_nonce_rung and nonce is None:
                # Substituting the token's own nonce would make this rung a check that cannot fail.
                # A captured token's browser binding is genuinely untestable offline; say so.
                stopped_because = "the nonce rung could not be verified offline"
                rows.append(
                    CheckResult(
                        rid,
                        title,
                        Status.SKIP,
                        "no --fed-nonce supplied — the browser flow binding cannot be verified "
                        "offline (it is exercised by the live lab cells)",
                    )
                )
            elif failed_reason == "auth_time_stale":
                # Staleness is measured against THIS run's clock, not the token's iat, and the
                # ladder reports only the slug. So the verifier cannot tell an aged capture (a
                # correct IdP, replayed late) from an IdP that answered max_age with an old sign-in.
                # SKIP says "not verified" without blaming either; a FAIL would blame the IdP for a
                # capture that merely sat on disk. A MISSING auth_time is different and FAILs.
                stopped_because = "the captured token's auth_time is past max_age at replay time"
                rows.append(
                    CheckResult(
                        rid,
                        title,
                        Status.SKIP,
                        "auth_time is older than [auth].oidc_max_age_seconds at replay time: either "
                        "the capture has aged, or the IdP ignored max_age. Re-capture and replay "
                        "promptly to tell the two apart",
                    )
                )
            elif failed_reason == "expired":
                # A stale capture is not a deployment defect. NOTE this is now reachable ONLY for a
                # genuinely past `exp` -- a missing or non-numeric one raises `claim_not_numeric`
                # and FAILs, because an IdP that mints no usable `exp` breaks the AC-6 session cap.
                stopped_because = "the captured token has expired"
                rows.append(
                    CheckResult(
                        rid,
                        title,
                        Status.SKIP,
                        "the captured id_token has expired — re-capture to exercise this rung",
                    )
                )
            else:
                stopped_because = "an earlier rung failed"
                rows.append(CheckResult(rid, title, Status.FAIL, f"reason={failed_reason}"))
        elif is_mfa_rung and not auth.oidc_require_mfa_claim:
            # _check_mfa_gate returns before reading a claim when the gate is off, so this rung
            # could only ever read PASS -- a check that cannot fail, which this section reserves
            # PASS against. It would also contradict the DISABLED row emitted above.
            rows.append(
                CheckResult(
                    rid,
                    title,
                    Status.SKIP,
                    "oidc_require_mfa_claim is false — the gate is disabled, so there is nothing "
                    "to verify here (see the fed.mfa_gate row)",
                )
            )
        else:
            rows.append(CheckResult(rid, title, Status.PASS, "verified"))

    if principal is not None:
        rows.append(
            CheckResult(
                "fed.replay.principal",
                "Resolved federated principal",
                Status.MANUAL,
                "confirm this sub is bound to the on-prem account the token's holder should reach: "
                "the bound (issuer, sub) pair selects it and the username is only a hint (ADR "
                "0184); roles come from AD, never from the token",
                evidence=(
                    f"username={principal.username}; sub={principal.subject}; "
                    f"amr={list(principal.amr)}; acr={principal.acr}; "
                    f"auth_time={principal.auth_time:.0f}"
                ),
            )
        )
    return rows


def run_federation_checks(
    settings: ServiceSettings | None,
    *,
    id_token_file: str | None = None,
    jwks_file: str | None = None,
    nonce: str | None = None,
) -> list[CheckResult]:
    """Run the federation section. Never raises; returns one row per check.

    With federation off (the shipped default) this emits exactly ONE SKIP row, so a non-federated
    deployment's report is unchanged apart from that single line.
    """
    if settings is None:
        return [
            CheckResult(
                "fed.enabled",
                "Federated SSO (OIDC)",
                Status.SKIP,
                "service settings did not load — see the config.load row",
            )
        ]
    if not settings.auth.oidc_enabled:
        return [_disabled_row()]

    rows = _config_rows(settings)
    rows.append(_client_credential_row(settings))
    tls_row, opener = _tls_row(settings)
    rows.append(tls_row)
    rows.append(_revocation_row(settings, opener))

    if id_token_file and jwks_file:
        rows += _replay_rows(settings, id_token_file, jwks_file, nonce)
    elif id_token_file or jwks_file:
        rows.append(
            CheckResult(
                "fed.replay",
                "Offline id_token replay",
                Status.SKIP,
                "--fed-id-token and --fed-jwks must BOTH be supplied: without a key source there is "
                "nothing to verify the signature against, and reporting claim rungs off an unverified "
                "payload would be dishonest",
            )
        )
    else:
        rows.append(
            CheckResult(
                "fed.replay",
                "Offline id_token replay",
                Status.SKIP,
                "not requested — pass --fed-id-token <file> --fed-jwks <file> to replay a captured "
                "token through the validation ladder",
            )
        )
    return rows
