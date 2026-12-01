# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The OIDC ``id_token`` claim-validation ladder (ADR 0142).

Given a compact ``id_token``, the pinned config, and a :class:`~messagefoundry.auth.oidc.jwks.JwksCache`,
this verifies the signature (via ``transports.signing.verify_compact_jws``) and then walks the OIDC
core claim checks — ``iss``, ``aud``/``azp``, the shape of ``amr`` (checked whether or not the MFA
gate is on), ``exp``/``iat``/``nbf`` within a bounded skew,
``auth_time`` against the requested ``max_age``, ``nonce`` — and finally the optional MFA-claim
gate (``amr``/``acr``), which is BACKLOG #99(g)'s real control.

Every rejection is a :class:`ClaimsError` carrying a **closed-set reason slug** (:data:`REASONS`) — the
browser layer maps that slug to an allow-listed error code and audits it, never reflecting IdP text.
The engine verifies what the IdP **asserts**, cryptographically; it does not and cannot prove the IdP
*enforced* MFA. The success value is a :class:`FederatedPrincipal` carrying the username
(which selects no account), ``sub``, the evidence recorded in the audit, and the verified ``exp``
and ``auth_time`` the engine session is capped by.
"""

from __future__ import annotations

import hmac
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from messagefoundry.auth.oidc.jwks import (
    JwkAlgMismatch,
    JwksAmbiguousKid,
    JwksCache,
    JwksError,
    JwksRefreshBusy,
)
from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.domainshape import upn_suffix_key
from messagefoundry.transports.signing import (
    SigningError,
    refuse_critical_extensions,
    require_public_key_for_alg,
    unverified_jws_header,
    verify_compact_jws,
)

# Closed set of reject reasons. The browser layer refuses any slug not in here, so a new reason cannot
# silently reflect attacker/IdP-influenced text into a response or an audit row.
REASONS: frozenset[str] = frozenset(
    {
        "malformed_token",
        "malformed_payload",
        "claim_not_numeric",
        "claim_sub_missing",
        "wrong_token_type",
        # RFC 7515 section 4.1.11: a header carrying ``crit``, which names an extension the engine
        # does not implement (it implements none) or is malformed. Refused at key selection.
        "unsupported_crit",
        "unexpected_events_claim",
        "unknown_kid",
        "ambiguous_kid",
        # BACKLOG #6905: the JWKS cache's wait for a refresh in progress ran out before the token's
        # key was current. The IdP was slow or stalled; the token's kid was never judged.
        "jwks_refresh_busy",
        "key_rejected",
        "bad_signature",
        "claim_iss",
        "claim_aud",
        "claim_azp",
        "expired",
        "not_yet_valid",
        "issued_in_future",
        # BACKLOG #1150 (ASVS 6.8.4 / 7.6.1): the IdP authentication-recency bound. Two slugs, not
        # one, because they indict different parties: a MISSING auth_time says the IdP ignored the
        # max_age the engine sent (a deployment defect), a STALE one says the IdP answered with an
        # authentication older than the bound it was asked to honour.
        "auth_time_missing",
        "auth_time_stale",
        "nonce_mismatch",
        "mfa_claim_missing",
        # An ``amr`` that is not an array of strings (OIDC Core section 2), refused at the core
        # claims rung with the MFA gate on or off. Its own slug, not ``mfa_claim_missing``: it says
        # the IdP sent a malformed claim rather than no MFA indication.
        "claim_amr_malformed",
        "username_claim_missing",
        "username_domain_not_allowed",
    }
)

#: The remedy for ``claim_amr_malformed``, defined once. The sign-in and step-up legs log it as one
#: WARNING, and ``verify`` shows it in the claims rung's failure. It is fixed text: nothing from the
#: token, its claims, subject or username is ever added to it.
AMR_MALFORMED_REMEDY = (
    "id_token refused: amr is not an array of strings. At the identity provider, send amr as an "
    "array of strings. Leave it out only if oidc_require_mfa_claim is off, or the returned acr "
    "matches oidc_required_acr_values."
)


class ClaimsError(ValueError):
    """A verified-or-rejected ``id_token`` failed a rung. ``reason`` is always in :data:`REASONS`."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in REASONS:
            raise AssertionError(f"reason {reason!r} is not in the closed REASONS set")
        self.reason = reason
        super().__init__(detail or reason)


@dataclass(frozen=True, slots=True)
class OidcClaimPolicy:
    """The pinned config the ladder checks against (a settings-free value, so the ladder is testable)."""

    issuer: str
    client_id: str
    signing_algorithms: Sequence[SignatureAlgorithm]
    nonce: str
    #: The ``max_age`` sent on the authorization request, in seconds (BACKLOG #1150). REQUIRED, with no
    #: default, so a caller that forgets it fails at construction rather than skipping the check. It
    #: is always positive: there is no "max_age not requested" state to fall back from.
    max_age_seconds: int
    username_claim: str = "preferred_username"
    username_strip_domain: bool = True
    #: UPN suffixes the username claim may carry when ``username_strip_domain`` is on, each in the
    #: form :func:`~messagefoundry.domainshape.upn_suffix_key` gives.
    #: Empty + stripping enabled means every login is refused — fail-closed by construction, so a
    #: caller that forgets to populate it cannot accidentally strip unchecked.
    allowed_username_domains: frozenset[str] = frozenset()
    require_mfa_claim: bool = True
    mfa_amr_values: Sequence[str] = field(default_factory=lambda: ("mfa",))
    required_acr_values: Sequence[str] = field(default_factory=tuple)
    clock_skew_seconds: int = 60

    def __post_init__(self) -> None:
        # The settings validator already bounds the knob. This guard is for the other constructors
        # (the offline verifier, tests, a future caller): a non-positive bound would either refuse
        # every login or, worse, read as "recency not checked".
        if self.max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be positive")


@dataclass(frozen=True, slots=True)
class FederatedPrincipal:
    """The verified outcome of a federated login: the ``(issuer, sub)`` pair that selects the local
    account, the username, the evidence folded into the ``auth.login_success`` audit detail, and the
    verified ``exp`` and ``auth_time``.

    ``username`` is the username claim with its UPN suffix removed while ``username_strip_domain``
    is on (the default), so ``jdoe@corp.example`` becomes ``jdoe``; with stripping off it is the
    claim verbatim.

    ``username`` selects no account. The relying party selects the account by the non-reassignable
    ``(issuer, subject)`` pair alone (ADR 0184), refuses a pair no account is bound to (only the
    administrative binding surface binds one), and carries this ``username`` into that refusal's
    audit row as a hint. The ladder still refuses at least a token whose username claim is missing.
    Only while ``username_strip_domain`` is on does it also refuse at least a claim with no suffix,
    an empty local part, or a suffix off the allow-list; with it off the claim is used verbatim and
    no suffix is checked (:func:`_resolve_username` holds the full rule). A username is
    reassignable, so selecting by it would hand a reassigned name the prior holder's account."""

    username: str
    subject: str
    # The pinned issuer this assertion was verified against (``policy.issuer``, which ``_check_core_claims``
    # already proved the token's ``iss`` equals): half of the ``(issuer, sub)`` selection key the class
    # docstring describes (BACKLOG #1015). A ``sub`` is only guaranteed stable WITHIN one issuer, so the
    # selection needs both halves even though a single issuer is pinned today.
    issuer: str
    amr: tuple[str, ...]
    acr: str | None
    # The signature-verified ``exp`` (epoch seconds). ADR 0142 AC-6 caps the engine session at it, so
    # a federated session can never outlive the assertion it was minted from. Carried as a typed field
    # precisely so no caller re-parses the raw token to recover it.
    expires_at: float
    # The signature-verified ``auth_time`` (epoch seconds): when the user last authenticated AT THE IdP,
    # as the IdP asserts it (BACKLOG #1150). Typed and carried for the same reason as ``expires_at``:
    # the service caps the session at ``auth_time + max_age`` from this value, never from a re-parse.
    # It is IdP wall clock, so the bound is only as good as the IdP's clock.
    auth_time: float


#: The ``typ`` values an ``id_token`` may declare, after normalisation. RFC 7519 §5.1 makes the header
#: advisory and OIDC Core does not mandate it, so an ABSENT ``typ`` is accepted — refusing it would
#: lock out conforming IdPs that omit it.
_ID_TOKEN_TYPS: frozenset[str] = frozenset({"jwt"})


def _assert_id_token_typ(header: Mapping[str, object]) -> None:
    """Refuse a JWS whose header DECLARES a class other than ``id_token`` (ASVS 9.2.2).

    The tokens this excludes — an access token (``at+jwt``, RFC 9068), a back-channel logout token
    (``logout+jwt``), a security event token (``secevent+jwt``) — are minted by the **same issuer
    under the same key**, so every check downstream of key selection passes on them. Without this the
    only thing between an access token and an accepted federated login is nonce equality.

    Normalisation is ``.strip().lower().removeprefix("application/")``, lower-casing **before** the
    prefix strip: RFC 7515 §4.1.9 lets the ``application/`` prefix be omitted and media types are
    case-insensitive, so ``Application/JWT`` is a legal spelling of ``jwt``. Stripping first would
    leave ``Application/JWT`` un-normalised and refuse a conforming token.

    Called at the TOP of key selection, before the kid guard and the alg pin, so a wrong-class token
    is audited as ``wrong_token_type`` rather than as whichever unrelated rung it happens to trip.
    """
    typ = header.get("typ")
    if typ is None:
        return
    if not isinstance(typ, str):
        raise ClaimsError("wrong_token_type", "id_token header typ is not a string")
    if typ.strip().lower().removeprefix("application/") not in _ID_TOKEN_TYPS:
        raise ClaimsError("wrong_token_type", f"id_token header declares typ {typ!r}")


def _select_key_and_alg(
    id_token: str, policy: OidcClaimPolicy, jwks: JwksCache
) -> tuple[object, SignatureAlgorithm]:
    try:
        header = unverified_jws_header(id_token)
    except SigningError as exc:
        raise ClaimsError("malformed_token", str(exc)) from exc
    _assert_id_token_typ(header)
    # Before the kid lookup, so a token the engine must refuse whatever its key never spends the JWKS
    # refetch budget. ``verify_compact_jws`` refuses it too; this one names the rung in the audit.
    try:
        refuse_critical_extensions(header)
    except SigningError as exc:
        raise ClaimsError("unsupported_crit", str(exc)) from exc
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        raise ClaimsError("unknown_kid", "id_token header carries no kid")
    try:
        alg = SignatureAlgorithm(header.get("alg"))
    except ValueError as exc:
        raise ClaimsError("key_rejected", f"unsupported alg {header.get('alg')!r}") from exc
    if alg not in set(policy.signing_algorithms):
        raise ClaimsError("key_rejected", f"alg {alg.value} is not pinned")
    try:
        key = jwks.get_key(kid, alg=alg)
    except JwkAlgMismatch as exc:
        # The kid names a key, but its JWK restricts it to another alg (BACKLOG #5517).
        raise ClaimsError("key_rejected", str(exc)) from exc
    except JwksAmbiguousKid as exc:
        # The JWKS this lookup just fetched gives two usable keys one kid, whichever kid that is, so
        # that fetched set is refused and the cache keeps any keys it held before. The IdP's key set
        # is at fault, not necessarily this token's kid. Only the lookup that made the fetch sees
        # it: a lookup inside the min-refetch floor after it is served a key the cache still holds
        # for its kid, or gets the throttled JwksError, recorded as unknown_kid below.
        raise ClaimsError("ambiguous_kid", str(exc)) from exc
    except JwksRefreshBusy as exc:
        # A refresh another sign-in started held the cache past this lookup's bounded wait (BACKLOG
        # #6905). Not the token's fault, so not unknown_kid.
        raise ClaimsError("jwks_refresh_busy", str(exc)) from exc
    except JwksError as exc:
        raise ClaimsError("unknown_kid", str(exc)) from exc
    try:
        require_public_key_for_alg(key, alg)
    except SigningError as exc:
        raise ClaimsError("key_rejected", str(exc)) from exc
    return key, alg


def _verify_signature(id_token: str, key: object, policy: OidcClaimPolicy) -> Mapping[str, object]:
    from cryptography.exceptions import InvalidSignature

    try:
        return verify_compact_jws(
            id_token,
            key,  # type: ignore[arg-type]  # narrowed by require_public_key_for_alg
            allowed_algorithms=policy.signing_algorithms,
        )
    except InvalidSignature as exc:
        raise ClaimsError("bad_signature", "id_token signature did not verify") from exc
    except SigningError as exc:
        # A DISTINCT slug from _select_key_and_alg's "malformed_token": this raise is at the
        # SIGNATURE rung, and in the payload-shape cases it fires AFTER the signature has already
        # verified. One slug across two rungs made the failing rung underivable from the reason,
        # which is exactly what `verify --section federation` reports off.
        raise ClaimsError("malformed_payload", str(exc)) from exc


def _nonce_matches(received: str, expected: str) -> bool:
    """Constant-time nonce comparison — mirrors ``flow.state_matches`` at the encoding boundary.

    ``hmac.compare_digest`` raises ``TypeError`` on a ``str`` carrying non-ASCII, so comparing the
    token nonce directly turns a hostile ``nonce`` like ``n-éé`` into an unhandled 500 that skips the
    audited ``nonce_mismatch`` branch. The flow nonce we minted is base64url, so a non-ASCII token
    nonce cannot match anyway — this is a plain non-match, not a special case.
    """
    try:
        return hmac.compare_digest(received.encode("ascii"), expected.encode("ascii"))
    except UnicodeEncodeError:
        return False


def _check_core_claims(
    claims: Mapping[str, object], policy: OidcClaimPolicy, now: float
) -> tuple[float, str, float]:
    """Walk the core OIDC claim checks and **return the verified ``(exp, sub, auth_time)``** (ADR
    0142 AC-6, BACKLOG #1150).

    All three are returned rather than discarded so the session cap and the audit subject have
    operands that came from the *signature-verified* claims. A caller must never re-parse the token
    to recover any of them — that is the second-read bug class ``verify_compact_jws`` exists to
    foreclose.
    """
    # ASVS 9.2.2, ahead of every other claim check. A claim set carrying ``events`` is a Security
    # Event Token (RFC 8417) — a back-channel logout token or similar — not an ``id_token``, and the
    # two must not be interchangeable. This runs FIRST because a logout token carries no ``nonce``:
    # checked in ladder order it would be refused as ``nonce_mismatch``, which indicts the browser
    # binding and tells the operator the wrong thing about why the login failed.
    if "events" in claims:
        raise ClaimsError(
            "unexpected_events_claim",
            "claim set carries an events claim (RFC 8417 SET, not an id_token)",
        )

    if claims.get("iss") != policy.issuer:
        raise ClaimsError("claim_iss", "iss does not match the pinned issuer")

    aud = claims.get("aud")
    # RFC 7519 section 4.1.3: ``aud`` is a string or an array of strings. A present claim of any
    # other shape (a number, null, an object) is malformed and is refused, rather than read as no
    # audience. An array carrying a non-string element is malformed too, and is refused even when
    # another of its elements names our client_id, rather than the stray element being silently
    # ignored (BACKLOG #5339). This engine also chooses to refuse an empty array and an empty
    # string as malformed; no spec text is cited here as requiring either. Checking the elements
    # first also keeps an unhashable one (a nested list or a dict) away from ``set()``, whose
    # TypeError would otherwise escape as a 500 with no closed-set audit row. Only an ABSENT claim
    # reads as no audience, and meets the membership refusal below.
    entries: list[object] = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if "aud" in claims and not (
        entries and all(isinstance(entry, str) and entry for entry in entries)
    ):
        raise ClaimsError("claim_aud", "aud is malformed")
    audiences = set(entries)
    if policy.client_id not in audiences:
        raise ClaimsError("claim_aud", "aud does not contain the client_id")
    # OpenID Connect Core, ID Token Validation: items 4 and 5 are the azp items, and neither is a
    # MUST. Under errata set 2, item 4 covers an azp that extensions produce, and item 5 says
    # validation MAY include checking that a present azp is our client_id; the azp claim's own
    # definition encourages a client not using extensions to ignore it. This engine instead refuses a
    # present azp that is not exactly our client_id, whatever the audience count (BACKLOG #5339).
    # ``in`` rather than ``get``, so an azp present as null is refused rather than read as absent.
    # The rule as an operator reads it, and the trusted-audience gap item 3 of the same list leaves
    # open, are stated once, in the ``oidc_client_id`` row of docs/CONFIGURATION.md.
    if "azp" in claims:
        if claims["azp"] != policy.client_id:
            raise ClaimsError("claim_azp", "azp does not match the client_id")
    elif len(audiences) > 1:
        raise ClaimsError("claim_azp", "multi-aud token without an azp")

    # ``amr`` is an array of strings (OIDC Core section 2). Its shape is checked here, with aud's,
    # rather than in the MFA gate, because it holds whether or not that gate is on: dropping a
    # non-string element and judging the rest would pass ["pwd", 7, "mfa"] on "mfa", and would
    # record an amr the token did not carry in the audit, which reads amr with the gate off too.
    # Only an ABSENT amr defaults to the empty array; one present as null is refused.
    raw_amr = claims.get("amr", [])
    if not (isinstance(raw_amr, list) and all(isinstance(v, str) for v in raw_amr)):
        raise ClaimsError("claim_amr_malformed", "amr is malformed")

    skew = policy.clock_skew_seconds
    exp = _require_number(claims, "exp", "expired")
    if now > exp + skew:
        raise ClaimsError("expired", "id_token exp is in the past")
    # ``iat`` is REQUIRED of an id_token by OIDC Core 2, so it is read unconditionally rather than
    # behind an `if "iat" in claims` guard. A token omitting it is not an id_token; the omission
    # surfaces as ``claim_not_numeric`` at this rung, the same slug a non-numeric ``iat`` already
    # raised, so no new reason enters the closed set.
    iat = _require_number(claims, "iat", "issued_in_future")
    if iat > now + skew:
        raise ClaimsError("issued_in_future", "id_token iat is in the future")
    if "nbf" in claims:
        nbf = _require_number(claims, "nbf", "not_yet_valid")
        if now + skew < nbf:
            raise ClaimsError("not_yet_valid", "id_token nbf is in the future")

    auth_time = _check_auth_time(claims, policy, now)

    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not _nonce_matches(token_nonce, policy.nonce):
        raise ClaimsError("nonce_mismatch", "id_token nonce does not match the flow nonce")

    # ``sub`` is REQUIRED of an id_token by OIDC Core 2 and is the only stable identifier the
    # assertion carries. It was previously read with an `else ""` fallback at construction, so a
    # token without one minted a principal whose subject was the empty string — and that empty
    # subject was written into the ``auth.login_success`` audit as if it were evidence.
    subject = claims.get("sub")
    if not isinstance(subject, str) or subject == "":
        raise ClaimsError("claim_sub_missing", "id_token carries no usable sub claim")

    return exp, subject, auth_time


def _check_auth_time(claims: Mapping[str, object], policy: OidcClaimPolicy, now: float) -> float:
    """Require and bound ``auth_time``; return it (ASVS 6.8.4 / 7.6.1, BACKLOG #1150).

    The engine ALWAYS sends ``max_age``, and OIDC Core 2 makes ``auth_time`` REQUIRED whenever
    ``max_age`` was requested. An absent claim therefore means the IdP ignored the request, and the
    engine cannot tell how long ago the human authenticated. Refuse rather than fall back to a
    minimum-strength assumption: that fallback applies only where ``max_age`` was NOT requested, and
    here it always is.

    Sending ``max_age`` without this check would be a request with no control behind it. This is the
    half that turns the request into a control.

    Checked inside the claims rung, before the nonce compare, so ``verify --section federation``
    attributes both slugs to the claims rung and to no other.
    """
    # Absent and JSON null are the same fault: the IdP returned no authentication time.
    if claims.get("auth_time") is None:
        raise ClaimsError(
            "auth_time_missing",
            "id_token carries no auth_time although max_age was requested",
        )
    auth_time = _require_number(claims, "auth_time", "claim_not_numeric")
    if auth_time > now + policy.clock_skew_seconds:
        # An authentication in the future is a malformed or hostile assertion. Inside the skew it is
        # accepted, and the service clamps it to `now` before adding max_age.
        raise ClaimsError("issued_in_future", "id_token auth_time is in the future")
    # NO skew grace on this side, unlike `exp`: the session ends at auth_time + max_age, so a token
    # past that point would mint a session that is already dead. The boundary is exactly max_age and
    # no tighter. The IdP re-authenticates only once its sign-in is OLDER than max_age, so any margin
    # here opens a window in which the IdP keeps single sign-on and the engine refuses, and every
    # retry fails the same way until the window passes (BACKLOG #1150 review, round two). A user
    # whose IdP sign-in is a few seconds short of max_age gets a short session instead, and the next
    # sign-in finds the IdP sign-in past max_age and re-authenticates.
    if auth_time + policy.max_age_seconds <= now:
        raise ClaimsError(
            "auth_time_stale",
            "id_token auth_time is older than the max_age the engine requested",
        )
    return auth_time


def _require_number(claims: Mapping[str, object], field_name: str, _reason: str) -> float:
    """Read a numeric claim, or raise ``claim_not_numeric``.

    A missing / string / boolean ``exp`` is a DIFFERENT fault from an ``exp`` in the past: the
    first says the IdP does not mint the datum ADR 0142 AC-6 caps the session at; the second says
    a captured token went stale. Both used to raise the caller-supplied slug (``expired`` for
    ``exp``), so nothing downstream could tell a real deployment defect from a benign artefact.
    """
    value = claims.get(field_name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ClaimsError("claim_not_numeric", f"{field_name} is missing or non-numeric")
    # json.loads accepts NaN and Infinity, and ints of any size. NaN compares False against
    # everything, so a NaN `exp` passed the expiry check and then, inside the service's min(),
    # dropped every session cap after it (BACKLOG #1150 review). An int too big for a float raises
    # OverflowError, which no caller maps, so it escaped as a 500 with no audit row. All three are
    # the same fault: not a usable epoch time.
    try:
        number = float(value)
    except OverflowError:
        raise ClaimsError("claim_not_numeric", f"{field_name} is out of range") from None
    if not math.isfinite(number):
        raise ClaimsError("claim_not_numeric", f"{field_name} is not a finite number")
    return number


def accepted_claim_values(configured: Sequence[str]) -> frozenset[str]:
    """The configured values a claim may match: strings that are not blank (BACKLOG #2325). The MFA
    gate reads it, and so does the callback-floor exemption (BACKLOG #2388).

    Settings load already strips both lists and drops blanks, so this guards the other constructors
    (the offline verifier, tests, a future caller). A "" in either list would otherwise accept a token
    whose acr is "" or whose amr holds "" as MFA. A bare string is one value, never its characters,
    and a non-string item matches nothing rather than raising outside the ClaimsError path."""
    # `or ()`: a None from another constructor is no values, as the old falsy check read it.
    items: Sequence[object] = (configured,) if isinstance(configured, str) else (configured or ())
    return frozenset(v for v in items if isinstance(v, str) and v.strip())


def _check_mfa_gate(
    claims: Mapping[str, object], policy: OidcClaimPolicy
) -> tuple[tuple[str, ...], str | None]:
    """Enforce the amr/acr MFA gate (BACKLOG #99(g)); return the observed ``(amr, acr)``."""
    raw_amr = claims.get("amr")
    # On the validate_id_token path _check_core_claims has already refused an amr that is not an
    # array of strings, so this filter drops nothing there; it narrows the type.
    amr = tuple(v for v in raw_amr if isinstance(v, str)) if isinstance(raw_amr, list) else ()
    acr = claims.get("acr")
    acr_str = acr if isinstance(acr, str) else None

    if not policy.require_mfa_claim:
        return amr, acr_str

    accepted_amr = accepted_claim_values(policy.mfa_amr_values)
    accepted_acr = accepted_claim_values(policy.required_acr_values)
    amr_ok = bool(accepted_amr & set(amr))
    acr_ok = acr_str is not None and acr_str in accepted_acr
    if not (amr_ok or acr_ok):
        raise ClaimsError(
            "mfa_claim_missing",
            "id_token carries no configured amr/acr MFA indication",
        )
    return amr, acr_str


def _resolve_username(claims: Mapping[str, object], policy: OidcClaimPolicy) -> str:
    """Resolve the account name the username claim carries.

    When stripping a UPN suffix, the suffix is **checked against an operator-pinned allow-list
    first**, and a claim that fails it refuses the token. Since ADR 0184 this name selects no
    account: the login's account is the one bound to the verified (issuer, sub) pair, and the name
    is kept only as a hint in the not-bound refusal. The check is defence in depth. Before ADR 0184
    it was the control, because the local part alone decided which AD object was resolved, and the
    claim is neither unique nor stable (OIDC Core §5.7) and is self-editable on several IdPs.
    """
    raw = claims.get(policy.username_claim)
    if not isinstance(raw, str) or raw == "":
        raise ClaimsError(
            "username_claim_missing",
            f"id_token has no usable {policy.username_claim!r} claim",
        )
    if not policy.username_strip_domain:
        # Used verbatim: no suffix is discarded, so there is nothing to attest to.
        return raw

    local, sep, domain = raw.partition("@")
    if not sep or not local:
        raise ClaimsError(
            "username_domain_not_allowed",
            f"{policy.username_claim!r} carries no UPN suffix to check",
        )
    # rpartition would let "admin@evil.example@corp.example" pass by matching only the LAST label,
    # so the suffix is everything after the FIRST '@' — matching how the local part is taken.
    if upn_suffix_key(domain) not in policy.allowed_username_domains:
        raise ClaimsError(
            "username_domain_not_allowed",
            f"{policy.username_claim!r} UPN suffix is not in the configured allow-list",
        )
    return local


def validate_id_token(
    id_token: str,
    policy: OidcClaimPolicy,
    jwks: JwksCache,
    *,
    clock: Callable[[], float] = time.time,
) -> FederatedPrincipal:
    """Verify an ``id_token`` end to end and return the :class:`FederatedPrincipal`, or raise
    :class:`ClaimsError` with a closed-set ``reason``.

    Order is deliberate: key selection first, whose ``typ`` and ``crit`` refusals read the
    unverified protected header before the signature is checked, and can only refuse, never accept;
    then the signature (nothing downstream trusts an unverified claim), then the core OIDC claims,
    then the MFA gate, then the username claim. ``clock`` is wall-clock ``time.time`` (token
    lifetimes are wall-clock, unlike the monotonic caches) and injectable for tests.
    """
    key, _alg = _select_key_and_alg(id_token, policy, jwks)
    claims = _verify_signature(id_token, key, policy)
    expires_at, subject, auth_time = _check_core_claims(claims, policy, clock())
    amr, acr = _check_mfa_gate(claims, policy)
    username = _resolve_username(claims, policy)

    return FederatedPrincipal(
        username=username,
        subject=subject,
        issuer=policy.issuer,
        amr=amr,
        acr=acr,
        expires_at=expires_at,
        auth_time=auth_time,
    )
