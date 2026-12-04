# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Shared TLS hardening policy (ASVS 11.6.2 key exchange + 12.1.4 strict X.509, WP-L3-10 code half).

Pure stdlib ``ssl`` helpers, importable by ``api/`` and ``transports/`` (and the ``config`` settings
validator) without crossing the engine's one-way dependency boundaries. The controls include, at least:

* :func:`validate_tls_ciphers` — reject an operator ``tls_ciphers`` string that would admit a
  non-forward-secret (non-ECDHE/DHE) key exchange, so a misconfiguration cannot widen the suite below
  policy. Run from the ``[api].tls_ciphers`` settings validator, so a bad value fails loud at load.
* :func:`apply_connection_tls_ciphers` — the same policy on a **partner hop**, opt-in per
  connection (``tls_ciphers`` on at least MLLP / DICOM, ADR 0188, and the remote-file FTPS
  context, BACKLOG #6102). Unset, it applies the approved default
  (BACKLOG #300); set, it applies the operator's string after the allow-list accepts it. It narrows
  only: each seam calls :func:`harden_cipher_suites` after it, where the 12.1.2 call-site guard can
  see the assertion.
* :func:`narrow_to_approved_suites` -- the DEFAULT suite list on every context the engine builds
  (BACKLOG #300, the ADR 0188 amendments): the approved TLS 1.2 names, in order, and the TLS 1.3
  names through :func:`narrow_tls13_suites` where the interpreter allows it (BACKLOG #2042).
* :func:`apply_operator_tls_ciphers` -- the ONE way an operator ``tls_ciphers`` string reaches a
  context, so the TLS 1.3 half is never forgotten; ``tests/test_tls_default_suites.py`` pins it.
* :func:`narrow_signature_algorithms` -- the SHA-224 signature schemes leave every context the two
  functions above narrow, where the interpreter allows it (BACKLOG #1171, owner ruling 2026-09-29).
  Re-exported from the stdlib-only :mod:`messagefoundry.tls_sigalgs`, which the apiclient and the
  tray call too (BACKLOG #3414).
* :func:`harden_kex_groups` — *attempt* to pin the approved key-exchange groups on a built
  context, and **report whether it managed to**. ``SSLContext.set_groups`` is a **Python 3.15** API
  (this said "3.13+" and was wrong), so today it pins nothing on every supported runtime and the
  contexts inherit OpenSSL's default group list — forward-secret, but not the approved list. See its
  docstring for the measured groups; do not cite the groups as "pinned" while it returns ``None``.
* :func:`harden_verify_flags` — OR ``ssl.VERIFY_X509_STRICT`` into a verifying context's
  ``verify_flags`` so a presented chain must be RFC 5280-conformant (ASVS 12.1.4 strict path
  validation). Revocation itself is delegated to the org PKI / OCSP-must-staple proxy + OS trust store
  (ADR 0002); the engine attempts no stdlib OCSP. Guarded like ``harden_kex_groups`` for old runtimes.
* :func:`in_process_tls_revocation_refused` / :func:`tls_revocation_attested` — the **ENFORCED** (not
  merely documented) half of that revocation delegation (ASVS 12.1.4, ADR 0078). Because the engine
  performs no revocation, ``serve`` must **refuse to start** an in-process, off-loopback ``[api]`` TLS
  bind unless the operator attests (``MEFOR_TLS_REVOCATION_ATTESTED``) that a revocation-checking PKI
  backs its certificates. A declared upstream terminator does not exempt such a bind (BACKLOG #4636).
  Secure default = refuse; a loopback bind and a bind with no operator certificate never trip it
  (byte-identical start). This
  module owns the pure predicate + the env read; the ``_serve`` gate wires them.
"""

from __future__ import annotations

import _hashlib
import enum
import ipaddress
import logging
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from messagefoundry.tls_sigalgs import NarrowerRefused, narrow_signature_algorithms

logger = logging.getLogger(__name__)

#: Env var by which an operator ATTESTS that the TLS terminator / PKI in front of an in-process,
#: off-loopback ``[api]`` TLS bind enforces certificate revocation (OCSP/CRL). Set truthy to opt out of
#: the fail-closed serve-time refusal (ADR 0078). The engine itself performs no revocation (stdlib
#: ``ssl`` exposes no OCSP/CRL fetch; on-prem offline-by-default, CLAUDE.md §2), so this is the operator
#: taking responsibility for it. Sibling of ``MEFOR_ALLOW_INSECURE_TLS`` (config.settings), kept here so
#: the pure ``tls_policy`` module owns the whole revocation-posture surface.
TLS_REVOCATION_ATTESTED_ENV = "MEFOR_TLS_REVOCATION_ATTESTED"

#: The resolved-settings key that carries the declaring connection's name to the settings-driven seams
#: (the forward-proxy chain, the token-endpoint providers, the FhirLookup executor), so their records
#: and refusals can name it. Written by the runner for every outbound and lookup, declared or not;
#: read by ``cleartext_acceptance_from_settings`` and ``revocation_attestation_from_settings``.
MIRRORED_CONNECTION_SETTING = "connection_name"

if TYPE_CHECKING:
    from pathlib import Path

    from messagefoundry.pki import CrlBlock, CrlFacts, CrlIssuerKey, CrlSignature

__all__ = [
    "APPROVED_KEX_GROUPS",
    "APPROVED_KEX_GROUP_NAMES",
    "CONNECTION_TLS_CIPHERS_SETTING",
    "MIRRORED_CONNECTION_SETTING",
    "OS_ROOTS_CHAIN_CHECK_REASON",
    "OUTBOUND_CRL_SETTING",
    "refuse_chain_check_on_os_roots",
    "TLS_REVOCATION_ATTESTED_ENV",
    "apply_connection_tls_ciphers",
    "fips_attestation",
    "HopDisposition",
    "HopPosture",
    "InsecureHopRefused",
    "StoreTlsRefused",
    "is_vault_hop_refusal",
    "vault_hop_refusal_text",
    "RevocationHopGuard",
    "TrustAnchor",
    "TrustAnchorMode",
    "TrustAnchorPolicy",
    "active_hop_posture",
    "APPROVED_SMTP_AUTH_MECHANISMS",
    "assert_hvac_tls_suites",
    "assert_ldap3_tls_suites",
    "urllib_handler_context",
    "build_anchored_https_handler",
    "build_asserted_https_handler",
    "build_smtp_tls_context",
    "warn_smtp_verification_off",
    "smtp_login_approved",
    "build_verifying_client_context",
    "CaFileUnreadable",
    "cleartext_acceptance_audit_sink",
    "context_checks_revocation",
    "crl_credited",
    "crl_no_credit",
    "CrlNoCredit",
    "current_hop_posture",
    "enforce_insecure_hop",
    "CRL_CLOCK_SKEW_SECONDS",
    "CrlNotInEffect",
    "crl_in_effect",
    "crl_label",
    "crl_not_in_effect",
    "crl_scratch_context",
    "staged_crl",
    "harden_cipher_suites",
    "harden_kex_groups",
    "harden_verify_flags",
    "judge_crl_bytes",
    "audit_connection_name",
    "hop_name_prefix",
    "log_attested_crossing",
    "kex_groups_report",
    "APPROVED_TLS12_SUITES",
    "APPROVED_TLS13_SUITES",
    "apply_operator_tls_ciphers",
    "EngineTlsListRefused",
    "narrow_signature_algorithms",
    "narrow_tls13_suites",
    "narrow_to_approved_suites",
    "relax_verify_expiry",
    "skips_validity_period",
    "EXPIRY_RELAXED_WAYS_ACROSS",
    "PEER_NOT_VERIFIED_WAYS_ACROSS",
    "verifies_peer_fully",
    "warn_hostname_check_off",
    "requests_verify_from_anchor",
    "vault_client_verify_kwargs",
    "SYSTEM_TRUST_ANCHOR",
    "in_process_tls_revocation_refused",
    "insecure_hop_disposition",
    "is_loopback_hop_host",
    "hop_url_host",
    "phi_read_hop_disposition",
    "proxy_mtls_declared_but_unverified",
    "resolve_trust_anchor",
    "revocation_hop_disposition",
    "tls_revocation_attested",
    "validate_proxy_tls_posture",
    "validate_tls_ciphers",
    "refuse_lowered_security_level",
]

#: NIST SP 800-52r2 minimum negotiated TLS versions (shared with the in-process floor validation).
_APPROVED_TLS_MIN_VERSIONS = ("1.2", "1.3")

#: Approved key-exchange groups: the OpenSSL 3.5 group list passed to ``set_groups``. It is the one
#: statement of which groups are approved and why; docs name this constant rather than restate it.
#:
#: * Three preference TUPLES, split by ``/``: the hybrids ``SecP384r1MLKEM1024`` (ML-KEM-1024 plus
#:   P-384) and ``X25519MLKEM768`` (the hybrid browsers offer), then ``secp384r1``, then
#:   ``secp256r1`` and ``secp521r1``. A server picks from the earliest tuple the client offers, even
#:   at the cost of a HelloRetryRequest, so a hybrid wins whenever the client offers one, and a
#:   classical-only client gets P-384 before P-256. Measured with ``openssl s_server`` 3.5.7, with and without server
#:   preference: as one flat tuple, a client whose key share was ``secp384r1`` or ``secp256r1`` got
#:   that classical group although it also offered a hybrid; with P-384 and P-256 in one tuple, a
#:   ``secp256r1:secp384r1`` client got P-256. ``tests/test_tls_hybrid_kex.py`` asserts the tuple
#:   behaviour. Hybrid first follows NSA advisory PP-26-4956 (December 2026), action 2: configure
#:   hybrid key exchange (RFC 10024) in TLS.
#: * A ``*`` marks each group whose share a client sends up front, the browser hybrid and P-384. Without it a
#:   client sends only the first group's large share, and every peer lacking that group costs a
#:   HelloRetryRequest (``openssl s_client`` 3.5.7: two ClientHellos unmarked, one marked).
#: * NOT CNSA-compliant: ``secp256r1`` stays, in the last tuple, because TLS 1.2 reuses the
#:   supported-groups list to limit ECDSA certificate curves (RFC 8422), so dropping it would refuse
#:   every TLS 1.2 peer with a P-256 certificate, the pair earlier releases minted included. The same
#:   rule is why ``secp521r1`` follows it: without it a TLS 1.2 peer with a P-521 certificate, which
#:   some public CAs issue, is refused in both directions (``openssl`` 3.5.7). After ``secp256r1``
#:   in that tuple, it leaves the P-384-then-P-256 preference unchanged. Plain X25519 is left out.
#: * It reaches client contexts too (at least MLLP, DICOM, remote-file, SMTP, LDAPS, Vault and the
#:   verify smoke client). The hybrid names, ``*`` and ``/`` need OpenSSL 3.5 or later;
#:   :func:`harden_kex_groups` falls back where the linked OpenSSL refuses them.
#: Built from the tuples so each reads on its own line.
_KEX_PREFERENCE_TUPLES = (
    ("SecP384r1MLKEM1024", "*X25519MLKEM768"),
    ("*secp384r1",),
    ("secp256r1", "secp521r1"),
)
APPROVED_KEX_GROUPS = "/".join(":".join(t) for t in _KEX_PREFERENCE_TUPLES)

#: The group names in :data:`APPROVED_KEX_GROUPS`, in order, without tuples or ``*`` markers.
APPROVED_KEX_GROUP_NAMES = tuple(g.lstrip("*") for t in _KEX_PREFERENCE_TUPLES for g in t)

#: The groups a fallback pin must keep at least one of. A pin holding only P-256 would be narrower
#: than OpenSSL's own default without being stronger, so the fallback keeps the default instead.
_KEX_FALLBACK_FLOOR = frozenset({"SecP384r1MLKEM1024", "X25519MLKEM768", "secp384r1"})


def _openssl_accepts_groups(grouplist: str) -> bool:
    """Whether the linked OpenSSL accepts ``grouplist``, judged on a throwaway context so a refusal or
    a partial probe never touches a context the engine will use."""
    set_groups = getattr(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "set_groups", None)
    if set_groups is None:
        return False
    try:
        set_groups(grouplist)
    except (ssl.SSLError, ValueError):
        return False
    return True


def _fallback_kex_groups() -> tuple[str | None, list[str]]:
    """The approved list minus the groups this OpenSSL refuses, and the refused names.

    Keeps the tuples and ``*`` markers where the OpenSSL accepts them, else the bare names in order.
    Returns ``None`` when nothing is accepted, or when what is left holds no group from
    ``_KEX_FALLBACK_FLOOR``."""
    dropped = [n for n in APPROVED_KEX_GROUP_NAMES if not _openssl_accepts_groups(n)]
    kept = [n for n in APPROVED_KEX_GROUP_NAMES if n not in dropped]
    if not _KEX_FALLBACK_FLOOR.intersection(kept):
        return None, dropped
    tuples = (
        ":".join(g for g in t.split(":") if g.lstrip("*") in kept)
        for t in APPROVED_KEX_GROUPS.split("/")
    )
    for candidate in ("/".join(t for t in tuples if t), ":".join(kept)):
        if _openssl_accepts_groups(candidate):
            return candidate, dropped
    return None, dropped


def fips_attestation() -> tuple[bool | None, str]:
    """Report the **interpreter's** OpenSSL FIPS-provider state — a read-out, never enforcement (#73).

    Returns ``(fips_mode, openssl_version)`` where:

    * ``fips_mode`` — ``True``/``False`` from ``_hashlib.get_fips_mode()`` (the OpenSSL library-context
      FIPS flag; ``1`` = the FIPS provider is active), or ``None`` = *undeterminable* on an alternative /
      non-OpenSSL build that exposes no ``get_fips_mode``. The ``getattr`` guard is a **runtime** guard for
      that build only — this repo's typeshed declares ``_hashlib.get_fips_mode() -> int``, so it type-checks
      clean with **no** ``type: ignore``.
    * ``openssl_version`` — :data:`ssl.OPENSSL_VERSION`, the linked OpenSSL version string.

    **Scope (do not overclaim):** this attests the OpenSSL that the CPython interpreter's ``ssl`` (TLS in
    transit) and ``hashlib``/``hmac`` are linked against — **NOT** the separately-linked OpenSSL inside the
    ``pyca/cryptography`` wheel that encrypts PHI **at rest**. Report it as *reported* for the ``ssl``/
    ``_hashlib`` OpenSSL, never as "FIPS-140 certified" (ADR 0120). Neither value is secret material — a
    boolean and a public version string are metadata (SECRET-1). Never raises."""
    get_fips_mode = getattr(_hashlib, "get_fips_mode", None)
    fips_mode = None if get_fips_mode is None else bool(get_fips_mode())
    return fips_mode, ssl.OPENSSL_VERSION


def harden_kex_groups(ctx: ssl.SSLContext) -> str | None:
    """Pin ``ctx`` to :data:`APPROVED_KEX_GROUPS`; return the list pinned, or ``None`` if nothing was.

    The list prefers a hybrid ML-KEM group whenever the peer offers one; its comment says how, why
    each group is there, and why it is not CNSA-compliant.

    ``SSLContext.set_groups`` is a **Python 3.15** addition — typeshed guards it at
    ``sys.version_info >= (3, 15)``, alongside the ``get_groups`` that will finally make the pin
    *assertable*. This docstring previously said "Python 3.13+"; that was wrong, and it was repeated
    into `docs/PHI.md`, `docs/ASVS-L2-PHASE0-CHANGES.md`, ADR 0092 §4(b) and the ASVS scorecard.
    Measured on this tree: Python 3.14.7 / OpenSSL 3.5.7, ``hasattr(ctx, "set_groups")`` is ``False``,
    so this returns ``None`` and every built context inherits OpenSSL's default group list.
    **No count of call sites is stated here on purpose** — the site list is *derived* by
    ``tests/test_tls_policy.py``, so a number written out here is a second definition that nothing
    checks. The "six" this sentence used to carry was wrong (BACKLOG #1105).

    That inherited default is not the approved list. Which groups it accepts and refuses, the hybrid
    ML-KEM groups included, is stated once, in `docs/PHI.md` §4. Until this returns non-``None``,
    describe the engine's key-exchange groups as **inherited**, never as "pinned".

    Where ``set_groups`` exists but the linked OpenSSL rejects :data:`APPROVED_KEX_GROUPS` (an OpenSSL
    older than 3.5 does not know the hybrid names, and a group list with one unknown name is refused
    whole), this works out on throwaway contexts which approved groups that OpenSSL accepts, pins
    that subset with its tuples and markers where it can, returns it, and logs once what it pinned
    and dropped. If the subset holds no hybrid and no P-384, or the one call on ``ctx`` raises, it
    pins nothing and ``ctx`` keeps OpenSSL's default rather than a weaker set.

    The **return value is the point.** A security control that cannot report whether it did anything
    reports success forever; that is how a call at every one of those sites with zero effect
    survived three assessments. ``tests/test_tls_policy.py`` asserts the ``None`` with no ``hasattr``
    branch, under the strict 3.15 expected-failure mark ``PY315_TLS_TRIPWIRE``: on the first
    interpreter that grows the API the assertion fails and the mark reports an expected failure, not
    a red test. That is the signal to re-derive this docstring, `docs/PHI.md` §4 and the 11.6.2 row,
    and to switch the test to ``get_groups()``.

    Two traps for whoever does that work:

    * ``SSLContext.set_ecdh_curve`` *does* exist and genuinely constrains the TLS 1.3
      ``supported_groups`` (verified: a server pinned to ``prime256v1`` refuses a client pinned to
      ``secp384r1`` with ``NO_SUITABLE_KEY_SHARE``, while the unpinned control accepts it). It is not a
      substitute here — it takes exactly ONE OpenSSL curve short name, so it cannot express a
      preference list, and it rejects the hybrid group names outright (measured on 3.14.7 / OpenSSL
      3.5.7: ``unknown elliptic curve name 'X25519MLKEM768'``).
    * ``secp256r1`` is a valid OpenSSL *group-list* alias but **not** a valid EC curve name (that
      spelling is ``prime256v1``, and ``set_ecdh_curve("secp256r1")`` raises). Both names are correct
      in their own API. Do not "normalise" one to the other.
    """
    set_groups = getattr(ctx, "set_groups", None)
    if set_groups is None:
        return None
    try:
        set_groups(APPROVED_KEX_GROUPS)
    except (ssl.SSLError, ValueError) as exc:
        refusal = str(exc)
    else:
        return APPROVED_KEX_GROUPS
    # One unknown name refuses the whole list. Work out the subset on throwaway contexts, then make
    # ONE call on ``ctx``: it ends on that subset or, if the call raises, untouched on OpenSSL's
    # default. It is never left on a partial probe.
    fallback, dropped = _fallback_kex_groups()
    pinned: str | None = None
    if fallback is not None:
        try:
            set_groups(fallback)
        except (ssl.SSLError, ValueError) as exc:
            refusal = f"{refusal}; then {fallback!r}: {exc}"
        else:
            pinned = fallback
    # (The former `# pragma: no cover` here is gone — these branches are driven by stand-in contexts
    # in tests/test_tls_policy.py rather than left to an unusual OpenSSL build to exercise.)
    # Once per process (BACKLOG #1131): a context is built per SMTP send, and a line per send is a
    # line per mail, lock notices included. The build's OpenSSL does not change at runtime.
    global _KEX_PIN_WARNED
    if not _KEX_PIN_WARNED:
        _KEX_PIN_WARNED = True
        logger.warning(
            "The linked OpenSSL refused the approved TLS key-exchange groups %r (%s). Dropped: %s. "
            "Pinned: %s (logged once per process)",
            APPROVED_KEX_GROUPS,
            refusal,
            ", ".join(dropped) or "none",
            repr(pinned) if pinned is not None else "nothing; OpenSSL's default group list stays",
        )
    return pinned


def kex_groups_report() -> str:
    """Report whether the approved KEX groups are PINNED on built contexts, or INHERITED (#338).

    A report-only read-out, the KEX sibling of :func:`fips_attestation` — it changes NO live TLS
    behaviour and never raises. It builds a throwaway probe context and asks the ONE authority,
    :func:`harden_kex_groups`, what it manages to pin there, so the report can never disagree with what
    the connectors actually do (a second, hand-rolled version-check would be exactly the drift #338 is
    about). On every interpreter this project currently runs on ``SSLContext.set_groups`` is absent
    (it is a **Python 3.15** API), so ``harden_kex_groups`` pins nothing and this returns the
    ``inherited`` string; the first interpreter that grows the API flips it to ``pinned: ...``.

    The ``inherited`` wording deliberately does NOT restate the measured accepted and refused groups
    — that lives in ``docs/PHI.md`` §4, and stating a load-bearing fact once
    keeps the two from drifting (CLAUDE.md §11)."""
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    pinned = harden_kex_groups(probe)
    if pinned is not None:
        return f"pinned: {pinned}"
    return (
        f"inherited (OpenSSL default group list; the approved pin {APPROVED_KEX_GROUPS} is inert "
        "until Python 3.15 - see docs/PHI.md §4)"
    )


def harden_verify_flags(ctx: ssl.SSLContext) -> None:
    """Best-effort enable strict X.509 path validation on a *verifying* ``ctx`` (ASVS 12.1.4).

    ORs ``ssl.VERIFY_X509_STRICT`` into ``ctx.verify_flags`` so a presented certificate chain must be
    RFC 5280-conformant — no malformed/ambiguous fields from which revocation metadata (AIA / CRL-DP)
    would otherwise be read. This is **strict validation, not revocation checking**: live revocation is
    delegated to the deploying org's PKI — OCSP-must-staple at the WP-15 proxy plus the OS trust store —
    because stdlib ``ssl`` exposes no OCSP/CRL fetch and the engine deliberately attempts none (ADR 0002).

    Guarded like :func:`harden_kex_groups`: a runtime/OpenSSL build without ``VERIFY_X509_STRICT`` is a
    deliberate no-op, not an error. Call it **only** on a context that actually verifies the peer (skip
    the MLLP ``tls_verify=false`` / ``CERT_NONE`` path, where there is nothing to validate)."""
    strict = getattr(ssl, "VERIFY_X509_STRICT", None)
    if strict is None:  # pragma: no cover - depends on the linked OpenSSL build
        return
    ctx.verify_flags |= strict


def harden_crl_check(
    ctx: ssl.SSLContext,
    crl_file: str,
    *,
    setting: str | None = None,
    record_held_copy: bool = True,
    chain: bool = False,
) -> None:
    """Load a CRL onto a *verifying* ``ctx`` and turn on revocation checking (BACKLOG #1005).

    With ``chain``, revocation is checked for every certificate in the peer's chain, not only the
    leaf (``VERIFY_CRL_CHECK_CHAIN``, vault BACKLOG #5627), so a revoked intermediate CA refuses
    the clients under it. Every CA in the chain then needs its issuer's CRL in the file, or each
    client under it is refused with ``unable to get certificate CRL``: that fails closed. So a
    loaded CA with no CRL of its own in the file refuses here, at start
    (:func:`messagefoundry.pki.own_crl_reason`), a root that only signs intermediates included.
    A single-tier CA's own CRL covers its leaves, unless an Issuing Distribution Point scopes it
    so it does not cover the root: the chain check then refuses every client at the handshake,
    and nothing here models that scope.

    The listeners that require a client certificate pass it: the API listener (#5627) and, since
    vault BACKLOG #5511, the MLLP, HTTP and DICOM inbound listeners' ``tls_crl_file``. On each,
    the start rule reads the CAs loaded from the operator's own client-CA setting, not an OS trust
    store. The outbound hops under ``[tls].crl_file`` pass it only with ``[tls].crl_check_chain``,
    and only where they trust operator CAs alone (:func:`build_verifying_client_context`): a hop
    on the OS trust store is refused at build instead (:data:`OS_ROOTS_CHAIN_CHECK_REASON`
    says why).
    LDAPS and the OIDC legs pass it only with their own opt-in, through
    :func:`harden_own_crl_check`, on their own CA file alone.
    The start rule's refusal is worded for a server chain when ``setting`` is
    :data:`OUTBOUND_CRL_SETTING` or a key of :data:`messagefoundry.pki.OWN_CRL_CHAIN_HOPS`.
    Every other hop keeps the leaf check.

    The opt-in revocation half of :func:`harden_verify_flags`, which does strict RFC 5280 path
    validation and explicitly NOT revocation. Call it only on a context that already verifies the
    peer, after the CA is loaded.

    ``setting`` is the name the operator configured, such as ``[api].tls_client_crl_file``, and
    every refusal leads with it. Pass it. Without it a refusal names only the path, because a guessed
    setting name sent an operator to fix the wrong knob once already (BACKLOG #1997, #299).

    **A CRL load must add no trust anchor (BACKLOG #1890).** ``cafile=`` adds every certificate in
    the file as well as every CRL, so a CA+CRL bundle in a CRL slot used to make its CA a trust
    anchor for the hop, beside any pinned CA and outside the pin's check. Measured before this fix,
    CPython 3.14.6 / OpenSSL 3.5.7: a pinned-CA context given a CRL file that also carried a second
    CA went from ``x509_ca`` 1 to 2. So the load is refused when it changes the store's TOTAL
    certificate count (``x509``, which also counts a non-CA certificate; ``x509_ca`` does not).
    OpenSSL does not add a certificate the store already holds, so a bare CRL and a bundle whose
    certificates the hop already trusts both load, and any other certificate refuses. The documented
    shape is a bare CRL. "Already holds" means loaded into the store now: a CA that OpenSSL would
    read lazily from a hashed directory is not counted, so a bundle carrying it refuses. **This also
    relies on the CA loading first**, as every call site does; a CRL bundle loaded before its CA is
    refused. Both cases fail closed rather than widening. Stripping the
    certificates before the load was the alternative, and it was not taken: it needs a PEM parser
    that agrees with OpenSSL's and a temporary file, to keep a shape that gains nothing over a bare
    CRL. A refusal leaves the certificate in ``ctx``, so the caller must discard the context, which
    every call site does by letting the ``ValueError`` abort construction. Calling this again on the
    same context after a refusal would pass, because the certificate is then already counted.

    **Three refusals, and each one is a measured failure mode rather than defensive habit.**
    Re-measured on this worktree, CPython 3.14.6 / OpenSSL 3.5.7, TLS 1.2 pinned so client auth is
    in-handshake:

    * ``cadata=`` loads **zero** CRLs from the same PEM bytes that ``cafile=`` loads one from, while
      still setting the check flag -- and the observable is not a skipped check, it is EVERY client
      refused with ``unable to get certificate CRL``. No error and no warning at load time. So this
      loads through ``cafile=`` only, and asserts ``cert_store_stats()["crl"] >= 1`` afterwards:
      that count is the only thing that distinguishes "loaded" from "silently ignored".
    * A CRL past ``nextUpdate`` refuses every client, not just revoked ones (verify error 12).
      Checked here at construction so an unrefreshed CRL fails loudly at startup instead of at the
      first partner handshake, where the operator's only symptom is every partner dropping at once.
      Every CRL block in the file is checked and the soonest ``nextUpdate`` decides, the expiry
      monitor's rule (``pki.soonest_crl`` says why a superseded copy counts too). A block with no
      ``nextUpdate``, one that does not parse, or a delta CRL refuses (#299).
    * A missing file must not degrade to "no revocation checking". A configured control that
      silently does nothing is worse than an absent one.

    A fourth, since BACKLOG #299: OpenSSL must load exactly the CRLs judged
    (:func:`_refuse_crl_count`), or the hop would be recorded as checking a CRL it never loaded.
    It runs last, after the #1890 check, so a planted certificate is reported as that.

    A fifth, since vault BACKLOG #2866: on a context that already held a CRL, that count needs a
    private copy of the file, and the copy could not be staged. This one is an ``OSError`` as well
    as a ``ValueError`` (:class:`_CrlStagingFailed` says why). A caller that carries on past an
    ``OSError`` must still discard the context, which by then holds the CRL and may not have the
    check flag set.

    Since vault BACKLOG #5896, :func:`judge_crl_bytes` also refuses a CRL OpenSSL never judges a
    certificate by, and one with a critical extension OpenSSL does not handle on the CRL or on an
    entry whose extensions ``cryptography`` reads.

    The last refusals are :func:`_check_crl_signatures`'s, once OpenSSL is known to hold exactly
    the CRLs judged, so they hide none of the refusals above. In order: a CRL proven badly signed
    (vault BACKLOG #2905, owner ruling 2026-10-05; :class:`~messagefoundry.pki.CrlSignature` says
    what counts as proof); with ``chain`` only, a CRL from a CA without ``cRLSign``, as
    :attr:`~messagefoundry.pki.CrlSignature.without_crl_sign` says (vault BACKLOG #5896); and with
    ``chain`` only, a loaded CA with no CRL of its own in the file (vault BACKLOG #5627, #5511,
    :func:`messagefoundry.pki.own_crl_reason`). The running-hop reload applies all three in that
    order, the second through :func:`~messagefoundry.pki.no_crl_sign_finding`. Where the
    signature judgment itself raises, a start still refuses on the own-CRL rule, and the reload
    retries.

    **What the signature check found short of a refusal is logged last**, once this context holds
    the file and checks revocation with it, and each line says so: a judgment that failed part way
    at ERROR, and at WARNING a signature it could not confirm and, without ``chain``, a CRL from a
    CA without ``cRLSign`` (:func:`_log_crl_signature_findings`). A call that refuses logs none of
    them. This is the outcome of this call only: the hop's own builder may refuse after it, at
    least in its cipher checks, and the context is then discarded with that refusal.

    **``capath=`` IS MEASURED AND IT WORKS -- and the guard above would REFUSE it.** OpenSSL's
    hashed directory (``c_rehash`` producing ``<hash>.0`` + ``<hash>.r0``) is the natural shape for
    a refreshable CRL drop, and measured on this worktree it enforces revocation identically:
    revoked client REFUSED ``certificate revoked``, good client ACCEPTED, against a ``cafile=``
    positive control and a CA-only baseline that accepts the revoked client.

    **But ``cert_store_stats()["crl"]`` reports ZERO for it**, because a hashed directory is read
    LAZILY during verification rather than at load time. So the ``>= 1`` assertion above -- which is
    exactly right for ``cafile=`` -- is not a valid liveness check for ``capath=`` and would reject
    a working configuration. Anyone adding ``capath=`` support needs a different proof that the
    directory is real, not this one. That is why this loader stays ``cafile=``-only for now.

    **Each successful load is recorded against ``ctx`` (BACKLOG #299),** so the expiry monitor judges
    the copy this context holds and not only the file, which an operator may replace without a
    restart. :mod:`messagefoundry.config.loaded_crls` says why. Pass ``record_held_copy=False`` only
    from a builder that makes a fresh context for every connection, so the file is what its next
    handshake reads; the Postgres store is at least one such hop. The file is read again after the
    load, and a file that changed in between refuses, so the record and the load agree."""
    from pathlib import Path

    from messagefoundry.config.loaded_crls import record_crl_load
    from messagefoundry.pki import own_crl_reason

    label = crl_label(crl_file, setting)
    path = Path(crl_file)
    if not path.is_file():
        # Named by its setting alone where there is one: a value that is not a file has not been
        # shown to be a path, so it is not quoted (BACKLOG #5111).
        missing = (
            f"{setting} names a path that does not exist or is not a file"
            if setting
            else f"{label} does not exist"
        )
        raise ValueError(
            f"{missing}; refusing to build a context that would advertise "
            "revocation checking and perform none"
        )

    pem = path.read_bytes()
    facts, blocks = judge_crl_bytes(
        pem, label=label, now=time.time(), refuse_unread_extensions=True
    )

    before = ctx.cert_store_stats()
    certs_before = before["x509"]  # a missing key raises: fail closed
    # Vault BACKLOG #2905: the hop's CA list, read before the CRL file is loaded, so the list a
    # CRL's signature is checked against holds nothing that file brought.
    anchors = ctx.get_ca_certs(binary_form=True)
    ctx.load_verify_locations(cafile=str(path))  # cafile= ONLY -- cadata= loads zero CRLs
    stats = ctx.cert_store_stats()
    added = stats["x509"] - certs_before
    if added:
        raise ValueError(
            f"{label} carries {added} certificate(s) not already in this hop's trust store; "
            "loading them would make each one a trust anchor for the hop, outside any check on "
            "its CA setting. Remove the certificates and give this setting a bare CRL "
            "(BACKLOG #1890)"
        )
    # BACKLOG #299: that load read the file a second time. A file replaced between the two reads
    # would leave the context holding bytes the checks above never judged, and the held-copy record
    # below describing the wrong copy. So refuse unless the file still holds the judged bytes. It
    # runs after the #1890 check so a planted certificate is reported as that, not as a retry.
    # It runs on every path, record or not: an unjudged expired or delta CRL is unsafe to load
    # whether anything records it, and a per-connection builder simply fails that one connection.
    try:
        unchanged = path.read_bytes() == pem
    except OSError as exc:
        raise ValueError(f"{label} could not be read again after loading: {exc}") from exc
    if not unchanged:
        raise ValueError(
            f"{label} changed while it was being loaded, so the CRL checked is not the one "
            "loaded. Write a new file and rename it into place, then retry"
        )
    loaded = stats.get("crl", 0)
    if loaded < 1:
        raise ValueError(
            f"{label} loaded no CRL into the trust store "
            f"(cert_store_stats crl={loaded}); the check flag would be set with nothing to check "
            "against, which refuses every peer rather than skipping the check"
        )
    # BACKLOG #299: OpenSSL must have loaded exactly the CRLs judged above. A context that held no
    # CRL before shows that in its own count, for free. One that did (the same file loaded twice,
    # or a CA bundle carrying a CRL) cannot, so a scratch context loads the judged bytes instead.
    if before.get("crl", 0) == 0:
        _refuse_crl_count(loaded, blocks, label=label)
    else:
        try:
            with staged_crl(pem) as copy:
                crl_scratch_context(str(copy), blocks, label=label)
        except ssl.SSLError:
            # An OSError too, but about the bytes OpenSSL read, so it is not reworded below.
            raise
        except OSError as exc:
            # Vault BACKLOG #2866: the private copy could not be made, written or read. Caught
            # here, not in ``staged_crl``: the running-hop reload retries that OSError and does not
            # retry a ValueError. Like the reload's reason, the text leaves out the random path.
            raise _CrlStagingFailed(
                f"{label} could not be checked: the engine could not make or read its private "
                f"copy of the file in its temporary directory "
                f"({exc.strerror or type(exc).__name__}). That is not a verdict on the file. "
                "Check that the engine's account can write to its temporary directory, and that "
                "there is room for the file"
            ) from exc
    # Last of the refusals: only now is it known that OpenSSL holds exactly the CRLs judged. On a
    # whole-chain hop the own-CRL rule (vault BACKLOG #5627, #5511) refuses a file that would
    # refuse every client under a loaded CA (messagefoundry.pki.own_crl_reason).
    findings = _check_crl_signatures(
        pem,
        anchors,
        label=label,
        refusal=(
            own_crl_reason(anchors, pem, outbound=setting == OUTBOUND_CRL_SETTING, setting=setting)
            if chain
            else None
        ),
        chain=chain,
    )
    if chain:
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN  # carries the leaf bit too
    else:
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    if record_held_copy:
        record_crl_load(ctx, crl_file, pem, facts, setting=setting, blocks=blocks)
    # Vault BACKLOG #5896: only now is this call's outcome known, so a line about the file can
    # say what this context does with it.
    _log_crl_signature_findings(findings, label=label, crl_file=crl_file)


#: The flags under which OpenSSL consults the CRLs in a context's store. Without one, a CRL in the
#: store is never read, so it cannot refuse a peer however stale it is.
_CRL_CHECK_FLAGS = ssl.VERIFY_CRL_CHECK_LEAF | ssl.VERIFY_CRL_CHECK_CHAIN


def record_ca_bundle_crls(ctx: ssl.SSLContext, ca_file: str | None, *, setting: str | None) -> None:
    """Record the CRLs a CA bundle loaded into ``ctx``, so the expiry monitor judges them (vault
    BACKLOG #2319). Never refuses: a CA file that loads today still loads.

    **Recorded, not refused, because that matches what such a file does now.** ``cafile=`` loads
    every CRL block in the CA file along with its certificates, and a hop that checks revocation
    reads them: past its ``nextUpdate``, such a CRL refuses every peer under its issuer, as one from
    a CRL setting would. Refusing the block would turn a CA file that starts today into one that
    does not, so this records it instead, and the monitor raises ``crl_expiry`` on it. The row is
    ``held-crl:`` and the CA path, since no CRL setting names that file.

    **Only where the CRLs are live.** Call it on a context that loaded ``ca_file`` with
    ``cafile=``, after :func:`harden_crl_check`, which turns revocation checking on. With no check
    flag set, OpenSSL never reads a CRL in the store, so there is nothing to alert on and this
    records nothing. A CA loaded by ``cadata=`` (the inbound listeners, OIDC, AD) holds no CRL from
    its file at all, so those callers have nothing to pass. A hop that builds a fresh context per
    connection, as the Postgres store does, should not call this, for the reason
    :func:`harden_crl_check` gives for ``record_held_copy``.

    **The bytes are read after the load,** because ``cafile=`` reads the file itself. A file
    replaced in that instant would be recorded as the new version while the context holds the old.
    That window is the one ``harden_crl_check`` refuses on for a CRL setting. A CA file has no such
    check today, and the trust it loads would be wrong in that window too.

    A file this cannot read or judge is logged and skipped: the CRL still loaded, as it did before,
    and a log line that says the monitor cannot see it beats a refusal that stops the hop."""
    if ca_file is None or not ctx.verify_flags & _CRL_CHECK_FLAGS:
        return
    from messagefoundry.config.loaded_crls import record_crl_load
    from messagefoundry.pki import crl_pem_blocks, read_soonest_crl_facts

    where = f"{setting} ({ca_file!r})" if setting else repr(ca_file)
    try:
        with open(ca_file, "rb") as fh:
            pem = fh.read()
    except OSError as exc:
        logger.warning(
            "the CA file %s could not be read again to find any CRL it carries, so the expiry "
            "monitor will not judge one: %s",
            where,
            exc.strerror or type(exc).__name__,
        )
        return
    try:
        try:
            # Only the blocks OpenSSL loads: one whose BEGIN does not start a line is skipped by both.
            if not crl_pem_blocks(pem):
                return  # the usual CA file: certificates only
            facts = read_soonest_crl_facts(pem, now=time.time())
        except ValueError as exc:
            logger.warning(
                "the CA file %s carries a CRL block the expiry monitor cannot judge (%s), so no "
                "alert will cover it. Move the CRL to the hop's CRL setting, which judges it at "
                "start",
                where,
                exc,
            )
            return
        # Outside that clause, so a ValueError from the record is a defect, not a bad CRL (#3176).
        record_crl_load(ctx, ca_file, pem, facts, setting=setting, ca_bundle=True)
    except Exception:
        # Not a verdict on the file: a defect here. This only records for the monitor, and a hop
        # that built before this existed must not stop building because of it.
        logger.error(
            "could not record the CRL in the CA file %s for the expiry monitor",
            where,
            exc_info=True,
        )


def crl_scratch_context(crl_file: str, blocks: Sequence[CrlBlock], *, label: str) -> ssl.SSLContext:
    """A fresh context holding only what OpenSSL loads from ``crl_file``, and proof that it loaded
    exactly the CRLs ``blocks`` describes (BACKLOG #299). Raises ``ValueError`` when not.

    A context starts with no CRL, and OpenSSL keeps one copy of a CRL it is given twice, so its
    count must equal the number of distinct CRLs judged (:func:`_refuse_crl_count`). The parser
    models which blocks OpenSSL reads (:func:`messagefoundry.pki._crl_blocks`); this counts what
    OpenSSL actually took. ``cafile=`` only, as :func:`harden_crl_check` says. ``crl_file`` should
    be a private copy of the judged bytes, so the count is about those bytes."""
    scratch = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # loads no roots and no CRL
    scratch.load_verify_locations(cafile=crl_file)
    _refuse_crl_count(scratch.cert_store_stats().get("crl", 0), blocks, label=label)
    return scratch


def _refuse_crl_count(loaded: int, blocks: Sequence[CrlBlock], *, label: str) -> None:
    """Refuse unless ``loaded``, the CRLs OpenSSL added to a context that held none, is the number of
    distinct CRLs in ``blocks``. Fewer means OpenSSL skipped a CRL the parser judged, so a context
    would be recorded as holding a CRL it never checks. More means OpenSSL read one never judged."""
    judged = len({block.fingerprint for block in blocks})
    if loaded != judged:
        raise ValueError(
            f"{label}: OpenSSL loads {loaded} CRL(s) from this file, but {judged} were checked, so "
            "a context would not hold what the engine judged. Write each CRL as a plain PEM block, "
            "with its BEGIN and END lines each starting a line"
        )


#: How many CRLs :data:`_CRL_UNCONFIRMED` describes before it only counts the rest. Its words for
#: each are :data:`~messagefoundry.pki.UNCONFIRMED_SIGNATURE` and
#: :data:`~messagefoundry.pki.UNLISTED_SIGNATURE`, which the reload's refusal uses too, so the two
#: cannot drift apart (vault BACKLOG #3506).
_UNCONFIRMED_SHOWN = 3

#: What :func:`harden_crl_check` logs at ERROR when the signature judgment failed part way, once
#: the context it builds holds the file and checks revocation with it (vault BACKLOG #2905, #3506,
#: #5896). Arguments: the label, the exception type, how many CRLs were judged.
_CRL_JUDGMENT_FAILED = (
    "%s: the engine could not check the signatures of the CRL(s) in this file (%s), after "
    "judging %d of them, and that is not a verdict on the rest. None it judged is proven badly "
    "signed. This TLS context loaded the file and checks revocation with it, and OpenSSL checks "
    "each CRL's signature at the handshake"
)

#: What :func:`harden_crl_check` logs at WARNING, at the same point, of a leaf hop's CRL from a CA
#: whose key usage lacks cRLSign (vault BACKLOG #5896). A whole-chain hop refuses that CRL instead.
#: Arguments: the label, the CRL block, :func:`~messagefoundry.pki.no_crl_sign`, the remedy.
_CRL_SIGN_MISSING_ON_LEAF = (
    "%s: this TLS context loaded the file and checks revocation with it, but %s %s. This hop "
    "judges only the peer's own certificate by a CRL, so only peers that CA issued directly "
    "fail, and a CA that signs only intermediates fails none. %s"
)

#: What :func:`harden_crl_check` logs at WARNING, at the same point, of the CRLs whose signature it
#: could not confirm (vault BACKLOG #2905). Arguments: the label, how many it could not confirm,
#: how many it judged, and the first :data:`_UNCONFIRMED_SHOWN` of them.
_CRL_UNCONFIRMED = (
    "%s: the engine could not confirm that a CA this hop lists signed %d of the %d CRL(s) it "
    "judged in this file. %s. This TLS context loaded the file and checks revocation with it. "
    "OpenSSL checks each signature at the handshake. If peers are then refused with 'CRL "
    "signature failure' or 'unable to get certificate CRL', check this file first"
)

#: The fix a leaf hop's WARNING gives for a CRL from a CA without cRLSign. Another CA's CRL is
#: no fix: OpenSSL judges a peer by a CRL from the peer's own issuer.
_CRL_SIGN_REMEDY = (
    "Reissue that CA with cRLSign in its key usage and give this setting a CRL it signs, or "
    "remove this CRL if no peer this hop meets was issued by that CA"
)

#: The fix a whole-chain refusal gives for it. The own-CRL rule also wants a CRL that CA's own
#: key signed, so removing the CRL alone is no fix there.
_CRL_SIGN_REMEDY_CHAIN = (
    "Reissue that CA with cRLSign in its key usage and give this setting a CRL it signs, or, where "
    "no peer's chain runs through it, remove it from this hop's CA setting"
)

#: What :func:`_judgment_failed_too` adds where some CRLs were judged before the failure.
#: Arguments: how many CRLs were judged, the exception type.
_CRL_JUDGMENT_FAILED_TOO = (
    ". The engine could not check the signatures of the CRL(s) after the first %d (%s), so that "
    "is no verdict on them"
)


@dataclass(frozen=True)
class _CrlSignatureFindings:
    """What :func:`_check_crl_signatures` found and did not refuse on, for
    :func:`_log_crl_signature_findings` (vault BACKLOG #5896)."""

    #: :func:`~messagefoundry.config.loaded_crls.crl_fingerprint` of the judged bytes.
    fingerprint: tuple[int, int]
    #: The verdicts reached, in file order. Where ``failure`` is set, the CRLs after them were not
    #: judged.
    judged: tuple[CrlSignature, ...]
    #: Why the judgment stopped part way, or ``None`` where every CRL was judged.
    failure: Exception | None


def _check_crl_signatures(
    pem: bytes,
    anchors: Sequence[bytes],
    *,
    label: str,
    refusal: str | None = None,
    chain: bool = False,
) -> _CrlSignatureFindings:
    """Check the signature of each CRL in the judged bytes ``pem`` against ``anchors``, the hop's
    own CA list as DER (vault BACKLOG #2905, owner ruling 2026-10-05). Refuse with ``ValueError``,
    or return what was found. **This logs nothing**: :func:`harden_crl_check` logs the findings
    once its own build has succeeded, and a refused build logs none of them (vault BACKLOG #5896).

    **It refuses in this order, and the first that applies wins.** First, a CRL proven badly
    signed, :class:`~messagefoundry.pki.CrlSignature` state ``bad``; that class says what counts
    as proof. Second, with ``chain`` only, a ``verified`` or ``uncheckable`` CRL
    whose :attr:`~messagefoundry.pki.CrlSignature.without_crl_sign` is set: OpenSSL refuses to take a
    CRL from a CA whose key usage lacks ``cRLSign``, and a whole-chain check judges each listed CA
    by its own CRL, so every handshake through that CA would fail. Third, ``refusal``, the caller's
    own reason, where given (vault BACKLOG #5511). Where the judgment failed part way, each refusal
    says so (:data:`_CRL_JUDGMENT_FAILED_TOO`) and is raised from that failure, so the defect is
    reported with it. OpenSSL checks a CRL's
    signature only at the handshake. Before #2905 a badly signed file built clean and then failed
    every handshake it judged, with a TLS error that does not name the CRL.

    **Everything else is returned, not refused.** That covers at least a CRL that names no key, a
    key the engine cannot check with, a CRL the engine matches to no listed CA, and, without
    ``chain``, a CRL from a CA without ``cRLSign``: on a leaf check a root that signs only
    intermediates is never judged by its own CRL, so such a file can pass every handshake. The key
    is the one the CRL names or, where it names no listed CA's key, that of any listed CA that fits
    it, one with no Subject Key Identifier included. A CRL matched to no listed CA is the usual case
    in a two-tier PKI, where the peer sends the intermediate that issued the CRL. A judgment that
    fails is returned too: this is a diagnosis, and a defect in it must not stop a build. The
    verdicts reached before that failure still count (vault BACKLOG #3506), so a CRL already proven
    bad refuses the file. The CRLs after it are not judged, so a proof there is missed, and none is
    judged when the failure comes before the first verdict.

    **Each CRL is judged on its own, as the expired-CRL refusal judges them.** So a badly signed
    copy refuses the file even beside a newer, good CRL from the same issuer, which OpenSSL
    would choose. Measured 2026-10-12: that file passes its handshakes. The fix is to remove the
    bad copy, and the refusal says so.

    Nothing is cached. Measured 2026-10-12 on Windows, CPython 3.14.6: 2.2 ms for 89 system
    roots and one small CRL, per context. The Postgres store pays that per connection, beside a
    context build measured at about 9 ms.

    There is no setting that turns this off and none that widens it, as for the expired-CRL
    refusal in :func:`judge_crl_bytes`."""
    from messagefoundry.config.loaded_crls import crl_fingerprint
    from messagefoundry.pki import PROVEN_BAD_SIGNATURE, judge_crl_signatures, no_crl_sign

    judged: list[CrlSignature] = []
    failure: Exception | None = None
    try:
        # One verdict at a time, so a failure part way keeps the verdicts already reached.
        for signature in judge_crl_signatures(pem, anchors):
            judged.append(signature)
    except Exception as exc:
        # Not a verdict on the file, and not proof: the judgment itself failed. Broad on purpose.
        # The hop's CA list can hold anything OpenSSL loads, and ``cryptography`` refuses some of
        # that with exception types of its own. The handshake still checks every signature.
        failure = exc
    refused: str | None = None
    if (bad := next((s for s in judged if s.state == "bad"), None)) is not None:
        refused = (
            f"{bad.where} {PROVEN_BAD_SIGNATURE}. Give this setting the CRL that CA signed, or "
            "remove this CRL if a good one from that issuer is already in the file"
        )
    elif chain and (unable := next((s for s in judged if s.without_crl_sign), None)) is not None:
        refused = f"{unable.where} {no_crl_sign(unable)}. {_CRL_SIGN_REMEDY_CHAIN}"
    elif refusal is not None:
        refused = refusal
    try:
        if refused is None:
            return _CrlSignatureFindings(crl_fingerprint(pem), tuple(judged), failure)
        if failure is not None:
            refused += _judgment_failed_too(len(judged), failure)
        raise ValueError(f"{label}: {refused}") from failure
    finally:
        # The failure's traceback holds this frame, so the frame must not hold the failure: the
        # two would make a cycle keeping ``pem`` and ``anchors`` alive until the collector runs.
        del failure


def _judgment_failed_too(judged: int, failure: Exception) -> str:
    """What a refusal reached after the signature judgment failed adds, so the failure is
    reported with the refusal rather than in a line of its own."""
    if judged == 0:
        return f". The engine could not check the signature of any CRL in it ({type(failure).__name__})"
    return _CRL_JUDGMENT_FAILED_TOO % (judged, type(failure).__name__)


def _log_crl_signature_findings(
    findings: _CrlSignatureFindings, *, label: str, crl_file: str
) -> None:
    """Log what :func:`_check_crl_signatures` returned. :func:`harden_crl_check` calls this last,
    once its context holds the file and checks revocation with it, which is what each line says
    (vault BACKLOG #5896). At most three lines, in this order: :data:`_CRL_JUDGMENT_FAILED` at
    ERROR, :data:`_CRL_SIGN_MISSING_ON_LEAF` for the first such CRL, and :data:`_CRL_UNCONFIRMED`
    for every CRL whose signature was not confirmed, both at WARNING.

    :func:`~messagefoundry.config.loaded_crls.first_unconfirmed_signature` decides whether each is
    logged: once per version of the file, since the Postgres store builds a context per connection
    and an AD bind one per bind."""
    from messagefoundry.config.loaded_crls import first_unconfirmed_signature
    from messagefoundry.pki import UNCONFIRMED_SIGNATURE, UNLISTED_SIGNATURE, no_crl_sign

    def first(finding: tuple[str, ...]) -> bool:
        return first_unconfirmed_signature(crl_file, findings.fingerprint, finding)

    judged = findings.judged
    if (failure := findings.failure) is not None and first(("unjudged", type(failure).__name__)):
        logger.error(
            _CRL_JUDGMENT_FAILED,
            label,
            type(failure).__name__,
            len(judged),
            exc_info=failure,
        )
    unable = next((s for s in judged if s.without_crl_sign), None)
    if unable is not None and first(("no-crl-sign", unable.where)):
        logger.warning(
            _CRL_SIGN_MISSING_ON_LEAF, label, unable.where, no_crl_sign(unable), _CRL_SIGN_REMEDY
        )
    unconfirmed = [signature for signature in judged if signature.state != "verified"]
    if not unconfirmed or not first(tuple(signature.state for signature in judged)):
        return
    words = {**UNCONFIRMED_SIGNATURE, "unlisted": UNLISTED_SIGNATURE}
    shown = "; ".join(
        f"{signature.where}: {words[signature.state]}"
        for signature in unconfirmed[:_UNCONFIRMED_SHOWN]
    )
    if (more := len(unconfirmed) - _UNCONFIRMED_SHOWN) > 0:
        shown = f"{shown}; and {more} more"
    logger.warning(_CRL_UNCONFIRMED, label, len(unconfirmed), len(judged), shown)


class _CrlStagingFailed(OSError, ValueError):
    """:func:`harden_crl_check` could not make, write or read its private copy of a CRL file (vault
    BACKLOG #2866). The text leads with the setting and the file, as its other refusals do.

    Both bases on purpose, as :class:`CaFileUnreadable` has. It was a bare ``OSError`` before, so a
    caller catching ``OSError`` still catches it. At least the log forwarder's start does: it
    carries on without the forwarder, where a plain ``ValueError`` would turn a full temp disk into
    a refused start. The store counts ``OSError`` as a connect error too. A seam that surfaces a
    ``ValueError`` as a configuration refusal now gets one that names the file.

    Only the type carries over. ``errno``, ``strerror`` and the ``OSError`` subclass of the cause
    are not copied, so read those from ``__cause__``."""


@contextmanager
def staged_crl(pem: bytes) -> Iterator[Path]:
    """A private copy of the judged bytes ``pem``, in a directory only this account can write
    (``mkdtemp`` makes it mode 0o700), removed afterwards (BACKLOG #299). A load that reads this
    copy, never the operator's file a second time, loads exactly what was judged. A copy that cannot
    be removed is logged, not raised: what was loaded from it is already loaded."""
    import shutil
    import tempfile
    from pathlib import Path

    private = tempfile.mkdtemp(prefix="mefor-crl-")
    try:
        copy = Path(private) / "crl.pem"
        copy.write_bytes(pem)
        yield copy
    finally:
        try:
            shutil.rmtree(private)
        except OSError as exc:
            logger.warning("could not remove the private CRL copy %s: %s", private, exc)


def crl_label(crl_file: str, setting: str | None) -> str:
    """How a CRL refusal names its file (BACKLOG #299): the setting the operator wrote, and no
    direction, since one CRL may guard a listener or an outbound hop. Without a setting, the path
    alone, never a guessed setting name.

    With a setting, the path is quoted only for a file that was there (BACKLOG #5111): the
    settings load check and :func:`harden_crl_check` refuse a setting that names no file without
    quoting it. Without a setting, :func:`harden_crl_check`'s missing-file refusal still quotes
    the value through this label, since it is the only name there is."""
    return f"{setting} ({crl_file!r})" if setting else f"CRL file {crl_file!r}"


def judge_crl_bytes(
    pem: bytes,
    *,
    label: str,
    now: float,
    require_in_effect: bool = True,
    refuse_unread_extensions: bool = False,
    refuse_fail_closed: bool = True,
) -> tuple[CrlFacts, tuple[CrlBlock, ...]]:
    """Refuse CRL bytes no context may load. Return the facts of the soonest-expiring block, and
    every block, which a context that records its copy needs (BACKLOG #299).

    The freshness half of :func:`harden_crl_check`, shared with the running-hop reload
    (:mod:`messagefoundry.pipeline.crl_reload`, BACKLOG #299) so a replacement CRL meets exactly the
    rules a start does. EVERY block is judged and the soonest ``nextUpdate`` decides, because OpenSSL
    loads every CRL in the file; that is the expiry monitor's rule too. Unlike the monitor, a block
    that cannot be judged, or a delta CRL, refuses rather than being skipped, because this decides a
    load. An expired CRL refuses, because past ``nextUpdate`` it fails every peer, not only revoked
    ones. So does an issuer whose every CRL takes effect later (:class:`CrlNotInEffect`), unless
    ``require_in_effect`` is False: the reload asks :func:`crl_not_in_effect` itself, because a file
    to fix outranks a file to wait for. Raises ``ValueError`` led by ``label``, except for a CRL
    whose extensions ``cryptography`` cannot read: without ``refuse_unread_extensions`` its own
    error, which is no ``ValueError``, raises as it is. That flag and ``refuse_fail_closed`` go
    to :func:`~messagefoundry.pki.judge_every_crl`, which says who passes each.

    No signature is checked here, because this has no CA list. A start checks it in
    :func:`_check_crl_signatures`, and the reload in
    :func:`~messagefoundry.pki.crl_signature_finding`. The two do not refuse the same files."""
    from messagefoundry.pki import judge_every_crl, soonest_crl

    try:
        judged = judge_every_crl(
            pem,
            now=now,
            refuse_unread_extensions=refuse_unread_extensions,
            refuse_fail_closed=refuse_fail_closed,
        )
    except ValueError as exc:
        raise ValueError(f"{label}: {exc}") from exc
    facts = soonest_crl([every for every, _ in judged])
    if facts.expired:
        raise ValueError(
            f"{label} holds a CRL (issuer {facts.issuer!r}) that expired at "
            f"{_crl_time(facts.next_update_iso)} ({-facts.days_remaining} day(s) ago); an expired CRL "
            "refuses EVERY peer certificate it judges, not only revoked ones. Refresh it, or "
            "remove it if a newer CRL for that issuer is already in the file"
        )
    blocks = tuple(block for _, block in judged)
    if not require_in_effect:
        return facts, blocks
    if (first := crl_not_in_effect(blocks, now=now)) is not None:
        raise CrlNotInEffect(
            f"{label} holds a CRL (issuer {first.issuer!r}) that does not take effect until "
            f"{_crl_time(first.this_update)}, and no CRL from that issuer that is in effect now. "
            "Loaded now, it would refuse EVERY peer certificate it judges with 'CRL is not yet "
            "valid'. Give a CRL that is in effect now, or wait until then"
        )
    if (early := crl_not_in_effect(blocks, now=now, skew=0.0)) is not None:
        # Inside the skew window. OpenSSL allows no skew, so say why peers fail until then.
        logger.warning(
            "%s holds a CRL (issuer %r) that takes effect at %s, a little after this host's clock "
            "reads now. It is accepted as clock skew, but until then every peer that CRL judges "
            "fails with 'CRL is not yet valid'",
            label,
            early.issuer,
            _crl_time(early.this_update),
        )
    return facts, blocks


#: How far ahead of this host's clock a CRL's ``thisUpdate`` may sit and still count as in effect,
#: at a start and at a running-hop reload (BACKLOG #299). A CA whose clock runs a little ahead
#: issues a CRL that is "not yet valid" here for that long. Refusing it would fail a start, or hold
#: a reload back, over ordinary clock skew. The cost: OpenSSL itself allows no skew, so a lone CRL
#: inside this window refuses every peer it judges until its ``thisUpdate`` passes. A reload is
#: spared that only for an issuer whose CRL the hop already holds in effect: OpenSSL keeps choosing
#: that copy until then. So a revocation only the new CRL lists waits until then too, and on a hop
#: that checks CRL time the reload logs that at WARNING (vault BACKLOG #5507). Loading it only once
#: in effect would enforce it no sooner.
CRL_CLOCK_SKEW_SECONDS = 300.0


class CrlNotInEffect(ValueError):
    """A CRL file whose only CRLs for some issuer take effect later (BACKLOG #299).

    OpenSSL prefers a CRL that is in effect, so a future CRL beside a current one from the same
    issuer is harmless. Alone, it is the one OpenSSL picks, and it refuses every peer that issuer's
    CRL judges with ``CRL is not yet valid``. A start refuses it with this error's message."""


def crl_in_effect(block: CrlBlock, *, now: float, skew: float = CRL_CLOCK_SKEW_SECONDS) -> bool:
    """Whether ``block`` is in effect at ``now``, allowing ``skew`` seconds."""
    return block.this_update.timestamp() <= now + skew


def _crl_time(when: datetime | str) -> str:
    """:func:`messagefoundry.redaction.log_timestamp`, imported here at call time like this module's
    other engine imports. ``isoformat()`` is the obvious spelling and the wrong one: the PHI date
    pass reads an ISO date-time as a possible date of birth (vault BACKLOG #2784), so the time a CRL
    takes effect or lapses would reach the log redacted."""
    from messagefoundry.redaction import log_timestamp

    return log_timestamp(when)


def crl_not_in_effect(
    blocks: Sequence[CrlBlock], *, now: float, skew: float = CRL_CLOCK_SKEW_SECONDS
) -> CrlBlock | None:
    """The CRL that decides when every issuer in ``blocks`` has one in effect, or ``None`` when each
    does at ``now``. For each issuer with none in effect, its earliest CRL counts; of those, the
    latest decides, since the file is whole only once that one takes effect. An issuer is its
    ``issuer_key`` (:class:`~messagefoundry.pki.CrlBlock`, vault BACKLOG #3755)."""
    in_effect = {block.issuer_key for block in blocks if crl_in_effect(block, now=now, skew=skew)}
    earliest: dict[CrlIssuerKey, CrlBlock] = {}
    for block in blocks:
        key = block.issuer_key
        if key in in_effect:
            continue
        if key not in earliest or block.this_update < earliest[key].this_update:
            earliest[key] = block
    return max(earliest.values(), key=lambda block: block.this_update, default=None)


def context_checks_revocation(ctx: ssl.SSLContext | None) -> bool:
    """Whether ``ctx`` will actually consult a CRL during verification (BACKLOG #299).

    Reads ``VERIFY_CRL_CHECK_LEAF`` off the context itself rather than trusting that some setting was
    configured somewhere. That distinction is the whole point: ``[tls].crl_file`` is instance-wide, but
    the hops it reaches are not — the LDAPS context loads its own ``[auth].ad_tls_crl_file`` and
    never that one (BACKLOG #2193; it loaded none before), and a ``truststore`` context is
    built by a library that never sees the policy, so a setting-shaped test would report "revocation
    is checked" for a handshake that checks nothing. Asking the object that performs the handshake cannot make that mistake.

    ``None`` (no context — a hop that is not TLS, or a caller that has none to hand) is ``False``:
    absent evidence is not evidence of checking.

    Testing the LEAF bit answers for ``VERIFY_CRL_CHECK_CHAIN`` too, and that is a measurement rather
    than a reading of the names: on CPython 3.14 / OpenSSL 3.5.7, ``VERIFY_CRL_CHECK_LEAF`` is ``0x4``
    and ``VERIFY_CRL_CHECK_CHAIN`` is ``0xc`` — the chain flag is the leaf flag OR'd with
    ``X509_V_FLAG_CRL_CHECK_ALL``, so it carries the leaf bit. Pinned by
    ``tests/test_tls_policy.py::test_the_chain_crl_flag_contains_the_leaf_bit``, because the two names
    read as siblings and nothing else here would notice if they stopped overlapping."""
    if ctx is None:
        return False
    return bool(ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF)


def context_checks_chain_revocation(ctx: ssl.SSLContext) -> bool:
    """Whether ``ctx`` consults a CRL for every certificate in the peer's chain, not the leaf alone
    (``VERIFY_CRL_CHECK_CHAIN``, vault BACKLOG #5627). That flag carries the leaf flag's bit too
    (:func:`context_checks_revocation` says how that was measured), so both bits must be set."""
    return ctx.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN == ssl.VERIFY_CRL_CHECK_CHAIN


#: OpenSSL ``X509_V_FLAG_NO_CHECK_TIME`` (``openssl/x509_vfy.h``) — a **stable public constant**
#: (``0x200000``, unchanged since OpenSSL 1.0.2 through 3.x). It disables the time checks during
#: chain verification: the certificate validity period (both ``notBefore`` AND ``notAfter``), and
#: with it a CRL's own validity window, so a CRL past ``nextUpdate`` is accepted (ADR 0173 §13);
#: the chain signature, name constraints, key usage / EKU, basic constraints, and — separately —
#: the hostname match (``check_hostname``) all still apply. Python's ``ssl`` does not expose it as a named
#: ``VerifyFlags`` member, but ``SSLContext.verify_flags`` accepts a raw ``int`` OR, so the flag is
#: settable directly. See ADR 0094 for why this OpenSSL-native context-level primitive was chosen over
#: post-handshake ``cryptography.x509.verification`` (it works uniformly for every transport that funnels
#: through an ``SSLContext`` — ftplib / httpx-style urllib openers / pynetdicom — with no per-transport
#: post-handshake re-verification).
_X509_V_FLAG_NO_CHECK_TIME = 0x200000


def verifies_peer_fully(ctx: object) -> bool:
    """Whether ``ctx`` is a client context that verifies its peer with nothing relaxed.

    True only for an :class:`ssl.SSLContext` that requires a certificate, matches it to the host,
    and still checks its validity period. So ``verify_tls=false`` (``CERT_NONE``),
    ``tls_check_hostname=false`` and ``tls_allow_expired`` (:func:`relax_verify_expiry`) each answer
    False, and so does anything that is not a context. The proxy-credential check in
    ``transports.bounded_read`` asks it before a credential crosses a TLS leg (vault BACKLOG #3418).
    """
    return (
        isinstance(ctx, ssl.SSLContext)
        and ctx.verify_mode == ssl.CERT_REQUIRED
        and ctx.check_hostname
        and not skips_validity_period(ctx)
    )


def relax_verify_expiry(ctx: ssl.SSLContext, *, host: str) -> None:
    """Relax the certificate validity-period check on a **verifying** client context (#129, ADR 0094).

    It relaxes at least these besides the peer leaf's validity period. The validity period of every
    other certificate in the chain, the intermediates and the trust anchor, goes unchecked too.
    OpenSSL applies the same flag to a CRL's validity window, so a CRL past ``nextUpdate`` on this
    context is accepted; a revocation guard gives it no credit, whether it is told so with
    ``expiry_relaxed`` or only handed this context (:func:`skips_validity_period`, ADR 0173 §13,
    vault BACKLOG #5089 and #5086). A leaf the CRL lists is still refused. And
    OpenSSL's choice among candidate issuers stops preferring one whose own validity period is
    current, so a chain may be built through an expired issuer where a current one exists.

    The granular alternative to the blunt ``tls_verify=false`` (which drops chain AND hostname AND expiry
    together via ``CERT_NONE``): this ORs :data:`_X509_V_FLAG_NO_CHECK_TIME` into ``ctx.verify_flags`` so a
    peer certificate whose ``notAfter`` has passed (or whose ``notBefore`` is in the future) is accepted
    **while the chain's signatures, names and constraints are still validated (not its validity
    periods, as above), and the hostname too unless the hop also sets
    ``tls_check_hostname=false``**. It is a per-connection opt-in
    (``tls_allow_expired=true``) for a partner that has let its server cert lapse — a real-world
    operational reality — without opening the MITM hole ``tls_verify=false`` does.

    **Call it only on a context that actually verifies the peer** (``CERT_REQUIRED`` — the outbound
    verify path), never on the ``tls_verify=false`` / ``CERT_NONE`` path (there is nothing to relax there,
    and that path is already refused/warned separately). Guarded defensively: a ``CERT_NONE`` context is a
    no-op (a caller bug is neutralised, not amplified into a silent downgrade).

    Emits a construction-time WARNING (``host`` only — never a credential or a body) so an operator sees
    that the hop deliberately tolerates an expired certificate. The warning states what is still
    verified by reading ``ctx.check_hostname``, so call this AFTER the caller has set it: on a hop with
    ``tls_check_hostname=false`` the hostname is NOT verified, and the line says so rather than
    claiming it is. CORRECTED (ASVS 12.3.2 re-read, 2026-10-01): it used to say "the chain, hostname,
    and key-usage are still verified" unconditionally, which was false on exactly that hop.
    CORRECTED 2026-11-03 (vault BACKLOG #5089): "the chain ... still verified" also over-stated, since
    the relaxation skips the validity periods of the intermediates and the trust anchor and a CRL's
    own window, as above; the line now names those and claims only the chain's signatures. The
    warning fires when the relaxation is
    ENABLED (once per connector build); whether an expired cert is then actually presented is an
    OpenSSL-internal handshake detail this context-level flag does not surface. It NEVER weakens the
    posture-keyed cleartext/verify-off refusals (#200, ADR 0092): those key on ``tls_verify=false`` /
    cleartext, and ``tls_allow_expired`` leaves verification ON, so it is not an insecure hop in that
    sense."""
    if ctx.verify_mode == ssl.CERT_NONE:
        # Verification is already off — there is nothing to selectively relax. Do NOT touch a
        # non-verifying context (that path is the tls_verify=false escape, refused/warned elsewhere).
        return
    ctx.verify_flags |= _X509_V_FLAG_NO_CHECK_TIME
    still_verified = (
        "the chain's signatures, the hostname and key usage are still verified"
        if ctx.check_hostname
        else "the chain's signatures and key usage are still verified, but the hostname is NOT "
        "(tls_check_hostname=false)"
    )
    logger.warning(
        "TLS certificate expiry validation is RELAXED for the hop to %s (tls_allow_expired=true): an "
        "EXPIRED server certificate will be accepted, and at least the validity periods of the "
        "intermediates and the trust anchor, and a CRL's own validity window, go unchecked too; %s. "
        "Restore a valid certificate as soon as possible.",
        host or "(unspecified host)",
        still_verified,
    )


def skips_validity_period(ctx: ssl.SSLContext) -> bool:
    """Whether :func:`relax_verify_expiry` has set ``X509_V_FLAG_NO_CHECK_TIME`` on ``ctx``.

    OpenSSL applies that flag to a CRL's validity window as well as the certificate's, so a CRL past
    ``nextUpdate`` is accepted at the handshake on such a context. A CRL there is therefore no
    evidence of a revocation check that may relax a :class:`RevocationHopGuard` refusal, and
    :meth:`RevocationHopGuard.capture` asks this of every context it is handed: on True it leaves
    ``crl_checked`` False whether or not the caller also passed ``expiry_relaxed=True`` (vault
    BACKLOG #5086). At least the MLLP destination and the DICOM SCU also ask it of the context they
    dial with and, on True, pass ``expiry_relaxed=True`` with that context (vault BACKLOG #2978 and
    #5089, ADR 0173 §13). FTPS (vault BACKLOG #2193) reaches the same answer from the
    ``tls_allow_expired`` setting and passes the same flag. The REST, SOAP and FHIR destinations
    (vault BACKLOG #2188) read the setting too, hand the guard no context, and pass the same flag,
    REST only on a hop with no ECH sidecar (vault BACKLOG #2977 item 2)."""
    return bool(ctx.verify_flags & _X509_V_FLAG_NO_CHECK_TIME)


class CrlNoCredit(enum.Enum):
    """Why a CRL earns a revocation guard no credit (vault BACKLOG #4912).

    :func:`crl_no_credit` returns one of these, or ``None`` where the CRL is credited.
    :class:`RevocationHopGuard` words its record from the same value: the lead of the refusal and
    the WARNING, the attested crossing's lead, and the remedy :meth:`RevocationHopGuard.capture`
    fills in."""

    #: The context does not verify the peer: its ``verify_mode`` is ``ssl.CERT_NONE``.
    PEER_NOT_VERIFIED = "peer_not_verified"
    #: The context skips validity-period checks (:func:`skips_validity_period`), so a CRL past
    #: ``nextUpdate`` is accepted, or the caller says the hop sets ``tls_allow_expired``.
    EXPIRY_RELAXED = "expiry_relaxed"
    #: No context, or a context that consults no CRL (:func:`context_checks_revocation`).
    NO_CRL = "no_crl"


def crl_no_credit(ctx: ssl.SSLContext | None) -> CrlNoCredit | None:
    """Why a CRL on ``ctx`` may not relax a revocation guard, or ``None`` when it may (vault
    BACKLOG #4912).

    ``None`` only when the context's ``verify_mode`` is not ``ssl.CERT_NONE`` (on a client
    context ``CERT_OPTIONAL`` enforces the chain and a loaded CRL as ``CERT_REQUIRED`` does; the
    rule does not read whether a context is a client or a server one), does not skip validity-period
    checks (:func:`skips_validity_period`), which would let a CRL past ``nextUpdate`` through,
    and consults a CRL (:func:`context_checks_revocation`). A context that fails more than one of
    these gets the first in that order. ``None`` as ``ctx`` is :attr:`CrlNoCredit.NO_CRL`.
    :func:`crl_credited` is the yes-or-no form. Find the readers of both by symbol; at least
    :meth:`RevocationHopGuard.capture` and the Vault and proxy legs in
    ``transports/strict_requests.py`` read one. The verify condition can decide only where a
    reader can be handed a ``CERT_NONE`` context, as ``capture`` can be. The two legs read a
    context from the hop's own factory, and the shipped factory's context verifies the peer.
    ``NarrowedHTTPSConnection.connect`` on those legs is a separate check: it reads the
    connection's ``cert_reqs``, not this context. ``tests/test_revocation_guard_crl_credit.py``
    fails a read of :func:`context_checks_revocation` by that name elsewhere in the engine package.
    A guard that reads the CRL flag another way passes that test, so review still owns it."""
    if ctx is None:
        return CrlNoCredit.NO_CRL
    if ctx.verify_mode == ssl.CERT_NONE:
        return CrlNoCredit.PEER_NOT_VERIFIED
    if skips_validity_period(ctx):
        return CrlNoCredit.EXPIRY_RELAXED
    if not context_checks_revocation(ctx):
        return CrlNoCredit.NO_CRL
    return None


def crl_credited(ctx: ssl.SSLContext | None) -> bool:
    """Whether a CRL on ``ctx`` may relax a revocation guard: :func:`crl_no_credit` gives no
    reason against it. That function's docstring states the conditions."""
    return crl_no_credit(ctx) is None


#: The remedy a revocation refusal names on a hop whose context skips validity-period checks
#: (``tls_allow_expired``, :func:`skips_validity_period`), where the caller tells the guard so
#: (``RevocationHopGuard.capture(expiry_relaxed=True)``, which names it by default unless the
#: context does not verify the peer, where :data:`PEER_NOT_VERIFIED_WAYS_ACROSS` wins). No CRL can
#: relax that refusal, so the connection-shaped default, which offers ``[tls].crl_file``, would
#: name a lever that cannot work there (SDS-3.7). Since vault BACKLOG #5086 a guard handed such a
#: context without that flag credits no CRL either, and names this text the same way.
EXPIRY_RELAXED_WAYS_ACROSS = (
    "This hop sets tls_allow_expired, so a CRL cannot admit it. A [tls].crl_file, if set, still "
    "refuses a leaf certificate it lists, but do not attest on its strength: the relaxation "
    "skips the CRL's validity window at the handshake, and a CA may drop an expired "
    "certificate from its CRL, which is the certificate this setting accepts. Set "
    "tls_revocation_attested=true with a "
    "tls_revocation_attested_reason on this connection, or remove tls_allow_expired so a "
    "[tls].crl_file on this hop can admit it."
)

#: The remedy :meth:`RevocationHopGuard.capture` names by default on a hop whose context does not
#: verify the peer (:attr:`CrlNoCredit.PEER_NOT_VERIFIED`). No CRL is credited there, so the
#: connection-shaped default and :data:`EXPIRY_RELAXED_WAYS_ACROSS`, which each offer a
#: ``[tls].crl_file``, would name a lever that cannot work. It does not offer the attestation
#: either. The disposition still ALLOWs an attested hop (:func:`revocation_hop_disposition`)
#: (vault BACKLOG #4912).
PEER_NOT_VERIFIED_WAYS_ACROSS = "Make this hop's TLS context verify the peer."


def warn_hostname_check_off(*, connector: str, name: str, host: str) -> None:
    """Log that a verifying client hop does NOT match the server certificate to its host (ASVS 12.3.2).

    ``tls_check_hostname=false`` keeps the chain check and drops the name check, so any certificate
    that chains to the hop's trust anchor is accepted, whatever host it was issued to. On a public
    trust store that is any certificate any public CA has issued to anyone. It is the per-connection
    sibling of ``tls_allow_expired`` (:func:`relax_verify_expiry`) and is treated the same way: a
    WARNING at every construction, an advisory ``messagefoundry check`` line, and a
    ``security_loosenings()`` entry. It is NOT refused under ``[security].enforcement = enforce``,
    because ``tls_allow_expired`` is not either. A hop that carries a credential never reaches this
    line: it is refused first (docs/SECURITY-LOOSENING.md, *No escape sends a credential to an
    unverified peer*). The ``[alerts]`` SMTP sink
    exposes no name-check setting, so it does not reach this line either. CORRECTED (ASVS 12.3.2 re-read, 2026-10-01):
    before this, the MLLP, FTPS, Email and Direct hops accepted it with no line at all, which the
    owner's answer to vault #2006 calls a silent weakening.

    ``connector`` is the operator-recognisable cell (``"MLLP destination"``), ``name`` the connection
    name (``""`` where the build has none), ``host`` the peer. Never a credential or a body. Call it
    only on the VERIFY path: on a ``tls_verify=false`` hop the name check is already off along with
    the chain, and that hop has its own refusal and its own warning."""
    logger.warning(
        "%s%s: TLS hostname checking is OFF for the hop to %s (tls_check_hostname=false). The "
        "certificate chain is still verified, but any certificate that chains to the trust anchor "
        "is accepted whatever host it names, so anyone holding one could impersonate this peer.",
        connector,
        f" {name!r}" if name else "",
        host or "(unspecified host)",
    )


def tls_revocation_attested() -> bool:
    """Whether the operator has attested a revocation-checking TLS terminator / PKI (ADR 0078).

    Reads :data:`TLS_REVOCATION_ATTESTED_ENV`. This is the documented **opt-out** from the fail-closed
    serve-time refusal: an org that terminates in-process ``[api]`` TLS off-loopback but runs its own
    revocation-checking PKI (short-lived / ACME-rotated certs, an OCSP-must-staple issuer, an OS trust
    store that consults CRLs) sets it truthy to accept responsibility for revocation. Secure default
    (unset) = refuse, because the engine attempts no revocation of its own (stdlib ``ssl`` has no
    OCSP/CRL fetch). Parsed exactly like ``insecure_tls_allowed`` for consistency."""
    return os.environ.get(TLS_REVOCATION_ATTESTED_ENV, "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def in_process_tls_revocation_refused(
    *, tls_enabled: bool, is_loopback: bool, attested: bool
) -> bool:
    """Whether ``serve`` must REFUSE an in-process off-loopback ``[api]`` TLS bind on revocation grounds.

    The enforced half of ADR 0078 (ASVS 12.1.4): True for an ``[api].tls_cert_file`` bind
    (``tls_enabled``) on a host that is not loopback, unless ``attested`` (the operator's
    :data:`TLS_REVOCATION_ATTESTED_ENV`). It reads nothing else, so a declared upstream terminator
    does not exempt the bind (BACKLOG #4636, Manager decision d20261104T080839080-981796). The rule
    and its reasons are stated once, in docs/SECURITY.md, *API revocation gate*. Pure predicate so the
    ``_serve`` gate stays a one-liner and is unit-testable in isolation."""
    return tls_enabled and not is_loopback and not attested


def proxy_mtls_declared_but_unverified(*, declared: str, client_ca_configured: bool) -> bool:
    """Whether ``serve`` must WARN that the Posture-B mTLS attestation contradicts this engine's config.

    ``[api].proxy_intra_service_auth = "mtls"`` says the proxy PRESENTS A CLIENT CERTIFICATE on the
    proxy-to-engine hop (BACKLOG #1181, ASVS 12.3.5). The engine is the far end of that hop, and it
    verifies a client certificate in exactly one configuration: with ``[api].tls_client_ca_file`` set,
    :func:`messagefoundry.api.tls.build_api_ssl_context` loads the anchor and sets ``ssl.CERT_REQUIRED``.
    With no client CA the engine verifies nothing, so its own configuration contradicts the declaration
    -- and that is the ONE contradiction visible from inside the process.

    The sibling values get no arm, deliberately. ``"network"`` names an isolated segment and
    ``"shared_secret"`` a header a proxy injects; nothing the engine can read decides either, so a
    warning on them would be noise rather than a check. ``"none"`` is undeclared and is already the
    subject of the Posture-B fail-closed gate.

    **WARNS, NEVER REFUSES**, and the reason is a real topology rather than caution: a sidecar or
    stunnel on the same host can terminate the proxy's mTLS in front of the engine, leaving a genuinely
    mutually-authenticated hop that the engine sees as plaintext loopback. A refusal there would be
    purchased on a premise the engine cannot observe.

    This does NOT make the setting enforcing. It is a diagnostic: no byte on any wire changes with the
    value, and :func:`validate_proxy_tls_posture` below is the sibling coherence check on the other
    Posture-B attestation. Pure predicate so the ``_serve`` gate stays a one-liner and the truth table is
    testable without a settings load -- the same reason :func:`in_process_tls_revocation_refused` above
    is one.

    It used to carry an ``is_phi`` conjunct, so a box declared synthetic never saw the contradiction.
    Every instance carries patient data now (BACKLOG #1279), so the diagnostic fires wherever the
    declaration and the configuration disagree."""
    return declared == "mtls" and not client_ca_configured


def validate_proxy_tls_posture(min_version: str | None, ciphers: str | None) -> None:
    """Validate the operator-DECLARED reverse-proxy (Posture-B) TLS floor for coherence (#200, 11.6.2).

    In Posture-B (``[api].tls_terminated_upstream``) the reverse proxy terminates browser TLS, so the
    ENGINE never sees the negotiated protocol version or key-exchange group — it **cannot inspect** the
    proxy's TLS (11.6.2 runtime inspection is impossible here). ``[api].proxy_tls_min_version`` /
    ``proxy_tls_ciphers`` are therefore an operator **ATTESTATION** of the floor the proxy enforces, not
    runtime enforcement. This validator does the one thing the engine *can* do: reject an INCOHERENT
    declaration at config load (fail loud, not at bind) —

    * ``min_version`` (when set) must be a NIST SP 800-52r2 floor (``"1.2"`` / ``"1.3"``); and
    * ``ciphers`` (when set) must resolve to forward-secret (EC)DHE suites, reused verbatim from
      :func:`validate_tls_ciphers`, so a *declared* floor can't itself name a non-forward-secret key
      exchange.

    Presence of the declaration (the serve-time Posture-B refusal, keyed on enforcement and the
    bind) is enforced separately in the ``serve`` gate; this is only the shape/coherence check. Raises ``ValueError`` (surfaced as a
    config-load error) on an invalid declaration; returns ``None`` when the (possibly empty) declaration
    is coherent."""
    if min_version is not None and min_version not in _APPROVED_TLS_MIN_VERSIONS:
        raise ValueError(
            "[api].proxy_tls_min_version must be '1.2' or '1.3' (SP 800-52r2 from NIST), "
            f"got {min_version!r}"
        )
    if ciphers is not None:
        # Reuse the forward-secrecy gate; re-raise under the proxy field name so the operator sees which
        # setting is at fault (validate_tls_ciphers's message names the generic "tls_ciphers").
        try:
            # require_approved_suites=False: this field DECLARES an external proxy's suite list, it
            # does not configure one of ours. See validate_tls_ciphers' docstring (BACKLOG #1317).
            validate_tls_ciphers(ciphers, require_approved_suites=False)
        except EngineTlsListRefused:
            raise  # the engine's own list, not the operator's declaration (BACKLOG #2484)
        except ValueError as exc:
            raise ValueError(f"[api].proxy_tls_ciphers rejected: {exc}") from exc


def validate_tls_ciphers(value: str, *, require_approved_suites: bool = True) -> str:
    """Validate an operator OpenSSL cipher string, rejecting non-forward-secret key exchange.

    ``require_approved_suites`` gates the :data:`_APPROVED_TLS_SUITES` allow-list only; the four
    property checks always run. Pass ``False`` where the string DESCRIBES A COMPONENT THE ENGINE DOES
    NOT OPERATE -- today that is ``[api].proxy_tls_ciphers``, which declares what an external
    TLS-terminating proxy speaks. A declaration and a configuration are different things: refusing an
    unlisted-but-sound suite there would not harden anything, it would stop an operator describing
    their proxy truthfully, and a gate that punishes accurate declarations gets fed inaccurate ones.
    The properties still bind, because declaring a NULL, anonymous or 64-bit proxy floor is a real
    defect whoever operates it.

    Returns ``value`` unchanged when it parses and every resolved suite is forward-secret, encrypting,
    peer-authenticating and rated at :data:`_MIN_TLS_STRENGTH_BITS` or above. Raises ``ValueError`` —
    surfaced as a config-load error — for an unparseable string or one failing any of those, closing
    the 11.6.2 gap that a misconfigured ``tls_ciphers`` could widen the key exchange below policy and
    the 11.2.3 gap that it could drop the negotiated strength below 128 bits.

    It also refuses any OpenSSL ``@`` directive, on both call shapes, sound or not (BACKLOG #2106).
    A directive names no suite, so none of the checks above can grade it."""
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The probe models an engine context, so the string reaches it the way it reaches every engine
    # context: through apply_operator_tls_ciphers, TLS 1.3 narrowing included. An ssl.SSLError here
    # is the operator's string; the engine's own lists fail with EngineTlsListRefused instead, which
    # passes through as the ValueError it is (BACKLOG #2484).
    try:
        apply_operator_tls_ciphers(probe, value)
    except ssl.SSLError as exc:
        raise ValueError(f"tls_ciphers is not a valid OpenSSL cipher string: {exc}") from exc
    resolved = probe.get_ciphers()
    non_fs = sorted({str(c.get("name", "?")) for c in resolved if not _is_forward_secret(c)})
    if non_fs:
        raise ValueError(
            "tls_ciphers must resolve to forward-secret (EC)DHE suites only (ASVS 11.6.2); "
            f"these admit a non-forward-secret key exchange: {':'.join(non_fs)}"
        )
    # BACKLOG #1317. Forward secrecy was historically the ONLY property checked here, and it is not
    # sufficient: ECDHE-RSA-NULL-SHA (forward-secret, authenticated, PLAINTEXT) and
    # ADH-AES256-GCM-SHA384 (forward-secret, strongly encrypted, authenticates NOBODY) both passed.
    plaintext = sorted({str(c.get("name", "?")) for c in resolved if not _is_encrypting(c)})
    if plaintext:
        raise ValueError(
            "tls_ciphers must resolve to suites that ENCRYPT (ASVS 12.1.2); these are NULL ciphers "
            f"and would transmit plaintext: {':'.join(plaintext)}"
        )
    anonymous = sorted({str(c.get("name", "?")) for c in resolved if not _is_peer_authenticated(c)})
    if anonymous:
        raise ValueError(
            "tls_ciphers must resolve to suites that authenticate the peer (ASVS 12.1.2); these are "
            f"anonymous key exchanges and are trivially intercepted: {':'.join(anonymous)}"
        )
    # BACKLOG #1166. The fourth property, and the one the other three cannot see (_is_strong_enough
    # explains why). Placed before the allow-list so the reason an operator gets is the strength, not
    # a bare "not on the list" -- and OUTSIDE the require_approved_suites guard so it also binds on
    # the proxy DECLARATION path, where the allow-list deliberately does not run and this is the only
    # thing left to catch it.
    weak = _weak_suite_labels(resolved)
    if weak:
        raise ValueError(
            f"tls_ciphers must resolve only to suites of at least {_MIN_TLS_STRENGTH_BITS} bits of "
            f"security (ASVS 11.2.3); these are rated below it: {':'.join(weak)}. A truncated "
            "authentication tag weakens a suite whose cipher and key length look fine."
        )
    # BACKLOG #2106. A directive changes no suite name, so every check above passes it, and
    # @SECLEVEL=0 drops the context from level 2 to 0. Every '@' token is refused, not a list of
    # known ones, so a directive a later OpenSSL adds is refused too. Outside the allow-list guard
    # because the proxy declaration needs it as well.
    directives = _cipher_directives(value)
    if directives:
        raise ValueError(
            f"tls_ciphers must name cipher suites only; it carries the OpenSSL directive(s) "
            f"{':'.join(directives)}. A directive changes how OpenSSL applies the list, not which "
            "suites it holds, so the checks here cannot see it, and @SECLEVEL=0 lets a peer present "
            "an RSA-1024 certificate that the default security level refuses (BACKLOG #2106). "
            "Remove each directive and list the suite names only."
        )
    if not require_approved_suites:
        return value
    # The allow-list is last so an operator hitting a specific property failure above gets the precise
    # reason rather than a bare "not on the list", which says nothing about what is wrong with it.
    unlisted = sorted(
        {
            str(c.get("name", "?"))
            for c in resolved
            if str(c.get("name", "")) not in _APPROVED_TLS_SUITES
        }
    )
    if unlisted:
        raise ValueError(
            "tls_ciphers must resolve only to suites on the approved list (ASVS 12.1.2, BACKLOG "
            f"#1317); these are not on it: {':'.join(unlisted)}. The list is AEAD-only and excludes "
            "the CBC-SHA2 suites the interpreter default enables, and since owner ruling R4 of "
            "2026-09-26 (BACKLOG #2042) the AES-128-GCM suites too; widening it for a legacy peer is a "
            "deliberate change to _APPROVED_TLS_SUITES, not a configuration override."
        )
    return value


def harden_cipher_suites(ctx: ssl.SSLContext, *, connector: str) -> None:
    """**Assert** that every suite ``ctx`` would negotiate is forward-secret, encrypting,
    peer-authenticating and at least :data:`_MIN_TLS_STRENGTH_BITS` strong, and raise if not.

    ASVS 12.1.2 / 11.6.2 / 11.2.3. ``validate_tls_ciphers`` already rejects a *configured* ``tls_ciphers`` /
    ``proxy_tls_ciphers`` that admits static RSA/DH — but that validator only fires when an operator
    sets the knob. A context built without one **inherits the interpreter's default suite list and
    nothing checked it**, which is the real residual: inheritance without assertion, not (as the
    residual of record says) "no cipher knob at all".

    This is an assertion rather than a ``set_ciphers`` preference string, deliberately. Measured
    against the shipped default on CPython 3.14.6 / OpenSSL 3.5.7, all four context shapes resolve to
    **17 suites, zero non-forward-secret**, so this raises on no supported configuration today — it
    converts an inherited property into a checked one. The obvious alternative,
    ``set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:...")``, was measured and REJECTED: against the shipped
    default it *removes* six CBC-SHA2 suites that real MLLP/DICOM hospital peers still speak (an
    interop regression) and *adds* two DSS suites the default did not enable. The default order
    already leads with ``TLS_AES_256_GCM_SHA384``, so "strongest first" holds without touching it.

    **Since BACKLOG #300 every engine-built seam narrows BEFORE this runs, and this still only
    asserts.** Each seam narrows first: :func:`narrow_to_approved_suites` directly, or through
    :func:`apply_connection_tls_ciphers` on at least MLLP, DICOM and the remote-file FTPS context,
    where an operator ``tls_ciphers`` replaces it. The narrowing applies the approved suite NAMES rather than the
    preference string rejected above, so it adds nothing. It drops the six CBC-SHA2 suites and, since
    owner ruling R4 of 2026-09-26 (BACKLOG #2042), the three AES-128-GCM suites. The ADR 0188
    amendments record the rulings that allowed it; the comment below keeps the history.

    Raises :class:`ValueError` at construction — the same class the surrounding TLS config errors use,
    so it surfaces at ``check`` / dry-run / ``serve`` rather than as a wire-time surprise.

    It also refuses a context below the stock OpenSSL security level, through
    :func:`refuse_lowered_security_level` (BACKLOG #2106), on every caller.
    """
    resolved = ctx.get_ciphers()
    non_fs = sorted({str(c.get("name", "?")) for c in resolved if not _is_forward_secret(c)})
    if non_fs:
        raise ValueError(
            f"{connector}: the TLS context would negotiate non-forward-secret suite(s) "
            f"{':'.join(non_fs)} (ASVS 12.1.2). Forward secrecy is required on every hop; a suite "
            f"list that admits static RSA/DH key exchange lets a future key compromise decrypt "
            f"recorded PHI traffic."
        )
    # BACKLOG #1317. The two properties forward secrecy cannot speak to. Measured against the shipped
    # default on every context shape this module builds: 17 suites, ZERO NULL and ZERO anonymous, so
    # these assert on no supported configuration today and convert two more inherited properties into
    # checked ones -- the same move, and the same justification, as the assertion above.
    #
    # _APPROVED_TLS_SUITES is deliberately NOT applied here, even now that every engine-built seam
    # narrows to it (BACKLOG #300). This function asserts PROPERTIES; narrowing is each seam's job, so
    # the two stay separable. Each seam narrows by name before calling this, and
    # tests/test_tls_default_suites.py checks that every seam outside this module does. The ldap3 and
    # hvac seams below are narrowed too since owner ruling 2026-09-27, and each holds its own
    # context to the approved list after calling this (assert_ldap3_tls_suites,
    # assert_hvac_tls_suites).
    #
    # THE RFC 7366 (encrypt-then-MAC) QUESTION IS SETTLED HERE, AND THE ANSWER IS THAT IT CANNOT BE
    # ASKED (ASVS 11.3.5, BACKLOG #1170). Those six retained CBC-SHA2 suites are the only MAC-then-
    # encrypt exposure left on any hop -- the application's own cryptography is AEAD-only and so is
    # encrypt-then-MAC by construction -- which invites the next reader to try asserting the
    # negotiated RFC 7366 state instead of the suite list. There is nothing to assert. Measured on
    # CPython 3.14.6 / OpenSSL 3.5.7, with positive controls in the same run (`cipher` and
    # `shared_ciphers` are found; `OP_NO_TICKET` exists): the `ssl` module exposes no name containing
    # "etm", no `OP_NO_ENCRYPT_THEN_MAC`, and no `ssl.Options` member naming encryption-then-MAC, and
    # neither `SSLObject` nor `SSLSocket` exposes any accessor for it. `cipher()` returns
    # (name, protocol, bits), and a suite NAME is compatible with both compositions, so it cannot
    # answer the question either.
    #
    # So the verb is unsatisfiable BY OBSERVATION on this interpreter, not merely unimplemented. The
    # remedy available is the one already taken: constrain what an operator may CONFIGURE
    # (`validate_tls_ciphers` refuses CBC-SHA2 outright) and leave the inherited default's six suites
    # in place. BACKLOG #300 has since removed them from every context the engine builds, by default,
    # and owner ruling 2026-09-27 extended that to the ldap3 and hvac hops and the tray's health
    # probe. The Postgres store's default path now builds its own context too (BACKLOG #300). So the
    # MAC-then-encrypt exposure this paragraph describes is left on the contexts the engine still
    # does not narrow. At least: the ODBC driver's. The ADR 0188 amendment's table is the list.
    #
    # THAT RETENTION IS AN IN-CODE DECISION RECORDED ABOVE, AND ITS INTEROP PREMISE IS UNMEASURED.
    # An earlier draft of this comment called it "owner-ratified", which was wrong and is retracted
    # here rather than quietly deleted. No owner ruling on these six suites exists in this tree. Two
    # real rulings sit close enough to borrow from by accident, and that is how the error was made:
    # the STRICT ALLOW-LIST below carries an owner ruling of 2026-08-22, recorded in BACKLOG #1317
    # ("What to build, per the 2026-08-22 owner ruling"), and the posture PRECEDENCE gradient in this
    # module is owner-ratified under ADR 0153. Neither is about retaining a suite the interpreter
    # default already enables.
    #
    # BOTH CITATIONS NAME WHERE THE RULING LIVES, ON PURPOSE. The 2026-08-22 ruling exists ONLY in
    # the live ledger under its item number -- measured, the sole engine-tree files mentioning it are
    # docs/BACKLOG.md and this one. A reader checking it against a rulings document, or against the
    # vault, finds nothing and would report a sound citation as unsourced; the packet C session came
    # one query short of doing exactly that. So: check the LEDGER before calling any ruling citation
    # in this repository unsupported, and cite the item number rather than the bare date.
    #
    # The interop half is unmeasured too. The rejection note above says real MLLP/DICOM hospital
    # peers still speak these suites; no census is cited for that, here or anywhere this module can
    # point at. What `harden_cipher_suites` actually measures is the SUITE-SET DELTA of a candidate
    # `set_ciphers` string against the default -- a fact about two lists, not about any peer.
    #
    # So retiring the six on MLLP and DICOM was an owner call PRECISELY BECAUSE nobody had run that
    # census, and the paragraph above was right to leave it to one. THE OWNER MADE IT ON 2026-09-23
    # (relayed on BACKLOG #300): remove the six from the MLLP and DICOM defaults too, with NO census
    # run and the interop risk accepted, and serve a legacy CBC-only peer only through a reviewed code
    # change to _APPROVED_TLS_SUITES -- no per-connection CBC override and no loosening knob, which
    # keeps the 2026-08-22 strict-allow-list ruling intact. Every other hop had already been cleared
    # by the 2026-08-22 ruling that the interop rationale reaches only MLLP and DICOM (BACKLOG #1170).
    # The ADR 0188 amendment is the in-repo record of both. The census premise is still unmeasured;
    # what changed is that the owner decided not to wait for it.
    plaintext = sorted({str(c.get("name", "?")) for c in resolved if not _is_encrypting(c)})
    if plaintext:
        raise ValueError(
            f"{connector}: the TLS context would negotiate NULL-cipher suite(s) "
            f"{':'.join(plaintext)} (ASVS 12.1.2), which transmit plaintext. A NULL cipher is "
            f"forward-secret and authenticated, so the forward-secrecy check above cannot see it."
        )
    anonymous = sorted({str(c.get("name", "?")) for c in resolved if not _is_peer_authenticated(c)})
    if anonymous:
        raise ValueError(
            f"{connector}: the TLS context would negotiate anonymous suite(s) "
            f"{':'.join(anonymous)} (ASVS 12.1.2), which authenticate no peer and are trivially "
            f"intercepted."
        )
    # BACKLOG #1166, ASVS 11.2.3. Same move again: an inherited property becomes a checked one. The
    # shipped default resolves to 128 and 256 bits on every context shape this module builds, so this
    # raises on no supported configuration today; it exists so a context that reaches here carrying a
    # sub-floor suite is refused at construction instead of negotiated on the wire.
    weak = _weak_suite_labels(resolved)
    if weak:
        raise ValueError(
            f"{connector}: the TLS context would negotiate suite(s) below "
            f"{_MIN_TLS_STRENGTH_BITS} bits of security (ASVS 11.2.3): {':'.join(weak)}. Forward "
            f"secrecy, encryption and peer authentication all hold for these, so none of the checks "
            f"above can see them."
        )
    # BACKLOG #2106. Last, so a context failing a suite check reports that first. Every seam that
    # applies an operator tls_ciphers string calls this function after it, and the call-site guard
    # holds each seam to that by name, so the level is checked on every one of them.
    refuse_lowered_security_level(ctx, connector=connector)


#: The connector setting :func:`apply_connection_tls_ciphers` reads. Named ONCE, here, so the seams
#: that opt in (at least MLLP listener/destination, DICOM listener/destination and the remote-file
#: FTPS context, BACKLOG #6102) cannot spell it differently -- a misspelled key on one seam would
#: read as "operator set nothing" and never fail.
CONNECTION_TLS_CIPHERS_SETTING = "tls_ciphers"


def apply_connection_tls_ciphers(
    ctx: ssl.SSLContext, settings: Mapping[str, Any], *, connector: str
) -> None:
    """Apply a connection's **opt-in** ``tls_ciphers`` to ``ctx`` (ADR 0188).

    The partner-hop counterpart to the ``[api].tls_ciphers`` knob. Until this existed
    :data:`_APPROVED_TLS_SUITES` governed exactly ONE operator setting -- the engine's own API
    listener -- while every partner-facing hop ran on an inherited suite list with no lever at all, so
    an operator who needed a narrower set toward one hospital peer had nowhere to say so.

    **Unset applies the approved default** (BACKLOG #300). With no ``tls_ciphers`` in ``settings``
    this calls :func:`narrow_to_approved_suites`, so the six CBC-SHA2 suites the interpreter enables
    are gone from the seams that call this too. Until #300 unset changed nothing and kept those six, pending a
    peer census; the owner ruled on 2026-09-23 to remove them without one, and the ADR 0188 amendment
    records that. A legacy CBC-only peer is served by a reviewed change to
    :data:`_APPROVED_TLS_SUITES`, never by this setting: the allow-list below refuses CBC.

    **Set runs the SAME policy as the API knob**, allow-list included -- :func:`validate_tls_ciphers`
    itself, not a second copy that could drift -- so an operator cannot put a NULL, anonymous,
    non-forward-secret or under-strength suite on a hop that carries PHI. A hop is the one place that
    would matter most and was the one place nothing checked.

    **This narrows; it does NOT assert.** Each seam calls :func:`harden_cipher_suites` on the next
    line, and that separation is required rather than stylistic: the ASVS 12.1.2 call-site guard
    (``tests/test_tls_policy.py::test_every_context_that_pins_kex_groups_also_asserts_forward_secrecy``)
    reads every context builder for the assertion BY NAME, and a wrapper that swallowed the call would
    make the guard pass over a seam it can no longer see. An earlier draft of this feature folded the
    two together and turned that guard red on all four seams -- which is the guard working.

    The **order** still matters and the seams keep it: assert last, on the post-``set_ciphers``
    context the connector will actually use. It is not, however, load-bearing for safety, because the
    string is validated independently of ``ctx`` before it is applied -- and
    :func:`validate_tls_ciphers` is strictly stronger than the assertion, allow-list included. What
    the trailing assertion adds is a check on the REAL context shape: the validator probes a
    ``PROTOCOL_TLS_SERVER`` context, and a client context could in principle resolve the same string
    differently.

    Raises :class:`ValueError` at construction (surfaced by ``check`` / dry-run / ``serve``), like
    every sibling assertion in this module. The message names ``connector`` because
    :func:`validate_tls_ciphers` speaks about a generic ``tls_ciphers`` and an operator running
    several connections needs to know WHICH one is at fault."""
    ciphers = settings.get(CONNECTION_TLS_CIPHERS_SETTING)
    try:
        if ciphers is None:
            narrow_to_approved_suites(ctx)
        else:
            text = str(ciphers)
            validate_tls_ciphers(text)
            apply_operator_tls_ciphers(ctx, text)
    except EngineTlsListRefused as exc:
        # The build refused the engine's list, so name the connector without blaming its string.
        raise EngineTlsListRefused(f"{connector}: {exc}") from exc
    except (ValueError, ssl.SSLError) as exc:
        if ciphers is None:
            # No operator string is set, so the connector is named without "tls_ciphers rejected"
            # (BACKLOG #3096). Latent: the narrow raises only EngineTlsListRefused today.
            raise ValueError(f"{connector}: {exc}") from exc
        raise ValueError(f"{connector}: tls_ciphers rejected: {exc}") from exc


def _cipher_directives(value: str) -> list[str]:
    """The ``@`` tokens in an OpenSSL cipher string, in order (BACKLOG #2106).

    OpenSSL separates tokens with ``:``, ``,``, ``;`` or a space, and it ALSO starts a directive at an
    ``@`` with no separator: ``ECDHE-ECDSA-AES256-GCM-SHA384@SECLEVEL=0`` sets level 0, measured on
    OpenSSL 3.5.7. So a token counts if it holds ``@`` anywhere, never only if it starts with one,
    and the part from its first ``@`` is reported, so the suite in front is not named as the
    directive. No suite or alias name holds ``@``."""
    for sep in ",; ":
        value = value.replace(sep, ":")
    return ["@" + token.split("@", 1)[1] for token in value.split(":") if "@" in token]


#: The security level OpenSSL gives a new context, per side, read once at import (BACKLOG #2106).
#: Read, not written, because the OpenSSL build sets it. Only the two non-deprecated protocols are
#: built, so no caller's context shape can raise the ``PROTOCOL_TLS`` deprecation warning here.
_STOCK_SECURITY_LEVEL_SERVER = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).security_level
_STOCK_SECURITY_LEVEL_CLIENT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).security_level


def refuse_lowered_security_level(ctx: ssl.SSLContext, *, connector: str) -> None:
    """Raise if ``ctx`` runs below the OpenSSL security level of a stock context of its side.

    BACKLOG #2106, defence in depth. :func:`validate_tls_ciphers` refuses every ``@`` directive, so a
    validated string cannot lower the level. :func:`harden_cipher_suites` calls this on the finished
    context, so a string that skipped the validator still cannot take a seam below the floor.

    The floor is read off a stock context rather than written here, because the OpenSSL build sets
    it: 2 on CPython 3.14.6 / OpenSSL 3.5.7. At 2 a client refuses a peer certificate with an
    RSA-1024 key; at 0 it accepts one."""
    server = getattr(ctx, "protocol", None) == ssl.PROTOCOL_TLS_SERVER
    floor = _STOCK_SECURITY_LEVEL_SERVER if server else _STOCK_SECURITY_LEVEL_CLIENT
    if ctx.security_level < floor:
        raise ValueError(
            f"{connector}: the TLS context runs at OpenSSL security level {ctx.security_level}, "
            f"below the level {floor} this build sets (BACKLOG #2106). A lower level accepts weaker "
            "peer keys, such as an RSA-1024 certificate. Something applied to this context lowered "
            "it, such as an @SECLEVEL directive in a cipher string."
        )


#: Suites an operator-configured ``tls_ciphers`` string may resolve to (BACKLOG #1317, ASVS 12.1.2).
#:
#: STRICT POSITIVE ALLOW-LIST, by owner ruling of 2026-08-22, and the strictness is the point: the
#: three properties below are each necessary and **together still not sufficient**, because a suite
#: can satisfy all three and remain off every current candidate list. Naming the admitted suites is
#: the only formulation whose failure mode on an unrecognised name is REFUSAL rather than admission.
#:
#: AEAD only, so this deliberately EXCLUDES the six CBC-SHA2 suites the interpreter default enables
#: (``ECDHE-{ECDSA,RSA}-AES{256,128}-SHA{384,256}`` and the two ``DHE-RSA-AES*-SHA256``). That cost
#: was ruled on with the exclusion named: an operator needing one for a legacy hospital peer files to
#: widen this set, which is the direction such a request should travel. **This list was written to
#: govern the operator KNOB only**, and the next paragraph is the one place it now reaches further.
#: :func:`harden_cipher_suites` must never apply it itself: it asserts properties, and each seam
#: narrows. The LIBRARY-built hops (ldap3, hvac) no longer carry those six either, since owner ruling
#: 2026-09-27; their two assertion functions narrow them and hold them to this list.
#:
#: **AMENDED BY BACKLOG #300.** The TLS 1.2 half of this list, in :data:`APPROVED_TLS12_SUITES`
#: order, is now also the DEFAULT on every context the engine builds, applied by
#: :func:`narrow_to_approved_suites` at each seam. Two owner rulings allowed it: the interop rationale
#: for CBC reaches only MLLP and DICOM (2026-08-22, BACKLOG #1170), and on 2026-09-23 the owner
#: removed the six from MLLP and DICOM as well, with no peer census run. So a legacy CBC-only peer is
#: served by a reviewed change to THIS set, the direction the paragraph above already names. What
#: stays true: :func:`harden_cipher_suites` never applies this list itself. It asserts; a seam narrows.
#:
#: **AMENDED BY OWNER RULING R4 of 2026-09-26 (BACKLOG #2042): no AES-128.** The three AES-128-GCM
#: TLS 1.2 suites are gone from :data:`APPROVED_TLS12_SUITES`, and TLS 1.3's
#: ``TLS_AES_128_GCM_SHA256`` goes wherever the interpreter can remove it. A legacy peer that needs
#: AES-128 is served by a reviewed change that widens this list, as the CBC ruling above provides.
#:
#: TLS 1.3 -- ``set_ciphers`` cannot reach these suites, so the allow-list must admit whatever the
#: engine cannot remove, or every validation would fail on a suite the operator cannot remove either.
#: So ``TLS_AES_128_GCM_SHA256`` is admitted ONLY where :func:`narrow_tls13_suites` cannot remove it.
#: That function's docstring is the one statement of when that is, and of why it is a recorded gap.
_TLS13_AES128_SUITE = "TLS_AES_128_GCM_SHA256"

#: The TLS 1.3 suites :func:`narrow_tls13_suites` applies, IN PREFERENCE ORDER (ruling R4).
APPROVED_TLS13_SUITES = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)

_APPROVED_TLS13_SUITES = APPROVED_TLS13_SUITES + (
    () if hasattr(ssl.SSLContext, "set_ciphersuites") else (_TLS13_AES128_SUITE,)
)

#: The TLS 1.2 half of the approved list -- AEAD, forward-secret, authenticated -- IN PREFERENCE ORDER.
#:
#: A tuple, not a set, because :func:`narrow_to_approved_suites` hands it to ``set_ciphers`` and
#: OpenSSL offers explicitly named suites in the order given. The order is the interpreter default's
#: own order with the six CBC-SHA2 suites and, since ruling R4, the three AES-128-GCM suites taken
#: out (measured on CPython 3.14.6 / OpenSSL 3.5.7): ECDHE before DHE, and within each key exchange
#: AES-256-GCM, then ChaCha20. So narrowing removes suites and never reorders the ones that stay.
#:
#: **:data:`_APPROVED_TLS_SUITES` is DERIVED from this tuple, so an edit here moves both at once.**
#: Adding a suite for a legacy peer widens the DEFAULT on every engine-built hop, not only the knob.
#: Admitting a suite to the allow-list without making it a default would mean splitting the two,
#: and it would let a per-connection ``tls_ciphers`` select that suite. Which of those a legacy-peer
#: change should be is not decided here. ``tests/test_tls_default_suites.py`` checks
#: that order on every narrowed hop, and the two client copies (``apiclient/client.py`` and
#: ``ide/src/engineClient.ts``) against this tuple.
APPROVED_TLS12_SUITES = (
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES256-GCM-SHA384",
)

_APPROVED_TLS_SUITES = frozenset(_APPROVED_TLS13_SUITES + APPROVED_TLS12_SUITES)


def narrow_to_approved_suites(ctx: ssl.SSLContext) -> None:
    """Make :data:`APPROVED_TLS12_SUITES` the TLS 1.2 suite list of ``ctx`` (BACKLOG #300), and
    :data:`APPROVED_TLS13_SUITES` its TLS 1.3 list where the interpreter allows it (ruling R4).

    The default on every context the engine builds that no operator setting narrowed. It takes out
    the six CBC-SHA2 suites the interpreter default enables, and since owner ruling R4 of 2026-09-26
    (BACKLOG #2042) the three AES-128-GCM suites too. So a peer that speaks only CBC, or only
    AES-128-GCM, can no longer negotiate TLS 1.2 with the engine. ``set_ciphers`` cannot reach TLS
    1.3, so :func:`narrow_tls13_suites` does that half where the interpreter allows it.

    **MLLP and DICOM included, by owner ruling.** The interop rationale for CBC reaches only those
    two (2026-08-22, BACKLOG #1170), and on 2026-09-23 the owner removed the six there as well, with
    no peer census run and the risk accepted. The ADR 0188 amendment records both. A legacy CBC-only
    peer is served by a reviewed change to :data:`_APPROVED_TLS_SUITES`, not by a setting.

    **The names, never a preference string.** ``ECDHE+AESGCM:ECDHE+CHACHA20:...`` looks equivalent
    and is not: measured against the shipped default it also ADDS two DSS suites the default did not
    enable (ADR 0188, option 3). Naming the suites is the one form that cannot admit an unlisted one.

    **The security level is carried over, not raised.** The level ``ctx`` already has is written
    back in front of the names, so the level after narrowing is stated in the string rather than
    left to the OpenSSL build. Measured on OpenSSL 3.5.7, a bare string KEEPS the level (0 through
    4, both context shapes), so on this build the prefix changes nothing and its test cannot fail
    here. It is a guard for a build that behaves otherwise, not a fix for one we have seen.
    ``SSLContext.security_level`` is read-only on CPython 3.14, which is why it travels in the string.

    It also takes the SHA-224 signature schemes out of the context's list where the interpreter
    allows it, through :func:`narrow_signature_algorithms` (BACKLOG #1171).

    This narrows and does not assert. Each seam still calls :func:`harden_cipher_suites` itself,
    after this, so the ASVS 12.1.2 call-site guard keeps seeing the assertion by name (ADR 0188)."""
    try:
        ctx.set_ciphers(f"@SECLEVEL={ctx.security_level}:" + ":".join(APPROVED_TLS12_SUITES))
    except ssl.SSLError as exc:
        raise EngineTlsListRefused(
            f"{ssl.OPENSSL_VERSION} refused the engine's approved TLS 1.2 suites "
            f"{APPROVED_TLS12_SUITES} (BACKLOG #2484): {exc}"
        ) from exc
    _narrow_tls13_and_sigalgs(ctx)


class EngineTlsListRefused(ValueError):
    """The linked OpenSSL refused a list the ENGINE sets on every context, not an operator string.

    A :class:`ValueError`, so a seam that builds its context while the config loads reports a
    configuration refusal at ``check``, dry-run or ``serve``. Its own class only so
    :func:`apply_connection_tls_ciphers` and :func:`validate_proxy_tls_posture` can pass it on
    without prefixing "tls_ciphers rejected", which would blame the operator."""


def _narrow_tls13_and_sigalgs(ctx: ssl.SSLContext) -> None:
    """Narrow the two halves a cipher string cannot reach, and refuse as a config error if the build
    will not take the engine's list (BACKLOG #2484).

    The two narrowers raise :class:`~messagefoundry.tls_sigalgs.NarrowerRefused`, a
    :class:`RuntimeError` subclass, on such a build; it lives beside the signature-scheme narrowing
    (BACKLOG #3414). Its own subclass, so this converts only that and not any other
    :class:`RuntimeError`, such as a ``NotImplementedError``. Before #2484 only the ldap3 and hvac
    seam caught it. Converting here, in the two wrappers, reaches every seam that calls one. The
    narrowers' own message names the list; this adds the linked OpenSSL, because the fault is that
    build's."""
    try:
        narrow_tls13_suites(ctx)
        narrow_signature_algorithms(ctx)
    except NarrowerRefused as exc:
        raise EngineTlsListRefused(
            f"{ssl.OPENSSL_VERSION} refused a list the engine sets on every TLS context. This is "
            f"the engine's own list, not an operator tls_ciphers string: {exc}"
        ) from exc


def narrow_tls13_suites(ctx: ssl.SSLContext) -> bool:
    """Make :data:`APPROVED_TLS13_SUITES` the TLS 1.3 suite list of ``ctx``; return whether it did.

    **This docstring is the one statement of the TLS 1.3 half of owner ruling R4** (2026-09-26,
    BACKLOG #2042); other sites point here. The ruling drops ``TLS_AES_128_GCM_SHA256`` wherever the
    interpreter provides ``SSLContext.set_ciphersuites``. Typeshed guards that method at
    ``sys.version_info >= (3, 15)``, and ``hasattr`` is ``False`` on CPython 3.14.6 here, so on 3.14
    this is a no-op that returns ``False``. That 3.15 turns it on is read off typeshed, not measured.

    **The 3.14 residual is a RECORDED GAP of ruling R4, not an override.** No Python API on 3.14 can
    remove ``TLS_AES_128_GCM_SHA256`` from a context, so a stock 3.14 context still offers it at TLS
    1.3. The allow-list admits it for that reason alone. An OpenSSL config file CAN remove it for the
    whole process: measured on CPython 3.14.6 / OpenSSL 3.5.7, ``OPENSSL_CONF`` naming a file whose
    ``system_default`` section sets ``Ciphersuites`` to the two approved names leaves only those two.
    The engine ships no such file; that is an operator's process-level choice, outside this module.
    ``tests/test_tls_default_suites.py`` measures that this call changes nothing on 3.14, and goes red
    the day the method appears, so that this text and the ADR 0188 amendment are re-derived then.

    **A ``truststore.SSLContext`` is narrowed through its inner context.** The wrapper forwards only
    the methods it names, and ``set_ciphersuites`` is not one of them, so the call on the wrapper
    would narrow an outer context that never handshakes. ``_ctx`` is truststore's private name for
    the inner one; a test pins it, so a truststore that moves it goes red rather than quiet.

    **The return value is for callers and tests; no posture field reports it yet.** The seams drop
    it. An OpenSSL build that refuses the approved list raises :class:`RuntimeError` naming the
    engine's list, so the failure is never reported as a fault in an operator's ``tls_ciphers``.
    The two wrappers that call this turn it into :class:`EngineTlsListRefused`, a config refusal
    (BACKLOG #2484)."""
    target = getattr(ctx, "_ctx", ctx)
    if not hasattr(target, "set_ciphersuites"):
        return False  # the recorded gap described above
    try:
        target.set_ciphersuites(":".join(APPROVED_TLS13_SUITES))
    except ssl.SSLError as exc:
        raise NarrowerRefused(
            f"this OpenSSL build refused the engine's approved TLS 1.3 suites "
            f"{APPROVED_TLS13_SUITES} (BACKLOG #2042): {exc}"
        ) from exc
    return True


def apply_operator_tls_ciphers(ctx: ssl.SSLContext, ciphers: str) -> None:
    """Apply an operator ``tls_ciphers`` string to ``ctx``, then narrow TLS 1.3 as every seam does.

    The ONE place an operator string meets a context, the validator's probe included, so no seam can
    apply one and forget the TLS 1.3 half: the string reaches TLS 1.2 only (:func:`narrow_tls13_suites`).
    The signature schemes are narrowed here too (:func:`narrow_signature_algorithms`), because a
    cipher string cannot reach them either.
    It does not validate. The seams validate first, at settings load or in
    :func:`apply_connection_tls_ciphers`; :func:`validate_tls_ciphers` calls this on its own probe.
    A build that refuses the engine's own lists raises :class:`EngineTlsListRefused`."""
    ctx.set_ciphers(ciphers)
    _narrow_tls13_and_sigalgs(ctx)


def _is_encrypting(cipher: Mapping[str, object]) -> bool:
    """Whether the suite actually encrypts, i.e. is not a ``NULL`` cipher.

    OpenSSL renders a NULL cipher as ``Enc=None`` in the human description. ``ECDHE-RSA-NULL-SHA`` is
    a real, negotiable suite that is forward-secret and authenticated and transmits **plaintext**, so
    forward secrecy alone can never exclude it -- which is exactly how it passed every gate before
    BACKLOG #1317.
    """
    return "Enc=None" not in str(cipher.get("description", ""))


#: The security strength, in bits, every negotiable suite must carry (ASVS 11.2.3, BACKLOG #1166).
#:
#: 128 is the standard's own number: *"all cryptographic primitives utilize a minimum of 128-bits of
#: security based on the algorithm, key size, and CONFIGURATION"*. The configuration clause is what
#: this gate reaches -- a truncated authentication tag weakens a suite whose cipher and key are fine.
#:
#: **This is NOT the floor in force on operator KEY MATERIAL, and the two must not be conflated.**
#: The effective floor at the ``load_cert_chain`` sites is OpenSSL's security level, measured on
#: CPython 3.14.6 / OpenSSL 3.5.7 as **2** on every context this module builds
#: (``create_default_context()`` and both ``SSLContext`` shapes), i.e. roughly 112 bits, and
#: ``SSLContext.security_level`` is READ-ONLY there (``AttributeError`` on assignment). Raising that
#: is a separate, counterparty-facing decision and is deliberately not made here.
_MIN_TLS_STRENGTH_BITS = 128


def _is_strong_enough(cipher: Mapping[str, object]) -> bool:
    """Whether OpenSSL rates the suite at or above :data:`_MIN_TLS_STRENGTH_BITS`.

    **The property the three predicates above cannot see, and the one place it is explained.** Reads
    ``strength_bits``, which is OpenSSL's own rating and is NOT ``alg_bits``: a ``*-CCM8`` suite can
    report ``alg_bits`` 128 or 256 with ``strength_bits`` **64**, because an 8-octet authentication
    tag caps the integrity strength whatever the cipher key is. Such a suite is forward-secret,
    encrypting and peer-authenticating, so every earlier check passes it.

    **WHICH suites this catches is a property of the linked OpenSSL, not of TLS, and the two builds
    in CI disagree.** Measured at engine commit 3004b10e5: on Windows (CPython 3.14.6 / OpenSSL
    3.5.7) all ten visible ``*-CCM8`` suites rate 64, and six of the 80 suites surviving the three
    checks above sit below 128. On the ubuntu-latest runner the same
    ``ECDHE-ECDSA-AES256-CCM8`` rates **256**, so the sub-floor population there is different and may
    be empty. Do NOT restate either census as a fact about the product: this gate is a floor on
    whatever the local OpenSSL reports, and the set it bites on varies. A first cut of the tests
    asserted the Windows census and went red on ubuntu for exactly that reason.

    It refuses nothing any supported configuration selects on either build -- every default context
    shape resolves to 128 and 256 only, which is asserted rather than assumed.

    Fails closed on a missing or non-integer rating. A cipher dict we cannot grade must not pass; a
    predicate that shrugged would report success on precisely the shapes it was added to catch."""
    bits = cipher.get("strength_bits")
    return isinstance(bits, int) and bits >= _MIN_TLS_STRENGTH_BITS


def _weak_suite_labels(resolved: Sequence[Mapping[str, object]]) -> list[str]:
    """The sub-floor suites in ``resolved``, rendered ``name (N bits)`` for an operator message.

    Shared by the two callers so the offender rendering has ONE home; the three sibling checks each
    inline a one-line name collector, which this cannot be because it carries the rating too."""
    return sorted(
        {
            f"{c.get('name', '?')} ({c.get('strength_bits', '?')} bits)"
            for c in resolved
            if not _is_strong_enough(c)
        }
    )


def _is_peer_authenticated(cipher: Mapping[str, object]) -> bool:
    """Whether the suite authenticates the peer, i.e. is not an anonymous key exchange.

    OpenSSL renders anonymous authentication as ``Au=None``. ``ADH-*`` suites are forward-secret and
    strongly encrypted but authenticate nobody, so they are trivially machine-in-the-middled. Note
    ``Au=any`` is NOT anonymous: TLS 1.3 suites report it because authentication is negotiated
    separately from the suite.
    """
    return "Au=None" not in str(cipher.get("description", ""))


def build_asserted_https_handler(*, connector: str) -> urllib.request.HTTPSHandler:
    """urllib's OWN default https handler, with the context it built narrowed and ASSERTED.

    For the openers that name no ``HTTPSHandler`` at all. ``urllib.request.build_opener(...)`` fills
    one in from its default class list, and that handler builds a context in its constructor
    (``http.client._create_https_context``). So a context always existed on those hops — the ENGINE
    just never held a reference to it, and :func:`harden_cipher_suites` therefore never ran on it.
    That, not the absence of a context, is the residual: inheritance without assertion.

    **It asserts on urllib's context rather than substituting one, and that is load-bearing.**
    Measured on CPython 3.14.6 / OpenSSL 3.5.7: ``ssl.create_default_context()`` is NOT equivalent to
    what urllib builds. urllib's adds ``set_alpn_protocols(["http/1.1"])`` and
    ``post_handshake_auth=True``; a hand-built look-alike has neither. Passing such a look-alike as
    ``context=`` would silently drop the ALPN advertisement and TLS 1.3 post-handshake auth from every
    default HTTP-family hop — a handshake change, on a control whose whole point is to change nothing
    about the connection. Handing ``build_opener`` this handler is inert by construction: it is the
    same class ``build_opener`` would have instantiated itself, built the same way, and supplying an
    instance only stops urllib adding a second one.

    **One thing does change, on purpose: the TLS 1.2 suite list** (BACKLOG #300).
    :func:`narrow_to_approved_suites` runs on urllib's own context before the assertion, so the six
    CBC-SHA2 suites leave this hop. ``set_ciphers`` touches neither the ALPN list nor post-handshake
    auth, so the reason above for not substituting a context still holds.

    ``connector`` is the operator-recognisable label :func:`harden_cipher_suites` names in its error.
    Lives here rather than beside each opener so the two call sites (the HTTP-family destinations and
    the alert webhook) cannot drift onto different constructions. The guarded read of urllib's private
    context lives in :func:`urllib_handler_context`."""
    handler = urllib.request.HTTPSHandler()
    ctx = urllib_handler_context(handler, connector=connector)
    narrow_to_approved_suites(ctx)  # approved AEAD default (BACKLOG #300)
    harden_cipher_suites(ctx, connector=connector)
    return handler


def urllib_handler_context(
    handler: urllib.request.HTTPSHandler, *, connector: str
) -> ssl.SSLContext:
    """The :class:`ssl.SSLContext` ``handler`` built for itself, or refuse.

    Reads the handler's private ``_context`` deliberately, and **fails closed** if it is not there. A
    ``getattr(..., None)`` that shrugged and returned would be a security control reporting success
    forever — exactly the failure :func:`harden_kex_groups` documents. A CPython that renames the
    attribute must break loudly at construction, not go quiet.

    One function so the two readers of that private attribute — the forward-secrecy assertion above
    and :func:`build_anchored_https_handler`'s ``augment`` arm, which loads an extra root into the
    same context — cannot drift onto different guards."""
    ctx = getattr(handler, "_context", None)
    if not isinstance(ctx, ssl.SSLContext):
        raise ValueError(
            f"{connector}: cannot reach the TLS context urllib's HTTPSHandler built "
            f"(no `_context` attribute on this runtime), so the forward-secrecy assertion "
            f"(ASVS 12.1.2) cannot run on this hop. Refusing rather than crossing unchecked."
        )
    return ctx


def _narrow_library_context(ctx: ssl.SSLContext, *, connector: str, hop: str) -> None:
    """:func:`narrow_to_approved_suites` for a library-built hop, a refusal re-raised naming the hop.

    The refusal stays an :class:`EngineTlsListRefused`, with the connector and hop in front of its
    text. The ldap3 and hvac factories share it. Each still calls :func:`harden_cipher_suites` itself
    after it, so the call-site guards see the assertion at each seam by name."""
    try:
        narrow_to_approved_suites(ctx)  # TLS 1.2, TLS 1.3 and sigalgs (BACKLOG #300, #2494)
    except EngineTlsListRefused as exc:  # every refusal arrives as this since BACKLOG #2484
        raise EngineTlsListRefused(f"{connector}: {hop} cannot be narrowed. {exc}") from exc


def _hold_to_approved_list(ctx: ssl.SSLContext, *, connector: str, hop: str) -> None:
    """Refuse ``ctx`` unless it offers a TLS 1.2 suite and every suite is on the approved list.

    Not the whole list: ``set_ciphers`` drops a name the OpenSSL build lacks, such as ChaCha20 on a
    FIPS build, and every engine seam allows that. The library-built hops run this after
    :func:`harden_cipher_suites`, which checks four properties and not the list (owner ruling
    2026-09-27, BACKLOG #300)."""
    ciphers = ctx.get_ciphers()
    tls12 = [c for c in ciphers if c.get("protocol") != "TLSv1.3"]
    unlisted = sorted({str(c.get("name", "?")) for c in ciphers} - _APPROVED_TLS_SUITES)
    if not tls12 or unlisted:
        raise ValueError(
            f"{connector}: {hop} is not narrowed to the approved list (ASVS 12.1.2, BACKLOG "
            f"#300). TLS 1.2 suites: {len(tls12)}. Unlisted: {':'.join(unlisted) or 'none'}."
        )


def assert_ldap3_tls_suites(
    *,
    validate: ssl.VerifyMode,
    ca_certs_data: str | None,
    connector: str,
    crl_file: str | None = None,
    crl_check_chain: bool = False,
) -> Ldap3ContextFactory:
    """Build and assert the LDAPS hop's TLS context; return the factory that builds it.

    The LDAPS sibling of :func:`assert_hvac_tls_suites`, and the same shape since BACKLOG #2494.
    ldap3 2.9.1 builds its own context inside ``Tls.wrap_socket`` and offers no way in, and
    ``ciphers=`` was its only suite lever. That lever reaches TLS 1.2 only, so on an interpreter
    that can drop ``TLS_AES_128_GCM_SHA256`` (owner ruling R4, :func:`narrow_tls13_suites`) the old
    assertion refused LDAPS. A first deployment on Python 3.15 would have lost directory sign-in.

    **So the engine builds the context, and ldap3 only wraps the socket with it.**
    ``messagefoundry.auth.ldap_tls.NarrowedTls`` is the engine's ``ldap3.Tls``. Its ``wrap_socket``
    calls the factory this returns, once per connection, as ldap3 built one per connection. The
    factory keeps what ldap3 did, in ldap3's order:

    * ``ssl.create_default_context(Purpose.SERVER_AUTH, cadata=...)``, the call ldap3 makes, so CA
      loading is the same: the checked bytes when a CA is configured, else the OS trust store. The
      bytes, never a path (BACKLOG #2034), so no bind reads the anchor again after its check;
    * ``check_hostname = False`` before ``verify_mode = validate``, the order ldap3 needs to reach
      ``CERT_NONE``.

    **The host name is OpenSSL's check, not ldap3's (BACKLOG #5623).** On a verifying context the
    factory turns ``check_hostname`` back on, with ``hostname_checks_common_name`` off, and
    ``NarrowedTls`` hands the handshake the name to check as ``server_hostname``. ldap3's own check
    falls back on Python 3.12 and later to its backport of the 3.4 matcher, which accepts a subject
    common name and a partial wildcard and refuses an IP address SAN.

    It then adds the engine posture every other seam carries: a TLS 1.2 floor, strict X.509 flags
    when it verifies, the approved key-exchange groups (:func:`harden_kex_groups`), and
    :func:`narrow_to_approved_suites`, which sets the TLS 1.2 suites, the TLS 1.3 suites and the
    signature schemes wherever the interpreter allows each. Then :func:`harden_cipher_suites`
    asserts it, and :func:`_hold_to_approved_list` holds it to the approved list. This runs the
    factory once before returning, so a narrowing that stopped working fails at construction.
    Raises :class:`ValueError`, like every other assertion site.

    ``crl_file`` is ``[auth].ad_tls_crl_file`` (BACKLOG #2193). On a verifying context it is loaded
    by :func:`harden_crl_check` after the trust store is final, so the hop's revocation guard reads
    ``VERIFY_CRL_CHECK_LEAF`` off a context that really holds it. The factory builds a fresh
    context for every connection and loads the file again each time, so a replaced CRL reaches the
    next bind, and nothing records a held copy (``record_held_copy=False``, as for the Postgres
    store). A file that cannot be loaded refuses, at construction and at any later bind: ldap3
    turns the refusal raised inside ``wrap_socket`` into ``LDAPSocketOpenError``, so that bind
    fails rather than handshaking unchecked.

    ``crl_check_chain`` is ``[auth].ad_tls_crl_check_chain`` (vault BACKLOG #5511): the CRL is then
    checked against the domain controller's whole chain, on CAs from ``ca_certs_data`` alone
    (:func:`harden_own_crl_check`). Set with no ``crl_file``, or on a ``validate`` of
    ``CERT_NONE``, the build refuses.
    """
    if crl_check_chain and validate == ssl.CERT_NONE:
        # The CRL block below runs only on a verifying context, so the switch would read as on
        # while no chain is checked. The authenticator refuses ad_tls_verify = false before here.
        raise ValueError(
            "[auth].ad_tls_crl_check_chain is set on an LDAPS context that does not verify the "
            "domain controller, so no chain would be checked; leave [auth].ad_tls_verify on"
        )

    def narrowed_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cadata=ca_certs_data)
        ctx.check_hostname = False  # ldap3's order: before CERT_NONE, or setting it raises
        ctx.verify_mode = validate
        if validate != ssl.CERT_NONE:
            # BACKLOG #5623: OpenSSL matches the name (RFC 6125, IP SANs), never the subject CN.
            ctx.hostname_checks_common_name = False
            ctx.check_hostname = True
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if validate != ssl.CERT_NONE:
            harden_verify_flags(ctx)
            harden_own_crl_check(
                ctx,
                crl_file,
                setting="[auth].ad_tls_crl_file",
                chain=crl_check_chain,
                # An empty string loads the OS store too (create_default_context tests it for
                # truth), so it is no CA of the hop's own.
                has_own_ca=bool(ca_certs_data),
                record_held_copy=False,
            )
        harden_kex_groups(ctx)  # pin approved key-exchange groups where supported (ASVS 11.6.2)
        _narrow_library_context(ctx, connector=connector, hop="the LDAPS TLS context")
        harden_cipher_suites(ctx, connector=connector)
        _hold_to_approved_list(ctx, connector=connector, hop="the LDAPS TLS context")
        return ctx

    return Ldap3ContextFactory(narrowed_context)


class Ldap3ContextFactory:
    """The LDAPS context factory :func:`assert_ldap3_tls_suites` returns: call it for a fresh
    context, as every bind does.

    Building it runs the recipe once, so a context that cannot be built fails at construction, not
    on the first bind. That first context is kept as :attr:`constructed` rather than thrown away,
    and no bind handshakes on it: the LDAPS revocation guard (BACKLOG #2193) reads it, so the guard
    judges the recipe without a second build at start."""

    def __init__(self, build: Callable[[], ssl.SSLContext]) -> None:
        self._build = build
        #: The context built at construction, for a reader that must not handshake on it.
        self.constructed = build()

    def __call__(self) -> ssl.SSLContext:
        return self._build()


#: The ``hvac.Client`` keyword arguments :func:`assert_hvac_tls_suites` admits UNCONDITIONALLY.
#:
#: Not one of them reaches the TLS context: ``url`` becomes the request URL, ``token`` an
#: ``X-Vault-Token`` header, and ``allow_redirects`` and ``timeout`` are requests-level policies the
#: adapter applies to each request, never to the context (``timeout``: BACKLOG #5983). ``verify``
#: is admitted separately, and only when its value is a CA bundle path
#: — see :data:`_HVAC_CLIENT_CA_BUNDLE_KWARG`. Every OTHER ``Client`` argument is REFUSED rather
#: than ignored — ``session``, ``adapter``, ``cert`` and ``proxies`` each redirect where the context
#: comes from, and the function's docstring says why ``session=`` in particular must never be quietly
#: accepted.
_HVAC_CLIENT_REPLICABLE_KWARGS = frozenset({"url", "token", "allow_redirects", "timeout"})

#: The one ``hvac.Client`` argument admitted CONDITIONALLY, on the TYPE of the value it carries.
#:
#: ``verify=<path>`` names the CA bundle this hop trusts. That is what #1180 (ASVS 12.3.4) puts in the
#: very dict this assertion is handed, when an operator anchors a Vault hop to their own PKI: it
#: chooses WHICH roots verify the peer, and it is suite-neutral. ``verify=False`` is a different knob
#: — it turns peer verification off — and stays refused.
_HVAC_CLIENT_CA_BUNDLE_KWARG = "verify"


def _is_ca_bundle_path(value: object) -> bool:
    """Whether an hvac ``verify=`` value is a CA bundle PATH rather than an on/off switch.

    ``bool`` is rejected first and on its own line, because ``bool`` is a subclass of ``int`` and
    every shorter spelling of this check reads ``verify=True`` as "a bundle was named".
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        # An empty string is FALSY to requests, which reads it as "do not verify" rather than as a
        # path, so it is an off switch wearing a path's type and it is refused with the bools.
        return bool(value)
    return isinstance(value, os.PathLike)


def assert_hvac_tls_suites(
    client_kwargs: Mapping[str, object], *, connector: str
) -> Callable[[], ssl.SSLContext]:
    """Assert an ``hvac`` (requests) hop's narrowed TLS context; return the factory that builds it.

    The Vault sibling of :func:`assert_ldap3_tls_suites`. Measured against the pins locked when
    BACKLOG #300 landed (hvac 2.4.0, requests 2.34.2, urllib3 2.7.0): left alone, an
    ``hvac.Client`` carries zero ``SSLContext`` attributes, its ``requests.Session`` carries none,
    and urllib3 builds a fresh context per connection inside
    ``_ssl_wrap_socket_and_match_hostname``. The engine could never hold that context, so until
    BACKLOG #300 this function asserted a replica of it.

    **Since BACKLOG #300 the engine supplies the context instead** (owner ruling 2026-09-27: narrow
    the library-built contexts too). The returned factory builds it with urllib3's **own public
    constructor**, ``urllib3.util.ssl_.create_urllib3_context``, the very function
    ``urllib3.connection`` calls, so every default urllib3 sets is kept. It then pins the approved
    key-exchange groups (:func:`harden_kex_groups`), narrows the context
    with :func:`narrow_to_approved_suites`, asserts it with :func:`harden_cipher_suites`, and holds it
    to the approved list itself: at least one TLS 1.2 suite, and every suite in
    :data:`_APPROVED_TLS_SUITES`. This function runs the factory once before returning, so a narrowing
    that stopped working fails here, at construction.

    **A factory, not one context, and a fresh context per connection.** Each ``_build_client`` hands
    the factory to ``transports.strict_requests.mount_strict_reply_adapter``, whose adapter calls it
    for every new connection, as urllib3 itself did. One shared context would be changed by urllib3 on
    every connection: it loads requests' CA file onto the context each time and never unloads one, so
    a CA the operator removed from the file would stay trusted until restart. Several threads would
    also be changing one context while others handshake on it. So every TLS handshake with Vault
    runs on a context narrowed and asserted one step before use. That includes the TLS leg to an
    ``https://`` proxy, which the adapter's ``_narrowed_pool_classes`` gives its own context from
    this factory and checks after the handshake (BACKLOG #300, the proxy limb).
    ``tests/test_tls_cipher_assertion_sites.py`` captures the context at ``ssl_wrap_socket`` and
    requires it to be one the assertion ran on.

    **Peer verification is unchanged by a supplied context. That was measured, not assumed.** Every
    context holds requests' ``ca_certs``: ``verify=<path>`` gives the operator's CA, and
    ``verify=True`` gives the certifi bundle, as before. urllib3 loads it on the Vault leg, and the
    adapter's connection loads it on the proxy leg; ``strict_requests._narrowed_pool_classes`` says
    why. Nothing loads the OS store onto a supplied context, and ``create_urllib3_context`` loads no
    roots of its own, so a CA-anchored hop still trusts only that CA. On the Vault leg only, urllib3
    also loads a client certificate hvac found in ``VAULT_CLIENT_CERT``, which does not move the
    suite list. ``tests/test_vault_tls_narrowing.py`` handshakes against a real TLS listener: the
    right CA verifies, and a wrong CA, a CA removed from the file, a wrong host name and a CBC-only
    peer are each refused.

    **Why the context goes on the mounted adapter and not in through ``session=``.** ``session=`` is
    the documented way to reach this hop's TLS, and it is a trap. Given one, hvac 2.4.0's ``Adapter``
    replaces the ``verify=`` argument with ``session.verify``, which is ``True`` on a new session, so
    the operator's CA would be swapped for the public certifi bundle with nothing reporting it.
    Mounting the adapter after ``hvac.Client`` is built leaves hvac's own ``verify``, ``cert`` and
    ``proxies`` handling exactly as it was.

    **It REFUSES any ``Client`` argument it cannot account for, and that refusal is load-bearing.**
    ``session=``, ``adapter=``, ``cert=`` and ``proxies=`` each change where the context comes from or
    what it holds, and a check that kept reporting success after that had moved is the false-premise
    shape SDS-3.7 forbids. So an argument outside :data:`_HVAC_CLIENT_REPLICABLE_KWARGS` raises here,
    except for the one argument the next paragraph admits on the type of its value.

    ``verify`` is the ONE argument admitted conditionally, and the type of its value decides. A PATH
    (a ``str`` or an ``os.PathLike``, naming a CA bundle) is accepted: it chooses WHICH roots verify
    the peer and does not move the suite list at all, and #1180 (ASVS 12.3.4) puts exactly that value
    in this dict when an operator anchors a Vault hop to their own PKI. A BOOL is still refused,
    because ``verify=False`` is the knob that turns peer verification off. That bool arm is DEFENCE IN
    DEPTH rather than a live path: :func:`vault_client_verify_kwargs` is typed ``dict[str, str]`` and
    returns a path or nothing, so no shipped caller can produce one today.

    Raises :class:`ValueError` at construction, like every other assertion site.
    """
    admitted = set(_HVAC_CLIENT_REPLICABLE_KWARGS)
    if _HVAC_CLIENT_CA_BUNDLE_KWARG in client_kwargs:
        verify = client_kwargs[_HVAC_CLIENT_CA_BUNDLE_KWARG]
        if not _is_ca_bundle_path(verify):
            raise ValueError(
                f"{connector}: cannot assert this hop's TLS suites — hvac.Client's `verify=` is "
                f"{type(verify).__name__}, not the path of a CA bundle. A path only chooses WHICH "
                f"roots verify the peer and leaves the suite list alone, so it is admitted; a bool "
                f"is the knob that turns peer verification off, and a check that accepted "
                f"`verify=False` would report a clean suite list for a hop that authenticates "
                f"nobody. Name the CA file that issued this hop's server certificate, or leave "
                f"`verify` unset for the stock construction."
            )
        admitted.add(_HVAC_CLIENT_CA_BUNDLE_KWARG)
    unreplicable = sorted(set(client_kwargs) - admitted)
    if unreplicable:
        raise ValueError(
            f"{connector}: cannot assert this hop's TLS suites — hvac.Client argument(s) "
            f"{', '.join(unreplicable)} change where the TLS context comes from in a way this check "
            f"does not account for, so it would be asserting a context the hop will not use. Note "
            f"a `session=` brings its own adapter, and hvac then replaces `verify=` with the "
            f"session's own. Route suite policy through this assertion, not through hvac."
        )
    try:
        # Lazy, and INSIDE the function on purpose: this module is imported by the settings validator
        # on every start, and urllib3 arrives only with the optional [vault] extra. A module-scope
        # import would make the base install depend on it.
        from urllib3.util.ssl_ import (  # noqa: PLC0415
            create_urllib3_context,
        )
    except ImportError as exc:
        # Fails CLOSED, and this arm is not dead code by accident: hvac depends on requests, which
        # depends on urllib3, so an importable hvac with an unimportable urllib3 is a broken install.
        # Refusing beats crossing an unchecked hop on the guess that it is fine.
        raise ValueError(
            f"{connector}: cannot assert this hop's TLS suites — urllib3 is not importable, so the "
            f"context this hop will negotiate with cannot be built (ASVS 12.1.2). Refusing rather "
            f"than crossing unchecked."
        ) from exc

    def narrowed_context() -> ssl.SSLContext:
        ctx = create_urllib3_context()
        # ASVS 11.6.2, as every other engine-built context does. Safe for hvac/requests: the context
        # is a plain client SSLContext the adapter hands to urllib3, which sets no groups of its own,
        # and harden_kex_groups pins nothing until Python 3.15 grows set_groups (see its docstring).
        harden_kex_groups(ctx)
        _narrow_library_context(ctx, connector=connector, hop="the Vault TLS context")
        harden_cipher_suites(ctx, connector=connector)
        _hold_to_approved_list(ctx, connector=connector, hop="the Vault TLS context")
        return ctx

    narrowed_context()  # fail at construction, not on the first connection
    return narrowed_context


def _is_forward_secret(cipher: Mapping[str, object]) -> bool:
    """Whether a ``SSLContext.get_ciphers()`` entry uses an (EC)DHE — forward-secret — key exchange."""
    name = str(cipher.get("name", ""))
    # TLS 1.3 suite names (TLS_AES_*, TLS_CHACHA20_*) are always ECDHE and cannot be configured down.
    if name.startswith("TLS_") or cipher.get("protocol") == "TLSv1.3":
        return True
    if name.startswith(("ECDHE", "DHE")):
        return True
    # Fall back to the human description's Kx token (stable across CPython versions).
    desc = str(cipher.get("description", ""))
    return "Kx=ECDH" in desc or "Kx=DH" in desc


# --- posture-keyed transport-hop refusal (#200, ADR 0092) --------------------------------------
#
# The shared authority every insecure-egress cell consumes. Historically each cell (HTTP cleartext
# egress, engine->store TLS, credentialed FTP, MLLP verify-off) hard-coded its own refuse/warn call
# against the blunt global ``MEFOR_ALLOW_INSECURE_TLS`` escape, so an unguarded cell warned-and-crossed
# a PHI hop that a guarded cell would have refused, and the escape could silence a production refusal.
# This module centralizes the decision into one pure predicate keyed on the instance's *posture* (does
# it carry PHI? is it production?) so every cell decides identically, and a legitimately-secure hop is
# opted in per-connection (an AUDITED attestation) rather than via the blunt global escape.

#: Host names that name the local box (loopback) with no DNS resolution. The empty host is not one
#: (BACKLOG #5512): :func:`is_loopback_hop_host` says why.
_LOOPBACK_HOP_HOST_NAMES = frozenset({"localhost"})


class HopDisposition(enum.Enum):
    """What a cell must do with an insecure (cleartext / unverified-TLS) transport hop.

    ``ALLOW`` — cross it silently (a proven-loopback on-box hop, or an audited attestation that the hop
    is secure by other means). ``WARN`` — cross it but log loudly + audit (an operator-declared
    ``cleartext_accepted`` hop, or a non-enforcing instance). ``REFUSE`` — do not cross it: an enforcing
    hop with neither an attestation nor an acceptance. Produced by :func:`insecure_hop_disposition`;
    acted on by :func:`enforce_insecure_hop`. (ADR 0153: the data label no longer appears here — no
    ``data_class`` value can ALLOW a cleartext hop.)"""

    ALLOW = "allow"
    WARN = "warn"
    REFUSE = "refuse"


class InsecureHopRefused(ValueError):
    """Raised by :func:`enforce_insecure_hop` when a hop's disposition is :attr:`HopDisposition.REFUSE`.

    A ``ValueError`` subclass so it flows through the existing connector-construction error handling
    (the loader / ``build_check`` surfaces a ``ValueError`` as a ``WiringError``/422 at ``messagefoundry
    check`` / dry-run / reload) with no new except-arms needed."""


class StoreTlsRefused(InsecureHopRefused):
    """The store open refused the engine-to-store hop's own TLS settings (BACKLOG #5000). At
    least: a weakened hop (``trust_server_certificate`` on or ``encrypt`` off) on either server
    backend, which nothing permits (vault BACKLOG #3533 item 2); a SQL Server ``[store].ssl_root_cert`` pin the engine must not
    send, its trust-anchor checks included; and a ``ValueError`` the PostgreSQL store's TLS context
    builder raises at the open, such as an unreadable pin file or a CRL file that cannot be judged.
    Raised before the store dials. The PostgreSQL pool's per-connection rebuild does not raise it.

    Typed so a command can tell "could not start" from its other errors. It was a bare
    ``ValueError``, which reached the CLI's dispatch floor and exited 1, the code ``audit-verify``
    reserves for a broken chain. An :class:`InsecureHopRefused`, so every handler that already
    reports a refused store hop reports this too, and still a ``ValueError`` for every caller
    that caught it as one.

    Its text names at least the setting, and reads no value from the server. The SQL Server and
    weakened-hop texts are the engine's own. The PostgreSQL wrap raises a new refusal with a fixed
    text naming the settings in place of the context builder's error, built and raised after its
    handler has exited, so it keeps no chain and a traceback does not print that error's text, which
    can quote the ``ssl`` or ``cryptography`` library's message, what was read from the operator's
    pin or CRL file, or a byte a codec error met (the eighth hold on engine PR 2818; the PostgreSQL
    store's ``_verifying_context_at_open``). Print it through ``codec_safe_str``, as
    ``_open_store_or_refuse`` in the CLI does."""


#: The module that defines the Vault hop's marked refusal; see :func:`is_vault_hop_refusal`.
_VAULT_HOP_MODULE = "messagefoundry.transports.strict_requests"


def is_vault_hop_refusal(exc: BaseException | None) -> bool:
    """Whether ``exc`` is exactly ``transports.strict_requests.VaultHopRefused``, the Vault hop's
    refusal built from fixed text, and so the one hop refusal whose text a Vault handler may keep
    (BACKLOG #3471). Any other ``InsecureHopRefused``, a subclass of the marked type included,
    answers ``False``, as ``strict_requests.vault_failure_text`` reads it.

    For a caller that cannot import that module: it needs the ``[vault]`` extra. A marked refusal
    exists only once the module is loaded, so it is read from ``sys.modules``, never imported."""
    module = sys.modules.get(_VAULT_HOP_MODULE)
    return module is not None and type(exc) is getattr(module, "VaultHopRefused", None)


def vault_hop_refusal_text(exc: InsecureHopRefused, connector: str) -> str:
    """What a Vault client build says when its strict reader's mount refuses the hop (BACKLOG
    #3471): the refusal's own fixed text when :func:`is_vault_hop_refusal`, else ``connector`` and
    the type's name only. The build's handler catches the base type, so a refusal built elsewhere
    keeps no text there, as ``strict_requests.vault_failure_text`` keeps none."""
    if is_vault_hop_refusal(exc):
        return str(exc)
    return f"{connector}: the hop was refused ({type(exc).__name__})"


#: What a Vault client build may raise that its provider converts to its own fail-closed type
#: (BACKLOG #3471, #4881). At least the outbound length bound and the TLS suite assertion refuse
#: with a bare ``ValueError``, and an ``OSError`` or ``re.error`` can come out of a build too.
VAULT_CLIENT_BUILD_ERRORS: tuple[type[Exception], ...] = (ValueError, OSError, re.error)


def vault_client_build_text(exc: BaseException, connector: str) -> str:
    """How a Vault client build that raised one of :data:`VAULT_CLIENT_BUILD_ERRORS` is worded,
    for the store's and the connector-secret provider alike (BACKLOG #3471, #4881).

    A hop refusal keeps its text only when it is the hop's marked one
    (:func:`vault_hop_refusal_text`). Any other ``ValueError`` keeps its text through
    ``codec_safe_str``, subclasses too: the engine's own refusals (the length bound, the TLS suite
    assertion) are that type, and ``rotate-key`` prints any one whole (vault BACKLOG #3247). An
    ``OSError`` or ``re.error`` is rendered by ``safe_exc``, redacted and bounded. Imported lazily,
    as ``log_timestamp`` is here, so this module's own imports stay narrow."""
    from messagefoundry.redaction import codec_safe_str, safe_exc

    if isinstance(exc, InsecureHopRefused):
        return vault_hop_refusal_text(exc, connector)
    if isinstance(exc, ValueError):
        return codec_safe_str(exc)
    return safe_exc(exc)


def vault_client_build_name(exc: BaseException, connector: str) -> str:
    """How the Transit cipher's and the connector-secret provider's Vault client builds name a
    failure from :data:`VAULT_CLIENT_BUILD_ERRORS` (BACKLOG #4881). ``check-privileges`` prints
    the converted refusal whole, so this drops the text of a ``ValueError`` a library raised: one
    can quote a proxy URL's userinfo, and before the conversion that printed as its type alone.

    The rule is ``privilege_probes._why``'s and has its limit. It reads the innermost frame, not
    who wrote the text, so it keeps the text of a ``ValueError`` a C builtin such as ``int()``
    raises inside engine code, which can quote a value, and of engine code that copies a
    library's text into its own ``ValueError``.

    A hop refusal is worded as :func:`vault_hop_refusal_text` words it. Exactly ``ValueError``,
    raised in the engine's own code (the TLS suite assertion, the outbound length bound), keeps
    its text, control characters stripped, as ``check-privileges`` printed it before. That text
    is read without running the error's code, and a codec error held in it gives none. Anything
    else is its type name alone. :func:`vault_client_build_text` stays the KEK provider's, whose
    ``rotate-key`` prints a ``ValueError`` whole (vault BACKLOG #3247)."""
    from messagefoundry.controlchars import strip_control_chars
    from messagefoundry.exception_origin import raised_by_the_engine
    from messagefoundry.redaction import own_message

    if isinstance(exc, InsecureHopRefused):
        return vault_hop_refusal_text(exc, connector)
    name = type(exc).__name__
    if type(exc) is ValueError and raised_by_the_engine(exc):
        text = own_message(exc)
        if text is not None:
            return f"{name}: {strip_control_chars(text)}"
    return name


@dataclass(frozen=True, slots=True)
class HopPosture:
    """The instance security posture an insecure-hop decision is keyed on (#200).

    ``enforcing`` — whether the security REFUSE/WARN dial is at ENFORCE
    (``[security].enforcement == enforce``, the secure default); it re-keys the ADR 0092 refuse/clamp
    dial off the old production-tier flag onto the explicit enforcement level (ADR 0148 GIVEN 2).
    Held in a contextvar for the duration of connector construction (:func:`active_hop_posture`).

    **``is_phi`` was the other dimension and is gone (BACKLOG #1279).** Every instance carries patient
    data, so the answer was about to be ``True`` everywhere; a field that cannot vary is not a posture
    dimension, it is a constant with a fail-closed rule attached. ADR 0153 had already removed it from
    :func:`insecure_hop_disposition`, the widest consumer; this removes the remaining three. Whether a
    hop may be crossed now turns on the hop's own facts (loopback, attested, accepted) and the
    enforcement dial — never on a data label the same file could typo."""

    enforcing: bool

    @classmethod
    def fail_closed(cls, *, enforcing: bool | None) -> HopPosture:
        """Build a posture, defaulting an *unknown* (``None``) dial to the strict value.

        An offline build-check or embedding may construct connectors without a resolved enforcement
        level. Unknown defaults to ``enforcing=True`` so an unproven posture never *relaxes* a hop
        decision; a declared config passes its real value through unchanged (ADR 0092 decision 7:
        resolve to the declared posture, not strictest-by-default)."""
        return cls(enforcing=True if enforcing is None else enforcing)


def is_loopback_hop_host(host: str) -> bool:
    """Whether ``host`` names the local box (loopback), so a cleartext hop to it is on-box, not a
    network exposure. Hoisted here from the REST transport by ADR 0092, so the HTTP-egress cell and
    this authority agree on exactly one definition.

    Covers all of ``127.0.0.0/8`` and ``::1`` via :mod:`ipaddress` (not just the literal
    ``127.0.0.1``), plus the ``localhost`` name. It **never resolves DNS**: any other
    name cannot be *proven* loopback, so it is treated as remote and gets no on-box carve-out. A
    name that happens to resolve to a loopback address is judged as any off-box hop is, because
    resolution is attacker-influenceable and would let a hostname smuggle an off-box hop past the
    carve-out. Judged off-box means the caller's gate applies: an enforcing instance refuses unless
    a per-hop declaration covers the hop, and some transports only warn at
    ``[security].enforcement = warn``. It does not mean always refused.

    **An empty host is not loopback (BACKLOG #5512).** It names no destination, so this predicate
    cannot place it, and what it means belongs to the caller. A listener whose blank host binds a
    local default reads that default before it asks. A feature with no host has no hop and returns
    before it asks. A caller that cannot say where the hop goes lets this answer stand, so the hop
    is judged off-box, as above.

    **A limit (vault BACKLOG #2706): apart from case, a name is read as written, and a host is an
    address only where :mod:`ipaddress` reads it as one.** So at least ``localhost.``, ``127.0.0.1.``,
    ``[::1]`` and ``%6cocalhost`` read as remote here, though a resolver may take the first two as
    this box, the Windows resolver takes ``[::1]`` as ``::1`` (measured on Windows 11, BACKLOG
    #5512), and urllib decodes the last to ``localhost`` before it dials. The cleartext guards judge
    them as they judge any remote hop, and a proxy that applies takes them with the connection's
    proxy credential, so a hop spelled this way can leave the box through a proxy. This limit only
    ever reads a spelling as remote, so it adds no hop to the ones judged on-box. Where remote is the
    permissive answer this reading is not enough, as ``config.settings._names_this_host`` records.

    ``transports.rest._proxy_bypasses`` strips a trailing dot and this does not, so a
    ``proxy_no_proxy`` entry ``localhost`` matches ``localhost.``, which still reads as remote here.
    The two disagree only toward "remote": that match opens no on-box carve-out, and
    ``transports.rest.ProxyConfig.for_host`` says what it does to the route."""
    h = host.lower()
    if h in _LOOPBACK_HOP_HOST_NAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def hop_url_host(url: str, *, cell: str) -> str:
    """The host a hop decision is keyed on. A URL whose authority names none (``https:///x``,
    ``https://:443/x``) raises :class:`ValueError`, whatever the posture (BACKLOG #1924, #2207).

    The shared reader of a hop URL's host. At least the HTTP-family construction guards, their
    send-time re-checks, the two trust-anchor lookups and the OIDC revocation guards call it. The
    Vault hop guard in ``transports.strict_requests`` reads its address another way on purpose:
    with the parser that requests dials by.

    Each caller keys an on-box carve-out on :func:`is_loopback_hop_host`. What a URL with no host
    dials is not knowable here: an empty host can resolve to this box's own network addresses
    rather than to loopback. So the remedy is the URL, and no posture, attestation or acceptance
    crosses this, where the predicate alone would only judge the hop as remote (BACKLOG #5512).

    A plain ``ValueError`` and not :class:`InsecureHopRefused`: the token-endpoint and Digest seams
    re-raise that type with posture advice ("attest the hop", "declare cleartext_accepted") that
    cannot fix a missing host. The loader surfaces both types the same way. The message names no
    part of the URL, because a proxy URL's userinfo can spill into what ``urlsplit`` reads as its
    path. A site that must not raise this type catches it and reports the refusal its own way, as
    ``transports.rest.InsecureHopGuard.assert_send_url`` and :func:`vault_client_verify_kwargs` do.

    A URL ``urlsplit`` will not split (a malformed bracketed host) is refused the same way, with
    the same text. Its own ``ValueError`` can quote the URL, so it is not raised or chained."""
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        host = None
    if not host:
        raise ValueError(
            f"{cell}: the URL names no host, so the hop cannot be judged on-box or off-box. "
            "Give the URL a host."
        )
    return host


def insecure_hop_disposition(
    *,
    enforcing: bool,
    is_loopback_hop: bool,
    hop_attested: bool,
    cleartext_accepted: bool,
) -> HopDisposition:
    """Decide what to do with a cleartext transport hop (#200, ADR 0092 — amended by ADR 0153; PURE).

    The single authority every insecure-egress cell consumes, so all decide identically. Explicit,
    early-return precedence (the order is load-bearing — the owner-ratified gradient):

    #. ``is_loopback_hop`` → :attr:`~HopDisposition.ALLOW` — an on-box hop is not a network exposure.
    #. ``hop_attested`` → :attr:`~HopDisposition.ALLOW` — a per-connection, load-validated, audited
       attestation that this hop *is* legitimately secure (a proxy-terminated / trusted-segment hop).
    #. ``cleartext_accepted`` → :attr:`~HopDisposition.WARN` — the opposite claim (ADR 0153 decision
       2): this hop is **not** secure and the operator accepts that. Crossed, but logged at EVERY
       construction and audited — an accepted risk that stops being visible has stopped being accepted.
    #. not ``enforcing`` → :attr:`~HopDisposition.WARN` — the ``[security].enforcement`` dial of ADR
       0148, deliberately retained: it is an explicit operator dial (not a data-classification label)
       and it still logs and audits every hop, so nothing goes silent.
    #. else → :attr:`~HopDisposition.REFUSE` — an enforcing hop with neither an attestation nor an
       acceptance: do not put the payload on the wire in the clear.

    **ADR 0153 removed two parameters.** ``is_phi`` is gone: no data label may permit a cleartext hop,
    because ``data_class`` is authored in the same file as the hosts it governs and a typo in it is
    indistinguishable from a declaration, with every transport hop in the product as its blast radius.
    ``audited_opt_out`` is gone with it, so the blunt global ``MEFOR_ALLOW_INSECURE_TLS`` escape,
    honoured only at ``[security].enforcement = warn``, can no longer influence a cleartext-hop
    decision (decision 5).

    Only an arm that returned ALLOW was deleted, so removing it can only ever turn a crossing into a
    WARN or a REFUSE, never the reverse: ADR 0092 decision 5 (no-loosen) holds **by construction**.
    ``hop_attested`` remains the only per-hop way to cross an enforcing hop *silently*, and it is
    audited when it suppresses a would-be enforcing refusal (the cell audits at that point)."""
    if is_loopback_hop:
        return HopDisposition.ALLOW
    if hop_attested:
        return HopDisposition.ALLOW
    if cleartext_accepted:
        return HopDisposition.WARN
    if not enforcing:
        return HopDisposition.WARN
    return HopDisposition.REFUSE


def enforce_insecure_hop(
    disposition: HopDisposition,
    *,
    message: str,
    cell: str,
    audit_sink: Callable[[str], None] | None = None,
    connection: str | None = None,
) -> None:
    """Act on a :class:`HopDisposition`: raise on REFUSE, loud-log (+audit) on WARN, no-op on ALLOW.

    The thin enforcement half of the authority (the pure decision is :func:`insecure_hop_disposition`).
    ``cell`` is a short PHI-free label of the crossing (e.g. ``"REST cleartext egress"``,
    ``"engine->store TLS"``); ``message`` explains the specific hop (host/scheme — never a credential or
    a message body). On :attr:`~HopDisposition.REFUSE` it raises :class:`InsecureHopRefused` (a
    ``ValueError``, so it surfaces as a config-load/``build_check`` error). On
    :attr:`~HopDisposition.WARN` it logs at WARNING and, when an ``audit_sink`` is supplied, records the
    crossing for the audit trail (a WARN is a deliberately-crossed insecure hop — an operator should see
    it). ``audit_sink`` is a plain ``Callable`` so this stays a pure ``config``-level helper that never
    imports the engine's ``AlertSink`` (one-way dependency boundary).

    ``connection`` names the declaring connection at the front of the REFUSAL, rendered by
    :func:`hop_name_prefix`. Without it two destinations to one host refuse with the same text, and the
    operator cannot tell which declaration to fix.

    The WARN line does NOT carry it. CodeQL's clear-text-logging query follows a name read from a
    settings mapping that also holds a credential into this log call and reports it as a leaked
    password (it cannot tell the ``connection_name`` key from the secret beside it). A crossing that
    matters is named anyway: an accepted one by its ``audit_sink`` record, an attested one by
    :func:`log_attested_crossing`. The ``audit_sink`` gets the detail WITHOUT the name, because every
    sink here renders its own."""
    if disposition is HopDisposition.ALLOW:
        return
    detail = f"{cell}: {message}"
    if disposition is HopDisposition.REFUSE:
        raise InsecureHopRefused(f"{hop_name_prefix(connection)}{detail}")
    # WARN — crossed, but loud + audited.
    logger.warning("insecure transport hop permitted — %s", detail)
    if audit_sink is not None:
        audit_sink(detail)


def cleartext_acceptance_audit_sink(
    reason: str | None, *, connection: str | None = None
) -> Callable[[str], None]:
    """The ``audit_sink`` :func:`enforce_insecure_hop` records an accepted cleartext hop through.

    ADR 0153 decision 2 requires a ``cleartext_accepted`` hop to be "logged at every construction and
    recorded in the audit trail". This is the audit half: a distinct, structured record that names the
    DECLARATION and its reason, so an auditor can tell an operator-accepted cleartext hop apart from a
    hop that merely warned because the instance is not enforcing — the two produce the same
    :attr:`~HopDisposition.WARN` and would otherwise be indistinguishable in the log.

    ``connection`` names the declaring connection. It is what makes the record ACTIONABLE: ``cell`` is a
    static family label and the HTTP-family ``message`` carries a host but no port, so with two
    destinations to the same host an auditor could otherwise not tell which declaration produced the
    crossing — and the whole point of the record is to lead back to the line to fix. Every cell that can
    know the name passes it; ``None`` renders as ``(unnamed)`` rather than a misleading blank.

    Built as a plain ``Callable`` so this stays a pure ``config``-level helper that never imports the
    engine's ``AlertSink`` (one-way dependency boundary), and shared by BOTH insecure-hop guards (the
    raw-transport one in ``transports.mllp`` and the HTTP-family one in ``transports.rest``) so the
    record is never re-forked. ``reason`` is operator-authored text — it is logged verbatim as a
    parameter, never interpolated into the format string, and the caller's ``detail`` carries only a
    PHI-free cell label plus scheme/host/port, never a body or a credential.

    The marker is deliberately **lower-case**: the PHI redaction filter (``redaction._NAME_RUN``) treats
    two or more adjacent ALL-CAPS tokens as a possible name run and replaces them with ``[redacted]``,
    so a shouted marker would be scrubbed out of the very record it exists to make findable. The name
    is rendered by :func:`audit_connection_name`, which says why it is quoted."""

    def _record(detail: str) -> None:
        logger.warning(
            "cleartext hop crossed on an operator acceptance — connection %s; %s "
            "(cleartext_accepted; reason: %s)",
            audit_connection_name(connection),
            detail,
            reason or "(none provided)",
        )

    return _record


def audit_connection_name(connection: str | None) -> str:
    """Render a declaring connection's name for an audit record, or ``(unnamed)`` for a hop that is not
    a connection (or an empty name).

    It goes at the FRONT of the record: the detail after it runs to several hundred characters, and a
    relay or SIEM that truncates a long line would otherwise cut the name first.

    Quoted with ``repr`` so a control character in a code-first name is escaped, not passed raw to a
    handler that lacks the control-character scrub.

    **Callers must not follow the name with ``:`` or ``=``.** ``CredentialScrubFilter`` reads
    ``LABEL: value`` as a credential pair when the label ends in a credential word, and it allows a
    quote between the two. So ``connection 'IB_LAB_PASS': MLLP inbound`` ships as
    ``'IB_LAB_PASS=<redacted> inbound``, quoted or not. Both records end the name with ``;``.
    Inbound, outbound and ``FhirLookup`` names cannot reach that shape: registration refuses any name
    outside ``CONNECTION_NAME_PATTERN`` (BACKLOG #1107), so they are never empty and hold no space,
    ``:`` or ``=``. An inbound renders as ``'inbound:<name>'`` and a lookup as ``'fhir_lookup:<name>'``;
    each colon sits inside the quotes and the label before it is not a credential word. A name that does not pass registration can still be
    scrubbed."""
    return repr(connection) if connection else "(unnamed)"


def hop_name_prefix(connection: str | None) -> str:
    """The ``connection '<name>'; `` that leads a refusal or hop record, or ``""`` for a hop that is not
    a connection. Every refusal that names its connection builds it here, so the scrub-safe ``;`` and
    the quoting cannot drift apart between construction and send time."""
    return f"connection {audit_connection_name(connection)}; " if connection else ""


def log_attested_crossing(
    log: logging.Logger,
    *,
    crossing: str,
    connection: str | None,
    detail: str,
    reason: str | None,
    declaration: str,
) -> None:
    """Record one hop that crossed an enforcing refusal on an operator attestation.

    The ONE record builder for every attestation that suppresses a refusal: ``tls_revocation_attested``
    (ADR 0173) on :meth:`RevocationHopGuard.enforce_construction` and ``check_inbound_revocation``, and
    ``tls_hop_attested`` (ADR 0092) on the MLLP-family ``InsecureHopGuard``. One builder, so the records
    cannot drift apart. The HTTP-family shipped-hop authority in ``transports.rest`` is the known
    exception: its public cells do not carry the attestation's reason, so it keeps its own line and
    names the connection in the same leading shape. Why the record names its connection, why the marker is lower-case, and why
    ``reason`` is a logging parameter are all stated once, on :func:`cleartext_acceptance_audit_sink`,
    and hold here unchanged."""
    log.warning(
        "%s on operator attestation — connection %s; %s (%s; reason: %s)",
        crossing,
        audit_connection_name(connection),
        detail,
        declaration,
        reason or "(none provided)",
    )


#: The instance posture in force during connector construction. Stamped by the construction gate
#: (``build_check_registry`` via :func:`active_hop_posture`) so a cell built inside that scope reads the
#: LOADED config's derived posture rather than guessing. ``None`` when unstamped (an embedding/test that
#: constructs a connector outside the gate, or a runner given no posture, which stamps ``None``). What a
#: cell then does is its own: the cleartext-hop guard judges the hop as enforcing (BACKLOG #4527), but
#: not every cell fails closed; at least ``RevocationHopGuard`` does nothing with no posture.
_ACTIVE_HOP_POSTURE: ContextVar[HopPosture | None] = ContextVar(
    "mf_active_hop_posture", default=None
)


@contextmanager
def active_hop_posture(posture: HopPosture | None) -> Iterator[None]:
    """Stamp ``posture`` as the active hop posture for the duration of the ``with`` block (#200).

    The construction gate wraps its connector-build loop in this so every cell built inside reads the
    same LOADED-config posture via :func:`current_hop_posture`. Reentrant/nesting-safe (contextvar
    token restore); ``None`` is a valid value (explicitly clears the posture)."""
    token = _ACTIVE_HOP_POSTURE.set(posture)
    try:
        yield
    finally:
        _ACTIVE_HOP_POSTURE.reset(token)


def current_hop_posture() -> HopPosture | None:
    """The posture stamped by the enclosing :func:`active_hop_posture`, or ``None`` when unstamped.

    A cell calls this at construction to key its :func:`insecure_hop_disposition` decision. ``None``
    means no posture was stamped for this build (an embedding/test). What a cell then does is its own,
    as :data:`_ACTIVE_HOP_POSTURE` says: not every cell fails closed."""
    return _ACTIVE_HOP_POSTURE.get()


def phi_read_hop_disposition(
    posture: HopPosture | None,
    *,
    serve_hop_secure: bool,
    audited_opt_out: bool,
) -> HopDisposition:
    """Decide whether the API may emit PHI over its own **serve hop** (#200 residual, ADR 0092 — PURE).

    The data-path analogue of :func:`insecure_hop_disposition` for the API's PHI-read RESPONSE path
    (raw view / attachment download / summary). A production-PHI instance whose API serve hop is NOT
    proven secure — not loopback, no operator certificate, not a declared TLS-terminating proxy — REFUSES to
    put PHI on that hop rather than emitting it over a hop not proven secure. Reuses the ONE authority so the API decides
    identically to the transport cells, and the production-PHI clamp (``audited_opt_out``, supplied
    already clamped by the caller) stays the single authority for the global escape.

    ``posture is None`` (an embedding / test outside the construction gate, where no enforcement level
    was ever stamped) → :attr:`~HopDisposition.ALLOW` — byte-identical to the pre-residual behaviour,
    so the loopback/dev default and every embedding are untouched. A ``serve_hop_secure`` hop is modelled as the
    authority's on-box carve-out (``is_loopback_hop``): a loopback / TLS / proxy-terminated serve hop is
    not an insecure network exposure, so PHI may cross (the serve-start exposed-gate already vetted it).
    There is no per-hop attestation for the API serve hop — the serve gate's proxy/TLS declarations are
    what prove it secure — so ``hop_attested`` is always ``False`` here.

    **ADR 0153 left this cell keyed on the data label; BACKLOG #1279 removed the label.** 0153's
    reasoning for the carve-out stands and is recorded here rather than deleted: the API serve hop is
    not a connection, so it has nowhere to carry a per-hop ``cleartext_accepted`` declaration, and
    refusing outright would create a deviation the loosening registry cannot express. What that
    reasoning bought was a ``not is_phi`` ALLOW arm, and with every instance carrying patient data
    there is no longer an instance for it to fire on. So the arm is gone and the escape below is what
    remains — ``MEFOR_ALLOW_INSECURE_TLS``, already clamped inert by the caller under ``enforce`` and
    honoured only at ``[security].enforcement = warn``.

    **The ``posture is None`` arm stays and is now the only unconditional ALLOW.** It covers an
    embedding or test that declared no posture at all, where the serve gate never ran to vet the hop.
    A ``[security]``-level declaration for this cell remains the recorded follow-up, and removing the
    data label makes it load-bearing rather than optional: under ``enforce`` an unproven serve hop now
    has no per-cell way to say yes."""
    if posture is None:
        return HopDisposition.ALLOW
    return insecure_hop_disposition(
        enforcing=posture.enforcing,
        is_loopback_hop=serve_hop_secure,
        hop_attested=False,
        # The global escape keeps its arm HERE (same scope carve-out): it is the only expressible
        # relaxation this non-connection cell has. Byte-identical to the pre-0153 arm 4 — WARN, ahead
        # of the enforcing REFUSE — because arm 3 of the new precedence sits in exactly that slot.
        cleartext_accepted=audited_opt_out,
    )


# --- posture-keyed OUTBOUND revocation-hop refusal (#201, ADR 0078 amendment) ------------------
#
# ADR 0078 ENFORCED the "no in-engine OCSP/CRL — refuse an unproven off-loopback in-process [api] TLS
# bind" posture for the LISTENER (in_process_tls_revocation_refused, wired in _serve). The identical
# blind spot exists on every OUTBOUND connector that VERIFIES a downstream server cert over stdlib ssl
# (MLLP-over-TLS, REST/SOAP/FHIR https, the asyncpg store hop): the chain is validated (+ strict RFC
# 5280 via harden_verify_flags) but a REVOKED-but-unexpired peer cert is still accepted — Python's ssl
# has no OCSP/CRL fetch and the engine deliberately attempts none (offline-by-default, CLAUDE.md §2).
# So a verified outbound hop that is off-loopback, PHI, and production is REFUSED at construction
# (`messagefoundry check`, dry-run, reload, and the live build when `serve` starts) unless the hop's
# own context checks a CRL or the operator attests a revocation-checking PKI for that connection with
# `tls_revocation_attested`. A loopback hop is never refused. The blanket
# `MEFOR_TLS_REVOCATION_ATTESTED` env (ADR 0078's listener opt-out) crosses only a non-enforcing
# instance (BACKLOG #299).
#
# COMPOSES with #200 (ADR 0092): #200 refuses the CLEARTEXT / verify-off hop, so revocation only matters
# on a VERIFYING hop — the two gates key on disjoint conditions and never double-refuse the same hop.


def revocation_hop_disposition(
    *,
    enforcing: bool,
    is_loopback_hop: bool,
    attested: bool,
    crl_checked: bool = False,
    blanket_attested: bool = False,
) -> HopDisposition:
    """Decide what to do with a VERIFYING outbound TLS hop that does no revocation checking (#201 — PURE).

    The outbound sibling of :func:`in_process_tls_revocation_refused`, reusing the :class:`HopDisposition`
    gradient of :func:`insecure_hop_disposition` so the outbound connectors decide identically. Explicit
    early-return precedence:

    #. ``is_loopback_hop`` → :attr:`~HopDisposition.ALLOW` — an on-box hop is not a network exposure, and
       a revoked cert on the local box is not the threat this gate addresses.
    #. ``crl_checked`` → :attr:`~HopDisposition.ALLOW` — **this hop's own context** checks revocation
       (BACKLOG #299): a CRL is loaded and ``VERIFY_CRL_CHECK_LEAF`` is set on the very
       :class:`ssl.SSLContext` the handshake uses, so the gap this gate exists for is closed in-engine
       rather than declared away. The caller derives it from that context (see
       :meth:`RevocationHopGuard.capture`), never from the presence of a ``[tls].crl_file`` setting: a
       configured CRL that a given hop's handshake never consults must not silence that hop's guard.
       A CRL on a context that skips time validity (:func:`skips_validity_period`) is accepted past
       ``nextUpdate``, so ``capture`` passes False for one (vault BACKLOG #5086). This function does
       not read the context: a caller that derives the flag itself carries the rule only if it
       reads :func:`crl_credited`, as the Vault and proxy legs in ``transports/strict_requests.py``
       do (vault BACKLOG #4912). Nothing here can make a new caller do so.
    #. ``attested`` → :attr:`~HopDisposition.ALLOW` — the operator attests a revocation-checking PKI backs
       **this hop**, per-connection (``tls_revocation_attested``).
    #. ``enforcing`` → :attr:`~HopDisposition.REFUSE` — an enforcing hop with unchecked revocation.
    #. ``blanket_attested`` → :attr:`~HopDisposition.ALLOW` — see the clamp below.
    #. else (non-enforcing — the WARN posture) → :attr:`~HopDisposition.WARN`.

    **``blanket_attested`` sits BELOW the enforcing REFUSE, and that ordering is BACKLOG #299's
    attestation clamp.** The two attestations used to be OR'd into one ``attested`` argument, so a single
    process-wide ``MEFOR_TLS_REVOCATION_ATTESTED=1`` returned ALLOW for **every** verifying outbound hop
    in the instance — one environment variable, set once, defeating an enforcing posture on hops the
    operator never enumerated. A per-connection ``tls_revocation_attested`` is a claim about one named
    hop that a reviewer can check against that hop's PKI; the env is a claim about all of them at once,
    and it is that unreviewable shape the clamp removes. Under a non-enforcing posture the env still
    ALLOWs, byte-identical to the pre-clamp behaviour, so nothing outside an enforcing posture moves.

    A ``not is_phi`` ALLOW arm sat fourth until BACKLOG #1279. Every instance carries patient data now,
    so it could no longer fire and its removal leaves the remaining relaxations as the whole set. A
    ``proxy_proven`` ALLOW arm, for revocation proven by a declared revocation-checking egress
    terminator, sat between ``crl_checked`` and ``attested`` until BACKLOG #3514 item 5: no engine call
    site ever set it True, so it never fired outside tests.

    Unlike :func:`insecure_hop_disposition` this carries NO global-escape (``audited_opt_out``) arm — the
    only relaxations an ENFORCING hop has are the on-box carve-out, an in-engine CRL check and a
    per-connection attestation. This never turns verification off
    (the caller has already built a verifying context) — it only decides whether the
    *unchecked-revocation* property of that verified hop is tolerable, so it composes with (never
    weakens) the #200 cleartext/verify-off refusals."""
    if is_loopback_hop:
        return HopDisposition.ALLOW
    if crl_checked:
        return HopDisposition.ALLOW
    if attested:
        return HopDisposition.ALLOW
    if enforcing:
        # The clamp: a blanket env attestation does NOT reach this arm. Only the per-connection
        # attestation above or a real in-engine CRL check crosses an enforcing hop.
        return HopDisposition.REFUSE
    if blanket_attested:
        return HopDisposition.ALLOW
    return HopDisposition.WARN


#: How a refusal names the per-connection hop attestation (ADR 0092, owner ruling 2026-09-24): the flag
#: with its mandatory reason. One spelling, so every refusal a declaration can clear offers the same
#: lever. Its surface is the declaration (``inbound()``, ``outbound()``, the lookups, a top-level
#: ``connections.toml`` key), never a transport setting, which the loader refuses.
HOP_ATTESTATION_LEVER = "tls_hop_attested=true with a tls_hop_attested_reason"

#: The remedy the credential-bearing token-endpoint refusals share (OAuth2, HTTP Digest, SMART).
#: It offered the hop attestation and a ``cleartext_accepted`` declaration as well until vault
#: BACKLOG #3533 item 4 (owner ruling 2026-10-26): neither lets a credential cross cleartext http
#: off this machine now, so the refusal names the one lever that does.
CREDENTIAL_HOP_WAYS_ACROSS = (
    "use https; neither tls_hop_attested nor cleartext_accepted lets a credential cross "
    "cleartext http off this machine"
)


#: The remediation sentence for a hop that IS a connection, which is most of them. Named so a
#: non-connection hop can substitute its own via :attr:`RevocationHopGuard.ways_across` rather than
#: inheriting levers it cannot use (BACKLOG #1498). Deliberately **not** annotated with how many
#: hops consume it: that is the hardened-count liability SDS-3.6 names, and this very change moved
#: four documents off such a count. Find the consumers by symbol.
#:
#: It offered a third lever until BACKLOG #2987 (#2977 item 9): terminate at a revocation-checking
#: egress proxy. No call site ever declared such a proxy, so routing egress through one never changed
#: the decision, and the refusal named a remedy the operator could not perform (SDS-3.7).
_CONNECTION_WAYS_ACROSS = (
    "Configure [tls].crl_file so the engine checks a CRL on this hop, or set "
    "tls_revocation_attested=true with a tls_revocation_attested_reason on this connection."
)

#: What a revocation record says the hop lacks, on a hop that keeps the validity-period check.
_NO_REVOCATION_CHECK = (
    "the peer certificate is verified but NO certificate revocation checking (OCSP/CRL) is "
    "performed — stdlib ssl has none (ASVS 12.1.4, ADR 0078)."
)

#: The same, on a hop that skips it (:attr:`RevocationHopGuard.expiry_relaxed`). A CRL that reaches
#: such a hop still refuses a leaf certificate it lists at the handshake, so "NO revocation
#: checking" would say less was checked than was; what the hop lacks is a check the guard credits.
_EXPIRY_RELAXED_NO_CHECK = (
    "the peer certificate chain's signatures are verified, but at least the validity periods of the "
    "peer certificate, the intermediates and the trust anchor are not (tls_allow_expired), "
    "and the hop has no revocation check the guard credits: stdlib ssl has no OCSP, and a CRL, "
    "where one reaches this hop, is read without its own validity window (ASVS 12.1.4, ADR 0173 "
    "section 13)."
)

#: The attested crossing's lead on such a hop, for the same reason.
_EXPIRY_RELAXED_CROSSING = (
    "verified TLS hop that skips validity-period checks crossed without a revocation check the "
    "guard credits"
)

#: What a revocation record says on a hop whose context does not verify the peer
#: (:attr:`CrlNoCredit.PEER_NOT_VERIFIED`). It does not call the peer certificate verified.
_PEER_NOT_VERIFIED_NO_CHECK = (
    "this hop's TLS context does not verify the peer (verify_mode is CERT_NONE), and the guard "
    "credits no revocation check on such a context (ASVS 12.1.4, ADR 0173)."
)

#: The attested crossing's lead on such a hop.
_PEER_NOT_VERIFIED_CROSSING = (
    "TLS hop whose context does not verify the peer crossed without a revocation check the guard "
    "credits"
)

#: The attested crossing's lead on any other hop.
_NO_CHECK_CROSSING = "verified TLS hop crossed without certificate revocation checking"

#: Each record's wording by :attr:`RevocationHopGuard.no_credit`; a reason absent here takes the
#: plain wording. One table per output, all keyed on that one value (vault BACKLOG #4912).
_NO_CHECK_LEAD: dict[CrlNoCredit | None, str] = {
    CrlNoCredit.PEER_NOT_VERIFIED: _PEER_NOT_VERIFIED_NO_CHECK,
    CrlNoCredit.EXPIRY_RELAXED: _EXPIRY_RELAXED_NO_CHECK,
}
_CROSSING_LEAD: dict[CrlNoCredit | None, str] = {
    CrlNoCredit.PEER_NOT_VERIFIED: _PEER_NOT_VERIFIED_CROSSING,
    CrlNoCredit.EXPIRY_RELAXED: _EXPIRY_RELAXED_CROSSING,
}
_DEFAULT_WAYS_ACROSS: dict[CrlNoCredit | None, str] = {
    CrlNoCredit.PEER_NOT_VERIFIED: PEER_NOT_VERIFIED_WAYS_ACROSS,
    CrlNoCredit.EXPIRY_RELAXED: EXPIRY_RELAXED_WAYS_ACROSS,
}

#: The word a caller's ``cell`` or ``description`` uses to call its hop verified, as in "(verified
#: TLS, ...)" or "over verified https". On a hop whose context does not verify the peer the guard
#: drops it from both before either is written into the refusal, the WARNING or the crossing line
#: that :meth:`RevocationHopGuard.enforce_construction` writes (vault BACKLOG #4912). Every
#: whole word "verified" goes: with the whitespace after it, or, where punctuation follows it, as
#: in "verified," or "verified)", with the whitespace before it. A caller that writes its own
#: record, as the AI broker does, reads :attr:`RevocationHopGuard.stated_cell` for its cell and
#: words the rest itself. The word boundary keeps "unverified" whole, but a negation written as
#: two words, such as "not verified", loses its second word. No shipped caller writes one, and
#: nothing checks that a new caller does not.
_VERIFIED_CLAIM = re.compile(r"\s*\bverified\b(?=[^\w\s])|\bverified\b\s*", re.IGNORECASE)


#: The attestation setting a revocation record names for a hop that is a connection.
_CONNECTION_ATTESTATION = "tls_revocation_attested"


@dataclass(frozen=True, slots=True)
class RevocationHopGuard:
    """A captured revocation-refusal decision for one VERIFYING outbound TLS hop (#201, ADR 0078 amend).

    The revocation twin of the transports' cleartext :class:`InsecureHopGuard`. Built once at connector
    construction via :meth:`capture`, which snapshots the active hop posture
    (:func:`current_hop_posture`) and reads the blanket ``MEFOR_TLS_REVOCATION_ATTESTED`` env into its
    own field, apart from the per-connection attestation (BACKLOG #299).
    :meth:`enforce_construction` is the ENFORCED gate. It fires wherever
    the derived posture is stamped, and refuses a production-PHI verified-but-unrevoked hop
    off-loopback there: inside ``build_check`` (``messagefoundry check`` / dry-run / reload), and in
    the runner's live builds when ``serve`` starts the graph, which stamp the same posture. So a first
    ``serve`` start refuses a hop at its own build (measured for BACKLOG #2193; ``docs/CONNECTIONS.md``
    says what each refusal stops). It **no-ops when the posture is unstamped** (``None``, such as a
    direct test build or an embedding that stamps none)."""

    host: str
    cell: str
    description: str
    attested: bool
    posture: HopPosture | None
    #: Whether the blanket ``MEFOR_TLS_REVOCATION_ATTESTED`` env was set when this hop was captured.
    #: Held SEPARATELY from the per-connection ``attested`` (BACKLOG #299) — folding the two into one
    #: field is exactly what let one env var cross every enforcing hop in the instance.
    blanket_attested: bool = False
    #: Whether this hop's OWN context checks a CRL that is a real revocation check: the context
    #: gets no reason against it from :func:`crl_no_credit`, whose docstring states the conditions,
    #: and the caller did not pass ``expiry_relaxed=True``. Derived in :meth:`capture`, never from a
    #: global setting. It is the one field that decides both the disposition's CRL arm and whether
    #: the attested crossing is logged (vault BACKLOG #5086, owner ruling 2026-11-03). Find its
    #: readers by symbol; at least :meth:`enforce_construction`, the AI broker and the
    #: ``messagefoundry verify`` report read it.
    crl_checked: bool = False
    #: Whether this hop skips the validity-period check: the caller passed ``expiry_relaxed=True``
    #: (``tls_allow_expired``), or the context handed to :meth:`capture` skips it. Descriptive only.
    #: The record's wording reads it through :attr:`no_credit`. No disposition reads it, since
    #: :attr:`crl_checked` is already False wherever it is True.
    expiry_relaxed: bool = False
    #: Whether the context handed to :meth:`capture` does not verify the peer
    #: (:attr:`CrlNoCredit.PEER_NOT_VERIFIED`, :func:`crl_no_credit`). Descriptive only, like
    #: :attr:`expiry_relaxed`, and it outranks that field in :attr:`no_credit`. Where it is True the
    #: guard's own words do not call the peer certificate verified, and :attr:`stated_cell` and
    #: :attr:`stated_description` drop the word "verified" from the caller's, by the rule
    #: :data:`_VERIFIED_CLAIM` states (vault BACKLOG #4912).
    peer_not_verified: bool = False
    #: This hop's OWN remediation sentence, for a hop the connection-shaped default does not fit
    #: (BACKLOG #1498). That is not only a hop outside a connection: a connection hop whose CRL
    #: cannot cross passes one too, as the REST destination and the token hop do behind an ECH
    #: sidecar with ``ECH_HOP_WAYS_ACROSS`` (vault BACKLOG #4912). The default names
    #: ``[tls].crl_file`` and a connection's ``tls_revocation_attested`` — **the connection flag is
    #: inapplicable to every non-connection hop that passes this field, and ``[tls].crl_file`` to
    #: most of them**. At least the IdP, the syslog forwarder and the store each load their own
    #: CRL setting and resolve no ``[tls]`` anchor, so ``[tls].crl_file``
    #: never reaches their contexts, and there is no connection to carry the flag; check any new one
    #: before relying on this. Telling such an operator to set one of them is a refusal whose remedy
    #: cannot be performed, which is the SDS-3.7 false-premise defect wearing a helpful voice. A
    #: non-connection hop passes the setting that actually closes its own gate. Not every
    #: non-connection hop is outside ``[tls]``: the alerts SMTP sink and the security notifier
    #: resolve the policy their caller hands them, so ``[tls].crl_file`` does reach their contexts
    #: on a verifying, non-loopback hop where a caller handed one. Their login is guarded (BACKLOG
    #: #2193), by ``alert_sinks._refuse_alert_smtp_revocation``, which passes its own sentence
    #: naming ``[tls].crl_file`` and the ``[alerts]`` pair, and with no policy handed a sentence
    #: saying the file does not reach the hop (BACKLOG #5527); the alert webhook's guard,
    #: ``alert_sinks._refuse_webhook_revocation``, passes one naming its ``[alerts]`` pair only.
    #: The field is not always what the caller passed: :meth:`capture` fills a ``None`` from
    #: :attr:`no_credit`, with :data:`PEER_NOT_VERIFIED_WAYS_ACROSS` or :data:`EXPIRY_RELAXED_WAYS_ACROSS`
    #: (vault BACKLOG #5089, #5086 and #4912).
    ways_across: str | None = None
    #: The connection's ``tls_revocation_attested_reason`` (ADR 0173), recorded in the audit line
    #: :meth:`enforce_construction` logs when ``attested`` suppresses a would-be refusal. ``None`` for
    #: a hop that carries no per-connection attestation.
    attested_reason: str | None = None
    #: The declaring connection's name, recorded in the same audit line so an auditor can trace the
    #: crossing to the declaration to fix. ``None`` for a hop that is not a connection.
    connection: str | None = None
    #: The setting the same audit line names as the attestation. The default is a connection's flag;
    #: a hop attested through another setting passes its name, or the record points an auditor at a
    #: setting the operator never set.
    declaration: str = _CONNECTION_ATTESTATION

    @classmethod
    def capture(
        cls,
        *,
        host: str,
        cell: str,
        description: str,
        attested: bool,
        context: ssl.SSLContext | None = None,
        posture: HopPosture | None = None,
        ways_across: str | None = None,
        attested_reason: str | None = None,
        connection: str | None,
        declaration: str = _CONNECTION_ATTESTATION,
        expiry_relaxed: bool = False,
    ) -> RevocationHopGuard:
        """Snapshot the decision inputs + the active hop posture for a verifying outbound TLS hop.

        ``attested`` is the per-connection ``tls_revocation_attested`` flag. The blanket
        ``MEFOR_TLS_REVOCATION_ATTESTED`` env is read here too but kept in its **own** field: it is a
        weaker claim and :func:`revocation_hop_disposition` ranks it below the enforcing refusal
        (BACKLOG #299). ``cell`` is a short PHI-free label of the crossing; ``description`` explains the
        hop (scheme/host only — never a credential or a body).

        ``context`` is the :class:`ssl.SSLContext` this hop's handshake will actually use. When supplied,
        :func:`crl_no_credit` reads it, so a hop whose CRL was
        really loaded stops being refused while a sibling hop that never got one keeps its guard. Passing
        the context rather than a ``[tls].crl_file`` boolean is what makes the CRL relaxation per-hop:
        one instance-wide setting must never silence a hop whose handshake does not consult it.

        ``posture`` is for a hop built **outside** the construction gate, where
        :func:`current_hop_posture` is ``None`` and the caller holds the derived posture instead — the
        syslog forwarder and the OIDC IdP legs (BACKLOG #1498), the position ``auth/ldap.py`` and
        ``store/postgres.py`` are already in. Omitted or ``None`` reads the ambient posture, so every
        in-gate cell is byte-identical. **This parameter exists so those callers do not have to
        re-stamp the contextvar themselves:** ``active_hop_posture(None)`` *clears* an ambient posture
        rather than inheriting it, so the obvious hand-rolled wrapper is a live footgun for any hop
        that is sometimes in-gate and sometimes not.

        ``declaration`` is the setting :attr:`declaration` says it is; omitted, the record names a
        connection's flag.

        A hop is relaxed when the caller passes ``expiry_relaxed=True`` (``tls_allow_expired``,
        ADR 0173 §13) or the context it hands over skips validity-period checks
        (:func:`skips_validity_period`). Either one settles both halves of that rule unless the
        caller also passes a remedy. The hop earns no CRL credit: ``crl_checked`` is False whatever
        CRL the context loads, because the relaxation also skips the CRL's own validity window.
        And an omitted ``ways_across`` becomes :data:`EXPIRY_RELAXED_WAYS_ACROSS`, so the record
        does not offer the CRL it has just refused to credit. A ``ways_across`` the caller passes is
        used as given, so it can still name a CRL whose credit was dropped; nothing here refuses
        that. That text names a connection's flags, so a hop that is not a connection and hands over
        such a context must pass its own sentence (BACKLOG #1498). A context that does not verify
        the peer outranks the relaxation: the hop earns no CRL credit, and an omitted
        ``ways_across`` becomes :data:`PEER_NOT_VERIFIED_WAYS_ACROSS` instead (vault BACKLOG #4912).
        :attr:`no_credit` holds the reason the record is worded from, and on such a hop the
        record drops the word "verified" from the caller's ``cell`` and ``description``
        (:attr:`stated_cell`).

        The flag can only take credit away, never grant it: on a context that skips the check, the
        CRL earns nothing with or without the flag (vault BACKLOG #5086, which closes the no-flag
        case #5089 left open). A caller that knows its hop is relaxed still passes the flag with
        the context it dials with, as at least the MLLP destination, the DICOM SCU and FTPS do.
        ``tests/test_revocation_guard_census.py`` fails on a new site that reaches
        :func:`relax_verify_expiry` by name, and on a listed hop whose guard call drops the flag
        while handing over some other context, in at least the shapes its own controls pin. It
        reads call shapes by name, not what the code evaluates to, so some such call sites pass
        it; ADR 0173 §4.3's note of 2026-11-04 says what it reads."""
        expiry_relaxed = expiry_relaxed or (context is not None and skips_validity_period(context))
        no_credit = crl_no_credit(context)
        if expiry_relaxed and no_credit is not CrlNoCredit.PEER_NOT_VERIFIED:
            no_credit = CrlNoCredit.EXPIRY_RELAXED
        return cls(
            host=host,
            cell=cell,
            description=description,
            attested=attested,
            posture=posture if posture is not None else current_hop_posture(),
            blanket_attested=tls_revocation_attested(),
            crl_checked=no_credit is None,
            expiry_relaxed=expiry_relaxed,
            peer_not_verified=no_credit is CrlNoCredit.PEER_NOT_VERIFIED,
            ways_across=(
                _DEFAULT_WAYS_ACROSS.get(no_credit) if ways_across is None else ways_across
            ),
            attested_reason=attested_reason,
            connection=connection,
            declaration=declaration,
        )

    def __post_init__(self) -> None:
        # A guard built or replaced directly, not through capture(), has no context to read, so
        # crl_no_credit is not asked here. This refuses only the two contradictions the fields
        # themselves show: crl_checked with expiry_relaxed (vault BACKLOG #5086), and crl_checked
        # with peer_not_verified (vault BACKLOG #4912). A direct build with crl_checked=True and
        # both of those False is accepted whatever its caller dials.
        if self.crl_checked and self.expiry_relaxed:
            raise ValueError("a guard on a hop that skips time validity cannot credit a CRL")
        if self.crl_checked and self.peer_not_verified:
            raise ValueError("a guard marked peer_not_verified cannot credit a CRL")

    @property
    def no_credit(self) -> CrlNoCredit | None:
        """Why this hop's CRL earns no credit, or ``None`` when :attr:`crl_checked` credits one.

        The one value the guard's own words are chosen from: :meth:`_detail` (the refusal and the
        WARNING), :attr:`crossing_lead`, and the remedy :meth:`capture` fills in (vault BACKLOG
        #4912)."""
        if self.peer_not_verified:
            return CrlNoCredit.PEER_NOT_VERIFIED
        if self.expiry_relaxed:
            return CrlNoCredit.EXPIRY_RELAXED
        return None if self.crl_checked else CrlNoCredit.NO_CRL

    def _as_stated(self, text: str) -> str:
        return _VERIFIED_CLAIM.sub("", text) if self.peer_not_verified else text

    @property
    def stated_cell(self) -> str:
        """:attr:`cell` as the record writes it: with the word "verified" removed where
        :attr:`peer_not_verified` is True, by the rule :data:`_VERIFIED_CLAIM` states, else
        unchanged."""
        return self._as_stated(self.cell)

    @property
    def stated_description(self) -> str:
        """:attr:`description` as the record writes it, by the rule :attr:`stated_cell` states."""
        return self._as_stated(self.description)

    @property
    def crossing_lead(self) -> str:
        """The attested crossing line's lead, chosen by :attr:`no_credit`. A caller that logs its
        own crossing, as the AI broker does, reads it here (vault BACKLOG #4912)."""
        return _CROSSING_LEAD.get(self.no_credit, _NO_CHECK_CROSSING)

    def disposition(self) -> HopDisposition | None:
        """What :meth:`enforce_construction` would do, without logging, auditing or raising.

        ``None`` when the posture is unstamped, where that method no-ops. For a report such as
        ``messagefoundry verify`` (BACKLOG #1923), which must say what the engine would decide
        without adding the engine's log lines to its own output."""
        return None if self.posture is None else self._disposition(self.posture)

    def _disposition(self, posture: HopPosture) -> HopDisposition:
        return revocation_hop_disposition(
            enforcing=posture.enforcing,
            is_loopback_hop=is_loopback_hop_host(self.host),
            attested=self.attested,
            crl_checked=self.crl_checked,
            blanket_attested=self.blanket_attested,
        )

    def _detail(self) -> str:
        return (
            f"{self.stated_description} to {self.host}: "
            f"{_NO_CHECK_LEAD.get(self.no_credit, _NO_REVOCATION_CHECK)} "
            # `is not None`, never `or`: a hop with no lever at all passes "" to offer nothing, and a
            # falsy test would hand it back the connection-shaped advice this field exists to suppress.
            f"{_CONNECTION_WAYS_ACROSS if self.ways_across is None else self.ways_across} "
            # The env var is named WITHOUT `=1`. CredentialScrubFilter keys on NAME=VALUE and rewrote
            # the value to <redacted> here, so the WARN arm rendered its own remediation garbled
            # (BACKLOG #1498). Naming the setting rather than the value is immune and reads the same.
            f"Under an enforcing posture a blanket {TLS_REVOCATION_ATTESTED_ENV} no longer suffices "
            "(BACKLOG #299) — it cannot say which hop's PKI was reviewed."
        )

    def enforce_construction(self) -> None:
        """The ENFORCED construction gate: raise :class:`InsecureHopRefused` on a production-PHI
        verified-but-unrevoked hop off-loopback, loud-log (+audit the attestation) on a warned hop, allow
        the rest. No-op when the posture is unstamped (``None``); see the class docstring for where
        it is stamped."""
        posture = self.posture
        if posture is None:
            return
        disposition = self._disposition(posture)
        # Audit an attestation that SUPPRESSED a would-be production-PHI refusal: the operator should
        # see the hop crossed with no revocation check, on their attestation. A hop whose CRL is a
        # real check crossed on that check, so this line would be a false record there and it is
        # excluded. `crl_checked` is the one field the disposition read too, so a hop that skips time
        # validity, which it leaves False whether the caller passed `expiry_relaxed` or only handed
        # over such a context, keeps this line (vault BACKLOG #5086). At least FTPS
        # (_guard_ftps_revocation), MLLP and the DICOM SCU pass `expiry_relaxed=True` on a
        # tls_allow_expired hop, and the REST (off an ECH hop), SOAP and FHIR destinations pass it
        # with no context there (ADR 0173 §4.3 and §13). Those hops cross on the attestation and keep the line for that
        # reason.
        # blanket_attested is not here: under an enforcing posture it can no longer produce an ALLOW
        # (BACKLOG #299), and under a non-enforcing one `posture.enforcing` already excludes the line.
        if (
            disposition is HopDisposition.ALLOW
            and self.attested
            and posture.enforcing
            and not is_loopback_hop_host(self.host)
            and not self.crl_checked
        ):
            log_attested_crossing(
                logger,
                crossing=self.crossing_lead,
                connection=self.connection,
                detail=f"{self.stated_cell}: {self._detail()}",
                reason=self.attested_reason,
                declaration=self.declaration,
            )
        enforce_insecure_hop(
            disposition, message=self._detail(), cell=self.stated_cell, connection=self.connection
        )


# --- pinned internal-CA trust anchor (#190, ADR 0093) ------------------------------------------
#
# An outbound connector that verifies a downstream *server* certificate anchors trust in the OS trust
# store by default (``ssl.create_default_context()`` → ``load_default_certs``). A hospital estate whose
# internal endpoints present certs from a PRIVATE / internal CA that is NOT in the box-global OS store
# then cannot verify that hop without either installing the CA box-wide or naming a per-connection
# ``tls_ca_file``. This is the shared, opt-in ``[tls]`` fallback: a single internal CA PEM the operator
# pins once, applied to internal outbound hops so they verify against the org PKI. It is a CLIENT
# trust-anchor policy (which roots verify the peer) — it NEVER disables verification, so it composes
# with (never weakens) the existing fail-closed no-CA / verify-off / cleartext-hop refusals. The exact
# ``create_default_context(cafile=...)`` template already used for the syslog forwarder's
# ``forward_tls_ca_file`` (ADR 0080): a pinned CA loads ONLY that anchor, not the public bundle.

#: How the ``[tls].internal_ca_file`` anchor composes with the OS default roots for an internal hop.
#: ``system`` (default) — unchanged; verify against the OS trust store, byte-identical to before this
#: seam. ``augment`` — trust the OS roots AND the internal CA (a mixed public + private estate).
#: ``pinned`` — trust ONLY the internal CA, not the public bundle (a fully-private estate; the
#: strictest posture, matching ``forward_tls_ca_file``).
TrustAnchorMode = Literal["system", "augment", "pinned"]


@dataclass(frozen=True, slots=True)
class TrustAnchorPolicy:
    """The instance-wide ``[tls]`` client trust-anchor policy (#190, ADR 0093).

    ``internal_ca_file`` is a PEM path (NOT a secret) to the org's internal CA; ``mode`` selects how it
    composes with the OS default roots for an internal hop (:data:`TrustAnchorMode`). The default
    (``internal_ca_file=None``, ``mode="system"``) is a no-op — every hop verifies against the OS trust
    store exactly as before, so a config with no ``[tls]`` block is byte-identical. Threaded from
    ``[tls]`` onto each :class:`~messagefoundry.config.models.Destination`, and onto each
    :class:`~messagefoundry.config.models.Source` for the FTPS poll (vault BACKLOG #2370), so a
    connector's client-verify context resolves the same anchor at both ``build_check`` and live
    construction. Those are not its only receivers. It also reaches at least the
    ``FhirLookupExecutor`` (``transports/fhir.py``, built by ``pipeline/wiring_runner.py``, #1180),
    the alerts SMTP sink (``pipeline/alert_sinks.py``) and its test send (``api/app.py``), the
    security notifier (``pipeline/security_notify.py``), and the engine AI broker
    (``transports/ai_broker.py``, which the ``POST /ai/chat`` route in ``api/app.py`` hands it,
    BACKLOG #5527), each through :func:`resolve_trust_anchor`."""

    internal_ca_file: str | None = None
    mode: TrustAnchorMode = "system"
    #: ``[tls].crl_file``: a PEM file of CRLs applied to the OUTBOUND hops this policy
    #: reaches (BACKLOG #299), and to the inbound FTPS poller, which dials out (BACKLOG #2370).
    #: Independent of ``mode``: revocation is orthogonal to which roots anchor the hop, so a
    #: ``system``-mode instance can still check a CRL. Loopback hops are exempt, matching the
    #: exemption ``internal_ca_file`` already has and the revocation guard's own on-box ALLOW arm.
    crl_file: str | None = None
    #: ``[tls].crl_check_chain`` (vault BACKLOG #5511): check ``crl_file`` against the peer's whole
    #: chain, not only its leaf. :func:`build_verifying_client_context` says which hops honour it.
    crl_check_chain: bool = False


@dataclass(frozen=True, slots=True)
class TrustAnchor:
    """A resolved client-side trust anchor for verifying a peer *server* cert on one outbound hop.

    ``cafile`` is the CA PEM to load (or ``None`` to load none explicitly); ``load_system_roots`` is
    whether the OS default roots are also trusted. The two combinations the modes produce:

    * ``load_system_roots=True, cafile=None`` — the OS trust store only (``system`` mode / a loopback
      hop / no internal CA) — byte-identical to today's ``create_default_context()``.
    * ``load_system_roots=True, cafile=<path>`` — OS roots **plus** the internal CA (``augment``).
    * ``load_system_roots=False, cafile=<path>`` — **only** that CA, no public bundle (``pinned``, or a
      connection that named its own ``tls_ca_file`` — the historical ``create_default_context(cafile=…)``
      single-anchor behaviour).

    ``load_system_roots=False`` is only ever paired with a non-``None`` ``cafile`` by
    :func:`resolve_trust_anchor` (there is always something to anchor to), so a verifying context is
    never left with an empty trust store."""

    cafile: str | None
    load_system_roots: bool
    #: A CRL to load onto this hop's context, turning on ``VERIFY_CRL_CHECK_LEAF`` (BACKLOG #299),
    #: or with :attr:`crl_check_chain` the whole-chain check.
    #: ``None`` — no revocation checking on this hop, the pre-#299 behaviour. Resolved per hop by
    #: :func:`resolve_trust_anchor`, so a loopback hop carries ``None`` even when the instance
    #: configures one.
    crl_file: str | None = None
    #: Where ``cafile`` came from, for a refusal to name: ``[tls].internal_ca_file``, or a
    #: connection's ``tls_ca_file`` with its name (vault BACKLOG #2370). Not part of equality.
    cafile_setting: str | None = field(default=None, compare=False)
    #: Whether ``crl_file`` is checked against the peer's whole chain (``[tls].crl_check_chain``,
    #: vault BACKLOG #5511) rather than its leaf. True only beside a ``crl_file``, which
    #: construction checks. Last, so a positional construction binds what it did before.
    crl_check_chain: bool = False

    def __post_init__(self) -> None:
        if self.crl_check_chain and self.crl_file is None:
            raise ValueError("a trust anchor with crl_check_chain needs a crl_file to check")

    @property
    def narrows(self) -> bool:
        """Whether this anchor changes anything about how this hop verifies its peer.

        The one predicate a caller needs. An anchor that names neither a CA nor a CRL resolves to the
        plain OS trust store, which is what every hop had before an anchor was resolvable at all.
        Callers that must choose between a shared, unanchored client and a per-connection one read THIS
        rather than spelling out the test, so the five HTTP-family call sites cannot drift apart.

        **A CRL counts (BACKLOG #299), and it has to.** Those five call sites reuse a shared
        opener whenever the anchor does not narrow. That opener is built with no anchor, so a CRL
        could never reach it — a hop that answered "nothing to narrow" here would silently keep the
        unrevoked shared opener while its guard was told revocation was checked. Widening this
        predicate is what routes such a hop onto its own opener, with its own context, carrying its
        own CRL."""
        return self.cafile is not None or self.crl_file is not None


#: The anchor a hop that configures nothing resolves to: the OS trust store, no private CA. The
#: default for every ``trust_anchor`` parameter, so "no anchor" and "an anchor that narrows nothing"
#: are ONE value rather than two spellings of it (``None`` used to be a second).
SYSTEM_TRUST_ANCHOR = TrustAnchor(cafile=None, load_system_roots=True)


def resolve_trust_anchor(
    *,
    connection_ca_file: str | None,
    host: str,
    policy: TrustAnchorPolicy,
    connection: str | None = None,
    setting: str = "tls_ca_file",
) -> TrustAnchor:
    """Resolve the client trust anchor for an outbound hop to ``host`` (#190, ADR 0093 — PURE).

    ``connection`` and ``setting`` name where ``connection_ca_file`` came from, for a refusal of
    an unreadable file (vault BACKLOG #2370). They choose nothing.

    Precedence (load-bearing):

    #. A connection that names its **own** ``connection_ca_file`` (its ``tls_ca_file``) WINS verbatim —
       trust ONLY that CA, never overridden by the instance policy (its explicit per-connection pin is
       authoritative; byte-identical to today's ``create_default_context(cafile=…)``).
    #. Else, a **loopback** hop (:func:`is_loopback_hop_host`), the ``system`` mode, or an unset
       ``internal_ca_file`` → the OS trust store only (unchanged — the internal CA is for verifying
       *internal network* peers, and an on-box hop needs no org-PKI anchor).
    #. Else (a non-loopback internal hop with an internal CA and ``augment``/``pinned``): ``pinned`` →
       ONLY the internal CA (no public bundle); ``augment`` → the OS roots plus the internal CA.

    ``policy.crl_file`` rides along on **every** non-loopback arm, including the per-connection-CA arm
    and the ``system`` default (BACKLOG #299). Revocation is orthogonal to which roots anchor the hop:
    a connection that pins its own CA still wants its issuer's CRL checked, and an instance that pins
    no CA at all still wants revocation on its public-CA hops. A **loopback** hop gets ``None`` — the
    same exemption ``internal_ca_file`` has, for the stronger reason that ``VERIFY_CRL_CHECK_LEAF``
    refuses a peer whose issuer has no CRL in the store, so applying an org CRL to an on-box peer from a
    different local PKI would break traffic the revocation guard already treats as safe.

    This only chooses WHICH roots verify the peer and WHETHER a CRL is consulted — it never turns
    verification off — so it composes with the connectors' fail-closed no-CA / ``tls_verify=false`` /
    cleartext-hop refusals rather than weakening them."""
    # Loopback is exempt from BOTH the internal anchor and the CRL; resolved once so the arms below
    # cannot disagree about it.
    crl = None if is_loopback_hop_host(host) else policy.crl_file
    chain = policy.crl_check_chain and crl is not None
    if connection_ca_file is not None:
        # Per-connection pin wins verbatim (single-anchor, no OS roots — the historical behaviour).
        return TrustAnchor(
            cafile=connection_ca_file,
            load_system_roots=False,
            crl_file=crl,
            crl_check_chain=chain,
            cafile_setting=f"{setting} of connection {connection!r}" if connection else setting,
        )
    if policy.mode == "system" or policy.internal_ca_file is None or is_loopback_hop_host(host):
        # Unchanged trust store: OS roots only (byte-identical default / loopback exemption).
        return TrustAnchor(cafile=None, load_system_roots=True, crl_file=crl, crl_check_chain=chain)
    # pinned: ONLY the internal CA, the forward_tls_ca_file template. augment: OS roots + it.
    return TrustAnchor(
        cafile=policy.internal_ca_file,
        load_system_roots=policy.mode != "pinned",
        crl_file=crl,
        crl_check_chain=chain,
        cafile_setting="[tls].internal_ca_file",
    )


class CaFileUnreadable(OSError, ValueError):
    """A trust anchor's CA file could not be read, named by the setting that set it (BACKLOG #2370).

    Both bases on purpose. It was a bare ``FileNotFoundError`` before, so a caller catching
    ``OSError`` still catches it. The load seams surface a ``ValueError`` as a configuration
    refusal, so it now reads as one too, with the setting and connection in the text.

    It also covers a file that reads but holds no usable PEM, which ``ssl`` raises as an
    :class:`ssl.SSLError` (vault BACKLOG #2977 item 10)."""


@contextmanager
def _naming_the_ca_setting(anchor: TrustAnchor) -> Iterator[None]:
    """Turn an unloadable ``anchor.cafile`` into :class:`CaFileUnreadable` naming its setting.

    Two shapes get the one worded error: a file that cannot be read, and one that reads but holds
    no usable PEM. The second is an :class:`ssl.SSLError`, and it used to pass through raw, naming
    neither the setting nor the connection (vault BACKLOG #2977 item 10)."""
    try:
        yield
    except OSError as exc:
        # No path in the text, as the bare FileNotFoundError this replaces carried none: a
        # connection test returns this text to the caller and audits it. The setting tells the
        # operator where.
        #
        # A [tls].crl_file refusal on the same hop still names its file, and the two shapes are
        # kept by Manager decision (BACKLOG #3096 item 11). This CA setting is per connection. The
        # CRL file is the instance's one [tls] setting. Settings load and harden_crl_check refuse a
        # missing one by its setting, without its path (BACKLOG #5111), but harden_crl_check's other
        # refusals at hop build, on a file that is there, quote the path through crl_label. So the
        # CRL path can still reach a connection test's text. One rule for both is not decided here.
        setting = anchor.cafile_setting or "the CA file setting"
        if isinstance(exc, ssl.SSLError):
            # OpenSSL's text names no path. reason is None for some errors, such as a bad PEM body,
            # and absent on an SSLError built in Python.
            reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
            problem = f"OpenSSL could not load as PEM certificates: {reason}"
        else:
            problem = f"cannot be read: {exc.strerror or type(exc).__name__}"
        raise CaFileUnreadable(f"{setting} names a CA file that {problem}") from exc


#: The setting a hop's ``crl_file`` comes from on the outbound hops a trust anchor reaches. A CRL
#: refusal leads with it, and the own-CRL rule reads it to word its refusal for a server chain.
OUTBOUND_CRL_SETTING = "[tls].crl_file"


#: Why ``[tls].crl_check_chain`` is refused on a hop that trusts the OS roots: the one statement of
#: it (vault BACKLOG #5511). The refusal carries it. The docs/CONFIGURATION.md row and ADR 0173
#: section 15 summarise it, with the generic refusal's closing clause, so a change here changes
#: them too.
#: On a hop that trusts operator CAs alone the rule can be met: the operator chose the CAs,
#: :func:`_require_rooted_cas` refuses a certificate in the CA file that is no CA, and a CA file is
#: loaded whole, so the CA list holds each CA in it.
OS_ROOTS_CHAIN_CHECK_REASON = (
    "The whole-chain check makes the build ask [tls].crl_file for a CRL from every CA the hop "
    "loads. On the OS trust store that is every CA the store loads, dozens of public roots or "
    "more, and gathering a current CRL from each is not practical. The store can also hold "
    "certificates that are not CAs, which the CA list the engine reads leaves out, and that list "
    "leaves out a CA in a hashed CA directory (capath), as OpenSSL's default trust paths name on "
    "Linux, until a handshake has used it"
)

#: The generic refusal's closing clause. A hop that sends no TLS of its own to the partner (an
#: ECH sidecar connection, or an http url) is refused without it, since the remedies its refusal
#: names leave the partner unchecked.
_REFUSED_NOT_UNCHECKED = "So the setting is refused here rather than honoured unchecked"

#: The CA settings that give a hop operator CAs alone, named in the refusal itself, since
#: docs/CONFIGURATION.md does not ship in the wheel.
_OPERATOR_CA_SETTINGS = (
    "a CA setting of its own, such as a connection's own tls_ca_file (on a SMART or OAuth "
    "connection it also verifies the token server, so it holds that server's root too) or "
    "[alerts].email_tls_ca_file, or [tls].internal_ca_file with "
    '[tls].trust_anchor_mode = "pinned", which also takes the OS roots away from the other '
    "non-loopback hops that resolve their CA from [tls] with no CA file of their own"
)

#: What the CA file and the CRL file must then hold.
_OPERATOR_CA_FILE_RULE = (
    "The CA file must hold only CA certificates, each chaining through it to a self-signed root "
    "in it, and [tls].crl_file a CRL from each"
)

#: The other way out, named by both refusals. The setting is instance-wide.
_UNSET_CHAIN_CHECK = (
    "unset [tls].crl_check_chain, which also turns the whole-chain check off on the other hops"
)


def refuse_chain_check_on_os_roots(
    anchor: TrustAnchor,
    *,
    ech_sidecar: bool = False,
    cleartext: bool = False,
    connection_kind: str = "REST connection",
) -> None:
    """Refuse ``[tls].crl_check_chain`` on a hop that trusts the OS roots (vault BACKLOG #5511).

    It refuses at build, with a remedy, rather than leave the gap to a handshake. The reason is
    :data:`OS_ROOTS_CHAIN_CHECK_REASON`, stated there once.

    ``ech_sidecar`` and ``cleartext`` word it for a connection that makes no TLS connection to
    the partner of its own: a REST connection with an ``ech_sidecar``, where the sidecar makes
    it and the engine sends to the sidecar on a plain loopback opener, and an HTTP-family
    connection (REST, SOAP, FHIR, a FhirLookup, DICOMweb) whose url is ``http``, which names
    itself in ``connection_kind``. The
    engine still resolves a trust anchor for each and builds an https handler on it, so the
    refusal still fires, but no ``[tls]`` CRL is checked against the partner, leaf or chain, and
    pinning the hop would not make one be. Their refusal says so, and names settings that clear
    it without promising a check."""
    if not (anchor.crl_check_chain and anchor.load_system_roots):
        return
    arm = (
        f"the augment arm (the OS trust store plus {anchor.cafile_setting or 'an internal CA'}, "
        '[tls].trust_anchor_mode = "augment")'
        if anchor.cafile is not None
        else "the system arm (the OS trust store, with no CA file of its own)"
    )
    if ech_sidecar or cleartext:
        # The token hop of an ECH connection resolves a trust anchor, but its opener does not use
        # it (smart.py, http_auth.py), so the remedy here names no token server and no other
        # hop's setting.
        no_partner_tls = (
            "sends through its ECH sidecar (ech_sidecar), which makes the TLS connection to the "
            "partner itself"
            if ech_sidecar
            else "has an http url, so it sends to the partner without TLS"
        )
        raise ValueError(
            f"[tls].crl_check_chain is set, and this "
            f"{'REST connection' if ech_sidecar else connection_kind} {no_partner_tls}. So no "
            "CRL in [tls].crl_file is checked against the partner on this connection, leaf or "
            "chain, whatever its CA setting. The engine still builds an https handler for this "
            f"connection from its trust anchor, which is {arm}, and refuses the whole-chain "
            f"check on that arm. {OS_ROOTS_CHAIN_CHECK_REASON}. To clear this refusal, "
            f"{_UNSET_CHAIN_CHECK}, or give the connection operator CAs alone through its own "
            'tls_ca_file or [tls].internal_ca_file with [tls].trust_anchor_mode = "pinned", '
            "which also takes the OS roots away from the other non-loopback hops that resolve "
            "their CA from [tls] with no CA file of their own. "
            f"{_OPERATOR_CA_FILE_RULE}. None of these makes the engine check the partner's "
            "revocation"
        )
    raise ValueError(
        f"[tls].crl_check_chain is set, but this hop verifies its server against {arm}. "
        f"{OS_ROOTS_CHAIN_CHECK_REASON}. {_REFUSED_NOT_UNCHECKED}. To chain-check this hop, give "
        f"it operator CAs alone, through {_OPERATOR_CA_SETTINGS}. {_OPERATOR_CA_FILE_RULE}. Or "
        f"{_UNSET_CHAIN_CHECK}"
    )


def _require_rooted_cas(ctx: ssl.SSLContext, anchor: TrustAnchor) -> None:
    """Refuse a whole-chain hop whose CA file loads a CA that does not chain to a self-signed
    root in that file, then make the chain end at a self-signed root (vault BACKLOG #5511).

    ``ssl.create_default_context`` sets ``VERIFY_X509_PARTIAL_CHAIN``, so OpenSSL accepts a chain
    that ends at any CA in the store. Measured on OpenSSL 3.5.7: with an intermediate in the CA
    file, the chain ended there, and every handshake was refused with ``unable to get certificate
    CRL``. So the flag is cleared, so a chain must end at a root, and a CA file holding a CA whose
    root it does not hold is refused here, at build, since no chain through that CA could end at
    a root the CRL file covers. An intermediate beside its root is admitted: the chain runs on
    through it to the root, and the own-CRL rule then asks for the intermediate's CRL too."""
    from messagefoundry.pki import OUTBOUND_NO_PARTNER_TLS_CASE

    _require_rooted_ca_store(
        ctx,
        chain_setting="[tls].crl_check_chain",
        ca_setting=anchor.cafile_setting or "the CA file setting",
        crl_setting=OUTBOUND_CRL_SETTING,
        case=f"{OUTBOUND_NO_PARTNER_TLS_CASE}. ",
    )


def _require_rooted_ca_store(
    ctx: ssl.SSLContext, *, chain_setting: str, ca_setting: str, crl_setting: str, case: str = ""
) -> None:
    """:func:`_require_rooted_cas` for any hop, worded with its own settings (vault BACKLOG
    #5511): refuse a store holding a certificate that is no CA, or a CA with no path to a
    self-signed root in it, then clear ``VERIFY_X509_PARTIAL_CHAIN`` so a chain must end at a
    root. ``case`` is a sentence, ending in a space, that the refusals carry before the remedy."""
    from messagefoundry.pki import cas_not_reaching_a_root

    stats = ctx.cert_store_stats()
    if stats["x509"] != stats["x509_ca"]:
        # get_ca_certs leaves out a certificate that is not a CA, such as a pinned server leaf,
        # so the checks below could not see it, and under the chain check it would need a CRL
        # of its own that no rule here asks for.
        raise ValueError(
            f"{chain_setting} is set, and {ca_setting} "
            f"loads {stats['x509'] - stats['x509_ca']} certificate(s) that are not CAs. The "
            f"whole-chain check needs the chain to end at a root whose CRL is in {crl_setting}. "
            f"{case}Put only CA certificates in that CA file"
        )
    unrooted = cas_not_reaching_a_root(ctx.get_ca_certs(binary_form=True))
    if unrooted:
        raise ValueError(
            f"{chain_setting} is set, and {ca_setting} "
            f"loads CA(s) that do not chain to a self-signed root CA in that file: "
            f"{', '.join(unrooted)}. The whole-chain check needs the chain to end at a root "
            f"whose CRL is in {crl_setting}. {case}Add each one's root CA to that CA file, or "
            "remove the CA; the server can send its intermediates"
        )
    # int(): the complement of the IntFlag member keeps only VerifyFlags' own bits, so it would
    # also clear a flag above them that OpenSSL or an earlier step set.
    ctx.verify_flags &= ~int(ssl.VERIFY_X509_PARTIAL_CHAIN)


def _harden_outbound_crl(ctx: ssl.SSLContext, anchor: TrustAnchor) -> None:
    """Load ``anchor.crl_file`` onto an outbound ``ctx`` whose trust store is final: the leaf
    check, or with ``[tls].crl_check_chain`` the whole chain (vault BACKLOG #5511)."""
    if anchor.crl_file is None:
        return
    if anchor.crl_check_chain:
        _require_rooted_cas(ctx, anchor)
    harden_crl_check(
        ctx, anchor.crl_file, setting=OUTBOUND_CRL_SETTING, chain=anchor.crl_check_chain
    )
    # Vault BACKLOG #2319: a CRL inside the CA file is live now that the check is on.
    record_ca_bundle_crls(ctx, anchor.cafile, setting=anchor.cafile_setting)


def harden_own_crl_check(
    ctx: ssl.SSLContext,
    crl_file: str | None,
    *,
    setting: str,
    chain: bool,
    has_own_ca: bool,
    record_held_copy: bool = True,
) -> None:
    """:func:`harden_crl_check` for a server-auth hop with a CRL setting of its own, ``setting``,
    a key of :data:`messagefoundry.pki.OWN_CRL_CHAIN_HOPS`: the leaf check, or with ``chain``
    the whole chain (vault BACKLOG #5511). Call it on a verifying ``ctx`` whose trust store is
    final. With no ``crl_file`` it does nothing, unless ``chain`` is set: then it refuses, since
    no CRL would be checked.

    With ``chain`` the hop must trust its own CA setting alone, ``has_own_ca``, or it refuses: on
    the OS trust store the start rule could not be met (:data:`OS_ROOTS_CHAIN_CHECK_REASON` says
    why for the ``[tls]`` hops, and it holds here too). Its settings refuse that at load, so this
    refusal is the builder's own check that no caller skipped it. Then, as on an outbound hop,
    every certificate the store holds must be a CA reaching a self-signed root in it, and the CRL
    file must hold a CRL from each CA (:func:`messagefoundry.pki.own_crl_reason`). Each refusal
    names this hop's own settings."""
    from messagefoundry.pki import OWN_CRL_CHAIN_HOPS

    if chain:
        chain_setting, ca_setting = OWN_CRL_CHAIN_HOPS[setting]
        if not crl_file:
            raise ValueError(
                f"{chain_setting} is set with no {setting}, so no CRL would be checked; set the "
                "CRL file, or unset the chain check"
            )
        if not has_own_ca:
            raise ValueError(
                f"{chain_setting} is set, but this hop verifies its server against the OS trust "
                f"store, with no {ca_setting}. The whole-chain check would need a CRL in "
                f"{setting} from every CA that store loads, so it is refused rather than honoured "
                f"unchecked. Set {ca_setting} to the CA file the server's chain ends in, or unset "
                f"{chain_setting}"
            )
        _require_rooted_ca_store(
            ctx, chain_setting=chain_setting, ca_setting=ca_setting, crl_setting=setting
        )
    if crl_file:
        harden_crl_check(
            ctx, crl_file, setting=setting, record_held_copy=record_held_copy, chain=chain
        )


def build_verifying_client_context(
    anchor: TrustAnchor, *, purpose: ssl.Purpose = ssl.Purpose.SERVER_AUTH
) -> ssl.SSLContext:
    """Build a **verifying** client :class:`ssl.SSLContext` whose trust store is ``anchor`` (#190).

    A drop-in replacement for the connectors' ``ssl.create_default_context(purpose, cafile=…)`` call
    that additionally supports the ``augment`` posture (OS roots + a private CA), which a single
    ``cafile=`` argument cannot express. Verification stays ON (``CERT_REQUIRED`` + ``check_hostname``,
    the ``create_default_context`` secure defaults) — the caller layers the TLS floor / KEX / strict
    flags / optional mTLS client cert exactly as before. Purpose is a parameter only so a future
    client-auth context could reuse it.

    The ``tls_verify=false`` arms of the SMTP, MLLP and FTPS contexts build here too, with the empty
    policy, and turn verification off afterwards (vault BACKLOG #2370). So a step added here must
    not assume the hop it builds verifies its peer.

    With ``anchor.crl_check_chain`` (``[tls].crl_check_chain``, vault BACKLOG #5511) the CRL is
    checked against the peer's whole chain. Only a hop that trusts operator CAs alone can honour
    that, such as one whose CA file is a connection's ``tls_ca_file``,
    ``[alerts].email_tls_ca_file`` or a pinned ``[tls].internal_ca_file``. A hop on the OS trust
    store is refused before anything is built. A CA file that loads a CA with no path to a
    self-signed root in that file is refused once it loads, and on the rest the chain must end at
    such a root."""
    refuse_chain_check_on_os_roots(anchor)
    ctx: ssl.SSLContext
    if anchor.load_system_roots:
        ctx = ssl.create_default_context(purpose)
        if anchor.cafile is not None:
            # augment: keep the OS default roots loaded above and add the internal CA on top.
            with _naming_the_ca_setting(anchor):
                ctx.load_verify_locations(cafile=anchor.cafile)
    else:
        # pinned / per-connection: ONLY this CA (no load_default_certs), matching forward_tls_ca_file.
        with _naming_the_ca_setting(anchor):
            ctx = ssl.create_default_context(purpose, cafile=anchor.cafile)
    # BACKLOG #299: the CRL loads LAST, once the trust store is final -- harden_crl_check asserts the
    # CRL actually landed in that store, and a later load_verify_locations would make the assertion
    # answer for a different store than the one the handshake uses.
    _harden_outbound_crl(ctx, anchor)
    return ctx


#: urllib's ALPN advertisement — see :func:`build_anchored_https_handler` for why it is replayed.
_URLLIB_HTTPS_ALPN_PROTOCOLS = ["http/1.1"]


def build_anchored_https_handler(
    *, anchor: TrustAnchor, connector: str
) -> urllib.request.HTTPSHandler:
    """The HTTP-family https handler for a hop whose client trust anchor is ``anchor`` (#1180, ADR 0093).

    The HTTP egress family (REST / SOAP / FHIR / DICOMweb / the ``fhir_lookup`` read path) exposed only
    a ``verify_tls`` boolean, so :func:`resolve_trust_anchor` could not be *spoken* there at all: an
    operator who set ``[tls].internal_ca_file`` had it honoured on the MLLP / DICOM / FTPS hops and
    silently ignored on every https one. This is the single construction point that closes that, so the
    call sites cannot drift onto different constructions.

    **An anchor that narrows nothing changes nothing, and that is the point.** A hop with no internal
    CA — ``system`` mode, a loopback hop, or a connection that named no CA of its own — returns
    :func:`build_asserted_https_handler` verbatim, i.e. urllib's OWN context, asserted in place. Nothing
    about a stock hop's handshake moves. **This is the one place that claim is made; the call sites do
    not restate it.**

    **``augment`` keeps urllib's own context too**, and simply loads the internal CA into it — adding
    a root needs no new context, so that arm changes the trust store and nothing else.

    Only ``pinned`` (and a per-connection CA, which is the same shape) substitutes a context, and it
    substitutes for a measured reason rather than a stylistic one: it must trust ONLY the internal CA,
    and an :class:`ssl.SSLContext` cannot unload the default roots urllib's context has already
    loaded. That one arm gets :func:`build_verifying_client_context` plus the two deltas urllib
    applies over ``create_default_context`` (``set_alpn_protocols(["http/1.1"])`` and
    ``post_handshake_auth``, measured on CPython 3.14.6 in :func:`build_asserted_https_handler`) —
    otherwise pinning a hop would quietly drop its ALPN advertisement and post-handshake auth, which
    is exactly the silent handshake change that function was written to avoid.

    Every arm narrows to the approved suites (BACKLOG #300), the first two inside
    :func:`build_asserted_https_handler`, so the suite list does not depend on the anchor."""
    if not anchor.narrows:
        return build_asserted_https_handler(connector=connector)
    if anchor.load_system_roots:
        refuse_chain_check_on_os_roots(anchor)  # vault BACKLOG #5511, before anything is built
        # augment (and the CRL-only shape below): urllib's OWN context, with the internal CA and/or the
        # CRL loaded on top. Nothing is replayed because nothing is rebuilt -- the only changes are one
        # more trusted root and, with a CRL, the revocation flag.
        handler = build_asserted_https_handler(connector=connector)
        ctx = urllib_handler_context(handler, connector=connector)
        if anchor.cafile is not None:
            with _naming_the_ca_setting(anchor):
                ctx.load_verify_locations(cafile=anchor.cafile)
        # BACKLOG #299: `system` mode plus a CRL narrows without naming a CA, so this arm now runs with
        # `cafile is None`. load_verify_locations rejects an all-None call, hence the guard above; the
        # CRL still loads last, against the final trust store.
        _harden_outbound_crl(ctx, anchor)
        return handler
    ctx = build_verifying_client_context(anchor)
    ctx.set_alpn_protocols(_URLLIB_HTTPS_ALPN_PROTOCOLS)
    if ctx.post_handshake_auth is not None:  # urllib guards it the same way
        ctx.post_handshake_auth = True
    narrow_to_approved_suites(ctx)  # approved AEAD default (BACKLOG #300)
    harden_cipher_suites(ctx, connector=connector)  # assert forward secrecy (ASVS 12.1.2)
    return urllib.request.HTTPSHandler(context=ctx)


def requests_verify_from_anchor(anchor: TrustAnchor, *, cell: str) -> str | None:
    """The ``verify=`` argument a ``requests``-based client needs to honour ``anchor`` (#1180).

    For the two ``hvac`` clients, which ride ``requests`` rather than stdlib ``urllib``. ``requests``
    takes ONE bundle path and trusts only what that path holds, so the mapping is exact for two of the
    three anchor shapes and impossible for the third:

    * no CA (``system``, no internal CA, loopback) → ``None``, meaning **pass nothing**. The caller
      omits the keyword entirely, so the client is constructed exactly as it was.
    * a pinned / per-connection CA → that path. ``requests`` then trusts ONLY it, which is precisely
      what ``load_system_roots=False`` asks for.
    * ``augment`` (OS roots **plus** the internal CA) → **refused**, because a single ``verify=`` path
      cannot say it. Silently passing the path would narrow a hop the operator asked to widen, and
      silently dropping it would ignore the anchor — the failure this whole item is about. So it says
      so instead.

    Worth stating plainly, because the direction is counter-intuitive: this hop is not one of the
    broadly-trusting ones by default. With no anchor passed, hvac and ``requests`` choose the CA
    from the process environment, as ``store/keyprovider_vault.py``'s ``_ENV_CA_FILE`` comment
    records, and fall back to ``requests``' PUBLIC certifi bundle, not the OS store, only when it
    names none. So an internal-CA Vault fails closed unless the environment names a CA source
    holding its CA, and then that source is what the hop trusts. What was missing here is the
    ability to name this hop's CA in the engine's own setting.

    A ``crl_file`` on the anchor is **refused** for the same reason ``augment`` is (BACKLOG #299):
    ``verify=`` names one bundle and cannot carry a revocation flag, so honouring the CA while dropping
    the CRL would report a revocation-checked hop that checks nothing. Unreachable today -- both Vault
    callers build a default :class:`TrustAnchorPolicy`, which has no CRL -- and written anyway, because
    the day the instance policy is threaded to these hops the silent drop is the failure that would
    land."""
    if anchor.crl_file is not None:
        raise ValueError(
            f"{cell}: [tls].crl_file cannot be expressed to a requests-based client, which takes one "
            f"bundle path and no revocation flag, so the CRL is refused here rather than silently "
            f"ignored."
        )
    if anchor.cafile is None:
        return None
    if anchor.load_system_roots:
        raise ValueError(
            f"{cell}: trust_anchor_mode='augment' (OS roots plus an internal CA) cannot be expressed "
            f"to a requests-based client, which trusts exactly one bundle path. Use a pinned anchor "
            f"(a CA file naming the issuer for this hop) or leave the anchor unset."
        )
    return anchor.cafile


def vault_client_verify_kwargs(
    *, ca_file: str | None, addr: str | None, cell: str
) -> dict[str, str]:
    """The ``verify=`` keyword arguments an ``hvac.Client`` needs for a Vault hop (#1180).

    Returns ``{}`` when nothing is configured — the caller splats it, so the client is constructed
    with exactly the arguments it carried before rather than an explicit default — and
    ``{"verify": <path>}`` when an anchor narrows the hop.

    Shared by ``config/secretprovider_vault.py`` and ``store/keyprovider_vault.py``, which resolve the
    same anchor for two different Vaults; the fail-closed check on ``ca_file`` stays with each caller,
    because each has its own error type and its own operator-facing cell name.

    The policy is the default :class:`TrustAnchorPolicy` today, so the anchor reduces to whatever
    ``ca_file`` names. That is a real limit and not an oversight: neither provider has the instance
    ``[tls]`` section in scope — they hold a ``StoreSettings`` / ``SecretsSettings`` and are built
    from the environment — so making ``[tls].internal_ca_file`` reach these two hops means threading
    the policy through ``resolve_key_provider`` / ``resolve_secret_provider``, which is a separate
    plumbing change. Routing through :func:`resolve_trust_anchor` anyway means that change moves one
    argument rather than rewriting the hop."""
    try:
        host = hop_url_host(addr or "", cell=cell)
    except ValueError:
        # A malformed bracketed host, or an address that names no host (BACKLOG #2207). Not
        # raised here: the client build refuses a given address it cannot read as one URL, with
        # fixed text and the provider's own error type (BACKLOG #2317). An unset address does
        # not reach here from a provider, which refuses it first (BACKLOG #2851). The empty host
        # is not on-box (BACKLOG #5512), so the anchor keeps what an off-box hop gets.
        host = ""
    anchor = resolve_trust_anchor(connection_ca_file=ca_file, host=host, policy=TrustAnchorPolicy())
    verify = requests_verify_from_anchor(anchor, cell=cell)
    return {} if verify is None else {"verify": verify}


#: Whether this process has logged that it could not pin the key-exchange groups.
_KEX_PIN_WARNED = False

#: The ``(cell, host)`` pairs whose ``tls_verify=false`` warning this process has logged.
_SMTP_VERIFY_OFF_WARNED: set[tuple[str, str]] = set()


def warn_smtp_verification_off(*, cell: str, host: str) -> None:
    """Log, once per process for each ``(cell, host)``, that an SMTP hop does not verify its peer.

    Once, not per send (BACKLOG #1131): a line per send is a line per mail, and a lock notice is a
    mail sent only when a lock lands, which ``GET /logs/tail`` would show a ``logs:view`` reader. The
    setting does not change while the process runs, so one line says all there is to say."""
    if (cell, host) in _SMTP_VERIFY_OFF_WARNED:
        return
    _SMTP_VERIFY_OFF_WARNED.add((cell, host))
    logger.warning(
        "%s TLS certificate verification is DISABLED (tls_verify=false) — the SMTP session to %s "
        "is encrypted but UNAUTHENTICATED and MITM-able; trusted-network dev/test only. Logged once "
        "per process.",
        cell,
        host,
    )


def build_smtp_tls_context(
    *,
    host: str,
    cell: str,
    verify: bool = True,
    ca_file: str | None = None,
    check_hostname: bool = True,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
    name: str = "",
    ca_setting: str = "tls_ca_file",
) -> ssl.SSLContext:
    """Build the TLS context for an outbound SMTP hop (#323) — STARTTLS or implicit ``SMTP_SSL``.

    ``ca_setting`` is the key ``ca_file`` came from, for a refusal of an unreadable file to name
    (vault BACKLOG #2370); the alerts sink passes its own.

    ``check_hostname=False`` on the verify path logs :func:`warn_hostname_check_off` naming ``cell``,
    ``name`` (the connection, when the caller has one) and ``host``. The Email and Direct connectors
    refuse it outright when they carry an SMTP credential; without one it is a recorded loosening.

    ``smtplib`` accepts no context by default, and its fallback is
    :func:`ssl._create_stdlib_context`, which **is** ``ssl._create_unverified_context`` — measured on
    CPython 3.14.6: ``verify_mode=CERT_NONE``, ``check_hostname=False``. So every certificate was
    accepted and the encrypted session was unauthenticated: an on-path attacker presenting any
    certificate read the message body (PHI) and the SMTP AUTH credential. This is the SMTP sibling of
    :func:`~messagefoundry.transports.remotefile._ftps_ssl_context` and the MLLP outbound arm, and is
    deliberately built here rather than in ``transports/`` because ``pipeline/alert_sinks.py`` is a
    third caller and a transport must not import ``pipeline/`` (ADR 0029's one-way rule).

    ``verify=False`` is NOT gated here — the caller refuses it against the clamped
    :func:`~messagefoundry.config.settings.weakened_tls_escape_permitted_here` first, matching how
    MLLP/FTPS inline that check. This module cannot read it: ``config.settings`` imports *from* here,
    so the dependency runs one way only.

    ``trust_anchor_policy`` (#190, ADR 0093) supplies the instance ``[tls]`` internal-CA fallback when
    the connection names no ``ca_file`` of its own. It only chooses WHICH roots verify the peer — it
    never turns verification off.
    """
    # The verify-off arm takes the empty policy: it verifies nothing, so an instance CA or CRL could
    # only add a way to refuse. It loads ca_file through the anchor for the named refusal (vault #2370).
    anchor = resolve_trust_anchor(
        connection_ca_file=ca_file,
        host=host,
        policy=trust_anchor_policy
        if verify and trust_anchor_policy is not None
        else TrustAnchorPolicy(),
        connection=name or None,
        setting=ca_setting,
    )
    ctx = build_verifying_client_context(anchor)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if verify:
        ctx.check_hostname = check_hostname
        if not check_hostname:
            warn_hostname_check_off(connector=cell, name=name, host=host)
    else:
        warn_smtp_verification_off(cell=cell, host=host)
        # Order is load-bearing: check_hostname must go False BEFORE verify_mode, or ssl raises.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    harden_kex_groups(ctx)  # pin approved key-exchange groups where supported (ASVS 11.6.2)
    narrow_to_approved_suites(ctx)  # approved AEAD default (BACKLOG #300)
    harden_cipher_suites(ctx, connector=cell)  # assert forward secrecy (ASVS 12.1.2)
    if verify:  # nothing to strict-validate on the CERT_NONE path (ASVS 12.1.4)
        harden_verify_flags(ctx)
    return ctx


#: SMTP AUTH mechanisms this engine will offer (BACKLOG #1171, ASVS 11.4.1).
#:
#: ``smtplib``'s own order is ``['CRAM-MD5', 'PLAIN', 'LOGIN']`` -- CRAM-MD5 FIRST -- and CRAM-MD5 is an
#: HMAC over MD5, which Appendix C marks **D**: disallowed for any cryptographic purpose, in a clause
#: with no default-off escape. Every unrestricted ``smtp.login()`` therefore tried a disallowed hash
#: before anything else.
#:
#: **PLAIN AND LOGIN SEND THE PASSWORD; CRAM-MD5 DOES NOT.** Restricting to this set is safe ONLY on an
#: encrypted channel. Dropping CRAM-MD5 without that condition would close a conformance gap by creating
#: a credential exposure -- strictly worse than the gap left open. :func:`smtp_login_approved` enforces
#: both halves together for exactly that reason; neither is correct alone.
APPROVED_SMTP_AUTH_MECHANISMS = ("PLAIN", "LOGIN")


def smtp_login_approved(
    smtp: Any,
    username: str,
    password: str,
    *,
    channel_encrypted: bool,
    cell: str,
) -> None:
    """Authenticate over SMTP with an approved hash, and ONLY over an encrypted channel.

    TWO HALVES, NEITHER CORRECT ALONE. Restricting the mechanism removes the disallowed hash;
    requiring encryption is what stops that restriction putting a cleartext password on the wire.

    **THE CLEARTEXT-AUTH REFUSAL IS ABSOLUTE, and that is the settled posture rather than an
    omission.** This function shipped with an ``escape_permitted`` parameter documented as the
    caller's already-clamped ``weakened_tls_escape_permitted`` answer, and the posture threading that
    would have supplied it was never built: every one of the five shipped call sites passed a literal
    ``False``, so the escape arm was reachable from the test suite alone. Threading the real posture
    in would have been the WRONG completion, because all three SMTP cells refuse a
    username beside ``use_tls=false`` at CONSTRUCTION *even with the escape set* -- the
    ``refuse_cleartext_credentials`` posture (``transports/rest.py``), which is the shape this repo
    uses for a CREDENTIAL rather than the escapable shape it uses for a payload hop (at least the
    MLLP and anonymous FTPS contexts, and the SFTP host-key acceptance for a login with no
    password). An escapable send-time check behind an absolute construction-time gate is weaker
    than the gate it backs up, which is how a backstop becomes a hole. So the parameter is gone
    rather than wired (BACKLOG #1171; zero deployments, so the narrower signature costs nothing).

    ``smtplib.SMTP.login`` is deliberately NOT called: its preference order is internal and puts
    CRAM-MD5 first. ``auth()`` is driven directly against the server's advertised list instead.
    """
    if not channel_encrypted:
        # NO ESCAPE IS NAMED HERE, deliberately. This text used to end "or set MEFOR_ALLOW_INSECURE_TLS
        # for a non-PHI hop", which no shipped cell could honour: the construction gate refuses this
        # combination with that variable set. An operator who followed it would weaken every OTHER hop
        # on the instance and still be refused here -- remediation advice resting on a false premise.
        raise InsecureHopRefused(
            f"{cell}: refusing SMTP authentication over an unencrypted channel. The approved mechanisms "
            f"({'/'.join(APPROVED_SMTP_AUTH_MECHANISMS)}) send the password, so authenticating "
            "without TLS would put it on the wire in clear -- which is why the mechanism restriction "
            "and this refusal ship together. Enable STARTTLS for this connection, or drop the "
            "username/password to send unauthenticated. There is no escape for this one: it is the "
            "same absolute cleartext-credential refusal the connector applies at construction "
            "(BACKLOG #1171, ASVS 11.4.1)."
        )
    smtp.ehlo_or_helo_if_needed()
    if not smtp.has_extn("auth"):
        raise InsecureHopRefused(f"{cell}: the SMTP server advertises no AUTH extension")
    advertised = [m.upper() for m in str(smtp.esmtp_features.get("auth", "")).split()]
    usable = [m for m in APPROVED_SMTP_AUTH_MECHANISMS if m in advertised]
    if not usable:
        raise InsecureHopRefused(
            f"{cell}: the server offers AUTH {advertised or '(none)'}, none of which is approved here "
            f"({'/'.join(APPROVED_SMTP_AUTH_MECHANISMS)}). CRAM-MD5 is an HMAC over MD5 and is "
            "refused (ASVS 11.4.1; Appendix C marks MD5 disallowed)."
        )
    # THE AUTH OBJECTS READ THESE OFF THE CONNECTION, and omitting them fails only against a real
    # server. ``auth_plain``'s own docstring is "Requires self.user and self.password to be set";
    # ``auth_login`` says the same. ``login()`` assigns them before its loop, so driving ``auth()``
    # directly means doing the same job by hand -- and this function shipped WITHOUT it, unwired, so
    # nothing exercised the path. A fake that models ``login()`` cannot catch it either.
    smtp.user, smtp.password = username, password
    last: Exception | None = None
    for mech in usable:
        try:
            smtp.auth(mech, getattr(smtp, "auth_" + mech.lower()), initial_response_ok=True)
            return
        except Exception as exc:  # noqa: BLE001 - try the next approved mechanism, report the last
            last = exc
    # A REJECTED CREDENTIAL IS NOT A POLICY REFUSAL, and conflating them sends an operator with a
    # wrong password to go reading TLS policy. Re-raise the server's own exception so the caller's
    # existing ``except smtplib.SMTPException`` maps it to DeliveryError exactly as it did when this
    # was ``smtp.login()``. InsecureHopRefused stays reserved for the two decisions THIS function
    # makes: an unencrypted channel, and a server offering no approved mechanism.
    if last is not None:
        raise last
    raise InsecureHopRefused(f"{cell}: no approved SMTP authentication mechanism was attempted")
