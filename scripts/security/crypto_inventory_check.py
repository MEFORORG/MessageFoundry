#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""WP-L3-02 (ASVS 11.1.3): cryptographic-discovery gate.

Enumerate every cryptographic call site across the six first-party roots (:data:`WALK_ROOTS`) via
the AST and diff them against the maintained inventory below. The build **fails** when a module uses a
crypto primitive it isn't documented to use — so a new (or moved) crypto usage can't slip in
unreviewed, and the inventory below stays an accurate "where is crypto used" map (it is the
machine-readable companion to the human-readable inventory in
``docs/ASVS-L2-PHASE0-CHANGES.md`` §4).

A module counts as a crypto call site when it imports any of three trigger classes (BACKLOG #282
widened the original six-stdlib-module list so *delegated* crypto stops being invisible):

* the six stdlib crypto modules (:data:`CRYPTO_MODULES`);
* a third-party crypto library (:data:`CRYPTO_LIBRARY_MODULES` — ``hvac`` / ``truststore`` /
  ``webauthn`` / ``signxml``), whose primitive lives in the library rather than this file; and
* a **first-party delegated-crypto seam** (:data:`CRYPTO_SEAM_MODULES`) — importing one means this
  file performs at-rest / key-management / audit-MAC crypto *through* the seam. This is what makes
  ``store/crypto_transit.py`` (all Vault-Transit AEAD + the audit MAC ride the HTTP seam; it imports
  **none** of the six) a documented, inventoried crypto site.

The walk-set (:data:`WALK_ROOTS`) is byte-identical to ``tests/test_security_static.py``'s
``_CRYPTO_ROOTS`` (BACKLOG #283 owns that pin; this gate consumes it).

**Adding a TLS/crypto call site? Read this first — it is cheaper than a red CI leg.** #323's opening
commit `e4728d7f` failed ``Tests (pytest)`` on all three OS legs by adding ``import ssl`` to
``transports/{email,direct}.py`` without an entry here; layer 3 then avoided the gate entirely rather
than feeding it. Four facts, each measured, that are not obvious from the code below:

* **The gate is BIDIRECTIONAL, so "just register the file" is not a free fix.** An unregistered file
  that imports a trigger fails one way (*undocumented crypto use*); a registered file that STOPS
  importing it fails the other (*inventory lists ['ssl'] but the file no longer imports it*). A
  registration is a standing commitment, not a one-time appeasement.
* **``if TYPE_CHECKING: import ssl`` does NOT hide the import.** Under ``from __future__ import
  annotations`` the annotation still trips the scanner. There is no cheap way to keep the name and
  dodge the gate — nor should there be.
* **The only real escape is not naming the type.** Hold the *inputs* (``tls_verify`` / ``tls_ca_file``
  / a ``TrustAnchorPolicy``) as plain data and let one inventoried builder produce the context into a
  **bare local** with no annotation. Then no ``ssl`` name exists in the calling module at all.
* **For SMTP that builder already exists:** :func:`~messagefoundry.config.tls_policy.build_smtp_tls_context`.
  All three SMTP cells (EMAIL, DIRECT, the ``[alerts]`` sink) route through it, so exactly one file is
  registered here and the ``pipeline/`` call sites stay ``ssl``-free. That is centralization, not
  evasion: one place decides the TLS policy for every SMTP hop in the product.

**AN OPERATION ARM READS THE SAME PYTHON AT FINER GRAIN (BACKLOG #1164, ASVS 11.1.3).** Import
discovery cannot see a new operation inside a file that is already registered, and it sees a file
that reaches crypto through a first-party helper only if that helper is on the seam list. The
operation arm (:func:`check_operations`, instrument in ``scripts/security/crypto_operations.py``)
resolves every CALL to a qualified name and classifies it by what it does: encrypt/decrypt, hash,
MAC, constant-time compare, sign/verify, KDF, CSPRNG draw, TLS-context construction or posture, key
or certificate handling. It follows first-party module-level helpers without a list, so a new one is
covered the day it is written. It diffs against :data:`OPERATION_INVENTORY` bidirectionally, and it
diffs :data:`INVENTORY` against :data:`IMPORT_ONLY` so a file that imports crypto but performs no
visible operation has to say why. Three properties, each pinned in
``tests/test_crypto_inventory_scanner.py``:

* it prints what it read (files, and operations per class, a zero included) BEFORE the verdict;
* a positive control (:data:`_SELF_TEST_SOURCES`) runs first on every invocation and reds the gate
  if any of the matchers it exercises stops finding its planted operation;
* a NAMED algorithm change reds even when the file, its imports and its operation classes are
  unchanged, because the token carries the algorithm wherever the call names it: ``hashlib.md5``
  planted in a file that already hashes with ``hashlib.sha256`` reds here and passes the import arm,
  and so does ``hmac.new(k, m, hashlib.md5)`` beside ``hmac.new(k, m, hashlib.sha256)``.

**What no arm sees is stated ONCE**, in the module docstring of ``crypto_operations.py`` under THE
RESIDUAL. Read it there; every arm's green reads "at least" because of it.

**Each token carries a verdict (BACKLOG #5578).** The Python operation arm and the TypeScript/
JavaScript arms find tokens by a wide reading, and a token only that reading gives is spelled with a
mark, so it cannot keep a plain inventory row green on its own, except in at least the cases THE
RESIDUAL in crypto_operations.py lists. :func:`judge_tokens` says how.

**A SECOND ARM COVERS THE NON-PYTHON TREE (BACKLOG #1172, ASVS 11.5.1).** Everything above is an
``import ast`` walk of ``*.py``, so it is Python-only *by construction* and cannot see a randomness
draw in another language however the walk-set is spelled. :func:`check_non_python_randomness` scans
:data:`NON_PYTHON_WALK_ROOTS` (``ide/``, the shipped TypeScript VS Code extension, and
``messagefoundry_webconsole/``, whose ``static/*.js`` is the operator console's own first-party
JavaScript) for randomness sources and diffs them against :data:`NON_PYTHON_INVENTORY` the same
bidirectional way. Note that the second root is ALSO a Python walk root: a first-party root may be
mixed-language, and requiring otherwise is what kept the console's JavaScript out of both arms until
the ASVS 11.5.1 scope pass (see :data:`NON_PYTHON_WALK_ROOTS`). Three
properties are the point of it, and each is pinned by a test in
``tests/test_crypto_inventory_scanner.py``:

* a **weak** source (:data:`WEAK_RANDOMNESS_PATTERNS`, i.e. ``Math.random()``) fails the gate and has
  **no inventory row to hide behind** - registering one is refused on purpose, because ASVS 11.5.1
  states an entropy floor on the VALUE and #1172 names "narrow the declared scope so the hit stops
  being visible" as a disqualified pass;
* a **strong** source is inventoried rather than merely tolerated, so a new CSPRNG site is reviewed;
* an **empty walk is a violation, not a clean result**. A scan that reaches no files, and an
  inventory anchor that has gone missing, both red. The anchor (``ide/src/cspNonce.ts`` ->
  ``randomBytes``) is what makes this instrument able to fail: break the walk and the stale direction
  names it.

This is a *randomness* inventory, and that is the whole claim it supports. The other first-party
crypto in the non-Python roots (the TLS floor and suite pin ``ide/src/engineClient.ts`` applies to
every https request, and the console's WebAuthn ceremony in ``static/app.js``) is found by a THIRD arm,
:func:`check_non_python_operations` (BACKLOG #1164). A FOURTH arm,
:func:`check_powershell_operations`, reads the ``.ps1`` and ``.psm1`` files under ``scripts/``,
including the
operator deployment path that installs a trust anchor and verifies a pinned service binary. Both
run only under ``--non-python-operations``, from their own ``crypto-operations`` CI job. Where that
job runs, and what decides whether it blocks a merge, is stated once, at
``NON_PYTHON_OPERATION_PATTERNS``.

Stdlib only (no install), like ``scripts/security/scan_forbidden.py`` — runnable as a CI step and a
pytest. Usage::

    python scripts/security/crypto_inventory_check.py            # scan the six real roots
    python scripts/security/crypto_inventory_check.py --package DIR   # scan an arbitrary package (tests)
    python scripts/security/crypto_inventory_check.py --list-operations   # also print every operation
    python scripts/security/crypto_inventory_check.py --non-python-operations   # TS/JS + PowerShell
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

# The operation instrument is a sibling file rather than part of this one so its taxonomy and
# resolver can be read (and tested) on their own. scripts/ is not a package, hence the path entry.
# APPENDED, and only once: the tests re-execute this file dozens of times per session, and a
# prepend each time would stack copies of this directory in front of the stdlib, where any future
# file here named like a stdlib module would shadow it for the rest of the run.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.append(_HERE)
import crypto_operations  # noqa: E402
import js_lexer  # noqa: E402

# The six first-party roots the gate walks — byte-identical (as basenames) to
# ``tests/test_security_static.py``'s ``_CRYPTO_ROOTS`` (#283 owns that pin; this gate consumes it).
# ``ide/`` is deliberately absent: it is the TypeScript VS Code extension and contains ZERO ``.py``
# files, so THIS scanner — which rglobs ``*.py`` and walks the Python AST — has nothing to read there.
# ``_assert_ide_is_typescript`` below turns that into an enforced invariant, so a future ``.py`` under
# ``ide/`` reds the gate instead of silently escaping the walk.
#
# WHAT THAT EXCLUSION DOES **NOT** MEAN, and this comment used to say otherwise (BACKLOG #1164): it is
# NOT a finding that ``ide/`` is crypto-free. Zero ``.py`` files is a fact about the LANGUAGE, and the
# question this gate exists to answer is whether a tree contains cryptography. ``ide/`` does:
# ``ide/src/cspNonce.ts`` imports ``randomBytes`` from ``node:crypto`` and draws CSPRNG bytes consumed
# across the extension, and ``ide/src/engineClient.ts`` pins a TLS floor and suite list it applies to
# every https request. Both are first-party crypto in a shipped artifact and NEITHER is discoverable from the
# Python walk. The non-Python arms below find both.
#
# ADDING ``ide/`` TO WALK_ROOTS WOULD STILL BE A NO-OP THAT LOOKS LIKE A FIX, and that has not
# changed: the Python AST scanner would find zero ``.py`` there, report clean, and the TypeScript
# sites would stay invisible while the tree gained a green whose greenness is evidence of nothing.
# ``ide/`` is covered by a SEPARATE arm instead (:data:`NON_PYTHON_WALK_ROOTS` below, BACKLOG #1172),
# which reads ``.ts``/``.js`` by pattern rather than by AST and rides this same required context. So
# this gate's green now means "no undocumented crypto in the PYTHON of six roots, AND no
# undocumented or weak RANDOMNESS source in the non-Python roots". The randomness half is the only
# non-Python claim the REQUIRED run supports. The extension's TLS floor is found by the operation arm
# (:func:`check_non_python_operations`, BACKLOG #1164), which runs in its own CI job; see
# ``NON_PYTHON_OPERATION_PATTERNS`` for where, and for who answers whether it gates a merge.
# ``samples/`` is absent by design too, on the SAME rationale as the ``ide/`` exclusion (ASVS 11.1.3):
# it is author-space EXAMPLE config, not shipped engine code, so its crypto (e.g. a content-fingerprint
# ``hashlib.sha256`` in a sample Handler) is out of the deployed-system inventory scope — the gate
# enumerates the crypto an operator actually runs, not the crypto an author demonstrates. #283's
# ``_CRYPTO_ROOTS`` tuple likewise omits ``samples/`` and this walk-set is pinned byte-identical to it,
# so adding ``samples/`` here would break that pin AND drag author-space into the ReDoS/XML static
# guards that consume the same tuple.
WALK_ROOTS = (
    "messagefoundry",
    "messagefoundry_webconsole",
    "messagefoundry_toolkit",
    "harness",
    "tee",
    "scripts",
)

# --------------------------------------------------------------------------------------------
# The NON-PYTHON randomness arm (BACKLOG #1172, ASVS 11.5.1).
# --------------------------------------------------------------------------------------------
#: First-party roots that hold shipped source in a language the AST walk above cannot read: ``ide/``
#: (the TypeScript VS Code extension) and ``messagefoundry_webconsole/`` (the operator console's
#: hand-written JavaScript under ``static/``).
#:
#: THIS SET DELIBERATELY OVERLAPS :data:`WALK_ROOTS`, and it used to be asserted disjoint from it.
#: That assertion cost real coverage (BACKLOG #1172, ASVS 11.5.1 scope pass). Its stated reason —
#: "the two arms read different file types with different instruments, and merging them would let
#: one arm's green stand in for the other's silence" — is sound, and it argues for keeping the two
#: ARMS separate, which they still are: different instruments, separately reported corpus sizes,
#: neither substituting for the other. It does NOT argue that a first-party ROOT must be
#: single-language, which is what disjointness actually asserted.
#:
#: ``messagefoundry_webconsole`` is the counter-example that was sitting in the tree the whole time.
#: Its Python is in :data:`WALK_ROOTS`, so the root reported green and READ as covered, while
#: ``static/app.js`` and ``static/csp-probe.js`` were read by neither arm — :func:`discover` rglobs
#: ``*.py``, and this walk stopped at ``ide/``. The green was a true statement about the root's
#: ``.py`` and an accidental one about everything else in it. Coverage was being reasoned about per
#: ROOT while the instruments split per LANGUAGE, and disjointness froze that mismatch as an
#: invariant with nothing checking whether it should hold.
#:
#: The console's JavaScript is not incidental to security: ``csp-probe.js`` is the ASVS 3.7.5
#: CSP-enforcement canary, and ``app.js`` registers the page's security controls ahead of its
#: cosmetic ones. Both are served to an authenticated operator's browser at ``/ui``.
NON_PYTHON_WALK_ROOTS = ("ide", "messagefoundry_webconsole")

#: Suffixes the non-Python arm reads. Source only.
NON_PYTHON_SUFFIXES = (".ts", ".js", ".mjs", ".cjs")

#: Never walked: dependency trees and bundler output. They are not first-party source, and a
#: node_modules walk would bury a real finding under thousands of vendor hits.
NON_PYTHON_SKIP_DIRS = frozenset({"node_modules", "out", "dist", ".vscode-test", "coverage"})

#: Randomness sources that are cryptographically sound. A file using one must carry a
#: :data:`NON_PYTHON_INVENTORY` row, so a new CSPRNG site is reviewed rather than merely allowed.
#: The lookbehind stops a longer identifier ending in the same word from matching.
STRONG_RANDOMNESS_PATTERNS: dict[str, re.Pattern[str]] = {
    "randomBytes": re.compile(r"(?<![A-Za-z0-9_$])randomBytes\s*\("),
    "randomFillSync": re.compile(r"(?<![A-Za-z0-9_$])randomFillSync\s*\("),
    "randomInt": re.compile(r"(?<![A-Za-z0-9_$])randomInt\s*\("),
    "randomUUID": re.compile(r"(?<![A-Za-z0-9_$])randomUUID\s*\("),
    "getRandomValues": re.compile(r"(?<![A-Za-z0-9_$])getRandomValues\s*\("),
}

#: Randomness sources that are NOT cryptographic. A hit here fails the gate outright and there is
#: deliberately no inventory row that can silence it: V8's ``Math.random`` is xorshift128+, whose
#: full internal state is recoverable from a short run of outputs, so no draw length rescues it.
#: ``ide/src/cspNonce.ts`` is the worked replacement (``randomBytes`` from ``node:crypto``).
#:
#: IF A GENUINELY NON-SECURITY USE EVER APPEARS (jitter, a sample colour), the fix is not a row
#: here. Either keep it out of the shipped extension, or make the non-security intent structural by
#: routing it through one named helper and widening this comment to say why that helper is sound.
#: An inventory row would record the same green whether the site was sound or not, which is the
#: exact move BACKLOG #1172 rules out as a dishonest pass for ASVS 11.5.1.
WEAK_RANDOMNESS_PATTERNS: dict[str, re.Pattern[str]] = {
    "Math.random": re.compile(r"(?<![A-Za-z0-9_$])Math\s*\.\s*random\s*\("),
    "pseudoRandomBytes": re.compile(r"(?<![A-Za-z0-9_$])pseudoRandomBytes\s*\("),
}

#: The maintained non-Python randomness inventory: repo-relative path -> the STRONG sources it is
#: documented to draw from. Bidirectional like :data:`INVENTORY`, and the stale direction is what
#: makes this arm able to fail: if the walk ever breaks or the file moves, this row is unbacked and
#: the gate reds instead of reporting a clean empty scan.
NON_PYTHON_INVENTORY: dict[str, frozenset[str]] = {
    # ADR 0065-adjacent, BACKLOG #1172. The single source of CSP nonces for every webview the
    # extension builds: 18 bytes (144 bits) of ``randomBytes`` in base64url. A CSP nonce is a
    # capability, so its entropy SOURCE is the security property; the file's own header explains why
    # ``node:crypto`` and not ``crypto.getRandomValues`` (extension-host code, not webview code).
    "ide/src/cspNonce.ts": frozenset({"randomBytes"}),
    # BACKLOG #5565 / #8243 item 18. A per-load page id in the connection editor webview: 8 bytes of
    # crypto.getRandomValues as hex, sent with every fields request so a page VS Code rebuilt from
    # the same html does not take an earlier instance's answer as its own. It is not a CSP nonce and
    # not a capability; a CSPRNG is used because Math.random is banned by this gate.
    "ide/src/connectionEditorWebview.ts": frozenset({"getRandomValues"}),
}

# Top-level stdlib modules that mean "crypto happens here".
CRYPTO_MODULES = frozenset({"hashlib", "secrets", "hmac", "ssl", "argon2", "cryptography"})

# Third-party crypto libraries whose import means "crypto happens here" even when none of the six
# stdlib modules appear — the delegated primitive lives in the library: hvac (Vault Transit / KV),
# truststore (OS trust-store TLS contexts), webauthn (COSE verification), signxml (XML-DSig).
CRYPTO_LIBRARY_MODULES = frozenset({"hvac", "truststore", "webauthn", "signxml"})

# First-party delegated-crypto SEAMS — importing one means this file performs at-rest / key /
# audit-MAC crypto THROUGH the seam, so a module can be a crypto site with zero of the six stdlib
# imports. Recorded as the fully-qualified seam path so each inventory token is self-documenting.
CRYPTO_SEAM_MODULES = frozenset(
    {
        "messagefoundry.store.crypto",
        "messagefoundry.store.keyprovider",
        "messagefoundry.store.keyprovider_vault",
        "messagefoundry.store.crypto_transit",
        "messagefoundry.store.backup_codec",
        # BACKLOG #1323. The TLS-policy seam: importing it means this file resolves a TLS posture
        # (minimum version, cipher/curve policy, verification mode, trust anchor) through the shared
        # helper rather than hand-rolling an SSLContext. Before this entry the seam set was
        # messagefoundry.store.* ONLY, so it was STORE-ONLY BY CONSTRUCTION -- a first-party TLS seam
        # in any other package could not be matched by any entry, and the gate reported the same green
        # whether that surface was sound or not. pipeline/alert_sinks.py was the worked example: it
        # imports smtplib and this module, and no entry could see it.
        "messagefoundry.config.tls_policy",
        # BACKLOG #1164. The SIGNING seam: importing it means this file mints or verifies a detached
        # JWS through the shared signer rather than calling a primitive itself. transports/signing.py
        # was already INVENTORIED as a crypto site, but being inventoried is not being a seam -- an
        # inventory row records what a file uses, while a seam entry is what makes its IMPORTERS
        # visible. So every module reaching signature crypto through it stayed invisible unless some
        # other trigger happened to catch it. transports/fhir.py is the worked example: it resolves a
        # signer and emits detached JWS headers per request, and before this entry it appeared
        # nowhere in the gate at all.
        "messagefoundry.transports.signing",
    }
)

# The union checked against an import's TOP-LEVEL name (seams are matched on their full dotted path).
_TOPLEVEL_TRIGGERS = CRYPTO_MODULES | CRYPTO_LIBRARY_MODULES

# The maintained inventory: repo-relative module path -> the crypto modules it is documented to use.
# Keep this in sync with docs/ASVS-L2-PHASE0-CHANGES.md §4. To add an entry, document *why*
# the new crypto usage is needed there, then list it here.
INVENTORY: dict[str, frozenset[str]] = {
    # ADR 0030: keyed BLAKE2b derives the deterministic, salt-keyed seed that picks a surrogate, so
    # the anonymizer's pseudonymization is consistent-within-a-dataset yet one-way (re-id-resistant).
    "messagefoundry_toolkit/anon/keying.py": frozenset({"hashlib"}),
    "messagefoundry/api/tls.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # BACKLOG #1352 / #1171: every private-key TLS load goes through keywrap.load_checked_cert_chain,
    # which checks the key's passphrase wrap and then calls load_cert_chain; ssl for that one call.
    "messagefoundry/keywrap.py": frozenset({"ssl"}),
    # Vault BACKLOG #3302: subclasses ssl.SSLObject to OBSERVE a failed inbound handshake the event
    # loop ran, and installs it as a server context's sslobject_class. It re-raises unchanged, and
    # builds no context, loads no key and chooses no algorithm, so section 4 gains no row.
    "messagefoundry/tls_handshake_failures.py": frozenset({"ssl"}),
    # BACKLOG #3414: the SHA-224 signature-scheme narrowing (BACKLOG #1171) moved out of
    # config/tls_policy.py into this stdlib-only leaf, so the apiclient and the tray, which may not
    # import config/, call the same copy. It narrows a context it is handed with set_server_sigalgs
    # (Python 3.15 only) and builds none. Section 4 rows that already name each context say so.
    "messagefoundry/tls_sigalgs.py": frozenset({"ssl"}),
    # ASVS 12.1.1: the startup TLS-floor probe. Client contexts ONLY, and deliberately weakened ones —
    # a withdrawn-version offer (minimum==maximum==TLSv1/1.1) at ALL:@SECLEVEL=0 with CERT_NONE, so the
    # ClientHello is actually sent and an untrusted internal CA cannot abort before the version is
    # settled. It measures the operator's proxy and carries NO application data; the contexts are built,
    # used for one handshake, and never returned. Not a data path — do not reuse these settings.
    "messagefoundry/config/tls_probe.py": frozenset({"ssl"}),
    # Vault BACKLOG #3533: tls_policy left with the posture keyword; the context is ldap_tls.py's.
    # BACKLOG #2193: tls_policy is back, for the LDAPS revocation-hop guard (RevocationHopGuard).
    # It reads the check flag off a context ldap_tls.py builds; it builds none.
    "messagefoundry/auth/ldap.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # BACKLOG #2494: the engine ldap3.Tls. It wraps each LDAPS socket with a context that
    # tls_policy.assert_ldap3_tls_suites built, narrowed and asserted.
    "messagefoundry/auth/ldap_tls.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # ADR 0142 (OIDC relying party, BACKLOG #274): the federated-SSO layer.
    #   claims.py — hmac.compare_digest for the constant-time nonce comparison; cryptography only for
    #     catching InvalidSignature (the verification itself is transports/signing.py, inventoried).
    #   flow.py   — secrets for the PKCE verifier / state / nonce / flow-id, hashlib.sha256 for the
    #     PKCE S256 challenge and the sha256(flow_id) cache key, hmac.compare_digest for state match.
    #   jwks.py   — cryptography (RSAPublicNumbers/EllipticCurvePublicNumbers) rebuilds a verifying
    #     public key from a JWK; the TLS opener that fetches the JWKS is built in the wiring layer
    #     (auth/oidc_http.py), not here (fetch is injected), so this module imports no ssl.
    #   oidc_http.py — THE wiring layer: ssl builds the one verifying, no-redirect opener both IdP
    #     legs share. Pinned-only trust when [auth].oidc_tls_ca_cert_file is set (mirroring
    #     ad_tls_ca_cert_file); otherwise truststore reads the live OS store. No insecure escape
    #     exists here by design — the IdP hop carries an authentication assertion.
    "messagefoundry/auth/oidc/claims.py": frozenset(
        {"cryptography", "hmac", "messagefoundry.transports.signing"}
    ),
    "messagefoundry/auth/oidc/flow.py": frozenset({"hashlib", "hmac", "secrets"}),
    # BACKLOG #296: the private_key_jwt client assertion. Its claims, its jti and its signature are
    # all the shared signing module's (transports/signing.py).
    "messagefoundry/auth/oidc/client_auth.py": frozenset({"messagefoundry.transports.signing"}),
    "messagefoundry/auth/oidc/jwks.py": frozenset(
        {"cryptography", "messagefoundry.transports.signing"}
    ),
    "messagefoundry/auth/oidc_http.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    "messagefoundry/auth/passwords.py": frozenset({"argon2"}),
    "messagefoundry/auth/policy.py": frozenset({"hashlib"}),
    # ADR 0197 Amendment A (AC-A9): store.crypto for CipherError alone, so the lockable-account census
    # can tell a TOTP cell the store key does not open apart from any other store error.
    # BACKLOG #3772: hashlib for the SHA-256 that bounds over-long client-address text in the
    # new-address signal's dedupe keys and rows. A dedupe key over caller text, not a secret. And
    # (BACKLOG #3770) the keyed digest of the past-cap log line, prefixed with a per-process secret.
    # And (BACKLOG #3100 item 14) a rollup alert's instance key over user ids, not a secret.
    "messagefoundry/auth/service.py": frozenset(
        {"hashlib", "messagefoundry.config.tls_policy", "messagefoundry.store.crypto", "secrets"}
    ),
    # ADR 0207: hmac.compare_digest checks a directory account's enrolment code digest.
    "messagefoundry/auth/tokens.py": frozenset({"hashlib", "hmac", "secrets"}),
    "messagefoundry/auth/totp.py": frozenset({"hashlib", "hmac", "secrets"}),
    # WP #285 (ASVS 6.7.1): SHA-256 fingerprint of an operator-supplied auth-path trust anchor
    # (oidc/ad/api-client CA PEM) — the optional pin compared at construction + reload, and the
    # anchor-changed audit fingerprint. Integrity/tamper-evidence over a public CA cert, not a secret.
    # BACKLOG #2025: anchor_cadata trial-loads the checked text into a throwaway client
    # SSLContext, so the reload preflight refuses what a consumer's cadata= load refuses. That
    # context verifies no peer and is discarded. tls_policy since BACKLOG #3470, for
    # is_loopback_hop_host alone: smtp_hop_anchor_spec skips the internal CA for a loopback relay,
    # as resolve_trust_anchor does. It builds no context.
    "messagefoundry/auth/trust_anchors.py": frozenset(
        {"hashlib", "ssl", "messagefoundry.config.tls_policy"}
    ),
    # ADR 0068 (WP-14b): first-party 64-byte WebAuthn ceremony challenges (secrets.token_bytes) —
    # single-use, TTL'd, staged server-side (ASVS 6.7.2 evidence). The `webauthn` library (an optional
    # [webauthn] extra, lazy-imported inside this module's functions) performs the COSE signature
    # verification via cryptography — a CRYPTO_LIBRARY_MODULES trigger, so the delegated verification
    # is a first-class inventory token here, not merely §4 prose.
    "messagefoundry/auth/webauthn.py": frozenset({"secrets", "webauthn"}),
    # ADR 0041 (D1): SHA-256 content fingerprint of a loaded config bundle, recorded in the
    # config_reload audit to bind reviewed-commit -> loaded-bytes (integrity/attribution, not a secret).
    "messagefoundry/config/fingerprint.py": frozenset({"hashlib"}),
    # BACKLOG #299: the registry of CRL copies that live TLS contexts hold, keyed weakly by the
    # ssl.SSLContext itself so the expiry monitor can judge what a running hop loaded. It holds
    # contexts and public CRL metadata and performs no TLS or crypto operation. Its change
    # fingerprint is the builtin hash(), compared only inside one process; it is not a digest.
    "messagefoundry/config/loaded_crls.py": frozenset({"ssl"}),
    "messagefoundry/config/tls_policy.py": frozenset({"ssl"}),
    "messagefoundry/config/wiring.py": frozenset({"hashlib"}),
    # ADR 0154 (D6): the neutral credential leaf both the transports and the API depend on.
    # `hmac.compare_digest` over fixed-width SHA-256 digests of BOTH sides — the digesting is what
    # makes the comparison length-blind, so a credential's length cannot leak by timing. Not a
    # password hash (no KDF, no stored verifier): this compares a presented shared secret against a
    # configured one that is already in memory from env(). Password storage remains argon2 in
    # auth/passwords.py.
    "messagefoundry/credential.py": frozenset({"hashlib", "hmac"}),
    # CONSOLE-3 (ADR 0088: extracted from console/client.py to the Qt-free apiclient library): the
    # engine-client verifies the engine API server cert — the OS trust store (truststore.SSLContext,
    # a CRYPTO_LIBRARY_MODULES trigger) by default, or a pinned PEM via --cacert
    # (ssl.create_default_context), plus opt-in client-cert mTLS (load_cert_chain). Builds the
    # client-side TLS verification context, and on either branch pins the TLS 1.2 suites to
    # _APPROVED_TLS12_SUITES with set_ciphers (BACKLOG #300), so it offers nothing wider than
    # the engine listener's AEAD default. It pins the TLS 1.3 suites with set_ciphersuites too,
    # where the interpreter has that method (BACKLOG #2042; absent on CPython 3.14).
    "messagefoundry/apiclient/client.py": frozenset({"ssl", "truststore"}),
    # BACKLOG #1276 part A: the engine always serves TLS now and mints a self-signed placeholder when
    # no operator cert is configured. This harness supplies its own certificate instead — one pair
    # minted per run (ssl.create_default_context(cafile=...) pins to it) rather than chasing the one
    # the engine mints, so no client ever races a file that doesn't exist until the engine writes it.
    # Non-prod only: the pair lives in a per-process temp dir and covers loopback names alone.
    "harness/load/tlsmat.py": frozenset({"ssl"}),
    # Vault BACKLOG #2719: CI and load rigs sign in. This module draws the rig Administrator's
    # per-run password (secrets.token_hex) and signs in over the engine's TLS listener with a
    # verifying context (ssl.create_default_context, pinned to a PEM when one is given; there is
    # no verification-off path). Test tooling: the password is hashed by the same argon2id path
    # as any local account, in a store the rig provisions. This module never writes it to a
    # file or prints it.
    "harness/load/rigadmin.py": frozenset({"secrets", "ssl"}),
    # Vault BACKLOG #2354: these two rigs open a server store against a self-signed dev container
    # directly, so they pass an explicit warn HopPosture; a missing posture now refuses the escape.
    # A value type only: no context is built through it.
    "harness/load/connscale/runner.py": frozenset({"messagefoundry.config.tls_policy"}),
    "harness/load/shardcert.py": frozenset({"messagefoundry.config.tls_policy"}),
    # ADR 0041 (D3): SHA-256 hashes of the loaded first-party modules vs the wheel dist-info/RECORD at
    # startup self-attestation — drift detection (integrity/tamper-evidence, not a secret); the engine
    # alerts by default and (opt-in) fails closed on drift.
    "messagefoundry/integrity.py": frozenset({"hashlib"}),
    # BACKLOG #202 (ADR 0080): native TLS-syslog off-box forwarding wraps the syslog TCP socket in an
    # ssl.SSLContext (forward_protocol="tls") — verified against forward_tls_ca_file per forward_tls_verify,
    # with opt-in client-cert mTLS. Transport-layer confidentiality for the off-box audit/log stream; the
    # default udp/tcp forwarders and the no-collector path use no crypto.
    "messagefoundry/logging_setup.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # BACKLOG #31: XML-DSig signature verification for the XML codec runs via signxml (which pulls in
    # cryptography + hashlib for the DSig digest/signature primitives). The hashlib import in
    # signature.py is the crypto-inventory anchor making that otherwise-transitive provenance visible.
    "messagefoundry/parsing/xml/signature.py": frozenset({"cryptography", "hashlib"}),
    # BACKLOG #71/#72: the `cert` CLI group's PKI primitives live in ONE module — PKCS#12/.pfx import
    # (pkcs12.load_key_and_certificates), the read-only cert inventory (x509 load + SAN/notAfter facts),
    # and self-signed dev-cert minting (EC P-256 CertificateBuilder + SHA-256). pipeline/cert_expiry.py's
    # `_inspect` delegates its load/notAfter/days path here too (read_cert_facts), so it no longer imports
    # `cryptography` directly — this is the single cert-tooling crypto call site. BACKLOG #1352:
    # .pfx import also decrypts each PKCS#12 EncryptedData part (PBKDF2 + AES-CBC) so keywrap can
    # check the key bags inside before the bundle loads.
    # BACKLOG #4948: IssuerIndex loads the client CA bytes the live context already loaded into a
    # scratch ssl.SSLContext, to check it indexed exactly the CA certificates OpenSSL took, and a
    # count of the others OpenSSL's count can match. The
    # scratch context is discarded: it serves no handshake and changes no hop's trust.
    "messagefoundry/pki.py": frozenset({"cryptography", "ssl"}),
    # BACKLOG #1748: hashlib = sha256 of a partner-chosen FILE NAME, so `safe_name` can put a short,
    # stable label in a log line where the cleartext name (which can embed an MRN) must never go. The
    # same derived-id, never-a-secret use as transports/file.py's dedup key below, and likewise not a
    # keyed primitive; it identifies a file across log lines, it does not de-identify one.
    "messagefoundry/redaction.py": frozenset({"hashlib"}),
    # ASVS 6.4.5: the expiry monitor's PEM path still delegates to pki.read_cert_facts above, but the
    # service-caller arm inspects a cert the engine only ever SEES at the mTLS handshake, which arrives
    # as an `ssl.getpeercert()` DICT rather than PEM bytes. `ssl.cert_time_to_seconds` parses that dict's
    # OpenSSL-textual `notAfter` — the stdlib parser rather than a hand-rolled one. Read-only date
    # arithmetic on an ALREADY-VERIFIED cert: it builds no SSLContext, reads no key material, and makes
    # no trust decision (the chain was verified by the listener long before this runs).
    # BACKLOG #3176: before it advises a restart into a changed CA file, the scan judges the CRLs in
    # it through tls_policy.judge_crl_bytes, which reads the CRL fields. It
    # loads those bytes into a scratch context (tls_policy.crl_scratch_context) to read the CA
    # certificates OpenSSL takes from them, and checks each CRL's signature against those through
    # pki.judge_crl_signatures (a public-key verify), which tells a signature proven bad from one
    # it could not confirm (BACKLOG #3512). The scratch context is discarded: it serves no
    # handshake and changes no hop's trust.
    "messagefoundry/pipeline/cert_expiry.py": frozenset(
        {"messagefoundry.config.tls_policy", "ssl"}
    ),
    # BACKLOG #299: applies a replaced CRL file to the live TLS contexts that hold an older copy. It
    # loads CRL bytes into a scratch ssl.SSLContext (tls_policy.crl_scratch_context, which also proves
    # OpenSSL loads exactly the CRLs judged) to find any certificate before the live load, then
    # adds them to the live context with load_verify_locations(cafile=). It judges the bytes with
    # tls_policy.judge_crl_bytes, which reads the CRL fields, and checks each CRL's signature against
    # the hop's own CA certificates through pki.crl_signature_finding (a public-key verify). No key
    # material, no new trust: a certificate the hop does not already trust refuses the reload.
    "messagefoundry/pipeline/crl_reload.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # ASVS 11.3.4 (#301): the periodic AES-GCM invocation-reserve refill runner reads the live
    # cipher's key_id + per-key bound through the store.crypto seam — no direct stdlib crypto import.
    "messagefoundry/pipeline/gcm_invocations.py": frozenset({"messagefoundry.store.crypto"}),
    # ASVS 13.3.4 (BACKLOG #282): the secret-rotation watcher fingerprints each tracked secret with a
    # KEYED MAC — hmac.new(key, value, sha256), never a salted hash — to auto-detect rotation without
    # persisting or logging any value. hashlib supplies the SHA-256 digestmod for that HMAC. BACKLOG
    # #3472 (ADR 0213): the key is a per-row random 32 bytes from secrets.token_bytes, and the key,
    # the MAC and the row's class id are sealed together as a store-cipher cell through the
    # store.crypto seam (seal_rotation_fingerprint / open_rotation_fingerprint), so the key is never
    # derived from the DEK and a DEK rotation re-seals the cell instead of moving it. BACKLOG #3421:
    # the same seam supplies the stored fingerprints' scheme tags (KEY_ID_SCHEME, scheme_tagged,
    # read_scheme_tag): string tagging and parsing, no primitive.
    "messagefoundry/pipeline/secret_rotation.py": frozenset(
        {"hashlib", "hmac", "messagefoundry.store.crypto", "secrets"}
    ),
    # Vault BACKLOG #2608: the refused-body allowance records, through store.crypto's
    # refused_body_digest, a KEYED digest of each body refused before ingress: HMAC-SHA256 under a key
    # HKDF-SHA256 derives from the in-heap audit-chain key under its own label. The section 4 row
    # "Refused inbound body digest" is the crypto record; docs/CONFIGURATION.md says when it is kept.
    "messagefoundry/pipeline/refused_body.py": frozenset({"messagefoundry.store.crypto"}),
    # ADR 0049 (#60): the DR BackupRunner SHA-256s the consistent store snapshot (recorded in the
    # manifest + the dr_backup audit row as a PHI-free integrity fingerprint) and re-derives the key_id
    # fingerprint via the backup codec; the AEAD itself is delegated to store/backup_codec.py — a
    # CRYPTO_SEAM_MODULES import, so that delegation is now a first-class inventory token.
    # BACKLOG #1167: `_select_decrypt_key` walks the whole keyring and compares each key_id fingerprint
    # to the archive header's with hmac.compare_digest, so the work does not depend on where the match
    # sits. A comparison only; no key is derived or MACed here.
    # ADR 0049 AC-13 adds the store-cipher seam (store/crypto.py): the FULL restore-verify opens the
    # snapshot's cipher-covered cells through the store's own cipher, under the same cell-bound AAD the
    # store writes (cell_aad, ASVS 11.3.3), to prove the PHI is readable and not merely that a SQLite
    # file opened. No primitive is implemented here — the cipher is built by build_store_cipher and the
    # AEAD runs inside it; the walk that calls it, and the cell AAD, are store/cipher_cells.py's
    # (BACKLOG #1719), and this module holds only the fail-closed StoreKeylessError verdict.
    # Vault BACKLOG #2983 adds the tls_policy import, for one name: HopPosture, a value type. The
    # backup runner holds the instance posture and hands it to the key resolve and the full verify,
    # so the Vault hop they can dial is judged as `serve` judges it. Builds no context.
    # pipeline/dr.py names the same type for the same reason: the DR coordinator hands the engine's
    # posture to the cold-seed verify. It calls no crypto of its own.
    "messagefoundry/pipeline/dr.py": frozenset({"messagefoundry.config.tls_policy"}),
    "messagefoundry/pipeline/dr_backup.py": frozenset(
        {
            "hashlib",
            "hmac",
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.backup_codec",
            "messagefoundry.store.crypto",
        }
    ),
    # ADR 0073: rendezvous (HRW) outbound-lane ownership for engine shards — sha256 as a STABLE,
    # process-independent hash (the salted builtin hash() differs per process, which would let two
    # shards disagree on a lane's owner). Deterministic placement, not a security control, no secret
    # material involved.
    "messagefoundry/pipeline/sharding.py": frozenset({"hashlib"}),
    # ADR 0087 (#197) — secrets = a fresh 16-byte token_hex per DISPATCH, carried as that call's
    # request id and bound on the way back. This IS a security control: a grandchild the sandboxed
    # Handler spawns inherits fd 1 (the response pipe) and outlives the worker's kill, so a DERIVABLE
    # id (a per-spawn nonce plus a counter) would let the code running one call pre-stage the answer to
    # the next — for an `accepts=` predicate, a routing-verdict flip with no ERROR and no disposition
    # anomaly. Unpredictability is the whole property, hence secrets rather than random.
    "messagefoundry/pipeline/sandbox.py": frozenset({"secrets"}),
    # ADR 0049 (#60): the .mfbak DR-backup archive codec — a chunked AES-256-GCM streaming framing
    # (cryptography AESGCM) keyed by the existing store DEK, with a SHA-256 (hashlib) header digest bound
    # as per-frame AAD + the one-way key_id fingerprint. Net-new crypto surface; the store DEK key source
    # is reused, the cipher mechanism is new. ADR 0196 (BACKLOG #2070) adds the store.crypto seam: a
    # format-2 archive is sealed under the store's data sub-key, derived there from the DEK and the
    # header's salt (derive_store_data_key / parse_store_salt), so both ends share one derivation.
    "messagefoundry/store/backup_codec.py": frozenset(
        {"hashlib", "cryptography", "messagefoundry.store.crypto"}
    ),
    # BACKLOG #1719: a read-only declaration of the store's composite-key cipher cells, each with the
    # columns its writer binds into the cell AAD, built with cell_aad through the store.crypto seam.
    # Its read_cipher_cells walk decrypts each sealed value through the store cipher it is handed
    # (built by build_store_cipher), for the full restore-verify and `cipher-audit`. It never
    # encrypts, and implements no primitive: the AEAD runs inside the cipher.
    "messagefoundry/store/cipher_cells.py": frozenset({"messagefoundry.store.crypto"}),
    # crypto.py also derives the audit-chain HMAC key (#190) via HKDF-SHA256 (cryptography) from the
    # store DEK — no new import (still hashlib + cryptography), an additive key-derivation off the DEK.
    # ADR 0196 (BACKLOG #2070) derives the per-store data sub-key the same way, HKDF-SHA256 over the
    # DEK with the store salt in `info`, computed as its RFC 5869 HMAC steps so the cipher keeps an
    # OpenSSL HMAC context rather than the DEK; still the same two imports.
    "messagefoundry/store/crypto.py": frozenset({"hashlib", "cryptography"}),
    # Vault BACKLOG #3411 (key custody, slice S3): the custody primitives. cryptography = the
    # recovery wrap, AES-256-GCM under HKDF-SHA256 of the recovery key with the store id in the
    # associated data; hashlib = the SHA-256 recovery-key checksum; hmac = compare_digest for that
    # checksum and for key equality. The master key is minted from os.urandom.
    "messagefoundry/store/custody.py": frozenset({"cryptography", "hashlib", "hmac"}),
    # Vault BACKLOG #3411 (key custody S3 part B3b): the host key provider's wiring. cryptography =
    # HKDF-SHA256 of the master key into the store key the in-process cipher opens with; the
    # keyprovider import is its KeyProviderError base. Minting and the recovery wrap go through
    # store/custody.py.
    "messagefoundry/store/custody_host.py": frozenset(
        {"cryptography", "messagefoundry.store.keyprovider"}
    ),
    # ASVS 11.3.4 (#301): the persisted per-key_id AES-GCM invocation bound (cipher_meta table) reads
    # the cipher reserve-block size + AesGcmCipher/Cipher types through the store.crypto seam. ADR 0196
    # adds the store-salt bind at open, which draws a candidate salt through new_store_salt.
    "messagefoundry/store/gcm_bound.py": frozenset({"messagefoundry.store.crypto"}),
    # BACKLOG #1174: the sealed read-through caches (transform state + reference sets) seal each value
    # under a per-process AES-256-GCM key built through store.crypto._install_key (lock + wipe of the
    # key buffer). Memory hygiene for decoded cache values, not at-rest protection.
    "messagefoundry/store/sealed_cache.py": frozenset({"messagefoundry.store.crypto"}),
    # BACKLOG #2592: row integrity seals. hmac = HMAC-SHA256 over a typed row encoding under a key
    # derived (HKDF, through the store.crypto seam) from the store key's authorization root; hashlib =
    # the SHA-256 the HMAC runs over; compare_digest for the constant-time verify.
    "messagefoundry/store/row_seal.py": frozenset(
        {"hashlib", "hmac", "messagefoundry.store.crypto"}
    ),
    # BACKLOG #2593: builds the AES-GCM associated data a queue payload cell is sealed under (the
    # row's routing fields) and opens the cell through the store cipher seam. No key of its own.
    "messagefoundry/store/queue_tag.py": frozenset({"messagefoundry.store.crypto"}),
    # BACKLOG #2593: builds the AES-GCM associated data a message cell (bound to its channel) and a
    # preset's criteria (bound to its owner) are sealed under, and opens those cells through the store
    # cipher seam. No key of its own. BACKLOG #5970: to tell a Transit decrypt 400 that names the
    # key version (retired or unknown) from any other, it reads the reply with
    # crypto_transit's bounded reader and its fault set and keyprovider_vault's 400 test; it makes
    # no Transit call of its own.
    "messagefoundry/store/cell_tag.py": frozenset(
        {
            "messagefoundry.store.crypto",
            "messagefoundry.store.crypto_transit",
            "messagefoundry.store.keyprovider_vault",
        }
    ),
    # BACKLOG #5651: the embedded-document strip's shared batch transform opens each candidate's raw
    # cell through cell_tag and re-seals the stripped body through the store cipher, under the row's
    # tag. From store.crypto it takes at least the Cipher type, CipherError, gave_no_verdict (to tell
    # a key-service outage from a bad value) and detached (to clear a returned error's traceback).
    # No key of its own.
    "messagefoundry/store/document_strip.py": frozenset({"messagefoundry.store.crypto"}),
    # ADR 0064: hashlib = the sha256 CONTENT hash of the shipped schema-DDL batch, stored in the
    # schema_meta marker so a current DB's open can skip the batch + the exclusive schema lock.
    # Content addressing / cache invalidation — not a security control, no secret material involved.
    # store.crypto seam (#282) + ASVS 11.2.4 (#301): each backend imports the cipher's
    # MARKER_PREFIX + cell_aad/CipherError to encrypt/decrypt PHI columns through the shared cipher
    # seam (delegated at-rest crypto). No key is held/derived here and no digest is COMPUTED here —
    # the digest primitive stays the shared audit_row_hash in store/store.py, so all three backends
    # produce byte-identical chains. BACKLOG #1904 dropped `hmac` from both: the constant-time audit
    # walk moved into the shared `verify_audit_rows` in store/store.py, which carries it.
    "messagefoundry/store/postgres.py": frozenset(
        {
            "messagefoundry.config.tls_policy",
            "hashlib",
            "ssl",
            "messagefoundry.store.crypto",
        }
    ),
    "messagefoundry/store/sqlserver.py": frozenset(
        {"messagefoundry.config.tls_policy", "hashlib", "messagefoundry.store.crypto"}
    ),
    # #190: hmac = the keyed HMAC-SHA256 audit-chain digest (audit_row_hash) — tamper-evidence that a
    # row-writer without the store DEK cannot forge — and, since BACKLOG #1904, the constant-time walk
    # all three backends share (verify_audit_rows); hashlib = the keyless SHA-256 chain, the audit
    # key-range digest (ADR 0193) + delivery/body digests. The HMAC key is HKDF-derived (in crypto.py) from the DEK. store.crypto seam = the at-rest
    # cipher (MARKER_PREFIX/cell_aad/CipherError) it drives over the PHI columns. BACKLOG #1904
    # (ADR 0193): it also names each audit key by store.crypto.audit_key_id, a one-way SHA-256 id of
    # the DERIVED audit key, so a verify after a rotation picks the key each keyed range was MAC'd
    # under. The id is non-secret: neither key can be recovered from it.
    # Vault BACKLOG #3411: the keyprovider import is KeyProviderError, the base of the store id pin's
    # refusal; the pin compares store ids, which are not secret, and runs no crypto.
    "messagefoundry/store/store.py": frozenset(
        {"hashlib", "hmac", "messagefoundry.store.crypto", "messagefoundry.store.keyprovider"}
    ),
    # BACKLOG #1178 (ASVS 12.3.1): probe_tcp_reachable builds NO context -- it accepts the caller's
    # and hands it to asyncio.open_connection, so the connection test crosses the same hop the send
    # path does instead of opening a plaintext socket to a tls=true partner. ssl is imported for the
    # parameter's type and to tell an ssl.SSLError (handshake) from a plain OSError (connect) in the
    # failure message. There is no plaintext retry: that downgrade is what 12.3.1 forbids.
    # THE TEST TO APPLY AT THE NEXT SITE, because "it only passes a context through" is the argument
    # that reaches for the escape: does this module DECIDE anything about the crypto, or only carry
    # inputs to something that does? The SMTP cells carry — `build_smtp_tls_context` decides for all
    # three, which is why exactly one file is registered for them and the `pipeline/` call sites stay
    # `ssl`-free. A module holding a conditional that changes verification behaviour is the opposite
    # case, and taking the escape there manufactures the #1164 state deliberately: not undocumented
    # but UNSEEN, which is the one state a green cannot report.
    "messagefoundry/transports/base.py": frozenset({"ssl"}),
    # ADR 0025: the DICOM C-STORE SCP's server SSLContext (Phase 1) + the C-STORE SCU's client SSLContext
    # (Phase 2) for DICOM-over-TLS (the MLLP inbound/outbound posture).
    "messagefoundry/transports/dicom.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # ADR 0025 Phase 2: a per-request random multipart boundary (secrets.token_hex) for the DICOMweb
    # STOW-RS body, generated absent from the object bytes (RFC 2046 §5.1.1) — framing, not a secret.
    # Vault BACKLOG #5511: tls_policy.refuse_chain_check_on_os_roots, a build-time refusal that
    # decides nothing about the context; the anchored opener is still built by rest.py.
    "messagefoundry/transports/dicomweb.py": frozenset(
        {"messagefoundry.config.tls_policy", "secrets"}
    ),
    # ADR 0085: DIRECT-HISP outbound S/MIME — cryptography.serialization.pkcs7 SIGN then ENCRYPT of the
    # Handler body + x509 recipient-cert / trust-anchor cross-validation at construction. No new dependency.
    # #323: ssl = the SMTP/HISP relay's TRANSPORT hop, a separate concern from the S/MIME message
    # layer above. The context is built by tls_policy.build_smtp_tls_context and handed to smtplib,
    # which otherwise defaults to ssl._create_stdlib_context -- which IS _create_unverified_context
    # (CERT_NONE / check_hostname=False). CERT_NONE only under the CLAMPED tls_verify=false escape.
    # BACKLOG #1167 (ASVS 11.2.4): hmac.compare_digest for the signing key / cert public-key match.
    "messagefoundry/transports/direct.py": frozenset(
        {"hmac", "messagefoundry.config.tls_policy", "cryptography", "ssl"}
    ),
    # #323: EMAIL outbound STARTTLS (587) / implicit TLS (465). Same factory, same reason as above --
    # an explicit verifying context anchored to the OS roots, a per-connection tls_ca_file, or
    # [tls].internal_ca_file (ADR 0093), because smtplib's own default verifies nothing.
    "messagefoundry/transports/email.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # ADR 0129 (#142): hashlib = sha256 of a source file's identity (name+mtime+size) as a HASHED dedup
    # key for the leave-in-place processed_files ledger — a DERIVED id, never a cleartext filename (which
    # can embed an MRN), never logged. Not a secret/keyed primitive.
    "messagefoundry/transports/file.py": frozenset({"hashlib"}),
    # ADR 0023: the inbound HTTP/1.1 listen source reuses MLLP's _mllp_ssl_context (server=True) to
    # build its per-connection HTTPS server identity (+ opt-in mTLS) — the same MLLP inbound-TLS posture.
    "messagefoundry/transports/http_listener.py": frozenset({"ssl"}),
    "messagefoundry/transports/mllp.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # SEC-001 (CWE-295): FTPS (ftplib.FTP_TLS) builds a verifying ssl.create_default_context() for the
    # remote-file connector's TLS control/data channel; CERT_NONE only under the insecure_tls_allowed()
    # escape, mirroring mllp.py's outbound posture. ADR 0129 (#142): hashlib = sha256 of a remote file's
    # name+size as a HASHED dedup key for the leave-in-place processed_files ledger (a derived id, never
    # a cleartext filename).
    # BACKLOG #1164. The row this seam entry EXISTS to surface: the FHIR destination resolves a
    # signer (`signer_from_destination`) and emits detached JWS signature headers per request, so
    # it performs signature crypto through the signing seam with none of the six stdlib imports of
    # its own. It appeared nowhere in this gate before the seam entry was added.
    # #1180 (ASVS 12.3.4) adds the TLS-policy seam alongside it: the same hop now resolves its
    # trust anchor through the common helper instead of building a context of its own.
    "messagefoundry/transports/fhir.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.transports.signing"}
    ),
    # BACKLOG #1352: `cryptography` reads an unencrypted SFTP client key only to size its RSA modulus
    # at construction; paramiko still does the load that authenticates.
    "messagefoundry/transports/remotefile.py": frozenset(
        {"messagefoundry.config.tls_policy", "ssl", "hashlib", "cryptography"}
    ),
    "messagefoundry/transports/rest.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.transports.signing", "ssl"}
    ),
    # BACKLOG #296: `secrets` draws the random `jti` in client_assertion_claims, the one RFC 7523
    # claim builder the SMART client and the OIDC private_key_jwt client share.
    "messagefoundry/transports/signing.py": frozenset({"cryptography", "hmac", "secrets"}),
    # ADR 0024: the SMART Backend Services client_assertion JWT. Its claims (and their random `jti`)
    # and its signature both come from signing.py since BACKLOG #296.
    "messagefoundry/transports/smart.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.transports.signing"}
    ),
    # BACKLOG #1171 retired ws_password_type='digest', which was this file's only hashlib use (the
    # WS-Security PasswordDigest SHA-1 construction). The row is bidirectional, so the token had to go
    # with the code or the gate would red the other way.
    "messagefoundry/transports/soap.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.transports.signing", "ssl"}
    ),
    # BACKLOG #300: the Vault clients' strict reply adapter gives each new verifying https connection
    # a context from the factory tls_policy.assert_hvac_tls_suites returned, which builds, narrows
    # and asserts it, and loads requests' CA onto it. It refuses a CERT_NONE connection.
    # BACKLOG #2317 adds the tls_policy import: the cleartext-hop authority (is_loopback_hop_host,
    # insecure_hop_disposition) refuses an http:// Vault that is not loopback reached directly. That
    # is a posture decision on the scheme, and it calls no cipher or context.
    # Vault BACKLOG #4028 adds hashlib: SHA-256 of the raw ambient proxy value keys the
    # disclosure, logged once per hop and distinct proxy value. A dedupe key, not a security
    # control and not key material; what it keeps out of memory, and what it does not, is the
    # section 4 row "Vault hop ambient-proxy disclosure dedupe".
    "messagefoundry/transports/strict_requests.py": frozenset(
        {"hashlib", "messagefoundry.config.tls_policy", "ssl"}
    ),
    # ADR 0113 (2026-07-22 amendment): the tray's TOKENLESS /health + /ui probes must verify the
    # engine's server cert when the loopback bind serves https. BACKLOG #1276 part B: given the
    # engine's cert, it pins trust to exactly that PEM (ssl.create_default_context with cafile=);
    # otherwise, or while the pin cannot load yet, it builds the same OS-trust-store context the
    # engine client uses (truststore.SSLContext, lazily imported). https only, and no verify=False
    # escape at all (the tray holds no credential to protect, but an unverified probe could not
    # tell the engine from an impostor). truststore (a CRYPTO_LIBRARY_MODULES trigger) supplies the
    # OS-trust-store context. BACKLOG #300 (owner ruling R3, 2026-09-27): both contexts are narrowed
    # with set_ciphers (and set_ciphersuites where it exists) to a pinned copy of the approved list.
    "messagefoundry/tray/probe.py": frozenset({"ssl", "truststore"}),
    # ADR 0134 (#125/#126): secrets = the random 32-hex uploaded-file id (secrets.token_hex, the
    # path-traversal-safe on-disk identity + tmp-file suffix); hashlib = sha256 of an uploaded file's
    # bytes (integrity/dedup metadata). Body encryption at rest rides the store cipher — the
    # store.crypto seam (Cipher, cell_aad) it imports directly, now a first-class inventory token.
    "messagefoundry/uploads.py": frozenset({"hashlib", "secrets", "messagefoundry.store.crypto"}),
    # BACKLOG #1178 (ASVS 12.3.1): live_smoke_ssl_context is the verifier's CLIENT context for a
    # `messagefoundry verify --smoke live --smoke-tls` run against a tls = true MLLP inbound, so the
    # smoke stops writing a synthetic message body onto a bare socket. It resolves its posture
    # through the shared seam (harden_kex_groups / harden_cipher_suites / harden_verify_flags)
    # rather than inheriting the interpreter's defaults, and offers NO verify-off escape -- a smoke
    # that accepts any certificate proves the port answers, not that it is the engine.
    "messagefoundry/verify/smoke.py": frozenset({"messagefoundry.config.tls_policy", "ssl"}),
    # --- BACKLOG #282: modules the seam / library / non-messagefoundry-root widening newly surfaces ---
    # The CLI (gen-key / rotate-key / serve): mints the store DEK (store.crypto.generate_key),
    # gates a keyless PHI start, and surfaces KeyProviderError — all delegated through the store seams,
    # with zero direct stdlib-crypto import in the module. rotate-key stamps a new DEK key-id only
    # when it CHANGED, and compares it to the stored fingerprint through
    # pipeline.secret_rotation.fingerprint_changed (fingerprints_equal): constant-time over bytes, the
    # same compare the rotation watcher uses (ASVS 11.2.4, BACKLOG #1167), never a bare `!=`. A
    # stored scheme tag it does not know is refused and re-stamped with its dates kept (#3421).
    # BACKLOG #296: provision-admin also imports SigningError, to give a refused OIDC
    # private_key_jwt key a fixed text; it signs nothing.
    "messagefoundry/__main__.py": frozenset(
        {
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.crypto",
            "messagefoundry.store.keyprovider",
            "messagefoundry.transports.signing",
        }
    ),
    # ADR 0019 §5: the `vault` connector-secret provider does a Vault KV v2 read of a connector
    # credential (AD bind / SMTP password) over hvac, fail-closed, value never logged — the delegated
    # transport/crypto is hvac's (behind the optional [vault] extra, lazy-imported). tls_policy since
    # ADR 0180: hvac exposes no SSLContext, so `_build_client` asserts this hop's suite list (ASVS
    # 12.1.2) before the client is constructed. Since BACKLOG #300 that assertion builds and narrows
    # the context too, and `_build_client` mounts it.
    # #1180 (ASVS 12.3.4): also resolves the Vault hop's trust anchor through the TLS-policy
    # seam, so an operator-named internal CA reaches hvac's single `verify=` bundle path.
    "messagefoundry/config/secretprovider_vault.py": frozenset(
        {"hvac", "messagefoundry.config.tls_policy"}
    ),
    # Vault BACKLOG #2983: the two provider dispatches name HopPosture, a value type, only to hand
    # the caller's instance posture to the external provider they load. The revocation guard that
    # reads it is in transports/strict_requests.py. Neither builds a context or calls crypto.
    "messagefoundry/config/secretprovider.py": frozenset({"messagefoundry.config.tls_policy"}),
    "messagefoundry/store/keyprovider.py": frozenset({"messagefoundry.config.tls_policy"}),
    # BACKLOG #31: the lazy [xml]-extra loader for signxml (which pulls cryptography for the XML-DSig
    # digest/signature primitives). The sibling parsing/xml/signature.py hashlib anchor already
    # documents the DSig primitives; this loader is where the signxml dependency actually enters.
    "messagefoundry/parsing/xml/_deps.py": frozenset({"signxml"}),
    # ADR 0019 / 0138: build_store_cipher — the cipher + key-provider FACTORY. Resolves the in-process
    # aesgcm cipher (store.crypto) or the Vault-Transit cipher (store.crypto_transit, function-local)
    # and the key provider (store.keyprovider); every primitive is delegated through the seams.
    "messagefoundry/store/base.py": frozenset(
        {
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.crypto",
            "messagefoundry.store.crypto_transit",
            "messagefoundry.store.keyprovider",
        }
    ),
    # ADR 0138: TransitCipher — every at-rest AEAD op AND the audit-chain MAC run INSIDE Vault Transit
    # over the hvac seam (reached via keyprovider_vault._build_client), reusing store.crypto's markers /
    # AuditMacFn / CipherError and keyprovider's errors. It imports NONE of the six stdlib crypto
    # modules, so the seam trigger is what makes this all-delegated at-rest crypto site visible at all
    # (the plaintext DEK never enters engine heap — ASVS 13.3.3). This is #282's canonical target.
    # Vault BACKLOG #2983 adds the tls_policy import, for one name: HopPosture, a value type that
    # build_transit_cipher hands to the shared client build.
    "messagefoundry/store/crypto_transit.py": frozenset(
        {
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.crypto",
            "messagefoundry.store.keyprovider",
            "messagefoundry.store.keyprovider_vault",
        }
    ),
    # ADR 0019: the Vault Transit KeyProvider envelope-unwraps the store DEK INSIDE Vault over hvac
    # (fail-closed; key material never logged), reusing store.keyprovider's errors + retired-key split.
    # tls_policy since ADR 0180: `_build_client` asserts this hop's suite list (ASVS 12.1.2), and since
    # BACKLOG #300 mounts the narrowed context that assertion builds. crypto_transit shares this
    # construction point, so its client inherits it.
    # #1180 (ASVS 12.3.4): also resolves the Vault hop's trust anchor through the TLS-policy seam.
    "messagefoundry/store/keyprovider_vault.py": frozenset(
        {
            "hvac",
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.keyprovider",
        }
    ),
    # BACKLOG #305 (ASVS 13.2.2): check-privileges reads each Vault token's own policies and
    # capabilities through the providers' own client builders (store_vault_client, the Transit
    # cipher's and the KEK's required-path helpers), so it carries their TLS narrowing, anchor and
    # cleartext refusal and builds no client of its own. tls_policy and keyprovider are imported only
    # to recognise the engine's fixed-text refusals (InsecureHopRefused, KeyProviderError). hashlib:
    # a SHA-256 digest of each Vault token, held in memory only to tell whether two hops hold the
    # same token, and never printed. No encrypt, decrypt, MAC or key load.
    "messagefoundry/privilege_probes.py": frozenset(
        {
            "hashlib",
            "messagefoundry.config.tls_policy",
            "messagefoundry.store.crypto_transit",
            "messagefoundry.store.keyprovider",
            "messagefoundry.store.keyprovider_vault",
        }
    ),
    # --- non-messagefoundry roots (#283's _CRYPTO_SITES_OUTSIDE_THE_PACKAGE, now walked by this gate) ---
    # ASVS 3.4.7/3.4.8: mints the per-response CSP script nonce (secrets) stamped into <script> for the
    # effective-https /ui nonce-CSP. A single-use per-response nonce, not a stored key.
    "messagefoundry_webconsole/_security.py": frozenset({"secrets"}),
    # The standalone tee CLI builds the ssl context (create_default_context, or a cafile via --cacert;
    # CERT_NONE only under the explicit --insecure escape) for the tee's https engine-API pulls.
    "tee/__main__.py": frozenset({"ssl"}),
    # ADR 0030: the byte-identical vendored twin of messagefoundry_toolkit/anon/keying.py -- keyed
    # BLAKE2b (hashlib) derives the deterministic, per-dataset, one-way pseudonymization seed. Kept in
    # lockstep with the toolkit copy by the parity test.
    "tee/anon/keying.py": frozenset({"hashlib"}),
    # #14: the tee's stdlib MEFOR engine-API client accepts an optional ssl.SSLContext for authenticated
    # GETs against an https engine (the tee stays stdlib-only; no mTLS / rich-retry client).
    "tee/mefor_api.py": frozenset({"ssl"}),
    # ADR 0155: the DAST scan target generates a THROWAWAY per-run password (secrets.token_urlsafe) for
    # the two ephemeral scan identities it provisions into a store it creates empty in a temp directory
    # and destroys with it. Not a key and never persisted: a checked-in constant would be strictly
    # weaker, and the alternative — an operator-supplied credential — is the optional escape hatch only.
    # ADR 0156: SHA-256 over the OWASP ASVS corpus FILE, to pin it to the tagged v5.0.0_release
    # asset. Integrity of a build input, not a security control: no secret, no key, no message
    # authentication, and nothing user- or PHI-derived is hashed. It exists because the corpus was
    # originally fetched from `master` (the bleeding-edge branch, where a rolling "latest" release
    # republishes identical filenames) and happened to match the release by luck — so the digest is
    # recorded and recomputed rather than assumed. Non-cryptographic alternatives were rejected only
    # because SHA-256 is already the tree's convention for file pinning.
    "scripts/asvs/scorecard.py": frozenset({"hashlib"}),
    # Same class as the line above, registered for the same reason: SHA-256 over the SCORECARD FILE,
    # printed truncated so a run states WHICH revision of the record it read. Two runs reporting
    # different counts are otherwise indistinguishable from one run whose input changed underneath
    # it. No secret, no key, no message authentication, nothing user- or PHI-derived — the digest is
    # an identifier in a log line. It covers the record itself rather than a build input, which is
    # the only way it differs from the entry above.
    "scripts/asvs/prove_report.py": frozenset({"hashlib"}),
    # BACKLOG #1405, the SAME class again: SHA-256 over the SCORECARD FILE, truncated into the anchor
    # report's header so a run states WHICH revision of the record it read. A digest rather than a
    # commit ref because the record lives in a DIFFERENT repository, so a ref printed here names a
    # commit the reader cannot resolve from this one. No secret, no key, no message authentication,
    # nothing user- or PHI-derived: it is an identifier in a log line.
    "scripts/asvs/anchor_report.py": frozenset({"hashlib"}),
    # Vault BACKLOG #3411 wave 3.1, a CI spike that ships nothing: SHA-256 over a synthetic constant,
    # signed with a P-256 CNG key the run makes and deletes, to ask whether an AppContainer can use
    # the service account's key store; and SHA-256 over a DPAPI blob, to show the container was
    # handed the service's exact bytes. No secret, no product key, nothing user- or PHI-derived.
    "scripts/ci/appcontainer_spike_worker.py": frozenset({"hashlib"}),
    "scripts/security/dast_target.py": frozenset({"secrets"}),
    # BACKLOG #1426: `secrets.token_hex` names a symbol that CANNOT be on the ref, for the negative
    # arm of the subject-exists screen's own control. Unpredictability is not the property being
    # bought -- absence is. It draws from the CSPRNG because a 128-bit tail is the cheapest way to be
    # sure the name was never committed, and because generating it is what keeps it out of the file
    # the probe greps: a hard-coded sentinel matched its own source line and made the screen exit 2
    # on every clone. No secret, no key, no message authentication, nothing user- or PHI-derived: it
    # is a string asserted to be absent.
    # BACKLOG #1220: SHA-256 over the DISCOVERED engine/console seam surface, truncated to 16 hex
    # characters, to give ENGINE_UI_SEAM an identity nobody chooses by hand. A CHANGE DETECTOR, not a
    # security control: no secret, no key, no message authentication, and nothing user- or PHI-derived
    # is hashed -- the input is a serialization of public type signatures and field names. What it
    # needs is accidental-collision avoidance across the distinct contract surfaces this project will
    # ever produce, and 64 bits gives 2.7e-12 at 10,000 surfaces (about 500x the ~20 seam moves to
    # date). Preimage resistance buys nothing here: anyone who could craft a colliding surface already
    # has commit access to _ui_seam.py, where writing the constant directly is strictly easier.
    # SHA-256 rather than BLAKE2 or a non-approved digest only because the engine renders a fips_mode
    # attestation, and a non-approved hash in the shipped surface invites a FIPS question for no gain.
    "scripts/webconsole_seam_snapshot.py": frozenset({"hashlib"}),
    # BACKLOG #1433, the SAME class as the three entries above: SHA-256 over the shipped
    # common-password CORPUS FILE, recorded in the generated block of its .NOTICE so the notice's
    # counts and the file they describe cannot drift apart unnoticed. A CHANGE DETECTOR, not a
    # security control -- no secret, no key, no message authentication, and nothing user- or
    # PHI-derived: the input is a published third-party wordlist committed beside the digest. It is
    # taken over LF-NORMALIZED bytes so the recorded value does not depend on the platform a
    # checkout was made on. SHA-256 rather than a cheaper non-cryptographic digest only because it
    # is already this tree's convention for pinning a file, and a second convention buys nothing.
    "scripts/security/build_password_corpus.py": frozenset({"hashlib"}),
    # BACKLOG #1578: at least three digests, recorded in or checked against
    # `.github/actions/cla-assistant-lite/provenance.cdx.json`. SHA-256 over the vendored CLA
    # action's files and over the upstream bundle body. SHA-1 as git's blob id for the vendored
    # lockfile (`usedforsecurity=False`), because git names the upstream file by that id. And SHA-1
    # inside `uuid.uuid5` for the record's serial number, which this gate cannot see because `uuid`
    # is not a trigger. Same class as the row above -- A CHANGE DETECTOR AND A PROVENANCE
    # DERIVATION, not a security control: no secret, no key, no message authentication, and every
    # input is third-party code or a public URL committed beside the digest. The one thing it does
    # beyond change detection is re-derive the upstream digests from the vendored copy offline,
    # which is a comparison of two published artifacts.
    "scripts/security/build_cla_action_provenance.py": frozenset({"hashlib"}),
    # BACKLOG #1323 -- ELEVEN SITES THE GATE COULD NOT SEE AT ALL until the TLS-policy seam was
    # added above. Each imports messagefoundry.config.tls_policy and NONE of the six stdlib crypto
    # modules, so before the seam widened there was no token that could match them and no row was
    # owed. THE SHARED REASON, stated once because it IS shared: each resolves a TLS posture through
    # the common helper instead of building an SSLContext by hand -- which is the point of the seam,
    # and centralising it is why these files import no `ssl`. Where a file's usage is not merely that,
    # it carries its own line below.
    # Vault BACKLOG #2615: app.py also reaches store.crypto for audit_body_digests, the keyed digests
    # an edit-resend audit row holds of the original and the edited body. See its operation row.
    "messagefoundry/api/app.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.store.crypto"}
    ),
    # BACKLOG #5969: the by-id message read imports at least CipherError, CipherUnavailableError
    # and gave_no_verdict from store.crypto, to answer a cell the store's keys refused (423) apart
    # from a key service that gave no verdict (503), and subclasses CipherError and
    # CipherUnavailableError to raise a fresh refusal of a row's cells to the export stream, which
    # tells it from any other CipherError (BACKLOG #5970). It opens no cell and calls no cipher.
    "messagefoundry/api/message_scope.py": frozenset({"messagefoundry.store.crypto"}),
    "messagefoundry/api/security.py": frozenset({"messagefoundry.config.tls_policy"}),
    # reach the seam to parse and bound it rather than to open a connection.
    "messagefoundry/config/models.py": frozenset({"messagefoundry.config.tls_policy"}),
    # settings/models are where the operator's TLS posture is DECLARED and validated, so they
    "messagefoundry/config/settings.py": frozenset({"messagefoundry.config.tls_policy"}),
    # alert_sinks also imports smtplib: the alert SMTP hop's STARTTLS posture. This is the file
    # BACKLOG #1323 named as the worked example of a seam the store-only set could not match.
    "messagefoundry/pipeline/alert_sinks.py": frozenset({"messagefoundry.config.tls_policy"}),
    # Vault BACKLOG #2596: engine.py also reaches store.crypto for the keyed binding a reload hold
    # takes of the environment value file. See its operation row.
    "messagefoundry/pipeline/engine.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.store.crypto"}
    ),
    # Vault BACKLOG #2354: stamps the instance hop posture around the DatabaseRef DSN build, so the
    # weakened-TLS escape is clamped exactly as the db_lookup executor's is. Builds no context.
    "messagefoundry/pipeline/reference_sync.py": frozenset({"messagefoundry.config.tls_policy"}),
    "messagefoundry/pipeline/security_notify.py": frozenset({"messagefoundry.config.tls_policy"}),
    # Vault BACKLOG #2756: also imports CipherError from store.crypto, only to classify a decrypt
    # failure on the pre-send store read as a content fault. Calls no crypto itself.
    "messagefoundry/pipeline/wiring_runner.py": frozenset(
        {"messagefoundry.config.tls_policy", "messagefoundry.store.crypto"}
    ),
    "messagefoundry/transports/ai_broker.py": frozenset({"messagefoundry.config.tls_policy"}),
    # Vault BACKLOG #2579: reads the cleartext-hop authority's loopback predicate
    # (is_loopback_hop_host), so a proxy handler never carries a hop that authority calls on-box.
    # Builds no context and calls no crypto.
    "messagefoundry/transports/bounded_read.py": frozenset({"messagefoundry.config.tls_policy"}),
    "messagefoundry/transports/database.py": frozenset({"messagefoundry.config.tls_policy"}),
    "messagefoundry/transports/http_auth.py": frozenset({"messagefoundry.config.tls_policy"}),
    # BACKLOG #1923: the fed.idp_revocation row reads the OIDC legs' revocation-guard decisions
    # (HopDisposition, is_loopback_hop_host) and catches the engine's InsecureHopRefused. It builds
    # no context of its own; the opener it reads is the one fed.idp_tls built.
    "messagefoundry/verify/federation.py": frozenset({"messagefoundry.config.tls_policy"}),
}

# --------------------------------------------------------------------------------------------
# The OPERATION arm (BACKLOG #1164, ASVS 11.1.3).
# --------------------------------------------------------------------------------------------
# The import arm above answers "which files import crypto". The operation arm answers the finer
# question the ASVS verb asks, "where are the instances": every call that encrypts, hashes, MACs,
# signs or verifies, derives a key, draws from a CSPRNG, builds or configures a TLS context, or
# generates or loads a key or certificate, keyed path:line -> operation class. The instrument and its
# taxonomy live in scripts/security/crypto_operations.py; the expected state lives here, beside the
# import inventory it refines.
#
# THE TOKEN is defined by crypto_operations.operation_token: ``class:callee`` for a direct call, with
# any algorithm the call NAMES in brackets, a TLS posture value where it is a literal or named
# constant, and ``class:via <module>`` for a call through a first-party provider. What a token
# cannot carry is in that module's docstring, under THE RESIDUAL.
#
# REGENERATING THIS TABLE IS NOT A FIX. The bidirectional diff below is the point: a token the tree
# gains is an operation somebody should look at, and adding it here is the record that somebody did.

#: Files the IMPORT inventory lists but in which the operation arm finds no operation, and why. The
#: diff is bidirectional here too: an INVENTORY row with no operation and no entry here reds, and an
#: entry here whose file DOES show an operation reds. Several entries are the instrument's own named
#: limits, and they are the most useful lines in this table: each is a first-party crypto decision
#: that no call-pattern instrument can see.
IMPORT_ONLY: dict[str, str] = {
    "messagefoundry/api/message_scope.py": (
        "names at least store.crypto's CipherError, CipherUnavailableError and gave_no_verdict, "
        "to classify a refused read of a message's cells, and subclasses CipherError and "
        "CipherUnavailableError to raise a fresh refusal of a row's cells for the export stream; "
        "it calls no cipher, and the cells are opened in the store backends"
    ),
    "messagefoundry/tls_handshake_failures.py": (
        "subclasses ssl.SSLObject to observe a failed handshake and re-raise it, and sets a "
        "server context's sslobject_class; the contexts it watches are built in transports/mllp.py "
        "and api/tls.py, which are inventoried"
    ),
    "messagefoundry/pipeline/dr.py": (
        "names HopPosture, a value type, to hand the engine's posture to the cold-seed verify; "
        "that verify runs in pipeline/dr_backup.py, which is inventoried"
    ),
    "messagefoundry/config/secretprovider.py": (
        "names HopPosture, a value type, to hand the caller's posture to the provider it loads; "
        "the guard that reads it is in transports/strict_requests.py, which is inventoried"
    ),
    "messagefoundry/config/loaded_crls.py": (
        "keys a weak registry on ssl.SSLContext and stores public CRL metadata; the CRL load it "
        "records runs in config/tls_policy.py harden_crl_check, which is inventoried"
    ),
    "messagefoundry/config/models.py": (
        "imports TrustAnchorPolicy, a value type, to declare and validate the operator's setting"
    ),
    "messagefoundry/parsing/xml/_deps.py": (
        "a lazy loader that returns the signxml module; the verification it enables is counted "
        "where the module is used, in parsing/xml/signature.py"
    ),
    "messagefoundry/pipeline/gcm_invocations.py": (
        "reads the AES-GCM invocation-bound constants and a cipher TYPE; performs no operation"
    ),
    "messagefoundry/pipeline/reference_sync.py": (
        "INSTRUMENT LIMIT. Stamps the hop posture (active_hop_posture) so the DatabaseRef DSN's "
        "weakened-TLS refusal reads it: a TLS posture decision with no crypto-shaped call in it"
    ),
    "messagefoundry/pipeline/security_notify.py": (
        "carries the trust-anchor policy through to the alert sink it constructs; the SMTP hop's "
        "TLS context is built inside that sink, in pipeline/alert_sinks.py, which is inventoried"
    ),
    "messagefoundry/pipeline/wiring_runner.py": (
        "INSTRUMENT LIMIT. Decides whether a plaintext hop is allowed (is_loopback_hop_host, "
        "active_hop_posture): a TLS posture decision with no crypto-shaped call in it; and names "
        "store.crypto's CipherError only to classify a decrypt failure, calling no cipher"
    ),
    "messagefoundry/transports/base.py": (
        "hands a caller's ssl context to asyncio.open_connection and tells an SSLError from an "
        "OSError; builds and decides nothing (its INVENTORY row says why that is the right shape)"
    ),
    "messagefoundry/transports/bounded_read.py": (
        "INSTRUMENT LIMIT. Decides that a hop the cleartext authority calls on-box is never sent "
        "through a web proxy (is_loopback_hop_host): a hop-routing decision with no crypto-shaped "
        "call in it"
    ),
    "messagefoundry/transports/http_auth.py": (
        "carries a trust anchor and a hop posture to the refusal checks; the OAuth2 token hop's "
        "opener is built by the shared base in transports/smart.py (BACKLOG #2115), which is "
        "inventoried"
    ),
    "tee/mefor_api.py": (
        "accepts an ssl context as a parameter and hands it to an HTTPSHandler on its own opener; "
        "tee/__main__.py builds it"
    ),
}

#: The maintained operation inventory: repo-relative path -> the operation tokens it is documented
#: to perform. Rationale for a file's crypto lives on its INVENTORY row above; rows for files the
#: import arm never saw carry their own.
OPERATION_INVENTORY: dict[str, frozenset[str]] = {
    # Vault BACKLOG #2796: a rig account with an authenticator key signs in with a TOTP code the
    # engine's own messagefoundry.auth.totp computes (HMAC-SHA-256), imported where it is used.
    "harness/load/rigadmin.py": frozenset(
        {
            "csprng:secrets.token_hex",
            "mac:via messagefoundry.auth.totp",
            "tls_context:ssl.create_default_context",
        }
    ),
    "harness/load/tlsmat.py": frozenset(
        {
            "key_cert:via messagefoundry.pki",
            "sign_verify:via messagefoundry.pki",
            "tls_context:ssl.create_default_context",
        }
    ),
    # The end-to-end smoke mints a throwaway loopback API certificate per run (messagefoundry.pki),
    # provisions the rig Administrator (its password from rigadmin's CSPRNG draw) and signs in
    # through rigadmin.sign_in (its pinned TLS context, and the TOTP code where a rig supplies a
    # key). Its MLLP frame goes in the clear to a loopback inbound.
    "harness/e2e_smoke.py": frozenset(
        {
            "csprng:via harness.load.rigadmin",
            "mac:via harness.load.rigadmin",
            "tls_context:via harness.load.rigadmin",
            "key_cert:via messagefoundry.pki",
            "sign_verify:via messagefoundry.pki",
        }
    ),
    # ADR 0201 slice 4: the toolkit's `impact` loads the config graph with load_config, which digests
    # each module it loads (vault BACKLOG #2724). The toolkit computes no digest of its own.
    "messagefoundry_toolkit/__main__.py": frozenset({"hash:via messagefoundry.config.wiring"}),
    # ADR 0197 Amendment A (N-A): provision-admin generates the first Administrator's TOTP secret
    # and checks the code read back at the terminal, through the first-party totp module (the
    # secret from the CSPRNG, the code by HMAC and a constant-time compare), before any store write.
    "messagefoundry/__main__.py": frozenset(
        {
            "hash:via messagefoundry.config.wiring",  # vault BACKLOG #2724: load_config's digest
            "sign_verify:via messagefoundry.logging_setup",
            "compare:via messagefoundry.api.tls",  # BACKLOG #1167: evaluate_anchor's pin compare
            "compare:via messagefoundry.auth.totp",
            "compare:via messagefoundry.pipeline.secret_rotation",
            # BACKLOG #3470: anchor_refusal checks the forwarder's and the SMTP relay's CA before
            # those hops are built, through evaluate_anchor: its SHA-256 fingerprint, and its pin
            # compare, which these specs never reach since they carry no pin.
            "compare:via messagefoundry.auth.trust_anchors",
            "hash:via messagefoundry.auth.trust_anchors",
            # BACKLOG #1352: cert import opens a PKCS#12 bundle's encrypted parts through pki.
            "cipher:via messagefoundry.pki",
            # BACKLOG #1719: cipher-audit decrypts the live store's sealed cells through the store
            # cipher, by cipher_cells' walk. It never encrypts.
            "cipher:via messagefoundry.store.cipher_cells",
            # ADR 0207: issue-enrolment-code mints a directory account's enrolment code and stores
            # only its digest, through the service's shared write_enrolment_code.
            "csprng:via messagefoundry.auth.service",
            "csprng:via messagefoundry.auth.totp",
            "csprng:via messagefoundry.store.crypto",
            # Vault BACKLOG #3411: under the host key provider provision-admin mints the store's
            # master key, store id and recovery key, and proves the recovery key against its wrap.
            "cipher:via messagefoundry.store.custody_host",
            "csprng:via messagefoundry.store.custody_host",
            "kdf:via messagefoundry.store.custody_host",
            "hash:via messagefoundry.api.tls",
            # ADR 0207: issue-enrolment-code's code digest, through write_enrolment_code.
            "hash:via messagefoundry.auth.service",
            # BACKLOG #3778: admin-reset-totp pins the account's opened TOTP seed across the prompt
            # by its SHA-256 digest (auth.tokens.hash_token), compared in constant time.
            "hash:via messagefoundry.auth.tokens",
            "compare:via messagefoundry.credential",
            "kdf:via messagefoundry.pki",
            "key_cert:via messagefoundry.api.tls",
            "key_cert:via messagefoundry.logging_setup",
            "key_cert:via messagefoundry.pki",
            "mac:via messagefoundry.auth.totp",
            "sign_verify:via messagefoundry.api.tls",
            "sign_verify:via messagefoundry.pki",
            "tls_context:via messagefoundry.api.tls",
            "tls_context:via messagefoundry.config.tls_probe",
            "tls_context:via messagefoundry.logging_setup",
            # BACKLOG #2532: at warn a store-opening command runs the PostgreSQL store's revocation
            # guard at least once per open (admin-reset-totp opens twice, and a third time to
            # record a notice whose send failed (BACKLOG #5634), and runs it once per open), on the
            # verifying context the store's own builder makes (the pinned CA or
            # the system trust store, plus any CRL), so it logs serve's WARNING. It builds that
            # context and handshakes nothing; the store's open builds its own again.
            "key_cert:via messagefoundry.store.postgres",
            "sign_verify:via messagefoundry.store.postgres",
            "tls_context:via messagefoundry.store.postgres",
        }
    ),
    "messagefoundry_toolkit/anon/keying.py": frozenset({"hash:hashlib.blake2b"}),
    # The reload preflight also reaches anchor_cadata's cadata= trial load (BACKLOG #2025), but
    # through asyncio.to_thread, a reference this scanner does not follow as a call.
    # BACKLOG #1167 (ASVS 11.2.4): the config-provenance drift compare, via fingerprint_matches.
    # Vault BACKLOG #2371: the SHA-256 of a dialling CA file, via make_lane_anchor_check. It
    # fingerprints the file to tell a repeated check from a changed one. A digest, not a key.
    # Vault BACKLOG #2615: app.py also runs store.crypto's audit_body_digests (HKDF-SHA256 off the
    # audit-chain key, then HMAC-SHA256 of each body, for the edit-resend and upload-inject audit
    # rows). It runs through asyncio.to_thread, a reference this scanner does not follow as a call,
    # so no operation row names it; the import row above records the dependency.
    "messagefoundry/api/app.py": frozenset(
        {
            "hash:via messagefoundry.config.wiring",  # vault BACKLOG #2724: load_config's digest
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "compare:via messagefoundry.config.fingerprint",
            "hash:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/api/security.py": frozenset(
        {"key_cert:via messagefoundry.pipeline.cert_expiry"}
    ),
    # BACKLOG #4907: the mTLS shim reads a client leaf's DER through pki.peer_othernames_intact, so
    # an otherName ssl cut at a NUL is never matched. A public certificate only; no key.
    "messagefoundry/api/tls_client_cert.py": frozenset({"key_cert:via messagefoundry.pki"}),
    "messagefoundry/api/tls.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            "key_cert:via messagefoundry.pki",
            "sign_verify:via messagefoundry.pki",
            "tls_context:.load_cert_chain()",
            "tls_context:.load_verify_locations()",
            "tls_context:.minimum_version =",
            "tls_context:.verify_mode = CERT_REQUIRED",
            "tls_context:ssl.SSLContext",
            "tls_context:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
        }
    ),
    "messagefoundry/apiclient/client.py": frozenset(
        {
            "key_cert:via messagefoundry.keywrap",
            "tls_context:.set_ciphers()",
            "tls_context:.set_ciphersuites()",
            "tls_context:ssl.create_default_context",
            "tls_context:truststore.SSLContext",
            "tls_context:via messagefoundry.keywrap",
            "tls_context:via messagefoundry.tls_sigalgs",  # BACKLOG #3414
        }
    ),
    # BACKLOG #2034: the AD CA anchor is checked (its SHA-256 pinned) at construction, and the bind
    # loads those checked bytes, as auth/oidc_http.py does for the IdP anchor.
    "messagefoundry/auth/ldap.py": frozenset(
        {
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "hash:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.auth.trust_anchors",
        }
    ),
    # BACKLOG #2494: the LDAPS context is built by tls_policy.assert_ldap3_tls_suites, and the socket
    # is wrapped with it here, in place of ldap3's own wrap_socket. BACKLOG #2193: that builder now
    # loads [auth].ad_tls_crl_file through harden_crl_check, the CRL read and signature check the
    # key_cert and sign_verify entries name, as on the OIDC opener.
    "messagefoundry/auth/ldap_tls.py": frozenset(
        {
            "key_cert:via messagefoundry.config.tls_policy",
            "sign_verify:via messagefoundry.config.tls_policy",
            "tls_context:.wrap_socket()",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/auth/oidc/claims.py": frozenset(
        {"compare:hmac.compare_digest", "sign_verify:via messagefoundry.transports.signing"}
    ),
    "messagefoundry/auth/oidc/flow.py": frozenset(
        {"compare:hmac.compare_digest", "csprng:secrets.token_bytes", "hash:hashlib.sha256"}
    ),
    "messagefoundry/auth/oidc/client_auth.py": frozenset(
        {"csprng:via messagefoundry.transports.signing", "sign_verify:.sign()"}
    ),
    "messagefoundry/auth/oidc/jwks.py": frozenset(
        {
            "key_cert:.public_key()",
            "key_cert:cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicNumbers",
            "key_cert:cryptography.hazmat.primitives.asymmetric.rsa.RSAPublicNumbers",
        }
    ),
    "messagefoundry/auth/oidc_http.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.config.tls_policy",
            "tls_context:.check_hostname = True",
            "tls_context:.verify_mode = CERT_REQUIRED",
            "tls_context:ssl.create_default_context",
            "tls_context:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/auth/passwords.py": frozenset({"kdf:.verify()", "kdf:argon2.PasswordHasher"}),
    "messagefoundry/auth/policy.py": frozenset({"hash:hashlib.sha1"}),
    "messagefoundry/auth/service.py": frozenset(
        {
            "sign_verify:via messagefoundry.auth.oidc_http",
            # BACKLOG #1167: the passkey credential match and _rekey_token_state's grant walk.
            "compare:via messagefoundry.credential",
            "compare:via messagefoundry.auth.oidc.claims",
            # The OIDC `state` compare moved into FlowCache.pop_if_state_matches (BACKLOG #3198), so
            # it is listed under messagefoundry/auth/oidc/flow.py and no longer here.
            "compare:via messagefoundry.auth.oidc_http",  # BACKLOG #1167: the anchor pin compare
            # ADR 0207: a binding step checks a directory account's enrolment code
            # (tokens.enrolment_code_matches).
            "compare:via messagefoundry.auth.tokens",
            "compare:via messagefoundry.auth.totp",
            "csprng:secrets.token_urlsafe",
            "csprng:via messagefoundry.auth.oidc.flow",
            "csprng:via messagefoundry.auth.tokens",
            "csprng:via messagefoundry.auth.totp",
            "csprng:via messagefoundry.auth.webauthn",
            "hash:via messagefoundry.auth.oidc.flow",
            "hash:via messagefoundry.auth.oidc_http",
            "hash:via messagefoundry.auth.tokens",
            # BACKLOG #3772: _bounded_address_text, a SHA-256 dedupe key over over-long client text.
            # BACKLOG #3770: _address_log_field, a SHA-256 over a per-process secret prefix
            # (_ADDRESS_LOG_KEY, from secrets.token_urlsafe) and the text, a keyed digest that keeps
            # an unparsed address out of the log; a reading aid, not an authenticator.
            # BACKLOG #3100 item 14: _unreached_rollup_key, a SHA-256 over the sorted user ids of
            # the accounts a rollup pages for, the key its alert instance's source carries.
            "hash:hashlib.sha256",
            # BACKLOG #2592: the passkey set is checked against the digest the account's integrity
            # seal covers (store.passkey_digest, a SHA-256 the seal authenticates).
            "hash:via messagefoundry.store.store",
            "key_cert:via messagefoundry.auth.oidc_http",
            "key_cert:via messagefoundry.auth.webauthn",
            "mac:via messagefoundry.auth.totp",
            "sign_verify:via messagefoundry.auth.oidc.claims",
            "sign_verify:via messagefoundry.auth.webauthn",
            # BACKLOG #2592: the session loader checks each session row's integrity seal, and the
            # user loader each account's.
            "sign_verify:via messagefoundry.store.store",
            "tls_context:via messagefoundry.auth.oidc_http",
        }
    ),
    "messagefoundry/auth/tokens.py": frozenset(
        {
            # ADR 0207: a directory account's enrolment code is 160 bits from secrets.token_bytes,
            # stored only as its SHA-256 digest and checked with a constant-time compare.
            "compare:hmac.compare_digest",
            "csprng:secrets.token_bytes",
            "csprng:secrets.token_urlsafe",
            "hash:hashlib.sha256",
        }
    ),
    "messagefoundry/auth/totp.py": frozenset(
        {
            "compare:hmac.compare_digest",
            "csprng:secrets.choice",
            "csprng:secrets.token_bytes",
            "mac:hmac.new",
        }
    ),
    "messagefoundry/auth/trust_anchors.py": frozenset(
        {
            "compare:via messagefoundry.credential",  # BACKLOG #1167: evaluate_anchor's pin compare
            "hash:hashlib.sha256",
            # Vault BACKLOG #3714: a reload parses the SQL Server pin with pki's certificate check,
            # the one the store runs at open, and reads its validity period. Parse only, no key.
            "key_cert:via messagefoundry.pki",
            # BACKLOG #2025: the throwaway cadata= trial load in anchor_cadata.
            "tls_context:.load_verify_locations()",
            "tls_context:ssl.SSLContext",
        }
    ),
    "messagefoundry/auth/webauthn.py": frozenset(
        {
            "compare:via messagefoundry.credential",  # BACKLOG #1167: ChallengeCache.rekey
            "csprng:secrets.token_bytes",
            "key_cert:webauthn.helpers.decode_credential_public_key",
            "key_cert:webauthn.helpers.decoded_public_key_to_cryptography",
            "sign_verify:webauthn.verify_authentication_response",
            "sign_verify:webauthn.verify_registration_response",
        }
    ),
    # BACKLOG #1167: fingerprint_matches, the constant-time drift compare.
    "messagefoundry/config/fingerprint.py": frozenset(
        {"compare:via messagefoundry.credential", "hash:hashlib.sha256"}
    ),
    # BACKLOG #300: `_build_client` takes the Vault hop's narrowed context from
    # tls_policy.assert_hvac_tls_suites and mounts it. This row replaced an IMPORT_ONLY entry that
    # recorded the hop's TLS decision as one the operation arm could not see; it now sees one.
    "messagefoundry/config/secretprovider_vault.py": frozenset(
        {"tls_context:via messagefoundry.config.tls_policy"}
    ),
    # BACKLOG #2237: the cert-map validator parses each issuer key as an RFC 4514 name through pki,
    # so the loader and the handshake render a DN with one library. No certificate is loaded.
    "messagefoundry/config/settings.py": frozenset(
        {"key_cert:via messagefoundry.pki", "tls_context:via messagefoundry.config.tls_policy"}
    ),
    "messagefoundry/config/tls_policy.py": frozenset(
        {
            "sign_verify:via messagefoundry.pki",
            "key_cert:via messagefoundry.pki",
            "tls_context:.check_hostname =",
            "tls_context:.check_hostname = False",
            # BACKLOG #5623: the LDAPS factory has OpenSSL check the DC's name, never the subject CN.
            "tls_context:.check_hostname = True",
            "tls_context:.hostname_checks_common_name = False",
            "tls_context:.load_verify_locations()",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:.post_handshake_auth = True",
            "tls_context:.set_ciphers()",
            "tls_context:.set_ciphersuites()",
            "tls_context:.verify_flags |=",
            "tls_context:.verify_flags |= VERIFY_CRL_CHECK_LEAF",
            # Vault BACKLOG #5627, #5511: harden_crl_check(chain=True), the whole-chain CRL of the
            # API listener and the MLLP, HTTP and DICOM inbound listeners.
            "tls_context:.verify_flags |= VERIFY_CRL_CHECK_CHAIN",
            # Vault BACKLOG #5511: [tls].crl_check_chain makes an outbound chain end at a root.
            "tls_context:.verify_flags &= ~int(VERIFY_X509_PARTIAL_CHAIN)",
            "tls_context:.verify_mode =",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:ssl.SSLContext",
            "tls_context:ssl.create_default_context",
            # BACKLOG #3414: narrow_signature_algorithms calls the shared leaf.
            "tls_context:via messagefoundry.tls_sigalgs",
        }
    ),
    "messagefoundry/config/tls_probe.py": frozenset(
        {
            "tls_context:.check_hostname = False",
            "tls_context:.maximum_version =",
            "tls_context:.minimum_version =",
            "tls_context:.set_ciphers()",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:.wrap_socket()",
            "tls_context:ssl.SSLContext",
        }
    ),
    "messagefoundry/config/wiring.py": frozenset({"hash:hashlib.sha256"}),
    "messagefoundry/credential.py": frozenset(
        {
            "compare:hmac.compare_digest",  # BACKLOG #1167: constant_time_equal, over raw bytes
            "compare:hmac.compare_digest[sha256]",
            "hash:hashlib.sha256",
        }
    ),
    "messagefoundry/integrity.py": frozenset(
        {
            "hash:hashlib.sha256",  # record_verdict: one RECORD row, for the start-up code inventory
            # vault BACKLOG #2763: the attestation classifier streams SHA-256 over each attested file
            # against its RECORD row, so a module swapped for a link to a huge file is not read whole.
            "hash:hashlib.file_digest[sha256]",
        }
    ),
    # BACKLOG #1352 / #1171: the private-key wrap check every loader calls before it decrypts. It
    # parses the wrap with a stdlib DER reader, then makes the one load_cert_chain call every TLS
    # key site goes through (its import row above is ssl, for that call).
    "messagefoundry/keywrap.py": frozenset(
        {
            "key_cert:messagefoundry.keywrap.key_wrap_refusal",
            "key_cert:messagefoundry.keywrap.pkcs12_wrap_refusal",
            "tls_context:.load_cert_chain()",
        }
    ),
    "messagefoundry/logging_setup.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            "tls_context:.check_hostname = False",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:.wrap_socket()",
            "tls_context:ssl.create_default_context",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
        }
    ),
    # BACKLOG #5372: verify() parses a pinned certificate and loads its key before signxml's call,
    # so an unreadable anchor is not blamed on the document.
    "messagefoundry/parsing/xml/signature.py": frozenset(
        {
            "key_cert:.public_key()",
            "key_cert:cryptography.hazmat.primitives.serialization.load_pem_public_key",
            "key_cert:cryptography.x509.load_pem_x509_certificate",
            "sign_verify:.verify()",
        }
    ),
    "messagefoundry/pipeline/alert_sinks.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    # BACKLOG #3176: the expiry scan's CA-file CRL check calls pki.judge_crl_signatures itself
    # (BACKLOG #3512), when a pass finds a hop holding a copy of a CA file that differs from the
    # file; the INVENTORY row above says the rest.
    "messagefoundry/pipeline/cert_expiry.py": frozenset(
        {
            "sign_verify:via messagefoundry.pki",
            "key_cert:ssl.cert_time_to_seconds",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.pki",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    # BACKLOG #299: the running-hop CRL reload; the INVENTORY row above says what each token does.
    "messagefoundry/pipeline/crl_reload.py": frozenset(
        {
            "sign_verify:via messagefoundry.pki",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.pki",
            "tls_context:.load_verify_locations()",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    # ADR 0196: the runner charges archive frames to the store data sub-key's id, which
    # store_data_key_id derives (HKDF) and fingerprints (SHA-256) through the store.crypto seam.
    "messagefoundry/pipeline/dr_backup.py": frozenset(
        {
            # BACKLOG #1719: the full restore-verify's decrypt pass is cipher_cells' shared walk.
            "cipher:via messagefoundry.store.cipher_cells",
            "cipher:via messagefoundry.store.backup_codec",
            "compare:hmac.compare_digest",
            "compare:via messagefoundry.store.backup_codec",  # BACKLOG #1167: the key_id match
            "csprng:via messagefoundry.store.backup_codec",
            # BACKLOG #4988: the Windows owner probe's name, unguessable so another account cannot
            # pre-create every candidate and keep the probe from being made. No key material.
            "csprng:os.urandom",
            "hash:hashlib.sha256",
            "hash:via messagefoundry.config.fingerprint",
            "hash:via messagefoundry.store.backup_codec",
            "hash:via messagefoundry.store.crypto",
            "kdf:via messagefoundry.store.crypto",
        }
    ),
    "messagefoundry/pipeline/engine.py": frozenset(
        {
            "compare:via messagefoundry.pipeline.secret_rotation",
            # Vault BACKLOG #2596: _require_approved compares two public config digests with
            # fingerprint_matches (constant time), as the provenance route in api/app.py does.
            "compare:via messagefoundry.config.fingerprint",
            # Vault BACKLOG #2839: fingerprint_bundle_blocking calls config_fingerprint_detail
            # directly (fingerprint_bundle runs it in asyncio.to_thread), so this scanner sees the fold.
            "hash:via messagefoundry.config.fingerprint",
            # BACKLOG #3472: the secret-rotation reconcile seals and opens each fingerprint cell
            # (cipher) and draws its per-row random MAC key (csprng), through secret_rotation.
            "cipher:via messagefoundry.pipeline.secret_rotation",
            "csprng:via messagefoundry.pipeline.secret_rotation",
            "mac:via messagefoundry.pipeline.secret_rotation",
            # BACKLOG #4942: audit_chain_rolled names the active audit key by its one-way id
            # (audit_active_key_id) to compare it with the chain's newest range. No key leaves it.
            "hash:via messagefoundry.store.store",
            # Vault BACKLOG #2596: a dual-control reload hold binds the environment value file with
            # config_value_file_mac (HKDF off the audit-chain key, then HMAC-SHA256; the hash is
            # audit_key_id), and a release checks it with verify_config_value_file_mac. The
            # INVENTORY row "Reload hold value-file binding" says why it is keyed.
            "hash:via messagefoundry.store.crypto",
            "kdf:via messagefoundry.store.crypto",
            "mac:via messagefoundry.store.crypto",
            "sign_verify:via messagefoundry.store.crypto",
        }
    ),
    "messagefoundry/pipeline/sandbox.py": frozenset({"csprng:secrets.token_hex"}),
    # Vault BACKLOG #2608: the keyed digest of a refused inbound body (refused_body_digest: HKDF off
    # the audit-chain key, then HMAC-SHA256; the hash is audit_key_id); the INVENTORY row says why.
    "messagefoundry/pipeline/refused_body.py": frozenset(
        {
            "hash:via messagefoundry.store.crypto",
            "kdf:via messagefoundry.store.crypto",
            "mac:via messagefoundry.store.crypto",
        }
    ),
    "messagefoundry/pipeline/secret_rotation.py": frozenset(
        {
            # BACKLOG #3472: each non-DEK fingerprint is sealed and opened as a store-cipher cell
            # (store.crypto seal_rotation_fingerprint / open_rotation_fingerprint), and its per-row
            # HMAC key is drawn from the CSPRNG.
            "cipher:via messagefoundry.store.crypto",
            "compare:hmac.compare_digest",
            "csprng:secrets.token_bytes",
            "mac:hmac.new[sha256]",
        }
    ),
    "messagefoundry/pipeline/sharding.py": frozenset({"hash:hashlib.sha256"}),
    "messagefoundry/pki.py": frozenset(
        {
            # BACKLOG #1352: load_pkcs12 decrypts each PKCS#12 EncryptedData part (PBES2, PBKDF2
            # over HMAC-SHA-256 or -512 at the floor keywrap already checked, AES-CBC) so keywrap
            # can judge the key bags inside before load_key_and_certificates runs.
            "cipher:cryptography.hazmat.primitives.ciphers.Cipher",
            "cipher:cryptography.hazmat.primitives.ciphers.algorithms.AES",
            "cipher:cryptography.hazmat.primitives.ciphers.modes.CBC",
            "kdf:.derive()",
            "kdf:cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC",
            # The two keywrap calls that hand each part over and judge the bags inside. Dropping
            # the judging call reds this row while the cipher and kdf tokens above stay.
            "key_cert:messagefoundry.keywrap.pkcs12_encrypted_parts",
            "key_cert:messagefoundry.keywrap.refuse_weak_pkcs12_contents",
            "key_cert:.private_bytes()",
            "key_cert:.public_bytes()",
            "key_cert:.public_key()",
            "key_cert:cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
            "key_cert:cryptography.hazmat.primitives.serialization.pkcs12.load_key_and_certificates",
            "key_cert:cryptography.x509.CertificateBuilder",
            # BACKLOG #2237: IssuerIndex parses the loaded client CAs once and checks which one
            # signed a verified leaf; canonical_dn parses an operator-written issuer DN.
            "key_cert:cryptography.x509.Name.from_rfc4514_string",
            "key_cert:cryptography.x509.load_der_x509_certificate",
            "key_cert:cryptography.x509.load_pem_x509_certificate",
            # Vault BACKLOG #2223: load_pinned_server_certificate counts the certificates in a SQL
            # Server pin file, so a bundle is refused at load. Public certificates only.
            "key_cert:cryptography.x509.load_pem_x509_certificates",
            # Vault BACKLOG #3506: _crl_extensions parses a copy of a CRL whose authority key
            # identifier carries a serial that is not positive, to read its extensions without
            # cryptography's warning. Public material; no signature is checked on the copy.
            "key_cert:cryptography.x509.load_der_x509_crl",
            "key_cert:cryptography.x509.load_pem_x509_crl",
            "key_cert:cryptography.x509.random_serial_number",
            "key_cert:via messagefoundry.keywrap",
            # BACKLOG #4948: IssuerIndex reads what OpenSSL loads from the client CA bytes, on a
            # scratch context it then discards. Public certificates only; no trust is granted.
            "tls_context:.load_verify_locations()",
            "tls_context:ssl.SSLContext",
            "sign_verify:.sign()[sha256]",
            # Vault BACKLOG #2905: _verify_with asks a CA's public key whether it signed a CRL,
            # so a start can tell a proven bad signature from one it cannot check. Verification
            # only, of public material. Every "sign_verify:via ..." token added with it in this
            # table is that one call, reached through harden_crl_check or the CRL reload.
            "sign_verify:.verify()",
        }
    ),
    "messagefoundry/redaction.py": frozenset({"hash:hashlib.sha256"}),
    # Vault BACKLOG #2701: the start-up code inventory asks integrity.record_verdict whether an
    # installed package's RECORD lists a .pth file or a sitecustomize module with a matching
    # SHA-256. A tamper-evidence comparison of file bytes: no key, no secret.
    "messagefoundry/startupcode.py": frozenset({"hash:via messagefoundry.integrity"}),
    "messagefoundry/store/backup_codec.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            "compare:via messagefoundry.credential",  # BACKLOG #1167: decrypt_stream's key_id match
            "csprng:os.urandom",
            "hash:hashlib.sha256",
            "kdf:via messagefoundry.store.crypto",  # ADR 0196: the archive's sub-key
        }
    ),
    # BACKLOG #300: building the Transit cipher now builds its Vault client's narrowed TLS context.
    # This row replaced an IMPORT_ONLY entry, which the operation arm then refused as untrue.
    # Vault BACKLOG #3411: under the host key provider open_store derives the store key from the
    # host blob's master key (HKDF-SHA256 in store/custody_host.py).
    "messagefoundry/store/base.py": frozenset(
        {
            "kdf:via messagefoundry.store.custody_host",
            "tls_context:via messagefoundry.store.crypto_transit",
        }
    ),
    # Vault BACKLOG #3411: the host key provider derives the store key from the host blob's master
    # key (HKDF-SHA256 in store/custody_host.py). The other providers name HopPosture, a value
    # type, only to hand the caller's posture to the provider they load.
    "messagefoundry/store/keyprovider.py": frozenset({"kdf:via messagefoundry.store.custody_host"}),
    "messagefoundry/store/crypto.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            # Vault BACKLOG #6706: encrypt_many hands a batch cipher several values per call.
            "cipher:.encrypt_many()",
            "cipher:cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            "csprng:os.urandom",
            "hash:hashlib.sha256",
            "kdf:.derive()",
            "kdf:cryptography.hazmat.primitives.kdf.hkdf.HKDF[sha256]",
            # ADR 0196: HKDF-Extract and -Expand for the store data sub-key, run as their HMAC steps
            # (RFC 5869) so the cipher holds a keyed HMAC context instead of the DEK.
            "mac:cryptography.hazmat.primitives.hmac.HMAC[sha256]",
            # Vault BACKLOG #2615: HMAC.verify, the constant-time check of an edit-resend audit
            # row's body digest (verify_audit_body_digest). A MAC check, not a signature.
            "sign_verify:.verify()",
        }
    ),
    "messagefoundry/store/crypto_transit.py": frozenset(
        {
            "cipher:.decrypt_data()",
            "cipher:.encrypt_data()",
            # Vault BACKLOG #6706: a batch of one goes through the cipher's own single-value encrypt
            # and decrypt (the latter through store.crypto's decrypt_or_error).
            "cipher:.encrypt()",
            "cipher:via messagefoundry.store.crypto",
            "mac:.generate_hmac()",
            # ADR 0217: a row seal's HMAC, and BACKLOG #2720: an audit row's stored MAC, each
            # checked INSIDE Transit (transit/verify), never compared in process. A MAC check, not
            # a signature.
            "sign_verify:.verify_signed_data()",
            "tls_context:via messagefoundry.store.keyprovider_vault",
        }
    ),
    # Vault BACKLOG #3411: mints the master key, store id and recovery key (os.urandom); wraps and
    # opens the master key under AES-256-GCM keyed by HKDF-SHA256 of the recovery key; checks a
    # typed recovery key's SHA-256 checksum and compares keys in constant time.
    "messagefoundry/store/custody.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            "compare:hmac.compare_digest",
            "csprng:os.urandom",
            "hash:hashlib.sha256",
            "kdf:.derive()",
            "kdf:cryptography.hazmat.primitives.kdf.hkdf.HKDF[sha256]",
        }
    ),
    # Vault BACKLOG #3411 (B3b): derives the store key from the master key (HKDF-SHA256), and mints
    # and proves the recovery key through store/custody.py.
    "messagefoundry/store/custody_host.py": frozenset(
        {
            "cipher:via messagefoundry.store.custody",
            "csprng:via messagefoundry.store.custody",
            "kdf:.derive()",
            "kdf:cryptography.hazmat.primitives.kdf.hkdf.HKDF[sha256]",
            "kdf:via messagefoundry.store.custody",
        }
    ),
    # ADR 0196: the store-salt bind at open draws a candidate salt (os.urandom) via new_store_salt.
    "messagefoundry/store/gcm_bound.py": frozenset({"csprng:via messagefoundry.store.crypto"}),
    # BACKLOG #2592: HMAC-SHA256 row seals and their constant-time verify, under a key the
    # store.crypto seam derives (HKDF) and names by a SHA-256 digest.
    "messagefoundry/store/row_seal.py": frozenset(
        {
            "compare:hmac.compare_digest",
            # ADR 0217: the Transit sealer's fixed-length input, its cache key and its key id are
            # SHA-256 digests with no key. The input is load-bearing: Transit MACs that digest, not
            # the row, so a seal also rests on SHA-256's collision resistance.
            "hash:hashlib.sha256",
            "hash:via messagefoundry.store.crypto",
            "kdf:via messagefoundry.store.crypto",
            "mac:hmac.new[sha256]",
            # ADR 0217: RowSealer.verify_async awaits nothing and calls its own self.verify, the
            # local constant-time HMAC check above, so a store's await reaches every backend; a
            # MAC check, not a signature.
            "sign_verify:.verify()",
        }
    ),
    # BACKLOG #2593: opens a queue payload cell (AES-GCM decrypt through the store cipher) under the
    # tag its row's routing fields build. BACKLOG #5610: reseal_unless_tag_failure re-seals a rotated
    # tagged cell under the active key with the same tag (AES-GCM encrypt through the store cipher).
    "messagefoundry/store/queue_tag.py": frozenset({"cipher:.decrypt()", "cipher:.encrypt()"}),
    # BACKLOG #1719: read_cipher_cells opens each sealed value through the store cipher it is handed,
    # several per call to a batch cipher (decrypt_many, vault BACKLOG #6706), else one at a time
    # through store.crypto's decrypt_or_error.
    "messagefoundry/store/cipher_cells.py": frozenset(
        {"cipher:.decrypt_many()", "cipher:via messagefoundry.store.crypto"}
    ),
    # BACKLOG #2593: opens a message cell or a preset's criteria (AES-GCM decrypt through the store
    # cipher) under the tag its row's id and channel or owner build.
    "messagefoundry/store/cell_tag.py": frozenset({"cipher:.decrypt()"}),
    # BACKLOG #5651: the strip's batch transform opens a message's raw cell (through cell_tag) and
    # encrypts the stripped body under the same row tag, in a worker thread. The AEAD runs inside
    # the store cipher.
    "messagefoundry/store/document_strip.py": frozenset(
        {"cipher:.encrypt()", "cipher:via messagefoundry.store.cell_tag"}
    ),
    # BACKLOG #1174: a per-process 256-bit key (os.urandom) and 4-byte nonce prefix; AESGCM
    # encrypt/decrypt of each cache value with counter nonces; the key is built (and fingerprinted,
    # sha256) by store.crypto._install_key.
    "messagefoundry/store/sealed_cache.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:via messagefoundry.store.crypto",
            "csprng:os.urandom",
            "hash:via messagefoundry.store.crypto",
        }
    ),
    # BACKLOG #305: check-privileges digests each Vault token with SHA-256 to tell whether two hops
    # hold the same token. An identity comparison held in memory, never printed or stored.
    "messagefoundry/privilege_probes.py": frozenset({"hash:hashlib.sha256"}),
    # BACKLOG #300: `_build_client` takes the Vault hop's narrowed context from
    # tls_policy.assert_hvac_tls_suites and mounts it, so a TLS context is built here now.
    "messagefoundry/store/keyprovider_vault.py": frozenset(
        {"cipher:.decrypt_data()", "tls_context:via messagefoundry.config.tls_policy"}
    ),
    "messagefoundry/store/postgres.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:via messagefoundry.store.crypto",
            # BACKLOG #2593: queue payload cells open under their routing tag (store.queue_tag).
            "cipher:via messagefoundry.store.queue_tag",
            # BACKLOG #2593: message cells and preset criteria open under their row tag.
            "cipher:via messagefoundry.store.cell_tag",
            "compare:via messagefoundry.store.store",
            "hash:hashlib.sha256",
            "hash:via messagefoundry.store.store",
            "key_cert:via messagefoundry.config.tls_policy",
            "mac:via messagefoundry.store.store",
            # BACKLOG #2592: the session write helper checks a row's seal before it re-seals it.
            "sign_verify:via messagefoundry.store.store",
            "tls_context:ssl.create_default_context",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/store/sqlserver.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:via messagefoundry.store.crypto",
            # BACKLOG #2593: queue payload cells open under their routing tag (store.queue_tag).
            "cipher:via messagefoundry.store.queue_tag",
            # BACKLOG #2593: message cells and preset criteria open under their row tag.
            "cipher:via messagefoundry.store.cell_tag",
            "compare:via messagefoundry.store.store",
            "hash:hashlib.sha256",
            "hash:via messagefoundry.store.store",
            # Vault BACKLOG #2223: check_pinned_certificate parses the [store].ssl_root_cert pin
            # (public certificate only) through pki.pinned_server_certificate to refuse one outside
            # its validity period. Why the engine makes that check: the ssl_root_cert row of
            # docs/CONFIGURATION.md.
            "key_cert:via messagefoundry.pki",
            # Vault BACKLOG #2223: the same pin takes the trust-anchor preflight (enforced_anchor), which
            # fingerprints the public file (SHA-256). No pin is configured for it, so no compare runs.
            "compare:via messagefoundry.auth.trust_anchors",
            "hash:via messagefoundry.auth.trust_anchors",
            "mac:via messagefoundry.store.store",
            # BACKLOG #2592: the session write helper checks a row's seal before it re-seals it.
            "sign_verify:via messagefoundry.store.store",
        }
    ),
    "messagefoundry/store/store.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "cipher:via messagefoundry.store.crypto",
            # BACKLOG #2593: queue payload cells open under their routing tag (store.queue_tag).
            "cipher:via messagefoundry.store.queue_tag",
            # BACKLOG #2593: message cells and preset criteria open under their row tag.
            "cipher:via messagefoundry.store.cell_tag",
            "compare:hmac.compare_digest",
            # BACKLOG #1167: passkey_set_matches and the passkey id-hash filter.
            "compare:via messagefoundry.credential",
            "hash:hashlib.sha256",
            "hash:via messagefoundry.store.crypto",
            "mac:hmac.new[sha256]",
            # BACKLOG #2592: session_seal_ok checks a session row's seal (RowSealer.verify), and
            # session_seal_ok_async the same through either sealer's verify_async (ADR 0217).
            "sign_verify:.verify_async()",
            "sign_verify:.verify()",
        }
    ),
    # Vault BACKLOG #2484: the broker dials through rest.py's shared verifying opener, which it now
    # obtains by calling rest._shared_no_redirect_opener() rather than reading a module constant, so
    # the operation arm sees the hop. Before this it was IMPORT_ONLY. BACKLOG #5527: where the [tls]
    # anchor narrows, the broker dials an anchored opener from rest._no_redirect_opener, whose
    # context loads [tls].internal_ca_file under augment or pinned, and [tls].crl_file in any mode
    # where it is set.
    # Either way the context is built in rest.py through tls_policy, so the arms below are
    # unchanged.
    "messagefoundry/transports/ai_broker.py": frozenset(
        {
            "key_cert:via messagefoundry.transports.rest",
            "sign_verify:via messagefoundry.transports.rest",
            "tls_context:via messagefoundry.transports.rest",
        }
    ),
    # BACKLOG #1352 / #1171: the generic dialect checks a driver client key's wrap (libpq sslkey)
    # before the DSN reaches the driver. Before this it was IMPORT_ONLY; that entry's point still
    # stands and is kept here: it refuses an insecure hop and has messagefoundry/odbc_dsn.py append
    # Encrypt= and TrustServerCertificate= to a DSN string (BACKLOG #3714), a first-party TLS posture
    # decision with no crypto-shaped expression for any pattern instrument to match (an INSTRUMENT
    # LIMIT, named in BACKLOG #1164). Vault BACKLOG #3090 step 7: each pool connect of a generic
    # lane runs the lane anchor check on its sslca (trust_anchors.refuse_lane_anchor_at_connect),
    # which hashes the file and judges its content, as the lane check at build does.
    "messagefoundry/transports/database.py": frozenset(
        {
            "key_cert:via messagefoundry.keywrap",
            "compare:via messagefoundry.auth.trust_anchors",  # the pin compare in evaluate_anchor
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.auth.trust_anchors",
        }
    ),
    "messagefoundry/transports/dicom.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            # BACKLOG #1142, slice 3: the SCP's mTLS CA is hashed (pin, audit) before it loads.
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            "tls_context:.load_verify_locations()",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:.verify_mode = CERT_REQUIRED",
            # vault BACKLOG #2583: the SCP runs the inbound TLS handshake itself, on the
            # connection's own thread and against a deadline, in place of the wrap pynetdicom ran
            # on its accept loop. Same server SSLContext, built by _server_ssl_context above.
            "tls_context:.wrap_socket()",
            "tls_context:ssl.SSLContext",
            "tls_context:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
        }
    ),
    "messagefoundry/transports/dicomweb.py": frozenset(
        {
            "sign_verify:via messagefoundry.transports.rest",
            "csprng:secrets.token_hex",
            "key_cert:via messagefoundry.transports.rest",
            "tls_context:via messagefoundry.transports.rest",
        }
    ),
    "messagefoundry/transports/direct.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "cipher:.encrypt()",
            "compare:hmac.compare_digest",  # BACKLOG #1167: the key/cert public-key match
            "cipher:cryptography.hazmat.primitives.serialization.pkcs7.PKCS7EnvelopeBuilder",
            "key_cert:.public_bytes()",
            "key_cert:.public_key()",
            "key_cert:cryptography.hazmat.primitives.serialization.load_der_private_key",
            "key_cert:cryptography.hazmat.primitives.serialization.load_pem_private_key",
            "key_cert:cryptography.x509.load_der_x509_certificate",
            "key_cert:cryptography.x509.load_pem_x509_certificate",
            "key_cert:cryptography.x509.load_pem_x509_certificates",
            "key_cert:messagefoundry.keywrap.key_wrap_refusal",
            "key_cert:via messagefoundry.config.tls_policy",
            "sign_verify:.sign()",
            "sign_verify:cryptography.hazmat.primitives.serialization.pkcs7.PKCS7SignatureBuilder",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/transports/email.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry/transports/fhir.py": frozenset(
        {
            "sign_verify:via messagefoundry.transports.rest",
            "key_cert:via messagefoundry.transports.rest",
            "tls_context:via messagefoundry.transports.rest",
        }
    ),
    "messagefoundry/transports/file.py": frozenset({"hash:hashlib.sha256"}),
    "messagefoundry/transports/http_listener.py": frozenset(
        {
            "sign_verify:via messagefoundry.transports.mllp",
            "compare:via messagefoundry.credential",
            "compare:via messagefoundry.transports.mllp",  # BACKLOG #1167: the anchor pin compare
            "hash:via messagefoundry.credential",
            # BACKLOG #1142, slice 3: the listener's mTLS CA goes through mllp's context builder.
            "hash:via messagefoundry.transports.mllp",
            # BACKLOG #4907: pki.peer_othernames_intact reads the client leaf's DER for the
            # intake_client_subjects match. A public certificate only; no key.
            "key_cert:via messagefoundry.pki",
            "key_cert:via messagefoundry.transports.mllp",
            "tls_context:via messagefoundry.transports.mllp",
        }
    ),
    "messagefoundry/transports/mllp.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            # BACKLOG #1142, slice 3: the listener's mTLS CA is hashed (pin, audit) before it loads.
            "compare:via messagefoundry.auth.trust_anchors",  # BACKLOG #1167: the pin compare
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            # BACKLOG #4907: pki.peer_othernames_intact reads the sender leaf's DER for the
            # tls_client_subjects match. A public certificate only; no key.
            "key_cert:via messagefoundry.pki",
            "tls_context:.check_hostname =",
            "tls_context:.check_hostname = False",
            "tls_context:.load_verify_locations()",
            "tls_context:.minimum_version = TLSv1_2",
            # BACKLOG #4907: the inbound listener with tls_client_subjects refuses renegotiation,
            # so a TLS 1.2 client cannot present another certificate after the subject check.
            "tls_context:.options |= OP_NO_RENEGOTIATION",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:.verify_mode = CERT_REQUIRED",
            "tls_context:ssl.SSLContext",
            "tls_context:via messagefoundry.auth.trust_anchors",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
        }
    ),
    "messagefoundry/transports/remotefile.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "hash:hashlib.sha256",
            "key_cert:cryptography.hazmat.primitives.serialization.load_pem_private_key",
            "key_cert:cryptography.hazmat.primitives.serialization.load_ssh_private_key",
            "key_cert:messagefoundry.keywrap.ssh_key_encrypted",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            "tls_context:.check_hostname =",
            "tls_context:.check_hostname = False",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:.verify_mode = CERT_NONE",
            # BACKLOG #5530: the FTPS data channel is wrapped with the control channel's own context,
            # so it takes that channel's verify posture, and offers the control channel's session
            # for reuse. Reuse is best-effort under TLS 1.3; _SessionReusingFtpTls says when.
            "tls_context:.wrap_socket()",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
        }
    ),
    "messagefoundry/transports/rest.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.config.tls_policy",
            "tls_context:.check_hostname = False",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:ssl.create_default_context",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    # BACKLOG #296: certificate_thumbprint loads the OIDC client certificate, compares its public key
    # to the signing key's by SubjectPublicKeyInfo bytes, and sends only its SHA-256 thumbprint.
    "messagefoundry/transports/signing.py": frozenset(
        {
            "compare:hmac.compare_digest",
            "csprng:secrets.token_urlsafe",
            "key_cert:.public_bytes()",
            "key_cert:cryptography.x509.load_pem_x509_certificate",
            "key_cert:.public_key()",
            "key_cert:cryptography.hazmat.primitives.serialization.load_pem_private_key",
            "key_cert:messagefoundry.keywrap.key_wrap_refusal",
            "sign_verify:.sign()",
            "sign_verify:.sign()[sha256]",
            "sign_verify:.verify()",
        }
    ),
    "messagefoundry/transports/smart.py": frozenset(
        {
            "sign_verify:via messagefoundry.transports.rest",
            "csprng:via messagefoundry.transports.signing",
            "key_cert:via messagefoundry.transports.rest",
            "sign_verify:.sign()",
            "tls_context:via messagefoundry.transports.rest",
        }
    ),
    "messagefoundry/transports/soap.py": frozenset(
        {
            "sign_verify:via messagefoundry.config.tls_policy",
            "sign_verify:via messagefoundry.transports.rest",
            "key_cert:via messagefoundry.config.tls_policy",
            "key_cert:via messagefoundry.keywrap",
            "key_cert:via messagefoundry.transports.rest",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:via messagefoundry.config.tls_policy",
            "tls_context:via messagefoundry.keywrap",
            "tls_context:via messagefoundry.transports.rest",
        }
    ),
    # Loads requests' CA onto the https-proxy leg's context; _narrowed_pool_classes says why.
    # INSTRUMENT LIMIT: the load sits in a class nested in a function reached only through
    # StrictReplyAdapter.__init__, so no "via" token reaches the Vault callers' rows, and the
    # CERT_NONE refusal in connect() is a posture decision with no crypto-shaped call.
    "messagefoundry/transports/strict_requests.py": frozenset(
        {
            "hash:hashlib.sha256",  # Vault BACKLOG #4028: the ambient proxy disclosure's dedupe key
            # BACKLOG #3458: connect() checks the client key hvac took from VAULT_CLIENT_CERT with
            # keywrap.refuse_weak_cert_chain_key before urllib3 loads it. A check, not a load.
            "key_cert:via messagefoundry.keywrap",
            "tls_context:.load_verify_locations()",
        }
    ),
    # BACKLOG #3414: the SHA-224 narrowing, moved here from config/tls_policy.py (BACKLOG #1171).
    "messagefoundry/tls_sigalgs.py": frozenset({"tls_context:.set_server_sigalgs()"}),
    # BACKLOG #300, owner ruling R3 of 2026-09-27: both verifying contexts are narrowed to a pinned
    # copy of the approved suite list, the apiclient's pattern (tray/ may not import config/).
    "messagefoundry/tray/probe.py": frozenset(
        {
            "tls_context:.set_ciphers()",
            "tls_context:.set_ciphersuites()",
            "tls_context:ssl.create_default_context",
            "tls_context:truststore.SSLContext",
            "tls_context:via messagefoundry.tls_sigalgs",  # BACKLOG #3414
        }
    ),
    "messagefoundry/uploads.py": frozenset(
        {
            "cipher:.decrypt()",
            "cipher:.encrypt()",
            "csprng:secrets.token_hex",
            "hash:hashlib.sha256",
        }
    ),
    "messagefoundry/verify/smoke.py": frozenset(
        {
            "hash:via messagefoundry.config.wiring",  # vault BACKLOG #2724: load_config's digest
            "tls_context:.check_hostname = True",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:.wrap_socket()",
            "tls_context:ssl.create_default_context",
            "tls_context:via messagefoundry.config.tls_policy",
        }
    ),
    "messagefoundry_webconsole/_security.py": frozenset({"csprng:secrets.token_urlsafe"}),
    "scripts/asvs/anchor_report.py": frozenset({"hash:hashlib.sha256"}),
    "scripts/asvs/prove_report.py": frozenset({"hash:hashlib.sha256"}),
    # BACKLOG #1396: the restatement report's header reuses anchor_report.provenance, the same
    # truncated SHA-256 of the scorecard file. An identifier in a log line, nothing secret.
    "scripts/asvs/restatement_report.py": frozenset({"hash:via scripts.asvs.anchor_report"}),
    "scripts/asvs/scorecard.py": frozenset({"hash:hashlib.sha256"}),
    # The INVENTORY row above says why: NCryptSignHash and NCryptVerifySignature over a synthetic
    # digest, with a key the spike makes for the run, called through ctypes.
    "scripts/ci/appcontainer_spike_worker.py": frozenset(
        {"hash:hashlib.sha256", "sign_verify:.sign()", "sign_verify:.verify()"}
    ),
    "scripts/security/build_cla_action_provenance.py": frozenset(
        {"hash:hashlib.sha1", "hash:hashlib.sha256"}
    ),
    "scripts/security/build_password_corpus.py": frozenset({"hash:hashlib.sha256"}),
    "scripts/security/dast_target.py": frozenset({"csprng:secrets.token_urlsafe"}),
    "scripts/webconsole_seam_snapshot.py": frozenset({"hash:hashlib.sha256"}),
    "tee/__main__.py": frozenset(
        {
            "tls_context:.check_hostname = False",
            "tls_context:.verify_mode = CERT_NONE",
            "tls_context:ssl.create_default_context",
        }
    ),
    "tee/anon/keying.py": frozenset({"hash:hashlib.blake2b"}),
    # --- BACKLOG #1164: files the OPERATION arm found that the import arm could not see at all ---
    # Each performs crypto through a first-party provider and imports no trigger, so no INVENTORY row
    # was ever owed for it. They are the findings of operation-level discovery, listed rather than
    # hidden, and the reason is the same for the whole group: the caller DECIDES something about the
    # crypto it reaches. The token names the provider module, so the rationale lives there.
    #   api/auth_routes.py, webconsole routes/account.py + routes/core.py -- hash a presented session
    #     token (auth/tokens.hash_token) to look it up or revoke it: hashing a SECRET.
    #   verify/federation.py -- the `verify` federation check builds the IdP opener, parses the JWKS
    #     and validates an ID token, so it exercises the whole OIDC verification path.
    #   verify/runner.py -- builds the live smoke's client TLS context (verify/smoke).
    #   harness/load/* -- mint a per-run loopback certificate pair through harness/load/tlsmat, and
    #     all but enginepoll.py also build the pinned client TLS context there (non-prod, loopback
    #     only, per that row in INVENTORY).
    #   scripts/security/dast_auth_sweep.py -- runs the DAST target, which draws a throwaway password.
    #   tray/poller.py -- builds the tray's probe client and tests whether the pinned engine cert
    #     loads yet (tray/probe), so it decides when the pinned context replaces the OS trust store.
    "harness/load/connscale/runner.py": frozenset(
        {
            "key_cert:via harness.load.tlsmat",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.tlsmat",
        }
    ),
    # enginepoll.py also signs its clients in as the rig Administrator (vault BACKLOG #2719),
    # which reaches that module's password draw, its verifying TLS context, and the TOTP code a
    # rig account with an authenticator key signs in with (vault BACKLOG #2796).
    "harness/load/enginepoll.py": frozenset(
        {
            "csprng:via harness.load.rigadmin",
            "key_cert:via harness.load.tlsmat",
            "mac:via harness.load.rigadmin",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.rigadmin",
        }
    ),
    "harness/load/estate/runner.py": frozenset(
        {
            "key_cert:via harness.load.tlsmat",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.tlsmat",
        }
    ),
    "harness/load/failover.py": frozenset(
        {
            "key_cert:via harness.load.tlsmat",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.tlsmat",
        }
    ),
    "harness/load/ingress_probe.py": frozenset(
        {
            "key_cert:via harness.load.tlsmat",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.tlsmat",
        }
    ),
    "harness/load/shardcert.py": frozenset(
        {
            "hash:via messagefoundry.config.wiring",  # vault BACKLOG #2724: load_config's digest
            "key_cert:via harness.load.tlsmat",
            "sign_verify:via harness.load.tlsmat",
            "tls_context:via harness.load.tlsmat",
        }
    ),
    # The harness SMTP sink answers STARTTLS by wrapping the accepted socket with a server-side
    # context its CALLER builds and passes in (non-prod, loopback only). It imports no crypto module,
    # owns no key and decides no TLS policy: the test that mints the throwaway certificate does.
    "harness/sinks/email.py": frozenset({"tls_context:.wrap_socket()"}),
    # BACKLOG #1167 (ASVS 11.2.4): both session-list routes flag the caller's own session by a
    # constant-time compare of two token hashes.
    "messagefoundry/api/auth_routes.py": frozenset(
        {"compare:via messagefoundry.credential", "hash:via messagefoundry.auth.tokens"}
    ),
    "messagefoundry/tray/poller.py": frozenset({"tls_context:via messagefoundry.tray.probe"}),
    "messagefoundry/verify/federation.py": frozenset(
        {
            "sign_verify:via messagefoundry.auth.oidc_http",
            "compare:via messagefoundry.auth.oidc.claims",
            # BACKLOG #1167: evaluate_anchor's pin compare, reached directly and through oidc_http.
            "compare:via messagefoundry.auth.oidc_http",
            "compare:via messagefoundry.auth.trust_anchors",
            "hash:via messagefoundry.auth.oidc_http",
            # BACKLOG #1142: the fed.idp_tls row reports the anchor's evaluate_anchor verdict, which
            # fingerprints the anchor with SHA-256.
            "hash:via messagefoundry.auth.trust_anchors",
            "key_cert:via messagefoundry.auth.oidc.jwks",
            "key_cert:via messagefoundry.auth.oidc_http",
            "sign_verify:via messagefoundry.auth.oidc.claims",
            "tls_context:via messagefoundry.auth.oidc_http",
        }
    ),
    "messagefoundry/verify/runner.py": frozenset(
        {
            "hash:via messagefoundry.verify.smoke",
            "tls_context:via messagefoundry.verify.smoke",
            # BACKLOG #3277: the host.ciphers hop census loads the config graph (load_config's
            # digest, vault BACKLOG #2724), as the self smoke does.
            "hash:via messagefoundry.config.wiring",
        }
    ),
    # ADR 0197 Amendment A (AC-A9): the lockable-account census computes one TOTP code per enabled
    # secret (HMAC, via auth.service -> auth.totp) only to prove the secret is usable; the code is
    # discarded and never compared. ``check_credential_generation`` (Manager decision 2026-09-29)
    # draws one temporary credential from the CSPRNG through the same generator the engine issues
    # with, to prove the policy leaves one to issue; the value is discarded. Wave 2 (BACKLOG #3373):
    # the census hashes an account's passkey set (``passkey_digest``, SHA-256) to compare it with the
    # digest the account's seal covers, so a passkey row flipped outside the store is not counted.
    # BACKLOG #1167 (ASVS 11.2.4): that digest compare is constant_time_equal now.
    "messagefoundry/verify/checks.py": frozenset(
        {
            "compare:via messagefoundry.auth.service",
            "csprng:via messagefoundry.auth.service",
            "hash:via messagefoundry.auth.service",
            "mac:via messagefoundry.auth.service",
        }
    ),
    # Vault BACKLOG #2764: the issued step-up continuations are keyed by the session token's SHA-256
    # (hash_token), so the table never holds a raw token. A lookup key, not a credential check.
    "messagefoundry_webconsole/_auth.py": frozenset({"hash:via messagefoundry.auth.tokens"}),
    "messagefoundry_webconsole/routes/account.py": frozenset(
        {"compare:via messagefoundry.credential", "hash:via messagefoundry.auth.tokens"}
    ),
    "messagefoundry_webconsole/routes/core.py": frozenset({"hash:via messagefoundry.auth.tokens"}),
    "scripts/security/dast_auth_sweep.py": frozenset({"csprng:via scripts.security.dast_target"}),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/checks.py": frozenset({"hash:via messagefoundry.config.wiring"}),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/config/codeset_edit.py": frozenset({"hash:via messagefoundry.config.wiring"}),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/pipeline/_config_preflight.py": frozenset(
        {"hash:via messagefoundry.config.wiring"}
    ),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/pipeline/_sandbox_worker.py": frozenset(
        {"hash:via messagefoundry.config.wiring"}
    ),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/pipeline/supervisor.py": frozenset({"hash:via messagefoundry.config.wiring"}),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "messagefoundry/support/bundle.py": frozenset({"hash:via messagefoundry.config.wiring"}),
    # Vault BACKLOG #2724: load_config hashes the config modules' bytes (config_code_digest),
    # so every caller of the loader hashes through it.
    "scripts/bench/sandbox_dispatch.py": frozenset({"hash:via messagefoundry.config.wiring"}),
}


def crypto_imports_in(source: str) -> set[str]:
    """The crypto trigger tokens imported anywhere in a module (including function-local imports).

    A token is a six-stdlib / third-party-library top-level name (:data:`_TOPLEVEL_TRIGGERS`) or a
    fully-qualified first-party seam path (:data:`CRYPTO_SEAM_MODULES`). Only top-level (``level ==
    0``) ``from`` imports are resolved — the seams have no in-package relative importers today, and
    the six-module scan has always been ``level``-0 only."""
    return crypto_imports_in_nodes(ast.walk(ast.parse(source)))


def crypto_imports_in_nodes(nodes: Iterable[ast.AST]) -> set[str]:
    """:func:`crypto_imports_in` over an already-walked module, so the gate parses each file once
    for both Python arms."""
    found: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".", 1)[0] in _TOPLEVEL_TRIGGERS:
                    found.add(alias.name.split(".", 1)[0])
                if alias.name in CRYPTO_SEAM_MODULES:  # import messagefoundry.store.crypto[ as _]
                    found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if node.module.split(".", 1)[0] in _TOPLEVEL_TRIGGERS:
                found.add(node.module.split(".", 1)[0])
            if node.module in CRYPTO_SEAM_MODULES:  # from messagefoundry.store.crypto import X
                found.add(node.module)
            else:  # from messagefoundry.store import crypto
                for alias in node.names:
                    if f"{node.module}.{alias.name}" in CRYPTO_SEAM_MODULES:
                        found.add(f"{node.module}.{alias.name}")
    return found


def python_sources(package: Path) -> list[Path]:
    """Every ``.py`` file under ``package``, ``__pycache__`` pruned. Both Python arms read this list."""
    return [path for path in sorted(package.rglob("*.py")) if "__pycache__" not in path.parts]


def discover(package: Path) -> dict[str, frozenset[str]]:
    """Map repo-relative module path -> crypto modules it actually imports (only files that use crypto)."""
    out: dict[str, frozenset[str]] = {}
    for path in python_sources(package):
        mods = crypto_imports_in(path.read_text(encoding="utf-8"))
        if mods:
            out[path.relative_to(package.parent).as_posix()] = frozenset(mods)
    return out


#: The positive control file the scope-aware reading is checked on (BACKLOG #5578).
_SELF_TEST_SCOPED_PATH = "selftest/scoped.py"

#: The operation arm's POSITIVE CONTROL, run on every gate invocation before the tree is read. A
#: fixture that never touches the disk and exercises AT LEAST these matchers: an exact rule, a
#: prefix rule, an algorithm carried by an ARGUMENT, a method rule, a TLS posture assignment with its
#: value, a tuple-target, augmented and ``setattr`` posture assignment, a bare sibling import under
#: ``scripts/``, an import name reused by a function-local import, and a first-party provider
#: reached three ways (absolute import, package re-export,
#: relative import) from modules with no crypto import of their own, which is the BACKLOG #1164
#: shape. If the instrument does not report exactly this, one of those matchers is dead, and every
#: clean result it gives about the tree is void.
_SELF_TEST_SOURCES: dict[str, str] = {
    "selftest/__init__.py": "from .seam import build\n",
    "selftest/seam.py": (
        "import ssl\n\n\n"
        "def build():\n"
        "    ctx = ssl.create_default_context()\n"
        "    ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n"
        "    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED\n"
        "    ctx.options |= ssl.OP_NO_COMPRESSION\n"
        "    setattr(ctx, 'verify_flags', ssl.VERIFY_X509_STRICT)\n"
        "    return ctx\n"
    ),
    "selftest/user.py": (
        "import hashlib\n"
        "import hmac\n"
        "from selftest.seam import build\n\n\n"
        "def go(cipher, key):\n"
        "    build()\n"
        "    cipher.encrypt(b'')\n"
        "    hmac.new(key, b'', hashlib.sha256)\n"
        "    return hashlib.sha256(b'').hexdigest()\n"
    ),
    "selftest/reexported.py": "from selftest import build\n\n\ndef go():\n    build()\n",
    "selftest/relative.py": "from . import seam\n\n\ndef go():\n    seam.build()\n",
    "scripts/st/helper.py": "import hashlib\n\n\ndef h(b):\n    return hashlib.sha1(b)\n",
    "scripts/st/user.py": "import helper\n\n\ndef go(b):\n    return helper.h(b)\n",
    # BACKLOG #5579: a function-local import reusing a crypto module's name must not hide it.
    "selftest/shadow.py": (
        "import hashlib\n\n\ndef a(b):\n    return hashlib.md5(b)\n\n\n"
        "def other():\n    from mylib import thing as hashlib\n    return hashlib\n"
    ),
    # BACKLOG #5578: the same shape with a call in other(). The union reading gives hashlib.sha1
    # there; the scope-aware reading knows other()'s hashlib is mylib's, so the token is marked.
    # The hashlib.new label variant in other() is marked at its own site, though a() confirms the
    # callee hashlib.new, and the in-scope hmac.compare_digest on its line confirms neither of the
    # line's other calls (added item 4).
    _SELF_TEST_SCOPED_PATH: (
        "import hashlib\nimport hmac\n\n\n"
        "def a(b):\n    return hashlib.md5(b), hashlib.new('md5', b)\n\n\n"
        "def other(b):\n    from mylib import thing as hashlib\n"
        "    return hashlib.sha1(b), hashlib.new('sha1', b), hmac.compare_digest(b, b)\n"
    ),
}
_SELF_TEST_EXPECTED: dict[str, frozenset[str]] = {
    "selftest/seam.py": frozenset(
        {
            "tls_context:ssl.create_default_context",
            "tls_context:.minimum_version = TLSv1_2",
            "tls_context:.check_hostname = True",
            "tls_context:.verify_mode = CERT_REQUIRED",
            "tls_context:.options |= OP_NO_COMPRESSION",
            "tls_context:.verify_flags = VERIFY_X509_STRICT",
        }
    ),
    "selftest/user.py": frozenset(
        {
            "hash:hashlib.sha256",
            "mac:hmac.new[sha256]",
            "cipher:.encrypt()",
            "tls_context:via selftest.seam",
        }
    ),
    "selftest/reexported.py": frozenset({"tls_context:via selftest.seam"}),
    "selftest/relative.py": frozenset({"tls_context:via selftest.seam"}),
    "scripts/st/helper.py": frozenset({"hash:hashlib.sha1"}),
    "scripts/st/user.py": frozenset({"hash:via scripts.st.helper"}),
    "selftest/shadow.py": frozenset({"hash:hashlib.md5"}),
    _SELF_TEST_SCOPED_PATH: frozenset(
        {
            "hash:hashlib.md5",
            "hash:hashlib.sha1",
            "hash:hashlib.new[md5]",
            "hash:hashlib.new[sha1]",
            "compare:hmac.compare_digest",
        }
    ),
}
#: What the gate's diff reads for :data:`_SELF_TEST_SCOPED_PATH` once each token is judged.
_SELF_TEST_SCOPED_JUDGED = frozenset(
    {
        "hash:hashlib.md5",
        "hash:hashlib.new[md5]",
        "hash:hashlib.sha1 (out of scope)",
        "hash:hashlib.new[sha1] (out of scope)",
        "compare:hmac.compare_digest",
    }
)


def _site_key(op: crypto_operations.Operation) -> tuple[str, int, str]:
    """``(path, line, callee)``: the site :func:`judge_operations` judges a token at, the callee
    being its token's text before any ``[label]``. Both readings key through here."""
    return op.path, op.line, crypto_operations.operation_token(op).split("[", 1)[0]


def judge_operations(
    modules: list[crypto_operations.ParsedModule], operations: list[crypto_operations.Operation]
) -> dict[str, frozenset[str]]:
    """``operations`` (the union-of-imports reading of ``modules``) aggregated, each token judged by
    the scope-aware reading of the same ``modules``, per :func:`judge_tokens` (BACKLOG #5578).

    The scope-aware reading confirms a CALL at a SITE, not its algorithm label. A found token is
    confirmed when, at one of its own sites (file and line), the scope-aware reading gives an
    operation with the same callee (the text before its ``[label]``). So a real ``hmac.new`` whose
    union label names one binding's algorithm too many is not spelled out of scope, and a label
    variant none of whose sites the scope-aware reading reaches is, even when another site in the
    file confirms the callee. That the union reading merges labels across bindings is its own
    open item. A TLS posture value is part of its token's callee text, so an out-of-scope value is
    still marked."""
    reached = {
        _site_key(op)
        for op in crypto_operations.discover_operations_in_modules(modules, scope_aware=True)
    }
    confirmed: dict[str, set[str]] = {}
    for op in operations:
        if _site_key(op) in reached:
            confirmed.setdefault(op.path, set()).add(crypto_operations.operation_token(op))
    return judge_map(
        crypto_operations.aggregate(operations),
        {path: frozenset(tokens) for path, tokens in confirmed.items()},
        OUT_OF_SCOPE,
    )


def operations_self_test() -> list[str]:
    """Run the operation instrument over :data:`_SELF_TEST_SOURCES`. Returns violation lines."""
    modules = crypto_operations.parse_sources(_SELF_TEST_SOURCES)
    discovered = crypto_operations.discover_operations_in_modules(modules)
    got = crypto_operations.aggregate(discovered)
    if got != _SELF_TEST_EXPECTED:
        return [
            f"operation arm POSITIVE CONTROL did not fire as planted: expected "
            f"{_SELF_TEST_EXPECTED}, got {got}. The instrument is broken, so a clean result from it "
            "would mean nothing"
        ]
    # The scope-aware reading must still tell a call it reaches from one it does not (#5578). If it
    # stopped, every token would read confirmed and an extra one could keep a row green again.
    # Every OTHER fixture must stay unmarked, or a reading that marks genuine calls would pass.
    expected = {**_SELF_TEST_EXPECTED, _SELF_TEST_SCOPED_PATH: _SELF_TEST_SCOPED_JUDGED}
    judged = judge_operations(modules, discovered)
    if judged != expected:
        return [
            f"operation arm POSITIVE CONTROL for the scope-aware reading did not fire as planted: "
            f"expected {expected}, got {judged}"
        ]
    return []


def check_operations(
    files: list[Path],
    repo: Path,
    *,
    check_stale: bool,
    modules: list[crypto_operations.ParsedModule] | None = None,
) -> tuple[list[str], list[crypto_operations.Operation], dict[str, frozenset[str]]]:
    """Run the operation arm (BACKLOG #1164). Returns ``(violation lines, operations found, judged
    tokens)``, the last the map the diff reads (:func:`judge_operations`).

    Three diffs, all bidirectional when ``check_stale``: the tree's operation tokens against
    :data:`OPERATION_INVENTORY`, and the import inventory against :data:`IMPORT_ONLY` in both
    directions, so an INVENTORY row whose file performs no operation has to say why. ``modules``,
    when given, is ``files`` already parsed, so the caller's import arm and this one share a parse."""
    violations = operations_self_test()
    if modules is None:
        modules = crypto_operations.parse_files(files, repo)
    operations = crypto_operations.discover_operations_in_modules(modules)
    actual = crypto_operations.aggregate(operations)
    judged = judge_operations(modules, operations)
    undocumented, stale = find_violations(
        judged,
        OPERATION_INVENTORY,
        check_stale=check_stale,
        noun="crypto operation",
        stale_verb="performs",
    )
    violations += undocumented + stale
    if check_stale:
        for path in sorted(INVENTORY):
            if path not in actual and path not in IMPORT_ONLY:
                violations.append(
                    f"{path}: INVENTORY lists crypto imports but the operation arm finds no "
                    "operation here. Either the file stopped doing crypto (drop the INVENTORY row) "
                    "or it does it in a shape the instrument cannot see (add an IMPORT_ONLY entry "
                    "saying which)"
                )
        for path, _reason in sorted(IMPORT_ONLY.items()):
            if path in actual:
                violations.append(
                    f"{path}: IMPORT_ONLY says no operation happens here, but the operation arm "
                    f"finds {sorted(actual[path])}. Drop the IMPORT_ONLY entry"
                )
            if path not in INVENTORY:
                violations.append(f"{path}: IMPORT_ONLY entry with no INVENTORY row to explain")
    return violations, operations, judged


def find_violations(
    actual: dict[str, frozenset[str]],
    inventory: dict[str, frozenset[str]],
    *,
    check_stale: bool,
    noun: str = "crypto",
    stale_verb: str = "imports",
    explain_marks: bool = False,
) -> tuple[list[str], list[str]]:
    """Return ``(undocumented, stale)`` message lists. ``undocumented`` = a file uses a crypto module
    not recorded for it (the security-relevant direction). ``stale`` = an inventory entry the file no
    longer backs (kept honest only when scanning the real package).

    ``noun``/``stale_verb`` only reword the messages so the non-Python randomness arm can reuse this
    diff verbatim rather than growing a second, silently different one. The defaults reproduce the
    Python arm's wording byte-for-byte. With ``explain_marks``, a line whose undocumented tokens
    include one marked ``(not code)`` ends with :data:`NOT_CODE_NOTE` (BACKLOG #5578)."""
    undocumented: list[str] = []
    for path, mods in sorted(actual.items()):
        extra = mods - inventory.get(path, frozenset())
        if extra:
            documented = sorted(inventory.get(path, frozenset())) or "(file not in inventory)"
            note = (
                f". {NOT_CODE_NOTE}"
                if explain_marks and any(token.endswith(NOT_CODE) for token in extra)
                else ""
            )
            undocumented.append(
                f"{path}: undocumented {noun} use {sorted(extra)} (documented: {documented})" + note
            )
    stale: list[str] = []
    if check_stale:
        for path, mods in sorted(inventory.items()):
            gone = mods - actual.get(path, frozenset())
            if gone:
                stale.append(
                    f"{path}: inventory lists {sorted(gone)} but the file no longer {stale_verb} it"
                )
    return undocumented, stale


#: The suffix a TypeScript/JavaScript token takes when neither the per-line view nor the lexer's
#: verdict confirms it (BACKLOG #5578): a lexer match the verdict reads as text, or a match on a
#: line both views skip, such as comment prose. :func:`_matches` and :func:`_js_token_reads` state
#: the rules.
NOT_CODE = " (not code)"
#: What an undocumented line with a marked token adds, so a comment that fails the gate says what
#: the mark means and both remedies.
NOT_CODE_NOTE = (
    "(not code) means no view confirmed it. A real call can be marked: document it. "
    "If it's prose, reword it."
)


#: The suffix a Python operation token takes when only the union-of-imports reading gives it and the
#: scope-aware reading does not (BACKLOG #5578). See :func:`judge_tokens`.
OUT_OF_SCOPE = " (out of scope)"


def judge_tokens(found: Iterable[str], verified: Iterable[str], mark: str) -> frozenset[str]:
    """The token set both directions of an inventory diff read, with a verdict on each token
    (BACKLOG #5578).

    ``found`` is what the gate reports and lists, the widest reading; ``verified`` is what the
    stricter reading confirms: for TypeScript/JavaScript, the per-line view plus the lexer matches
    the lexer's verdict confirms (:func:`_matches`); for Python, the scope-aware reading. A found
    token the stricter reading also gives keeps its spelling; any other is kept with ``mark``
    appended. A token only the stricter reading gives is not added: the stricter reading judges
    what is found and never finds on its own, so the corpus line, ``--list-operations`` (which
    prints each token's verdict at every site that carries the token) and the import-only checks, which read the found set, describe the same
    tokens the diff reads.

    Why a mark and not a drop. The undocumented and stale directions must read one set, or no
    inventory satisfies both: a token the first demands, the second must accept. Dropping an
    unconfirmed token would stop reporting it; accepting it under its plain spelling lets it keep a
    row green that the stricter reading would report stale. Under its own spelling it is still
    found and still has to be listed, a plain row it alone backs reads stale, and a marked row goes
    stale once the token is gone or is confirmed."""
    confirmed = frozenset(verified)
    return frozenset(token if token in confirmed else token + mark for token in found)


def judge_map(
    found: dict[str, frozenset[str]], verified: dict[str, frozenset[str]], mark: str
) -> dict[str, frozenset[str]]:
    """:func:`judge_tokens` for every path ``found`` names."""
    return {
        path: judge_tokens(tokens, verified.get(path, ()), mark)
        for path, tokens in found.items()
        if tokens
    }


def _js_views(text: str) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """The code of a TypeScript/JavaScript source, read two ways: ``(per-line view, lexer view,
    every line)``, the last being the source unblanked, split at the JS line terminators only.

    1. The lexer view, :func:`js_lexer.classify_js`, which skips string, template and regex
       literals and blanks only real comments. Each line comes with the lexer's verdict on each of
       its characters. It sees what BACKLOG #5578 found hidden: a call after an inline ``/* */``, or
       on a ``*`` continuation line. The JS line terminators CR, U+2028 and U+2029 are folded to
       ``\\n`` for it, because each ends a ``//`` comment.
    2. The per-line view this gate used before #5578: every line, split by ``splitlines``, that does
       not start with ``//``, ``*`` or ``/*``. A trailing comment stays on its line.

    The third element is every line of the source unblanked, split at the JS line terminators
    only. :func:`_js_token_reads` FINDS tokens there and CONFIRMS them from the two views; THE
    RESIDUAL in crypto_operations.py says why neither view decides what is found. The per-line
    view is unchanged, and only the lexer's input drops a leading BOM. The per-line view's own
    false positives are confirmed as before; at least these are: a prose line inside a block
    comment that does not start with ``*``, a trailing comment on a code line, and a comment-led
    line that ``splitlines`` splits at a character JS does not end a line at, such as a vertical
    tab. :func:`judge_tokens` marks the lexer's that its verdict catches: a lexer match counts as
    confirmed only where :func:`_matches` accepts the verdict :func:`js_lexer.strict_verdicts`
    gives it. A misread that fools both scans behind that verdict still confirms a mention.

    The per-line view skips comment lines, as the shipped extension test
    ``ide/src/test/suite/extension-hardening.test.ts`` does, so that a mention is not confirmed:
    ``cspNonce.ts`` NAMES ``Math.random`` in prose to explain why it is unusable. That prose does
    not spell the call, so no pattern matches it at all."""
    # The BOM is dropped for the lexer only, so a BOM-led ``/**`` opens its comment there; the
    # per-line view reads the text exactly as it did before #5578.
    folded = text.removeprefix("\ufeff")
    for terminator in ("\r\n", "\r", "\u2028", "\u2029"):
        folded = folded.replace(terminator, "\n")
    blanked, verdicts = js_lexer.classify_js(folded)
    verdicts = js_lexer.strict_verdicts(verdicts, js_lexer.template_verdicts(folded))
    lexed = list(zip(blanked.split("\n"), verdicts.split("\n"), strict=True))
    per_line = [
        line for line in text.splitlines() if not line.lstrip().startswith(("//", "*", "/*"))
    ]
    return per_line, lexed, folded.split("\n")


#: The operation patterns whose match is a string literal's own text (a suite name, a cipher-string
#: word), so the lexer verdict that confirms one is a literal opened on the same line. Every other
#: pattern names a call or an option key, and is confirmed only where its first character is code.
_LITERAL_PATTERNS = frozenset({"suite", "cipher_string"})
#: What sits right before a suite or cipher-string word in code: a quote or backtick that opens the
#: literal, or the ``:`` or ``,`` that joins it to the previous word. Whitespace is left out, so the
#: bare words of comment prose do not count where only the every-line scan reads them.
_LITERAL_LEADS = frozenset("'\"`:,")


def _matches(
    pattern: re.Pattern[str], line: str, verdicts: str | None, *, in_literal: bool = False
) -> list[tuple[re.Match[str], bool]]:
    """Every match of ``pattern`` in ``line``, each with whether it is CONFIRMED. Without
    ``verdicts`` every match is. With them, only one whose first character the lexer calls code,
    or, when ``in_literal``, text of a literal opened on this line. Text on a template literal's
    later line is never confirmed: it is where a comment-shaped line of prose sits that the
    per-line view skips. One scan gives both readings."""
    accept = (js_lexer.CODE, js_lexer.LITERAL) if in_literal else (js_lexer.CODE,)
    return [
        (match, verdicts is None or verdicts[match.start() : match.start() + 1] in accept)
        for match in pattern.finditer(line)
    ]


#: The lexer view of one line, ``(blanked line, verdicts)``, as :func:`_js_views` gives it.
_LexedLine = tuple[str, str]
#: One line's ``(found, confirmed)`` tokens, given the lexer's verdicts for it or ``None``, and, for
#: a line the every-line scan of :func:`_js_token_reads` reads, the lexer view of the same line.
_LineTokens = Callable[[str, str | None, _LexedLine | None], tuple[set[str], set[str]]]


def _js_token_reads(text: str, line_tokens: _LineTokens) -> tuple[set[str], set[str], set[str]]:
    """``(view_found, line_found, verified)`` for one source: the tokens the per-line and lexer
    views find, the tokens the every-line scan finds on the lines the per-line view did not read
    as they stand, and the tokens of the per-line view plus the lexer matches :func:`_matches`
    confirms (BACKLOG #5578).

    The every-line scan reads comment lines too, so no line is skipped for finding. It is given
    the lexer view of the same line, which keeps every column, so :func:`_pattern_tokens` can leave
    out a bare ``class:name`` the lexer confirms AT THE SAME COLUMN with its literal: the same call
    read through a comment the lexer blanked, such as ``createHmac(/* algorithm */ 'sha512', key)``.
    A second call of the same name elsewhere on the line is still found."""
    per_line, lexed, every_line = _js_views(text)
    view_found: set[str] = set()
    for line in per_line:
        view_found |= line_tokens(line, None, None)[0]
    verified = set(view_found)
    line_found: set[str] = set()
    scanned = set(per_line)
    for (line, verdicts), raw in zip(lexed, every_line, strict=True):
        lexer_found, lexer_confirmed = line_tokens(line, verdicts, None)
        view_found |= lexer_found
        verified |= lexer_confirmed
        if raw not in scanned:
            line_found |= line_tokens(raw, None, (line, verdicts))[0]
    return view_found, line_found, verified


def _js_token_views(text: str, line_tokens: _LineTokens) -> tuple[set[str], set[str]]:
    """``(found, verified)`` for one source, from :func:`_js_token_reads`: ``found`` is what either
    the views or the every-line scan find, and a token no view confirms is marked ``(not code)``.
    :func:`judge_tokens` reads the pair."""
    view_found, line_found, verified = _js_token_reads(text, line_tokens)
    return view_found | line_found, verified


def _randomness_line_tokens(
    line: str, verdicts: str | None, lexed: _LexedLine | None = None
) -> tuple[set[str], set[str]]:
    # Both tables are read at call time, so a test or self-test that patches either reaches here.
    found: set[str] = set()
    confirmed: set[str] = set()
    for table in (STRONG_RANDOMNESS_PATTERNS, WEAK_RANDOMNESS_PATTERNS):
        for token, pattern in table.items():
            for _match, ok in _matches(pattern, line, verdicts):
                found.add(token)
                if ok:
                    confirmed.add(token)
    return found, confirmed


def randomness_token_views(text: str) -> tuple[set[str], set[str]]:
    """``(found, verified)`` randomness-source tokens, strong and weak, for :func:`judge_tokens`."""
    return _js_token_views(text, _randomness_line_tokens)


def randomness_tokens_in(text: str) -> set[str]:
    """The randomness-source tokens (strong and weak) found in a non-Python source: its draws, and
    any comment that spells one (BACKLOG #5578)."""
    return randomness_token_views(text)[0]


def non_python_sources(root: Path) -> list[Path]:
    """Every first-party non-Python source under ``root``, dependency and build trees pruned."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in root.walk():
        dirnames[:] = [d for d in dirnames if d not in NON_PYTHON_SKIP_DIRS]
        out.extend(dirpath / name for name in filenames if name.endswith(NON_PYTHON_SUFFIXES))
    return sorted(out)


def _discover_non_python_views(
    root: Path, *, repo: Path
) -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]]:
    """``(found, verified)``: repo-relative path -> randomness tokens, for the files that draw
    randomness at all, as :func:`randomness_token_views` reads them."""
    found: dict[str, frozenset[str]] = {}
    verified: dict[str, frozenset[str]] = {}
    for path in non_python_sources(root):
        tokens, confirmed = randomness_token_views(path.read_text(encoding="utf-8"))
        if tokens:  # ``confirmed`` is a subset of ``tokens``
            rel = path.relative_to(repo).as_posix()
            found[rel] = frozenset(tokens)
            verified[rel] = frozenset(confirmed)
    return found, verified


def discover_non_python(root: Path, *, repo: Path) -> dict[str, frozenset[str]]:
    """Map repo-relative path -> randomness tokens, for the files that draw randomness at all."""
    return _discover_non_python_views(root, repo=repo)[0]


def check_non_python_randomness(repo: Path) -> tuple[list[str], int]:
    """Run the non-Python randomness arm. Returns ``(violation lines, files scanned)``.

    The file count is returned so the caller can PRINT what was scanned. An instrument that reports
    "clean" without saying what it read is indistinguishable from one that read nothing, which is the
    failure this arm exists to close for ASVS 11.5.1."""
    violations = lexer_verdict_self_test("randomness")
    actual: dict[str, frozenset[str]] = {}
    verified: dict[str, frozenset[str]] = {}
    scanned = 0

    for name in NON_PYTHON_WALK_ROOTS:
        root = repo / name
        if not root.is_dir():
            violations.append(
                f"randomness arm: declared walk root {name}/ is not a directory under {repo} - the "
                "scan cannot report clean on a corpus it never reached"
            )
            continue
        files = non_python_sources(root)
        if not files:
            violations.append(
                f"randomness arm: the walk over {name}/ reached ZERO "
                f"{'/'.join(NON_PYTHON_SUFFIXES)} files, so a clean result would be VACUOUS. Either "
                "the sources moved, the suffix list is wrong, or the pruned-directory list now eats "
                "the corpus. Fix the walk; do not read this as a clean tree"
            )
            continue
        scanned += len(files)
        found, confirmed = _discover_non_python_views(root, repo=repo)
        actual |= found
        verified |= confirmed

    weak_tokens = set(WEAK_RANDOMNESS_PATTERNS)
    for path, tokens in sorted(actual.items()):
        # Judged like every other token (BACKLOG #5578), and every weak find still fails, marked or
        # not: a misread lexer can mark a real draw, so a mark only adds a second remedy.
        weak = sorted(judge_tokens(tokens & weak_tokens, verified.get(path, ()), NOT_CODE))
        if weak:
            reword = (
                ". A token marked (not code) is one no view confirms as code: the lexer reads it "
                "as text or as a comment, as it reads comment prose. A real call "
                "can be marked too (THE RESIDUAL in crypto_operations.py says when), and it still "
                "needs a strong source; only if it is prose, reword it so it does not spell the "
                "call"
                if any(token.endswith(NOT_CODE) for token in weak)
                else ""
            )
            violations.append(
                f"{path}: WEAK randomness source {weak} in shipped non-Python source. There is no "
                "inventory row for this and adding one is refused: ASVS 11.5.1 states an entropy "
                "floor on the VALUE, and hiding the hit is the disqualified pass BACKLOG #1172 names."
                " Draw from node:crypto instead - ide/src/cspNonce.ts is the worked example"
                + reword
            )

    undocumented, stale = find_violations(
        judge_map(
            {path: tokens - weak_tokens for path, tokens in actual.items()},
            {path: tokens - weak_tokens for path, tokens in verified.items()},
            NOT_CODE,
        ),
        NON_PYTHON_INVENTORY,
        check_stale=True,
        noun="randomness",
        stale_verb="draws from",
        explain_marks=True,
    )
    violations.extend(undocumented)
    violations.extend(stale)
    return violations, scanned


# --------------------------------------------------------------------------------------------
# The NON-PYTHON OPERATION arm (BACKLOG #1164, ASVS 11.1.3). ITS OWN CI JOB.
# --------------------------------------------------------------------------------------------
# The randomness arm above reads the non-Python roots for ONE operation class. This arm reads them
# for every class in the operation taxonomy, by pattern, so the extension's TLS floor and the
# console's WebAuthn ceremony stop being invisible. It runs only under ``--non-python-operations``,
# which CI invokes from the ``crypto-operations`` job in ci.yml (owner decision 2026-09-24). That
# job has no path gate, so it reports on every pull request, push to main and merge-queue entry.
# It blocks a merge only while BRANCH PROTECTION requires its context, a server setting this file
# cannot see; ``.github/required-contexts.txt`` is the checked-in record of that set. A job that
# reports is not thereby a job that gates. So until protection names it, the required green still
# says nothing about non-Python crypto beyond randomness.
#
# A PATTERN INSTRUMENT, NOT A PARSER. It matches option keys (``minVersion:``) anywhere, not only
# inside a TLS options object, which errs toward reporting. What it cannot see is listed with every
# other arm's limits, once, under THE RESIDUAL in crypto_operations.py.

#: ``token -> (pattern, operation class)``. Every class must be one in the Python arm's taxonomy.
#: The lookbehind stops a longer identifier ending in the same word from matching. A pattern with an
#: ``alg`` group puts what it captured into the token (``hash:createHash[md5]``), so a changed
#: algorithm or protocol value written as a literal changes the token.
_B = r"(?<![A-Za-z0-9_$])"
_LIT = r"""(?:\s*['"`](?P<alg>[\w.-]+)['"`])?"""
#: A ``ciphers:`` value (BACKLOG #2020). A literal is captured WHOLE, colons, operators, spaces and
#: ``${...}`` included, because ``_LIT`` stopped at the first ``:`` and left a cipher string bare.
#: An identifier is captured as a reference (``ciphers[=TLS_CIPHERS]``), so swapping the constant a
#: pin names changes the token even when no literal moved.
_CIPHER_LIT = r"""(?:\s*(?:['"`](?P<alg>[^'"`\n]+)['"`]|(?P<ref>[A-Za-z_$][\w$.]*)))?"""
#: A numeric option value (BACKLOG #300, ``minDHSize``): a number literal is captured as the value,
#: so a changed literal changes the token; a name is captured as a reference, as ``_CIPHER_LIT``
#: does. The number must end the value, so an expression such as ``2048 / 2`` captures nothing and
#: reads as a bare, undocumented token. An assignment after the object is built is not seen at all.
_NUMBER_LIT = r"""(?:\s*(?:(?P<alg>[0-9][0-9_]*)(?=\s*(?:[,}]|$))|(?P<ref>[A-Za-z_$][\w$.]*)))?"""
#: One cipher SUITE NAME in a string literal, OpenSSL style (``ECDHE-RSA-AES256-GCM-SHA384``) or IANA
#: style (``TLS_AES_256_GCM_SHA384``, ``TLS_DH_anon_WITH_AES_128_CBC_SHA``). BACKLOG #2020. It must
#: sit between quotes, colons, commas or whitespace, so each suite of a joined list is its own
#: token, and a suite named in a prose string is reported too, which is the safe direction. This is
#: what makes a suite pin VALUE-aware when the pin site names a constant: the constant's own
#: literals are tokenized where they are written. Repetition is bounded so a long line stays linear.
_SUITE_KW = r"(?:AES(?:128|256)?|CHACHA20|CAMELLIA(?:128|256)?|ARIA(?:128|256)?|3DES|DES|RC4|SEED|IDEA|NULL|SM4|GOST[0-9]*)"
_SUITE_MAC = r"(?:SHA(?:1|224|256|384|512)?|MD5|POLY1305|CCM8?|SM3|GOST[0-9]*)"
_SUITE = (
    r"""(?<=['"`:,\s])(?P<alg>(?:[A-Z0-9]+-){0,6}"""
    + _SUITE_KW
    + r"(?:-[A-Z0-9]+){0,6}-"
    + _SUITE_MAC
    + r"|TLS_[A-Za-z0-9_]{0,40}?"
    + _SUITE_KW
    + r"_[A-Za-z0-9_]{0,40}?"
    + _SUITE_MAC
    + r"""(?:_[0-9]+)?)(?=['"`:,\s])"""
)
#: One OpenSSL cipher-string ELEMENT that is not a suite name but selects suites: a group
#: (``DEFAULT``, ``HIGH``), a kex/auth/enc/MAC selector (``ECDHE``, ``kRSA``, ``aNULL``, ``AESGCM``,
#: ``SHA256``), a protocol (``TLSv1.2``), an operator or ``+`` join (``!MD5``, ``ECDHE+AESGCM``) or a
#: directive (``@SECLEVEL=0``, also as a suffix: ``DEFAULT@SECLEVEL=0``). Without it, adding
#: ``DEFAULT`` or ``ECDHE`` to a pinned suite array widens the offer and changes no token. BACKLOG
#: #2020. These words are common outside cipher strings (a ``"HIGH"`` severity, an ``"ALL"`` filter),
#: so :func:`non_python_operation_tokens_in` keeps this token only in a file that also has a
#: ``ciphers`` or ``suite`` token.
_CS_ANY = (
    r"(?:DEFAULT|ALL|COMPLEMENTOF(?:ALL|DEFAULT)|HIGH|MEDIUM|LOW|EXPORT(?:40|56)?|"
    r"SUITEB(?:128ONLY|128|192)?|[ake]?(?:NULL|RSA|DHE|DH|EDH|ECDHE|ECDH|EECDH|ECDSA|DSS|PSK|SRP|"
    r"GOST[0-9]*)|AES(?:128|256|GCM|CCM8|CCM)?|CHACHA20|CAMELLIA(?:128|256)?|ARIA(?:128|256)?|"
    r"3DES|DES|RC4|IDEA|SEED|SHA(?:1|256|384)?|MD5)"
)
#: A protocol word selects suites too, but a bare ``"TLSv1.2"`` is far more often a ``minVersion``
#: value, in exactly the files that pin suites. So it counts only after an operator or in a join.
_CS_PROTO = r"(?:TLSv1(?:\.[0-3])?|SSLv3)"
_CS_OR_PROTO = r"(?:" + _CS_ANY + r"|" + _CS_PROTO + r")"
_CS_DIRECTIVE = r"(?:@SECLEVEL=[0-9]+|@STRENGTH)"
_CIPHER_STRING = (
    r"""(?<=['"`:,\s])(?P<alg>"""
    + _CS_DIRECTIVE
    + r"|(?:[!+-]"
    + _CS_OR_PROTO
    + r"|"
    + _CS_ANY
    + r"|"
    + _CS_PROTO
    + r"(?=\+))(?:\+"
    + _CS_OR_PROTO
    + r")*"
    + _CS_DIRECTIVE
    + r"""?)(?=['"`:,\s])"""
)
NON_PYTHON_OPERATION_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    "createHash": (re.compile(_B + r"createHash\s*\(" + _LIT), "hash"),
    "subtle.digest": (re.compile(r"subtle\s*\.\s*digest\s*\(" + _LIT), "hash"),
    "createHmac": (re.compile(_B + r"createHmac\s*\(" + _LIT), "mac"),
    "timingSafeEqual": (re.compile(_B + r"timingSafeEqual\s*\("), "compare"),
    "createCipheriv": (re.compile(_B + r"createCipheriv\s*\(" + _LIT), "cipher"),
    "createDecipheriv": (re.compile(_B + r"createDecipheriv\s*\(" + _LIT), "cipher"),
    "publicEncrypt": (re.compile(_B + r"(publicEncrypt|privateEncrypt)\s*\("), "cipher"),
    "privateDecrypt": (re.compile(_B + r"(privateDecrypt|publicDecrypt)\s*\("), "cipher"),
    "subtle.encrypt": (
        re.compile(r"subtle\s*\.\s*(encrypt|decrypt|wrapKey|unwrapKey)\s*\("),
        "cipher",
    ),
    "createSign": (re.compile(_B + r"(createSign|createVerify)\s*\(" + _LIT), "sign_verify"),
    "subtle.sign": (re.compile(r"subtle\s*\.\s*(sign|verify)\s*\("), "sign_verify"),
    "navigator.credentials.create": (
        re.compile(r"navigator\s*\.\s*credentials\s*\.\s*create\s*\("),
        "sign_verify",
    ),
    "navigator.credentials.get": (
        re.compile(r"navigator\s*\.\s*credentials\s*\.\s*get\s*\("),
        "sign_verify",
    ),
    "pbkdf2": (re.compile(_B + r"(pbkdf2|pbkdf2Sync|scrypt|scryptSync|hkdf|hkdfSync)\s*\("), "kdf"),
    "subtle.deriveKey": (re.compile(r"subtle\s*\.\s*(deriveKey|deriveBits)\s*\("), "kdf"),
    "createKey": (
        re.compile(
            _B + r"(createPrivateKey|createPublicKey|createSecretKey|generateKeyPair|"
            r"generateKeyPairSync|generateKey|generateKeySync)\s*\("
        ),
        "key_cert",
    ),
    "X509Certificate": (re.compile(_B + r"X509Certificate\s*\("), "key_cert"),
    "subtle.importKey": (
        re.compile(r"subtle\s*\.\s*(importKey|exportKey|generateKey)\s*\("),
        "key_cert",
    ),
    "tls.connect": (re.compile(r"tls\s*\.\s*(connect|createSecureContext)\s*\("), "tls_context"),
    "https.Agent": (re.compile(r"new\s+(https\s*\.\s*)?Agent\s*\("), "tls_context"),
    # A floor and a cap are different decisions, so they are different tokens.
    "minVersion": (re.compile(_B + r"minVersion\s*:" + _LIT), "tls_context"),
    "maxVersion": (re.compile(_B + r"maxVersion\s*:" + _LIT), "tls_context"),
    # The smallest DHE group a client accepts. A floor on the key exchange, not on the protocol.
    "minDHSize": (re.compile(_B + r"minDHSize\s*:" + _NUMBER_LIT), "tls_context"),
    "rejectUnauthorized": (re.compile(_B + r"rejectUnauthorized\s*:"), "tls_context"),
    "checkServerIdentity": (re.compile(_B + r"checkServerIdentity\s*:"), "tls_context"),
    "secureProtocol": (
        re.compile(_B + r"(secureProtocol|secureOptions|ecdhCurve)\s*:" + _LIT),
        "tls_context",
    ),
    # The pin site and what it names are separate tokens. `ciphers` records the pin and its value:
    # a literal whole, a constant by name. `suite` and `cipher_string` record each suite name and
    # each expanding cipher-string element a file spells, so dropping a suite, or adding a CBC suite
    # or `DEFAULT`, changes the file's tokens and reds the gate.
    "ciphers": (re.compile(_B + r"ciphers\s*:" + _CIPHER_LIT), "tls_context"),
    "suite": (re.compile(_SUITE), "tls_context"),
    "cipher_string": (re.compile(_CIPHER_STRING), "tls_context"),
    # The CSPRNG sources are the randomness arm's STRONG set, reused so the two arms cannot disagree
    # about what a draw looks like. The WEAK set stays the randomness arm's alone: it has no row here
    # to hide behind, and that arm is merge-gating.
    **{name: (pattern, "csprng") for name, pattern in STRONG_RANDOMNESS_PATTERNS.items()},
}

#: The maintained non-Python operation inventory: repo-relative path -> ``class:token`` it performs.
#: Bidirectional, like every inventory here, and the stale direction is again what lets it fail: a
#: broken walk leaves these rows unbacked and reds rather than reporting a clean empty scan.
NON_PYTHON_OPERATION_INVENTORY: dict[str, frozenset[str]] = {
    # Not a security control: the Test Bench collection store (BACKLOG #1174) names its SecretStorage
    # key with a SHA-256 of the workspace storage URI, so the key carries no local path. Truncated to
    # 32 hex characters; it only has to tell two workspaces apart.
    "ide/src/collectionStore.ts": frozenset({"hash:createHash[sha256]"}),
    # The single source of CSP nonces for every webview the extension builds (see the randomness
    # arm's row for the same file, which is where the entropy argument lives).
    "ide/src/cspNonce.ts": frozenset({"csprng:randomBytes"}),
    # Not a security control: the connection editor webview's per-load page id (see the randomness
    # arm's row for the same file, which says what it is for).
    "ide/src/connectionEditorWebview.ts": frozenset({"csprng:getRandomValues"}),
    # The TLS floors and suite pin the extension applies to every https request it makes to the
    # engine; `tlsOptions` in that file says what it returns. Certificate verification is never
    # switched off. The protocol floor is a named constant, not a literal, so the token does not
    # carry it. The DHE group floor is a literal, so `minDHSize[2048]` does. At least a changed
    # literal, an expression in its place, or a dropped key reds the gate (BACKLOG #300).
    # `ciphers` is the BACKLOG #300 suite pin; `TLS_12_SUITES` in that file says which suites and what holds them.
    # The `ciphers` token names the constant the pin uses, `TLS_CIPHERS`. The seven `suite` tokens
    # are the literals of `TLS_12_SUITES` and `TLS_13_SUITES`, so this row pins WHICH suites the file
    # names (BACKLOG #2020): drop one, add a full suite name such as a CBC one, or add an expanding
    # cipher-string element such as `DEFAULT`, and the gate reds. What it still cannot see: ORDER
    # (tests/test_tls_default_suites.py pins it against the engine tuples); how `TLS_CIPHERS`
    # composes the arrays (the extension's own engine-trust.test.ts asserts it); WHERE in the file a
    # suite literal sits, so a suite moved into the arrays from elsewhere in the file changes no
    # token; and a cipher-string word in a file with no `ciphers` or `suite` token, dropped because
    # such words are common in code that is not a cipher string.
    "ide/src/engineClient.ts": frozenset(
        {
            "tls_context:minVersion",
            "tls_context:minDHSize[2048]",
            "tls_context:ciphers[=TLS_CIPHERS]",
            "tls_context:suite[ECDHE-ECDSA-AES256-GCM-SHA384]",
            "tls_context:suite[ECDHE-RSA-AES256-GCM-SHA384]",
            "tls_context:suite[ECDHE-ECDSA-CHACHA20-POLY1305]",
            "tls_context:suite[ECDHE-RSA-CHACHA20-POLY1305]",
            "tls_context:suite[DHE-RSA-AES256-GCM-SHA384]",
            "tls_context:suite[TLS_AES_256_GCM_SHA384]",
            "tls_context:suite[TLS_CHACHA20_POLY1305_SHA256]",
        }
    ),
    # Not a TLS use: the extension test that PINS the floor and the suite list above, by asserting
    # the options object `tlsOptions` returns. Listed rather than excluded, because pruning test
    # directories from the walk would be a scope cut the randomness arm does not make either.
    "ide/src/test/suite/engine-trust.test.ts": frozenset(
        {
            "tls_context:minVersion[TLSv1.2]",
            "tls_context:minDHSize[2048]",
            "tls_context:ciphers[=TLS_CIPHERS]",
        }
    ),
    # Not a TLS use the product makes: the extension test that measures the DHE group floor above
    # with real handshakes (BACKLOG #300). It mints a throwaway RSA key and self-signed certificate
    # in memory. Its server offers the one DHE suite over a 1536-bit or 2048-bit group, at level 0
    # so it will serve the small group. Two client handshakes lower the client's level to 1, so the
    # refusal asserted is the floor's and not OpenSSL's. `minDHSize[1024]` is the control arm, Node's
    # own default. `DH` is the PEM label of the parameter block. It also signs with `crypto.sign`
    # and builds groups with `getDiffieHellman`, which no pattern here names.
    "ide/src/test/suite/engine-client-dh.test.ts": frozenset(
        {
            "key_cert:createKey",
            "tls_context:cipher_string[@SECLEVEL=0]",
            "tls_context:cipher_string[@SECLEVEL=1]",
            "tls_context:cipher_string[DH]",
            "tls_context:ciphers[${DHE_SUITE}:@SECLEVEL=0]",
            "tls_context:ciphers[=lowered]",
            "tls_context:maxVersion[TLSv1.2]",
            "tls_context:minDHSize[1024]",
            "tls_context:minVersion[TLSv1.2]",
            "tls_context:suite[DHE-RSA-AES256-GCM-SHA384]",
        }
    ),
    # The operator console's WebAuthn ceremonies (ADR 0068): navigator.credentials.create enrolls a
    # passkey and navigator.credentials.get asks the authenticator to SIGN the server's challenge.
    # The signature is checked server-side in auth/webauthn.py; this row records where the browser
    # half of that ceremony starts.
    "messagefoundry_webconsole/static/app.js": frozenset(
        {"sign_verify:navigator.credentials.create", "sign_verify:navigator.credentials.get"}
    ),
}


def _pattern_tokens(
    line: str,
    patterns: dict[str, tuple[re.Pattern[str], str]],
    *,
    fold_case: bool,
    verdicts: str | None = None,
    lexed: _LexedLine | None = None,
) -> tuple[set[str], set[str]]:
    """``(found, confirmed)``: every ``class:name`` token the patterns find in one code line, as
    ``class:name[alg]`` when an ``alg`` group captured a literal and ``class:name[=ref]`` when a
    ``ref`` group captured a name, and of those the ones a match :func:`_matches` confirms gives.
    Without ``verdicts`` the two are equal.

    ``lexed`` is given for a line only the every-line scan reads (BACKLOG #5578): the lexer view of
    the same line. Then a suite or cipher-string match counts only right after one of
    :data:`_LITERAL_LEADS`, and a match that captures nothing is left out where the same pattern,
    at the same column of the lexer view, captures a value the lexer confirms as code."""
    found: set[str] = set()
    confirmed: set[str] = set()
    for name, (pattern, op_class) in patterns.items():
        literal = name in _LITERAL_PATTERNS
        for match, ok in _matches(pattern, line, verdicts, in_literal=literal):
            groups = match.groupdict()
            alg, ref = groups.get("alg"), groups.get("ref")
            if lexed is not None:
                if literal and line[match.start() - 1 : match.start()] not in _LITERAL_LEADS:
                    continue
                # Only at the SAME column, on purpose: a bare match at another column is kept even
                # when the lexer confirms a valued token of the same name elsewhere on the line, so
                # ``/* createHmac() is keyed */ createHmac('sha512', key)`` still adds a marked
                # bare ``mac:createHmac``. Leaving out every bare match on such a line would also
                # drop a second, real call the lexer blanked by a misread, which only this scan
                # finds (the hold's wider wording; BACKLOG #5578).
                if not (alg or ref) and _confirmed_with_value(pattern, match.start(), lexed):
                    continue
            if ref:
                # A value named by reference, kept apart from a literal of the same spelling.
                token = f"{op_class}:{name}[={ref}]"
            elif alg:
                token = f"{op_class}:{name}[{alg.upper() if fold_case else alg}]"
            else:
                token = f"{op_class}:{name}"
            found.add(token)
            if ok:
                confirmed.add(token)
    return found, confirmed


def _confirmed_with_value(pattern: re.Pattern[str], start: int, lexed: _LexedLine) -> bool:
    """Whether ``pattern`` matches the lexer view ``lexed`` at column ``start``, capturing an
    ``alg`` or ``ref`` value, with that column confirmed as code."""
    blanked, verdicts = lexed
    match = pattern.match(blanked, start)
    if match is None or verdicts[start : start + 1] != js_lexer.CODE:
        return False
    groups = match.groupdict()
    return bool(groups.get("alg") or groups.get("ref"))


def _without_stray_cipher_strings(found: set[str]) -> set[str]:
    """A cipher-string word counts only where the file pins or names suites (BACKLOG #2020); see
    ``_CIPHER_STRING`` for why."""
    names = {token.split(":", 1)[1].split("[", 1)[0] for token in found}
    if names & {"ciphers", "suite"}:
        return found
    return {token for token in found if not token.startswith("tls_context:cipher_string[")}


def _operation_line_tokens(
    line: str, verdicts: str | None, lexed: _LexedLine | None = None
) -> tuple[set[str], set[str]]:
    return _pattern_tokens(
        line, NON_PYTHON_OPERATION_PATTERNS, fold_case=False, verdicts=verdicts, lexed=lexed
    )


def non_python_operation_token_views(text: str) -> tuple[set[str], set[str]]:
    """``(found, verified)`` operation tokens for :func:`judge_tokens`. The cipher-string rule is
    applied to each reading on its own, so an unconfirmed suite cannot admit a confirmed word, and
    a suite or ``ciphers`` token only the every-line scan finds, such as one a comment names in
    backticks, admits only the words that scan alone finds, never a word the views also find: a
    ``"MEDIUM"`` string in code stays out unless the views also find a suite or ``ciphers`` token
    (BACKLOG #5578). THE RESIDUAL in crypto_operations.py says how that makes a marked word
    depend on unrelated code."""
    view_found, line_found, verified = _js_token_reads(text, _operation_line_tokens)
    found = _without_stray_cipher_strings(view_found)
    found |= _without_stray_cipher_strings(view_found | line_found) - view_found
    return found, _without_stray_cipher_strings(verified)


def non_python_operation_tokens_in(text: str) -> set[str]:
    """The ``class:token`` operations found in a TypeScript/JavaScript source, any comment that
    spells one included, read from the same lines as the randomness arm (:func:`_js_token_reads`)."""
    return non_python_operation_token_views(text)[0]


def _run_pattern_arm(
    repo: Path,
    roots: tuple[str, ...],
    list_files: Callable[[Path], list[Path]],
    tokens_in: Callable[[str], tuple[set[str], set[str]]],
    inventory: dict[str, frozenset[str]],
    label: str,
) -> tuple[list[str], int, dict[str, frozenset[str]]]:
    """Walk ``roots``, tokenize every file, and diff against ``inventory`` both ways. Shared by the
    two non-Python operation arms so they cannot drift into two subtly different diffs. An empty
    walk is a violation, never a clean result.

    ``tokens_in`` gives ``(found, verified)``, and the diff reads :func:`judge_tokens` of the pair.
    The PowerShell arm has one view, so it passes the same set twice and nothing is marked. The
    returned map is the judged tokens, which the arm's corpus line counts, marked ones apart."""
    violations: list[str] = []
    judged: dict[str, frozenset[str]] = {}
    scanned = 0
    for name in roots:
        root = repo / name
        files = list_files(root) if root.is_dir() else []
        if not files:
            violations.append(
                f"{label} arm: the walk over {name}/ reached ZERO files, so a clean result would be "
                "VACUOUS. Fix the walk; do not read this as a clean tree"
            )
            continue
        scanned += len(files)
        for path in files:
            tokens, confirmed = tokens_in(path.read_text(encoding="utf-8-sig"))
            if marked := judge_tokens(tokens, confirmed, NOT_CODE):
                judged[path.relative_to(repo).as_posix()] = marked
    undocumented, stale = find_violations(
        judged,
        inventory,
        check_stale=True,
        noun="crypto operation",
        stale_verb="performs",
        explain_marks=True,
    )
    return violations + undocumented + stale, scanned, judged


#: The lexer verdict's POSITIVE CONTROL (BACKLOG #5578): ``source -> (found, verified)`` for the
#: randomness views, then for the operation views. Prose on a template literal's later line is found
#: and not confirmed; a *-continuation call and a call after an inline comment are both.
_VERDICT_SELF_TEST_RANDOMNESS: dict[str, tuple[set[str], set[str]]] = {
    "const help = `\n * call randomBytes(16)\n`;\n": ({"randomBytes"}, set()),
    "const n = 1\n  * randomBytes(1)[0];\n": ({"randomBytes"}, {"randomBytes"}),
    # Each scan behind :func:`js_lexer.strict_verdicts` withholds one of these (in both dicts): a call
    # in a template's hole on a later line (the first scan), and template text after a division
    # read as an unclosed regex that would swallow the backtick (the second).
    "const t = `a\n * ${randomBytes(1)}\n`;\n": ({"randomBytes"}, set()),
    "const z = x! / y; const help = `\n * randomBytes(1)\n`;\n": ({"randomBytes"}, set()),
    # Real code both views skip (in both dicts): :func:`_js_views` folds the U+2028 to a newline,
    # so the lexer ends the string there and reads its ``/*`` as a comment, and the per-line view
    # skips the *-led line. Found only because every line is. Unconfirmed is the misread, pinned
    # so a dead every-line scan reds; a fix of the fold that confirms the call updates this entry.
    'const n = f("a\u2028/* ")\n  * randomBytes(1);\n// */\n': ({"randomBytes"}, set()),
}
_VERDICT_SELF_TEST_OPERATIONS: dict[str, tuple[set[str], set[str]]] = {
    "const help = `\n * createHash('md5')\n`;\n": ({"hash:createHash[md5]"}, set()),
    "/* legacy */ createHash('md5')\n": ({"hash:createHash[md5]"}, {"hash:createHash[md5]"}),
    "const t = `a\n * ${createHash('md5')}\n`;\n": ({"hash:createHash[md5]"}, set()),
    "const d = f(\"a\u2028/* \")\n  * createHash('md5');\n// */\n": (
        {"hash:createHash[md5]"},
        set(),
    ),
    "const z = x! / y; const help = `\n * createHash('md5')\n`;\n": (
        {"hash:createHash[md5]"},
        set(),
    ),
    # The ``in_literal`` path (``_LITERAL_PATTERNS``): a suite name is a string literal's own text,
    # so it is confirmed in a literal opened on its line and not on a template's later line.
    "const s = 1\n  * f('ECDHE-RSA-AES256-GCM-SHA384');\n": (
        {"tls_context:suite[ECDHE-RSA-AES256-GCM-SHA384]"},
        {"tls_context:suite[ECDHE-RSA-AES256-GCM-SHA384]"},
    ),
    "const help = `\n * 'ECDHE-RSA-AES256-GCM-SHA384'\n`;\n": (
        {"tls_context:suite[ECDHE-RSA-AES256-GCM-SHA384]"},
        set(),
    ),
}


def lexer_verdict_self_test(arm: str) -> list[str]:
    """Run one arm's JS/TS views (``"randomness"`` or ``"operations"``) over its planted sources
    above. Returns violation lines: if the verdict stops telling text from code, an extra token
    could keep a row green again, or a genuine find could be marked, and the arm's clean result
    would mean nothing. Each arm runs only its own half, so neither depends on the other's patterns."""
    out: list[str] = []
    views, planted = {
        "randomness": (randomness_token_views, _VERDICT_SELF_TEST_RANDOMNESS),
        "operations": (non_python_operation_token_views, _VERDICT_SELF_TEST_OPERATIONS),
    }[arm]
    for source, expected in planted.items():
        got = views(source)
        if got != expected:
            out.append(
                f"lexer verdict POSITIVE CONTROL did not fire as planted on {source!r}: "
                f"expected (found, verified) {expected}, got {got}"
            )
    return out


def check_non_python_operations(repo: Path) -> tuple[list[str], int, dict[str, frozenset[str]]]:
    """Run the TypeScript/JavaScript operation arm. Returns ``(violations, scanned, judged)``: the
    tokens found, each marked as :func:`judge_tokens` marks it."""
    violations, scanned, judged = _run_pattern_arm(
        repo,
        NON_PYTHON_WALK_ROOTS,
        non_python_sources,
        non_python_operation_token_views,
        NON_PYTHON_OPERATION_INVENTORY,
        "TypeScript/JavaScript",
    )
    return lexer_verdict_self_test("operations") + violations, scanned, judged


# --------------------------------------------------------------------------------------------
# The POWERSHELL operation arm (BACKLOG #1164). Same mode, same CI job as the arm above.
# --------------------------------------------------------------------------------------------
# ``scripts/`` is a Python walk root, and it also holds the repository's PowerShell: the coordination
# tooling and, more to the point, the operator deployment path in ``scripts/service/``, which
# installs a trust anchor into the machine root store and verifies a downloaded service binary
# against a pinned SHA-256. The Python walk rglobs ``*.py`` and could never see any of it. This arm
# reads ``.ps1`` and ``.psm1`` by pattern. PowerShell is case-insensitive, so the patterns are, and
# a captured algorithm or protocol is upper-cased so ``sha256`` and ``SHA256`` are one token.
#
# The walk is ``scripts/`` only, because that is where every tracked PowerShell file lives today.
# That is a fact measured at the time of writing and NOT enforced: a ``.ps1`` added elsewhere is
# unread.
#
# NOT MATCHED ON PURPOSE: ``Get-Random``. It is not a cryptographic source, so it is not a crypto
# operation, and the two sites that use it state why a weaker source is enough there. A reviewer
# looking for where the tree CHOSE not to use a CSPRNG has to grep for it; this arm will not say.
POWERSHELL_WALK_ROOTS = ("scripts",)
POWERSHELL_SUFFIXES = (".ps1", ".psm1")

_PS_HASHES = ("SHA1", "SHA256", "SHA384", "SHA512", "MD5")
POWERSHELL_OPERATION_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    # [SHA256]::Create(), [MD5CryptoServiceProvider]::new(), New-Object ...SHA1Managed.
    **{
        algo: (
            re.compile(
                rf"\b{algo}(CryptoServiceProvider|Managed|Cng)?\]::(Create|HashData|HashDataAsync|new)\b"
                rf"|New-Object\s+\S*\b{algo}(CryptoServiceProvider|Managed|Cng)\b",
                re.I,
            ),
            "hash",
        )
        for algo in _PS_HASHES
    },
    "HashAlgorithm": (
        re.compile(r"\bHashAlgorithm\]::Create\(\s*(?:['\"](?P<alg>[\w.-]+)['\"])?", re.I),
        "hash",
    ),
    # ``-A``, ``-Alg``, ``-Algorithm`` and ``-Algorithm:X`` are all the same parameter (PowerShell
    # accepts any unique prefix). The search stops at ``;`` or ``|`` so a later call's algorithm on
    # the same line is not credited to this one.
    "Get-FileHash": (
        re.compile(r"\bGet-FileHash\b(?:[^;|\n]*?-A\w*(?::|\s+)['\"]?(?P<alg>\w+))?", re.I),
        "hash",
    ),
    # The type name, however it is reached ([...HMACSHA256]::new, New-Object ...HMACMD5).
    "HMAC": (re.compile(r"\bHMAC(?P<alg>SHA1|SHA256|SHA384|SHA512|MD5)\b", re.I), "mac"),
    "RandomNumberGenerator": (
        re.compile(r"\b(RandomNumberGenerator|RNGCryptoServiceProvider)\]::", re.I),
        "csprng",
    ),
    "Aes": (re.compile(r"\b(Aes|AesGcm|AesCcm)\]::(Create|new)\b", re.I), "cipher"),
    "ProtectedData": (re.compile(r"\bProtectedData\]::(Protect|Unprotect)\b", re.I), "cipher"),
    "ConvertFrom-SecureString": (re.compile(r"\bConvertFrom-SecureString\b", re.I), "cipher"),
    "SignData": (
        re.compile(
            r"\b(RSA|ECDsa|DSA)\]::Create\b|\.(SignData|VerifyData|SignHash|VerifyHash)\(", re.I
        ),
        "sign_verify",
    ),
    "Rfc2898DeriveBytes": (re.compile(r"\bRfc2898DeriveBytes\b", re.I), "kdf"),
    # A certificate parsed, singly or as a collection (import-db-ca.ps1 reads a bundle into one).
    "X509": (
        re.compile(
            r"\bX509Certificate2(?:Collection)?\]::new\b"
            r"|New-Object\s+\S*X509Certificate2(?:Collection)?\b",
            re.I,
        ),
        "key_cert",
    ),
    "X509Store": (
        re.compile(r"\bX509Store\]::new\b|New-Object\s+\S*X509Store\b", re.I),
        "key_cert",
    ),
    "Import-Certificate": (
        re.compile(r"\b(Import-Certificate|Import-PfxCertificate)\b", re.I),
        "key_cert",
    ),
    "certutil": (
        re.compile(r"\bcertutil(\.exe)?\b[^\n]*-(addstore|importpfx)\b", re.I),
        "key_cert",
    ),
    "New-SelfSignedCertificate": (
        re.compile(r"\b(New-SelfSignedCertificate|Export-PfxCertificate)\b", re.I),
        "key_cert",
    ),
    "SecurityProtocolType": (
        re.compile(r"\bSecurityProtocolType\]::(?P<alg>\w+)", re.I),
        "tls_context",
    ),
    "SslProtocol": (
        re.compile(r"-SslProtocol\b(?:(?::|\s+)['\"]?(?P<alg>[A-Za-z]\w*))?", re.I),
        "tls_context",
    ),
    "CertificateValidation": (
        re.compile(
            r"\bServerCertificateValidationCallback\b|-SkipCertificateCheck\b"
            r"|\bCertificatePolicy\b|\bTrustAllCertsPolicy\b",
            re.I,
        ),
        "tls_context",
    ),
}

#: The maintained PowerShell operation inventory. Bidirectional, like the others.
POWERSHELL_OPERATION_INVENTORY: dict[str, frozenset[str]] = {
    # --- The operator deployment path (docs/SERVICE.md). These two are the reason this arm exists. ---
    # Parses the operator's CA certificate file into a collection (so a malformed file fails before
    # anything is touched and the operator sees every certificate they are about to trust), has
    # .NET's X509Chain verify each one's chain to a self-signed root in the same file (which also
    # tells a root from an issuing CA; no pattern here names X509Chain), then INSTALLS each one
    # through X509Store into a machine store (docs/DEPLOY-SERVER-DB.md section 5.2 says which).
    # A trust-anchor decision for the whole host, not only the engine.
    "scripts/service/import-db-ca.ps1": frozenset({"key_cert:X509", "key_cert:X509Store"}),
    # Downloads the NSSM service wrapper and checks it against a pinned SHA-256 before extracting it:
    # supply-chain verification of a binary that then runs as a service. The download hop ADDS TLS
    # 1.2 to the enabled protocol set with `-bor`; that is not a floor, so anything the machine
    # already enables stays enabled, and under pwsh 7 ServicePointManager does not govern
    # Invoke-WebRequest at all. The pinned hash is the control that holds either way. A second pin,
    # on nssm.exe itself, is checked on every copy it runs, whether downloaded, installed or found.
    "scripts/service/install-service.ps1": frozenset(
        {"tls_context:SecurityProtocolType[TLS12]", "hash:Get-FileHash[SHA256]"}
    ),
    # The same pinned-hash check, a byte-identical copy of install-service.ps1's (BACKLOG #2364): it
    # hashes the nssm.exe it installs and runs against the pin of the win64 binary, and
    # mefor-net-helper.exe against -HelperSha256, before starting the helper as LocalSystem.
    "scripts/service/install-net-helper.ps1": frozenset({"hash:Get-FileHash[SHA256]"}),
    # CI-only measurement (ADR 0183 Wave 0, BACKLOG #1136), run by windows-service-smoke. It draws a
    # synthetic per-run administrator password from the CSPRNG, which provision-admin and then a real
    # sign-in use against a throwaway store. The CSPRNG, not Get-Random, because the account it
    # protects is a real, enabled Administrator for the life of the run; the password is never printed,
    # never on argv, and is masked in the Actions log.
    "scripts/service/measure-store-access.ps1": frozenset({"csprng:RandomNumberGenerator"}),
    # --- Coordination tooling. Identifiers and change detection; no secret is hashed. ---
    # A per-attempt claim token from the CSPRNG, because it must be unmintable by a concurrent
    # claimer (the file says why Get-Random is not enough), and a SHA-256 of the host name.
    "scripts/coord/mail-claim.ps1": frozenset({"hash:SHA256", "csprng:RandomNumberGenerator"}),
    # A SHA-256 of a CRLF-normalized hook file, to tell an installed copy from its source.
    "scripts/coord/install-git-hooks.ps1": frozenset({"hash:SHA256"}),
    # The same content-hash comparison for the installed worktree gate.
    "scripts/worktree/install-gate.ps1": frozenset({"hash:SHA256"}),
    # A stable identifier for a lane, from its sorted member keys.
    "scripts/coord/lane.ps1": frozenset({"hash:SHA256"}),
    # A mailbox key from the host and a normalized worktree path, plus the old path-only key.
    "scripts/coord/mail-key.ps1": frozenset({"hash:SHA256"}),
    # A SHA-256 of a handoff file, recorded in the seat record so a reader knows which version it saw.
    "scripts/coord/seat.ps1": frozenset({"hash:Get-FileHash[SHA256]"}),
    # Collision-free file names for a session id and for a working-directory key.
    "scripts/hooks/announce-session.ps1": frozenset({"hash:SHA256"}),
    # A fallback name for a branch whose name has no safe characters left.
    "scripts/hooks/worktree_gate.ps1": frozenset({"hash:SHA256"}),
    # A fixed-length cache file name for each querying worktree, from its root path.
    "scripts/coord/overlap.ps1": frozenset({"hash:SHA256"}),
    # Fixed-length file names for a session's worktree pin and a notice's throttle stamp, from a
    # session id or a notice key.
    "scripts/hooks/_hookinput.ps1": frozenset({"hash:SHA256"}),
    # SHA-256 of the -WakeOut delivery file, compared by mail-watch.ps1 before it forwards the
    # file. Not a secret and not a signature.
    "scripts/hooks/mail-drain.ps1": frozenset({"hash:SHA256"}),
    # The other half of the mail-drain.ps1 row's check: the SHA-256 of the wake file it read back,
    # compared with the one the drain printed.
    "scripts/hooks/mail-watch.ps1": frozenset({"hash:SHA256"}),
    # Three CSPRNG bytes as the suffix of a decision record id, after its millisecond UTC stamp, so
    # two records written in the same millisecond are unlikely to collide (24 bits, so not
    # impossible). A collision costs at least a record: the log's reader keys records by id, and
    # the spool's final move refuses to overwrite. An identifier, not a secret or a token: nothing
    # is authorized by knowing an id.
    "scripts/coord/_decisionlog.ps1": frozenset({"csprng:RandomNumberGenerator"}),
    # --- The AFK digest (ADR 0211 section 5): an audit draw, not an identifier. No secret. ---
    # The CSPRNG orders the day's Class B decisions to draw the owner's blind-rating sample, which
    # feeds a calibration audit of the seats' judgment, so the draw should not be predictable in
    # advance. It is not a control against a session: the draw is saved to a local file any session
    # on the machine can read, delete or rewrite, and the ADR says who rates is a rule, not a
    # control. The SHA-256 of "<id>|<option>" fixes the order a sampled decision's options are shown
    # in, so the number the owner rates maps back to an option. It hides the recommendation from
    # the digest's reader only; the decision record itself names the recommendation, and any
    # session can read the record.
    "scripts/coord/digest.ps1": frozenset({"csprng:RandomNumberGenerator", "hash:SHA256"}),
    # --- Lab research, run by hand against a throwaway lab VM. Not a security control. ---
    # The DPAPI reboot spike (BACKLOG #3411). Its one PowerShell hash is a SHA-256 of the throwaway
    # service executable its install step has just compiled, emitted beside the path so the step's
    # output records which binary was built. Nothing compares it to a pin, so it is a record and not
    # a check. The C# that script compiles from a here-string also draws from the CSPRNG, calls
    # CryptProtectData and CryptUnprotectData through P/Invoke, and takes SHA-256 of the plaintext
    # and of the user-scope blob (plain_sha256, user_blob_sha256). No pattern here matches those C#
    # spellings, so this row does not list them.
    "scripts/research/dpapi-reboot-spike/dpapi_reboot_spike.ps1": frozenset(
        {"hash:Get-FileHash[SHA256]"}
    ),
}


def _powershell_code(text: str) -> list[str]:
    """The code of a PowerShell source, one entry per line, with comments removed.

    A line whose code starts with ``#`` is a comment. A ``<#`` opens a block comment only where it
    STARTS the remaining code on a line; code after the block's ``#>`` on the same line is kept. A
    ``<#`` anywhere else (inside a trailing ``#`` comment, a string, or after code) never opens a
    block, so it cannot hide the lines that follow. A single-line ``<# ... #>`` after code is left in
    place and scanned. Every choice here errs toward scanning too much, never too little, except the
    one the residual in crypto_operations.py names: a string that STARTS a line with ``<#``."""
    code: list[str] = []
    in_block = False
    for raw in text.splitlines():
        line = raw
        if in_block:
            end = line.find("#>")
            if end < 0:
                continue
            line = line[end + 2 :]
            in_block = False
        while True:
            stripped = line.lstrip()
            if not stripped.startswith("<#"):
                break
            end = stripped.find("#>", 2)
            if end < 0:
                in_block = True
                line = ""
                break
            line = stripped[end + 2 :]
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            code.append(line)
    return code


def powershell_operation_tokens_in(text: str) -> set[str]:
    """The ``class:token`` operations a PowerShell source performs. Help text lives in ``<# #>``
    blocks, which is where ``import-db-ca.ps1`` names ``Import-Certificate`` in an example, so
    comments are removed first (:func:`_powershell_code`)."""
    found: set[str] = set()
    for line in _powershell_code(text):
        found |= _pattern_tokens(line, POWERSHELL_OPERATION_PATTERNS, fold_case=True)[0]
    return found


def _powershell_token_views(text: str) -> tuple[set[str], set[str]]:
    """The PowerShell arm has one view, so every token it finds is confirmed and none is marked."""
    tokens = powershell_operation_tokens_in(text)
    return tokens, tokens


def powershell_sources(root: Path) -> list[Path]:
    """Every PowerShell script or module under ``root``, matched on the suffix case-insensitively,
    so a ``.PS1`` on a case-sensitive filesystem is still read."""
    return sorted(
        path
        for path in root.rglob("*")
        if path.suffix.lower() in POWERSHELL_SUFFIXES and path.is_file()
    )


def check_powershell_operations(repo: Path) -> tuple[list[str], int, dict[str, frozenset[str]]]:
    """Run the PowerShell operation arm. Returns ``(violations, files scanned, judged)``; this arm
    has one view, so nothing in the judged map is marked."""
    return _run_pattern_arm(
        repo,
        POWERSHELL_WALK_ROOTS,
        powershell_sources,
        _powershell_token_views,
        POWERSHELL_OPERATION_INVENTORY,
        "PowerShell",
    )


def _arm_line(label: str, scanned: int, what: str, judged: dict[str, frozenset[str]]) -> str:
    # A token marked (not code) is counted apart, per class (BACKLOG #5578). Most are comment prose
    # the every-line scan finds, which must not raise the operation counts; a real call can be
    # marked too, so the marked count keeps its class rather than vanishing.
    counts = dict.fromkeys(crypto_operations.OPERATION_CLASSES, 0)
    marked = dict.fromkeys(crypto_operations.OPERATION_CLASSES, 0)
    files = 0
    for tokens in judged.values():
        files += any(not token.endswith(NOT_CODE) for token in tokens)
        for token in tokens:
            (marked if token.endswith(NOT_CODE) else counts)[token.split(":", 1)[0]] += 1
    per_class = ", ".join(f"{name}={count}" for name, count in counts.items())
    line = (
        f"crypto-inventory ({label}): scanned {scanned} {what} file(s); "
        f"{sum(counts.values())} distinct operation token(s) in {files} file(s) [{per_class}]"
    )
    if total := sum(marked.values()):
        per_marked = ", ".join(f"{name}={count}" for name, count in marked.items() if count)
        line += f"; {total} more marked{NOT_CODE}, counted apart [{per_marked}]"
    return line


def _main_non_python_operations() -> int:
    """``--non-python-operations``: the TypeScript/JavaScript and PowerShell operation arms."""
    repo = Path(__file__).resolve().parents[2]
    js_violations, js_scanned, js_judged = check_non_python_operations(repo)
    ps_violations, ps_scanned, ps_judged = check_powershell_operations(repo)
    # The corpus first, then the verdict.
    print(
        _arm_line(
            f"TypeScript/JavaScript, {'+'.join(NON_PYTHON_WALK_ROOTS)}",
            js_scanned,
            "/".join(NON_PYTHON_SUFFIXES),
            js_judged,
        )
    )
    print(
        _arm_line(
            f"PowerShell, {'+'.join(POWERSHELL_WALK_ROOTS)}",
            ps_scanned,
            "/".join(POWERSHELL_SUFFIXES),
            ps_judged,
        )
    )
    violations = js_violations + ps_violations
    if violations:
        print("crypto-inventory: NON-PYTHON OPERATION arms (BACKLOG #1164) FAILED:")
        for line in violations:
            print(f"  - {line}")
        return 1
    print(
        "crypto-inventory (non-Python operations): OK - no undocumented or stale operation. "
        "Pattern-level, so AT LEAST this (see NON_PYTHON_OPERATION_PATTERNS)."
    )
    return 0


def _assert_ide_is_typescript(repo: Path) -> list[str]:
    """``ide/`` is outside the PYTHON walk because it is TypeScript with zero ``.py`` files. Enforce
    that fact so a future ``.py`` there reds the gate (and forces a WALK_ROOTS + inventory update)
    rather than silently escaping the crypto scan. Returns violation message lines (empty = OK).

    Still needed after the non-Python arm landed, and for a different reason than before: that arm
    reads ``.ts``/``.js``, so a ``.py`` under ``ide/`` would fall between the two walks rather than
    merely outside one. This is the guard that catches it."""
    ide = repo / "ide"
    if not ide.is_dir():
        return []
    stray = [
        p.relative_to(repo).as_posix()
        for p in sorted(ide.rglob("*.py"))
        if "__pycache__" not in p.parts
    ]
    if not stray:
        return []
    return [
        f"ide/ is documented as TypeScript-only (excluded from WALK_ROOTS) but now has {len(stray)} "
        f".py file(s): {stray} — add ide/ to WALK_ROOTS and inventory the crypto site(s), or move them"
    ]


def scanned_line(
    python_files: int, roots: int, operations: list[crypto_operations.Operation]
) -> str:
    """The operation arm's corpus line: what was read and what it found, per class.

    Printed BEFORE any verdict, red or green. Every class is printed, a zero included, so a matcher
    that died for one class shows up as a zero where there used to be a count rather than as nothing.
    """
    counts = crypto_operations.class_counts(operations)
    per_class = ", ".join(f"{name}={count}" for name, count in counts.items())
    via = sum(1 for op in operations if op.via is not None)
    files = len({op.path for op in operations})
    return (
        f"crypto-inventory: scanned {python_files} Python file(s) across {roots} root(s); "
        f"{len(operations)} crypto operation(s) in {files} file(s), {via} of them through a "
        f"first-party provider [{per_class}]"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cryptographic-discovery gate (ASVS 11.1.3).")
    parser.add_argument(
        "--package",
        type=Path,
        default=None,
        help="single package directory to scan (default: the six real WALK_ROOTS + built-in inventory)",
    )
    parser.add_argument(
        "--list-operations",
        action="store_true",
        help="also print every operation found, one path:line -> class per line, for review",
    )
    parser.add_argument(
        "--non-python-operations",
        action="store_true",
        help=(
            "run ONLY the TypeScript/JavaScript and PowerShell operation arms (BACKLOG #1164), "
            "and nothing else: --package and --list-operations do not apply. Not part of the "
            "default run, so the required crypto-inventory context is unchanged by it"
        ),
    )
    args = parser.parse_args(argv)
    if args.non_python_operations and (args.package is not None or args.list_operations):
        parser.error("--non-python-operations runs alone; drop --package and --list-operations")
    if args.non_python_operations:
        return _main_non_python_operations()

    scanning_default = args.package is None
    actual: dict[str, frozenset[str]] = {}
    ide_violations: list[str] = []
    randomness_violations: list[str] = []
    randomness_scanned = 0
    files: list[Path] = []
    if scanning_default:
        repo = Path(__file__).resolve().parents[2]
        roots = [repo / name for name in WALK_ROOTS]
        missing = [r for r in roots if not r.is_dir()]
        if missing:
            print(f"crypto-inventory: walk root(s) not found: {missing}", file=sys.stderr)
            return 2
        for root in roots:
            files += python_sources(root)
        # One parse for both Python arms: the import arm reads the same walked nodes the operation
        # arm does, rather than parsing all ~460 files a second time on every commit.
        modules = crypto_operations.parse_files(files, repo)
        for module in modules:
            tokens = crypto_imports_in_nodes(module.nodes)
            if tokens:
                actual[module.path] = frozenset(tokens)
        ide_violations = _assert_ide_is_typescript(repo)
        randomness_violations, randomness_scanned = check_non_python_randomness(repo)
    else:
        package = args.package
        if not package.is_dir():
            print(f"crypto-inventory: package not found: {package}", file=sys.stderr)
            return 2
        actual = discover(package)
        files = python_sources(package)
        repo = package.parent
        roots = [package]
        modules = crypto_operations.parse_files(files, repo)

    undocumented, stale = find_violations(actual, INVENTORY, check_stale=scanning_default)
    operation_violations, operations, judged = check_operations(
        files, repo, check_stale=scanning_default, modules=modules
    )

    # The corpus first, then the verdict: a red must say what was read as plainly as a green does.
    print(scanned_line(len(files), len(roots), operations))
    if args.list_operations:
        # Each site with the verdict the diff reads for its token (BACKLOG #5578). A token is
        # confirmed when one of its sites is (:func:`judge_operations`), so its sites share it.
        for op in operations:
            token = crypto_operations.operation_token(op)
            mark = OUT_OF_SCOPE if token + OUT_OF_SCOPE in judged.get(op.path, ()) else ""
            print(f"  {op.render()}{mark}")

    if ide_violations:
        print("crypto-inventory: ide/ TypeScript-only invariant VIOLATED:")
        for line in ide_violations:
            print(f"  - {line}")
    if undocumented:
        print("crypto-inventory: UNDOCUMENTED crypto usage (add it to INVENTORY + ASVS §4):")
        for line in undocumented:
            print(f"  - {line}")
    if stale:
        print("crypto-inventory: STALE inventory entries (remove them from INVENTORY):")
        for line in stale:
            print(f"  - {line}")
    if operation_violations:
        print(
            "crypto-inventory: OPERATION arm (ASVS 11.1.3, BACKLOG #1164) FAILED "
            "(review each operation, then update OPERATION_INVENTORY or IMPORT_ONLY):"
        )
        for line in operation_violations:
            print(f"  - {line}")
    if randomness_violations:
        print("crypto-inventory: NON-PYTHON RANDOMNESS arm (ASVS 11.5.1, BACKLOG #1172) FAILED:")
        for line in randomness_violations:
            print(f"  - {line}")
    if undocumented or stale or ide_violations or operation_violations or randomness_violations:
        return 1

    # Print the corpus, not just the verdict: "clean" means nothing without what was read.
    print(
        f"crypto-inventory: OK - {len(actual)} documented crypto call site(s) across "
        f"{len(WALK_ROOTS)} Python root(s), no drift; "
        f"{len(crypto_operations.aggregate(operations))} file(s) of documented crypto OPERATIONS, "
        "no drift, positive control fired; "
        f"{randomness_scanned} non-Python source(s) scanned for randomness across "
        f"{len(NON_PYTHON_WALK_ROOTS)} root(s), no weak source and no inventory drift. "
        "Coverage is AT LEAST this: THE RESIDUAL in crypto_operations.py says what no arm sees."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
