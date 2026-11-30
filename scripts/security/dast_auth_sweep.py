#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Authenticated authorization sweep against a live loopback listener in front of a real engine.

THE DEFECT THIS EXISTS FOR. Point any scanner at a deny-by-default API without a credential and it
gets 401 from every route, finds nothing, exits 0, and the run reads as "all endpoints protected". It
tested NOTHING: a wall of 401s is equally consistent with perfect authorization and with a target that
never dispatched a single request. That shape — green because nothing was measured — is the failure
this repo has catalogued repeatedly, and it is the one an authorization scan is most prone to.

So the load-bearing number here is not the finding count. It is AUTHORIZED REACH: how many gated
operations a PRIVILEGED token actually got PAST authentication and authorization on. If an MFA wall, a
step-up wall, a rate limiter or a broken login silently re-arms, reach collapses, unexplained-unreached
goes positive, and the run fails — instead of reporting a clean sweep of refusals. Every count is
computed by this runner from its own request log and the LIVE route table; nothing is parsed out of
another tool's human-readable summary.

FIVE PASSES, over the gated HTTP rows derived by ``scripts/security/route_gates.py``:
  NEGATIVE     every gated operation, twice: no credential, and an invalid bearer. Not-401 is a
               finding. Always covered every verb — an unauthenticated probe executes nothing.
  REACH        every gated GET, with the administrator bearer. Reached = a status outside
               {401, 403, 429}. A 403 naming an action in ``X-Step-Up-Action`` is re-proved for
               that action once and the probe sent again, as a first-party client does.
  BFLA         every gated GET whose permission set the low-privilege role does NOT hold, with the
               viewer bearer. Refused = {401, 403, 429}; anything else is a finding, INCLUDING 404 —
               the path template matched, so a 404 means the caller got past authorization into
               resource lookup. A 403 carrying a step-up header is a finding too: the engine asks for
               a step-up only after the permission check passed (see :func:`is_bfla_refused`).
  WRITE BFLA   the same rule over the non-GET candidate rows.
  WRITE REACH  every gated non-GET row, with the administrator bearer, re-proving as REACH does.
               Runs LAST, so no earlier measurement can depend on state a write probe left behind.

WHY THE WRITE PASSES ARE SAFE, since a probe carrying a VALID privileged token really does execute:

  NO BODY IS EVER SENT. Not an absent one by accident and not a plausible one on purpose — a
  plausible body maximises execution, which is the opposite of what a probe wants. FastAPI solves a
  route's DEPENDENCIES (where every ``require*()`` gate lives) BEFORE it validates the body and the
  path/query parameters, so a gate's 401/403 always beats a 422. That ordering is what makes the
  empty probe sound rather than lucky: wherever a route declares a body or a required parameter, the
  request stops at validation with the authorization question already answered, and the handler never
  runs. Measured against the shipped app: of 55 gated non-GET rows, 27 stop at 422 and 20 execute a
  handler — 11 of those answering 404 because the path placeholder names nothing that exists.

  THE TARGET IS DISPOSABLE. An empty store in a temporary directory, an empty ``Registry``, no config
  dir, destroyed when the sweep returns (``dast_target``). An executed handler has nothing real to act
  on, and nothing it does outlives the run.

  A PROBE MAY DESTROY THE SESSION IT IS PROBING WITH, and that is not hypothetical: ``POST
  /auth/logout`` was measured revoking the administrator session mid-pass, after which 44 of the 55
  rows answered 401 and would have been counted as refused — 44 fabricated findings from one real
  side effect. The answer is NOT a hand-kept skip list, which rots the day a route lands: the sweep
  re-checks the probing identity's session after EVERY write probe and mints a fresh one when a probe
  destroyed it. Row order therefore cannot change the result, and a NEW self-destroying route lands in
  the receipt as a named rebuild instead of as a wall of phantom findings. Rebuilds are capped, and a
  re-mint that fails is a fail-closed exit 2 — never a clean-looking wall of refusals.

EXIT CONTRACT: 0 = clean AND a liveness receipt naming how many units were EXAMINED; 1 = findings;
2 = FAIL CLOSED, could not measure (a coverage floor unmet, no gated operation derived, an unreadable
policy, a target whose administrator session cannot reach a deep route, a write pass that could not
keep a session alive, or ANY escape that stopped the
sweep finishing — a transport failure mid-scan is the canonical one). A floor that is not met is 2,
never 0, and a run that never measured must never borrow the FINDINGS code: CI reads exit 1 from a
canary as proof the injected defect was detected, so a crash returning 1 would certify a detection
that never happened.

THE RECEIPT RECORDS NO BODIES. Method, path TEMPLATE, status code, counts, the scanned posture, and
each unprobed row's kind, declaration reason and gate names -- never a request or response body, never a
header value, never a token. It is an uploaded CI artifact.

USAGE
    python scripts/security/dast_auth_sweep.py --receipt dast-auth-receipt.json
    python scripts/security/dast_auth_sweep.py --canary open-auth --receipt canary-open-auth.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from collections.abc import Coroutine, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Final

import httpx

# Sibling imports work whether this file is run as a script or imported as ``scripts.security.*``
# (the in-repo idiom from scripts/ci/check_required_workflow_state.py).
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from messagefoundry.auth.permissions import BUILTIN_ROLE_PERMISSIONS  # noqa: E402
from scripts.security import route_gates  # noqa: E402
from scripts.security.dast_target import (  # noqa: E402
    ADMIN_USERNAME,
    PREFLIGHT_PATH,
    VIEWER_USERNAME,
    DastReproofRefused,
    DastTarget,
    DastTargetUnusable,
    dast_target,
)

#: The honesty boundary, held as ONE long line so it can be embedded verbatim in a markdown paragraph.
#: It exists in exactly TWO places — here and docs/adr/0155 — and tests/test_dast_claims.py pins the
#: two byte-identical. The second copy is justified because the receipt travels outside the repo as a
#: CI artifact, and without it the numbers would circulate stripped of their boundary. Do not
#: paraphrase it anywhere.
INDEPENDENCE_NOTICE: str = (
    "Self-run automated DAST of the authenticated HTTP API plane only. It fills PART of the "
    'Secure_Development_Standards §6.1 "Dynamic" tier row — DAST / authenticated testing of the '
    "running app — and nothing else; at least the unauthenticated MLLP/TCP/X12/DICOM ingress plane, "
    "the /ui console plane and TLS are outside what it scans, and controls including MFA, the rate "
    'limiters, lockout and step-up freshness are relaxed in the scanned posture (ADR 0155, "What '
    'this does NOT give us"). It does NOT satisfy Secure_Build_Standards signal 10, "Independent '
    'external verification" (third-party source review + penetration test + DAST), which requires '
    "INDEPENDENCE, not automation: an internally-run pass "
    "is the substitute that rubric explicitly exists to grade past. The independent engagement has "
    "not been performed and its dated risk acceptance remains in force; "
    "Secure_Development_Standards §A.6 is the single source of record for that status."
)

DEFAULT_POLICY = Path(__file__).resolve().parent / "dast-policy.json"

#: An invalid bearer. It must be syntactically well-formed so the 401 proves TOKEN REJECTION rather
#: than a header parse failure.
INVALID_BEARER = "dast-not-a-real-token"

#: Statuses that mean "the caller was refused before the endpoint did any work".
REFUSED = frozenset({401, 403, 429})

#: FastAPI's status for a request that satisfied every dependency and then failed body or
#: path/query validation. On a write probe it is the SAFE outcome: the authorization question was
#: answered and the handler never ran.
VALIDATION_STATUS = 422

_PREFIX = "dast_auth_sweep"

#: The header an action-bound step-up gate names its action in (ADR 0077). Read only to decide
#: whether to re-prove; its value is never written to the receipt.
STEP_UP_ACTION_HEADER = "X-Step-Up-Action"

#: The header every step-up refusal carries (``_step_up_refusal`` in ``api/security.py``), with or
#: without ``X-Step-Up-Action``. Read only as present or absent; never written to the receipt.
STEP_UP_REQUIRED_HEADER = "X-Step-Up-Required"

#: The ``expected`` text of a BFLA finding whose 403 was a step-up challenge.
_STEP_UP_CHALLENGE_EXPECTED: Final = (
    "401, 403 or 429 without a step-up header; a 403 asking for a step-up means the permission "
    "check let this caller through to the step-up gate"
)


class PolicyError(RuntimeError):
    """The policy file is missing, unreadable or structurally wrong — a fail-closed condition, because
    a sweep with no floors is a sweep that cannot report having measured too little."""


def load_policy(path: Path) -> dict[str, Any]:
    """Read and structurally validate the policy. Every failure here is fatal by design."""
    try:
        raw = path.read_text(encoding="utf-8")
    # UnicodeDecodeError too: a policy that is not UTF-8 escaped main as CPython's exit 1.
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read the policy at {path}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"the policy at {path} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PolicyError(f"the policy at {path} must be a JSON object")
    for key in (
        "floors",
        "canary_floors",
        "unreachable_allowlist",
        "anonymous_allowlist",
        "public_websocket_allowlist",
    ):
        if key not in parsed:
            raise PolicyError(f"the policy at {path} is missing the required {key!r} section")
    for key in ("unreachable_allowlist", "anonymous_allowlist", "public_websocket_allowlist"):
        # Every reader iterates these. main's catch-alls would turn a later crash into exit 2, but
        # checked here a null or a string stops the run before the sweep and names the section.
        if not isinstance(parsed[key], list):
            raise PolicyError(
                f"the policy at {path} has {key!r} as {type(parsed[key]).__name__}, not a list"
            )
        for entry in parsed[key]:
            try:
                _key(entry)
            except PolicyError as exc:
                raise PolicyError(f"the policy at {path} has a bad {key!r} entry: {exc}") from exc
    # Every number below is read with int() by evaluate() and receipt_lines(). Both now run inside
    # main's catch-alls around judging and reporting, which turn a raise into exit 2; before them, a
    # null or a string here crashed the run to exit 1 -- the FINDINGS code, which the CI canary loop
    # reads as a detection (BACKLOG #5443). Checked here, the run refuses before the sweep and names the field.
    for key in ("floors", "canary_floors"):
        section = parsed[key]
        if not isinstance(section, dict):
            raise PolicyError(
                f"the policy at {path} has {key!r} as {type(section).__name__}, not an object"
            )
        for name, value in section.items():
            if not _is_count(value):
                raise PolicyError(
                    f"the policy at {path} has {key}.{name} as {value!r}, not a whole number >= 0"
                )
    placeholder = parsed.get("path_param_placeholder", route_gates.PATH_PARAM_PLACEHOLDER)
    # Substituted into every path parameter: an empty, slashed or dot-segment value probes another
    # route (httpx folds `..`), and its answers would read as findings, exit 1.
    if (
        not isinstance(placeholder, str)
        or not re.fullmatch(r"[A-Za-z0-9._~-]+", placeholder)
        or placeholder in {".", ".."}
    ):
        raise PolicyError(
            f"the policy at {path} has 'path_param_placeholder' as {placeholder!r}, not one "
            "non-empty path segment"
        )
    for key in ("max_unexplained_unreached", "max_write_session_rebuilds"):
        if key in parsed and not _is_count(parsed[key]):
            raise PolicyError(
                f"the policy at {path} has {key!r} as {parsed[key]!r}, not a whole number >= 0"
            )
    return parsed


def _is_count(value: object) -> bool:
    """A floor or cap: an int, not a bool (``True`` is an int to Python), and not negative."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _key(entry: object) -> tuple[str, str]:
    """``(METHOD, path)`` for a policy allow-list entry."""
    if not isinstance(entry, dict):
        raise PolicyError(f"allow-list entries must be objects, got {type(entry).__name__}")
    method = entry.get("method")
    path = entry.get("path")
    if not isinstance(method, str) or not isinstance(path, str):
        raise PolicyError("every allow-list entry needs string 'method' and 'path' fields")
    return (method.upper(), path)


def low_privilege_permissions(policy: dict[str, Any]) -> frozenset[str]:
    """The wire-string permissions the policy's low-privilege role holds."""
    role_value = policy.get("low_privilege_role", "viewer")
    for role, granted in BUILTIN_ROLE_PERMISSIONS.items():
        if role.value == role_value:
            return frozenset(p.value for p in granted)
    raise PolicyError(f"low_privilege_role {role_value!r} is not a built-in role")


def is_refused(status: int) -> bool:
    """Whether ``status`` means the caller was turned away BEFORE the endpoint did any work.

    This is the sweep's oracle, exposed as a pure function so a test can drive it on a bare status
    code rather than re-implementing the rule beside it — a local copy of a rule is the drift this
    repo keeps writing parity tests to catch.

    404 is deliberately NOT refusal. The probe requests a path built from the route's own TEMPLATE, so
    the route matched; a 404 therefore means the caller got PAST authorization and into resource
    lookup, which for the BFLA pass is exactly the defect being hunted.
    """
    return status in REFUSED


def is_step_up_challenge(status: int, headers: Mapping[str, str]) -> bool:
    """Whether a response is a step-up gate's 403 rather than a permission refusal.

    ``headers`` is an ``httpx.Headers`` on the live path, whose lookups ignore case.
    """
    return status == 403 and bool(
        headers.get(STEP_UP_REQUIRED_HEADER) or headers.get(STEP_UP_ACTION_HEADER)
    )


def is_bfla_refused(status: int, step_up_challenged: bool) -> bool:
    """The BFLA oracle: whether the LOW-PRIVILEGE caller was refused by authorization itself.

    Vault BACKLOG #5580. Every step-up gate in ``api/security.py`` runs ``_admit`` first, and
    ``_admit`` checks the route's permissions before it returns, so its permission refusal is a
    plain 403 with no step-up header. A 403 that DOES carry ``X-Step-Up-Required`` or
    ``X-Step-Up-Action`` (:func:`is_step_up_challenge`) was raised after the permission check
    passed: RBAC admitted a caller the route's permission set excludes, and only the step-up wall
    stood in front of the handler. Scoring that 403 as a refusal, as :func:`is_refused` alone does,
    would let an RBAC bypass on any step-up route pass the sweep with no finding.

    ``X-MFA-Required`` is not read. ``_admit`` raises it ABOVE the permission loop, so on its own it
    cannot tell a refusal from a bypass, although some gates also raise it after the loop; the
    scanned posture leaves MFA off, so no BFLA probe meets it. Nor is a post-permission 429 from
    the admin-write pacing told apart: the posture disables that limiter. Both are latent blind
    spots of a header-based oracle, recorded here rather than assumed away.
    """
    return is_refused(status) and not step_up_challenged


async def _send(
    client: httpx.AsyncClient, method: str, url: str, token: str | None
) -> httpx.Response:
    """One request with ``token`` as the bearer, or no credential when it is ``None``."""
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    return await client.request(method, url, headers=headers)


async def _bfla_probe(
    client: httpx.AsyncClient, method: str, url: str, token: str
) -> tuple[int, bool]:
    """One low-privilege probe: ``(status, step-up challenged)``. Only the status code and whether
    a step-up header was present leave this function, never a header value."""
    response = await _send(client, method, url, token)
    return response.status_code, is_step_up_challenge(response.status_code, response.headers)


def _bfla_finding(
    method: str, path: str, pass_name: str, status: int, challenged: bool
) -> dict[str, Any]:
    """A BFLA finding, naming a step-up challenge in ``expected`` so a 403 finding reads right."""
    expected = _STEP_UP_CHALLENGE_EXPECTED if challenged else "401, 403 or 429"
    return _finding(method, path, pass_name, status, expected)


def is_reached(status: int) -> bool:
    """Whether a privileged probe got past authentication and authorization. The inverse of
    :func:`is_refused`, named separately because it is the sweep's anti-fake-green measurement."""
    return not is_refused(status)


def write_probe_outcome(status: int) -> str:
    """How far a write probe got: ``"refused"``, ``"stopped-at-validation"`` or ``"executed"``.

    This is the sweep's SIDE-EFFECT accounting, and it is deliberately separate from
    :func:`is_reached` — which stays the single oracle for the authorization question. A reader of the
    receipt must be able to see how many handlers a run actually executed, because that number is the
    whole safety claim of the write passes.

    Only 422 counts as stopped-at-validation. A 400 is left in ``"executed"`` even though FastAPI can
    also produce one, because a handler is free to return 400 itself: on a claim about what a scan
    EXECUTED, the honest error is to over-report execution rather than to under-report it.
    """
    if is_refused(status):
        return "refused"
    if status == VALIDATION_STATUS:
        return "stopped-at-validation"
    return "executed"


def _finding(
    method: str, path: str, pass_name: str, observed: int, expected: str
) -> dict[str, Any]:
    """A finding carries the path TEMPLATE and a status code — never a body, header or token."""
    return {
        "method": method,
        "path": path,
        "pass_name": pass_name,
        "observed_status": observed,
        "expected": expected,
    }


async def _probe(client: httpx.AsyncClient, method: str, url: str, token: str | None) -> int:
    """One request; the STATUS CODE is the only thing that leaves this function."""
    return (await _send(client, method, url, token)).status_code


#: ``POST /me/reauth`` answers to a re-proof that would refuse every later re-proof too: the session
#: died, or the per-actor limiter tripped. Either still ends the sweep (see :func:`_reach_probe`).
_RUN_WIDE_REPROOF_REFUSALS: Final = frozenset({401, 429})


async def _reach_probe(
    client: httpx.AsyncClient,
    row: route_gates.RouteRow,
    url: str,
    token: str,
    *,
    target: DastTarget,
    reproved: list[str],
    reproof_refused: list[str],
) -> tuple[int, str]:
    """One privileged probe that passes an action-bound step-up wall: ``(status, live token)``.

    Vault BACKLOG #3241. A route bound to an action (ADR 0077) refuses a fresh password login with
    403 and names the action in ``X-Step-Up-Action``. Before this, the sweep scored those rows as
    unreached and exempted each one in the policy, so the reach pass never measured them. Now it
    re-proves for the named action ONCE, as the IDE and the harness do, and sends the probe again.
    A second refusal is scored like any other, so a wall that a re-proof cannot pass still reds.

    A re-proof the engine refuses no longer ends the sweep (vault BACKLOG #3241, added item 3). The
    row goes into ``reproof_refused``, keeps its first 403, and is scored as unreached like any
    other refused row, so the run still fails, and every other row is still measured. The token is
    unchanged: a refused re-proof re-keys nothing. A refusal that is not the one action's still
    ends the sweep, as every refusal did before: a 401 (the session died) or a 429 (the per-actor
    limiter tripped) would refuse every later re-proof too, and the rows after it would be probed
    with a dead token or spend the limiter again, so they would read as measured when they were not.

    The re-proof re-keys the session, so the caller must carry the returned token forward. Only
    the method and path template go into ``reproved`` and ``reproof_refused``, never the action: it
    is a header value.
    """
    response = await _send(client, row.method, url, token)
    action = response.headers.get(STEP_UP_ACTION_HEADER)
    if response.status_code != 403 or not action:
        return response.status_code, token
    try:
        token = await target.reprove(token, action)
    except DastReproofRefused as refused:
        if refused.status in _RUN_WIDE_REPROOF_REFUSALS:
            raise
        reproof_refused.append(f"{row.method} {row.path}")
        return response.status_code, token
    reproved.append(f"{row.method} {row.path}")
    response = await _send(client, row.method, url, token)
    return response.status_code, token


async def _write_pass(
    client: httpx.AsyncClient,
    rows: Sequence[route_gates.RouteRow],
    *,
    target: DastTarget,
    username: str,
    token: str,
    placeholder: str,
    max_rebuilds: int,
    rebuilt: list[str],
    reproved: list[str] | None = None,
    reproof_refused: list[str] | None = None,
) -> tuple[list[tuple[route_gates.RouteRow, int, bool]], str]:
    """Probe ``rows`` with ``username``'s session, keeping that session alive across side effects.
    Returns the results and the session's token as the pass left it. Each result is ``(row,
    status, step-up challenged)``; the flag is measured on the BFLA path only and is ``False`` on
    the reach path, where :func:`_reach_probe` re-proves an action-bound step-up 403 and scores
    any other refusal as unreached.

    With ``reproved`` given, each probe passes an action-bound step-up wall through
    :func:`_reach_probe`, which records the row there, or in ``reproof_refused`` when the engine
    refuses the re-proof. The privileged reach pass passes it; the
    BFLA pass does not, because a low-privilege caller must be refused before any step-up is asked.

    THE PROBLEM THIS SOLVES, measured rather than imagined: ``POST /auth/logout`` answers a valid
    administrator token with 200 and revokes the session. Every row probed after it then answers 401,
    scores as refused, and lands as an unexplained-unreached finding. One real side effect, 44 false
    ones, and the count that mattered — authorized reach — collapses to something a reader would read
    as broken authorization.

    So the session is re-checked after EVERY probe against the same deep route the bring-up preflight
    uses, and re-minted the moment a probe destroys it. That keeps the pass INDEPENDENT OF ROW ORDER,
    which is what makes the run repeatable, and it measures the self-destroying row instead of
    skipping it. ``rebuilt`` collects those rows for the receipt — method and path template, the same
    body-free shape as a finding.

    A re-mint failure raises out of :func:`_login` as ``DastTargetUnusable`` (exit 2). Exceeding
    ``max_rebuilds`` is the same class and is raised here: a target whose session cannot survive being
    probed is one whose reach numbers cannot be credited, and grinding through a login per row would
    report a number built on an unstable target rather than refusing to report one.
    """
    if (reproved is None) != (reproof_refused is None):
        # Either both lists or neither: one without the other would drop refused re-proofs.
        raise ValueError("reproved and reproof_refused are passed together")
    results: list[tuple[route_gates.RouteRow, int, bool]] = []
    for row in rows:
        url = route_gates.concrete_path(row.path, placeholder)
        challenged = False
        if reproved is None or reproof_refused is None:
            status, challenged = await _bfla_probe(client, row.method, url, token)
        else:
            status, token = await _reach_probe(
                client,
                row,
                url,
                token,
                target=target,
                reproved=reproved,
                reproof_refused=reproof_refused,
            )
        results.append((row, status, challenged))

        # The liveness probe is a plain GET on the preflight route, so it can never itself mutate
        # anything, and it reuses is_refused() rather than carrying a second copy of the rule.
        if is_refused(await _probe(client, "GET", PREFLIGHT_PATH, token)):
            rebuilt.append(f"{row.method} {row.path}")
            if len(rebuilt) > max_rebuilds:
                raise DastTargetUnusable(
                    f"the scan session was destroyed by {len(rebuilt)} write probe(s), over the "
                    f"policy cap of {max_rebuilds} (most recently {row.method} {row.path}). A target "
                    "that cannot keep a session alive while being probed cannot support a reach "
                    "measurement, so this run measured nothing."
                )
            token = await target.relogin(username)
    return results, token


async def run_sweep(policy: dict[str, Any], *, canary: str | None = None) -> dict[str, Any]:
    """Bring up the target, run the three passes, and return the receipt."""
    placeholder = str(policy.get("path_param_placeholder", route_gates.PATH_PARAM_PLACEHOLDER))
    viewer_permissions = low_privilege_permissions(policy)
    allowlisted = {_key(e) for e in policy["unreachable_allowlist"]}

    async with dast_target(canary=canary) as target:
        rows = route_gates.route_rows(target.app)
        gated = route_gates.gated_http_rows(target.app)
        ungated = route_gates.ungated_http_rows(target.app)
        websocket_rows = [r for r in rows if r.method == route_gates.WS_METHOD]

        findings: list[dict[str, Any]] = []
        negative_probes = 0
        negative_non_401 = 0
        get_rows = [r for r in gated if r.method == "GET"]
        reached = 0
        unreached_allowlisted = 0
        unreached_unexplained = 0
        bfla_probes = 0
        bfla_violations = 0

        write_rows = [r for r in gated if r.method != "GET"]
        write_reached = 0
        write_unreached_allowlisted = 0
        write_bfla_probes = 0
        write_bfla_violations = 0
        write_outcomes = {"refused": 0, "stopped-at-validation": 0, "executed": 0}
        rebuilt: list[str] = []
        reproved: list[str] = []
        reproof_refused: list[str] = []
        max_rebuilds = int(policy.get("max_write_session_rebuilds", 0))
        # The administrator's session as the reach passes leave it: a re-proof re-keys it.
        admin_token = target.admin_token

        # Every gated row is a BFLA CANDIDATE when the low-privilege role does not hold its whole
        # permission set. Both the GET subset and the write subset are probed, so the receipt asserts
        # the two add up to the candidate total rather than printing a ratio.
        bfla_candidates = [r for r in gated if not set(r.permissions) <= viewer_permissions]
        write_bfla_candidates = [r for r in bfla_candidates if r.method != "GET"]

        async with httpx.AsyncClient(base_url=target.base_url, timeout=30.0) as client:
            for row in gated:
                url = route_gates.concrete_path(row.path, placeholder)
                for token in (None, INVALID_BEARER):
                    status = await _probe(client, row.method, url, token)
                    negative_probes += 1
                    if status != 401:
                        negative_non_401 += 1
                        findings.append(
                            _finding(
                                row.method,
                                row.path,
                                "negative-no-credential"
                                if token is None
                                else "negative-invalid-credential",
                                status,
                                "401",
                            )
                        )

            for row in get_rows:
                url = route_gates.concrete_path(row.path, placeholder)
                status, admin_token = await _reach_probe(
                    client,
                    row,
                    url,
                    admin_token,
                    target=target,
                    reproved=reproved,
                    reproof_refused=reproof_refused,
                )
                if is_reached(status):
                    reached += 1
                elif (row.method, row.path) in allowlisted:
                    unreached_allowlisted += 1
                else:
                    unreached_unexplained += 1
                    findings.append(
                        _finding(
                            row.method,
                            row.path,
                            "authorized-reach",
                            status,
                            "a status outside {401,403,429} for the administrator identity, or an "
                            "entry in the policy's unreachable_allowlist with a reason",
                        )
                    )

            for row in (r for r in bfla_candidates if r.method == "GET"):
                url = route_gates.concrete_path(row.path, placeholder)
                status, challenged = await _bfla_probe(client, "GET", url, target.viewer_token)
                bfla_probes += 1
                if not is_bfla_refused(status, challenged):
                    # 404 counts. With the path template matched, it means the caller got PAST
                    # authorization and into resource lookup. So does a step-up 403: the permission
                    # check let the caller through to the step-up gate.
                    bfla_violations += 1
                    findings.append(_bfla_finding(row.method, row.path, "bfla", status, challenged))

            # The two write passes run LAST, and BFLA before REACH. Nothing measured earlier can then
            # depend on state a write probe left behind, and the low-privilege pass — which should be
            # refused everywhere and so should execute nothing — runs before the privileged one that
            # deliberately does execute.
            write_bfla_results, _viewer_token = await _write_pass(
                client,
                write_bfla_candidates,
                target=target,
                username=VIEWER_USERNAME,
                token=target.viewer_token,
                placeholder=placeholder,
                max_rebuilds=max_rebuilds,
                rebuilt=rebuilt,
            )
            for row, status, challenged in write_bfla_results:
                write_bfla_probes += 1
                if not is_bfla_refused(status, challenged):
                    # A missing body cannot manufacture a false PASS here, which is what makes the
                    # write pass sound: dependencies are solved BEFORE body validation, so a gate that
                    # meant to refuse this caller would have answered 403 and never reached the 422.
                    write_bfla_violations += 1
                    findings.append(
                        _bfla_finding(row.method, row.path, "bfla-write", status, challenged)
                    )

            write_reach_results, admin_token = await _write_pass(
                client,
                write_rows,
                target=target,
                username=ADMIN_USERNAME,
                token=admin_token,
                placeholder=placeholder,
                max_rebuilds=max_rebuilds,
                rebuilt=rebuilt,
                reproved=reproved,
                reproof_refused=reproof_refused,
            )
            for row, status, _challenged in write_reach_results:
                write_outcomes[write_probe_outcome(status)] += 1
                if is_reached(status):
                    write_reached += 1
                elif (row.method, row.path) in allowlisted:
                    write_unreached_allowlisted += 1
                else:
                    unreached_unexplained += 1
                    findings.append(
                        _finding(
                            row.method,
                            row.path,
                            "authorized-reach-write",
                            status,
                            "a status outside {401,403,429} for the administrator identity, or an "
                            "entry in the policy's unreachable_allowlist with a reason",
                        )
                    )

        return {
            "independence_notice": INDEPENDENCE_NOTICE,
            "target_base_url": target.base_url,
            "posture": dict(target.posture),
            "identities": {name: len(perms) for name, perms in target.identities.items()},
            "route_rows_examined": len(rows),
            "gated_http_rows": len(gated),
            "ungated_http_rows": len(ungated),
            # ``kind`` and ``declaration`` tell a route public by design from one the engine refuses
            # to every caller, which the method and path alone cannot (vault BACKLOG #2846).
            "ungated_routes": [_row_record(r) for r in ungated],
            "websocket_rows": [_row_record(r) for r in websocket_rows],
            "negative_probes": negative_probes,
            "negative_non_401": negative_non_401,
            "get_rows": len(get_rows),
            "reached": reached,
            "unreached_allowlisted": unreached_allowlisted,
            "unreached_unexplained": unreached_unexplained,
            "bfla_probes": bfla_probes,
            "bfla_violations": bfla_violations,
            "bfla_candidate_rows_total": len(bfla_candidates),
            "write_rows": len(write_rows),
            "write_reached": write_reached,
            "write_unreached_allowlisted": write_unreached_allowlisted,
            "write_bfla_probes": write_bfla_probes,
            "write_bfla_violations": write_bfla_violations,
            "write_bfla_candidate_rows_total": len(write_bfla_candidates),
            "write_probe_outcomes": dict(write_outcomes),
            "write_session_rebuilds": len(rebuilt),
            # Method + path template only, the same body-free shape as a finding.
            "write_session_rebuild_rows": list(rebuilt),
            # Rows re-proved for an action-bound step-up and probed again (vault BACKLOG #3241);
            # whether the retry was reached is scored like any other probe. Method + path
            # template only; the action the gate named is a header value and stays out.
            "step_up_reproofs": len(reproved),
            "step_up_reproof_rows": list(reproved),
            # Rows whose re-proof the engine refused (vault BACKLOG #3241, added item 3). Each is
            # also scored as unreached above, so the run fails; the sweep no longer stops there.
            "step_up_reproof_refusals": len(reproof_refused),
            "step_up_reproof_refused_rows": list(reproof_refused),
            "findings": findings,
            "canary": canary,
        }


def _row_record(row: route_gates.RouteRow) -> dict[str, Any]:
    """A route row as the receipt carries it. ``kind`` and ``declaration`` tell a route public by
    design from one the engine refuses to every caller, which the method and path alone cannot
    (vault BACKLOG #2846, and #2955 for WebSocket rows). ``gates`` is what the walk found the
    operation runs; for a WebSocket that authorizes in its body it is the only evidence it does.
    ``permissions`` is what those gates demand, as wire strings."""
    return {
        "method": row.method,
        "path": row.path,
        "kind": row.kind,
        "declaration": row.declaration,
        "gates": list(row.gates),
        "permissions": list(row.permissions),
    }


#: What a WebSocket row may be and pass (vault BACKLOG #2955). Gated outright passes. Marked
#: ``public_route`` passes with its reason, and only if the policy allow-lists it. Marked
#: ``authorizes_in_body``, or outside the engine's refusal, passes only with a reason AND a gate the
#: walk found that demands a permission: the refusal accepts either declaration on a socket, and
#: outside the refusal nothing reads one, so the reason alone would vouch for a socket that
#: authorizes nobody. The walk finds a gate by its call, not by what the endpoint does with the
#: answer. At run time the engine's ``WebSocketAcceptGate`` applies its own rule, stated in
#: docs/SECURITY.md; this check is the sweep's own reading, not a substitute for that control.
_WS_PASSES: Final = frozenset({route_gates.KIND_GATED})
_WS_NEEDS_REASON: Final = frozenset(
    {route_gates.KIND_PUBLIC, route_gates.KIND_IN_BODY, route_gates.KIND_OUTSIDE}
)
_WS_NEEDS_GATE: Final = frozenset({route_gates.KIND_IN_BODY, route_gates.KIND_OUTSIDE})
_HTTP_NEEDS_REASON: Final = frozenset({route_gates.KIND_PUBLIC})


def _rows_not_declared(
    rows: list[dict[str, Any]],
    *,
    passes: frozenset[str],
    needs_reason: frozenset[str],
    needs_gate: frozenset[str] = frozenset(),
) -> list[str]:
    """Each row whose kind is not in ``passes``, and not in ``needs_reason`` with a declaration
    (and, for a kind in ``needs_gate``, at least one gate and at least one permission).

    A row with no kind is listed too, so an older receipt cannot pass by omission."""
    found: list[str] = []
    for row in rows:
        kind = row.get("kind") or "no kind"
        if kind in passes:
            # Engine PR 2390 note 5: a gate dependency that demands no Permission vouches for
            # nothing either, as tests/test_route_gates.py holds for every shipped socket.
            if needs_gate and not row.get("permissions"):
                found.append(
                    f"{str(row['method']).upper()} {row['path']} ({kind}, no permission found)"
                )
            continue
        if kind not in needs_reason:
            state = kind
        elif not row.get("declaration"):
            state = f"{kind}, no reason"
        elif kind in needs_gate and not row.get("gates"):
            state = f"{kind}, no gate found"
        elif kind in needs_gate and not row.get("permissions"):
            # Engine PR 2390 note 5: tests/test_route_gates.py rejects a shipped socket whose gate
            # demands no Permission, so the sweep does too. A receipt with no field reads as none.
            state = f"{kind}, no permission found"
        else:
            continue
        found.append(f"{str(row['method']).upper()} {row['path']} ({state})")
    return sorted(found)


def ungated_not_declared_public(receipt: dict[str, Any]) -> list[str]:
    """Each ungated route in ``receipt`` that does not read as declared public with a reason.

    The allow-list names routes public BY DESIGN, and a route the engine refuses to every caller has
    no gate either, so the (method, path) set alone cannot tell them apart (vault BACKLOG #2846)."""
    return _rows_not_declared(
        receipt.get("ungated_routes", []), passes=frozenset(), needs_reason=_HTTP_NEEDS_REASON
    )


def websocket_rows_not_declared(receipt: dict[str, Any]) -> list[str]:
    """Each WebSocket row in ``receipt`` that the engine refuses, or that is not shown to authorize.

    A WebSocket cannot be probed with an HTTP request, so its kind is the only check the sweep makes
    of it (vault BACKLOG #2955). A refused row is one the engine closes to every caller, a dead
    route."""
    return _rows_not_declared(
        receipt.get("websocket_rows", []),
        passes=_WS_PASSES,
        needs_reason=_WS_NEEDS_REASON,
        needs_gate=_WS_NEEDS_GATE,
    )


def _allowlist_drift(
    policy: dict[str, Any],
    key: str,
    rows: list[dict[str, Any]],
    what: str,
    added_label: str,
    why: str,
) -> str | None:
    """The error line when ``rows``' ``(METHOD, path)`` set differs from the policy's ``key``
    allow-list, else ``None``. Raises :class:`PolicyError` on a malformed entry, or an allow-list
    that is not a list, so a bad policy reads as could-not-measure rather than as a finding."""
    entries = policy.get(key, [])
    if not isinstance(entries, list):
        raise PolicyError(f"the policy's {key!r} must be a list, got {type(entries).__name__}")
    expected = {_key(e) for e in entries}
    actual = {(str(r["method"]).upper(), str(r["path"])) for r in rows}
    if actual == expected:
        return None
    return (
        f"{what} no longer matches the documented allow-list. "
        f"{added_label}: {sorted(actual - expected) or 'none'}; "
        f"documented but absent: {sorted(expected - actual) or 'none'}. {why}"
    )


def evaluate(receipt: dict[str, Any], policy: dict[str, Any]) -> tuple[int, list[str]]:
    """``(exit code, error lines)`` for a receipt. Pure — the tests drive it with no target running.

    Ordering is deliberate: a COULD-NOT-MEASURE condition outranks a finding, because a run that did
    not measure enough cannot be trusted to have found everything it should have.
    """
    fatal: list[str] = []
    errors: list[str] = []
    floors = policy.get("floors", {})

    observed = {
        "min_route_rows_examined": int(receipt.get("route_rows_examined", 0)),
        "min_gated_http_rows": int(receipt.get("gated_http_rows", 0)),
        "min_negative_probes": int(receipt.get("negative_probes", 0)),
        "min_get_rows_reached": int(receipt.get("reached", 0)),
        "min_bfla_probes": int(receipt.get("bfla_probes", 0)),
        # The write passes carry their own floors for the same reason the GET ones do: a deny-by-
        # default API rewards a scanner that measures nothing, and a write pass that quietly stopped
        # probing would otherwise report zero findings and read as clean. An ABSENT count reads as 0
        # here and breaches the floor, which is the point — fail closed means the floor bites on a
        # pass that did not run at all, not only on one that ran short.
        "min_write_rows_reached": int(receipt.get("write_reached", 0)),
        "min_write_bfla_probes": int(receipt.get("write_bfla_probes", 0)),
        # Engine PR 2390 note 4 (vault BACKLOG #2955): the WebSocket kind check passes on an empty
        # list, so a walk that stopped yielding socket rows would read as clean. Rows, not probes.
        "min_websocket_rows": len(receipt.get("websocket_rows", [])),
    }

    if observed["min_gated_http_rows"] == 0:
        fatal.append(
            "examined ZERO gated operations. The route walk yielded nothing to probe, which means "
            "the gate derivation broke (api/security.py records a refactor that made EVERY route "
            "read as ungated) — this is a blind gate, not a clean sweep."
        )

    for name, value in observed.items():
        floor = floors.get(name)
        if floor is None:
            fatal.append(f"the policy declares no floor for {name} — refusing to report a pass")
        elif value < int(floor):
            fatal.append(
                f"{name}: examined {value}, below the floor of {floor} — refusing (fail closed). "
                "Too little was measured for a clean result to mean anything."
            )

    # A newly ungated route must red the run rather than quietly joining the background. Engine PR
    # 2390 note 3 (vault BACKLOG #2955): a public socket is the one the engine accepts with no gate
    # (api/security.py WebSocketAcceptGate), so that set is pinned the same way.
    try:
        drift = [
            _allowlist_drift(
                policy,
                "anonymous_allowlist",
                receipt.get("ungated_routes", []),
                "the ungated (anonymous) route set",
                "Newly anonymous",
                "A route with no require*() gate is reachable by anyone.",
            ),
            _allowlist_drift(
                policy,
                "public_websocket_allowlist",
                [
                    r
                    for r in receipt.get("websocket_rows", [])
                    if r.get("kind") == route_gates.KIND_PUBLIC
                ],
                "the public WebSocket route set",
                "Newly public",
                "A public socket is accepted with no gate.",
            ),
        ]
    except PolicyError as exc:
        return 2, [str(exc)]
    anonymous_drift, public_ws_drift = drift
    if anonymous_drift:
        errors.append(anonymous_drift)
    undeclared = ungated_not_declared_public(receipt)
    if undeclared:
        errors.append(
            f"ungated route(s) not declared public with a reason: {undeclared}. The allow-list "
            "cannot tell such a route from one public by design."
        )
    if public_ws_drift:
        errors.append(public_ws_drift)
    undeclared_ws = websocket_rows_not_declared(receipt)
    if undeclared_ws:
        errors.append(
            f"WebSocket route(s) refused by the engine or not shown to authorize: {undeclared_ws}. "
            "The sweep cannot probe a WebSocket, so its kind is the only check made of it."
        )

    # A run whose session kept being destroyed measured a target moving underneath it. The cap is
    # enforced inside the pass too (it stops there rather than grinding out a login per row); this is
    # the receipt-side half, so a receipt read on its own reaches the same verdict.
    rebuilds = int(receipt.get("write_session_rebuilds", 0))
    max_rebuilds = int(policy.get("max_write_session_rebuilds", 0))
    if rebuilds > max_rebuilds:
        fatal.append(
            f"{rebuilds} write probe(s) destroyed the scan session, over the cap of {max_rebuilds}: "
            f"{receipt.get('write_session_rebuild_rows', [])}. Reach measured against a session that "
            "kept dying cannot be credited."
        )

    # Vault BACKLOG #3241, added item 3: a refused re-proof no longer ends the sweep, so it is
    # checked here, whether or not its row is also allowlisted. The scan password re-proved nothing
    # for that row, so the step-up wall in front of it was measured, not the route behind it: a
    # could-not-measure, exit 2, as the refusal was when it ended the sweep.
    refused_reproofs = receipt.get("step_up_reproof_refused_rows") or []
    if refused_reproofs:
        fatal.append(
            f"the engine refused the action-bound re-proof for {len(refused_reproofs)} row(s): "
            f"{refused_reproofs}. Each was measured at its step-up wall, not behind it."
        )

    max_unexplained = int(policy.get("max_unexplained_unreached", 0))
    unexplained = int(receipt.get("unreached_unexplained", 0))
    if unexplained > max_unexplained:
        errors.append(
            f"{unexplained} gated operation(s) refused the ADMINISTRATOR identity and are not in "
            "the policy's unreachable_allowlist. Either authorization is wrong, or a wall (MFA, "
            "step-up, a limiter) re-armed and this run measured far less than it appears to."
        )

    for finding in receipt.get("findings", []):
        errors.append(
            f"{finding['pass_name']}: {finding['method']} {finding['path']} answered "
            f"{finding['observed_status']}; expected {finding['expected']}"
        )

    # A canary run must produce AT LEAST its floor of findings. Fewer means the injected defect was not
    # detected in the volume expected, so the sweep's ability to see has NOT been demonstrated — which
    # is a measurement failure, not a pass and not an ordinary finding.
    canary = receipt.get("canary")
    if canary is not None:
        canary_floors = policy.get("canary_floors", {})
        # Every DETECTOR the sweep carries needs its own canary floor, or it can go blind while a
        # sibling pass keeps the canary red. The bfla canary therefore floors the GET violations and
        # the WRITE violations separately: with one combined number, a write pass that stopped
        # probing entirely would still clear a floor the GET pass alone satisfies.
        counted: list[tuple[str, int]] = (
            [("open-auth_min_negative_findings", int(receipt.get("negative_non_401", 0)))]
            if canary == "open-auth"
            else [
                ("bfla_min_violations", int(receipt.get("bfla_violations", 0))),
                ("bfla_min_write_violations", int(receipt.get("write_bfla_violations", 0))),
            ]
        )
        for floor_name, got in counted:
            floor = canary_floors.get(floor_name)
            if floor is None:
                fatal.append(f"the policy declares no canary floor {floor_name!r}")
            elif got < int(floor):
                fatal.append(
                    f"canary {canary!r} produced {got} finding(s) against {floor_name}, below the "
                    f"floor of {floor}. The injected defect was not detected as expected — the "
                    "sweep's detection is NOT demonstrated, so nothing this run reports can be "
                    "credited."
                )

    if fatal:
        return 2, fatal + errors
    if errors:
        return 1, errors
    return 0, []


def annotation_level(*, canary: str | None, code: int) -> str:
    """The GitHub annotation level for this run's reported lines — ``"notice"`` or ``"error"``.

    A DETECTING canary produces hundreds of findings BY DESIGN; they are that step's expected outcome,
    not a defect in the app. Emitting them as ``::error::`` puts ~230 red annotations on a perfectly
    healthy nightly run, drowning (and, past GitHub's per-step annotation cap, truncating) the REAL
    scan's findings — which are the entire signal this job exists to deliver. An expected canary finding
    is therefore a ``::notice::``; the canary's evidence is its EXIT CODE and its receipt, both of which
    CI checks independently.

    Everything else stays an error, and the two cases that matter most are why this is a named function
    rather than an inline conditional: a REAL scan's findings (``canary is None``) must never be
    downgraded, and a canary that COULD NOT MEASURE (code 2) is never expected, so it must not be
    quietened either.
    """
    return "notice" if (canary is not None and code == 1) else "error"


def receipt_lines(receipt: dict[str, Any], policy: dict[str, Any], verdict: str) -> list[str]:
    """The human- and test-readable measurement receipt. Says what was EXAMINED, not just what was
    found: "0 findings" and "the probe stopped running" are otherwise the same output."""
    floors = policy.get("floors", {})
    posture = receipt.get("posture", {})
    posture_text = " ".join(f"{k}={v}" for k, v in posture.items())
    identities = receipt.get("identities", {})
    identity_text = ", ".join(
        f"{name}: {count} permission(s) (token minted via POST /auth/login)"
        for name, count in identities.items()
    )
    ws = receipt.get("websocket_rows", [])
    floor_text = " ".join(
        f"{name}>={floors.get(name, '?')}"
        f" {'ok' if int(value) >= int(floors.get(name, 0)) else 'FAIL'}({value})"
        for name, value in (
            ("min_route_rows_examined", receipt.get("route_rows_examined", 0)),
            ("min_gated_http_rows", receipt.get("gated_http_rows", 0)),
            ("min_negative_probes", receipt.get("negative_probes", 0)),
            ("min_get_rows_reached", receipt.get("reached", 0)),
            ("min_bfla_probes", receipt.get("bfla_probes", 0)),
            ("min_write_rows_reached", receipt.get("write_reached", 0)),
            ("min_write_bfla_probes", receipt.get("write_bfla_probes", 0)),
            ("min_websocket_rows", len(ws)),
        )
    )
    outcomes = receipt.get("write_probe_outcomes", {})
    anonymous_ok = len(receipt.get("ungated_routes", [])) and {
        (str(r["method"]).upper(), str(r["path"])) for r in receipt["ungated_routes"]
    } == {_key(e) for e in policy.get("anonymous_allowlist", [])}
    ungated_rows = receipt.get("ungated_routes", [])
    not_public = ungated_not_declared_public(receipt)
    ws_undeclared = websocket_rows_not_declared(receipt)
    return [
        INDEPENDENCE_NOTICE,
        f"target {receipt.get('target_base_url')} (uvicorn, loopback, one process, one event loop)",
        f"posture scanned -- {posture_text}",
        f"identities -- {identity_text}",
        f"route table -- {receipt.get('route_rows_examined')} rows examined; "
        f"{receipt.get('gated_http_rows')} gated HTTP rows; {receipt.get('ungated_http_rows')} "
        f"ungated; {len(ws)} WebSocket row(s) (excluded from HTTP probing and reported, not "
        "hidden)",
        f"ungated set {'matches' if anonymous_ok else 'DOES NOT MATCH'} the documented anonymous "
        f"allowlist ({receipt.get('ungated_http_rows')}/"
        f"{len(policy.get('anonymous_allowlist', []))})",
        f"declared public with a reason -- "
        f"{len(ungated_rows) - len(not_public)}/{len(ungated_rows)} ungated routes"
        + (f"; NOT: {not_public}" if not_public else ""),
        "WebSocket rows gated with a permission, declared public with a reason, or declared with a "
        f"reason and a gate found that demands a permission -- "
        f"{len(ws) - len(ws_undeclared)}/{len(ws)}"
        + (f"; NOT: {ws_undeclared}" if ws_undeclared else ""),
        f"negative probes -- {receipt.get('negative_probes')} requests "
        f"({receipt.get('gated_http_rows')} operations x "
        "{no-credential, invalid-credential}); "
        f"{int(receipt.get('negative_probes', 0)) - int(receipt.get('negative_non_401', 0))}/"
        f"{receipt.get('negative_probes')} answered 401",
        f"authorized reach -- {receipt.get('reached')}/{receipt.get('get_rows')} gated GET "
        "operations answered outside {401,403,429} with the administrator token",
        f"unreached -- {receipt.get('unreached_allowlisted')} allowlisted; unexplained "
        f"{receipt.get('unreached_unexplained')}",
        f"BFLA -- {int(receipt.get('bfla_probes', 0)) + int(receipt.get('write_bfla_probes', 0))} of "
        f"{receipt.get('bfla_candidate_rows_total')} candidate rows probed "
        f"({receipt.get('bfla_probes')} GET + {receipt.get('write_bfla_probes')} write); "
        f"{int(receipt.get('bfla_probes', 0)) - int(receipt.get('bfla_violations', 0))}/"
        f"{receipt.get('bfla_probes')} GET refused, "
        f"{int(receipt.get('write_bfla_probes', 0)) - int(receipt.get('write_bfla_violations', 0))}/"
        f"{receipt.get('write_bfla_probes')} write refused",
        f"write reach -- {receipt.get('write_reached')}/{receipt.get('write_rows')} gated non-GET "
        "operations answered outside {401,403,429} with the administrator token; "
        f"{receipt.get('write_unreached_allowlisted')} allowlisted",
        f"write side effects -- {outcomes.get('refused', 0)} refused, "
        f"{outcomes.get('stopped-at-validation', 0)} stopped at validation (422, before the handler), "
        f"{outcomes.get('executed', 0)} executed a handler on the throwaway target; "
        f"{receipt.get('write_session_rebuilds')} probe(s) destroyed the scan session and it was "
        f"re-minted -- {receipt.get('write_session_rebuild_rows') or 'none'}",
        f"step-up re-proofs -- {receipt.get('step_up_reproofs', 0)} row(s) refused the "
        "administrator with an action-bound step-up, were re-proved for that action and probed "
        f"again -- {receipt.get('step_up_reproof_rows') or 'none'}; "
        f"{receipt.get('step_up_reproof_refusals', 0)} re-proof(s) refused -- "
        f"{receipt.get('step_up_reproof_refused_rows') or 'none'}",
        f"floors -- {floor_text} unexplained<="
        f"{policy.get('max_unexplained_unreached', 0)} "
        f"{'ok' if int(receipt.get('unreached_unexplained', 0)) <= int(policy.get('max_unexplained_unreached', 0)) else 'FAIL'}"
        f"({receipt.get('unreached_unexplained')})",
        verdict,
    ]


def _emit(lines: list[str], summary: Path | None) -> None:
    for line in lines:
        print(f"{_PREFIX}: {line}")
    if summary is None:
        return
    try:
        with summary.open("a", encoding="utf-8") as handle:
            handle.write(f"### {_PREFIX}\n\n")
            for line in lines:
                handle.write(f"- {line}\n")
            handle.write("\n")
    except OSError as exc:
        # A summary we cannot write is a reporting problem, not a measurement one: say so loudly and
        # let the exit code continue to reflect the SCAN.
        print(f"::warning::could not append the step summary at {summary}: {exc}", file=sys.stderr)


def _run(coro: Coroutine[Any, Any, dict[str, Any]]) -> dict[str, Any]:
    """Drive the sweep to completion from either a sync or an async caller.

    ``asyncio.run()`` cannot nest, and the pytest suite shares ONE session-scoped event loop — so a
    test case that awaits anything and then calls :func:`main` would hit ``RuntimeError: asyncio.run()
    cannot be called from a running event loop`` and read as a broken sweep rather than a broken call.
    Handing the work to a private thread with its own loop also keeps the uvicorn server off the
    caller's loop entirely, so it cannot outlive this function and poison a later test.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


_COULD_NOT_MEASURE: Final = "COULD NOT MEASURE (fail closed)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Authenticated authorization sweep against a live loopback engine listener.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--summary", type=Path, default=None)
    parser.add_argument("--canary", choices=["open-auth", "bfla"], default=None)
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"::error::{_PREFIX}: {exc} (fail closed)", file=sys.stderr)
        return 2

    try:
        receipt = _run(run_sweep(policy, canary=args.canary))
    except DastTargetUnusable as exc:
        print(
            f"::error::{_PREFIX}: the scan target is unusable -- {exc} Refusing to report a result "
            "(fail closed).",
            file=sys.stderr,
        )
        return 2
    except PolicyError as exc:
        print(f"::error::{_PREFIX}: {exc} (fail closed)", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all; see below
        # EVERY could-not-measure path must be 2, including the ones nobody enumerated. Without this
        # arm an httpx transport error (the listener going away mid-scan), a uvicorn task dying during
        # bring-up, or any other escape would propagate, CPython would exit 1 — the FINDINGS code — and
        # a run that never talked to the app would be indistinguishable from one that measured and
        # found defects. Worse, the CI canary loop reads exit 1 as "the canary detected the injected
        # defect", so a crashed canary would certify a detection that never happened.
        print(
            f"::error::{_PREFIX}: the sweep failed to run to completion "
            f"({type(exc).__name__}: {exc}). Refusing to report a result (fail closed).",
            file=sys.stderr,
        )
        return 2

    # The same reason as the sweep's catch-all above (BACKLOG #5443) holds for both handlers below:
    # load_policy checks the policy's shape, but whatever still raises while judging or reporting the
    # receipt must exit 2, not CPython's 1, which the canary loop would read as a detection.
    errors: list[str] = []
    judged = True
    try:
        code, errors = _judge(receipt, policy)
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all; see above
        _refuse(_PREFIX, "judging the sweep failed", exc)
        # The measured counts are still evidence: the receipt is written, marked as such.
        receipt["verdict"] = _COULD_NOT_MEASURE
        code = 2
        judged = False
    judged_code = code
    verdict = receipt["verdict"]

    # The two-step receipt write; the comment above _dump says why.
    problem, staged = None, None
    if args.receipt is not None:
        problem, staged = _stage_receipt(args.receipt, receipt, _PREFIX, ensure_ascii=False)
    if problem is not None:
        code = 2

    try:
        # The judged code, as before the receipt write moved ahead of reporting: a receipt that could
        # not be written does not turn a detecting canary's expected findings into errors; the write
        # failure is its own error above.
        level = annotation_level(canary=args.canary, code=judged_code)
        for error in errors:
            print(f"::{level}::{_PREFIX}: {error}", file=sys.stderr)
        shown = verdict if problem is None else _unwritten_receipt_verdict(verdict, problem)
        _emit(receipt_lines(receipt, policy, shown) if judged else [shown], args.summary)
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all; see above
        _refuse(_PREFIX, "reporting the sweep failed", exc)
        if staged is not None:
            _remove(staged, _PREFIX)
        return 2
    if args.receipt is not None and not _publish_receipt(staged, args.receipt, _PREFIX):
        return 2
    return code


#: What a failed first receipt write reports: no receipt of this run is on disk.
_RECEIPT_UNWRITTEN: Final = "the receipt could not be written"
#: What a failed write of the staged judged receipt reports: the receipt is on disk and reads
#: could-not-measure.
_VERDICT_UNRECORDED: Final = (
    "the receipt reads could-not-measure; the judged verdict was not recorded"
)


def _unwritten_receipt_verdict(verdict: str, problem: str = _RECEIPT_UNWRITTEN) -> str:
    """The verdict to report for a run judged ``verdict`` whose receipt write hit ``problem``:
    that run exits 2, so it reads could-not-measure (BACKLOG #5447). A could-not-measure verdict,
    such as the one judging gets when it crashed, is no judgment to name, so the problem is
    appended to it; any other verdict, PASS or FINDINGS, is named after the could-not-measure
    prefix, so no verdict can lead a summary for a run that exits 2."""
    if verdict == _COULD_NOT_MEASURE:
        return f"{verdict}: {problem}"
    return f"{_COULD_NOT_MEASURE}: {problem} (judged {verdict})"


def _escape(text: object) -> str:
    """``text`` escaped as a workflow-command value, so a newline in it stays in one annotation."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _refuse(prefix: str, what: str, exc: Exception) -> None:
    print(
        f"::error::{prefix}: {what} ({type(exc).__name__}: {_escape(exc)}). "
        "Refusing to report a result (fail closed).",
        file=sys.stderr,
    )


# The receipt is written in two steps around reporting (BACKLOG #5447).
#
# 1. Before anything is reported, :func:`_stage_receipt` writes the receipt as could-not-measure,
#    and the judged receipt, when the verdict is PASS or FINDINGS, to a staging file beside it. A
#    failure of either write is the verdict the summary then shows, worded for which one failed.
# 2. After reporting, :func:`_publish_receipt` renames the staging file over the receipt, the last
#    act before the sweep returns. A crash while reporting removes the staging file instead.
#
# So this run's PASS or FINDINGS reaches the receipt only through that rename, and never sits in
# the receipt of a run that exits 2. The log and the summary can still show PASS for a run that
# exits 2: reporting can raise after the verdict prints, and the rename can fail after the summary
# is written. The receipt then reads could-not-measure. A staging file left by a failed removal
# ends in ``.partial``, which matches none of the receipt names ``dast.yml`` uploads. When the
# first write fails, an earlier run's receipt at the path is removed; if that removal fails too,
# it stays, possibly PASS, beside exit 2, and the error names it for discarding.
#
# Publishing by rename differs from writing in place: it needs permission to create a file in the
# receipt's directory, and it replaces a symlink or a read-only file at the path rather than
# writing through it or being refused by it.
#
# Every write, rename and removal here catches any exception, as the judging and reporting
# handlers do: whatever raises must exit 2, not CPython's 1, which the canary loop would read as a
# detection, and that holds inside those handlers' own cleanup too.


def _dump(target: Path, receipt: dict[str, Any], *, ensure_ascii: bool) -> None:
    target.write_text(
        json.dumps(receipt, indent=2, ensure_ascii=ensure_ascii) + "\n", encoding="utf-8"
    )


def _remove(path: Path, prefix: str, why: str = "") -> None:
    try:
        path.unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001 - see the comment above _dump
        print(
            f"::error::{prefix}: could not remove {_escape(path)}: {_escape(exc)}{why}",
            file=sys.stderr,
        )


def _stage_receipt(
    path: Path, receipt: dict[str, Any], prefix: str, *, ensure_ascii: bool
) -> tuple[str | None, Path | None]:
    """Step 1: ``(problem, staged)``. ``path`` holds the receipt marked could-not-measure, written
    through a ``.partial`` file and one rename, so never cut off; ``staged`` holds the judged
    receipt for :func:`_publish_receipt`, or is ``None`` when the verdict is could-not-measure.

    ``problem`` is ``None`` when both were written; otherwise an error is printed, ``staged`` is
    ``None``, and ``problem`` says which write failed. After a failed first write, a file an
    earlier run left at ``path`` is removed, unless that removal fails too, when the error names
    it for discarding. After a failed second write, ``path`` keeps this run's could-not-measure
    receipt."""
    unmeasured: Path | None = None
    staged: Path | None = None
    try:
        unmeasured = path.with_name(f"{path.name}.partial")
        _dump(unmeasured, {**receipt, "verdict": _COULD_NOT_MEASURE}, ensure_ascii=ensure_ascii)
        os.replace(unmeasured, path)
    except Exception as exc:  # noqa: BLE001 - see the comment above _dump
        print(
            f"::error::{prefix}: could not write {_escape(path)}: {_escape(exc)}", file=sys.stderr
        )
        if unmeasured is not None:
            _remove(unmeasured, prefix)
        # Only a file: a directory or a nameless path such as ``.`` is no earlier receipt.
        if not path.is_dir():
            _remove(path, prefix, "; it is not this run's receipt, so discard it")
        return _RECEIPT_UNWRITTEN, None
    if receipt["verdict"] == _COULD_NOT_MEASURE:
        return None, None
    try:
        staged = path.with_name(f"{path.name}.judged.partial")
        _dump(staged, receipt, ensure_ascii=ensure_ascii)
    except Exception as exc:  # noqa: BLE001 - see the comment above _dump
        print(
            f"::error::{prefix}: could not write {_escape(staged or path)}: {_escape(exc)}",
            file=sys.stderr,
        )
        if staged is not None:
            _remove(staged, prefix)
        return _VERDICT_UNRECORDED, None
    return None, staged


def _publish_receipt(staged: Path | None, path: Path, prefix: str) -> bool:
    """Step 2: rename ``staged``, the judged receipt, over ``path``. ``False``, with an error
    printed, when it could not be; ``path`` then keeps could-not-measure."""
    if staged is None:
        return True
    try:
        os.replace(staged, path)
    except Exception as exc:  # noqa: BLE001 - see the comment above _dump
        print(
            f"::error::{prefix}: could not record the judged verdict in {_escape(path)}: "
            f"{_escape(exc)}; it reads COULD NOT MEASURE and this run exits 2",
            file=sys.stderr,
        )
        _remove(staged, prefix)
        return False
    return True


def _judge(receipt: dict[str, Any], policy: dict[str, Any]) -> tuple[int, list[str]]:
    """Judge ``receipt`` and record the verdict and floors in it; return the exit code and the
    errors to annotate. Nothing is reported here, so ``main`` can write the receipt first."""
    code, errors = evaluate(receipt, policy)
    verdict = {0: "PASS", 1: "FINDINGS", 2: _COULD_NOT_MEASURE}[code]
    receipt["verdict"] = verdict
    receipt["floors"] = {
        name: {"floor": policy.get("floors", {}).get(name), "observed": value}
        for name, value in (
            ("min_route_rows_examined", receipt["route_rows_examined"]),
            ("min_gated_http_rows", receipt["gated_http_rows"]),
            ("min_negative_probes", receipt["negative_probes"]),
            ("min_get_rows_reached", receipt["reached"]),
            ("min_bfla_probes", receipt["bfla_probes"]),
            ("min_write_rows_reached", receipt["write_reached"]),
            ("min_write_bfla_probes", receipt["write_bfla_probes"]),
            ("min_websocket_rows", len(receipt["websocket_rows"])),
        )
    }
    receipt["floors"]["max_unexplained_unreached"] = {
        "floor": policy.get("max_unexplained_unreached", 0),
        "observed": receipt["unreached_unexplained"],
    }

    return code, errors


if __name__ == "__main__":
    raise SystemExit(main())
