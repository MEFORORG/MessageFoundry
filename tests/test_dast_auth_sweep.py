# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the DAST authenticated authorization sweep (ADR 0155, BACKLOG #318).

Every case here drives the SHIPPED functions from ``scripts/security/dast_auth_sweep.py`` and
``scripts/security/dast_target.py`` — ``main()``, ``evaluate()``, ``is_refused()``, ``dast_target()``.
None of them re-implements the rule beside it: a guard whose test asserts its own private copy of the
logic is a guard nobody has ever run, and this repo already carries parity tests written to catch
exactly that drift.

THIS MODULE IS THE MERGE-BLOCKING HALF OF THE DAST TIER. ``.github/workflows/dast.yml`` runs the sweep
nightly and is deliberately NOT a required context; it has no ``pull_request`` arm and cannot report on
a PR at all. These tests run inside the EXISTING required ``test`` legs and prove the sweep can still
SEE an injected defect. So the probe's ability to fail gates the merge while the probe run is advisory:
a change that blinds the detector reds a pull request.

Cost: the sweep brings up a real loopback uvicorn listener in front of a real ``Engine`` and a real
``AuthService``, which measures ~2.5 s per full run — comfortably inside the suite's 60 s per-test
watchdog. Nothing here sleeps for a fixed period, nothing touches the network beyond ``127.0.0.1``, and
no message is ever seeded, so no payload — synthetic or otherwise — exists to leak.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import WebSocket

from messagefoundry.api.app import create_app
from messagefoundry.api.security import authorize_ws, authorizes_in_body
from messagefoundry.auth.permissions import Permission
from scripts.security import dast_target as dast_target_module
from scripts.security import route_gates
from scripts.security.dast_auth_sweep import (
    INDEPENDENCE_NOTICE,
    STEP_UP_ACTION_HEADER,
    STEP_UP_REQUIRED_HEADER,
    _bfla_probe,
    _write_pass,
    annotation_level,
    evaluate,
    is_bfla_refused,
    is_refused,
    is_step_up_challenge,
    load_policy,
    main,
    receipt_lines,
    ungated_not_declared_public,
    websocket_rows_not_declared,
    write_probe_outcome,
)
from scripts.security.dast_target import (
    ADMIN_USERNAME,
    DastReproofRefused,
    DastTargetUnusable,
    _login,
    dast_target,
)

_REPO = Path(__file__).resolve().parents[1]
_POLICY = _REPO / "scripts" / "security" / "dast-policy.json"

#: A route no identity in the scan can reach over a bearer token, used to force the bring-up preflight
#: to fail. It is mTLS-client-certificate only by design (ADR 0083), which is why it is also the sole
#: entry in the policy's ``unreachable_allowlist``.
_UNREACHABLE_ROUTE = "/service/identity"


def _policy() -> dict[str, Any]:
    return load_policy(_POLICY)


_REASON = "synthetic reason"


def _declared_public(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """The allow-list as a clean receipt reports it: each route declared public, with a reason."""
    return [
        {**entry, "kind": route_gates.KIND_PUBLIC, "declaration": _REASON}
        for entry in policy["anonymous_allowlist"]
    ]


@pytest.fixture(scope="module")
def clean_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[int, dict[str, Any]]:
    """One real sweep against the shipped app, shared by the cases that read its receipt.

    Module-scoped because the bring-up dominates the cost and every consumer wants the SAME run: a
    per-test sweep would multiply the wall time without measuring anything new.
    """
    receipt_path = tmp_path_factory.mktemp("dast-clean") / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    receipt: dict[str, Any] = json.loads(receipt_path.read_text(encoding="utf-8"))
    return code, receipt


# =====================================================================================================
# The sweep against the shipped app
# =====================================================================================================


def test_sweep_is_clean_against_the_real_app(clean_run: tuple[int, dict[str, Any]]) -> None:
    """AC-1. Against an unchanged app the sweep must exit 0 with no finding of any class."""
    code, receipt = clean_run
    assert receipt["negative_non_401"] == 0, (
        "a gated operation answered something other than 401 to a no-credential or invalid-credential "
        f"request: {receipt['findings']}"
    )
    assert receipt["bfla_violations"] == 0, (
        f"the low-privilege identity was admitted somewhere it holds no permission: {receipt['findings']}"
    )
    assert receipt["unreached_unexplained"] == 0, (
        "a gated GET refused the ADMINISTRATOR identity without an entry in the policy's "
        f"unreachable_allowlist: {receipt['findings']}"
    )
    assert code == 0, f"the sweep did not report a clean run: {receipt['verdict']}"
    assert receipt["verdict"] == "PASS"


def test_receipt_names_what_it_examined(clean_run: tuple[int, dict[str, Any]]) -> None:
    """THE ANTI-FAKE-GREEN CASE. A clean run and a run that probed nothing produce the same finding
    count, so a pass is only evidence when the receipt also states how many units were EXAMINED.

    ``reached`` is the load-bearing number: it counts operations a PRIVILEGED token actually got PAST
    authentication and authorization on. A wall of 401s — the shape a lazy scanner of a deny-by-default
    API produces — cannot satisfy it.
    """
    _code, receipt = clean_run

    assert receipt["route_rows_examined"] >= 95, receipt["route_rows_examined"]
    assert receipt["gated_http_rows"] >= 90, receipt["gated_http_rows"]
    assert receipt["negative_probes"] >= 180, receipt["negative_probes"]
    assert receipt["reached"] >= 40, (
        f"only {receipt['reached']} gated GET operation(s) admitted the administrator identity. A "
        "sweep that cannot get past authorization is measuring a wall, not authorization."
    )
    assert receipt["bfla_probes"] >= 15, receipt["bfla_probes"]

    # BFLA coverage of the candidate set is now whole, and it is asserted as an EQUATION over numbers
    # the run derived from the live route table — never against a hand-counted total. Increment 1
    # probed the GET subset and printed a ratio; the write pass closed the remainder, so the honest
    # claim moved from "19 of about 60" to "every candidate row the walk derived". A new verb class
    # landing unprobed breaks the equation rather than quietly shrinking the denominator.
    assert (
        receipt["bfla_probes"] + receipt["write_bfla_probes"]
        == (receipt["bfla_candidate_rows_total"])
    ), (
        f"{receipt['bfla_probes']} GET + {receipt['write_bfla_probes']} write BFLA probes do not "
        f"account for all {receipt['bfla_candidate_rows_total']} candidate rows. Some candidate is "
        "reaching neither pass, and the receipt's coverage line would overstate what was examined."
    )
    assert receipt["write_bfla_probes"] >= 35, receipt["write_bfla_probes"]
    assert receipt["write_reached"] >= 55, (
        f"only {receipt['write_reached']} gated non-GET operation(s) admitted the administrator "
        "identity; the write reach pass is measuring a wall, not authorization."
    )

    # The positive control for "the write passes are a real extension": there must BE non-GET gated
    # rows. Without this, a route table that lost every write verb would satisfy every assertion above
    # by probing nothing — the exact shape this whole module is organised against.
    assert receipt["write_rows"] > 0 and receipt["write_bfla_candidate_rows_total"] > 0, receipt

    # The side-effect accounting is the write passes' safety claim, so it must add up to the rows
    # probed rather than being a decorative count.
    outcomes = receipt["write_probe_outcomes"]
    assert sum(outcomes.values()) == receipt["write_rows"], outcomes

    # The scan RELAXES controls to stay deterministic. The receipt must print every relaxation, so
    # no reader can mistake the scanned posture for the shipped default.
    posture = receipt["posture"]
    assert posture["auth"] == "ENABLED"
    for knob in (
        "require_mfa",
        "login_rate_limit",
        "phi_read_rate_limit",
        "monitoring_read_rate_limit",
        "admin_write_rate_limit",
    ):
        assert posture[knob] == "OFF", f"the receipt does not record {knob} as scanned"
    assert posture["step_up_max_age"], (
        "the receipt does not record the step-up freshness it scanned"
    )
    assert posture["lockout_threshold"], (
        "the receipt does not record the lockout posture it scanned"
    )
    assert posture["transport"] == "uvicorn/loopback/http"

    assert receipt["independence_notice"].strip(), "the receipt carries no independence notice"
    assert receipt["independence_notice"] == INDEPENDENCE_NOTICE

    # The floors are echoed with their observed values, so the artifact records what was compared.
    floors = receipt["floors"]
    assert floors["min_gated_http_rows"]["observed"] == receipt["gated_http_rows"]
    assert floors["min_get_rows_reached"]["observed"] == receipt["reached"]


def test_the_receipt_records_no_bodies_headers_or_tokens(
    clean_run: tuple[int, dict[str, Any]],
) -> None:
    """The receipt is an uploaded CI artifact, so it must carry only method, path template, status and
    counts. A finding shape that grew a body or a header field would leak on the next red run, which is
    the worst moment to discover it."""
    _code, receipt = clean_run
    for finding in receipt["findings"]:
        assert set(finding) == {"method", "path", "pass_name", "observed_status", "expected"}, (
            finding
        )
    blob = json.dumps(receipt)
    assert "Authorization" not in blob
    assert "Bearer " not in blob


def test_ungated_routes_are_exactly_the_documented_anonymous_set(
    clean_run: tuple[int, dict[str, Any]],
) -> None:
    """AC-6. A newly ungated route must red the run rather than quietly joining the background.

    This is the "detector guarding a shape that cannot occur" defence: an anonymous-route count alone
    would tolerate a swap, so the SET is asserted equal to the reviewed allow-list.
    """
    _code, receipt = clean_run
    policy = _policy()
    documented = {(e["method"].upper(), e["path"]) for e in policy["anonymous_allowlist"]}
    observed = {(r["method"].upper(), r["path"]) for r in receipt["ungated_routes"]}
    assert observed == documented, (
        f"newly anonymous: {sorted(observed - documented)}; documented but absent: "
        f"{sorted(documented - observed)}. A route with no require*() gate is reachable by anyone."
    )
    assert len(observed) == receipt["ungated_http_rows"]
    # Vault BACKLOG #2846: the allow-list names routes public BY DESIGN. A route the engine refuses to
    # every caller also has no gate, so each listed route must also read as declared public, with a
    # reason, or the set above could not tell the two apart. The rule is the shipped one evaluate()
    # applies, so this test does not keep a copy of it.
    undeclared = ungated_not_declared_public(receipt)
    assert not undeclared, f"ungated routes not declared public with a reason: {undeclared}"

    # The WebSocket route cannot be probed with an HTTP request, so the sweep excludes it. Its gate is
    # read from the endpoint body (BACKLOG #2057, tests/test_route_gates.py), and the row is REPORTED as
    # excluded rather than absorbed into the background.
    assert receipt["websocket_rows"], (
        "the receipt no longer reports the WebSocket row it excluded from HTTP probing"
    )
    # Vault BACKLOG #2955: each WebSocket row carries its kind, and none is refused or unexplained.
    fields = ("kind", "declaration", "gates", "permissions")
    assert all(f in r for r in receipt["websocket_rows"] for f in fields), receipt["websocket_rows"]
    undeclared_ws = websocket_rows_not_declared(receipt)
    assert not undeclared_ws, f"WebSocket rows refused or not shown to authorize: {undeclared_ws}"


# =====================================================================================================
# The auth bootstrap — is the scan identity really authenticated?
# =====================================================================================================


async def test_the_scan_identity_is_really_authenticated() -> None:
    """A sweep that silently fell back to anonymous would report a perfect wall of 401s and exit 0.

    So prove the 200 came from the TOKEN: the same deep route answers 401 with no header and 401 with a
    well-formed but invalid bearer, and only the minted administrator bearer gets through.
    """
    async with dast_target() as target:
        assert target.admin_token and target.viewer_token
        assert target.admin_token != target.viewer_token, (
            "both identities minted the same token — the sweep would be probing one identity twice"
        )
        assert len(target.identities[ADMIN_USERNAME]) > len(
            target.identities[dast_target_module.VIEWER_USERNAME]
        ), "the low-privilege identity is not lower-privilege, so the BFLA pass would prove nothing"

        async with httpx.AsyncClient(base_url=target.base_url, timeout=30.0) as client:
            anonymous = await client.get(dast_target_module.PREFLIGHT_PATH)
            assert anonymous.status_code == 401, (
                "the deep preflight route answered a TOKENLESS caller. Every later 200 would then be "
                "consistent with an anonymous fallback rather than a real session."
            )
            invalid = await client.get(
                dast_target_module.PREFLIGHT_PATH,
                headers={"Authorization": "Bearer dast-not-a-real-token"},
            )
            assert invalid.status_code == 401
            authenticated = await client.get(
                dast_target_module.PREFLIGHT_PATH,
                headers={"Authorization": f"Bearer {target.admin_token}"},
            )
            assert authenticated.status_code == 200, (
                f"the administrator session could not reach {dast_target_module.PREFLIGHT_PATH} "
                f"({authenticated.status_code})"
            )


async def test_a_wrong_credential_fails_closed_at_login() -> None:
    """A credential the target rejects must raise, never degrade to an anonymous scan.

    DOCUMENTED GAP — the assignment asks for "a missing credential env var fails CLOSED". There is no
    such variable to miss: ``dast_target`` PROVISIONS both throwaway identities into a store it creates
    empty in a temp directory, and generates a fresh random password per run when the optional
    ``MEFOR_DAST_SCAN_PASSWORD`` escape hatch is unset (a checked-in constant would be strictly weaker).
    So the honest equivalent is exercised instead: the real ``_login`` against the real listener with a
    wrong password must raise ``DastTargetUnusable``, and ``main()`` must turn that into exit 2 — proved
    by ``test_unusable_session_exits_2``.
    """
    async with (
        dast_target() as target,
        httpx.AsyncClient(base_url=target.base_url, timeout=30.0) as client,
    ):
        with pytest.raises(DastTargetUnusable) as caught:
            await _login(client, ADMIN_USERNAME, "not-the-generated-scan-password")
    message = str(caught.value)
    assert "could not mint a session" in message
    assert "meaningless" in message, (
        "the failure must say WHY a scan without an identity is worthless"
    )


# =====================================================================================================
# Fail on purpose — the canaries
# =====================================================================================================


def test_canary_open_auth_is_detected(tmp_path: Path) -> None:
    """AC-3. FAIL ON PURPOSE: authentication disabled at the target must exit 1 with real findings.

    ``allow_no_auth=True`` opens an app ONLY when no ``AuthService`` is attached, and ``create_app``
    refuses it beside one (vault BACKLOG #2825), so ``dast_target`` builds the canary app with no
    service. If this case ever starts passing with exit 0, the sweep has gone blind; do NOT rerun it,
    and do not relax the floor.
    """
    receipt_path = tmp_path / "canary-open-auth.json"
    code = main(["--policy", str(_POLICY), "--canary", "open-auth", "--receipt", str(receipt_path)])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert code == 1, (
        f"the open-auth canary exited {code}. A canary that does not red means the sweep cannot see an "
        "authentication bypass, so nothing it reports on a real run can be credited."
    )
    assert receipt["negative_non_401"] >= 50, receipt["negative_non_401"]
    assert receipt["posture"]["auth"].startswith("DISABLED"), receipt["posture"]["auth"]
    assert any(f["pass_name"].startswith("negative-") for f in receipt["findings"])


def test_canary_bfla_is_detected(tmp_path: Path) -> None:
    """AC-4. FAIL ON PURPOSE: over-granting the low-privilege identity must exit 1.

    Authentication is untouched here, which is precisely why the open-auth canary cannot catch it —
    they are separate canaries because they inject separate defect classes.
    """
    receipt_path = tmp_path / "canary-bfla.json"
    code = main(["--policy", str(_POLICY), "--canary", "bfla", "--receipt", str(receipt_path)])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert code == 1, (
        f"the bfla canary exited {code}. A canary that does not red means the sweep cannot see broken "
        "function-level authorization."
    )
    assert receipt["bfla_violations"] >= 5, receipt["bfla_violations"]
    # Vault BACKLOG #5580, through run_sweep's own scoring loop: the over-granted identity meets
    # the action-bound step-up wall on PATCH /users/{user_id}, and that 403 must be a finding.
    assert any(
        f["pass_name"] == "bfla-write"
        and f["path"] == "/users/{user_id}"
        and f["observed_status"] == 403
        and "step-up" in f["expected"]
        for f in receipt["findings"]
    ), [f for f in receipt["findings"] if f["observed_status"] == 403]
    assert receipt["negative_non_401"] == 0, (
        "the bfla canary must inject ONLY an authorization defect; a negative finding here means it "
        "also broke authentication, and the two canaries would no longer be independent"
    )

    # BOTH BFLA detectors must be shown to see the injected defect, not just one. A canary red on the
    # GET half alone would certify a write pass that had gone blind — the failure mode a shared
    # violation count hides, and the reason the two carry separate canary floors.
    assert receipt["write_bfla_violations"] >= 10, receipt["write_bfla_violations"]
    classes = {f["pass_name"] for f in receipt["findings"]}
    assert classes == {"bfla", "bfla-write"}, (
        f"the bfla canary produced finding classes {sorted(classes)}. It must red BOTH BFLA passes "
        "and nothing else: another class means the injected defect is no longer confined to "
        "authorization, and a missing one means that pass detected nothing."
    )


# =====================================================================================================
# Fail closed — the floors must BITE, not decorate
# =====================================================================================================


def test_floor_breach_exits_2(tmp_path: Path, clean_run: tuple[int, dict[str, Any]]) -> None:
    """A coverage floor that is not met is 2 (could not measure), never 0 and never 1.

    Driven end to end against a temp policy whose floor sits one ABOVE the real count, so it exercises
    the same path a shrinking route table would take.
    """
    _code, receipt = clean_run
    policy = _policy()
    policy["floors"]["min_gated_http_rows"] = int(receipt["gated_http_rows"]) + 1
    policy_path = tmp_path / "floor-breach-policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")

    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(policy_path), "--receipt", str(receipt_path)])
    assert code == 2, (
        f"an unmet coverage floor exited {code}. Exit 0 would report a pass on a run that measured too "
        "little to mean anything; exit 1 would misfile it as a finding."
    )
    written = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert written["verdict"] == "COULD NOT MEASURE (fail closed)"


def test_zero_gated_operations_exits_2() -> None:
    """AC-5. If the gate derivation breaks, EVERY route reads as ungated and the sweep has nothing to
    probe. That has happened here before — a refactor renamed the gate closure's qualname and every
    route silently read as ungated — so "no gated operation" must fail closed and say so."""
    code, errors = evaluate({"gated_http_rows": 0}, _policy())
    assert code == 2, f"a receipt with no gated operation exited {code}"
    assert any("ZERO" in line for line in errors), errors
    assert any("blind gate" in line for line in errors), errors


def test_unusable_session_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A session that cannot reach a deep route makes every later 403 meaningless.

    Injected honestly: the bring-up preflight is pointed at a route the bearer identity genuinely
    cannot reach (mTLS-client-certificate only, ADR 0083), so the REAL preflight code sees a real
    non-200 over the wire. The sweep must refuse to report at all rather than emit a clean wall of
    refusals.
    """
    monkeypatch.setattr(dast_target_module, "PREFLIGHT_PATH", _UNREACHABLE_ROUTE)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    assert code == 2, f"an unusable administrator session exited {code}"
    assert not receipt_path.exists(), (
        "a receipt was written for a run that never measured anything; the artifact would read as "
        "evidence of a scan that did not happen"
    )


def test_a_target_that_dies_mid_scan_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A transport failure is the canonical COULD-NOT-MEASURE, and it must not exit 1.

    Without a catch-all in ``main()`` an ``httpx`` error escapes, CPython exits 1 — the FINDINGS code —
    and no receipt is written. An operator triaging the nightly by exit code would read "the sweep found
    authorization defects" where the truth is "the sweep never finished talking to the app". Worse, the
    CI canary loop treats exit 1 as proof the canary detected its injected defect, so a canary that
    crashed before issuing a single probe would certify a detection that never happened.
    """
    import scripts.security.dast_auth_sweep as sweep

    async def _dead(*_args: object, **_kwargs: object) -> int:
        raise httpx.ReadTimeout("the target went away mid-scan")

    monkeypatch.setattr(sweep, "_probe", _dead)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    assert code == 2, (
        f"a target that died mid-scan exited {code}. Exit 1 would file a run that measured nothing as "
        "a set of findings; only 2 says 'could not measure'."
    )
    assert not receipt_path.exists(), "a receipt was written for a scan that never completed"


def test_a_crashing_canary_exits_2_not_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same escape, on the path where it does the most damage.

    CI reads exit 1 from a canary as "the injected defect was detected". A canary that crashed must
    therefore never produce that code, or the loop would certify a detection that never happened and
    then run the real scan under the impression the sweep had been proved sighted.
    """
    import scripts.security.dast_auth_sweep as sweep

    async def _dead(*_args: object, **_kwargs: object) -> int:
        raise httpx.ConnectError("the canary target never answered")

    monkeypatch.setattr(sweep, "_probe", _dead)
    code = main(["--policy", str(_POLICY), "--canary", "open-auth"])
    assert code == 2, (
        f"a crashed canary exited {code}; CI would have read 1 as a successful detection"
    )


def test_a_missing_policy_fails_closed(tmp_path: Path) -> None:
    """No policy means no floors, and a sweep with no floors cannot report having measured too little."""
    assert main(["--policy", str(tmp_path / "absent.json")]) == 2


def test_a_policy_without_floors_fails_closed(tmp_path: Path) -> None:
    """A floor the policy simply forgot must not silently pass — an absent floor is not a met floor."""
    policy = _policy()
    del policy["floors"]["min_get_rows_reached"]
    code, errors = evaluate(
        {
            "gated_http_rows": 99,
            "route_rows_examined": 105,
            "negative_probes": 198,
            "reached": 46,
            "bfla_probes": 19,
            "websocket_rows": _passing_ws_rows(),
            "write_reached": 61,
            "write_bfla_probes": 43,
            "ungated_routes": _declared_public(policy),
        },
        policy,
    )
    assert code == 2
    assert any("declares no floor" in line for line in errors), errors


# =====================================================================================================
# The write passes — a probe that carries a valid token and really executes
# =====================================================================================================


async def test_a_session_destroying_write_probe_does_not_poison_the_rows_after_it() -> None:
    """THE REGRESSION THE WRITE PASSES EXIST AROUND, driven end to end against the real listener.

    ``POST /auth/logout`` answers a valid administrator bearer with 200 and revokes the session. In a
    naive write pass every row probed after it answers 401, scores as refused, and lands as an
    unexplained-unreached finding: measured, one real side effect manufactured 44 false ones and
    collapsed the reach number the whole tier is built on.

    So ``_write_pass`` re-checks the session after every probe and re-mints it. Logout is placed FIRST
    here on purpose — the defect only shows when a destroyer precedes other rows, and pinning it to
    wherever logout happens to sit in route order would make this case a hostage to route ordering.

    The NEGATIVE CONTROL is the half that makes the rest evidence: the original token is re-probed at
    the end and must now be rejected. Without it, a logout that had quietly stopped revoking sessions
    would produce the same green result, and this test would be guarding a shape that cannot occur.
    """
    async with dast_target() as target:
        gated = route_gates.gated_http_rows(target.app)
        logout = next(r for r in gated if r.method == "POST" and r.path == "/auth/logout")
        followers = [r for r in gated if r.method != "GET" and r.path != "/auth/logout"][:6]
        assert followers, "no non-GET rows follow the destroyer, so this case proves nothing"

        original = target.admin_token
        rebuilt: list[str] = []
        async with httpx.AsyncClient(base_url=target.base_url, timeout=30.0) as client:
            results, _token = await _write_pass(
                client,
                [logout, *followers],
                target=target,
                username=ADMIN_USERNAME,
                token=original,
                placeholder=route_gates.PATH_PARAM_PLACEHOLDER,
                max_rebuilds=5,
                rebuilt=rebuilt,
            )

            assert rebuilt == ["POST /auth/logout"], (
                f"expected the logout probe to be recorded as destroying the session, got {rebuilt}"
            )
            after = [(row.method, row.path, status) for row, status, _ch in results[1:]]
            assert all(status != 401 for _m, _p, status in after), (
                f"rows probed after the session-destroying one answered 401: {after}. The re-mint did "
                "not happen, so every one of them would be counted as refused."
            )

            # Negative control: the token the pass started with really was revoked.
            revoked = await client.get(
                dast_target_module.PREFLIGHT_PATH,
                headers={"Authorization": f"Bearer {original}"},
            )
            assert revoked.status_code == 401, (
                f"the pre-logout token still answers {revoked.status_code}, so the probe destroyed "
                "nothing and the case above passed without exercising the re-mint at all"
            )


async def test_a_session_that_keeps_dying_fails_closed_rather_than_grinding() -> None:
    """A target that cannot keep a session alive while being probed cannot support a reach number.

    Driven by handing the pass a cap of 0 with a genuinely session-destroying row, so the REAL guard
    fires on a REAL side effect rather than on a stubbed one.
    """
    async with dast_target() as target:
        logout = next(
            r
            for r in route_gates.gated_http_rows(target.app)
            if r.method == "POST" and r.path == "/auth/logout"
        )
        rebuilt: list[str] = []
        async with httpx.AsyncClient(base_url=target.base_url, timeout=30.0) as client:
            with pytest.raises(DastTargetUnusable) as caught:
                await _write_pass(
                    client,
                    [logout],
                    target=target,
                    username=ADMIN_USERNAME,
                    token=target.admin_token,
                    placeholder=route_gates.PATH_PARAM_PLACEHOLDER,
                    max_rebuilds=0,
                    rebuilt=rebuilt,
                )
    assert "measured nothing" in str(caught.value), caught.value


def test_write_probe_outcome_separates_a_stopped_probe_from_an_executed_one() -> None:
    """The side-effect accounting, driven on the shipped function rather than restated beside it.

    422 is the SAFE outcome and the reason an empty body is sent: FastAPI solves a route's dependencies
    — where every ``require*()`` gate lives — before it validates the body, so a gate meaning to refuse
    always answers first, and a 422 therefore means the authorization question was answered and the
    handler never ran. A 400 stays in ``executed`` because a handler may return one itself; on a claim
    about what a scan EXECUTED, over-reporting is the honest error.
    """
    assert write_probe_outcome(403) == "refused"
    assert write_probe_outcome(401) == "refused"
    assert write_probe_outcome(429) == "refused"
    assert write_probe_outcome(422) == "stopped-at-validation"
    assert write_probe_outcome(200) == "executed"
    assert write_probe_outcome(404) == "executed"
    assert write_probe_outcome(400) == "executed"


def test_a_write_pass_that_never_ran_fails_closed() -> None:
    """A write pass that quietly stopped probing must exit 2, not 0.

    This is the same anti-fake-green rule the GET floors carry, applied to the passes added after them:
    absent counts read as zero, breach the floor, and refuse to report a pass. Without it, deleting the
    write passes would turn a clean run into a cleaner-looking one.
    """
    policy = _policy()
    receipt = {
        "gated_http_rows": 102,
        "route_rows_examined": 108,
        "negative_probes": 204,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    code, errors = evaluate(receipt, policy)
    assert code == 2, f"a receipt with no write counts exited {code}"
    assert any("min_write_rows_reached" in line for line in errors), errors
    assert any("min_write_bfla_probes" in line for line in errors), errors


def test_a_receipt_with_no_websocket_rows_fails_closed() -> None:
    """Engine PR 2390 note 4 (vault BACKLOG #2955). The WebSocket kind check passes on an empty list,
    so a walk that stopped yielding socket rows read as clean; the floor makes it exit 2."""
    policy = _policy()
    receipt = {
        "gated_http_rows": 102,
        "route_rows_examined": 108,
        "negative_probes": 204,
        "reached": 46,
        "bfla_probes": 19,
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    assert evaluate({**receipt, "websocket_rows": _passing_ws_rows()}, policy) == (0, [])
    no_rows: tuple[dict[str, Any], ...] = ({}, {"websocket_rows": []})
    for rows in no_rows:
        code, errors = evaluate({**receipt, **rows}, policy)
        assert code == 2, errors
        assert any("min_websocket_rows" in line for line in errors), errors


def test_the_bfla_canary_floors_the_write_pass_separately() -> None:
    """Each detector needs its own canary floor, or one can go blind behind a sibling.

    With a single combined violation count, a write BFLA pass that stopped probing would still clear a
    floor the GET pass alone satisfies — a blinded detector certified by its neighbour. Driven here by
    a canary receipt whose GET half is healthy and whose write half reports nothing.
    """
    policy = _policy()
    receipt = {
        "gated_http_rows": 102,
        "route_rows_examined": 108,
        "negative_probes": 204,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
        "canary": "bfla",
        "bfla_violations": 19,
        "write_bfla_violations": 0,
    }
    code, errors = evaluate(receipt, policy)
    assert code == 2, f"a canary whose write pass detected nothing exited {code}"
    assert any("bfla_min_write_violations" in line for line in errors), errors


def test_too_many_destroyed_sessions_is_a_could_not_measure() -> None:
    """The receipt-side half of the rebuild cap, so a receipt read on its own reaches the same verdict
    as the run that produced it."""
    policy = _policy()
    receipt = {
        "gated_http_rows": 102,
        "route_rows_examined": 108,
        "negative_probes": 204,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
        "write_session_rebuilds": int(policy["max_write_session_rebuilds"]) + 1,
        "write_session_rebuild_rows": ["POST /auth/logout"],
    }
    code, errors = evaluate(receipt, policy)
    assert code == 2, f"a run whose session kept dying exited {code}"
    assert any("destroyed the scan session" in line for line in errors), errors


def test_every_unreachable_allowlist_entry_names_a_real_row_and_a_reason(
    clean_run: tuple[int, dict[str, Any]],
) -> None:
    """An exemption may only shrink the scan for a stated reason, and only for a row that EXISTS.

    An exemption is how a scan quietly shrinks, so both halves are pinned: no entry may be
    reason-free, and no entry may name a row the live route table no longer has — a stale exemption
    is an exemption nobody is checking. The action-bound step-up rows used to be exempted here; the
    sweep now re-proves them instead (vault BACKLOG #3241), and the tests below pin that.
    """
    _code, receipt = clean_run
    policy = _policy()
    live = {(r.method, r.path) for r in route_gates.gated_http_rows()}
    for entry in policy["unreachable_allowlist"]:
        assert entry.get("reason"), entry
        assert (entry["method"], entry["path"]) in live, (
            f"{entry['method']} {entry['path']} is exempted from the reach pass but is no longer a "
            "gated row on the live app; the exemption is stale and is shrinking nothing."
        )
    # The exemptions must not be able to swallow the pass: reach still clears its floor beside them.
    assert receipt["write_reached"] > receipt["write_unreached_allowlisted"], receipt


# =====================================================================================================
# Action-bound step-up rows are re-proved, not exempted (vault BACKLOG #3241)
# =====================================================================================================


def _action_bound_rows() -> dict[tuple[str, str], str]:
    """``(method, path) -> action`` for every row of the default app whose gate binds an action."""
    return {
        (row.method, row.path): row.action
        for row in route_gates.gated_http_rows()
        if row.action is not None
    }


def test_action_bound_rows_are_reached_by_re_proving(clean_run: tuple[int, dict[str, Any]]) -> None:
    """PR 2142 item 4: the sweep exempted every action-bound row and so measured none of them.

    Now each one is reached: none is exempted, and the clean run has no unexplained unreached row.
    The re-proofs it records are all on action-bound rows, and the receipt names no action, because
    the action is a header value."""
    code, receipt = clean_run
    bound = _action_bound_rows()
    assert len(bound) >= 10, f"the walk found only {len(bound)} action-bound rows: {bound}"
    exempted = {(e["method"], e["path"]) for e in _policy()["unreachable_allowlist"]}
    assert not exempted & set(bound), (
        f"action-bound rows are still exempted instead of re-proved: {sorted(exempted & set(bound))}"
    )
    assert code == 0 and receipt["unreached_unexplained"] == 0, receipt["findings"]
    reproved = set(receipt["step_up_reproof_rows"])
    assert receipt["step_up_reproofs"] == len(receipt["step_up_reproof_rows"]) > 0, receipt
    assert reproved <= {f"{m} {p}" for m, p in bound}, (
        f"re-proved rows that bind no action: {sorted(reproved - {f'{m} {p}' for m, p in bound})}"
    )
    blob = json.dumps(receipt)
    leaked = sorted(action for action in set(bound.values()) if action in blob)
    assert not leaked, (
        f"the receipt carries step-up action names, which are header values: {leaked}"
    )


def test_without_a_re_proof_the_action_bound_rows_are_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The negative control: the action-bound rows really are walls, so a re-proof that does nothing
    leaves them refused, unexempted and reported. Without this, the test above would pass on rows
    a password login already reached."""
    import scripts.security.dast_auth_sweep as sweep

    real = dast_target

    async def _no_reproof(token: str, _action: str) -> str:
        return token

    @asynccontextmanager
    async def _target(**kwargs: Any) -> AsyncIterator[Any]:
        async with real(**kwargs) as target:
            yield replace(target, reprove=_no_reproof)

    monkeypatch.setattr(sweep, "dast_target", _target)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    refused = {
        f"{f['method']} {f['path']}"
        for f in receipt["findings"]
        if f["observed_status"] == 403 and f["pass_name"].startswith("authorized-reach")
    }
    # Exit 2 today, because the lost rows also breach the write-reach floor; either code reds.
    assert code != 0, f"a sweep that could not pass the step-up wall exited {code}"
    assert refused and refused <= {f"{m} {p}" for m, p in _action_bound_rows()}, refused
    # A body-less GET export now fails its own criteria check before its spend (owner ruling
    # 2026-10-13, #3241 R2), so it is reached without a proof and is not here.
    assert {"POST /messages/{message_id}/resend", "POST /connections/{name}/purge"} <= refused, (
        refused
    )


async def test_a_refused_re_proof_raises_from_the_target() -> None:
    """A re-proof the engine refuses raises ``DastTargetUnusable`` out of the target's
    ``reprove``. Driven on the real endpoint with a token that authenticates nothing. The sweep
    catches it per row; the next test pins what it does then."""
    async with dast_target() as target:
        with pytest.raises(DastTargetUnusable) as caught:
            await target.reprove("dast-not-a-real-token", "config_reload")
    assert "measured nothing" in str(caught.value), caught.value


def test_a_refused_re_proof_is_a_finding_and_the_sweep_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3241, added item 3. One refused re-proof used to end the whole sweep with
    exit 2, so every row after it went unmeasured. Now the sweep goes on: the refused rows are
    listed and scored, every other action-bound row is still re-proved, and the run still exits 2,
    a could-not-measure. RED when: a refused re-proof aborts the run, its rows are not listed, or
    the run exits other than 2."""
    import scripts.security.dast_auth_sweep as sweep

    real = dast_target
    # A row the clean run re-proves: POST /config/reload with no body stops at validation first.
    refused_action = "connection_purge"

    @asynccontextmanager
    async def _target(**kwargs: Any) -> AsyncIterator[Any]:
        async with real(**kwargs) as target:
            real_reprove = target.reprove

            async def _refuse_one_action(token: str, action: str) -> str:
                if action == refused_action:
                    raise DastReproofRefused(
                        "synthetic: the engine refused this re-proof", status=403
                    )
                return await real_reprove(token, action)

            yield replace(target, reprove=_refuse_one_action)

    monkeypatch.setattr(sweep, "dast_target", _target)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    assert code == 2, f"a refused re-proof is a could-not-measure, exit 2, not {code}"
    expected = {"POST /connections/{name}/purge"}
    assert _action_bound_rows()[("POST", "/connections/{name}/purge")] == refused_action
    assert set(receipt["step_up_reproof_refused_rows"]) == expected, receipt
    assert receipt["step_up_reproof_refusals"] == len(expected)
    # The rows after the refusal were still measured: the other bound rows were re-proved.
    assert receipt["step_up_reproofs"] > 0
    assert not set(receipt["step_up_reproof_rows"]) & expected
    assert refused_action not in json.dumps(receipt)  # the action is a header value


@pytest.mark.parametrize("status", [401, 429])
def test_a_run_wide_re_proof_refusal_still_ends_the_sweep(
    status: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dead session (401) or a tripped limiter (429) would refuse every later re-proof too, so the
    sweep does not go on probing with that token and listing rows that look measured: it ends with
    exit 2 as before. RED when: the sweep goes on after such a refusal, or exits other than 2."""
    import scripts.security.dast_auth_sweep as sweep

    real = dast_target
    calls: list[str] = []

    @asynccontextmanager
    async def _target(**kwargs: Any) -> AsyncIterator[Any]:
        async with real(**kwargs) as target:

            async def _refuse_all(token: str, action: str) -> str:
                calls.append(action)
                raise DastReproofRefused("synthetic run-wide refusal", status=status)

            yield replace(target, reprove=_refuse_all)

    monkeypatch.setattr(sweep, "dast_target", _target)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    assert code == 2, f"a run-wide re-proof refusal is a could-not-measure, exit 2, not {code}"
    assert len(calls) == 1, f"the sweep went on re-proving after a {status}: {len(calls)} calls"


def test_a_receipt_with_a_refused_re_proof_does_not_pass(
    clean_run: tuple[int, dict[str, Any]],
) -> None:
    """The receipt-side half: a refused re-proof is an error on its own, so a row that is also
    allowlisted, or otherwise scored as reached, cannot hide it. The clean receipt is the control."""
    clean_code, clean = clean_run
    assert clean_code == 0 and clean["step_up_reproof_refused_rows"] == []
    code, errors = evaluate(
        {**clean, "step_up_reproof_refused_rows": ["POST /config/reload"]}, _policy()
    )
    assert code == 2 and any("refused the action-bound re-proof" in e for e in errors), errors


# =====================================================================================================
# The route walk — nothing may fall off the end of it
# =====================================================================================================


def test_no_route_falls_off_the_end_of_the_walk() -> None:
    """Every route object on the app must produce at least one row.

    The ungated-set invariant is the sweep's defence against a route landing with no ``require*()``
    gate. It is worth exactly as much as the walk's coverage: an earlier revision classified only
    ``APIRoute`` and ``APIWebSocketRoute`` and dropped everything else silently, so the four anonymous
    docs endpoints (``/openapi.json``, ``/docs``, ``/docs/oauth2-redirect``, ``/redoc``) and the ``/ui``
    static mount were invisible to it — a detector blind to a whole route class while reporting
    "ungated set matches the documented anonymous allowlist".

    Driven with ``expose_docs=True`` and ``serve_ui=True`` on purpose: those are the flags that
    MATERIALISE the route classes the walk used to drop.
    """
    from scripts.security import route_gates

    app = create_app(expose_docs=True)
    rows = route_gates.route_rows(app)
    covered = {row.path for row in rows}
    missing = sorted(
        getattr(route, "path", "?")
        for route in app.routes
        if getattr(route, "path", None) not in covered
    )
    assert not missing, (
        f"route(s) the walk emitted no row for: {missing}. A route class the walk does not understand "
        "must land in ungated_http_rows and be reviewed into an allow-list, never vanish."
    )
    docs = {"/openapi.json", "/docs", "/redoc"}
    assert docs <= covered, f"the docs routes are still dropped: {sorted(docs - covered)}"
    # They land UNGATED, which is the truth — they carry no require*() dependency.
    ungated = {r.path for r in route_gates.ungated_http_rows(app)}
    assert docs <= ungated, sorted(docs - ungated)


def test_the_scan_target_publishes_no_docs_surface_of_its_own() -> None:
    """The scan must not create the surface it then reports on.

    ``expose_docs`` is OFF by the shipped default; an earlier revision turned it ON at the target,
    which published four anonymous 200 endpoints that exist only because the scan asked for them. The
    receipt's posture must record what was actually scanned.
    """
    posture = dast_target_module._posture(canary=None)
    assert posture["expose_docs"] == "OFF", posture
    assert posture["serve_ui"] == "OFF", posture


# =====================================================================================================
# The oracle
# =====================================================================================================


def test_only_an_expected_canary_finding_is_downgraded_to_a_notice() -> None:
    """Real findings must stay `::error::`, or the job's only signal is buried under canary noise.

    A detecting canary emits ~215 findings by design, so annotating them as errors would put a wall of
    red on a perfectly healthy nightly and — past GitHub's per-step annotation cap — truncate the REAL
    scan's findings behind them. The downgrade is therefore narrow, and its two dangerous edges are
    pinned here: a real scan's findings (no canary) are never quietened, and a canary that COULD NOT
    MEASURE (exit 2) is never quietened either, because that outcome is never expected.
    """
    assert annotation_level(canary="open-auth", code=1) == "notice"
    assert annotation_level(canary="bfla", code=1) == "notice"
    assert annotation_level(canary=None, code=1) == "error", (
        "a REAL scan's findings were downgraded to a notice — the job's whole signal would go quiet"
    )
    assert annotation_level(canary="open-auth", code=2) == "error", (
        "a canary that could not measure was downgraded to a notice; that outcome is never expected "
        "and is exactly the one an operator must see"
    )
    assert annotation_level(canary=None, code=2) == "error"


def test_bfla_oracle_treats_404_as_a_violation() -> None:
    """404 is NOT a refusal. The probe requests a path built from the route's own TEMPLATE, so the route
    matched; a 404 therefore means the caller got PAST authorization and into resource lookup — which is
    the defect the BFLA pass exists to find. A scanner that scored 404 as "denied" would report a
    broken-authorization API as clean.
    """
    assert is_refused(404) is False
    assert all(is_refused(s) for s in (401, 403, 429))
    assert is_refused(200) is False

    policy = _policy()
    receipt = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "bfla_violations": 1,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [
            {
                "method": "GET",
                "path": "/messages/{message_id}",
                "pass_name": "bfla",
                "observed_status": 404,
                "expected": "401, 403 or 429",
            }
        ],
    }
    code, errors = evaluate(receipt, policy)
    assert code == 1, f"a 404 answered to the low-privilege identity exited {code}, not 1"
    assert any("404" in line and "bfla" in line for line in errors), errors


async def test_the_engine_step_up_refusal_carries_the_header_the_bfla_oracle_reads() -> None:
    """Vault BACKLOG #5580: the oracle reads the headers the engine really sends.

    Drives the engine's own ``_step_up_refusal`` and reads the headers off the exception it
    returns, so a renamed header reds this test whether or not the literal moved."""
    from messagefoundry.api import security

    class _Auth:
        async def session_steps_up_at_idp(self, _token: str | None) -> bool:
            return False

    window = await security._step_up_refusal(_Auth(), "t")  # type: ignore[arg-type]
    bound = await security._step_up_refusal(_Auth(), "t", "purge")  # type: ignore[arg-type]
    assert window.status_code == bound.status_code == 403
    assert is_step_up_challenge(403, httpx.Headers(window.headers or {}))
    assert is_step_up_challenge(403, httpx.Headers(bound.headers or {}))
    assert (bound.headers or {}).get(STEP_UP_ACTION_HEADER) == "purge"
    assert STEP_UP_REQUIRED_HEADER in (window.headers or {})


def test_a_step_up_403_to_the_low_privilege_caller_is_not_a_refusal() -> None:
    """Vault BACKLOG #5580. The permission check runs before every step-up gate, so a 403 that asks
    for a step-up means RBAC let the caller through. The BFLA oracle must score it as a finding."""
    plain = httpx.Headers({})
    window = httpx.Headers({"x-step-up-required": "1"})
    bound = httpx.Headers({STEP_UP_REQUIRED_HEADER: "1", STEP_UP_ACTION_HEADER: "purge"})
    mfa = httpx.Headers({"X-MFA-Required": "1"})

    assert is_step_up_challenge(403, plain) is False
    assert is_step_up_challenge(403, window) is True
    assert is_step_up_challenge(403, bound) is True
    # MFA sits ABOVE the permission loop, so its 403 says nothing about RBAC.
    assert is_step_up_challenge(403, mfa) is False
    # Only a 403 is a step-up challenge; a 401 with a stray header is still a refusal.
    assert is_step_up_challenge(401, window) is False

    assert is_bfla_refused(403, False) is True
    assert is_bfla_refused(403, True) is False
    assert is_bfla_refused(404, False) is False


def _step_up_transport(row_path: str) -> httpx.MockTransport:
    """A target whose ``row_path`` answers a step-up 403, as an RBAC bypass on a step-up route would,
    and whose preflight route answers 200 so the write pass keeps its session."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == row_path:
            return httpx.Response(
                403,
                headers={STEP_UP_REQUIRED_HEADER: "1", STEP_UP_ACTION_HEADER: "purge"},
            )
        return httpx.Response(200)

    return httpx.MockTransport(handler)


async def test_the_bfla_passes_flag_a_step_up_403_as_a_violation() -> None:
    """Vault BACKLOG #5580, driven through the shipped probe functions of both BFLA passes.

    Before the fix both passes kept the status code only, so this 403 was scored as refused and
    an RBAC bypass on an action-bound step-up route passed with no finding."""
    row = route_gates.RouteRow(
        method="POST",
        path="/messages/purge",
        permissions=("messages:purge",),
        gates=("require_step_up_action",),
        kind=route_gates.KIND_GATED,
        action="purge",
    )
    async with httpx.AsyncClient(
        base_url="http://dast.test", transport=_step_up_transport(row.path)
    ) as client:
        status, challenged = await _bfla_probe(client, "GET", row.path, "viewer-token")
        assert (status, challenged) == (403, True)
        assert is_bfla_refused(status, challenged) is False

        async def _no_relogin(_username: str) -> str:
            raise AssertionError("the session never died, so nothing should re-mint it")

        target = SimpleNamespace(relogin=_no_relogin)
        results, _token = await _write_pass(
            client,
            [row],
            target=target,  # type: ignore[arg-type]
            username="viewer",
            token="viewer-token",
            placeholder=route_gates.PATH_PARAM_PLACEHOLDER,
            max_rebuilds=0,
            rebuilt=[],
        )
    assert results == [(row, 403, True)], results


def test_an_unexplained_unreached_operation_is_a_finding() -> None:
    """The fake-green detector itself. If a wall (MFA, step-up, a limiter) silently re-arms, reach
    collapses and unreached-unexplained goes positive — that must red the run, not be absorbed. An
    operation may only become unreachable by being written into the allow-list WITH a reason."""
    policy = _policy()
    receipt = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 3,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    code, errors = evaluate(receipt, policy)
    assert code == 1
    assert any("unreachable_allowlist" in line for line in errors), errors
    assert all(entry.get("reason") for entry in policy["unreachable_allowlist"]), (
        "every unreachable_allowlist entry must carry a reason; an unexplained exemption is how a "
        "shrinking scan becomes invisible"
    )


def test_a_newly_ungated_route_reds_the_run() -> None:
    """Drive the shipped ``evaluate()`` with an ungated set that gained a route it should not have."""
    policy = _policy()
    receipt = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        # Declared public with a reason, so only the set check can catch it: the route is public
        # but missing from the reviewed allow-list.
        "ungated_routes": [
            *_declared_public(policy),
            {
                "method": "GET",
                "path": "/messages",
                "kind": route_gates.KIND_PUBLIC,
                "declaration": "synthetic reason",
            },
        ],
        "findings": [],
    }
    code, errors = evaluate(receipt, policy)
    assert code == 1
    assert any("/messages" in line for line in errors), errors


@pytest.mark.parametrize(
    "row_change",
    [{"kind": route_gates.KIND_REFUSED}, {"declaration": None}, {"kind": None}],
    ids=["refused", "no-reason", "no-kind"],
)
def test_an_allow_listed_route_that_is_not_declared_public_reds_the_run(
    row_change: dict[str, Any],
) -> None:
    """Vault BACKLOG #2846. The (method, path) set alone cannot tell a route public by design from
    one the engine refuses to every caller, so ``evaluate()`` reads each row's kind and reason too.
    Each case passed ``evaluate()`` before #2846."""
    policy = _policy()
    rows = _declared_public(policy)
    clean: dict[str, Any] = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": rows,
        "findings": [],
    }
    # The control: the same receipt with every row declared public passes, so the red below comes
    # from the one changed row and not from the helper or the receipt.
    assert evaluate(clean, policy) == (0, [])
    changed = {**rows[0], **row_change}
    code, errors = evaluate({**clean, "ungated_routes": [changed, *rows[1:]]}, policy)
    assert code == 1, errors
    assert any("not declared public" in line and changed["path"] in line for line in errors), errors


def _ws_row(**fields: Any) -> dict[str, Any]:
    return {"method": route_gates.WS_METHOD, "path": "/ws/planted", **fields}


_GATES = ["authorize_ws"]
_PERMS = ["monitoring:read"]


def _passing_ws_rows() -> list[dict[str, Any]]:
    """One WebSocket row that passes, so a hand-built receipt meets ``min_websocket_rows``."""
    return [
        _ws_row(
            kind=route_gates.KIND_IN_BODY, declaration=_REASON, gates=_GATES, permissions=_PERMS
        )
    ]


@pytest.mark.parametrize(
    ("row", "reds"),
    [
        pytest.param(_ws_row(kind=route_gates.KIND_REFUSED, declaration=None), True, id="refused"),
        pytest.param(
            _ws_row(kind=route_gates.KIND_OUTSIDE, declaration=None), True, id="outside-no-reason"
        ),
        pytest.param(
            _ws_row(kind=route_gates.KIND_PUBLIC, declaration=None), True, id="public-no-reason"
        ),
        pytest.param(
            _ws_row(kind=route_gates.KIND_IN_BODY, declaration=_REASON, gates=[]),
            True,
            id="in-body-no-gate",
        ),
        pytest.param(
            _ws_row(kind=route_gates.KIND_OUTSIDE, declaration=_REASON, gates=[]),
            True,
            id="outside-no-gate",
        ),
        pytest.param(_ws_row(kind=None, declaration=_REASON, gates=_GATES), True, id="no-kind"),
        # Engine PR 2390 note 5: a gate found that demands no Permission does not vouch for it.
        pytest.param(
            _ws_row(kind=route_gates.KIND_IN_BODY, declaration=_REASON, gates=_GATES),
            True,
            id="in-body-no-permission-field",
        ),
        pytest.param(
            _ws_row(
                kind=route_gates.KIND_IN_BODY, declaration=_REASON, gates=_GATES, permissions=[]
            ),
            True,
            id="in-body-no-permission",
        ),
        # The shape the receipt wrote before #2955: method and path only.
        pytest.param(_ws_row(), True, id="older-receipt"),
        pytest.param(
            _ws_row(kind=route_gates.KIND_GATED, declaration=None, permissions=_PERMS),
            False,
            id="gated",
        ),
        pytest.param(
            _ws_row(kind=route_gates.KIND_GATED, declaration=None, permissions=[]),
            True,
            id="gated-no-permission",
        ),
        pytest.param(
            _ws_row(
                kind=route_gates.KIND_IN_BODY, declaration=_REASON, gates=_GATES, permissions=_PERMS
            ),
            False,
            id="in-body",
        ),
        pytest.param(
            _ws_row(kind=route_gates.KIND_PUBLIC, declaration=_REASON), False, id="public"
        ),
        pytest.param(
            _ws_row(
                kind=route_gates.KIND_OUTSIDE, declaration=_REASON, gates=_GATES, permissions=_PERMS
            ),
            False,
            id="outside-with-reason",
        ),
    ],
)
def test_a_websocket_row_the_engine_refuses_reds_the_run(row: dict[str, Any], reds: bool) -> None:
    """Vault BACKLOG #2955. The sweep cannot probe a WebSocket over HTTP, so a socket the engine
    refuses to every caller, a dead route, passed unreported: the kind check read HTTP rows only.
    ``evaluate()`` now reads each WebSocket row's kind and reason too. Each red case passed
    ``evaluate()`` before #2955."""
    policy = _policy()
    clean: dict[str, Any] = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    assert evaluate(clean, policy) == (0, [])
    if row.get("kind") == route_gates.KIND_PUBLIC:
        # Allow-listed, so this case reads the kind check alone; the allow-list has its own test.
        policy["public_websocket_allowlist"] = [
            {"method": route_gates.WS_METHOD, "path": "/ws/planted"}
        ]
    receipt = {**clean, "websocket_rows": [row]}
    code, errors = evaluate(receipt, policy)
    (summary,) = [line for line in receipt_lines(receipt, policy, "") if "WebSocket rows" in line]
    if reds:
        assert code == 1, errors
        assert any("WebSocket" in line and "/ws/planted" in line for line in errors), errors
        assert " -- 0/1; NOT: ['WS /ws/planted (" in summary, summary
    else:
        assert (code, errors) == (0, [])
        assert summary.endswith(" -- 1/1"), summary


@pytest.mark.parametrize("listed", [False, True], ids=["not-listed", "listed-and-present"])
def test_the_public_websocket_set_is_pinned_to_the_allow_list(listed: bool) -> None:
    """Engine PR 2390 note 3 (vault BACKLOG #2955). A public socket is the one the engine accepts
    with no gate, so a new one reds the run unless the policy documents it, and a documented one
    that went away reds it too. Before, a public row with a reason passed on the kind check alone."""
    policy = _policy()
    assert policy["public_websocket_allowlist"] == []
    public = _ws_row(kind=route_gates.KIND_PUBLIC, declaration=_REASON)
    receipt: dict[str, Any] = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": [*_passing_ws_rows(), public],
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    if listed:
        policy["public_websocket_allowlist"] = [{"method": "WS", "path": "/ws/planted"}]
        assert evaluate(receipt, policy) == (0, [])
        receipt["websocket_rows"] = _passing_ws_rows()
    code, errors = evaluate(receipt, policy)
    assert code == 1, errors
    expected = "documented but absent: [('WS', '/ws/planted')]" if listed else "Newly public: [("
    assert any("public WebSocket" in line and expected in line for line in errors), errors


def test_a_policy_without_the_public_websocket_allowlist_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = _policy()
    del policy["public_websocket_allowlist"]
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    assert main(["--policy", str(path)]) == 2
    # The refusal must be the policy check's own, not some later failure that also exits 2.
    assert "'public_websocket_allowlist'" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["anonymous_allowlist", "public_websocket_allowlist"])
def test_an_allow_list_that_is_not_a_list_cannot_measure(key: str) -> None:
    """A null allow-list is a bad policy, so evaluate() answers 2, not a crash that exits 1."""
    policy = _policy()
    receipt: dict[str, Any] = {
        "gated_http_rows": 99,
        "route_rows_examined": 105,
        "negative_probes": 198,
        "reached": 46,
        "bfla_probes": 19,
        "websocket_rows": _passing_ws_rows(),
        "write_reached": 61,
        "write_bfla_probes": 43,
        "unreached_unexplained": 0,
        "ungated_routes": _declared_public(policy),
        "findings": [],
    }
    assert evaluate(receipt, policy) == (0, [])  # control: the same receipt passes
    policy[key] = None
    code, errors = evaluate(receipt, policy)
    assert code == 2 and any(key in line and "must be a list" in line for line in errors), errors


@pytest.mark.parametrize(
    "key", ["unreachable_allowlist", "anonymous_allowlist", "public_websocket_allowlist"]
)
def test_a_policy_whose_allow_list_is_not_a_list_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], key: str
) -> None:
    """Read before any sweep runs, so receipt_lines() and the reach check never iterate a null."""
    policy = _policy()
    policy[key] = None
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    assert main(["--policy", str(path)]) == 2
    assert f"{key!r} as NoneType, not a list" in capsys.readouterr().err


async def _planted_undeclared(websocket: WebSocket) -> None:
    """A WebSocket endpoint with no gate and no declaration, so the engine refuses it."""
    await websocket.close()


@authorizes_in_body("synthetic reason: the planted control socket")
async def _planted_in_body(websocket: WebSocket) -> None:
    """The control: a socket declared as authorizing in its own body, which it does."""
    if await authorize_ws(websocket, Permission.MONITORING_READ) is None:
        return
    await websocket.close()


def test_a_planted_undeclared_websocket_route_reds_the_sweep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #2955, end to end. A WebSocket route with no gate and no declaration, planted on
    the sweep's own target app, reds the real sweep. A control socket planted beside it, declared as
    authorizing in its body, is not listed, so the red comes from the declaration and not from the
    planting. This sweep exited 0 before #2955."""
    import scripts.security.dast_auth_sweep as sweep

    real = dast_target

    @asynccontextmanager
    async def _target(**kwargs: Any) -> AsyncIterator[Any]:
        async with real(**kwargs) as target:
            target.app.add_api_websocket_route("/ws/planted", _planted_undeclared)
            target.app.add_api_websocket_route("/ws/planted-control", _planted_in_body)
            yield target

    monkeypatch.setattr(sweep, "dast_target", _target)
    receipt_path = tmp_path / "receipt.json"
    code = main(["--policy", str(_POLICY), "--receipt", str(receipt_path)])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    kinds = {r["path"]: r["kind"] for r in receipt["websocket_rows"]}
    assert kinds.get("/ws/planted") == route_gates.KIND_REFUSED, kinds
    assert kinds.get("/ws/planted-control") == route_gates.KIND_IN_BODY, kinds
    assert websocket_rows_not_declared(receipt) == ["WS /ws/planted (refused)"]
    assert code == 1, f"a sweep with a refused WebSocket route exited {code}"
    # The red must be the WebSocket check's own, not some other finding that happens to fail the run.
    out = capsys.readouterr()
    assert any(
        "WebSocket route(s) refused" in line and "WS /ws/planted (refused)" in line
        for line in out.err.splitlines()
    ), out.err


# =====================================================================================================
# Advisory BY PLACEMENT, not by continue-on-error — the workflow's structural invariants
# =====================================================================================================


def _dast_workflow() -> dict[Any, Any]:
    from tests._workflow_contexts import load_workflow

    # Keyed by ``Any``, not ``str``: PyYAML parses a bare ``on:`` key as the BOOLEAN True (YAML 1.1),
    # so this mapping genuinely has a non-string key.
    return dict(load_workflow("dast.yml"))


def test_the_dast_workflow_has_no_pull_request_trigger() -> None:
    """This is what makes the job structurally incapable of wedging a PR — and therefore what makes it
    safe to leave out of branch protection. A ``pull_request`` arm would create exactly the
    required-but-absent trap docs/CI.md warns about."""
    doc = _dast_workflow()
    # PyYAML parses a bare ``on:`` key as the BOOLEAN True (YAML 1.1), so read both spellings.
    triggers = doc.get(True, doc.get("on"))
    assert isinstance(triggers, dict), triggers
    assert "pull_request" not in triggers, triggers
    assert "pull_request_target" not in triggers, triggers
    assert set(triggers) >= {"schedule", "workflow_dispatch", "push"}, triggers


def test_the_dast_job_can_actually_go_red() -> None:
    """ADVISORY MEANS NOT IN BRANCH PROTECTION. It does not mean ``continue-on-error``: GitHub reports a
    continue-on-error job as SUCCESS, which is a job that CANNOT fail — the measurement-gate lie this
    whole change is organised against."""
    doc = _dast_workflow()
    jobs = doc["jobs"]
    # `dast-ingress` is increment 2's ingress-plane pass (tests/test_dast_ingress_sweep.py). A job
    # added here must be added to this set deliberately, and it is held to the same rule below.
    assert set(jobs) == {"dast-auth", "dast-ingress"}, jobs
    for job in jobs.values():
        assert "continue-on-error" not in job, job
        for step in job["steps"]:
            assert "continue-on-error" not in step, step
            run = step.get("run", "")
            assert "|| true" not in run, step
            assert "--exit-zero" not in run, step
            assert "|| exit 0" not in run, step


def test_the_dast_job_name_collides_with_no_other_workflow_job() -> None:
    """JOB-NAME COLLISION IS THE SILENT KILLER HERE. ``tests/_workflow_contexts.py`` keys reportable
    jobs by DECLARED NAME across ALL workflow files and expands an Actions expression to a ``.+``
    wildcard, so a colliding or templated name would silently re-map an existing REQUIRED context onto
    this advisory job."""
    from tests._workflow_contexts import WORKFLOWS, context_of, jobs_of

    name = _dast_workflow()["jobs"]["dast-auth"]["name"]
    assert "${{" not in name, f"a templated job name resolves as a wildcard context: {name!r}"

    elsewhere = [
        (path.name, key)
        for path in sorted(WORKFLOWS.glob("*.yml"))
        if path.name != "dast.yml"
        for key, job in jobs_of(path.name).items()
        if context_of(key, job) == name
    ]
    assert not elsewhere, f"the DAST job name {name!r} is already declared by {elsewhere}"


def test_the_dast_job_adds_no_required_context() -> None:
    """A new workflow file adds ZERO contexts to the canonical required set. If this ever fails, either
    the job was promoted without the branch-protection change, or the canonical list drifted."""
    from tests._workflow_contexts import required_contexts

    contexts = required_contexts()
    name = _dast_workflow()["jobs"]["dast-auth"]["name"]
    assert name not in contexts, (
        f"{name!r} is in .github/required-contexts.txt but its workflow has no pull_request trigger, "
        "so it can never report on a PR — that is the required-but-absent trap."
    )
    assert "dast" not in " ".join(contexts).lower()


def test_the_dast_job_installs_no_scanner() -> None:
    """The whole design rests on adding no dependency: the sweep runs on uvicorn + httpx, which are BASE
    runtime deps. An inline scanner install here would also trip
    ``tests/test_ci_venv_pinning.py::test_no_moved_tool_is_reinstalled_inline``."""
    runs = " ".join(
        step.get("run", "") for step in _dast_workflow()["jobs"]["dast-auth"]["steps"]
    ).lower()
    for tool in (
        "bandit",
        "pip-audit",
        "zizmor",
        "mutmut",
        "diff-cover",
        "pytest-cov",
        "schemathesis",
    ):
        assert f"install {tool}" not in runs, tool
        assert f"add {tool}" not in runs, tool


def test_the_canary_step_runs_before_the_real_scan() -> None:
    """A green DAST run whose canary was not proven THAT SAME RUN is not evidence of anything, so the
    canary must gate the scan rather than follow it."""
    steps = _dast_workflow()["jobs"]["dast-auth"]["steps"]
    # Located by what each step RUNS, not by its name: the canary step's own name mentions the sweep,
    # so a name match would have identified the wrong step (and did, the first time this was written).
    runs = [str(step.get("run", "")) for step in steps]
    canary = next(i for i, run in enumerate(runs) if "--canary" in run)
    scan = next(
        i for i, run in enumerate(runs) if "dast_auth_sweep.py" in run and "--canary" not in run
    )
    assert canary < scan, [str(step.get("name", "")) for step in steps]
    canary_run = runs[canary]
    assert "--canary" in canary_run
    for name in ("open-auth", "bfla"):
        assert name in canary_run, f"the canary step no longer runs the {name} canary"
    assert "::error::" in canary_run, (
        "a canary outcome that does not demonstrate detection must be a hard, annotated failure — "
        "that outcome means the sweep is blind or could not measure, which is worse than a finding"
    )


def test_the_canary_step_demands_exit_code_1_specifically() -> None:
    """THE CANARY GATE MUST TEST THE EXACT CODE, and this asserts the shipped shell does.

    A canary run can never exit 0 — ``evaluate()`` turns a below-floor canary into 2 (could not
    measure) and an above-floor one into 1 (findings), and every counted finding is appended to the
    findings list, so there is no path to a clean canary. An earlier revision of the step therefore
    read ``if <the sweep succeeded>; then <fail>; fi``, which is DEAD CODE guarding a shape that cannot
    occur — while silently accepting exit 2, the shape a NEUTERED canary actually produces, as proof of
    detection. That is the "detector guarding a shape that cannot occur" failure this whole change is
    organised against, so the fix is pinned here rather than left to review.
    """
    runs = [str(step.get("run", "")) for step in _dast_workflow()["jobs"]["dast-auth"]["steps"]]
    canary_run = next(run for run in runs if "--canary" in run)

    assert "-ne 1" in canary_run, (
        "the canary step no longer compares the exit code against 1 specifically. Any 'non-zero means "
        "detected' form accepts exit 2 (could not measure) and a crash as proof of detection, and its "
        "exit-0 branch is unreachable dead code."
    )
    assert "rc=" in canary_run, (
        "the canary step must CAPTURE the exit code to compare it; an `if <command>` condition can "
        "only distinguish zero from non-zero"
    )
    # The receipt is the canary's other half of the evidence. main() returns before writing one when
    # the sweep stopped early, and `if-no-files-found: error` on the upload fires only when EVERY glob
    # is empty — so a missing canary receipt would otherwise ride along invisibly beside the real one.
    # A receipt alone proves nothing: a finished run that could not measure writes one and exits 2.
    assert 'canary-$c.json" ]' in canary_run or 'canary-$c.json" ];' in canary_run, (
        "the canary step does not verify that the canary wrote its receipt"
    )


def test_the_canary_comment_does_not_say_every_fail_closed_path_writes_no_receipt() -> None:
    """BACKLOG #8278: the canary comment said the runner returns before writing a receipt on the
    fail-closed paths, but a finished run that cannot measure writes one and exits 2. Only the
    withdrawn claim is pinned, not new wording."""
    text = (_REPO / ".github" / "workflows" / "dast.yml").read_text(encoding="utf-8")
    flat = " ".join(line.strip().lstrip("#").strip() for line in text.splitlines()).lower()
    # Positive control: the flattening reads a comment sentence that wraps across two lines. This
    # long-standing one wraps in the same comment block.
    assert (
        "an earlier revision of this step tested `if <the sweep succeeded>`, which is dead code"
        in (flat)
    )
    assert "on the fail-closed paths the runner returns before writing one" not in flat


async def _unparseable_request_head(port: int) -> str:
    import asyncio
    import contextlib

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(b"NOT A REQUEST LINE\r\n\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), 10.0)
    finally:
        writer.close()
        # The server closes after its 400; a reset here must not replace the real failure.
        with contextlib.suppress(ConnectionError):
            await writer.wait_closed()
    return raw.partition(b"\r\n\r\n")[0].decode("latin-1").lower() + "\r\n"


async def test_the_target_serves_the_floored_protocols_serve_ships() -> None:
    """BACKLOG #1120: the target must answer below the app the way ``serve`` does: uvicorn's own 400
    for an unparseable request carries ``nosniff`` and no ``Server`` banner. The control is plain
    uvicorn over the same probe, which shows both the other way round."""
    import asyncio
    import socket
    from urllib.parse import urlsplit

    import uvicorn

    async def _app(scope: Any, receive: Any, send: Any) -> None:
        raise AssertionError("an unparseable request never reaches the app")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    plain = uvicorn.Server(uvicorn.Config(_app, lifespan="off", log_config=None))
    task = asyncio.create_task(plain.serve(sockets=[sock]))
    try:
        for _ in range(500):
            if plain.started or task.done():
                break
            await asyncio.sleep(0.01)
        assert plain.started, "the control uvicorn did not start"
        control = await _unparseable_request_head(int(sock.getsockname()[1]))
    finally:
        plain.should_exit = True
        await asyncio.wait_for(task, 10.0)
        sock.close()
    assert control.startswith("http/1.1 400"), control
    assert "\r\nx-content-type-options:" not in control, f"the probe cannot see absence: {control}"
    assert "\r\nserver: uvicorn\r\n" in control, f"the probe cannot see a banner: {control}"

    async with dast_target() as target:
        port = urlsplit(target.base_url).port
        assert port is not None
        head = await _unparseable_request_head(port)
    assert head.startswith("http/1.1 400"), head
    assert "\r\nx-content-type-options: nosniff\r\n" in head, head
    assert "\r\nserver:" not in head, (
        "serve drops the Server banner (WP-L3-07); the target must too"
    )
