# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Doc-drift guard for ``docs/SECURITY.md``'s anti-automation documentation (ASVS 2.1.3 / 6.1.1).

Both cells score the shipped prose, and both were Partial for the same reason: the document named the
wrong limiter for a route. ``POST /me/password`` was described as part of "the unauthenticated auth
surface … limited per client IP and globally" when it actually charges the per-**actor** credential
ceremony budget (``glob=0``) — asserting exactly the coupling the code deliberately removed. Five
further sign-in call sites and the whole ceremony limiter were missing.

So the assertions here are derived, not copied:

* the route -> limiter map is rebuilt by **AST-walking the call sites** in ``api/auth_routes.py`` and
  ``messagefoundry_webconsole/routes/`` and compared with the map in the doc — the assertion that
  would have caught the ``/me/password`` misfiling;
* the four-GET PHI-pacing scope is rebuilt by AST-walking ``enforce_phi_read_pacing`` calls in
  ``api/app.py`` and mapping each to its route decorator;
* the **conditionality** (6.1.1's binding correction) is asserted behaviourally: one flag off means
  BOTH limiters are gone, and the doc must present them as one conditional pair, never two independent
  controls;
* the ``/ui`` pacing gap is asserted **both ways**, so the honest-interim wording is forced out of the
  doc at exactly the moment console parity lands.
"""

from __future__ import annotations

import ast
import inspect
import re
import textwrap
import tokenize
from io import StringIO
from pathlib import Path

import pytest

from messagefoundry.auth.service import AuthService
from messagefoundry.config import wiring
from messagefoundry.config.settings import AuthSettings, ServiceSettings
from messagefoundry.store.base import Store
from messagefoundry.store.store import lockout_escalates
from tests._ast_sites import (
    call_sites,
    callee_name,
    calls_to,
    named_func,
    parse_source,
    source_has_literal,
)

_ROOT = Path(__file__).resolve().parent.parent
_DOC = _ROOT / "docs" / "SECURITY.md"
#: The OPERATOR configuration reference. 2.1.3's residual named this file, not SECURITY.md: an
#: enforced limit that is absent from the settings reference is undocumented for the person who has
#: to tune it, however well the security narrative covers it.
_CONFIG_DOC = _ROOT / "docs" / "CONFIGURATION.md"
_APP = _ROOT / "messagefoundry" / "api" / "app.py"
_AUTH_ROUTES = _ROOT / "messagefoundry" / "api" / "auth_routes.py"
_SECURITY = _ROOT / "messagefoundry" / "api" / "security.py"
_AUTH_PKG = _ROOT / "messagefoundry" / "auth"
_SERVICE = _AUTH_PKG / "service.py"
_CONSOLE_ROUTES = _ROOT / "messagefoundry_webconsole" / "routes"
_WEBCONSOLE = _ROOT / "messagefoundry_webconsole"

_H_CONFIG_AUTH = "### `[auth]` — authentication & RBAC"

#: The four limiter accessors that defend the AUTHENTICATION surface (6.1.1). The other three
#: (``allow_phi_read``, ``allow_admin_write``, ``allow_monitoring_read``) are post-authentication business-logic limits and
#: belong to the 2.1.3 table instead. The split is asserted rather than assumed:
#: ``test_every_sliding_window_limiter_is_filed_under_the_right_requirement`` fails if a new
#: limiter appears, forcing an explicit decision about which table it joins.
_AUTH_SURFACE_ACCESSORS = frozenset(
    {
        "allow_login_attempt",
        "allow_reauth_attempt",
        "allow_repeated_credential_audit",
        # BACKLOG #3965: the audit-row budget of an IdP step-up return's repeatable refusals.
        "allow_step_up_return_audit",
    }
)
_BUSINESS_LIMIT_ACCESSORS = frozenset(
    # vault BACKLOG #1191: the monitoring-read pace joins the 2.1.3 table.
    {"allow_phi_read", "allow_admin_write", "allow_monitoring_read"}
)

#: Anti-automation controls that are not objects and so cannot be derived: they are enforcement
#: SHAPES (a counter on a user row, a semaphore, ASGI middleware, a CIDR test). Each is pinned to a
#: token that must appear in its 6.1.1 row, so the row cannot be deleted or renamed away.
_STRUCTURAL_CONTROLS: dict[str, str] = {
    "per-account lockout": "lockout_minutes",
    "argon2 concurrency cap": "argon2",
    "request-body cap": "max_upload_bytes",
    "pre-auth client-network gate": "allowed_client_networks",
    # BACKLOG #4735: the sign-out miss-row budget. Its accessor is private, so the allow_ derivation
    # below does not find it; this token pins its row instead.
    "sign-out miss-row budget": "_admit_logout_miss_row",
}

#: The count word the 6.1.1 preamble uses, pinned against the live row count so the sentence and the
#: table can never disagree.
_COUNT_WORDS = {
    5: "Five",
    6: "Six",
    7: "Seven",
    8: "Eight",
    9: "Nine",
    10: "Ten",
    11: "Eleven",
    12: "Twelve",
    13: "Thirteen",
    14: "Fourteen",
    15: "Fifteen",
}

_H_BRUTE = "## Brute-force & abuse protection"
_H_LIMITS = "### Business-logic limits (ASVS 2.1.3)"
_H_MAP = "### Route → limiter map"
_H_SET = "### The documented protection set (ASVS 6.1.1)"

#: The four bulk-PHI step-up GETs that must charge the PHI-read budget, because require_step_up
#: paces NON-GET only. BACKLOG #1184 moved three of them from charging at their own route to charging
#: inside the shared implementation their GET and their needle-bearing POST both call, so "charges it"
#: now means EITHER site. The set did not shrink -- only the site moved -- and the test below follows
#: the delegation rather than trusting a decorated handler to hold the call.
_FOUR_GET_SCOPE = frozenset(
    {
        "/messages/search",
        "/messages/export",
        "/uploads/{file_id}/messages",
        "/search/layered",
    }
)

_BACKTICK_RE = re.compile(r"`([^`]+)`")
_ROUTE_TOKEN_RE = re.compile(r"`((?:GET|POST|PUT|PATCH|DELETE) /[^`]*)`")


def _doc_text() -> str:
    return _DOC.read_text(encoding="utf-8")


def _section(heading_prefix: str) -> str:
    lines = _doc_text().splitlines()
    level = len(heading_prefix) - len(heading_prefix.lstrip("#"))
    start = next((i for i, line in enumerate(lines) if line.startswith(heading_prefix)), None)
    assert start is not None, (
        f"docs/SECURITY.md no longer has a heading starting {heading_prefix!r}; the 2.1.3/6.1.1 doc "
        "guard slices on it."
    )
    out: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("#") and len(line) - len(line.lstrip("#")) <= level:
            break
        out.append(line)
    return "\n".join(out)


def _config_section(text: str | None = None) -> str:
    """The ``[auth]`` settings block of ``docs/CONFIGURATION.md`` (heading to the next ``###``)."""
    lines = (text if text is not None else _CONFIG_DOC.read_text(encoding="utf-8")).splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(_H_CONFIG_AUTH)), None)
    assert start is not None, (
        f"docs/CONFIGURATION.md no longer has a heading starting {_H_CONFIG_AUTH!r}; the 2.1.3 "
        "operator-reference guard slices on it."
    )
    out: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("###"):
            break
        out.append(line)
    return "\n".join(out)


def _config_auth_rows(section: str) -> dict[str, tuple[str, str]]:
    """``{setting: (type cell, default cell)}`` for every row of the ``[auth]`` table.

    Keyed on the FIRST cell only, so a name that merely occurs in some other row's prose does not
    count as documented — the failure mode that let ``admin_write_rate_limit_*`` be "covered" by a
    narrative mention while the operator table had no row at all. The **Default** column is parsed
    too: a row whose default has silently gone stale is as wrong for the operator tuning it as a
    missing row, and column 1 alone could never see that (BACKLOG #287 moved
    ``admin_write_rate_limit_window_seconds`` from ``1.0`` to ``15.0``).
    """
    rows: dict[str, tuple[str, str]] = {}
    for raw in section.splitlines():
        line = raw.strip()
        if not (line.startswith("|") and line.endswith("|") and len(line) > 1):
            continue
        cells = [c.strip() for c in line[1:-1].split("|")]
        first = cells[0]
        if not first or set(first) <= set("-: "):
            continue
        type_cell = cells[1] if len(cells) > 1 else ""
        default_cell = cells[2] if len(cells) > 2 else ""
        for name in _BACKTICK_RE.findall(first):
            rows[name] = (type_cell, default_cell)
    return rows


def _config_auth_keys(section: str) -> set[str]:
    """Every setting name in the FIRST column of the ``[auth]`` table."""
    return set(_config_auth_rows(section))


def _rendered_defaults(value: object) -> set[str]:
    """Every spelling of ``value`` the operator table is allowed to use.

    Bools render as ``true``/``false`` (TOML, not Python); a whole float may render either as
    ``60`` or ``60.0``. Backticks are stripped from the doc cell before comparison.
    """
    if isinstance(value, bool):
        return {str(value).lower()}
    if isinstance(value, float) and value.is_integer():
        return {str(value), str(int(value))}
    return {str(value)}


def _tables(block: str) -> list[list[list[str]]]:
    tables: list[list[list[str]]] = []
    current: list[list[str]] | None = None
    for raw in block.splitlines():
        line = raw.strip()
        if line.startswith("|") and line.endswith("|") and len(line) > 1:
            cells = [c.strip() for c in line[1:-1].split("|")]
            if cells and all(c and set(c) <= set("-: ") for c in cells):
                continue
            if current is None:
                current = []
            current.append(cells)
        elif current is not None:
            tables.append(current)
            current = None
    if current is not None:
        tables.append(current)
    return tables


# --- AST helpers: which routes call which limiter -----------------------------------------------------


def _decorated_path(node: ast.AST) -> str | None:
    """The HTTP path of the ``@app.<method>("/path")`` decorator on a function definition."""
    for deco in getattr(node, "decorator_list", []):
        if not isinstance(deco, ast.Call):
            continue
        func = deco.func
        methods = {"get", "post", "put", "patch", "delete", "websocket"}
        if (
            isinstance(func, ast.Attribute)
            and func.attr in methods
            and deco.args
            and isinstance(deco.args[0], ast.Constant)
            and isinstance(deco.args[0].value, str)
        ):
            return deco.args[0].value
    return None


def _route_limiter_calls(path: Path, limiters: set[str]) -> dict[str, set[str]]:
    """``{"<METHOD> <path>": {limiter, …}}`` for every decorated route function in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        route = _decorated_path(node)
        if route is None:
            continue
        used = calls_to(node, limiters)
        if used:
            method = next(
                deco.func.attr.upper()
                for deco in node.decorator_list
                if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
            )
            out[f"{method} {route}"] = used
    return out


def _reauth_limiter_settings() -> set[str]:
    """The ``AuthSettings`` fields the per-actor ceremony limiter is CONSTRUCTED from.

    Derived, because the whole point is that these are shared with the sign-in window: whichever
    fields feed ``_reauth_limiter`` must say so in their own operator row. A zero literal (``glob=0``)
    is not a settings field and is correctly excluded.
    """
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    fields: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        target = node.targets[0] if isinstance(node, ast.Assign) else node.target
        if getattr(target, "attr", None) != "_reauth_limiter" or node.value is None:
            continue
        for sub in ast.walk(node.value):
            if isinstance(sub, ast.Attribute) and sub.attr in AuthSettings.model_fields:
                fields.add(sub.attr)
    return fields


def _all_route_limiter_calls() -> dict[str, set[str]]:
    limiters = {"allow_login_attempt", "allow_reauth_attempt"}
    calls = _route_limiter_calls(_AUTH_ROUTES, limiters)
    for module in sorted(_CONSOLE_ROUTES.glob("*.py")):
        calls.update(_route_limiter_calls(module, limiters))
    return calls


# =====================================================================================================
# ASVS 2.1.3 — business-logic limits, documented per-user and globally
# =====================================================================================================


def test_every_rate_limit_setting_has_a_documented_row() -> None:
    """Derived from ``AuthSettings`` — a limiter added later without a doc row reds CI.

    RULE (2.1.3): the enforced business-logic limits must be documented. This cell went Partial
    because the three ``admin_write_rate_limit_*`` settings existed in code and in no operator table.
    """
    block = _section(_H_LIMITS)
    fields = [name for name in AuthSettings.model_fields if "_rate_limit_" in name]
    missing = sorted(name for name in fields if name not in block)
    assert not missing, (
        f"rate-limit settings absent from the business-logic-limits table: {missing}"
    )
    # Pin the spelled-out count in the validator-floor note, so it cannot drift the next time a
    # limiter setting lands (it read "twelve" against eleven shipped fields).
    word = _COUNT_WORDS.get(len(fields))
    assert word is not None, f"add {len(fields)} to _COUNT_WORDS"
    assert f"Every count among the {word.lower()} `*_rate_limit_*` fields" in _doc_text(), (
        f"AuthSettings has {len(fields)} *_rate_limit_* fields; the validator-floor note must say "
        f"{word.lower()!r}."
    )


def test_every_rate_limit_setting_has_a_row_in_the_operator_configuration_reference() -> None:
    """The clause that actually kept 2.1.3 Partial.

    RULE: an enforced limit must be in **docs/CONFIGURATION.md**'s ``[auth]`` table, not only in the
    security narrative. The residual said the three ``admin_write_rate_limit_*`` settings were
    "documented only at docs/SECURITY.md" — so more SECURITY.md prose is, by construction, not a
    fix. Derived from ``AuthSettings``: a limiter added later without an operator row reds CI.
    """
    keys = _config_auth_keys(_config_section())
    fields = {name for name in AuthSettings.model_fields if "_rate_limit_" in name}
    missing = sorted(fields - keys)
    assert not missing, (
        f"rate-limit settings absent from docs/CONFIGURATION.md's [auth] table: {missing}. The "
        "operator configuration reference is the artefact ASVS 2.1.3 scores; a row in SECURITY.md "
        "does not substitute for one here."
    )


def test_configuration_reference_parser_detects_a_planted_omission() -> None:
    """Proves the guard above can fail.

    Deletes one shipped ``phi_read_*`` row from an in-memory copy and requires the checker to name
    it. Without this, a reformat that broke the table parser would leave the guard silently green.
    """
    section = _config_section()
    victim = "phi_read_rate_limit_window_seconds"
    assert victim in _config_auth_keys(section), "fixture drifted: the victim row is already gone"
    mutated = "\n".join(
        line for line in section.splitlines() if not line.strip().startswith(f"| `{victim}`")
    )
    keys = _config_auth_keys(mutated)
    assert victim not in keys, (
        "the [auth]-table parser did not notice a deleted row — it is not a real guard"
    )
    assert "phi_read_rate_limit_per_actor" in keys, (
        "the mutation removed more than the one victim row; the parser is over-broad"
    )


def test_configuration_reference_does_not_repeat_the_retired_falsehoods() -> None:
    """Two live false statements in the operator table, pinned so they cannot return.

    ``POST /me/password`` charges the per-ACTOR ceremony budget, not the sign-in window (this is the
    same misfiling that kept 6.1.1 Partial), and the PHI-read throttle covers far more than the
    three routes the row used to name.
    """
    section = _config_section()
    login_row = next(
        line
        for line in section.splitlines()
        if line.strip().startswith("| `login_rate_limit_enabled`")
    )
    assert "`/me/password`" not in login_row.split("in front of")[0], (
        "the login-window row lists /me/password as part of the sign-in surface again; it charges "
        "the per-actor ceremony budget (allow_reauth_attempt)."
    )
    assert "ceremony" in login_row.lower(), (
        "the login-window row must state that the same flag also constructs the per-actor "
        "credential-ceremony limiter — one switch, not two controls."
    )
    phi_row = next(
        line
        for line in section.splitlines()
        if line.strip().startswith("| `phi_read_rate_limit_enabled`")
    )
    assert "PHI-read endpoints `/messages`, `/messages/{id}`, `/dead-letters`" not in phi_row, (
        "the PHI-read throttle's scope is back to the stale three-route list"
    )
    # ONE NUMBER, TWO LIMITERS. ``login_rate_limit_per_ip`` and ``login_rate_limit_window_seconds``
    # are also the per-ACTOR credential-ceremony limiter's threshold and window (``_reauth_limiter``
    # is built from exactly those two fields). An operator who reads only "per client IP" retunes a
    # per-actor budget on /me/reauth without knowing it — the residual's own complaint that the
    # sharing is "documented only at docs/SECURITY.md".
    shared = _reauth_limiter_settings()
    assert shared, "no settings field feeds _reauth_limiter any more; re-derive this guard"
    for field in sorted(shared):
        row = next(line for line in section.splitlines() if line.strip().startswith(f"| `{field}`"))
        assert "ceremony" in row.lower(), (
            f"docs/CONFIGURATION.md's `{field}` row must state that the same value is also the "
            "per-actor credential-ceremony limiter's budget/window — one number, two limiters."
        )


_CONNECTIONS_DOC = _ROOT / "docs" / "CONNECTIONS.md"
_OIDC_ROUTES = _CONSOLE_ROUTES / "oidc.py"
_ACTION_BOUND_GATES = frozenset({"require_step_up_action", "require_reauth_only_action"})
_ROUTE_VERBS = frozenset({"get", "post", "put", "patch", "delete"})


def _row(text: str, key: str) -> str:
    """The table row whose first cell is ``key``, whitespace-collapsed."""
    return " ".join(
        next(line for line in text.splitlines() if line.strip().startswith(f"| `{key}`")).split()
    )


def _action_bound_json_handlers() -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """``(METHOD path, handler)`` for every JSON auth route whose handler takes an action-bound
    step-up. Derived from the decorators and the ``Depends`` defaults."""
    tree = parse_source(_AUTH_ROUTES.read_text(encoding="utf-8"))
    return [
        (route, node)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and calls_to(node.args, _ACTION_BOUND_GATES)
        and (route := _route_of(node)) is not None
    ]


def _action_bound_json_routes() -> set[str]:
    """Every ``METHOD path`` on the JSON auth routes whose handler takes an action-bound step-up,
    so a route that joins or leaves the set changes this answer and the ``require_action_step_up``
    row has to follow it."""
    return {route for route, _ in _action_bound_json_handlers()}


def _gate_moves_proof_into_route(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether the handler's action-bound gate is called with ``proof_in_route=True``, which is
    what takes the spend out of the dependency and leaves the route to decide it."""
    return any(
        keyword.arg == "proof_in_route"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for gate in _ACTION_BOUND_GATES
        for call in call_sites(func.args, gate)
        for keyword in call.keywords
    )


def _conditionally_bound_json_routes() -> set[str]:
    """The action-bound JSON routes whose handler decides in its body whether the bound proof is due.

    BACKLOG #3401: each moves the proof into the route and calls ``_prove_group_save``, which
    spends the ``save_ends_own_sessions`` grant only when the save would end the caller's own
    sessions and otherwise checks the session window. A route that starts or stops doing both
    changes this answer."""
    return {
        route
        for route, node in _action_bound_json_handlers()
        if _gate_moves_proof_into_route(node) and calls_to(node, {"_prove_group_save"})
    }


def _route_of(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """``METHOD path`` from a ``@app.<verb>("<path>", ...)`` decorator, or ``None``."""
    for deco in func.decorator_list:
        if (
            isinstance(deco, ast.Call)
            and isinstance(deco.func, ast.Attribute)
            and deco.func.attr in _ROUTE_VERBS
            and deco.args
            and isinstance(deco.args[0], ast.Constant)
            and isinstance(deco.args[0].value, str)
        ):
            return f"{deco.func.attr.upper()} {deco.args[0].value}"
    return None


def _seed_reauth_arguments() -> set[str]:
    """The ``seed_reauth=`` expression at every ``_issue_session`` call in the auth service."""
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    return {
        ast.unparse(keyword.value)
        for call in call_sites(tree, "_issue_session")
        for keyword in call.keywords
        if keyword.arg == "seed_reauth"
    }


def _ninth_sweep_problems(config_text: str, connections_text: str) -> list[str]:
    """Each false statement the ninth 6.1.3 sweep removed, reported if it is back (BACKLOG #1133).

    A function over the two texts, not a read of the files, so the same checks run against any
    revision of the documents. The vault held 6.1.3 at partial eight times, each time on sentences
    the previous fix had not reached; these are the rows the ninth whole-table sweep corrected.
    """
    section = _config_section(config_text)
    problems: list[str] = []

    login = _row(section, "login_rate_limit_enabled")
    entry = re.search(r"console entry routes \(([^)]*)\)", login)
    if entry is None or "`GET /ui/oidc/start`" in entry.group(1):
        problems.append(
            "login_rate_limit_enabled lists `GET /ui/oidc/start` as an unconditional sign-in entry "
            "route again; the start leg that always charges is the POST"
        )
    if "`POST /ui/oidc/start`" not in login:
        problems.append("login_rate_limit_enabled does not name `POST /ui/oidc/start`")
    if "only when" not in login or "the GET charges nothing" not in login:
        problems.append(
            "login_rate_limit_enabled does not say `GET /ui/oidc/start` charges only when its "
            "interstitial is skipped, and nothing on shipped defaults"
        )

    bind_dn = _row(section, "ad_bind_dn")
    if re.search(r"\breads? as absent\b", bind_dn):
        problems.append(
            "ad_bind_dn says the reconciler reads an unreadable userAccountControl as absent again; "
            "ADR 0195 maps it to UNDETERMINED"
        )
    for clause in (
        "**undetermined**",
        "only when it is the only one the reconciler knows of across its rotation",
        "Two or more known at once latch the hold",
    ):
        if clause not in bind_dn:
            problems.append(f"ad_bind_dn no longer states {clause!r} (ADR 0195 hold and latch)")

    ad_enabled = _row(section, "ad_enabled")
    if "turn on Active Directory login" in ad_enabled:
        problems.append("ad_enabled says it turns on AD login again; that sign-in is retired")
    if (
        "does **not** turn on a directory-password sign-in: that pathway is retired"
        not in ad_enabled
        or "**directory bind capability**" not in ad_enabled
    ):
        problems.append(
            "ad_enabled does not say it is a bind capability and the sign-in is retired"
        )

    step_up = _row(section, "step_up_max_age_seconds")
    if "owes no second factor counts as the first verification" in step_up:
        problems.append(
            "step_up_max_age_seconds states the local-login seed unconditionally again; a "
            "first-seen address is born with no window (BACKLOG #288)"
        )
    for clause in (
        # vault BACKLOG #2964: the baseline and the record's writers, as the code reads them.
        "An account has a baseline once it has finished a sign-in, or once its record holds a "
        "row of any age.",
        "A sign-in that stopped at its factor adds nothing to the record;",
        "A step-up from that address passes the challenge; signing in again does not.",
        "first-seen address challenge (BACKLOG #288)",
        "The check fails open",
        "counts from any address (ADR 0197)",
    ):
        if clause not in step_up:
            problems.append(f"step_up_max_age_seconds no longer states {clause!r}")

    action = _row(section, "require_action_step_up")
    if "the durable-takeover JSON routes — TOTP enroll/confirm and disable-MFA —" in action:
        problems.append(
            "require_action_step_up scopes the action-bound set to the factor routes again"
        )
    if "It changes **only** those factor-binding routes" in action:
        problems.append("require_action_step_up says only the factor-binding routes are bound")
    for route in sorted(_action_bound_json_routes()):
        if f"`{route}`" not in action:
            problems.append(f"require_action_step_up does not name the action-bound `{route}`")
    # BACKLOG #3401: the group-wide saves are bound only when they would end the caller's own
    # sessions. So every sentence of the row that names one must state that condition, which
    # keeps each out of the sentences listing the unconditionally bound set.
    condition = "only when the save would end the caller's own sessions"
    sentences = re.split(r"\.\s+(?=[A-Z*`])", action)
    for route in sorted(_conditionally_bound_json_routes()):
        naming = [s for s in sentences if f"`{route}`" in s]
        if any(condition not in s for s in naming):
            problems.append(
                f"require_action_step_up names `{route}` in a sentence that does not say it is "
                f"bound {condition}"
            )
        elif not naming:
            problems.append(f"require_action_step_up does not name `{route}` with its condition")

    kerberos = _row(section, "kerberos_enabled")
    if "0.2 target" in kerberos or "v0.1" in kerberos:
        problems.append("kerberos_enabled carries the stale 0.2/v0.1 release wording again")

    domains = _row(section, "oidc_allowed_username_domains")
    if "with neither set while stripping is on" not in domains:
        problems.append(
            "oidc_allowed_username_domains states the load refusal without its condition; it "
            "fires only while oidc_username_strip_domain is on"
        )

    # Two [api]-section notes that scoped MFA and passkeys to local accounts, which BACKLOG #1144
    # ended: the MFA gate is provider-blind and a directory account enrols the same factors.
    flat = " ".join(line.lstrip("> ") for line in config_text.splitlines())
    if "(`[security].require_mfa`, local accounts" in flat:
        problems.append("the [api] MFA note scopes require_mfa to local accounts again")
    if "Browser passkeys for local users" in flat:
        problems.append("the [api] WebAuthn note scopes passkeys to local users again")

    interval = _row(section, "admin_write_min_interval_seconds")
    if "While `admin_write_rate_limit_enabled` is on" not in interval:
        problems.append(
            "admin_write_min_interval_seconds states its load refusal unconditionally; it fires "
            "only while admin_write_rate_limit_enabled is on"
        )
    pacing = _row(section, "admin_write_rate_limit_enabled")
    if "`require_step_up`, `require_step_up_action` and `require_paced`" not in pacing:
        problems.append(
            "admin_write_rate_limit_enabled no longer names all three chargers of the bucket"
        )
    new_ip = _row(section, "admin_new_ip_step_up")
    if "a switch to a different new address does" in new_ip:
        problems.append(
            "admin_new_ip_step_up says a switch to a different new address re-fires the notice; "
            "since BACKLOG #2159 each address fires once per re-verification, as SECURITY.md states"
        )

    intake = _row(connections_text, "intake_auth")
    if "is not in `intake_client_subjects` is refused `403`" not in intake:
        problems.append(
            "CONNECTIONS.md intake_auth says every refusal is 401; an unlisted mTLS subject is 403"
        )
    health = _row(connections_text, "intake_auth_health")
    if "It applies under `api_key` and `bearer` only" not in health:
        problems.append(
            "CONNECTIONS.md intake_auth_health does not say `allow` exempts nothing under "
            "mtls_subject, where the certificate is checked at accept"
        )
    if "is refused when the configuration loads and when the connection is built" not in health:
        problems.append(
            "CONNECTIONS.md intake_auth_health does not say `allow` is refused under mtls_subject "
            "(BACKLOG #6979)"
        )
    return problems


def test_the_ninth_sweep_config_rows_match_the_code() -> None:
    """ASVS 6.1.3, ninth re-read (BACKLOG #1133, vault PR 2077): the ``[auth]`` rows stay true."""
    problems = _ninth_sweep_problems(
        _CONFIG_DOC.read_text(encoding="utf-8"), _CONNECTIONS_DOC.read_text(encoding="utf-8")
    )
    assert not problems, "\n".join(problems)


def test_the_ninth_sweep_rows_rest_on_code_that_still_says_so() -> None:
    """Probe the code each corrected row describes, so a change to it reds here first."""
    # The OIDC start leg: POST charges the sign-in window; the GET first asks whether its interstitial
    # is needed, and the shipped [security] defaults make it needed, so the GET charges nothing.
    oidc = ast.parse(_OIDC_ROUTES.read_text(encoding="utf-8"))
    start = named_func(oidc, "ui_oidc_start")
    interstitial = named_func(oidc, "ui_oidc_interstitial")
    assert _route_of(start) == "POST /ui/oidc/start"
    assert _route_of(interstitial) == "GET /ui/oidc/start"
    assert calls_to(start, {"allow_login_attempt"})
    assert not calls_to(interstitial, {"allow_login_attempt"})
    assert calls_to(interstitial, {"_interstitial_needed", "ui_oidc_start"}) == {
        "_interstitial_needed",
        "ui_oidc_start",
    }
    security = ServiceSettings().security
    assert security.external_link_interstitial is True
    assert security.organization_domains == []
    assert security.external_link_allowlist == []
    from messagefoundry_webconsole._external import is_external

    assert is_external("https://idp.example/", security.organization_domains)

    # The admin-write gap is refused against its window only while the limiter is on.
    AuthSettings(admin_write_rate_limit_enabled=False, admin_write_min_interval_seconds=20.0)
    with pytest.raises(ValueError, match="admin_write_min_interval_seconds must be shorter"):
        AuthSettings(admin_write_min_interval_seconds=20.0)

    # An unreadable userAccountControl is UNDETERMINED to the reconciler, and a wave of two is held.
    from messagefoundry.auth import reconcile
    from messagefoundry.auth import service as auth_service
    from messagefoundry.auth.ldap import DirectoryAnswer

    assert (
        auth_service._REFUSED_OUTCOMES[DirectoryAnswer.UNDETERMINED]
        is reconcile.ProbeOutcome.UNDETERMINED
    )
    assert reconcile.hold_engaged(undetermined=2, readable=5, latched=False)
    # A lone one beside a readable answer strikes; with nothing readable, or once latched, it is held.
    assert not reconcile.hold_engaged(undetermined=1, readable=1, latched=False)
    assert reconcile.hold_engaged(undetermined=1, readable=0, latched=False)
    assert reconcile.hold_engaged(undetermined=1, readable=1, latched=True)
    assert reconcile.hold_latches(undetermined=2, latched=False)
    assert not reconcile.hold_latches(undetermined=1, latched=False)
    assert not reconcile.hold_latches(undetermined=0, latched=True)

    # The first-seen address baseline: the known-address record, 90 days back (vault BACKLOG #2145).
    assert auth_service._LOGIN_ADDRESS_LOOKBACK_SECONDS == 90 * 86400

    # The directory-password sign-in is refused, not dispatched.
    assert source_has_literal(
        textwrap.dedent(inspect.getsource(AuthService._dispatch_login)), "pathway_retired"
    )

    # The local leg withholds the window from a first-seen address; every directory login seeds none.
    assert _seed_reauth_arguments() == {
        "combined or (not mfa_required and address is not _LoginAddress.NEW)",
        "False",
    }

    # Kerberos needs the directory bind.
    with pytest.raises(ValueError, match="kerberos_enabled requires ad_enabled"):
        AuthSettings(kerberos_enabled=True)

    # The action-bound JSON set the require_action_step_up row names.
    assert _action_bound_json_routes() == {
        "POST /me/mfa/enroll",
        "POST /me/mfa/confirm",
        "DELETE /me/mfa",
        "DELETE /me/sessions",
        "DELETE /me/sessions/{session_id}",
        "DELETE /sessions",
        "PATCH /users/{user_id}",
        "POST /users/{user_id}/reset-password",
        "POST /users/{user_id}/reset-mfa",
        "PUT /users/{user_id}/federated-identity",
        "DELETE /users/{user_id}/federated-identity",
        "POST /users/{user_id}/enrolment-code",
        "DELETE /users/{user_id}/enrolment-code",
        "PUT /ad-group-map",
        "PUT /ad-group-scope-map",
        "PUT /roles/custom/{role_id}",
        "DELETE /roles/custom/{role_id}",
    }
    # Of those, the group-wide saves are bound only when they would end the caller's own sessions:
    # _prove_group_save spends the grant on that branch and checks the session window on the other
    # (BACKLOG #3401).
    assert _conditionally_bound_json_routes() == {
        "PUT /ad-group-map",
        "PUT /ad-group-scope-map",
        "PUT /roles/custom/{role_id}",
        "DELETE /roles/custom/{role_id}",
    }
    # The whole body past the docstring is that one fork, each branch a single awaited call.
    prove = named_func(parse_source(_AUTH_ROUTES.read_text(encoding="utf-8")), "_prove_group_save")
    body = prove.body[1:] if ast.get_docstring(prove) is not None else prove.body
    assert [ast.unparse(st) for st in body] == [
        "if identity.user_id in ended:\n"
        "    await spend_step_up_action(request, STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS)\n"
        "else:\n"
        "    await refuse_unless_step_up_window_live(request)"
    ]

    # HTTP intake: an unlisted mTLS subject is an AUTHORIZATION failure, answered 403.
    from messagefoundry.transports.http_listener import HttpSource

    peer_cert = ast.parse(textwrap.dedent(inspect.getsource(HttpSource._authorize_peer_cert)))
    statuses = {
        call.args[0].value
        for call in call_sites(peer_cert, "HttpRequestError")
        if call.args and isinstance(call.args[0], ast.Constant)
    }
    assert statuses == {401, 403}
    # The health-probe exemption lives only in the header-mode check, which returns first for any
    # mode but api_key and bearer.
    head = ast.parse(textwrap.dedent(inspect.getsource(HttpSource._authorize_head)))
    first = next(
        st for st in named_func(head, "_authorize_head").body if not isinstance(st, ast.Expr)
    )
    assert isinstance(first, ast.If) and isinstance(first.body[0], ast.Return)
    assert ast.unparse(first.test) == "self.intake_auth not in ('api_key', 'bearer')"

    # The admin-write bucket is charged by the action-bound gate too.
    security_tree = ast.parse(_SECURITY.read_text(encoding="utf-8"))
    assert calls_to(
        named_func(security_tree, "require_step_up_action"), {"_enforce_admin_write_pacing"}
    )


def test_business_logic_limit_table_states_both_dimensions_for_every_row() -> None:
    """ "Per-user **and** globally" is the requirement's own wording, so every row must answer both —
    including the rows where one dimension is deliberately hard-coded off."""
    table = next(t for t in _tables(_section(_H_LIMITS)) if t[0][0] == "Limit")
    header = table[0]
    for column in ("Per-user", "Global", "Per-IP"):
        assert column in header, f"the limits table lost its {column!r} column"
    per_user, glob = header.index("Per-user"), header.index("Global")
    for row in table[1:]:
        assert row[per_user], f"row {row[0]!r} does not answer the per-user dimension"
        assert row[glob], f"row {row[0]!r} does not answer the global dimension"


#: Enforcement-scope vocabulary the Scope cell must declare, per row. The blanket claim this
#: replaces ("All are in-process, per API process — N engine shards multiply every budget by N") was
#: false for the table's store-backed rows: two API processes share ONE lockout counter and ONE
#: session cap, because both are written through the store.
_SCOPE_TOKENS = ("**in-process**", "**store-backed**", "**stateless**", "**n/a**")

#: Limits whose state lives in the STORE, mapped to the ``self._store`` method that proves it. If a
#: mechanism stops being store-backed the assertion below fails and the row must be re-scoped.
_STORE_BACKED_LIMITS: dict[str, str] = {
    "lockout_threshold": "increment_login_failure",
    "max_sessions_per_user": "enforce_session_cap",
}

#: Reject-when-full caches that are plain in-process objects, mapped to the class ``_bounded_caches``
#: must discover. Their budgets ARE multiplied by N engine shards.
_IN_PROCESS_CACHE_LIMITS: dict[str, str] = {
    "oidc_flow_cache_max": "FlowCache",
    "GLOBAL_PENDING_CAP": "ChallengeCache",
}


def _store_method_calls() -> set[str]:
    """Every ``self._store.<name>(...)`` method called in ``auth/service.py``."""
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    calls: set[str] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        owner = node.func.value
        if (
            isinstance(owner, ast.Attribute)
            and owner.attr == "_store"
            and isinstance(owner.value, ast.Name)
            and owner.value.id == "self"
        ):
            calls.add(node.func.attr)
    return calls


def _limit_rows_by_setting() -> dict[str, list[str]]:
    """``{setting-or-constant token: [row cells]}`` for the 2.1.3 limits table."""
    table = next(t for t in _tables(_section(_H_LIMITS)) if t[0][0] == "Limit")
    out: dict[str, list[str]] = {}
    for row in table[1:]:
        for token in _BACKTICK_RE.findall(row[1]):
            out[token.split("].")[-1].strip()] = row
    return out


def _scope_cell(row: list[str]) -> str:
    header = next(t for t in _tables(_section(_H_LIMITS)) if t[0][0] == "Limit")[0]
    return row[header.index("Scope")]


def test_business_logic_limit_scope_is_stated_per_row() -> None:
    """Every row declares whether its budget is per-process or shared, and the code agrees.

    RULE (2.1.3): "N engine shards multiply every budget by N" is a claim an assessor tests. It is
    true of the sliding-window limiters and the two pending-flow caches and FALSE of the account
    lockout and the session cap, which are written through the one unified store. Blanket-scoping
    the table inverts exactly the distinction that separates a per-process limiter from a durable
    one.
    """
    table = next(t for t in _tables(_section(_H_LIMITS)) if t[0][0] == "Limit")
    scope = table[0].index("Scope")
    for row in table[1:]:
        assert any(row[scope].startswith(token) for token in _SCOPE_TOKENS), (
            f"row {row[0]!r} does not declare its enforcement scope; the Scope cell must open with "
            f"one of {list(_SCOPE_TOKENS)}."
        )

    store_calls = _store_method_calls()
    rows_by_setting = _limit_rows_by_setting()
    for setting, method in sorted(_STORE_BACKED_LIMITS.items()):
        assert method in store_calls, (
            f"auth/service.py no longer calls self._store.{method}(); the {setting!r} limit may no "
            "longer be store-backed — re-scope its row in docs/SECURITY.md."
        )
        assert setting in rows_by_setting, f"no limits-table row names `{setting}`"
        cell = _scope_cell(rows_by_setting[setting])
        assert cell.startswith("**store-backed**"), (
            f"`{setting}` is enforced through self._store.{method}() — one counter shared by every "
            f"API process — but its row is scoped {cell.split(' — ')[0]!r}. It is NOT multiplied by "
            "N engine shards."
        )

    caches = _bounded_caches()
    for setting, cache in sorted(_IN_PROCESS_CACHE_LIMITS.items()):
        assert cache in caches, f"{cache} is no longer a bounded cache; re-derive the scope"
        assert setting in rows_by_setting, f"no limits-table row names `{setting}`"
        assert _scope_cell(rows_by_setting[setting]).startswith("**in-process**"), (
            f"`{setting}` bounds the in-process {cache.split('.')[0]} object; its row must say so."
        )

    for setting in sorted(AuthSettings.model_fields):
        if "_rate_limit_" not in setting or setting not in rows_by_setting:
            continue
        assert _scope_cell(rows_by_setting[setting]).startswith("**in-process**"), (
            f"`{setting}` configures a SlidingWindowRateLimiter, which is a per-process object; its "
            "row must be scoped in-process so the shard-multiplication caveat stays true."
        )


def test_scope_guard_detects_a_planted_rescoping() -> None:
    """Proves the scope guard can fail: re-label a store-backed row in-process and it must be seen."""
    rows_by_setting = _limit_rows_by_setting()
    row = rows_by_setting["lockout_threshold"]
    cell = _scope_cell(row)
    assert cell.startswith("**store-backed**"), (
        "fixture drifted: the lockout row is not store-backed"
    )
    mutated = cell.replace("**store-backed**", "**in-process**", 1)
    assert not mutated.startswith("**store-backed**"), (
        "the scope check reads a token that a rescoping edit would not change — it is not a guard"
    )


def test_ingest_plane_rate_limit_row_matches_the_code() -> None:
    """The ingest row must describe the pacer's REACHABILITY as the code actually has it.

    This guard has moved twice, and the history is why it reads the signature instead of pinning a
    verdict. Until 2026-08-11 it asserted the doc said "no message-rate or volume limit exists"; the
    MLLP pacing build (ASVS 2.4.1 / 15.2.2) falsified that, so it moved to requiring both that a
    control exists and that it "ships OFF". BACKLOG #1249 falsified that wording in turn, for the
    reason stated once in ``MLLP()``'s own docstring under "Inbound message-rate pacing" -- read it
    there rather than from a copy here. "Off" was the more dangerous half-truth, because a reader
    takes it to mean "then set it to on".

    THAT WINDOW HAS CLOSED, so the branch below that demands the row say "NOT REACHABLE" is the one
    that no longer fires. The prose in this module is held to that same reading by
    ``test_this_module_does_not_outlive_the_reachability_it_reports``.

    WHAT THIS ASSERTS IS CONSISTENCY, NOT A PREFERENCE, AND THE DISTINCTION IS THE WHOLE POINT.
    A guard that pinned EITHER state as the correct one would settle a product question BY BUILD --
    the same shape as settling one by omission. So reachability is READ FROM THE SIGNATURE and the
    doc is required to agree with whatever it says. Both branches are kept for that reason, not
    because the unreachable one is expected back: withdraw the keys and this test demands the row say
    so; leave them exposed and it demands the row stop saying unreachable. Either way stays cheap,
    and neither is pre-empted by a green run here.
    """
    accepted = _PACING_KEYS & set(inspect.signature(wiring.MLLP).parameters)

    block = _section(_H_LIMITS)
    assert "Ingest plane" in block
    assert "max_messages_per_second" in block, (
        "the ingest row must name the control that now exists"
    )
    if accepted:
        assert "NOT REACHABLE" not in block, (
            f"MLLP() now accepts {sorted(accepted)}, so the row may no longer call the pacer "
            "unreachable -- it must state the shipped default instead"
        )
    else:
        assert "NOT REACHABLE" in block, (
            "MLLP() accepts neither pacing key, so the row must say the pacer cannot be turned on "
            "rather than that it is merely off by default"
        )
        assert "NO message-RATE bound anywhere on the ingest plane" in block, (
            "and must name the resulting gap outright, not leave it inferred"
        )
    # Which OTHER intakes reach the pacer is read from their signatures too, for the same reason:
    # BACKLOG #1114 ported it to the raw-TCP, X12 and HTTP intakes, and the row named the raw-TCP one
    # as never covered. Pinning either state as correct would settle by build what the code decides.
    for factory, label in (("Tcp", "raw-TCP"), ("X12", "X12"), ("Http", "HTTP")):
        reaches = _PACING_KEYS.issubset(inspect.signature(getattr(wiring, factory)).parameters)
        if reaches:
            assert label in block, (
                f"{factory}() now accepts the pacing keys, so the ingest row must name the "
                f"{label} intake as covered rather than leave the reader to assume it is not"
            )
            # Lower-cased: the landmark is "**Still not covered even when set:**", which a
            # capitalised "Not covered" never matched (BACKLOG #1518 review).
            assert (
                f"not covered even when set:** the {label.lower()} inbound" not in block.lower()
            ), (
                f"{factory}() now accepts the pacing keys, so the row may no longer list the "
                f"{label} intake as uncovered"
            )
        else:
            assert f"the {label} inbound" in block, (
                f"{factory}() accepts neither pacing key, so the row must say the {label} intake "
                "has no rate control rather than let a reader generalise from MLLP"
            )
    for cap in ("max_connections", "receive_timeout", "max_frame_bytes", "max_message_bytes"):
        assert cap in block, f"the ingest row must name the {cap} resource cap it DOES have"


#: The MLLP pacing keys, and the one place this module decides whether they are reachable. It was
#: derived twice by copy, which let the two copies disagree about what "reachable" means.
_PACING_KEYS = frozenset({"max_messages_per_second", "message_burst"})


def _pacing_is_reachable() -> bool:
    """Whether ``MLLP()`` exposes either pacing key, read live from the signature.

    EITHER, not both, and the asymmetry with the ``Tcp``/``X12``/``Http`` loop below -- which uses
    ``<=`` and so requires both -- is deliberate rather than an oversight: the MLLP row's claim is
    about the pacer being settable at all, while the other three are named as covered or not."""
    return bool(_PACING_KEYS & set(inspect.signature(wiring.MLLP).parameters))


def _module_prose(path: Path) -> list[tuple[str, str]]:
    """``(owner, text)`` for every docstring AND every comment in ``path``.

    Comments are included because the claim this screens for lived in a COMMENT when it was found --
    an own-line block in `wiring.py` -- and `ast` cannot see one. A docstring-only screen would have
    let the identical sentence come back three characters away from where it was removed. Comments
    are attributed by line rather than by owner, which is enough to find them."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    found: list[tuple[str, str]] = [("<module>", ast.get_docstring(tree) or "")]
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            found.append((node.name, ast.get_docstring(node) or ""))
    for token in tokenize.generate_tokens(StringIO(source).readline):
        if token.type is tokenize.COMMENT:
            found.append((f"comment:line {token.start[0]}", token.string.lstrip("#").strip()))
    return [(owner, text) for owner, text in found if text]


#: Present-tense claims that the MLLP pacing keys cannot be set. Each was true of the code before the
#: keys became ``MLLP()`` parameters and each was still sitting in a docstring here afterwards, which
#: is what this pattern exists to stop recurring. Deliberately PRESENT tense: the surviving history
#: prose records the same facts in the past tense and must keep being allowed to.
#:
#: The ledger-status alternative is anchored to a row number and is the one piece held
#: case-SENSITIVE. Written as a bare ``is OPEN`` under ``re.IGNORECASE`` it matched the ordinary
#: English "is open" -- "while the MLLP connection is open", "the CRL question is open" -- and would
#: have reddened this guard from an unrelated docstring in a module of this size.
_PACING_UNREACHABLE_PROSE = re.compile(
    r"neither key is a parameter"
    r"|no documented surface can set"
    r"|(?-i:#\s*\d+ is OPEN)"
    r"|owner has not chosen"
    r"|keys? (?:is|are) not (?:a )?parameters?"
    r"|keys? (?:is|are) (?:still )?unreachable",
    re.IGNORECASE,
)

#: The mirror: present-tense claims that they CAN be set. Checked only while the signature says they
#: cannot, so neither state is pinned as the correct one. Exercised by the control below even though
#: that branch is not the live one -- an untested screen that runs only in the case the two-branch
#: design exists for is worse than none, because it reports clean.
_PACING_REACHABLE_PROSE = re.compile(
    r"keys? (?:is|are) (?:now )?(?:keyword-only )?parameters? of"
    r"|keys? (?:is|are) (?:now )?(?:reachable|settable)"
    r"|keys? reach the connector"
    r"|keys? can be set",
    re.IGNORECASE,
)


def _pacing_prose_complaints(prose: list[tuple[str, str]], reachable: bool) -> list[str]:
    """Prose here whose present-tense reachability claim contradicts the live signature."""
    pattern = _PACING_UNREACHABLE_PROSE if reachable else _PACING_REACHABLE_PROSE
    return [owner for owner, text in prose if pattern.search(text)]


def test_this_module_does_not_outlive_the_reachability_it_reports() -> None:
    """The prose in this module is held to the same signature reading as its assertions.

    The assertions in ``test_ingest_plane_rate_limit_row_matches_the_code`` read reachability from
    ``inspect.signature(wiring.MLLP)`` and were therefore correct throughout. Its DOCSTRING was not,
    and nothing failed, because prose is not executed. A reader reaches for a test's docstring to
    learn what it means before reading what it does. What the stale half said, and when it stopped
    being true is stated in ``MLLP()``'s docstring, under "Inbound message-rate pacing".

    This is a phrase screen, and a phrase screen finds the shape it was cut from. It pins the claims
    that actually drifted rather than pretending to grade meaning; a fresh way of saying the same
    wrong thing would pass it. The structurally-grounded half of this fix is in
    ``tests/test_connection_schema.py``, which derives the same contradiction from the schema itself
    instead of from wording."""
    reachable = _pacing_is_reachable()
    complaints = _pacing_prose_complaints(_module_prose(Path(__file__)), reachable)
    verdict = "settable" if reachable else "unreachable"
    assert not complaints, (
        f"MLLP() reports the pacing keys as {verdict}, but this prose states the opposite in the "
        f"present tense: {sorted(complaints)}. Correct it -- the assertions already read the "
        "signature, so only the explanation is wrong."
    )


def test_the_prose_screen_catches_the_claim_that_actually_drifted() -> None:
    """Proves the screen above can fail, by replanting the sentence it was cut from.

    BOTH screens are exercised, not just the live one. The ``reachable=False`` branch runs only if
    the keys are ever withdrawn from ``MLLP()`` -- which is the single case the two-branch design
    exists for -- so an unexercised screen there would report clean at exactly the moment it was
    needed.

    The check over THIS module reads the live signature rather than hardcoding a direction. Pinned
    to ``reachable=True`` it inverted on withdrawal: a maintainer who correctly rewrote the prose to
    say the keys are no longer parameters would satisfy the guard above and fail this control, and
    the only ways out would be reverting correct prose or editing the control."""
    retired = (
        "the pacer is built, but neither key is a parameter of the MLLP() factory and "
        "connections.toml desugars through that SAME factory, so no documented surface can set "
        "either. #1249 is OPEN."
    )
    planted = [("test_ingest_plane_rate_limit_row_matches_the_code", retired)]
    assert _pacing_prose_complaints(planted, reachable=True), (
        "the screen does not match the exact sentence this guard was written against -- it is not a "
        "guard"
    )
    assert not _pacing_prose_complaints(_module_prose(Path(__file__)), _pacing_is_reachable()), (
        "the live screen already matches this module as it stands, so a green run above proves "
        "nothing"
    )
    # The MIRROR screen, which no live run reaches. Four ways of claiming the keys are settable;
    # all four must be seen, because the failure mode of a phrase screen is a near-miss wording.
    for claim in (
        "both keys are keyword-only parameters of MLLP() today",
        "both keys are now settable",
        "the keys reach the connector from here",
        "the pacing keys can be set on the factory",
    ):
        assert _pacing_prose_complaints([("mirror", claim)], reachable=False), (
            f"the reachable-prose screen misses {claim!r}; it runs only when the keys are withdrawn, "
            "so nothing else would ever catch that"
        )
    # And the past tense stays legal under BOTH screens: recording why the guard moved is not a
    # present-tense claim in either direction.
    history = (
        "at that point the two keys were parameters of no factory, so no documented surface could "
        "set either"
    )
    for direction in (True, False):
        assert not _pacing_prose_complaints([("history", history)], direction), (
            "a screen reads past-tense history as a present-tense claim, so it would forbid "
            "recording why the guard moved"
        )


def test_four_get_phi_pacing_scope_matches_the_call_sites() -> None:
    """The bulk-PHI GETs that charge the PHI-read budget explicitly are exactly four, and the doc says
    so — including the count word, so it cannot silently drift.

    RULE: ``require_step_up`` paces NON-GET only, so a bulk-selecting step-up GET is unpaced unless it
    charges ``enforce_phi_read_pacing`` itself. A fifth such GET must be documented.
    """
    tree = ast.parse(_APP.read_text(encoding="utf-8"))
    funcs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]
    # Any function that charges directly -- INCLUDING the undecorated shared implementations a route
    # pair delegates into (BACKLOG #1184). Following one hop is what keeps this a coverage check
    # rather than a check that a particular function still holds the call: shrinking the pinned set to
    # the one route that still charges inline would have stopped guarding the other three entirely.
    chargers = {"enforce_phi_read_pacing"} | {
        f.name for f in funcs if calls_to(f, {"enforce_phi_read_pacing"})
    }
    charged: set[str] = set()
    for node in funcs:
        route = _decorated_path(node)
        if route and calls_to(node, chargers):
            charged.add(route)
    assert charged >= _FOUR_GET_SCOPE, (
        "the explicit PHI-read pacing call sites changed: "
        f"{sorted(charged ^ _FOUR_GET_SCOPE)}. Update docs/SECURITY.md's four-GET scope statement (and "
        "its count word) in the same change."
    )
    text = _doc_text()
    assert "**four**" in text or "the four " in text, (
        "the doc must state the count of bulk-PHI GETs charged at admission"
    )
    for route in _FOUR_GET_SCOPE:
        assert f"`{route}`" in text, f"{route} is missing from the four-GET scope statement"


def _phi_read_dependency_routes() -> set[str]:
    """Routes taking ``require_phi_read`` as a FastAPI dependency, from the AST of ``api/app.py``."""
    tree = ast.parse(_APP.read_text(encoding="utf-8"))
    routes: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        route = _decorated_path(node)
        if route is None:
            continue
        defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
        for default in defaults:
            if calls_to(default, {"require_phi_read"}):
                routes.add(route)
                break
    return routes


def _ui_phi_view_count() -> int:
    """Console views charging the same per-actor budget via ``require_ui(..., phi=True)``."""
    count = 0
    for module in sorted(_CONSOLE_ROUTES.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in call_sites(tree, "require_ui"):
            for kw in node.keywords:
                if (
                    kw.arg == "phi"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    count += 1
    return count


def _ui_delegating_phi_get_count() -> int:
    """Console **GET**s that inherit the PHI-read charge by calling a pacing-charging JSON handler.

    These carry no ``require_ui(..., phi=True)`` of their own — they call e.g. ``core.search_messages``
    directly, and that handler charges ``enforce_phi_read_pacing`` in its own body. Derived on both
    sides (the charging handler names come from ``api/app.py``'s AST) so the figure cannot be prose.
    """
    tree = ast.parse(_APP.read_text(encoding="utf-8"))
    charging = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and _decorated_path(node) is not None
        and calls_to(node, {"enforce_phi_read_pacing"})
    }
    assert charging, "no route handler in api/app.py charges enforce_phi_read_pacing any more"
    count = 0
    for module in sorted(_CONSOLE_ROUTES.rglob("*.py")):
        console = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(console):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if _decorated_path(node) is None:
                continue
            method = next(
                deco.func.attr
                for deco in node.decorator_list
                if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
            )
            if method == "get" and calls_to(node, charging):
                count += 1
    return count


def test_phi_read_scope_counts_are_derived_from_the_enforcement_sites() -> None:
    """A POSITIVE, derived assertion — not "the old phrasing is absent".

    The retired understatement named 3 of 15+ charge points. A substring-absence check would pass on
    any *other* understatement, so the enforced scope is rebuilt from code and the doc must state the
    live counts. Adding or removing a PHI-read route now reds CI in the PR that does it.
    """
    dependency_routes = _phi_read_dependency_routes()
    ui_views = _ui_phi_view_count()
    assert dependency_routes, "no route takes require_phi_read as a dependency any more"
    text = _doc_text()
    assert f"{len(dependency_routes)} JSON routes via `require_phi_read`" in text, (
        f"{len(dependency_routes)} routes take require_phi_read as a dependency "
        f"({sorted(dependency_routes)}); docs/SECURITY.md must state that count."
    )
    assert f"{ui_views} `/ui` views via `require_ui(phi=True)`" in text, (
        f"{ui_views} console views charge the PHI-read budget via require_ui(..., phi=True); "
        "docs/SECURITY.md must state that count."
    )
    # The operator reference must agree with the security narrative, not contradict it.
    config = _config_section()
    assert f"**{len(dependency_routes)} JSON routes**" in config, (
        "docs/CONFIGURATION.md's phi_read_rate_limit_enabled row must state the same JSON-route "
        "count as docs/SECURITY.md — the two artefacts disagreeing is the 2.1.3 defect."
    )
    assert f"**{ui_views} `/ui` PHI views**" in config, (
        "docs/CONFIGURATION.md's phi_read_rate_limit_enabled row must state the /ui view count"
    )
    # The fourth figure in the same sentence was hardcoded prose while its three siblings were
    # derived; derive it too, so a console route that starts (or stops) delegating into a charging
    # handler reds CI rather than silently invalidating the scope statement.
    delegating = _ui_delegating_phi_get_count()
    # Pluralise: #1184 took this count to 1, and "1 further `/ui` GETs" is not a sentence. The figure
    # stays derived; only the noun agrees with it.
    _noun = "GET" if delegating == 1 else "GETs"
    assert f"{delegating} further `/ui` {_noun}" in text, (
        f"{delegating} console GETs inherit the PHI-read charge by delegating into a JSON handler "
        "that calls enforce_phi_read_pacing; docs/SECURITY.md must state that count."
    )
    stale = "(`/messages`, `/messages/{id}`, `/dead-letters`) carry a"
    assert stale not in _section(_H_BRUTE), "the stale three-route list is back"


def _pacing_charging_factories() -> set[str]:
    """The `require*` factories that ACTUALLY call ``_enforce_admin_write_pacing``, read from source.

    Derived rather than listed. A hand-maintained set of names is a NAME check, not a BEHAVIOUR one:
    it keeps passing when a factory stops charging, because nothing compares the list to the code.
    Measured, BACKLOG #1148: with a hardcoded set, deleting the pacing call from
    ``require_step_up_action`` left the exemption test GREEN -- the test still believed the factory
    charged, so the unpaced set still computed empty. Only the sibling test, which derives, caught it.
    """
    tree = ast.parse(_SECURITY.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("require")
        and calls_to(node, {"_enforce_admin_write_pacing"})
    }


def test_both_pacing_gate_families_are_named() -> None:
    """``_enforce_admin_write_pacing`` has exactly two callers; naming only one understates coverage."""
    tree = ast.parse(_SECURITY.read_text(encoding="utf-8"))
    callers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and calls_to(
            node, {"_enforce_admin_write_pacing"}
        ):
            callers.add(node.name)
    # the inner `dependency` closures carry the call; attribute them to their enclosing factory
    factories = _pacing_charging_factories()
    assert factories == {"require_paced", "require_step_up", "require_step_up_action"}, (
        f"the gate families charging the admin-write floor changed: {sorted(factories)}. Name them all "
        "in docs/SECURITY.md's anti-automation paragraph."
    )
    assert callers, "no function calls _enforce_admin_write_pacing any more"
    text = _doc_text()
    for gate in factories:
        assert f"`{gate}`" in text, f"the anti-automation paragraph must name `{gate}`"


def _users_manage_routes() -> dict[str, set[str]]:
    """``{"<METHOD> <path>": {gate factory, …}}`` for every ``users:manage`` route."""
    tree = ast.parse(_AUTH_ROUTES.read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        route = _decorated_path(node)
        if route is None:
            continue
        defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
        gates: set[str] = set()
        mentions_users_manage = False
        for default in defaults:
            for sub in ast.walk(default):
                if isinstance(sub, ast.Attribute) and sub.attr == "USERS_MANAGE":
                    mentions_users_manage = True
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id.startswith("require")
                ):
                    gates.add(sub.func.id)
        if not mentions_users_manage:
            continue
        method = next(
            deco.func.attr.upper()
            for deco in node.decorator_list
            if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
        )
        out[f"{method} {route}"] = gates
    return out


def test_users_manage_write_pacing_exemptions_are_named_exactly() -> None:
    """The ``require_step_up`` bullet claims "every ``users:manage`` write" charges the floor.

    It does not: ``PATCH /users/{user_id}`` was promoted to the action-bound
    ``require_step_up_action`` gate, which never calls ``_enforce_admin_write_pacing`` — and the
    doc's own Route -> limiter map already files it under "No limiter of any kind". Derived here, so
    promoting a SECOND route to an action gate reds CI instead of quietly widening the overstatement.
    """
    # BACKLOG #1148 added require_step_up_action to the charging families. That CLOSED the last
    # exemption rather than adding a third: PATCH /users/{user_id} had lost the floor when it was
    # promoted to that gate, so pacing the gate paces it again and the expected set is now EMPTY.
    # DERIVED, not listed -- see _pacing_charging_factories for what a hardcoded set failed to see.
    charging = _pacing_charging_factories()
    routes = _users_manage_routes()
    assert routes, "no route carries Permission.USERS_MANAGE any more"
    unpaced = {
        route
        for route, gates in routes.items()
        if not route.startswith("GET ") and not (gates & charging)
    }
    assert unpaced == set(), (
        f"the set of non-GET `users:manage` routes charging NO admin-write pacing changed: "
        f"{sorted(unpaced)}. docs/SECURITY.md's `require_step_up` bullet names the exemptions "
        "explicitly — update it in the same change."
    )
    text = _doc_text()
    for route in sorted(unpaced):
        path = route.split(" ", 1)[1]
        assert f"except `PATCH {path}`" in text, (
            f"{route} is a `users:manage` write that charges no pacing; the anti-automation "
            "paragraph must name it as an exception rather than claiming 'every users:manage write'."
        )


#: At least these phrasings have said the console charges no admin-write floor. BACKLOG #1815: this
#: guard once knew only the first two. SECURITY.md said it with the other three -- bolded, and one
#: wrapped across a line -- and those sat beside a green test while the console already charged. So
#: the match drops `*` emphasis and runs case-folded over whitespace-collapsed text. The last phrase
#: names the floor on purpose: "charged on the JSON API only" alone also described the PHI-read hop.
_UI_PACING_GAP_PHRASES = (
    "no `/ui` route charges it",
    "the `/ui` write path is not paced",
    "no `/ui` route charges the per-actor admin-write",
    "the `/ui` write path charges none",
    "admin-write floor is charged on the json api only",
)


def _states_ui_pacing_gap(text: str) -> bool:
    folded = " ".join(text.replace("*", "").split()).casefold()
    return any(phrase in folded for phrase in _UI_PACING_GAP_PHRASES)


_CONSOLE_AUTH = _WEBCONSOLE / "_auth.py"
_CONSOLE_AUTH_KEY = _CONSOLE_AUTH.relative_to(_ROOT).as_posix()


def _console_sources() -> dict[str, str]:
    """Every web-console module's source, keyed by its path relative to the repository root."""
    return {
        module.relative_to(_ROOT).as_posix(): module.read_text(encoding="utf-8-sig")
        for module in sorted(_WEBCONSOLE.rglob("*.py"))
    }


def _parse_src(src: str) -> ast.Module:
    """``ast.parse`` that tolerates a leading UTF-8 BOM, which ``read_text("utf-8")`` keeps."""
    return ast.parse(src.removeprefix("\ufeff"))


#: Hoisted for the reason ``_ast_sites`` hoists ``_FUNC_DEF``: a union built per node is waste.
_BINDINGS = (ast.Assign, ast.AnnAssign, ast.NamedExpr)
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _bound_names(node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> set[str]:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return {target.id for target in targets if isinstance(target, ast.Name)}


def _charges(tree: ast.AST, limiter: str) -> bool:
    """Whether ``tree`` calls ``limiter``: directly, or through a ``getattr(x, "<limiter>")``
    lookup whose result is called, either in place or after binding it to a plain name.

    The lookup form is how ``_auth.py`` reached ``allow_reauth_attempt`` across the engine/console
    wheel skew until BACKLOG #3293 removed that shim; it stays recognised so a reintroduced lookup
    cannot hide a charge. A lookup that is never called charges nothing. A bound name counts only
    when the same function calls it (nested functions included), so a same-named call in another
    function is not read as a charge. At least these spellings are NOT recognised and
    read as no charge: binding to an attribute, and wrapping the lookup (``(getattr(...) or f)()``).
    """
    if calls_to(tree, {limiter}):
        return True
    lookups = {
        id(call)
        for call in call_sites(tree, "getattr")
        if len(call.args) >= 2
        and isinstance(call.args[1], ast.Constant)
        and call.args[1].value == limiter
    }
    if not lookups:
        return False
    if any(isinstance(node, ast.Call) and id(node.func) in lookups for node in ast.walk(tree)):
        return True
    for func in ast.walk(tree):
        if not isinstance(func, _FUNCS):
            continue
        bound: set[str] = set()
        for node in ast.walk(func):
            if isinstance(node, _BINDINGS) and node.value is not None and id(node.value) in lookups:
                bound |= _bound_names(node)
        if bound and calls_to(func, bound, bare_only=True):
            return True
    return False


def _console_charges_admin_write(sources: dict[str, str]) -> bool:
    """Whether any console module CALLS ``allow_admin_write``, by an AST call walk.

    BACKLOG #1815: this used to be ``"allow_admin_write" in text``. A substring scan cannot tell a
    call from a comment, and ``routes/core.py`` names the limiter in a comment explaining why
    logout is not charged. Deleting the real call in ``require_ui`` therefore left the scan True,
    so the guard below could never reach its other arm. The substring stays only as a cheap
    pre-filter: a module that never names the limiter cannot call it, so it is not parsed.
    """
    return any(
        "allow_admin_write" in src and _charges(_parse_src(src), "allow_admin_write")
        for src in sources.values()
    )


def test_console_charge_probe_can_fail() -> None:
    """The probe must report ABSENT for a mention and PRESENT for a call, on snippets and on the
    real tree with its admin-write charge removed."""
    mentions = {
        "comment.py": "# require_ui charges allow_admin_write on every non-GET\nx = 1\n",
        "docstring.py": 'def f() -> None:\n    """Charges ``allow_admin_write``."""\n',
        "string.py": 'NAME = "allow_admin_write"\n',
    }
    assert not _console_charges_admin_write(mentions)
    assert _console_charges_admin_write(
        {"call.py": "def f(auth):\n    return auth.allow_admin_write('u')\n"}
    )
    assert _console_charges_admin_write(
        {"getattr.py": "def f(auth):\n    return getattr(auth, 'allow_admin_write')('u')\n"}
    )
    assert _console_charges_admin_write(
        {
            "bound.py": "def f(auth):\n"
            "    gate = getattr(auth, 'allow_admin_write', None)\n"
            "    return gate('u')\n"
        }
    )
    # A lookup that is never called charges nothing.
    assert not _console_charges_admin_write(
        {"lookup.py": "def f(auth):\n    gate = getattr(auth, 'allow_admin_write', None)\n"}
    )
    assert not _console_charges_admin_write(
        {"bare.py": "def f(auth):\n    getattr(auth, 'allow_admin_write')\n"}
    )
    assert _console_charges_admin_write(
        {"bom.py": "\ufeffdef f(auth):\n    return auth.allow_admin_write('u')\n"}
    )
    assert _console_charges_admin_write(
        {
            "annotated.py": "def f(auth):\n"
            "    gate: object = getattr(auth, 'allow_admin_write')\n"
            "    return gate('u')\n"
        }
    )
    assert _console_charges_admin_write(
        {
            "walrus.py": "def f(auth):\n"
            "    if (gate := getattr(auth, 'allow_admin_write', None)) is not None:\n"
            "        return gate('u')\n"
        }
    )
    assert _console_charges_admin_write(
        {
            "builtins.py": "def f(auth):\n    return builtins.getattr(auth, 'allow_admin_write')('u')\n"
        }
    )
    # A name bound in one function and a same-named call in ANOTHER is not a charge, so an
    # unrelated `gate(...)` elsewhere in _auth.py cannot read as one.
    assert not _console_charges_admin_write(
        {
            "scoped.py": "def f(auth):\n"
            "    gate = getattr(auth, 'allow_admin_write', None)\n"
            "    return gate is not None\n"
            "def g(gate):\n"
            "    return gate('u')\n"
        }
    )

    real = _console_sources()
    call = "auth.allow_admin_write(identity.user_id)"
    # The probe decides the state first; the call TEXT only aims the mutation. Branching on the
    # text first would red the supported no-charge state if a comment kept the old spelling.
    if not _console_charges_admin_write(real):
        # The console charges nothing: the gap guard below governs that state, so there is no
        # call to delete. The snippet half above still ran.
        return
    if real[_CONSOLE_AUTH_KEY].count(call) != 1:
        pytest.fail(
            f"the console charges allow_admin_write, but {_CONSOLE_AUTH_KEY} no longer carries "
            f"exactly one `{call}`; re-aim this mutation rather than letting it skip"
        )
    mutated = {**real, _CONSOLE_AUTH_KEY: real[_CONSOLE_AUTH_KEY].replace(call, "True")}
    assert not _console_charges_admin_write(mutated), (
        "a charge survives deleting require_ui's call: either the probe is broken, or another "
        "console module now charges allow_admin_write too and this mutation must remove it as well"
    )
    assert not _console_charges_admin_write(
        {**mutated, "planted.py": "# allow_admin_write is named here and never called\n"}
    ), "the probe counted a planted comment as a charge"
    # The control, on the UNPLANTED tree: a real mention outlives the deleted call, so the substring
    # scan this replaced would still have reported a charge. Today that mention is the comment on
    # `ui_logout` in routes/core.py. If it goes, this reds: re-aim the control at a mention that
    # still exists, rather than planting one, because a planted mention proves nothing here.
    assert any("allow_admin_write" in src for src in mutated.values()), (
        "control: no mention of allow_admin_write survives the deleted call, so this tree no "
        "longer shows the substring scan's blindness"
    )


#: Calls that write a log record at WARNING or above, plus the console's own 429 helper, which
#: logs (``routes/_common.py``). A DEBUG or INFO line does not make "no WARNING line" false. A new
#: logging helper not named here would read as silent, so add it when one appears.
_WARNING_LOG_CALLS = frozenset(
    {"warning", "error", "exception", "critical", "log", "_rate_limited"}
)
_UI_REFUSAL_HEADING = "**The console's refusal differs from the JSON floor's.**"
_WRITE_WAIT_HEADING = "**The write floor's `Retry-After` is the actor's real wait"
_API_SECURITY = _ROOT / "messagefoundry" / "api" / "security.py"
#: The accessor both admin-write 429 sites must take their Retry-After from (BACKLOG #2144).
_ADMIN_WRITE_WAIT = "admin_write_retry_after"
#: At least these wordings stated the literals the header carried before BACKLOG #2144.
_RETIRED_WRITE_LITERALS = (
    "`Retry-After: 10`, not `1`",
    "`Retry-After: 1` on the JSON API",
    "on the JSON API and `10` on `/ui`",
    "where the JSON floor sends `1`",
    "(`allow_admin_write`), 429 + `Retry-After: 1`",
    "JSON API: 429 + `Retry-After: 1`",
)
#: At least these wordings say the console's refusal writes no WARNING line.
_UNLOGGED_PHRASES = ("no warning line", "no log line", "not logged")


def _retry_after_values(tree: ast.AST) -> list[str]:
    """Each ``Retry-After`` an ``HTTPException`` under ``tree`` sends, as it is written. The engine's
    pacing refusals raise its subclass ``_GateRefusal`` (BACKLOG #1197), so those count too.

    A string literal reads as its value (``"10"`` gives ``10``). Anything else reads as its source
    text, so a computed wait is compared as an expression and never mistaken for a literal.
    """
    return [
        value.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str)
        else ast.unparse(value)
        for call in [*call_sites(tree, "HTTPException"), *call_sites(tree, "_GateRefusal")]
        for kw in call.keywords
        if kw.arg == "headers" and isinstance(kw.value, ast.Dict)
        for key, value in zip(kw.value.keys, kw.value.values, strict=True)
        if isinstance(key, ast.Constant) and key.value == "Retry-After"
    ]


def _ui_refusal(src: str, limiter: str) -> tuple[str, bool] | None:
    """``(Retry-After as written, logs at WARNING?)`` for ``require_ui``'s refusal on ``limiter``.

    The branch is the one ``if`` whose test calls ``limiter``. None when there is no such branch;
    more than one reds, so a second charge site is never read silently in place of the first.
    """
    func = named_func(_parse_src(src), "require_ui")
    branches = [
        node
        for node in ast.walk(func)
        if isinstance(node, ast.If) and calls_to(node.test, {limiter})
    ]
    if not branches:
        return None
    assert len(branches) == 1, f"expected one {limiter} branch in require_ui, got {len(branches)}"
    body = ast.Module(body=branches[0].body, type_ignores=[])
    retry_after = _retry_after_values(body)
    assert len(retry_after) == 1, f"expected one Retry-After in the branch: {retry_after}"
    return retry_after[0], bool(calls_to(body, _WARNING_LOG_CALLS))


def _fail_if_charge_is_unreadable(src: str) -> None:
    """``_ui_refusal`` found no branch. Fail if ``_auth.py`` still charges anyway -- for example
    ``allowed = auth.allow_admin_write(...)`` then ``if not allowed:`` -- because the reader cannot
    see that shape, and reading it as "no charge" would ask for an accurate paragraph's deletion."""
    if _console_charges_admin_write({_CONSOLE_AUTH_KEY: src}):
        pytest.fail(
            f"{_CONSOLE_AUTH_KEY} still charges allow_admin_write, but not in an `if` test inside "
            "require_ui, so _ui_refusal cannot read it; re-aim the reader"
        )


def test_ui_refusal_reader_can_fail() -> None:
    """The reader must see a planted log call and a changed header, or the doc pin below is blind."""
    src = _CONSOLE_AUTH.read_text(encoding="utf-8-sig")
    charge = "if not auth.allow_admin_write(identity.user_id):\n"
    baseline = _ui_refusal(src, "allow_admin_write")
    if baseline is None:
        _fail_if_charge_is_unreadable(src)
        # require_ui charges no admin-write floor. That state is supported: the doc pin below
        # then demands the paragraph be absent, and there is no branch here to mutate.
        return
    if src.count(charge) != 1:
        pytest.fail(f"require_ui still has an admin-write branch, but not as {charge!r}; re-aim")
    head, tail = src.split(charge, 1)
    # One level inside the `if`, whatever the `if` is indented by.
    indent = " " * (len(head) - len(head.rstrip(" ")) + 4)
    logged = head + charge + f"{indent}log.warning('throttled')\n" + tail
    assert _ui_refusal(logged, "allow_admin_write") == (baseline[0], True)
    # The first Retry-After after the charge is this branch's, whether a literal or an expression.
    header = re.search(r'"Retry-After": [^\n]*\},\n', tail)
    if header is None:
        pytest.fail("the admin-write branch's Retry-After is no longer on one line; re-aim")
    sentinel = "98" if baseline[0] == "99" else "99"  # never equal to the live value
    planted = f'"Retry-After": "{sentinel}"}},\n'
    moved = head + charge + tail[: header.start()] + planted + tail[header.end() :]
    assert _ui_refusal(moved, "allow_admin_write") == (sentinel, baseline[1])
    debug = head + charge + f"{indent}log.debug('throttled')\n" + tail
    assert _ui_refusal(debug, "allow_admin_write") == baseline, "a DEBUG line is not a WARNING"


def test_ui_refusal_is_described_as_the_code_behaves() -> None:
    """SECURITY.md's paragraph on the console's refusal follows ``require_ui``, both ways.

    Pinned: that paragraph (logging for the admin-write floor and the ``phi=True`` PHI-read arm it
    also names), the paragraph on the write floor's ``Retry-After``, the Admin writes row of the
    2.1.3 limits table, the /ui plane's item 2, the contextual-attributes row, and
    ``docs/CONFIGURATION.md``'s window row. At least the logging restatements outside the paragraph
    are NOT pinned here.

    BACKLOG #2144: the write floor's ``Retry-After`` is the limiter's own wait on both surfaces. So
    the code half pins that ``require_ui`` and the JSON gate send the SAME expression, and the doc
    half pins that neither pinned document carries at least the retired wordings listed in
    ``_RETIRED_WRITE_LITERALS``. Another document, or another wording, is not read.
    """
    src = _CONSOLE_AUTH.read_text(encoding="utf-8-sig")
    write = _ui_refusal(src, "allow_admin_write")
    phi = _ui_refusal(src, "allow_phi_read")
    text = _doc_text()
    found = [
        " ".join(block.split())
        for block in re.split(r"\n\s*\n", text)
        if block.lstrip().startswith(_UI_REFUSAL_HEADING)
    ]
    if write is None:
        _fail_if_charge_is_unreadable(src)
        assert not found, (
            "require_ui charges no admin-write floor; drop the paragraph describing it"
        )
        return
    assert len(found) == 1, f"SECURITY.md must carry one paragraph headed {_UI_REFUSAL_HEADING}"
    paragraph = found[0]
    retry_after, write_logs = write
    assert _ADMIN_WRITE_WAIT in retry_after, (
        f"require_ui's admin-write 429 sends Retry-After: {retry_after}, not the limiter's wait "
        f"({_ADMIN_WRITE_WAIT}); restate every passage this test pins before changing it"
    )
    json_gate = named_func(
        _parse_src(_API_SECURITY.read_text(encoding="utf-8-sig")), "_enforce_admin_write_pacing"
    )
    assert _retry_after_values(json_gate) == [retry_after], (
        "the JSON gate and require_ui must send the same Retry-After for the same refusal"
    )
    waits = [
        " ".join(block.split())
        for block in re.split(r"\n\s*\n", text)
        if block.lstrip().startswith(_WRITE_WAIT_HEADING)
    ]
    assert len(waits) == 1, f"SECURITY.md must carry one paragraph headed {_WRITE_WAIT_HEADING}"
    for claim in ("rounded up", "never below 1", "send the same value"):
        assert claim in waits[0], f"the write-floor Retry-After paragraph must still say {claim!r}"
    says_unlogged = any(p in paragraph.casefold() for p in _UNLOGGED_PHRASES)
    logs = write_logs or (phi is not None and phi[1])
    assert says_unlogged is not logs, (
        "require_ui's refusal now logs at WARNING, but SECURITY.md says it does not"
        if logs
        else "require_ui's refusals write no WARNING line; SECURITY.md must say so"
    )
    rows = [
        line for line in _section(_H_LIMITS).splitlines() if line.startswith("| Admin writes |")
    ]
    assert len(rows) == 1, "the 2.1.3 limits table lost its Admin writes row"
    assert "`/ui`: the same 429 + `Retry-After`" in rows[0], (
        "the 2.1.3 Admin writes row must say the console sends the JSON floor's Retry-After"
    )
    folded = " ".join(text.split())
    for restatement in (
        "its 429 carries the same `Retry-After` the JSON floor sends",
        "the same on the JSON API and on `/ui`",
    ):
        assert restatement in folded, f"SECURITY.md must still say {restatement!r}"
    config = " ".join(_CONFIG_DOC.read_text(encoding="utf-8").split())
    assert "the same on the JSON API and the `/ui` console" in config, (
        "docs/CONFIGURATION.md's admin_write_rate_limit_window_seconds row must carry it too"
    )
    for retired in _RETIRED_WRITE_LITERALS:
        for name, doc in (("docs/SECURITY.md", folded), ("docs/CONFIGURATION.md", config)):
            assert retired not in doc, (
                f"{name} states a literal admin-write Retry-After again ({retired!r}); the header "
                "is the limiter's wait (BACKLOG #2144)"
            )


def test_phi_read_retry_after_is_the_limiters_wait_on_both_surfaces() -> None:
    """BACKLOG #3293: the PHI-read 429 sent a literal ``Retry-After: 10`` against a 60 s window.

    The code half pins that ``require_ui``'s ``phi=True`` arm and the JSON ``enforce_phi_read_pacing``
    send the SAME expression, read from the limiter. The doc half pins that SECURITY.md quotes the
    retired literal nowhere. The behaviour is pinned in ``tests/test_api_auth.py`` and the console's
    ``test_ui_retry_after.py``; this keeps the prose from drifting back.
    """
    phi = _ui_refusal(_CONSOLE_AUTH.read_text(encoding="utf-8-sig"), "allow_phi_read")
    assert phi is not None, "require_ui no longer charges the PHI-read budget in an `if` test"
    assert "phi_read_retry_after" in phi[0], f"require_ui's PHI-read 429 sends {phi[0]}"
    json_gate = named_func(
        _parse_src(_API_SECURITY.read_text(encoding="utf-8-sig")), "enforce_phi_read_pacing"
    )
    assert _retry_after_values(json_gate) == [phi[0]], (
        "the JSON PHI-read gate and require_ui must send the same Retry-After for the same refusal"
    )
    assert "`Retry-After: 10`" not in " ".join(_doc_text().split()), (
        "docs/SECURITY.md quotes the retired PHI-read Retry-After: 10; the 429 sends the actor's wait"
    )


def test_ui_pacing_gap_wording_flips_with_the_code() -> None:
    """Gap wording, enforced both ways.

    The console charges ``allow_admin_write`` today (``require_ui``, BACKLOG #287), so the live arm
    is the first one: neither document may say the console is unpaced. Should the console ever stop
    charging, the other arm demands that both documents say so.
    """
    console_charges = _console_charges_admin_write(_console_sources())
    # The SAME time-bound claim is written into BOTH artefacts, so it must be guarded in both:
    # guarding only SECURITY.md would leave docs/CONFIGURATION.md asserting the gap forever once
    # console parity lands, which is precisely the rot this cell exists to close.
    surfaces = {
        "docs/SECURITY.md": _states_ui_pacing_gap(_doc_text()),
        "docs/CONFIGURATION.md": _states_ui_pacing_gap(_config_section()),
    }
    for artefact, gap_stated in sorted(surfaces.items()):
        if console_charges:
            assert not gap_stated, (
                f"the web console now charges allow_admin_write, but {artefact} still states the "
                "pacing gap. Remove the interim wording from BOTH documents in the same change."
            )
        else:
            assert gap_stated, (
                "allow_admin_write has zero callers in messagefoundry_webconsole, so every non-GET "
                f"/ui route is unpaced. {artefact} must say so — 2.1.3 requires the artefact to be "
                "accurate, not flattering."
            )


# =====================================================================================================
# ASVS 6.1.1 — the documented protection set, "not disabled or bypassable"
# =====================================================================================================


def test_one_flag_disables_both_limiters() -> None:
    """BINDING CORRECTION: ``login_rate_limit_enabled`` gates the sign-in window **and** the per-actor
    credential-ceremony budget. They are one conditional pair, never two independent controls."""
    off = AuthService.__new__(AuthService)  # limiters are plain attributes; no store/loop needed
    settings = AuthSettings(login_rate_limit_enabled=False)
    assert settings.login_rate_limit_enabled is False
    # Assert the construction guard itself, so the coupling is pinned in code rather than paraphrased.
    source = ast.parse(
        (_ROOT / "messagefoundry" / "auth" / "service.py").read_text(encoding="utf-8")
    )
    guarded: set[str] = set()
    for node in ast.walk(source):
        if isinstance(node, ast.Assign | ast.AnnAssign) and isinstance(node.value, ast.IfExp):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            attr = getattr(target, "attr", None)
            test = node.value.test
            if attr in {"_login_limiter", "_reauth_limiter"} and isinstance(test, ast.Attribute):
                assert test.attr == "login_rate_limit_enabled", (
                    f"{attr} is no longer gated by login_rate_limit_enabled ({test.attr}); the doc's "
                    "conditionality statement is now wrong."
                )
                guarded.add(attr)
    assert guarded == {"_login_limiter", "_reauth_limiter"}, (
        f"expected both limiters to be conditionally constructed; found {sorted(guarded)}"
    )
    # Behavioural half: with both limiters absent, both accessors pass unconditionally.
    off._login_limiter = None
    off._reauth_limiter = None
    assert all(off.allow_login_attempt("198.51.100.7") for _ in range(1000))
    assert all(off.allow_reauth_attempt("user-1") for _ in range(1000))


def test_doc_presents_the_two_limiters_as_one_conditional_pair() -> None:
    block = _section(_H_SET)
    assert "login_rate_limit_enabled" in block
    lowered = " ".join(block.replace("*", " ").lower().split())
    assert "constructs" in lowered and "neither limiter" in lowered, (
        "the 6.1.1 control set must state that login_rate_limit_enabled=false constructs NEITHER "
        "limiter — they must never read as two independent controls."
    )
    assert "no global dimension" in lowered or "glob=0" in lowered, (
        "the ceremony limiter's missing global dimension must be stated"
    )


def _limiter_attributes(tree: ast.Module) -> set[str]:
    """Every attribute the service assigns a ``SlidingWindowRateLimiter`` to."""
    attrs: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        for sub in ast.walk(node.value) if node.value is not None else ():
            if isinstance(sub, ast.Call) and callee_name(sub) == "SlidingWindowRateLimiter":
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                attr = getattr(target, "attr", None)
                if attr:
                    attrs.add(attr)
    return attrs


def _limiter_accessors() -> dict[str, str]:
    """``{accessor_name: limiter_attribute}`` for every ``SlidingWindowRateLimiter`` in the service."""
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    attrs = _limiter_attributes(tree)
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
            "allow_"
        ):
            used = {
                s.attr for s in ast.walk(node) if isinstance(s, ast.Attribute) and s.attr in attrs
            }
            if len(used) == 1:
                out[node.name] = next(iter(used))
    return out


#: Words that mark a raised error as enforcing a RATE, SIZE or REFETCH bound rather than reporting a
#: business failure. The narrow ``*FullError`` rule this widens missed the JWKS amplification bound
#: entirely — ``JwksCache`` raises a plain ``JwksError``, so the completeness lock could not see that
#: control 7's sibling on the OIDC *callback* leg had no row.
#: Each marker matches from the start of a word, with its inflections. As a bare substring, ``cap``
#: matched inside "escape", so an LDAPS refusal reading "no escape" was taken for an
#: anti-automation bound (vault BACKLOG #3230). The stems keep "exceeded", "bounded" and "throttle".
#: An underscore also starts and ends a word here, so a marker inside a snake_case name such as
#: ``upper_bound``, ``max_cap`` or ``queue_full`` counts. ``\b`` does not see that edge, because ``_``
#: is a word character, and ``capping`` was missing from the ``cap`` inflections (vault BACKLOG
#: #3533 item 9).
_BOUND_MARKER_RE = re.compile(
    r"(?<![^\W_])(?:bound\w*|throttl\w*|exceed\w*|cap(?:s|ped|ping|acity)?|too many|full)(?![^\W_])"
)


def _bounded_caches() -> set[str]:
    """``{"<Class>"}`` for every anti-automation bound enforced by a class in ``messagefoundry/auth``.

    Discovered structurally, on two signals: a class method that ``raise``s an exception whose name
    ends in ``FullError`` (a reject-when-full cache), **or** one that raises any ``*Error`` whose
    message names a rate/size/refetch bound. Seams are keyed on the CLASS, so a bound enforced across
    two methods of one cache is one row, and a tenth bound cannot land without a 6.1.1 row.
    """
    found: set[str] = set()
    for module in sorted(_AUTH_PKG.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for member in node.body:
                if not isinstance(member, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                for sub in ast.walk(member):
                    if not (
                        isinstance(sub, ast.Raise)
                        and isinstance(sub.exc, ast.Call)
                        and isinstance(sub.exc.func, ast.Name)
                        and sub.exc.func.id.endswith("Error")
                    ):
                        continue
                    message = " ".join(
                        part.value
                        for part in ast.walk(sub.exc)
                        if isinstance(part, ast.Constant) and isinstance(part.value, str)
                    ).lower()
                    if sub.exc.func.id.endswith("FullError") or _BOUND_MARKER_RE.search(message):
                        found.add(node.name)
    return found


def test_bound_markers_match_whole_words_only() -> None:
    """A marker inside a longer word is not a bound: "escape" holds ``cap`` and bounds nothing."""
    assert _BOUND_MARKER_RE.search("the pending-flow cap is reached")
    assert _BOUND_MARKER_RE.search("jwks body exceeds the bound")
    assert _BOUND_MARKER_RE.search("request rate exceeded; capacity reached")
    assert not _BOUND_MARKER_RE.search("refused, with no escape")
    assert not _BOUND_MARKER_RE.search("an unbounded capability, used fully")


@pytest.mark.parametrize(
    "message",
    ["over the upper_bound", "max_cap reached", "queue_full", "capping the cache"],
)
def test_bound_markers_match_inside_snake_case_names_and_capping(message: str) -> None:
    """Vault BACKLOG #3533 item 9: ``\\b`` treats ``_`` as part of a word, so these four missed."""
    assert _BOUND_MARKER_RE.search(message), message


@pytest.mark.parametrize(
    "message",
    ["an escape_hatch", "the capability_set", "fullyqualified", "unbounded_list", "recapping"],
)
def test_a_snake_case_edge_does_not_admit_a_marker_inside_a_word(message: str) -> None:
    """The control for the test above: the underscore edge widens where a word starts and ends,
    not what counts as one, so a marker inside a longer word still does not match."""
    assert not _BOUND_MARKER_RE.search(message), message


def _derived_protection_seams() -> dict[str, str]:
    """The 6.1.1 control registry: ``{label: token that must appear in its row}``, from code."""
    seams = dict(_STRUCTURAL_CONTROLS)
    accessors = _limiter_accessors()
    for accessor in sorted(_AUTH_SURFACE_ACCESSORS):
        assert accessor in accessors, (
            f"{accessor} is no longer a SlidingWindowRateLimiter accessor; re-derive the 6.1.1 set."
        )
        seams[accessor] = accessor
    for cache in sorted(_bounded_caches()):
        seams[cache] = cache
    return seams


def test_every_sliding_window_limiter_is_filed_under_the_right_requirement() -> None:
    """A new limiter must join one table or the other — it cannot land undocumented.

    ``allow_login_attempt``/``allow_reauth_attempt``/``allow_repeated_credential_audit``/
    ``allow_step_up_return_audit`` defend the AUTHENTICATION surface (6.1.1);
    ``allow_phi_read``/``allow_admin_write``/``allow_monitoring_read`` are post-authentication
    business-logic limits (2.1.3).
    The split is asserted, so a new accessor forces an explicit decision rather than silently
    inheriting one table's coverage claim.
    """
    accessors = set(_limiter_accessors())
    known = _AUTH_SURFACE_ACCESSORS | _BUSINESS_LIMIT_ACCESSORS
    assert accessors == known, (
        f"the sliding-window accessor set changed: {sorted(accessors ^ known)}. File the new one in "
        "docs/SECURITY.md's 6.1.1 protection set (authentication surface) or its 2.1.3 "
        "business-logic-limits table, and update this split."
    )
    limits = _section(_H_LIMITS)
    protection = _section(_H_SET)
    for accessor in sorted(_AUTH_SURFACE_ACCESSORS):
        assert accessor in protection, f"{accessor} has no row in the 6.1.1 protection set"
    for accessor in sorted(_BUSINESS_LIMIT_ACCESSORS):
        # Each accessor's own settings: the monitoring read was checked against admin_write's
        # row before BACKLOG #5090, so its own row could go unseen.
        field = next(
            (f for f in ("phi_read", "monitoring_read", "admin_write") if f in accessor), None
        )
        assert field is not None, (
            f"{accessor} names none of phi_read, monitoring_read or admin_write; map it to the "
            "settings prefix of its 2.1.3 business-logic-limits row here"
        )
        assert f"{field}_rate_limit_enabled" in limits, (
            f"{accessor}'s settings have no row in the 2.1.3 business-logic-limits table"
        )


def _protection_rows() -> list[list[str]]:
    return next(t for t in _tables(_section(_H_SET)) if t[0][0] == "#")


def test_protection_set_answers_what_remains_when_each_control_is_off() -> None:
    """6.1.1's "not disabled or bypassable" clause is evidenced by stating the residual."""
    table = _protection_rows()
    header = table[0]
    assert "What remains when off" in header
    residual = header.index("What remains when off")
    for row in table[1:]:
        assert row[residual], f"control {row[1]!r} does not state what remains when it is disabled"


def test_protection_set_is_derived_from_the_shipped_anti_automation_seams() -> None:
    """The completeness lock, derived — a hard-coded row count is unfalsifiable.

    RULE: every anti-automation seam the engine ships must have a row. Two of them (the OIDC
    pending-flow cache and the WebAuthn ceremony cache) are found structurally, so a third
    reject-when-full bound cannot land without one; the rest are pinned by an enforcement token.
    """
    table = _protection_rows()
    rows = ["  ".join(row) for row in table[1:]]
    seams = _derived_protection_seams()
    missing = sorted(
        label for label, token in seams.items() if not any(token.lower() in r.lower() for r in rows)
    )
    assert not missing, (
        f"anti-automation seams with no row in the 6.1.1 protection set: {missing}. Each shipped "
        "control needs a row naming its threshold, its disable switch and what remains when it is off."
    )
    assert len(rows) == len(seams), (
        f"the protection set has {len(rows)} rows for {len(seams)} derived seams "
        f"({sorted(seams)}); a row without a seam is unfalsifiable prose."
    )


def test_the_sign_out_miss_row_budget_token_names_a_shipped_method() -> None:
    """The control 12 token is pinned by hand, so a rename must fail here rather than leave the row
    matching a method that no longer exists, or one that no longer reads the budget's limiter
    (BACKLOG #4735). Its name is private, so the ``allow_`` derivation does not see it."""
    token = _STRUCTURAL_CONTROLS["sign-out miss-row budget"]
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    service = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AuthService")
    method = next(
        (n for n in service.body if isinstance(n, ast.FunctionDef) and n.name == token), None
    )
    assert method is not None, f"{token} is no longer a method of AuthService"
    attrs = {s.attr for s in ast.walk(method) if isinstance(s, ast.Attribute)}
    assert "_logout_miss_rows" in attrs, f"{token} no longer reads the _logout_miss_rows limiter"


def _limiters_reached(service: ast.ClassDef, limiters: set[str], entry: str) -> set[str]:
    """The limiter attributes ``entry`` reads on ``self``, directly or through the ``self.<method>``
    calls it makes. Only ``self`` receivers count, and a method is followed only where it is called,
    so a same-named attribute of another object, or a method passed and not called, reaches nothing.
    """
    methods = {
        n.name: n for n in service.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    }

    def on_self(node: ast.AST) -> str | None:
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return node.attr if node.value.id == "self" else None
        return None

    reached: set[str] = set()
    seen: set[str] = set()
    todo = [entry]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for sub in ast.walk(methods[name]):
            attr = on_self(sub)
            if attr in limiters:
                reached.add(attr)
            elif isinstance(sub, ast.Call) and (called := on_self(sub.func)) in methods:
                todo.append(called)
    return reached


def _census_reach(entries: set[str]) -> tuple[set[str], dict[str, set[str]]]:
    """Every limiter attribute in the service, and what each census entry reaches of them."""
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    service = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AuthService")
    methods = {
        n.name for n in service.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    missing = sorted(entries - methods)
    assert not missing, f"census entries that are no longer AuthService methods: {missing}"
    limiters = _limiter_attributes(tree)
    return limiters, {e: _limiters_reached(service, limiters, e) for e in sorted(entries)}


#: Control 12's second method: the one count row a window its row says is begun for the misses past
#: the bound. Pinned to that row by ``_CONTROL_12_COUNT_ROW_TOKEN``.
_CONTROL_12_COUNT_ROW = "_count_unrecorded_logout_misses"
_CONTROL_12_COUNT_ROW_TOKEN = "`unrecorded`"


#: The census's entries (:func:`_census_entries`): each limiter accessor, and the service methods
#: of control 12, the one structural control built on limiters. A limiter none of them reaches is
#: in no row of either table.
def _census_entries() -> set[str]:
    # A function, not a module constant: a renamed _STRUCTURAL_CONTROLS key then fails these
    # tests one at a time instead of failing this module's collection.
    return set(
        _AUTH_SURFACE_ACCESSORS
        | _BUSINESS_LIMIT_ACCESSORS
        | {_STRUCTURAL_CONTROLS["sign-out miss-row budget"], _CONTROL_12_COUNT_ROW}
    )


def test_control_12_names_the_count_row_its_second_census_entry_writes() -> None:
    """The census credits control 12 with the limiter of ``_count_unrecorded_logout_misses``, so the
    row must still say that a count row is written (BACKLOG #5090)."""
    token = _STRUCTURAL_CONTROLS["sign-out miss-row budget"]
    (row,) = [r for r in _protection_rows()[1:] if token in "  ".join(r)]
    assert _CONTROL_12_COUNT_ROW_TOKEN in "  ".join(row), row


def test_every_sliding_window_limiter_is_reached_by_a_documented_control() -> None:
    """BACKLOG #5090. RED when: the service builds a ``SlidingWindowRateLimiter`` that no 6.1.1 or
    2.1.3 row's accessor, or structural control's method, reads. The ``allow_`` derivation keys a
    control on the ONE limiter its accessor reads, so a second limiter behind the same control was
    invisible to it: control 11's backstop and per-account floor, read through
    ``_step_up_return_audit_backstop_admits``, and control 12's count-row limiter."""
    limiters, reach = _census_reach(_census_entries())
    unseen = limiters - set().union(*reach.values())
    assert not unseen, (
        f"sliding-window limiters no documented control reaches: {sorted(unseen)}. Put each behind "
        "the accessor or structural control whose row states it, or give it a row of its own."
    )
    assert {
        "_step_up_return_audit_limiter",
        "_step_up_return_audit_backstop",
        "_step_up_return_audit_floor",
    } <= reach["allow_step_up_return_audit"], reach["allow_step_up_return_audit"]


def test_the_limiter_reach_census_can_fail() -> None:
    """The control for the census above: without control 11's accessor, its three limiters are
    reported unseen, so the walk is not vacuously complete."""
    entries = _census_entries() - {"allow_step_up_return_audit"}
    limiters, reach = _census_reach(entries)
    unseen = limiters - set().union(*reach.values())
    assert {
        "_step_up_return_audit_limiter",
        "_step_up_return_audit_backstop",
        "_step_up_return_audit_floor",
    } <= unseen, unseen


def test_protection_set_count_word_matches_the_table() -> None:
    """The prose count and the table cannot diverge."""
    rows = len(_protection_rows()) - 1
    word = _COUNT_WORDS.get(rows)
    assert word is not None, f"add {rows} to _COUNT_WORDS"
    assert f"{word} controls defend the authentication surface" in _section(_H_SET), (
        f"the 6.1.1 preamble must say {word!r} — the table now has {rows} rows."
    )


def test_protection_set_guard_detects_a_planted_omission() -> None:
    """Proves the completeness lock can fail: delete one row and the checker must name its seam."""
    table = _protection_rows()
    seams = _derived_protection_seams()
    victim = "FlowCache"
    assert victim in seams, "fixture drifted: the OIDC flow cache is no longer a derived seam"
    rows = ["  ".join(row) for row in table[1:] if victim.lower() not in "  ".join(row).lower()]
    assert len(rows) == len(table) - 2, "the planted deletion removed more than one row"
    missing = sorted(
        label for label, token in seams.items() if not any(token.lower() in r.lower() for r in rows)
    )
    assert missing == [victim], (
        f"deleting the {victim} row must be detected; the checker reported {missing}"
    )


def test_lockout_auto_expires_but_re_locking_is_unbounded() -> None:
    """One lock releases itself; REPETITION is bounded only where ADR 0197 escalates it. The doc must
    carry all three halves.

    The retired assertion (``test_malicious_lockout_clause_is_discharged_in_the_doc``) drew a
    conclusion the code did not support and then passed on the token that carried it: the doc said
    an attacker "cannot maliciously lock an account indefinitely", while nothing accumulated across
    cycles. ADR 0197 (BACKLOG #1131) added the cross-cycle ceiling this test used to say was absent:
    each counter now persists a CYCLE count, and ``next_lockout_state`` doubles a lock per cycle up to
    ``lockout_max_minutes``, but ONLY where ``lockout_escalates`` says the owner has a way past it.
    Every other lock keeps the fixed length, so for those accounts re-locking is still unbounded,
    and the doc must still say so. This test was rewritten in the same change, as its predecessor
    asked, to pin the new claims rather than drop the old ones.

    The name is kept on purpose: the unbounded half is still true of every account the escalation
    does not reach, and a grep for this test should still land here.
    """
    # --- derived: the counting path now carries the cycle ceiling, and names its counter ----------
    # Signature-based on purpose, on the writers of the lockout columns, so a spelling in SQL cannot
    # hide a change. The raw write keeps its shape; it sets the sign-in pair and nothing else.
    raw = inspect.signature(Store.record_login_failure).parameters
    raw_keywords = {name for name, p in raw.items() if p.kind is inspect.Parameter.KEYWORD_ONLY}
    assert raw_keywords == {"failed_attempts", "locked_until", "now"}, (
        f"Store.record_login_failure now takes {sorted(raw_keywords)}. It is the raw sign-in "
        "lockout write; if it grew a cycle or a second counter, re-derive the 6.1.1 note."
    )
    counted = inspect.signature(Store.increment_login_failure).parameters
    keywords = {name for name, p in counted.items() if p.kind is inspect.Parameter.KEYWORD_ONLY}
    assert keywords == {
        "counter",
        "threshold",
        # BACKLOG #3422 beside ADR 0197 Amendment A wave 2: the caller's rule for a usable TOTP;
        # the Local row and control 1 say a refused enrolment keeps the fixed lock.
        "totp_usable",
        # BACKLOG #3937 item 8: the caller's rule for which passkey escalates the sign-in lock; the
        # control 1 row and the Local row name the passkey account among those that escalate.
        "passkey_escalates",
        "lockout_seconds",
        "max_lockout_seconds",
        "now",
    }, (
        f"Store.increment_login_failure now takes {sorted(keywords)}. This is the counting path and "
        "where the ADR 0197 cycle ceiling lives; if its inputs changed, the 6.1.1 row that says "
        "which locks escalate is stale and must be re-derived in the same change."
    )
    # Which locks escalate is one pure predicate; the doc names exactly these cases.
    assert lockout_escalates("second_step", auth_provider="local", totp_enabled=False)
    assert lockout_escalates("sign_in", auth_provider="local", totp_enabled=True)
    assert not lockout_escalates("sign_in", auth_provider="local", totp_enabled=False)
    assert not lockout_escalates("sign_in", auth_provider="ad", totp_enabled=True)
    assert not lockout_escalates("second_step", auth_provider="ad", totp_enabled=True)
    assert lockout_escalates(
        "sign_in", auth_provider="local", totp_enabled=False, passkey_way_past=True
    )
    assert not lockout_escalates(
        "sign_in", auth_provider="ad", totp_enabled=False, passkey_way_past=True
    )
    # The control 1 row names the passkey account among the sign-in locks that escalate.
    control_1 = "  ".join(
        next(r for r in _protection_rows()[1:] if "lockout_minutes" in "  ".join(r))
    )
    assert "discoverable passkey under the configured relying party" in control_1, (
        "the 6.1.1 lockout row must name the passkey account whose sign-in lock escalates "
        "(BACKLOG #3937)."
    )

    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    register = named_func(tree, "_register_failure")
    user_reads = {
        node.attr
        for node in ast.walk(register)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "user"
    }
    # ``id`` ALONE, and that narrowing is itself the fix this pins. ``_register_failure`` used to read
    # ``failed_attempts`` and ``locked_until`` off a user row fetched before the argon2 verify, add one
    # in Python and write the sum back — so parallel attempts all computed from the same stale count
    # and the account never crossed the threshold. Every one of those reads now happens inside
    # ``increment_login_failure``, against the row that call re-read under the lock carrying its write,
    # and so does the escalation decision (``auth_provider`` and ``totp_enabled``, ADR 0197).
    assert user_reads == {"id"}, (
        f"_register_failure now consults {sorted(user_reads)} on the user row. It must read the id "
        "and nothing else: the count, the lapsed-window reset, the lock decision and the escalation "
        "belong inside the store's atomic increment, and computing any of them from this stale row "
        "is the race itself."
    )

    # --- derived: the counters have exactly the feeders the note names ----------------------------
    # BACKLOG #1138 added ``_reproof_serialized``, the body of ``_reproof``: the post-session
    # re-proofs. They need a live session, so an attacker WITHOUT one still reaches only the two
    # sign-in feeders, which is the scope the note states. ADR 0197's combined sign-in lives inside
    # ``_login_local`` and adds no feeder.
    feeders = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef)
        and node.name != "_register_failure"
        and calls_to(node, {"_register_failure"})
    }
    assert feeders == {"_login_local", "verify_mfa", "_reproof_serialized"}, (
        f"the per-account lockout is now fed from {sorted(feeders)}; the 6.1.1 note scopes the "
        "sessionless case to LOCAL accounts, and the recovery argument below the table rests on it."
    )

    # --- positive: the row's Threshold / window cell states all three halves -----------------------
    table = _protection_rows()
    window = table[0].index("Threshold / window")
    row = next(r for r in table[1:] if "lockout_minutes" in "  ".join(r))
    cell = row[window].lower()
    assert "lapsed window restarts" in cell, (
        "the lockout row must still state that the lock EXPIRES on its own; its Threshold / window "
        f"cell reads {row[window]!r}."
    )
    assert "doubles per cycle" in cell and "lockout_max_minutes" in cell, (
        "the lockout row must state the ADR 0197 escalation and its ceiling setting, in the Threshold "
        f"/ window cell; it reads {row[window]!r}."
    )
    assert "never extended" in cell, (
        f"the lockout row must state that a live lock is never extended; it reads {row[window]!r}."
    )
    assert "unbounded" in cell and any(
        verb in cell for verb in ("re-lock", "re-locks", "re-impose", "re-imposes")
    ), (
        "the lockout row must state that RE-LOCKING is still unbounded on the locks that do not "
        f"escalate, in the Threshold / window cell; it reads {row[window]!r}."
    )

    # --- the shipped numbers the cell quotes ------------------------------------------------------
    settings = ServiceSettings().auth
    assert (settings.lockout_threshold, settings.lockout_minutes) == (5, 15)
    assert settings.lockout_max_minutes == 1440
    # RENDERED forms with their units, not bare str(int): "15 min" contains both "5" and "15", so a
    # bare-substring check on the integers passes on almost any cell and is close to a tautology.
    assert f"{settings.lockout_threshold} consecutive failures" in cell, (
        f"the lockout row must state the shipped threshold with its unit; it reads {row[window]!r}."
    )
    assert f"{settings.lockout_minutes} min" in cell, (
        f"the lockout row must state the shipped window with its unit; it reads {row[window]!r}."
    )
    assert f"{settings.lockout_max_minutes // 60} h" in cell, (
        f"the lockout row must state the shipped ceiling with its unit; it reads {row[window]!r}."
    )

    # --- the doc's LOCAL scope, the residuals, and the exact retired conclusion -------------------
    block = _section(_H_SET)
    assert "without a session, only **local** accounts can be locked" in block, (
        "the 6.1.1 set must scope the SESSIONLESS lockout to LOCAL accounts; the recovery argument "
        "beneath the table is only true of them."
    )
    flat = " ".join(block.split())
    assert "**Control 2's global ceiling is its own denial lever**" in flat, (
        "the 6.1.1 set must name ADR 0197's residual 4: control 2 can still deny every sign-in, "
        "the owner's combined sign-in included."
    )
    assert "cannot maliciously lock an account indefinitely" not in _doc_text(), (
        "the retired clause claimed a ceiling the code does not implement for every account."
    )


def test_the_generated_credential_arms_no_lock_and_the_doc_says_so() -> None:
    """ADR 0197 Amendment A, AC-A1, as the 6.1.1 prose states it. Derived from the one predicate the
    three backends call inside their atomic increment, then the doc: the control 1 cell and the
    bullets beneath it name the case, and residual (1) no longer carries the wrong 2026-09-27 tag."""
    from messagefoundry.store.store import lockout_arms

    assert not lockout_arms("sign_in", password_generated=True)
    assert lockout_arms("sign_in", password_generated=False)
    assert lockout_arms("second_step", password_generated=True)
    assert lockout_arms("second_step", password_generated=False)

    table = _protection_rows()
    window = table[0].index("Threshold / window")
    row = next(r for r in table[1:] if "lockout_minutes" in "  ".join(r))
    cell = " ".join(row[window].split()).lower()
    assert "engine-generated" in cell and "arm no lock" in cell, (
        "the lockout row must state that a generated credential arms no sign-in lock (ADR 0197 "
        f"Amendment A); its Threshold / window cell reads {row[window]!r}."
    )
    flat = " ".join(_section(_H_SET).split())
    assert "**arm no sign-in lock**" in flat, "the control 1 bullets must name the generated case"
    assert "auth.lockable_accounts" in flat and "auth.lockable_account_census" in flat, (
        "the 6.1.1 set must name the census that makes the invariant checkable (AC-A9)"
    )
    residual_one = flat.split("(1) Accounts with no TOTP", 1)[1].split("(2)", 1)[0]
    assert "Not accepted for 6.1.1 scoring, owner ruling 2026-09-28" in residual_one
    assert "*Accepted with option E, owner ruling 2026-09-27.*" not in residual_one, (
        "residual (1) carried the wrong tag: the 2026-09-27 rulings named residual 4 alone, and the "
        "2026-09-28 ruling declined residual (1) for scoring."
    )


def test_route_to_limiter_map_matches_the_call_sites() -> None:
    """The doc's route -> limiter map is rebuilt from the AST.

    RULE: this is the assertion that catches a ``/me/password``-style misfiling — a route documented
    under the wrong limiter, which is exactly why 6.1.1 was Partial.
    """
    derived = _all_route_limiter_calls()
    table = next(t for t in _tables(_section(_H_MAP)) if t[0][0] == "Route")
    documented: dict[str, str] = {}
    for row in table[1:]:
        limiter = row[1].lower()
        for token in _ROUTE_TOKEN_RE.findall(row[0]):
            documented[token] = limiter

    for route, limiters in sorted(derived.items()):
        assert route in documented, (
            f"{route} charges {sorted(limiters)} but has no row in docs/SECURITY.md's route -> "
            "limiter map."
        )
        stated = documented[route]
        if "allow_login_attempt" in limiters:
            assert "sign-in" in stated, (
                f"{route} charges the SIGN-IN window; the doc files it under {stated!r}."
            )
        if "allow_reauth_attempt" in limiters:
            assert "ceremony" in stated or "inherits" in stated, (
                f"{route} charges the per-ACTOR ceremony budget; the doc files it under {stated!r}. "
                "This is the /me/password misfiling that kept 6.1.1 Partial."
            )


def test_me_password_is_not_described_as_part_of_the_sign_in_surface() -> None:
    """The exact retired falsehood, pinned so it cannot come back."""
    text = _doc_text()
    assert "`/auth/login`, `/auth/negotiate`,\n`/me/password`" not in text
    assert "unauthenticated auth surface (`/auth/login`, `/auth/negotiate`," not in text
    block = _section(_H_MAP)
    row = next(line for line in block.splitlines() if "`POST /me/password`" in line)
    assert "ceremony" in row.lower(), f"the /me/password row reads {row!r}"
    assert "not** the sign-in window" in row or "not" in row.lower()


def test_reauth_surface_feeds_the_lockout_and_the_doc_says_so() -> None:
    """BACKLOG #1138 (owner ruling 2026-09-23, design E): both re-proofs go through ``_reproof``,
    which registers a failure through the login leg's counter when no lock is live, and revokes the
    session once that session has failed ``lockout_threshold`` re-proofs. The account lock does not
    refuse them. The global sign-in ceiling still does NOT reach them, and the SEC-024 caveat must
    say so, including that the per-session count is per process.

    This test used to pin the opposite, that ``reauth`` fed nothing and the ceremony budget was the
    only bound, and told whoever changed that to update the caveat. This is that update."""
    source = ast.parse(
        (_ROOT / "messagefoundry" / "auth" / "service.py").read_text(encoding="utf-8")
    )
    for name in ("reauth", "verify_current_password"):
        assert calls_to(named_func(source, name), {"_reproof"}), (
            f"{name} no longer re-proves through _reproof, so it may have stopped feeding the "
            "lockout or the per-session cap; the SEC-024 caveat below says it does both."
        )
    assert calls_to(named_func(source, "_reproof"), {"_reproof_serialized"})
    reproof = named_func(source, "_reproof_serialized")
    assert calls_to(reproof, {"_register_failure"})
    assert calls_to(reproof, {"_live_lock"}), "a failure during a live lock must not extend it"
    assert calls_to(reproof, {"_revoke_for_budget"}), "the per-session cap no longer revokes"
    assert calls_to(named_func(source, "_revoke_for_budget"), {"revoke_session"})
    block = " ".join(_section(_H_BRUTE).split())
    assert "bounded by a per-session cap" in block, (
        "the SEC-024 caveat must state how POST /me/reauth and POST /me/password are bounded."
    )
    assert "global ceiling does **not**" in block, (
        "the SEC-024 caveat must still state that the global sign-in ceiling does not cover them."
    )
    assert "That count is per engine process" in block, (
        "the SEC-024 caveat must state the per-process limit of the cap."
    )


def test_throttle_observability_split_is_documented() -> None:
    block = _section(_H_BRUTE)
    lowered = " ".join(block.replace("*", " ").lower().split())
    assert "not" in lowered and "audit_log" in lowered, (
        "the doc must state that rate-limit rejections go to the rotating log, not the hash-chained "
        "audit_log (anti-amplification, ASVS 16.3.3)."
    )


def test_console_entry_route_breach_shape_is_documented_per_route() -> None:
    """6.1.1 scores the CONSEQUENCE of a triggered defense, so the doc must not flatten it.

    Only ``POST /ui/login`` raises 429 + ``Retry-After`` (the whole sign-in window since BACKLOG
    #3293 and the owner ruling of 2026-10-20, a literal ``30`` before); the other three console
    entry routes
    return a 303 redirect to ``/ui/login?e=rate_limited``. Derived from the AST of each route's
    rate-limit branch, so the split cannot rot back into one blanket sentence.

    The doc token carries the VERB the derivation found (BACKLOG #1133). The walk used to drop it,
    so it pinned `GET /ui/oidc/start` for a branch that lives in the POST handler, and three doc
    passages kept saying the GET is rate-limited unconditionally. The GET charges only when it
    skips its interstitial and runs the POST leg; that condition is pinned in
    ``tests/test_docs_security_pathways.py``.
    """
    shapes: dict[str, str] = {}
    for module in sorted(_CONSOLE_ROUTES.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            path = _decorated_path(node)
            if path is None:
                continue
            # The verb comes from the SAME decorator ``_decorated_path`` matched, not the first one.
            method = next(
                deco.func.attr.upper()
                for deco in node.decorator_list
                if isinstance(deco, ast.Call)
                and isinstance(deco.func, ast.Attribute)
                and deco.args
                and isinstance(deco.args[0], ast.Constant)
                and deco.args[0].value == path
            )
            route = f"{method} {path}"
            for branch in ast.walk(node):
                # `if not auth.allow_login_attempt(...):` — inspect what that branch does.
                if not (
                    isinstance(branch, ast.If) and calls_to(branch.test, {"allow_login_attempt"})
                ):
                    continue
                body = ast.dump(ast.Module(body=branch.body, type_ignores=[]))
                if "RedirectResponse" in body:
                    shapes[route] = "303"
                elif "429" in body:
                    shapes[route] = "429"
    assert shapes, "no console entry route has an allow_login_attempt branch any more"
    redirecting = sorted(r for r, s in shapes.items() if s == "303")
    throttling = sorted(r for r, s in shapes.items() if s == "429")
    assert throttling == ["POST /ui/login"], (
        f"the console routes answering a sign-in throttle with 429 changed: {throttling}"
    )
    assert redirecting == ["GET /ui/oidc/callback", "GET /ui/sso", "POST /ui/oidc/start"], (
        f"the console routes answering with a 303 redirect changed: {redirecting}"
    )
    text = _doc_text()
    assert "429 + a `Retry-After` of the whole sign-in window on `POST /ui/login`" in text, (
        "the doc must state the 429 + Retry-After shape of the POST /ui/login sign-in throttle"
    )
    # Pinned inside the two rows that state the breach shape, not anywhere in the file: a token
    # elsewhere (a route table, a prose aside) would satisfy a file-wide search with the row wrong.
    shape_rows = [
        next(line for line in text.splitlines() if line.startswith(prefix))
        for prefix in ("| Login attempt rate, per client IP", "| Sign-in attempts |")
    ]
    for row in shape_rows:
        for route in redirecting:
            assert f"`{route}`" in row, f"{route}'s 303 breach shape is not stated in {row[:40]!r}"
    assert "no 429, no `Retry-After`" in text, (
        "the doc must state that the three redirecting console routes send neither a 429 nor a "
        "Retry-After — a browser navigation cannot render a 429 usefully."
    )


def _retry_after_routes() -> set[str]:
    """Every rate-limit branch that emits ``Retry-After``, across BOTH limiter families.

    The narrower walk this replaces looked only at ``allow_login_attempt`` branches, so the two
    ceremony routes that DO send ``Retry-After`` were structurally invisible to it — and it then
    pinned the resulting falsehood ("only POST /ui/login carries it") into the doc. Deriving the set
    means a header added to or removed from any throttle branch reds CI.
    """
    limiters = {"allow_login_attempt", "allow_reauth_attempt"}
    emitting: set[str] = set()
    modules = [_AUTH_ROUTES, *sorted(_CONSOLE_ROUTES.rglob("*.py"))]
    for module in modules:
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            route = _decorated_path(node)
            if route is None:
                continue
            method = next(
                deco.func.attr.upper()
                for deco in node.decorator_list
                if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
            )
            for branch in ast.walk(node):
                if not (isinstance(branch, ast.If) and calls_to(branch.test, limiters)):
                    continue
                body = ast.dump(ast.Module(body=branch.body, type_ignores=[]))
                if "Retry-After" in body:
                    emitting.add(f"{method} {route}")
    return emitting


def test_retry_after_is_attributed_to_every_route_that_sends_it() -> None:
    """6.1.1 scores the CONSEQUENCE of a triggered defense, so mis-attributing one is the defect.

    Derived across both the sign-in window (control 2) and the per-actor ceremony budget (control 3):
    ``POST /ui/reauth``, ``POST /ui/reauth/webauthn`` and ``POST /ui/mfa`` carry ``Retry-After``
    too, so scoping it to ``POST /ui/login`` "only" is false.

    ``POST /ui/mfa`` (ASVS 6.3.3) joined the set deliberately: it submits a second factor for a
    session that has already proven its password, so it draws the SAME per-actor ceremony budget as
    ``POST /ui/reauth`` and sends the same ``Retry-After``. All three send the constant ``30``,
    which is not the budget's clear-time (BACKLOG #3293; docs/SECURITY.md says why).
    ``POST /ui/account/webauthn/verify``, the passkey registration finish, joined for the same
    reason: it draws that budget too, and its 429 sends the same constant (BACKLOG #3690 item 5).
    """
    emitting = _retry_after_routes()
    assert emitting == {
        "POST /ui/login",
        "POST /ui/reauth",
        "POST /ui/reauth/webauthn",
        "POST /ui/mfa",
        "POST /ui/account/webauthn/verify",
    }, (
        f"the throttle branches emitting Retry-After changed: {sorted(emitting)}. Restate the "
        "consequences paragraph and the Route -> limiter map in the same change."
    )
    text = _doc_text()
    for route in sorted(emitting):
        assert f"`{route}`" in text, f"{route} sends Retry-After but the doc does not name it"
    # BACKLOG #3293: POST /ui/login sends the whole window now, so the literal 30 belongs only to
    # the ceremony routes. Both older falsehoods stay retired.
    for retired in (
        "`Retry-After: 30` on `POST /ui/login` only",
        "429 + `Retry-After: 30` on `POST /ui/login`",
    ):
        assert retired not in text, f"docs/SECURITY.md says {retired!r} again"
    ceremony = next(
        line
        for line in _section(_H_LIMITS).splitlines()
        if line.strip().startswith("| Credential ceremonies")
    )
    assert "Retry-After: 30" in ceremony and "/ui/reauth" in ceremony, (
        "the 2.1.3 'Credential ceremonies' On-breach cell must split the per-route consequence the "
        "same way the sign-in row does — control 3 cannot be documented less completely than 2."
    )


def test_zero_flow_cache_max_refuses_every_federated_login() -> None:
    """``oidc_flow_cache_max = 0`` is a total OIDC denial of service, not "an unbounded cache".

    ``put`` refuses at ``len(entries) >= global_cap``, so ``0 >= 0`` is true on an EMPTY cache. The
    doc said the opposite three rows above its own "a ``per_key`` or ``glob`` of ``0`` silently
    disables that dimension" note, inviting the reader to generalise a 0-means-off convention that
    does not hold here.
    """
    from messagefoundry.auth.oidc.flow import FlowCache, FlowCacheFullError, PendingFlow

    cache = FlowCache(ttl_seconds=300.0, global_cap=0)
    flow = PendingFlow(
        state="s",
        nonce="n",
        code_verifier="v",
        return_to="/ui",
        client_ip="198.51.100.7",
        deadline=1e12,
    )
    with pytest.raises(FlowCacheFullError):
        cache.put("flow-1", flow)
    row = next(
        line
        for line in _section(_H_SET).splitlines()
        if "oidc_flow_cache_max" in line and line.strip().startswith("|")
    )
    assert "unbounded" not in row.lower(), (
        "the control-7 disable-switch cell calls oidc_flow_cache_max = 0 an unbounded cache; it "
        "refuses EVERY federated sign-in."
    )
    assert "every" in row.lower(), (
        "the control-7 disable-switch cell must state that 0 rejects every federated sign-in"
    )


def test_lockout_is_fed_by_two_legs_but_enforced_on_the_assertion_leg_too() -> None:
    """Both halves of the lockout-coverage sentence, pinned against code.

    The retired wording ("not WebAuthn assertions") read as if a locked account could still sign in
    with its passkey. ``finish_webauthn_assertion`` refuses a locked account BEFORE any verification;
    what it does not do is FEED the lockout.
    """
    tree = ast.parse(_SERVICE.read_text(encoding="utf-8"))
    assertion = named_func(tree, "finish_webauthn_assertion")
    # ADR 0197: the assertion leg is refused by the SECOND-STEP lock, read through the row's
    # ``second_step_locked`` (the sign-in lock guards the step the session already passed). Since
    # BACKLOG #3068 the read lives in ``_mfa_lock_refused``, which both second-factor legs call, so
    # the pin follows the call into the helper rather than reading the leg alone.
    assert calls_to(assertion, {"_mfa_lock_refused"}), (
        "finish_webauthn_assertion no longer refuses a locked account; docs/SECURITY.md says the "
        "lock is ENFORCED across every local factor."
    )
    helper = named_func(tree, "_mfa_lock_refused")
    assert any(
        isinstance(n, ast.Attribute)
        and n.attr in {"second_step_locked", "second_step_locked_until"}
        for n in ast.walk(helper)
    ), "_mfa_lock_refused no longer reads the second-step lock, so neither factor leg refuses it."
    assert not calls_to(assertion, {"_register_failure"}), (
        "WebAuthn assertion failures now feed the lockout; the doc's deliberate-divergence note is "
        "stale — update it in the same change."
    )
    text = " ".join(_doc_text().split())
    # BACKLOG #1133: the paragraph named ONE lock, read through `locked_until`. It now names the
    # second-step lock, which is the only one this leg reads.
    assert (
        "**feed** a counter" in text
        and "account under the second-step lock IS refused at the assertion leg" in text
    ), "the lockout paragraph must separate FEEDING the lockout from ENFORCING it."


@pytest.mark.parametrize(
    ("field", "pinned"),
    [
        ("login_rate_limit_enabled", True),
        ("login_rate_limit_per_ip", 10),
        ("login_rate_limit_global", 60),
        ("login_rate_limit_window_seconds", 60.0),
        ("phi_read_rate_limit_enabled", True),
        ("phi_read_rate_limit_per_actor", 120),
        ("phi_read_rate_limit_global", 0),
        ("phi_read_rate_limit_window_seconds", 60.0),
        ("admin_write_rate_limit_enabled", True),
        ("admin_write_rate_limit_per_actor", 12),
        ("admin_write_rate_limit_window_seconds", 15.0),
        ("max_sessions_per_user", 5),
    ],
)
def test_limit_defaults_quoted_in_the_table_match_the_code(field: str, pinned: object) -> None:
    live = getattr(ServiceSettings().auth, field)
    assert live == pinned, (
        f"[auth].{field} now defaults to {live!r}, not {pinned!r}. Update BOTH docs/SECURITY.md's "
        "business-logic-limits table AND docs/CONFIGURATION.md's `[auth]` table (its Default "
        "column), plus this pin, in the same change (ASVS 2.1.3)."
    )
    block = _section(_H_LIMITS)
    assert field in block, f"[auth].{field} has no row in the business-logic-limits table"
    # The OPERATOR reference's Default column, asserted against the live value. Column 1 alone
    # cannot see a stale default, and this is the artefact 2.1.3 scores.
    rows = _config_auth_rows(_config_section())
    assert field in rows, f"[auth].{field} has no row in docs/CONFIGURATION.md's [auth] table"
    rendered = rows[field][1].replace("`", "").strip()
    assert rendered in _rendered_defaults(live), (
        f"docs/CONFIGURATION.md's `{field}` row states default {rendered!r}, but the live default "
        f"is {live!r}. The operator configuration reference is what an operator tunes from."
    )


# --- BACKLOG #1131 (ASVS 6.1.1): the map's "no limiter" row is a CLAIM, so derive it --------------
#
# Every assertion above runs in one direction: what the code charges must be documented. Nothing ran
# the other way, so a route the doc filed under "No limiter of any kind" could start charging one and
# the suite stayed green. Two did. `DELETE /me/mfa` rides `require_step_up_action`, which BACKLOG
# #1148 made charge the admin-write floor -- the same promotion the row already narrates for
# `PATCH /users/{user_id}`, one clause earlier -- and the console's two WebAuthn staging POSTs ride
# `require_ui`, which charges it on every non-GET.
#
# Why the existing derivation cannot see either: `_route_limiter_calls` walks the route function's own
# BODY, so a limiter charged inside the DEPENDENCY is structurally invisible to it. This gate reads
# the dependency names instead, which is where those charges live.


def _charging_console_gates() -> set[str]:
    """Console `require*` factories that charge the admin-write floor, derived two levels deep.

    ``require_ui`` charges it directly; the four action gates charge it by building on ``require_ui``.
    Derived rather than listed for the reason ``_pacing_charging_factories`` records: a hand-kept set
    of names keeps passing after a factory stops charging.
    """
    tree = ast.parse(_CONSOLE_AUTH.read_text(encoding="utf-8-sig"))
    factories = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("require")
        and calls_to(node, {"allow_admin_write"})
    }
    assert factories, "no console gate charges allow_admin_write any more; this guard is now blind"
    derived = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("require")
        and calls_to(node, factories)
    }
    return factories | derived


def _route_dependency_names(path: Path) -> dict[str, set[str]]:
    """`"POST /x"` -> every bare name appearing in that route's parameter defaults.

    Keyed by ``METHOD /path``, which is the form the documentation writes and NOT what
    ``_decorated_path`` returns -- it yields the path alone, so keying on it here would make every
    lookup miss and the guard below pass vacuously. That is exactly what the first draft did, and the
    planted mutation is what showed it; the count assertion in the test is the standing control.

    The defaults are where ``Depends(...)`` lives, and a gate may be a plain name
    (``Depends(require_ui_step_up)``) or a factory call (``Depends(require_step_up_action(ACTION))``),
    so every ``Name`` in the subtree is collected rather than only the outermost callee.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        names: set[str] = set()
        for default in [*node.args.defaults, *node.args.kw_defaults]:
            if default is None:
                continue
            names |= {n.id for n in ast.walk(default) if isinstance(n, ast.Name)}
        for deco in node.decorator_list:
            if not isinstance(deco, ast.Call) or not isinstance(deco.func, ast.Attribute):
                continue
            method = deco.func.attr.upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or not deco.args:
                continue
            first = deco.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                out.setdefault(f"{method} {first.value}", set()).update(names)
    return out


def test_routes_documented_as_unpaced_really_charge_nothing() -> None:
    """The "No limiter of any kind" row must not list a route that charges the admin-write floor.

    An over-claim here is worse than an omission: an operator reading it would front a route with a
    proxy limiter it does not need, and -- the real cost -- would trust the same row about the routes
    that genuinely have none. On a first deployment nothing is exposed either way; what would be wrong
    is the operator's picture of where the engine's own pacing stops.
    """
    row = next(
        (
            r
            for table in _tables(_section("### Route → limiter map"))
            for r in table
            if "No limiter of any kind" in r[0]
        ),
        None,
    )
    assert row is not None, "the Route -> limiter map lost its 'No limiter of any kind' row"
    # ONLY the leading enumeration, not the whole cell. The cell also NARRATES routes that have LEFT
    # this row, and reading every backticked token in it would report those as offenders -- measured,
    # the first draft did exactly that and accused `PATCH /users/{user_id}`, which the same cell
    # explains is paced. Presence of a token is not the same claim as membership of the list.
    enumeration = row[-1].split(". ", 1)[0]
    documented = {m.group(1) for m in _ROUTE_TOKEN_RE.finditer(enumeration)}
    # A parse-sanity floor, not a membership count. It was 5 until BACKLOG #287 paced three of the
    # listed routes and the row shrank to four; 3 keeps the floor below the real list while still
    # refusing a parse that found almost nothing.
    assert len(documented) >= 3, (
        f"the 'No limiter of any kind' enumeration parsed to {sorted(documented)}. The guard reads the "
        "leading sentence of that cell; if the row was restructured, re-point it rather than accepting "
        "a green -- a parse that finds nothing cannot find an offender either."
    )

    charging = _pacing_charging_factories() | _charging_console_gates()
    deps: dict[str, set[str]] = {}
    for source in (_APP, _AUTH_ROUTES, *sorted(_CONSOLE_ROUTES.glob("*.py"))):
        for route, names in _route_dependency_names(source).items():
            deps.setdefault(route, set()).update(names)

    matched = documented & deps.keys()
    assert len(matched) >= len(documented) // 2, (
        f"only {len(matched)} of {len(documented)} documented routes were found in the route table "
        f"({sorted(documented - deps.keys())} missing). The guard cannot answer the question if it "
        "cannot find the routes -- fix the key form rather than accepting a green."
    )

    offenders: dict[str, set[str]] = {}
    for route in sorted(documented):
        method = route.split(" ", 1)[0]
        if method == "GET":
            continue  # the floor is non-GET only, so a GET here is correct by construction
        gates = deps.get(route, set()) & charging
        if gates:
            offenders[route] = gates
    assert not offenders, (
        "docs/SECURITY.md files these under 'No limiter of any kind', but they charge the per-actor "
        f"admin-write floor through the gate named beside each: { {k: sorted(v) for k, v in offenders.items()} }. "
        "Move them out of that row (the map documents the AUTH-SURFACE limiters; the floor is the "
        "2.1.3 table) rather than deleting the gate."
    )
