# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Doc-drift guard for the comparative authentication-strength table (ASVS 6.1.3).

6.1.3 asks that the *relative strength* of every authentication pathway be documented. The table was
scored Partial because it had three rows while five pathways shipped — OIDC federation and the mTLS
service-identity plane were both live and both absent. A table that silently falls one pathway behind
is the defect itself, so the row set is keyed on **code artefacts existing**, not on a hardcoded list:
the interactive pathways are enumerated from the ``AuthService`` entry points that mint a
``LoginOutcome``, and each row is additionally anchored to the setting that turns it on: a settings
field, or for the ingest-plane pathway a connector-factory parameter.

Also pins the numbers the table quotes (lockout, MFA-claim gate, the sign-in window's two dimensions,
the reconciler default) to the live defaults, and asserts the two corrected falsehoods cannot return.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
import functools
import inspect
import itertools
import logging
import re
import subprocess
import textwrap
import typing
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _mfa_grant import keyword_values, mfa_grant_values
from pydantic import BaseModel

from messagefoundry.api import security as api_security
from messagefoundry.api.security import _PHI_VIEW_PERMISSIONS, require_service_cert
from messagefoundry.auth import service as service_module
from messagefoundry.auth.identity import AuthProvider
from messagefoundry.auth.permissions import (
    BUILTIN_ROLE_PERMISSIONS,
    CUSTOM_ROLE_FORBIDDEN_PERMISSIONS,
    CustomRoleError,
    Permission,
    Role,
    validate_custom_role_permissions,
)
from messagefoundry.auth.policy import PasswordPolicy
from messagefoundry.auth.service import AuthService, _directory_login_refusal
from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.settings import ApiSettings, AuthSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import MLLP, Http, WiringError
from messagefoundry.pipeline.wiring_runner import check_inbound_revocation
from messagefoundry.store.store import LockoutCounter, UserRecord, lockout_escalates
from tests._ast_sites import call_sites
from tests._sign_in_claim import SIGN_IN_CLAIM

_ROOT = Path(__file__).resolve().parent.parent
_DOC = _ROOT / "docs" / "SECURITY.md"
_HEADING = "### Authentication pathways — comparative strength"

#: The interactive entry points that mint a session. Derived by introspection so a NEW interactive
#: pathway landing without a comparative-strength row reds CI.
_LOGIN_ENTRY_POINTS = frozenset(
    {"login", "authenticate_kerberos", "complete_oidc_login", "authenticate_oidc"}
)

#: Row token -> the setting whose existence proves the pathway still ships: a settings-model field, or
#: a parameter of a connector factory. ``None`` = always available (Local needs no switch). ``mTLS`` is
#: the fifth pathway and the first non-interactive one; HTTP intake authentication is the sixth, on the
#: ingest plane (owner ruling 2026-09-23: ``intake_auth`` IS an authentication pathway). MLLP intake
#: authentication, ``tls_client_subjects``, is the seventh, counted by the record's criterion rather
#: than by that ruling, which named ``intake_auth`` only: a connector-factory parameter that
#: authenticates a submitting peer by a subject list is a pathway (BACKLOG #4907).
_PATHWAY_ANCHORS: dict[str, tuple[Callable[..., Any], str] | None] = {
    "**Local**": None,
    "**AD**": (AuthSettings, "ad_enabled"),
    "**Kerberos / SPNEGO**": (AuthSettings, "kerberos_enabled"),
    "**OIDC federation**": (AuthSettings, "oidc_enabled"),
    "**mTLS service identity**": (ApiSettings, "tls_client_cert_identities"),
    "**HTTP intake authentication**": (Http, "intake_auth"),
    "**MLLP intake authentication**": (MLLP, "tls_client_subjects"),
}

#: Pathways that live on the INGEST plane rather than the engine API. Neither the ``AuthService``
#: derivation nor the ``api.security`` factory derivation can see them, so the set is checked against
#: the ``config.wiring`` factories that take one of :data:`_INGEST_AUTH_PARAMETERS` instead (see
#: ``test_ingest_plane_pathways_are_derived_from_the_connector_factories``).
_INGEST_PLANE_PATHWAYS = frozenset(
    {"**HTTP intake authentication**", "**MLLP intake authentication**"}
)
_INGEST_PLANE_FACTORIES = frozenset({"Http", "MLLP"})
#: The connector-factory parameters that authenticate a submitting peer: ``Http``'s ``intake_auth``
#: and ``MLLP``'s ``tls_client_subjects`` (BACKLOG #4907).
_INGEST_AUTH_PARAMETERS = frozenset({"intake_auth", "tls_client_subjects"})

#: Companion-table row labels, in the primary table's order. The two tables label rows differently,
#: so the order check needs the mapping rather than a string compare.
_COMPANION_LABELS = (
    "**Local**",
    "**AD**",
    "**Kerberos**",
    "**OIDC**",
    "**mTLS**",
    "**HTTP intake**",
    "**MLLP intake**",
)

#: Tokens the numbered-6.1.3 paragraph must enumerate — it is the artefact that cites the requirement.
_PARAGRAPH_TOKENS = (
    "Local",
    "AD",
    "Kerberos",
    "OIDC",
    "mTLS",
    "intake_auth",
    "tls_client_subjects",
)

#: Every public dependency factory in ``messagefoundry.api.security``. The interactive derivation
#: above covers ``AuthService``; this covers the NON-interactive plane, which is where a new
#: authentication mechanism (an HMAC-signed service call, an API key, a second cert plane) would land
#: and, without this, would ship with no comparative-strength row and no test failure.
_REQUIRE_FACTORIES = frozenset(
    {
        "require",
        "require_monitoring_read",
        "require_paced",
        "require_phi_read",
        "require_reauth_only",
        "require_reauth_only_action",
        "require_service_cert",
        "require_step_up",
        "require_step_up_action",
    }
)

#: The subset that authenticates by something OTHER than a bearer session token. Each one is a
#: distinct authentication pathway and needs its own comparative-strength row.
_NON_BEARER_FACTORIES = frozenset({"require_service_cert"})


def _doc_text() -> str:
    return _DOC.read_text(encoding="utf-8")


def _section() -> str:
    lines = _doc_text().splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(_HEADING)), None)
    assert start is not None, (
        f"docs/SECURITY.md no longer has the heading {_HEADING!r}. ASVS 6.1.3's evidence cite points "
        "at that section — rename it and this guard together."
    )
    out: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("###") or line.startswith("## "):
            break
        out.append(line)
    return "\n".join(out)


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


def _primary_table() -> list[list[str]]:
    for table in _tables(_section()):
        if table[0] == ["Pathway", "Factor", "Brute-force defense", "Notes"]:
            return table
    raise AssertionError(
        "the comparative-strength table's 4-column shape "
        "(| Pathway | Factor | Brute-force defense | Notes |) is gone — 6.1.3's evidence cite points "
        "at that artefact, so grow it, do not restructure it."
    )


def test_primary_table_keeps_its_shape_and_has_one_row_per_pathway() -> None:
    table = _primary_table()
    body = table[1:]
    assert len(body) == len(_PATHWAY_ANCHORS), (
        f"the comparative-strength table has {len(body)} body rows; {len(_PATHWAY_ANCHORS)} "
        "authentication pathways ship. RULE: every shipped authentication pathway needs a row "
        "(ASVS 6.1.3)."
    )


def test_row_count_tracks_the_login_entry_points_in_code() -> None:
    """The interactive pathway set is derived from the code, so a new one reds CI.

    RULE: a new ``AuthService`` coroutine returning a ``LoginOutcome`` is a new authentication pathway
    and needs a comparative-strength row.
    """
    derived = {
        name
        for name, member in inspect.getmembers(AuthService, inspect.iscoroutinefunction)
        if not name.startswith("_")
        and "LoginOutcome" in str(inspect.signature(member).return_annotation)
    }
    assert derived == _LOGIN_ENTRY_POINTS, (
        f"the AuthService login entry points changed: {sorted(derived ^ _LOGIN_ENTRY_POINTS)}. A new "
        "one is a new authentication pathway — add its row to docs/SECURITY.md's comparative-strength "
        "table and update this guard in the same change (ASVS 6.1.3)."
    )
    # complete_oidc_login + authenticate_oidc are two legs of ONE pathway, so 4 entry points collapse
    # to 3 interactive pathways beyond Local; +Local +mTLS = 5 API-plane rows, +HTTP intake on the
    # ingest plane = 6 (owner ruling 2026-09-23), +MLLP intake on the ingest plane = 7 (#4907).
    assert len(_PATHWAY_ANCHORS) == 7
    # BLIND SPOT CLOSED. The public-coroutine derivation above cannot see a new pathway added
    # through the EXISTING public entry point: ``login()`` dispatches on ``AuthProvider`` into a
    # PRIVATE ``_login_<provider>`` coroutine, so a new enum member + ``_login_saml`` would change
    # none of the three code-anchored assertions and would ship with no row and green CI.
    assert {member.name for member in AuthProvider} == {"LOCAL", "AD"}, (
        f"AuthProvider gained or lost a member ({sorted(m.name for m in AuthProvider)}). A provider "
        "is an authentication pathway: add its comparative-strength row to docs/SECURITY.md and "
        "update this guard in the same change (ASVS 6.1.3)."
    )
    private = {
        name
        for name, member in inspect.getmembers(AuthService, inspect.iscoroutinefunction)
        if name.startswith("_login")
        and "LoginOutcome" in str(inspect.signature(member).return_annotation)
    }
    # `_login_ad` was DELETED, not renamed: the AD password sign-in is retired (BACKLOG #1137), so
    # `login()` dispatches into exactly one private leg. Shrinking this set is the deliberate update
    # the retirement owed the guard -- the guard itself is unweakened, because it still fails on any
    # `_login_*` appearing, which is the direction that ships an undocumented pathway.
    assert private == {"_login_local"}, (
        f"the private login coroutines changed: {sorted(private ^ {'_login_local'})}. A new `_login_*` "
        "returning a LoginOutcome is a new authentication pathway and needs a comparative-strength row "
        "in docs/SECURITY.md (ASVS 6.1.3)."
    )


def test_every_pathway_row_is_anchored_to_a_live_code_artefact() -> None:
    # Row LABELS, in order, not a substring of the section: the lead paragraph bolds some of these
    # names too, so a section-wide search passes with the row deleted.
    labels = [r[0] for r in _primary_table()[1:]]
    assert [
        next((t for t in _PATHWAY_ANCHORS if lab.startswith(t)), lab) for lab in labels
    ] == list(_PATHWAY_ANCHORS), (
        f"the comparative-strength rows are {labels}; expected {list(_PATHWAY_ANCHORS)} in order"
    )
    for token, anchor in _PATHWAY_ANCHORS.items():
        if anchor is None:
            continue
        owner, field = anchor
        if isinstance(owner, type) and issubclass(owner, BaseModel):
            present = field in owner.model_fields
        else:
            present = field in inspect.signature(owner).parameters
        assert present, (
            f"{owner.__name__}.{field} no longer exists, but docs/SECURITY.md still tabulates the "
            f"{token} pathway. Remove the row or fix the anchor."
        )


def test_companion_table_covers_the_remaining_strength_dimensions() -> None:
    """The four primary columns cannot carry phishing/replay/storage/MFA/revocation, so a companion
    table does — with the same rows, in the same order."""
    tables = _tables(_section())
    companion = [
        t for t in tables if t[0][:2] == ["Pathway", "Phishing resistance"] and "Revocation" in t[0]
    ]
    assert companion, (
        "the companion comparative table (| Pathway | Phishing resistance | Replay resistance | "
        "Credential stored by the engine | MFA support | Revocation |) is missing."
    )
    body = companion[0][1:]
    assert len(body) == len(_PATHWAY_ANCHORS) == len(_COMPANION_LABELS)
    assert [r[0] for r in body] == list(_COMPANION_LABELS), (
        f"the companion rows are {[r[0] for r in body]}; expected {list(_COMPANION_LABELS)}, the "
        "primary table's pathways in the primary table's order"
    )


def test_ingest_plane_pathways_are_derived_from_the_connector_factories() -> None:
    """RULE: a connector factory that takes ``intake_auth`` authenticates a submitting peer, which
    the owner ruled (2026-09-23) is an authentication pathway. A second one needs its own row.
    ``MLLP``'s ``tls_client_subjects`` is the second (BACKLOG #4907)."""
    import messagefoundry.config.wiring as wiring

    factories = {
        name
        for name, member in inspect.getmembers(wiring, inspect.isfunction)
        if member.__module__ == wiring.__name__
        and _INGEST_AUTH_PARAMETERS & set(inspect.signature(member).parameters)
    }
    assert factories == _INGEST_PLANE_FACTORIES, (
        f"the connector factories taking {sorted(_INGEST_AUTH_PARAMETERS)} changed: "
        f"{sorted(factories)}. Each is an "
        "ingest-plane authentication pathway -- give it a comparative-strength row in "
        "docs/SECURITY.md and update _INGEST_PLANE_PATHWAYS in the same change (ASVS 6.1.3)."
    )
    assert len(_INGEST_PLANE_PATHWAYS) == len(_INGEST_PLANE_FACTORIES)
    assert set(_PATHWAY_ANCHORS) >= _INGEST_PLANE_PATHWAYS, (
        "_INGEST_PLANE_PATHWAYS names a row label that _PATHWAY_ANCHORS does not carry"
    )


@pytest.mark.parametrize(
    ("model", "field", "pinned", "rendered"),
    [
        # Every rendered token is SETTING-SPECIFIC. Two cases sharing one generic phrase (both were
        # "defaults **on**") make each other vacuous: delete one doc mention and the other still
        # satisfies both parametrized cases.
        (
            AuthSettings,
            "oidc_require_mfa_claim",
            True,
            "`[auth].oidc_require_mfa_claim` defaults **on**",
        ),
        # The MODEL field stays `AuthSettings.require_mfa` (the internal desugared field), but the
        # OPERATOR-FACING key is `[security].require_mfa`: `("auth", "require_mfa")` is in
        # `_RELOCATED_TO_SECURITY`, so the `[auth]` spelling raises at load and `serve` exits 2. The
        # rendered token has to quote the key an operator can actually set, or this guard pins the
        # documentation to a config that cannot start.
        (AuthSettings, "require_mfa", True, "`[security].require_mfa` defaults **on**"),
        (
            AuthSettings,
            "ad_session_recheck_seconds",
            300,
            "`[auth].ad_session_recheck_seconds` (default **300 s**)",
        ),
        (
            AuthSettings,
            "oidc_username_strip_domain",
            True,
            "`[auth].oidc_username_strip_domain` is on (default)",
        ),
        # NB: login_rate_limit_per_ip / _global are deliberately NOT pinned here — this section never
        # quotes 10 or 60, so a token like "per client IP" would match unrelated prose. They are
        # pinned where the table actually quotes them: tests/test_security_doc_rate_limits.py's
        # 6.1.1 protection-set and 2.1.3 limits guards.
    ],
)
def test_quoted_defaults_still_match_the_code(
    model: type[BaseModel], field: str, pinned: object, rendered: str
) -> None:
    assert model.model_fields[field].default == pinned, (
        f"{model.__name__}.{field} now defaults to {model.model_fields[field].default!r}, not "
        f"{pinned!r}. The comparative-strength table quotes it — update both together."
    )
    assert rendered in _section(), (
        f"the comparative-strength section no longer states {rendered!r} for {field}"
    )


def test_lockout_numbers_quoted_in_the_local_row_match_the_policy() -> None:
    policy = PasswordPolicy()
    assert (policy.lockout_threshold, policy.lockout_minutes) == (5, 15)
    row = next(r for r in _primary_table()[1:] if r[0].startswith("**Local**"))
    assert "5/15 min" in row[2], (
        "the Local row must quote the real lockout (5 failures / 15 min); it currently reads "
        f"{row[2]!r}"
    )


def test_mtls_row_states_the_phi_fence_that_the_code_enforces() -> None:
    """The mTLS row's PHI-fence claim is tied to the behaviour, not just to prose."""
    assert _PHI_VIEW_PERMISSIONS, "the PHI-view fence set is empty"
    with pytest.raises(ValueError):
        require_service_cert(Permission.MESSAGES_VIEW_RAW)
    row = next(r for r in _primary_table()[1:] if r[0].startswith("**mTLS"))
    notes = row[3].lower()
    for claim in ("no session", "no mfa", "no step-up", "phi-fenced"):
        assert claim in notes, f"the mTLS row must state {claim!r}"


def test_the_numbered_paragraph_enumerates_every_pathway() -> None:
    """The paragraph citing ASVS 6.1.3 by number is the scored artefact, so it must be complete."""
    block = _section()
    marker = "ASVS 6.1.3"
    assert marker in block, "the section must still cite ASVS 6.1.3 by number"
    paragraph = block[block.index(marker) :]
    missing = [t for t in _PARAGRAPH_TOKENS if t not in paragraph]
    assert not missing, (
        f"the ASVS 6.1.3 paragraph does not enumerate {missing}; it must state which controls do and "
        f"do not cover every one of the {len(_PATHWAY_ANCHORS)} pathways."
    )


def test_the_pathway_count_sentence_matches_the_row_set() -> None:
    """The sentence that makes the count is what a reader quotes, so it must equal the rows.

    It said **Five** while HTTP intake authentication shipped outside it; the owner ruled on
    2026-09-23 that ``intake_auth`` is a sixth pathway, so a count that drifts from the row set again
    reds here rather than going unnoticed.
    """
    words = {4: "Four", 5: "Five", 6: "Six", 7: "Seven", 8: "Eight", 9: "Nine", 10: "Ten"}
    count = len(_PATHWAY_ANCHORS)
    expected = f"**{words.get(count, str(count))}** authentication pathways ship"
    assert expected in _section(), (
        f"the section must open with {expected!r}: the row set has {len(_PATHWAY_ANCHORS)} pathways."
    )


def test_the_intake_row_states_the_modes_and_the_unauthenticated_default() -> None:
    """The HTTP intake row is derived from ``Http()``'s signature, not typed from memory.

    RULE: the modes it names are exactly the ``intake_auth`` Literal, and it states the shipped
    default plainly, because that default admits an unauthenticated peer.
    """
    param = inspect.signature(Http).parameters["intake_auth"]
    # ``wiring.py`` uses postponed annotations, so the raw annotation is a string; resolve it.
    modes = typing.get_args(typing.get_type_hints(Http)["intake_auth"])
    assert param.default == "none" and "none" in modes, (
        f"Http(intake_auth=...) now defaults to {param.default!r}; restate the intake rows and the "
        "count sentence in docs/SECURITY.md."
    )
    row = next(r for r in _primary_table()[1:] if r[0].startswith("**HTTP intake"))
    joined = " ".join(row)
    missing = [m for m in modes if f"`{m}`" not in joined]
    assert not missing, f"the HTTP intake row does not name the intake_auth mode(s) {missing}"
    assert "The default is `none`" in row[1], (
        "the HTTP intake Factor cell must state the unauthenticated default in so many words"
    )
    for claim in ("no session", "no mfa", "no step-up"):
        assert claim in row[3].lower(), f"the HTTP intake row must state {claim!r}"
    lead = _section().split("| Pathway |", 1)[0]
    assert 'intake_auth = "none"' in lead, (
        "the count sentence above the table must state the intake default, not leave it to a cell"
    )


def _passes_header(source: str, name: str, value: str) -> bool:
    """Whether a call in ``source`` passes ``headers={name: value, ...}`` as string literals.

    An AST read, not a substring scan (BACKLOG #1818): a comment or docstring in the function that
    quotes the header kept the old scan green after the real header was changed.
    """
    return any(
        isinstance(node, ast.keyword)
        and node.arg == "headers"
        and isinstance(node.value, ast.Dict)
        and any(
            isinstance(k, ast.Constant)
            and k.value == name
            and isinstance(v, ast.Constant)
            and v.value == value
            for k, v in zip(node.value.keys, node.value.values, strict=True)
        )
        for node in ast.walk(ast.parse(textwrap.dedent(source)))
    )


def test_passes_header_ignores_mentions() -> None:
    """The helper reads code only: a quoted header is ABSENT, the real keyword PRESENT."""
    mention = (
        "def refusal(self):\n"
        '    """Answers 429 with headers={"Retry-After": "60"}."""\n'
        '    # headers={"Retry-After": "60"}\n'
        '    return Error(429, headers={"Retry-After": "30"})\n'
    )
    assert not _passes_header(mention, "Retry-After", "60")
    real = 'def refusal(self):\n    return Error(429, headers={"Retry-After": "60"})\n'
    assert _passes_header(real, "Retry-After", "60")


def test_the_intake_numbers_the_doc_quotes_match_the_code() -> None:
    """The intake rows quote defaults and floors; pin each one to the code that sets it.

    The budget numbers are stated once, in this section's row; Table B names the settings and links
    to CONNECTIONS.md for the values rather than restating them (SDS-3.5).
    """
    from messagefoundry import netaddr
    from messagefoundry.pipeline.wiring_runner import (
        _INTAKE_ALLOWLIST_MIN_PREFIX_V4,
        _INTAKE_ALLOWLIST_MIN_PREFIX_V6,
    )
    from messagefoundry.transports import http_listener

    params = inspect.signature(Http).parameters
    assert params["intake_auth_rate_limit"].default == 10
    assert params["intake_auth_rate_limit_global"].default == 60
    assert params["intake_api_key_header"].default == "x-api-key"
    assert params["intake_auth_health"].default == "require"
    assert (_INTAKE_ALLOWLIST_MIN_PREFIX_V4, _INTAKE_ALLOWLIST_MIN_PREFIX_V6) == (8, 32)
    assert _passes_header(
        inspect.getsource(http_listener.HttpSource._rate_limit_refusal), "Retry-After", "60"
    ), "the intake 429 no longer passes headers={'Retry-After': '60'}"
    row = " ".join(next(r for r in _primary_table()[1:] if r[0].startswith("**HTTP intake")))
    for quoted in ("`intake_auth_rate_limit` 10/min", "`intake_auth_rate_limit_global` 60/min"):
        assert quoted in row, f"the HTTP intake row no longer quotes {quoted!r}"
    table_b = " ".join(
        line for line in _doc_text().splitlines() if line.startswith("| **HTTP** — ")
    )
    for quoted in (
        "(default `x-api-key`)",
        "`Retry-After: 60`",
        # The allow-list rule is stated once in code, so the row links to it rather than quoting
        # the floors (vault BACKLOG #5393).
        "`ALLOWLIST_RULE_TEXT` in [netaddr.py](../messagefoundry/netaddr.py)",
        'unless `intake_auth_health = "allow"`',
    ):
        assert quoted in table_b, f"the Table B HTTP rows no longer quote {quoted!r}"
    # The row summarizes the rule as a per-entry floor, IPv6 judged by the IPv4 it carries, and a
    # whole-list cap; pin each part to the text it links to.
    rule = netaddr.ALLOWLIST_RULE_TEXT
    for part in (
        f"no wider than /{netaddr.ALLOWLIST_MIN_PREFIX_V4} (IPv4)",
        "fixes at least",
        f"count at most {netaddr.ALLOWLIST_MAX_IPV4_ADDRESSES:,} IPv4 addresses",
    ):
        assert part in rule, f"the rule text no longer holds {part!r}; restate the Table B HTTP row"
    assert "caps the IPv4 address count that `ALLOWLIST_RULE_TEXT`" in table_b, (
        "the Table B HTTP row no longer names the cap"
    )


def test_the_one_switch_that_flattens_three_pathways_is_named_in_each_row() -> None:
    """6.1.3 asks whether the strongest pathway is undermined by the weakest.

    ``[auth].login_rate_limit_enabled = false`` builds no ``_login_limiter``, so ``allow_login_attempt``
    returns True unconditionally, and ``_reauth_limiter`` goes with it. The Kerberos ticket leg and the
    OIDC federated leg lose their ONLY engine-side control; the AD step-up bind loses its per-actor
    budget and keeps the lockout feed and per-session cap (BACKLOG #1138); Local keeps a lockout the
    6.1.1 table records as having no dedicated off switch. Stating the limiter unconditionally
    overstates the directory pathways' floor.
    """
    assert AuthSettings.model_fields["login_rate_limit_enabled"].default is True, (
        "login_rate_limit_enabled no longer defaults on; restate the comparative-strength rows."
    )
    token = "login_rate_limit_enabled"
    for prefix in ("**AD**", "**Kerberos / SPNEGO**", "**OIDC federation**"):
        row = next(r for r in _primary_table()[1:] if r[0].startswith(prefix))
        assert token in row[2], (
            f"the {prefix} row's Brute-force-defense cell states the sign-in window without naming "
            f"`[auth].{token}` — the one flag that removes it and the per-actor budget together."
        )
    block = _section()
    paragraph = block[block.index("ASVS 6.1.3") :]
    assert token in paragraph, (
        "the ASVS 6.1.3 paragraph must name the switch that strips three of the seven pathways of "
        "their engine-side throttles — that is the comparative-strength answer the requirement wants."
    )


def _provider_reads(tree: ast.AST) -> int:
    """How many provider branches ``tree`` holds: each ``.auth_provider`` read and each call of
    ``_is_directory_account``, the service's shared reading (BACKLOG #3117, #3780). Docstrings are
    constants, so they never match."""
    attrs = sum(
        1 for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "auth_provider"
    )
    return attrs + len(call_sites(tree, "_is_directory_account", bare_only=True))


def _reads_auth_provider(func: Callable[..., Any]) -> bool:
    """True when ``func``'s body holds a provider branch (:func:`_provider_reads`)."""
    return _provider_reads(ast.parse(textwrap.dedent(inspect.getsource(func)))) > 0


def _directory_branches_only_add_refusals(tree: ast.AST) -> list[str]:
    """Why ``verify_mfa``'s provider branches might exempt a directory account, or an empty list
    (BACKLOG #8242 item 5). :func:`_provider_reads` counts the one ``_is_directory_account`` call,
    but its answer is held in a local, so the count cannot tell a branch that adds a refusal from
    one that skips a check. So every read of that local must be the bare test of an ``if`` with no
    ``else``. Each such branch must ask the lock, the lapse and ``totp_enabled`` itself, as the
    local path does, never throwing the lock's or the lapse's answer away (a bare statement, a
    local never read, or an ``if`` on one that cannot return), must not reach the lockout feed,
    and may leave early only by a ``return``,
    with at most one ``break``, as its last statement. This reads the shape only; what each check
    answers is pinned in ``tests/test_mfa_directory_recheck.py``, and at least a ``return`` that
    hands back a success inside such a branch would pass it."""
    names = {
        target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == "_is_directory_account"
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    if len(names) != 1:
        return [f"expected one local holding _is_directory_account's answer, found {sorted(names)}"]
    (name,) = names
    branches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == name
    ]
    tested = {id(branch.test) for branch in branches}
    problems = [
        f"{name} is read at line {node.lineno} outside a bare `if {name}:` test"
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, ast.Load)
        and id(node) not in tested
    ]
    if not branches:
        problems.append(f"no `if {name}:` branch found")
    for branch in branches:
        where = f"the `if {name}:` branch at line {branch.lineno}"
        if branch.orelse:
            problems.append(f"{where} has an else")
        inner = ast.Module(body=branch.body, type_ignores=[])
        attrs = {n.attr for n in ast.walk(inner) if isinstance(n, ast.Attribute)}
        for asked in ("_mfa_lock_refused", "_mfa_lapsed", "totp_enabled"):
            if asked not in attrs:
                problems.append(f"{where} no longer asks {asked}")
        for stmt in ast.walk(inner):
            # A check asked as a bare statement throws its answer away (review round-b3ad61bb5c).
            call = stmt.value if isinstance(stmt, ast.Expr) else None
            call = call.value if isinstance(call, ast.Await) else call
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr in ("_mfa_lock_refused", "_mfa_lapsed")
            ):
                problems.append(f"{where} discards the answer of {call.func.attr}")
        # An answer kept in a local must be read, and an `if` asking a check or such a local must
        # be able to return, so deleting the refusal that acts on an answer reds too (review
        # round-6f9e54f017).
        held = {
            target.id
            for stmt in ast.walk(inner)
            if isinstance(stmt, ast.Assign)
            and any(
                isinstance(n, ast.Attribute) and n.attr in ("_mfa_lock_refused", "_mfa_lapsed")
                for n in ast.walk(stmt.value)
            )
            for target in stmt.targets
            if isinstance(target, ast.Name)
        }
        read = {
            n.id for n in ast.walk(inner) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        }
        for unread in sorted(held - read):
            problems.append(f"{where} discards the answer held in {unread}")
        for test_if in (n for n in ast.walk(inner) if isinstance(n, ast.If)):
            asks_check = any(
                (isinstance(n, ast.Attribute) and n.attr in ("_mfa_lock_refused", "_mfa_lapsed"))
                or (isinstance(n, ast.Name) and n.id in held)
                for n in ast.walk(test_if.test)
            )
            if asks_check and not any(isinstance(n, ast.Return) for n in test_if.body):
                problems.append(f"{where} asks a check at line {test_if.lineno} and never refuses")
        if "_register_failure" in attrs:
            problems.append(f"{where} reaches the lockout feed")
        jumps = [n for n in ast.walk(inner) if isinstance(n, ast.Break | ast.Continue)]
        if any(jump is not branch.body[-1] or isinstance(jump, ast.Continue) for jump in jumps):
            problems.append(f"{where} leaves by a break or continue before its last statement")
    return problems


def test_the_directory_branch_guard_tells_an_exemption_from_an_added_refusal() -> None:
    """BACKLOG #8242 item 5: :func:`_directory_branches_only_add_refusals` passes the shape
    ``verify_mfa`` has, and reds each exempting shape it is there to catch, for that shape's own
    reason. RED when: an exempting snippet reads as clean or reds only for another reason, or the
    refusing one does not read as clean."""

    def problems(body: str) -> list[str]:
        return _directory_branches_only_add_refusals(ast.parse(textwrap.dedent(body)))

    asks = (
        "if await self._mfa_lock_refused(u) or u.totp_enabled and await self._mfa_lapsed(u):"
        " return r"
    )
    refusing = f"""
        directory = _is_directory_account(u)
        for _ in range(2):
            if directory:
                {asks}
                break
        await self._register_failure(u)
        """
    assert problems(refusing) == []
    exempting = {
        "no longer asks _mfa_lock_refused": """
            directory = _is_directory_account(u)
            for _ in range(2):
                if directory:
                    break
            """,
        "before its last statement": f"""
            directory = _is_directory_account(u)
            for _ in range(2):
                if directory:
                    break
                    {asks}
            """,
        "outside a bare": """
            directory = _is_directory_account(u)
            if not directory:
                await self._register_failure(u)
            """,
        "has an else": f"""
            directory = _is_directory_account(u)
            if directory:
                {asks}
            else:
                pass
            """,
        "reaches the lockout feed": f"""
            directory = _is_directory_account(u)
            if directory:
                {asks}
                await self._register_failure(u)
            """,
        "discards the answer of _mfa_lock_refused": """
            directory = _is_directory_account(u)
            if directory:
                await self._mfa_lock_refused(u)
                if u.totp_enabled and await self._mfa_lapsed(u):
                    return r
            """,
        "discards the answer held in locked": """
            directory = _is_directory_account(u)
            if directory:
                locked = await self._mfa_lock_refused(u)
                if u.totp_enabled and await self._mfa_lapsed(u):
                    return r
            """,
        "and never refuses": """
            directory = _is_directory_account(u)
            if directory:
                locked = await self._mfa_lock_refused(u)
                if u.totp_enabled and await self._mfa_lapsed(u):
                    return r
                if locked:
                    pass
            """,
    }
    for reason, body in exempting.items():
        found = problems(body)
        assert any(reason in p for p in found), f"the guard missed {reason!r}: {found}"


def test_the_rows_do_not_draw_the_directory_pathways_weaker_than_the_code() -> None:
    """ASVS 6.1.3 fell to partial (BACKLOG #1133) on three self-contradictions in this section.

    Two drew the directory pathways weaker than the code: the Local row claimed it was the only
    pathway the engine can lock out and the only one with a phishing-resistant factor. The code has
    no provider filter on the TOTP leg or on passkey enrolment, and a locked row refuses a directory
    sign-in (BACKLOG #1144, #1638). The third said the AD step-up bind keeps its per-actor budget
    with the rate-limit flag off; that flag builds neither limiter, which
    ``tests/test_security_doc_rate_limits.py::test_one_flag_disables_both_limiters`` derives from the
    constructor, so it is not re-derived here. The other premises are, so a code change that makes
    an old sentence true again reds this test instead of passing it. A provider check added at the
    ROUTE layer would slip past this AST read; the service methods are what it covers.

    ``verify_mfa`` is off the no-provider list since BACKLOG #2023: a directory account is asked
    of the directory before its code is checked. Its provider branches add or reorder refusals and
    exempt nothing, and the Lockout asymmetry paragraph says so. The behaviour the rows
    rest on (a directory account's wrong code feeds the lockout, and its lock is checked before the
    lookup) is pinned in ``tests/test_mfa_directory_recheck.py``, not by this AST read.

    Since BACKLOG #3061 the two enrolment legs call the same helper, so a directory account is
    asked before an enrolment marks its factor. That too only adds a refusal: a confirmed directory
    account still enrols TOTP or a passkey, which ``tests/test_enrolment_directory_recheck.py``
    pins, and ``test_the_enrolment_legs_ask_the_directory_and_the_doc_says_so`` pins the call. The
    begin legs still read no provider, and the finish legs read none themselves.
    """

    # Since BACKLOG #3068 the directory check lives in the shared helper both second-factor legs
    # call, and the helper reads the provider exactly once (through _is_directory_account since
    # BACKLOG #3780; _provider_reads counts either form). Since BACKLOG #3780 item 2 verify_mfa
    # reads it once itself, re-derived against the rows: for a directory account its in-queue
    # read stands in for the holder re-read the helper no longer runs for it, so it adds a
    # refusal (lookup keys moved since the role test) and asks the lock before TOTP and the lapse.
    # Both only add or reorder refusals; nothing is exempted, and the lockout feed below is pinned
    # as before. The count alone cannot tell an exempting branch from a refusing one, since the
    # answer is held in a local; _directory_branches_only_add_refusals reads the branch's shape
    # (BACKLOG #8242 item 5).
    def _tree(func: object) -> ast.AST:
        return ast.parse(textwrap.dedent(inspect.getsource(func)))  # type: ignore[arg-type]

    def _attrs(tree: ast.AST) -> list[str]:
        return [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]

    verify_tree = _tree(AuthService.verify_mfa)
    assert _directory_branches_only_add_refusals(verify_tree) == [], (
        "verify_mfa's directory branch may now exempt a directory account; re-derive the pathway "
        "rows, which say its provider branches only add or reorder refusals."
    )
    helper_tree = _tree(AuthService._directory_vouches_for_factor)
    assert (
        _provider_reads(verify_tree) == 1
        and _provider_reads(_tree(AuthService._factor_holder_current)) == 0
        and "_directory_vouches_for_factor" in _attrs(verify_tree)
        and _provider_reads(helper_tree) == 1
        and "_directory_step_up_refusal" in _attrs(helper_tree)
    ), (
        "verify_mfa's provider reads changed; re-derive the pathway rows, which say a directory "
        "account's TOTP leg feeds and meets the lockout."
    )
    assert "BACKLOG #2023" in _section(), (
        "the pathway section no longer names verify_mfa's directory check (BACKLOG #2023)."
    )
    for func in (
        AuthService.begin_mfa_enrollment,
        AuthService.confirm_mfa_enrollment,
        AuthService.begin_webauthn_registration,
        AuthService.finish_webauthn_registration,
    ):
        assert not _reads_auth_provider(func), (
            f"{func.__qualname__} now branches on the provider. The pathway rows say a directory account "
            "can enrol TOTP or a passkey and that its TOTP leg feeds the lockout; re-derive both."
        )
    assert any(
        isinstance(n, ast.Attribute) and n.attr == "_register_failure"
        for n in ast.walk(verify_tree)
    ), "verify_mfa no longer feeds the lockout; the rows say a wrong TOTP code does."
    locked = SimpleNamespace(disabled=False, locked_until=float("inf"))
    assert _directory_login_refusal(locked, 0.0, federated=False) == "locked", (  # type: ignore[arg-type]
        "a directory sign-in no longer refuses a locked row; the Kerberos and OIDC rows say it does."
    )
    for sign_in_path in (AuthService._complete_ad_login, AuthService._upsert_ad_user):
        tree = ast.parse(textwrap.dedent(inspect.getsource(sign_in_path)))
        assert any(
            isinstance(n, ast.Name) and n.id == "_directory_login_refusal" for n in ast.walk(tree)
        ), f"{sign_in_path.__qualname__} no longer checks a locked row; re-derive the rows."
    # ...and both directory sign-ins still reach that check.
    for entry in (AuthService._authenticate_kerberos, AuthService._authenticate_oidc):
        tree = ast.parse(textwrap.dedent(inspect.getsource(entry)))
        assert any(
            isinstance(n, ast.Attribute) and n.attr == "_complete_ad_login" for n in ast.walk(tree)
        ), f"{entry.__qualname__} no longer routes through _complete_ad_login; re-derive the rows."

    text = _doc_text()
    # The first and fifth phrases are main's pre-BACKLOG #1138 wording; the rest were on this
    # branch's base. All five are false against the code above.
    for retired in (
        "the only pathway the engine itself can lock out",
        "the only pathway whose sign-in feeds the engine lockout",
        "the only one with a phishing-resistant factor",
        "no longer strips this pathway bare",
        "the AD step-up bind keeps its per-actor budget",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; the code contradicts it (BACKLOG #1133)."
        )
    rows = _primary_table()[1:]
    local_notes = next(r for r in rows if r[0].startswith("**Local**"))[3]
    assert "directory accounts included" in local_notes and "passkey" in local_notes, (
        "the Local Notes cell must say the TOTP leg feeds the lockout on directory accounts too, and "
        "that a directory account can hold a passkey."
    )
    ad_defense = next(r for r in rows if r[0].startswith("**AD**"))[2]
    assert "removes the per-actor budget" in ad_defense, (
        "the AD row must say login_rate_limit_enabled=false removes its per-actor budget."
    )
    companion = next(
        t for t in _tables(_section()) if t[0][:2] == ["Pathway", "Phishing resistance"]
    )
    kerb_phish = next(r for r in companion[1:] if r[0].startswith("**Kerberos"))[1]
    assert "passkey" in kerb_phish, (
        "the companion Kerberos phishing cell must name the engine passkey the session can meet."
    )
    block = _section()
    asymmetry = " ".join(block[block.index("**Lockout asymmetry") :].split())[:400]
    assert "directory accounts included, **feed**" in asymmetry, (
        "the lockout-asymmetry paragraph must open by saying the TOTP leg feeds the lock on "
        "directory accounts too."
    )


def test_the_console_dependency_of_the_browser_legs_is_stated() -> None:
    """OIDC is browser-only, so a JSON-only deployment has no OIDC route at all — while
    ``GET /auth/providers`` still advertises it, because ``oidc_available`` never consults the
    console mount. The enforcement paragraph must say both halves."""
    # A property: mypy reads the attribute as its getter's type, which has no fget.
    source = inspect.getsource(AuthService.oidc_available.fget)  # type: ignore[attr-defined]
    assert "serve_ui" not in source and "serve_web_console" not in source, (
        "oidc_available now consults the console mount; the doc's providers caveat is stale."
    )
    block = _section()
    assert "serve_web_console" in block, (
        "the enforcement paragraph must name `[security].serve_web_console` — the second gate that "
        "removes the three browser sign-in legs (and therefore OIDC entirely)."
    )
    assert "configured" in block, (
        "GET /auth/providers reports what is CONFIGURED, not what is reachable; the paragraph must "
        "not claim it reports which pathways are live."
    )


def test_corrected_falsehoods_cannot_return() -> None:
    text = _doc_text()
    assert "global rate-limit only" not in text, (
        "the AD row understated the engine-side throttle: the sign-in limiter is per-IP AND global."
    )
    assert "often MFA-backed" not in text, (
        "the Kerberos row asserted MFA the engine cannot observe — directory sessions are issued "
        "MFA-satisfied unconditionally and no amr-equivalent is received."
    )
    local = next(r for r in _primary_table()[1:] if r[0].startswith("**Local**"))
    assert "password **plus** an engine second factor" not in local[1], (
        "the Local Factor cell claims the pathway's factor is password PLUS a second factor. At HEAD "
        "a non-Administrator local account with nothing enrolled is issued an MFA-satisfied session "
        "on a password alone — the second factor binds at the step-up boundary, not at sign-in."
    )


def test_the_retired_directory_password_sign_in_is_not_described_as_live() -> None:
    """ASVS 6.1.3 was held at partial a second time (BACKLOG #1133) on two older passages.

    The L5b paragraph said ``/ui/login`` offers a provider selector and that an AD password signs
    in, and the signal table said the engine MFA gate never fires for a directory identity. Both
    were false against the code: the engine refuses ``provider=ad`` (BACKLOG #1137), the login page
    renders no selector, ``GET /auth/providers`` reports ``ad`` as a constant false, and
    ``mfa_satisfied`` refuses an un-verified directory session under ``require_mfa``. The code
    premises are pinned first, so a change that revives the sign-in reds here instead of silently
    making the old sentences true again.
    """
    from messagefoundry.api import auth_routes
    from messagefoundry_webconsole import pages

    dispatch = ast.parse(textwrap.dedent(inspect.getsource(AuthService._dispatch_login)))
    assert any(
        isinstance(n, ast.Constant) and n.value == "pathway_retired" for n in ast.walk(dispatch)
    ), "_dispatch_login no longer refuses provider=ad; the retired-sign-in prose is stale."
    routes = ast.parse(inspect.getsource(auth_routes))
    assert any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "ProvidersInfo"
        and any(
            k.arg == "ad" and isinstance(k.value, ast.Constant) and k.value.value is False
            for k in n.keywords
        )
        for n in ast.walk(routes)
    ), (
        "GET /auth/providers no longer reports ad as a constant false; re-derive the providers prose."
    )
    # Every keyword-only switch is turned ON, so a revived selector gated on a new flag (the old one
    # was ``ad_enabled: bool = False``) still renders here and reds the check.
    switches = {
        name: True
        for name, p in inspect.signature(pages.login).parameters.items()
        if p.kind is inspect.Parameter.KEYWORD_ONLY
    }
    form = str(pages.login(None, **switches))
    assert 'name="provider"' not in form and "<select" not in form, (
        "/ui/login renders a provider selector again; the L5b paragraph says it does not."
    )
    # The directory floor: one BoolOp naming both the AD provider and require_mfa. Behaviour is
    # pinned in tests/test_mfa_access_gate.py; this only ties the signal-table AD row to it. The body
    # is ``_unverified_session_owes_factor`` since BACKLOG #2076: ``mfa_satisfied`` hashes the token
    # and delegates to ``_mfa_satisfied_hash`` (BACKLOG #296), which asks that helper about an
    # unstamped session through ``_session_satisfaction`` (BACKLOG #3690 item 7), and the session
    # cap asks the same helper, so all three share one rule.
    satisfied = ast.parse(
        textwrap.dedent(inspect.getsource(AuthService._unverified_session_owes_factor))
    )
    assert any(
        isinstance(n, ast.BoolOp)
        and {"AD", "require_mfa"} <= {a.attr for a in ast.walk(n) if isinstance(a, ast.Attribute)}
        for n in ast.walk(satisfied)
    ), "mfa_satisfied lost its directory floor; the signal-table AD row says when the gate fires."

    # Whitespace-normalised: a phrase that wraps across a source line must still be caught.
    text = " ".join(_doc_text().split())
    for retired in (
        "`/ui/login` offers a provider selector",
        "the engine MFA gate never fires for it",
        "and `ad` (`[auth].ad_enabled`) are pure config",
        "(LDAP bind + optional Windows SSO)",
        "local, LDAPS or Kerberos sign-in",
        # Unscoped, this says every sign-in seeds a step-up window; browser SSO and OIDC do not.
        "`reauth_at` is stamped at login and refreshed by",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; the code contradicts it (BACKLOG #1133)."
        )
    raw = _doc_text()
    l5b = raw[raw.index("**Browser AD login (L5b).**") :].split("\n\n", 1)[0]
    assert "retired" in l5b and "`provider=ad`" in l5b, (
        "the L5b paragraph must say the browser AD password sign-in is retired and refused."
    )


def test_local_row_scopes_the_second_factor_to_step_up_and_administrator() -> None:
    """The Factor column IS the comparative claim, so it must carry the scope qualifier.

    Pinned against ``_mfa_required_for``. Since ASVS 6.3.3 the DEFAULT scope is
    ``every_local_account``, so a plain local account IS required to carry a second factor; the
    Administrator-only rule survives as the ``administrators`` opt-out. Both arms are asserted, so
    neither the default flip nor the opt-out can regress without reddening this guard.
    """
    service = AuthService.__new__(AuthService)
    service._settings = AuthSettings(require_mfa=True)
    # A placeholder user: _mfa_required_for reads no field off it, provider included (BACKLOG #1144).
    user: UserRecord = SimpleNamespace(auth_provider=AuthProvider.LOCAL.value)  # type: ignore[assignment]
    assert (
        service._mfa_required_for(user, frozenset({Role.OPERATOR}), second_factor_enrolled=False)
        is True
    ), (
        "_mfa_required_for no longer demands a second factor for a plain local account under the "
        "default scope; the Local row's every_local_account claim is stale — update the doc in the "
        "same change."
    )
    narrowed = AuthService.__new__(AuthService)
    narrowed._settings = AuthSettings(require_mfa=True, require_mfa_scope="administrators")
    assert (
        narrowed._mfa_required_for(user, frozenset({Role.OPERATOR}), second_factor_enrolled=False)
        is False
    ), "require_mfa_scope='administrators' must restore the pre-6.3.3 non-admin exemption"
    assert (
        service._mfa_required_for(
            user, frozenset({Role.ADMINISTRATOR}), second_factor_enrolled=False
        )
        is True
    )
    assert (
        service._mfa_required_for(user, frozenset({Role.OPERATOR}), second_factor_enrolled=True)
        is True
    )
    factor = next(r for r in _primary_table()[1:] if r[0].startswith("**Local**"))[1]
    for qualifier in (
        # Timing: 6.3.3 moved the factor from the step-up boundary to sign-in, so the cell must now
        # say ACCESS gate. The old "not at sign-in" wording would understate the pathway.
        "access gate",
        "every_local_account",
        # The opt-out and its consequence both stay named: without them the cell overstates the
        # shipped posture for an estate that has narrowed the scope.
        "administrators",
        "password-only end to end",
        # ASVS 6.3.3 L3 hardware-factor relaxation: a passkey is asserted at UV=preferred, so
        # possession alone can satisfy the gate. Disclosed here or the cell overstates strength.
        "user_verification=preferred",
    ):
        assert qualifier in factor, (
            f"the Local Factor cell must state {qualifier!r} — without the timing, the scope and the "
            "passkey UV caveat it misstates the pathway's strength."
        )


def test_the_directory_rows_disclose_what_each_leg_actually_grants() -> None:
    """The directory pathways are the dominant ones in the scored posture, so their MFA truth belongs
    in the TABLE.

    Since ASVS 6.3.4 the grant is a per-mechanism ARGUMENT rather than a literal inside
    ``_complete_ad_login``, so this is pinned at the call sites: Kerberos passes a hard ``False`` (it
    receives no assertion the engine can read, so it grants nothing — BACKLOG #1144), while the
    federated leg must pass no constant at all, because its grant is derived from
    ``oidc_require_mfa_claim``. Asserting both halves keeps the two legs from silently converging in
    either direction.

    RETIREMENT NOTE (BACKLOG #1137): the grant used to be read off ``_login_ad``; that leg is gone,
    so the assertion follows the fact to the caller that still makes it -- Kerberos.

    POLARITY (BACKLOG #1144): the grant this test pinned was a hard ``True`` under the owner-signed
    delegated-directory relaxation. That relaxation is retired, so the polarity here is inverted
    rather than the test dropped -- the table must disclose the current grant, whichever way it
    points.

    ANCHOR (BACKLOG #1140): the Kerberos anchor now reads ``_authenticate_kerberos`` rather than the
    public ``authenticate_kerberos``. The public method became a thin wrapper that holds a FAILED
    challenge to a fixed deadline (ASVS 6.3.8) and delegates, so the grant sits one frame down. The
    anchor is a source-level name, so a future split reds this test rather than passing on a method
    that no longer carries the grant, which is the safe direction. The OIDC anchor moved to
    ``_authenticate_oidc`` for the same reason when that seam gained the same wrapper (BACKLOG #1947).
    """

    kerberos_grant = mfa_grant_values(AuthService._authenticate_kerberos)
    assert kerberos_grant and all(
        isinstance(v, ast.Constant) and v.value is False for v in kerberos_grant
    ), (
        "the Kerberos leg mints sessions mfa_verified=True again; the Kerberos rows say it grants "
        "nothing on an unreadable assertion — re-derive the disclosure."
    )
    oidc_grant = mfa_grant_values(AuthService._authenticate_oidc)
    assert oidc_grant and not any(isinstance(v, ast.Constant) for v in oidc_grant), (
        "the OIDC leg passes a CONSTANT mfa_verified; 6.3.4 requires it to be derived from "
        "[auth].oidc_require_mfa_claim, and the OIDC row claims the engine verifies it."
    )
    factor = next(r for r in _primary_table()[1:] if r[0].startswith("**Kerberos"))[1]
    for token in ("MFA-pending", "engine second factor"):
        assert token in factor, (
            f"the Kerberos Factor cell must state {token!r}: what the engine does with a ticket that "
            "asserts nothing is a comparative-strength fact, not a footnote."
        )
    companion = next(
        t for t in _tables(_section()) if t[0][:2] == ["Pathway", "Phishing resistance"]
    )
    mfa_col = companion[0].index("MFA support")
    kerb_mfa = next(r for r in companion[1:] if r[0].startswith("**Kerberos"))[mfa_col]
    assert "engine" in kerb_mfa, (
        "the companion Kerberos row reads as a delegation claim; it must say the factor is an ENGINE "
        "factor, because nothing the ticket asserts reaches the engine."
    )
    block = _section()
    marker = "ASVS 6.1.3"
    paragraph = " ".join(block[block.index(marker) :].split())
    assert (
        "No pathway grants MFA satisfaction on an assertion the engine cannot read" in paragraph
    ), (
        "the paragraph after the 6.1.3 block must state the current consequence. It used to assert "
        "the opposite — that a domain ticket reaches the same PHI surface as a passkey-backed local "
        "Administrator — and that sentence is now a recorded retraction, not the live disclosure, so "
        "matching on it would answer the adjacent question (SDS-3.8)."
    )


def test_non_interactive_authentication_planes_are_enumerated_too() -> None:
    """Closes the loop the interactive derivation already closes for ``AuthService``.

    RULE: a public ``require_*`` dependency factory in ``messagefoundry.api.security`` that
    authenticates by something OTHER than a bearer session token is a NEW authentication pathway and
    needs a comparative-strength row. Today ``require_service_cert`` (mTLS) is the only one; every
    other factory layers additional checks on the same bearer session.
    """
    factories = {
        name
        for name, member in inspect.getmembers(api_security, callable)
        if name.startswith("require") and getattr(member, "__module__", "") == api_security.__name__
    }
    assert factories == _REQUIRE_FACTORIES, (
        f"the api.security dependency factories changed: {sorted(factories ^ _REQUIRE_FACTORIES)}. If "
        "the new one authenticates by anything other than a bearer session token it is a new "
        "authentication pathway — give it a comparative-strength row in docs/SECURITY.md and add it "
        "to _NON_BEARER_FACTORIES."
    )
    assert factories >= _NON_BEARER_FACTORIES
    assert len(_NON_BEARER_FACTORIES) + 4 + len(_INGEST_PLANE_PATHWAYS) == len(_PATHWAY_ANCHORS), (
        "the four interactive pathways plus every non-bearer plane plus the ingest-plane pathways "
        "must equal the documented row set"
    )


_CONSOLE_ROUTES = _ROOT / "messagefoundry_webconsole" / "routes"


def _console_route_funcs() -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """``{"<METHOD> <path>": function}`` for every decorated console route function."""
    out: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for module in sorted(_CONSOLE_ROUTES.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for deco in node.decorator_list:
                if (
                    isinstance(deco, ast.Call)
                    and isinstance(deco.func, ast.Attribute)
                    and deco.func.attr in {"get", "post", "put", "patch", "delete"}
                    and deco.args
                    and isinstance(deco.args[0], ast.Constant)
                    and isinstance(deco.args[0].value, str)
                ):
                    out[f"{deco.func.attr.upper()} {deco.args[0].value}"] = node
    return out


def _called(node: ast.AST, name: str) -> bool:
    return any(
        isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id == name)
            or (isinstance(n.func, ast.Attribute) and n.func.attr == name)
        )
        for n in ast.walk(node)
    )


def _anchored_factor_writes(node: ast.AST) -> list[ast.Call]:
    """The ``mark_session_mfa_verified`` calls under ``node`` that pass an ``anchor=`` keyword,
    which is how the passkey leg re-anchors and stamps (vault BACKLOG #2964 item 14)."""
    return [
        c
        for c in call_sites(node, "mark_session_mfa_verified")
        if any(k.arg == "anchor" for k in c.keywords)
    ]


def _anchor_is_none_on_oidc(leg: ast.AST) -> bool:
    """Whether ``leg`` binds ``anchor`` only to ``None if <x>.auth_mechanism == ...OIDC.value else
    ...``, so an oidc session's factor write applies no anchor and opens no window (BACKLOG #2142).
    """
    bound = [
        n.value
        for n in ast.walk(leg)
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "anchor" for t in n.targets)
    ]
    return bool(bound) and all(
        isinstance(v, ast.IfExp)
        and isinstance(v.body, ast.Constant)
        and v.body.value is None
        and isinstance(v.test, ast.Compare)
        and isinstance(v.test.left, ast.Attribute)
        and v.test.left.attr == "auth_mechanism"
        and all(isinstance(op, ast.Eq) for op in v.test.ops)
        and all(
            isinstance(c, ast.Attribute)
            and c.attr == "value"
            and isinstance(c.value, ast.Attribute)
            and c.value.attr == "OIDC"
            for c in v.test.comparators
        )
        for v in bound
    )


#: Named calls that read a session's or account's factor state, called directly in a route body.
#: A fixed list: a new helper that reads factor state passes unseen until it is added here
#: (vault BACKLOG #2964 item 14).
_FACTOR_STATE_READERS = (
    "mfa_satisfied",
    "mfa_status",
    "rotation_comes_first",
    "confined_before_its_factor",
    "must_change_target",
    "must_enrol_first",
    "_enrols_first",
    "must_enrol_before_rotating",
    "password_change_owes_factor",
    "_owes_known_factor",
)


def test_the_fourth_sweep_leaves_no_older_pathway_contradiction() -> None:
    """ASVS 6.1.3 was held at partial a third time (BACKLOG #1133) on passages older than both fixes.

    Each earlier pass fixed the sentences it was pointed at and left older ones that said the
    opposite. This pass swept the whole file, so it pins three code facts and every retired phrasing:

    1. ``GET /ui/oidc/start`` is not simply "rate-limited" or simply "free". It renders the ASVS 3.7.3
       interstitial and charges nothing, unless ``_interstitial_needed()`` is false, when it runs the
       POST leg itself: limiter, flow and all.
    2. A browser SSO session's first sensitive action does not always force a step-up.
       Except on an oidc session, a TOTP or recovery code that ``verify_mfa`` accepts stamps
       ``reauth_at``, and since vault BACKLOG #2964 item 14 so does a passkey assertion with the UV
       flag that completes a pending factor.
    3. Console routes charge the per-actor ceremony budget, ``POST /ui/mfa`` among them. There were
       four when this pass ran; BACKLOG #296 added ``POST /ui/reauth/oidc`` for five, and the doc's
       count is now derived from the route list below rather than written into this test.

    The code premises come first, so a change that makes a retired sentence true again reds here.
    """
    routes = _console_route_funcs()

    interstitial = routes["GET /ui/oidc/start"]
    delegates = [
        n
        for n in ast.walk(interstitial)
        # Polarity pinned too: `if not _interstitial_needed(): return await ui_oidc_start(...)`.
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.UnaryOp)
        and isinstance(n.test.op, ast.Not)
        and _called(n.test.operand, "_interstitial_needed")
        and any(_called(stmt, "ui_oidc_start") for stmt in n.body)
    ]
    assert delegates, (
        "GET /ui/oidc/start no longer runs the POST leg when the interstitial is skipped; restate "
        "the Route -> limiter map's OIDC row and every passage that links to it."
    )
    assert not _called(interstitial, "allow_login_attempt"), (
        "GET /ui/oidc/start now charges the sign-in window itself; the doc says it charges only by "
        "delegating to the POST leg."
    )

    service_tree = ast.parse(inspect.getsource(AuthService))
    verify = next(
        n
        for n in ast.walk(service_tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "verify_mfa"
    )
    assertion = next(
        n
        for n in ast.walk(service_tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "finish_webauthn_assertion"
    )
    assert _called(verify, "mark_session_reauthed"), (
        "verify_mfa no longer stamps reauth_at; the step-up paragraph says a TOTP opens a window."
    )
    # Vault BACKLOG #2964 item 14: the passkey stamps reauth_at through its factor write's anchor,
    # in one write, never through a second mark_session_reauthed.
    assert _anchored_factor_writes(assertion) and not _called(assertion, "mark_session_reauthed"), (
        "a passkey assertion no longer stamps reauth_at through its factor write's anchor; the "
        "step-up paragraph says a user-verified passkey that completes a pending factor does."
    )
    assert not _called(verify, "mfa_satisfied") and not any(
        isinstance(n, ast.Attribute) and n.attr == "mfa_verified_at" for n in ast.walk(verify)
    ), "verify_mfa now asks whether the factor was met; the doc says a code renews at any time."
    from messagefoundry.api import auth_routes

    json_verify = next(
        n
        for n in ast.walk(ast.parse(inspect.getsource(auth_routes)))
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "mfa_verify"
    )
    for label, handler in (("POST /ui/mfa", routes["POST /ui/mfa"]), ("JSON", json_verify)):
        # Vault BACKLOG #2964 item 14: POST /ui/mfa may call mfa_satisfied after verify_mfa has run,
        # to send a satisfied session's refused code to /ui instead of re-rendering the gate.
        verify_lines = [c.lineno for c in call_sites(handler, "verify_mfa")]
        asked_lines = [c.lineno for c in call_sites(handler, "mfa_satisfied")]
        assert verify_lines and (
            not asked_lines if label == "JSON" else all(a > min(verify_lines) for a in asked_lines)
        ), (
            f"the {label} MFA route now checks whether the session already met its factor before "
            "the code; the doc says a TOTP refreshes the step-up window at any time."
        )
        # The route also reads factor state BEFORE the code through a helper: rotation_comes_first
        # sends a must-change session that must rotate first to the password page unread. The doc
        # names that one pre-code ask; any other factor-state reader ahead of verify_mfa is a new
        # ask the doc does not state.
        pre_code = sorted(
            name
            for name in _FACTOR_STATE_READERS
            if any(c.lineno < min(verify_lines) for c in call_sites(handler, name))
        )
        assert pre_code == ([] if label == "JSON" else ["rotation_comes_first"]), (
            f"the {label} MFA route's factor-state reads before verify_mfa are {pre_code}; the doc "
            "names only rotation_comes_first's must-change redirect."
        )
    raw = _doc_text()
    text = _flat(raw)
    assert (
        "before the code, through `rotation_comes_first`, whether a must-change session must "
        "change its password first" in text
    ), "the doc no longer states POST /ui/mfa's must-change redirect ahead of the code."

    ceremony = sorted(r for r, fn in routes.items() if _called(fn, "allow_reauth_attempt"))
    assert ceremony == [
        # BACKLOG #3374: the federated step-up's return, charged on that branch only.
        "GET /ui/oidc/callback",
        "POST /ui/account/mfa/verify",
        "POST /ui/account/webauthn/verify",  # BACKLOG #3014: the passkey registration finish
        "POST /ui/mfa",
        "POST /ui/reauth",
        # BACKLOG #296: the federated step-up's start leg, registered only with federation on.
        "POST /ui/reauth/oidc",
        "POST /ui/reauth/webauthn",
    ], f"the console routes charging the per-actor ceremony budget changed: {ceremony}"

    for retired in (
        # Item 1 of the vault re-read: the console sign-in section named an AD form.
        "shows a sign-in form (Local / Active Directory)",
        # Item 2: GET /ui/oidc/start stated as always rate-limited, or as never charging.
        "on `GET /ui/sso`, `GET /ui/oidc/start` and `GET /ui/oidc/callback`",
        "**in-process** — `GET /ui/oidc/start` — reject-when-full",
        "the GET renders the 3.7.3 interstitial and stages nothing, so it is not a lever",
        '`GET /ui/oidc/start` now renders the "you are leaving this site" page and mints **no** flow',
        "the two `GET /ui/oidc/*` routes",
        # Item 3: the unqualified first-sensitive-action claims.
        "so their first sensitive action forces a step-up",
        "so its first sensitive action forces an explicit credential step-up",
        "proof is ambient, so the first sensitive action forces the directory-password step-up",
        "mints with no step-up window, so the first sensitive action forces a step-up",
        "born without step-up freshness, so its first sensitive action forces one",
        "these routes carry both a recent password re-verify",
        "so a disabled AD account cannot refresh its window.",
        "presents a TOTP/recovery code, not a re-prompt of the same password",
        # Item 4: the configuration section's single-section claim.
        "All knobs live in the `[auth]` section",
        # Item 5: the ceremony-route count and its Retry-After split.
        "3 JSON + 3 console ceremony routes",
        "`Retry-After: 30` on the two `/ui/reauth*` routes, none on the other four",
        "the two `/ui/reauth*` **ceremony** routes send it too",
        # Found by the sweep: POST /ui/mfa counted among the routes that charge nothing.
        "the remaining three charge nothing",
        "limiter 3 on the assertion **finish** leg only",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; the code contradicts it (BACKLOG #1133)."
        )

    oidc_row = next(
        line for line in raw.splitlines() if line.startswith("| `POST /ui/oidc/start`, `GET /ui")
    )
    for token in ("_interstitial_needed()", "external_link_interstitial", "organization_domains"):
        assert token in oidc_row, (
            f"the limiter map's OIDC row must state the GET's condition and name {token!r}."
        )
    # The count is derived from the route list pinned above, so a sixth route reds here until the
    # row counts it. It used to be a literal "4" that contradicted the five-route list (BACKLOG #1133).
    assert f"3 JSON + {len(ceremony)} console ceremony routes" in text, (
        f"the 2.1.3 Credential ceremonies row must count the {len(ceremony)} console routes above."
    )
    ceremony_row = next(
        line for line in raw.splitlines() if line.startswith("| Credential ceremonies")
    )
    # The scope list only. The row names POST /ui/reauth/oidc a second time, in its no-Retry-After
    # clause, so a check over the whole row passed with the route dropped from the list.
    scope_list = ceremony_row.split("ceremony routes (", 1)[1].split(")", 1)[0]
    for route in ceremony:
        assert f"`{route}`" in scope_list, (
            f"the 2.1.3 Credential ceremonies row must list {route}, which charges the budget."
        )
    assert "`verify_mfa` calls `mark_session_reauthed`" in text, (
        "the step-up paragraph must say why a TOTP proved at the MFA gate opens a window."
    )
    # BACKLOG #2142: verify_mfa stamps only under a branch on the session's mechanism, refuses a
    # satisfied oidc session's code through one helper (so the "asks nothing" pin above still holds
    # for every other session), and the paragraph says both.
    guarded = [
        n
        for n in ast.walk(verify)
        if isinstance(n, ast.If)
        and any(
            isinstance(a, ast.Attribute) and a.attr == "auth_mechanism" for a in ast.walk(n.test)
        )
        and any(_called(stmt, "mark_session_reauthed") for stmt in n.body)
    ]
    unguarded = [
        stmt
        for stmt in ast.walk(verify)
        if isinstance(stmt, ast.Expr)
        and _called(stmt, "mark_session_reauthed")
        and not any(stmt in ast.walk(g) for g in guarded)
    ]
    assert guarded and not unguarded, (
        "verify_mfa stamps reauth_at outside its auth_mechanism branch; the doc says an oidc code "
        "opens no window."
    )
    # Vault BACKLOG #2964 item 14: the passkey's factor write carries no anchor on an oidc session.
    assert _anchor_is_none_on_oidc(assertion), (
        "finish_webauthn_assertion no longer passes anchor=None on an oidc session; the doc says "
        "a passkey on an oidc session opens no window."
    )
    assert _called(verify, "_code_owes_nothing_to_oidc_session"), (
        "verify_mfa no longer refuses a satisfied oidc session's code; the doc says it does."
    )
    # The helper is where the factor-met read went, so pin that it is guarded by the mechanism too:
    # widened to every session, it would make the "asks nothing" sentence false with no red.
    helper = _service_func("_code_owes_nothing_to_oidc_session")
    helper_attrs = {n.attr for n in ast.walk(helper) if isinstance(n, ast.Attribute)}
    assert {"auth_mechanism", "OIDC", "mfa_verified_at"} <= helper_attrs, (
        "the satisfied-session refusal no longer keys on the oidc mechanism; the doc says only an "
        "oidc session's code is refused for an already-met factor."
    )
    assert "An `oidc` session's code opens no window" in text, (
        "the step-up paragraph must say a TOTP opens no window on an oidc session (BACKLOG #2142)."
    )
    assert "`verify_mfa` does ask" in text, (
        "the step-up paragraph must say verify_mfa refuses a satisfied oidc session's code."
    )


_STEP_UP_HEADING = "### Step-up re-verification on sensitive operations (WP-L3-16, ASVS 7.5.3)"


def test_the_mfa_gate_and_window_prose_points_at_one_statement() -> None:
    """Vault BACKLOG #2964 items 19, 26 and 28: the MFA gate and the stamped-window prose.

    Three cells (Table A's Authentication ambience row, the honest-limits bullet on the challenge
    signals, and the Kerberos / SPNEGO strength row) each restated which proofs at the MFA gate
    stamp a Kerberos session a window. Every rewording of that restatement introduced a new false
    statement, so each cell now points at the Step-up re-verification paragraph instead, which
    states the rule once, with the action-bound caveat under ``require_action_step_up``. These pin
    the prose only. Some of the code facts behind them are pinned elsewhere: test_ui_mfa_gate.py's
    test_a_satisfied_session_is_bounced_off_the_page (item 26), and test_webauthn.py's
    test_a_factor_met_during_the_assertion_is_not_re_anchored (item 28).
    """
    raw = _doc_text()
    text = _flat(raw)
    for stated in (
        "`POST /auth/mfa-verify` has no such must-change ask",
        "unless, at least, the temporary credential has lapsed, which ends the session instead",
        "submits a code to `verify_mfa`, through at least `POST /auth/mfa-verify` or `POST /ui/mfa`",
        "an account holding a TOTP can do with effect only when, at least, the second-step lock is "
        "not live",
        "`GET /ui/mfa` renders its code form only to a session that owes a second factor it has "
        "not met",
        "That limits the page, not the code: `POST /ui/mfa` can still hand `verify_mfa` a code from "
        "a session that has met its factor or owes none",
        "or with a user-verified passkey that completes a pending factor, passes the window check",
        "CORRECTED 2026-11-26 (vault BACKLOG #2964 (review of items 19, 26, 28)): this called it the "
        "*second* such signal",
    ):
        assert stated in text, f"the doc no longer states: {stated}"

    # The paragraph the pointers name must exist and must state the action-bound caveat, or the
    # pointer promises a statement that is not there.
    step_up = _flat(_heading_block(_STEP_UP_HEADING))
    assert (
        "An action-bound route still asks while `[auth].require_action_step_up` is on (the "
        "default), because its single-use grant comes only from the step-up itself" in step_up
    ), "the Step-up re-verification paragraph no longer states the action-bound caveat."

    # Every cell below is whitespace-flattened once, so a line-wrapped phrase is still found.
    pointer = (
        f"[Step-up re-verification]({_github_anchor(_STEP_UP_HEADING)}) says what stamps a window, "
        "and what an action-bound route still asks inside one"
    )
    lines = raw.splitlines()
    ambience = _table_a_row("Authentication ambience")
    kerberos_row = next(r for r in _primary_table()[1:] if r[0].startswith("**Kerberos / SPNEGO**"))
    kerberos = _flat(" | ".join(kerberos_row))
    start = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("- **") and "** contextual signals are a CHALLENGE" in line
    )
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("- "))
    bullet = _flat("\n".join(lines[start:end]))
    for label, cell, forced in (
        ("ambience row", ambience, "forces an explicit credential step-up"),
        ("honest-limits bullet", bullet, "forces one"),
        ("Kerberos row", kerberos, "forces a step-up"),
    ):
        assert f"a sensitive action {forced} while the session holds no live window" in cell, (
            f"the {label} no longer says when a sensitive action forces a step-up."
        )
        assert pointer in cell, f"the {label} no longer points at the paragraph."
        for restated in ("skips it when", "has already stamped", "which does too"):
            assert restated not in cell, (
                f"the {label} restates the stamped-window rule ({restated!r}) again; it points at "
                "the Step-up re-verification paragraph instead (vault BACKLOG #2964 item 28)."
            )
    assert "An OIDC session's step-up is always the IdP leg (BACKLOG #2142" in ambience, (
        "the ambience row no longer says an OIDC session's step-up is the IdP leg."
    )
    assert "The step-up is the **AD** row's directory re-bind" in kerberos, (
        "the Kerberos row no longer names its step-up as the AD row's directory re-bind."
    )
    assert "the authentication ambience of an SSO/OIDC-minted session" in bullet, (
        "the honest-limits bullet no longer names the SSO/OIDC-minted ambience signal."
    )

    # The first-seen-address row and defense-in-depth layer 5 point at the paragraph too, rather
    # than restate which proofs stamp a window.
    first_seen = _table_a_row(
        "First-seen sign-in address — sign-in owes a second factor, or any directory sign-in"
    )
    assert f"born without step-up freshness anyway. {pointer}" in first_seen, (
        "the first-seen sign-in address row no longer points at the paragraph."
    )
    assert f"The step-up gate refuses a session that has not. {pointer}" in text, (
        "defense-in-depth layer 5 no longer points at the paragraph."
    )

    # The count of challenge signals the ambience row and the bullet give is read off Table A.
    table = next(t for t in _tables(_heading_block(_H_TABLE_A)) if t[0][0] == "Attribute")
    challenges = [r[0] for r in table[1:] if r[3].startswith("**CHALLENGE**")]
    count = {2: "two", 3: "three", 4: "four", 5: "five"}[len(challenges)]
    assert f"one of the {count} signals in this table whose action is a challenge" in ambience, (
        f"the ambience row must count Table A's {count} CHALLENGE rows: {challenges}"
    )
    assert bullet.startswith(f"- **{count.capitalize()}** contextual signals are a CHALLENGE"), (
        f"the honest-limits bullet must count Table A's {count} CHALLENGE rows: {challenges}"
    )

    for retired in (
        # In forms longer than their CORRECTED quotes, so a CORRECTED note does not red here.
        "until its holder submits a code to the MFA gate, which",
        "outside that must-change case, an account holding a TOTP",
        "a user-verified passkey, or a step-up",
        "a user-verified passkey, which does too",
        "with a code or a user-verified passkey passes the window check",
        "or recovery code or a user-verified passkey proved at the MFA gate",
        "or a user-verified passkey, proved at the MFA gate",
        "the *second* signal in this table",
        "A Kerberos session skips it when its holder",
        "a user-verified passkey that completes the pending factor, or a step-up",
        "also stamps the window on its own",
        "code form for such a session",
        "can do at any time the second-step lock",
        "unless the temporary credential has lapsed",
        "at first naming a user-verified passkey",
        "always the IdP leg: a code meets its pending factor",
        "That step-up is the **AD** row's",
        "ambience of a browser SSO/OIDC-minted",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; vault BACKLOG #2964 retired that wording."
        )


def _heading_block(heading: str) -> str:
    """The text under one ``#``-heading, up to the next heading of any level."""
    lines = _doc_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(heading))
    out: list[str] = []
    for line in lines[start + 1 :]:
        # A real heading, not a wrapped "#1184)" citation that happens to start a line.
        if line.startswith("#") and line.lstrip("#").startswith(" "):
            break
        out.append(line)
    return "\n".join(out)


def _service_func(name: str) -> ast.AsyncFunctionDef | ast.FunctionDef:
    tree = ast.parse(inspect.getsource(AuthService))
    return next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef) and n.name == name
    )


def test_the_fifth_sweep_carries_the_idp_step_up_leg_into_every_pathway_claim() -> None:
    """ASVS 6.1.3 was held at partial a fourth time (BACKLOG #1133) by the OIDC step-up leg.

    BACKLOG #296 (engine PR #1663) gave an ``oidc`` session its own re-authentication leg, at the
    IdP, and the pathway section never picked it up. So the document described one pathway's
    step-up two ways: as a password re-bind in the AD row, Table A and the step-up section, and as
    an IdP round trip in the OIDC section. The code has only the second. This pins what the code
    does, then refuses every phrasing that said otherwise:

    1. ``reauth`` refuses an ``oidc`` session before any verify, so no password or bind is checked.
    2. ``session_steps_up_at_idp`` keys on the SESSION's mechanism, not the account's provider; past
       it, the account's provider picks the password or the re-bind leg.
    3. ``complete_oidc_step_up`` stamps the window and mints the action-bound grant. No function on
       the IdP leg calls a lockout counter or the per-session re-proof cap, or reads the account
       lock, directly (the check does not follow the helpers they call).
    4. The grant is minted by exactly those two step-ups.
    5. A local sign-in that owes no factor is seeded unless its address is first-seen (``NEW``), and
       a combined sign-in always is (BACKLOG #288, ADR 0197), so "the initial login counts" is
       conditional.
    6. ``verify_mfa`` asks the directory about a directory account before it checks the code
       (BACKLOG #2023), so a code does not renew a disabled directory account's window, and a
       step-up is not the only live directory check.
    """
    assert _called(_service_func("verify_mfa"), "_directory_vouches_for_factor") and _called(
        _service_func("_directory_vouches_for_factor"), "_directory_step_up_refusal"
    ), (
        "verify_mfa no longer asks the directory before a code renews the window; the identity-"
        "provider row and the reconciliation section say it does (BACKLOG #2023)."
    )
    # A re-proof failure skips the sign-in counter only while the SIGN-IN lock is live, which is
    # what the step-up section says. _live_lock reads locked_until and nothing else.
    # (A second_step_locked call further down gates only the success path's counter clear.)
    reproof = _service_func("_reproof_serialized")
    locked_at = [
        ast.unparse(n.value)
        for n in ast.walk(reproof)
        if isinstance(n, ast.Assign)
        and any(isinstance(tg, ast.Name) and tg.id == "locked" for tg in n.targets)
    ]
    assert locked_at == ["current is not None and _live_lock(current, now)"], (
        f"_reproof_serialized now decides the live lock as {locked_at}; the step-up section says "
        "a re-proof skips the sign-in counter only 'while the sign-in lock is live'."
    )
    # And the guard around the sign-in charge tests that value and nothing more. Only an If whose
    # own statements make the charge, so the outer `if not verdict:` is not collected.
    expected_guard = ast.dump(ast.parse("current is not None and not locked", mode="eval").body)
    charge_guards = [
        n.test
        for n in ast.walk(reproof)
        if isinstance(n, ast.If)
        and any(not isinstance(s, ast.If) and _called(s, "_register_failure") for s in n.body)
    ]
    assert [ast.dump(g) for g in charge_guards] == [expected_guard], (
        f"_reproof_serialized now guards the sign-in charge with "
        f"{[ast.unparse(g) for g in charge_guards]}; the step-up section says it is skipped only "
        "while the sign-in lock is live."
    )
    # The IdP leg refuses the grant only for these actions, which is what both OIDC passages say.
    blocked_hash = _service_func("_factor_binding_is_blocked_hash")
    assert any(
        isinstance(n, ast.Compare)
        and ast.unparse(n) == "purpose not in self._PENDING_REFUSED_ACTIONS"
        for n in ast.walk(blocked_hash)
    ), (
        "_factor_binding_is_blocked_hash no longer consults _PENDING_REFUSED_ACTIONS; both OIDC "
        "passages say the IdP leg refuses the grant only for those actions."
    )
    assert {
        service_module.STEP_UP_ACTION_MFA_ENROLL,
        service_module.STEP_UP_ACTION_MFA_CONFIRM,
        service_module.STEP_UP_ACTION_WEBAUTHN_ENROLL,
        service_module.STEP_UP_ACTION_SESSION_TERMINATE,
        service_module.STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
        service_module.STEP_UP_ACTION_REVOKE_ALL_SESSIONS,
    } == AuthService._PENDING_REFUSED_ACTIONS and _called(
        _service_func("complete_oidc_step_up"), "_factor_binding_is_blocked_hash"
    ), (
        "the IdP leg's grant refusal changed; the OIDC row and the Federated section say it covers "
        "a factor-binding or session-terminate action, or a save that ends the caller's own "
        "sessions."
    )
    reauth = _service_func("reauth")
    body = [
        s
        for s in reauth.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
    ]
    first = body[0]
    assert (
        isinstance(first, ast.If)
        and _called(first.test, "session_steps_up_at_idp")
        and any(isinstance(s, ast.Return) for s in first.body)
        and not _called(first, "_reproof")
    ), (
        "reauth() no longer refuses an oidc session before any verify; the AD row, Table A and the "
        "step-up section say the bind never reaches such a session."
    )
    steps_up = _service_func("session_steps_up_at_idp")
    returned = [
        ast.unparse(n.value) for n in ast.walk(steps_up) if isinstance(n, ast.Return) and n.value
    ]
    # Exact, so an inverted polarity (`!=`, or a key on the account) reds too.
    assert "session is not None and session.auth_mechanism == SessionMechanism.OIDC.value" in (
        returned
    ), (
        "session_steps_up_at_idp no longer keys on the session's mechanism; the step-up section says "
        "the session decides whether the step-up goes to the IdP, not the account."
    )
    # The other half of that sentence: past the IdP branch the ACCOUNT's provider picks the password
    # or the re-bind leg, which is why a NULL-mechanism row on an AD account takes the re-bind.
    directory_kw = [
        kw.value
        for n in ast.walk(reauth)
        if isinstance(n, ast.Call) and _called(n, "_reproof")
        for kw in n.keywords
        if kw.arg == "directory"
    ]
    assert directory_kw and all(
        ast.unparse(v) == "identity.auth_provider is AuthProvider.AD" for v in directory_kw
    ), (
        "reauth() no longer picks the password or re-bind leg from the account's provider; the "
        "step-up section and Table A's identity-provider row say it does."
    )
    complete = _service_func("complete_oidc_step_up")
    assert _called(complete, "mark_session_reauthed") and _called(
        complete, "_grant_action_step_up"
    ), "the IdP step-up no longer stamps the window or mints the grant; restate both tables."
    # Every function on the IdP leg, not only the success path: refusals return through
    # _step_up_refused, and a cancel at the IdP through abandon_oidc_step_up.
    for leg in (
        "begin_oidc_step_up",
        "complete_oidc_step_up",
        "abandon_oidc_step_up",
        "_step_up_refused",
    ):
        body_of_leg = _service_func(leg)
        for charge in (
            "reauth",
            "_reproof",
            "_register_failure",
            "_charge_reproof_failure",
            "_record_reproof_lockout",
            "_record_lock",
            "_revoke_for_budget",
            "increment_login_failure",
        ):
            assert not _called(body_of_leg, charge), (
                f"{leg} now calls {charge}; the OIDC row and the step-up section say a refused IdP "
                "step-up feeds no lockout counter and no per-session cap."
            )
        for lock_check in (
            "sign_in_locked",
            "second_step_locked",
            "_live_lock",
            # The sign-in leg's own lock-refusing helper, the likeliest thing to be copied in.
            "_directory_login_refusal",
            # verify_mfa's lock helper, which reads the second-step lock inside it.
            "_mfa_lock_refused",
        ):
            assert not _called(body_of_leg, lock_check), (
                f"{leg} now reads the account lock ({lock_check}); the doc says the lock does not "
                "refuse the IdP step-up."
            )
        lock_columns = {
            a.attr
            for a in ast.walk(body_of_leg)
            if isinstance(a, ast.Attribute)
            and a.attr in {"locked_until", "second_step_locked_until"}
        }
        assert not lock_columns, (
            f"{leg} now reads {sorted(lock_columns)}; the doc says the lock does not refuse the IdP "
            "step-up."
        )
    service_tree = ast.parse(inspect.getsource(AuthService))
    minters = sorted(
        n.name
        for n in ast.walk(service_tree)
        if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef)
        and n.name != "_grant_action_step_up"
        and _called(n, "_grant_action_step_up")
    )
    assert minters == ["complete_oidc_step_up", "reauth"], (
        f"the action-bound grant is minted by {minters}; Table A's grant row names exactly two."
    )
    login_local = _service_func("_login_local")
    seeds = [
        kw.value
        for n in ast.walk(login_local)
        if isinstance(n, ast.Call) and _called(n, "_issue_session")
        for kw in n.keywords
        if kw.arg == "seed_reauth"
    ]
    # Exact, so a changed combination (an `and` for the `or`, `is` for `is not`) reds too.
    assert seeds and all(
        ast.unparse(v) == "combined or (not mfa_required and address is not _LoginAddress.NEW)"
        for v in seeds
    ), (
        "_login_local's seed no longer depends on the first-seen address and the combined sign-in; "
        "the step-up section's seeding sentence says it does."
    )

    raw = _doc_text()
    text = " ".join(raw.split())
    for retired in (
        # The AD row said the bind re-proves sessions OIDC minted.
        "the session's MFA state was decided at sign-in by Kerberos or OIDC",
        "where it re-proves a session **another** pathway minted",
        "where it re-proves a session another pathway minted",
        # Table A keyed the re-proof on the account's provider.
        "the step-up re-proof for that identity becomes a **live directory re-bind**",
        # Table A said only the password leg mints the grant.
        "a single-use grant minted only by `reauth(purpose=…)`, on the",
        # The step-up section keyed POST /me/reauth on the provider and missed the IdP leg.
        "performs a **live Active Directory re-bind** for AD accounts, so AD operators can still step up",
        "`reauth_at` is refreshed by **`POST /me/reauth`** and the console's `POST /ui/reauth`, so a",
        "This re-proves the password (secondary verification)",
        # The step-up section's unconditional local seed (BACKLOG #288 made it conditional).
        "the **initial login counts as the first verification**",
        # A TOTP renews the window unless the SECOND-STEP lock is live (ADR 0197), not any lock.
        "at any time the account is not locked",
        # The same drift, in the passages the vault re-read listed.
        "because their grant needs the re-bind",
        "The live re-bind happens only in `POST /me/reauth`",
        "The two self-service terminates are **password-only** step-ups",
        "the enroll/confirm routes sit behind an action-bound **password** step-up",
        "sits behind the **password-only re-proof**",
        "the mandatory password leg of `POST /ui/reauth` still stamps step-up freshness",
        # The ceremony count that contradicted this module's own route list.
        "3 JSON + 4 console ceremony routes",
        # BACKLOG #2023: verify_mfa asks the directory first, so a code no longer renews a
        # disabled directory account's window, and a step-up is not the only directory check.
        "It still can with an engine TOTP or recovery code",
        "The live directory check happens only in a step-up",
        # Review round 1: a live SECOND-STEP lock does not stop a re-proof charging the sign-in
        # counter; a Kerberos session re-proves the directory password, not its ticket; only two
        # console legs mint the grant; the grant refusal covers four actions; the reconciler and
        # the sign-ins also ask the directory.
        "counter, except during a live lock, when it is charged",
        "This re-proves the session's sign-in credential",
        "the console's step-up legs, the IdP one included, mint it",
        "a pending session on an account with a factor, as on the password leg)",
        "a pending session on an account with a factor). Console only",
        "The live directory check happens only when a session renews",
        # Review round 2: the same sign-in-lock rule, worded as "a live lock" in the lockout section.
        "During a live lock a failure is charged to the session only",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; the code contradicts it (BACKLOG #1133)."
        )

    rows = _primary_table()[1:]
    ad = next(r for r in rows if r[0].startswith("**AD**"))
    assert "**Kerberos** minted" in ad[1] and "NULL" in ad[1], (
        "the AD row must scope the bind to Kerberos sessions and the NULL-mechanism rows."
    )
    oidc_row = next(r for r in rows if r[0].startswith("**OIDC federation**"))
    for cell, label in ((oidc_row[2], "Brute-force defense"), (oidc_row[3], "Notes")):
        assert "`POST /ui/reauth/oidc`" in cell, (
            f"the OIDC row's {label} cell must name the federated step-up leg."
        )
    assert "`max_age=0`" in oidc_row[3], (
        "the OIDC Notes cell must say the IdP must re-authenticate."
    )
    block = _section()
    where = block[block.index("**Where each pathway is enforced") :].split("\n\n", 1)[0]
    assert "`POST /ui/reauth/oidc`" in where, (
        "the enforcement map must name the federated step-up leg among the OIDC routes."
    )
    grant_row = next(
        line for line in raw.splitlines() if line.startswith("| Action-bound step-up grant")
    )
    assert "complete_oidc_step_up" in grant_row, (
        "Table A's grant row must name the IdP leg among what mints the grant."
    )
    step_up = " ".join(_heading_block("### Step-up re-verification").split())
    for token in ("complete_oidc_step_up", "| OIDC (`oidc`) |", "First-seen sign-in address"):
        assert token in step_up, f"the step-up section must state {token!r}."


#: Every name that reads the SIGN-IN lock: the row's predicate, its column, the service's helper,
#: and the directory sign-in's refusal helper, which reads it one call down.
_SIGN_IN_LOCK_READS = frozenset(
    {"sign_in_locked", "locked_until", "_live_lock", "_directory_login_refusal"}
)


def _names_read(node: ast.AST) -> set[str]:
    """Every attribute and bare name ``node`` mentions, calls included."""
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Name):
            out.add(n.id)
    return out


def _flow_cache_full_statuses(func: ast.AST) -> list[int]:
    """The ``status_code=`` literal every ``except FlowCacheFullError`` handler in ``func`` returns."""
    out: list[int] = []
    for n in ast.walk(func):
        if not isinstance(n, ast.ExceptHandler) or n.type is None:
            continue
        if ast.unparse(n.type) != "FlowCacheFullError":
            continue
        for ret in (r for r in ast.walk(n) if isinstance(r, ast.Return) and r.value is not None):
            for call in (c for c in ast.walk(ret) if isinstance(c, ast.Call)):
                for kw in call.keywords:
                    if kw.arg == "status_code" and isinstance(kw.value, ast.Constant):
                        assert isinstance(kw.value.value, int)
                        out.append(kw.value.value)
    return out


def test_the_sixth_sweep_states_both_adr_0197_locks_in_the_lock_prose() -> None:
    """ASVS 6.1.3 was held at partial a fifth time (BACKLOG #1133), and BACKLOG #2293 filed four more.

    ADR 0197 (engine PR 1700) split the account lock in two: a SIGN-IN lock (``locked_until``) and a
    SECOND-STEP lock (``second_step_locked_until``). The 6.1.3 and 6.1.1 prose still spoke of one
    lock, "enforced wherever a pathway signs in or proves a second factor", and cited
    ``finish_webauthn_assertion`` as checking ``locked_until``. Neither is true. This pins what the
    code does, then refuses every phrasing that said otherwise:

    1. The two second-factor legs read the second-step lock only. ``verify_mfa`` refuses through
       ``_mfa_lock_refused``, and since BACKLOG #3068 so does ``finish_webauthn_assertion``.
    2. The local sign-in refuses on the second-step lock, or on the sign-in lock unless combined.
       A directory sign-in refuses on either lock.
    3. A good code or passkey writes ``record_login_success``, which clears both locks, so the
       successful-login write runs under a live sign-in lock. The IdP step-up does not write it.
    4. ``GET /ui/oidc/callback`` charges the sign-in window before it picks the step-up branch, so a
       flood on the sign-in surface can deny an ``oidc`` session its IdP step-up.
    5. ``POST /ui/reauth/oidc`` stages into the same flow cache, and answers a full one with 429,
       where the sign-in start answers 303.
    """
    # 1. The second-factor legs.
    assertion = _service_func("finish_webauthn_assertion")
    # Since BACKLOG #3068 the passkey leg refuses through the same _mfa_lock_refused as the code leg,
    # whose own read of the second-step lock is pinned just below.
    assert _called(assertion, "_mfa_lock_refused"), (
        "finish_webauthn_assertion no longer reads the second-step lock; the lockout paragraph's "
        "table says that lock refuses the assertion leg."
    )
    assert not _names_read(assertion) & _SIGN_IN_LOCK_READS, (
        f"finish_webauthn_assertion now reads {sorted(_names_read(assertion) & _SIGN_IN_LOCK_READS)}; "
        "the doc says the sign-in lock refuses no second-factor leg."
    )
    lock_refused = _service_func("_mfa_lock_refused")
    assert "second_step_locked" in _names_read(lock_refused), (
        "_mfa_lock_refused no longer tests the second-step lock; the doc says that lock refuses the "
        "TOTP/recovery leg."
    )
    verify = _service_func("verify_mfa")
    # The two BACKLOG #3068 helpers hold lock logic for both second-factor legs, so they are read too.
    for fn, label in (
        (lock_refused, "_mfa_lock_refused"),
        (verify, "verify_mfa"),
        (_service_func("_factor_holder_current"), "_factor_holder_current"),
        (_service_func("_directory_vouches_for_factor"), "_directory_vouches_for_factor"),
    ):
        assert not _names_read(fn) & _SIGN_IN_LOCK_READS, (
            f"{label} now reads {sorted(_names_read(fn) & _SIGN_IN_LOCK_READS)}; the doc says the "
            "sign-in lock does not refuse the TOTP/recovery leg."
        )
    assert _called(verify, "_mfa_lock_refused"), "verify_mfa no longer refuses a locked account."

    # 2. The sign-in legs. Exact, so a flipped `and not combined` reds too.
    #
    # The refusal's audit write is now a nested ``async def`` queued to run inside the failure pad
    # (BACKLOG #1131), and it names the action through ``LOGIN_LOCKED_ACTION``, so the If is found
    # by any ``_audit`` call in its body, however deep, that names the locked action either way.
    login_local = _service_func("_login_local")
    refusal_tests = [
        n.test
        for n in ast.walk(login_local)
        if isinstance(n, ast.If)
        and any(
            _called(s, "_audit")
            and ("auth.login_locked" in ast.unparse(s) or "LOGIN_LOCKED_ACTION" in ast.unparse(s))
            for s in n.body
        )
    ]
    expected_refusal = ast.parse(
        "user.second_step_locked(now) or (user.sign_in_locked(now) and not combined)", mode="eval"
    ).body
    assert [ast.dump(t) for t in refusal_tests] == [ast.dump(expected_refusal)], (
        f"_login_local now refuses a locked account on {[ast.unparse(t) for t in refusal_tests]}; "
        "restate the lock table."
    )
    directory = ast.parse(inspect.getsource(_directory_login_refusal))
    assert {"locked_until", "second_step_locked_until"} <= _names_read(directory), (
        "_directory_login_refusal no longer reads both locks; the doc says either refuses a "
        "Kerberos or OIDC sign-in."
    )

    # 3. What writes the successful-login clear, which the Recovery paragraph enumerates.
    service_tree = ast.parse(inspect.getsource(AuthService))
    writers = sorted(
        n.name
        for n in ast.walk(service_tree)
        if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef)
        and _called(n, "record_login_success")
    )
    assert writers == [
        "_clear_after_reauth",
        "_complete_ad_login",
        "_login_local",
        "_mfa_verified_after_rotation",
        "finish_webauthn_assertion",
    ], f"record_login_success is now written by {writers}; restate the Recovery paragraph."
    for fn_name in ("identity_for_token", "_build_identity"):
        read = _names_read(_service_func(fn_name)) & (
            _SIGN_IN_LOCK_READS | {"second_step_locked", "second_step_locked_until"}
        )
        assert not read, (
            f"{fn_name} now reads {sorted(read)}; the Recovery paragraph says session validation "
            "consults neither lock."
        )

    # 4. The callback reads the staged flow's actor before it charges either limiter, then charges
    # the ceremony budget on a step-up return and the sign-in window otherwise (BACKLOG #3374).
    routes = _console_route_funcs()
    callback = routes["GET /ui/oidc/callback"]
    peek_at = [i for i, s in enumerate(callback.body) if _called(s, "oidc_step_up_flow")]
    charge_at = [
        i
        for i, s in enumerate(callback.body)
        if _called(s, "allow_login_attempt") or _called(s, "allow_reauth_attempt")
    ]
    assert peek_at and charge_at and peek_at[0] < charge_at[0], (
        "GET /ui/oidc/callback no longer reads oidc_step_up_flow before it charges a limiter; the "
        "limiter split in the 6.1.1 section says it picks the budget from the staged flow."
    )

    def _any_called(stmts: list[ast.stmt], name: str) -> bool:
        return any(_called(st, name) for st in stmts)

    splits = [
        s
        for s in callback.body
        if isinstance(s, ast.If)
        and _any_called(s.body, "allow_reauth_attempt")
        and not _any_called(s.body, "allow_login_attempt")
        and _any_called(s.orelse, "allow_login_attempt")
        and not _any_called(s.orelse, "allow_reauth_attempt")
    ]
    assert len(splits) == 1, (
        "GET /ui/oidc/callback no longer charges exactly one budget per return: the ceremony budget "
        "on a step-up return, the sign-in window on any other. The 6.1.1 limiter split says it does."
    )
    # The budget is charged under the staged flow's user, whatever the peek's result is named.
    flow_names = {
        t.id
        for s in callback.body
        if isinstance(s, ast.Assign | ast.AnnAssign) and _called(s, "oidc_step_up_flow")
        for t in (s.targets if isinstance(s, ast.Assign) else [s.target])
        if isinstance(t, ast.Name)
    }
    charges = call_sites(splits[0], "allow_reauth_attempt")
    staged_user = {f"{name}.user_id" for name in flow_names}
    keyed_on_staged_user = [
        bool(c.args) and any(ast.unparse(sub) in staged_user for sub in ast.walk(c.args[0]))
        for c in charges
    ]
    assert flow_names and charges and all(keyed_on_staged_user), (
        f"the callback charges the ceremony budget under "
        f"{[ast.unparse(c.args[0]) for c in charges if c.args]}, not a key built from the user "
        f"oidc_step_up_flow read from the staged flow ({sorted(flow_names)})."
    )
    reauth_oidc = routes["POST /ui/reauth/oidc"]
    assert _called(reauth_oidc, "allow_reauth_attempt") and not _called(
        reauth_oidc, "allow_login_attempt"
    ), "POST /ui/reauth/oidc changed limiter; control 7's 'what remains' cell names limiter 3."

    # 5. The flow cache's two start legs.
    assert _called(reauth_oidc, "begin_oidc_step_up")
    assert _flow_cache_full_statuses(reauth_oidc) == [429], (
        "POST /ui/reauth/oidc no longer answers a full flow cache with 429; control 7 says it does."
    )
    assert _flow_cache_full_statuses(routes["POST /ui/oidc/start"]) == [303], (
        "POST /ui/oidc/start no longer answers a full flow cache with 303; control 7 says it does."
    )
    for leg in ("begin_oidc_step_up", "begin_oidc_login"):
        caches = [
            ast.unparse(n.args[0])
            for n in ast.walk(_service_func(leg))
            if isinstance(n, ast.Call)
            and ast.unparse(n.func).split(".")[-1] == "start_flow"
            and n.args
        ]
        assert caches == ["self._oidc_flows"], (
            f"{leg} now stages into {caches}; control 7 says both start legs share one flow cache."
        )
    # The step-up start's 429 carries no Retry-After, which three passages say. The page it renders
    # comes from reauth_idp_response, so neither function may set a header.
    oidc_module = ast.parse((_CONSOLE_ROUTES / "oidc.py").read_text(encoding="utf-8"))
    idp_page = next(
        n
        for n in ast.walk(oidc_module)
        if isinstance(n, ast.FunctionDef) and n.name == "reauth_idp_response"
    )
    for fn, label in ((reauth_oidc, "POST /ui/reauth/oidc"), (idp_page, "reauth_idp_response")):
        # A READ of request.headers (a Sec-Fetch-Mode check) is fine; a write to a response's is not.
        sets_header = any(
            (isinstance(n, ast.keyword) and n.arg == "headers")
            or (isinstance(n, ast.Constant) and n.value == "Retry-After")
            or (
                isinstance(n, ast.Subscript)
                and isinstance(n.ctx, ast.Store)
                and isinstance(n.value, ast.Attribute)
                and n.value.attr == "headers"
            )
            or (
                isinstance(n, ast.Attribute)
                and n.attr == "headers"
                and isinstance(n.ctx, ast.Store)
            )
            for n in ast.walk(fn)
        )
        assert not sets_header, (
            f"{label} now sets a header; the doc says the step-up start's 429 has no Retry-After."
        )

    # The Recovery paragraph's "a good password re-proof clears neither lock" and "nothing reaches it
    # under a live second-step lock" rest on this guard, the only decision of the re-proof's clear.
    # The write, _clear_after_reauth, is the store's compare-and-set against the state decided on
    # (BACKLOG #5900).
    reproof = _service_func("_reproof_serialized")
    cleared = [
        n.value
        for n in ast.walk(reproof)
        if isinstance(n, ast.Assign)
        and any(isinstance(tg, ast.Name) and tg.id == "clear_due" for tg in n.targets)
    ]
    assert len(cleared) == 1, "_reproof_serialized no longer assigns `clear_due` exactly once."
    guard = cleared[0]
    assert isinstance(guard, ast.BoolOp) and isinstance(guard.op, ast.And), (
        "_reproof_serialized no longer decides its lockout clear in one `clear_due = ... and ...`."
    )
    assert _called(_service_func("_clear_after_reauth"), "full_authentication_snapshot"), (
        "_clear_after_reauth no longer checks the row against the state its clear was decided on."
    )
    terms = [ast.unparse(v) for v in guard.values]
    assert "not locked" in terms and "not current.second_step_locked(now)" in terms, (
        f"_reproof_serialized now clears the lockout on {terms}; the Recovery paragraph says a good "
        "password re-proof clears neither lock while either is live."
    )

    raw = _doc_text()
    text = " ".join(raw.split())
    for retired in (
        # Item 1 of the fifth re-read: one lock, enforced on every leg, read as `locked_until`.
        "wherever a pathway signs in or proves a second factor against an engine account row",
        "`finish_webauthn_assertion` checks `locked_until` first",
        "so the lock is *enforced* across every factor leg",
        "adds a refusal for a directory account and exempts none from the lock.",
        # Item 2: Table A named one exception for the sign-in lock.
        "except that the sign-in lock does **not** refuse a combined sign-in",
        "The **sign-in** lock refuses a password-only sign-in but **not** a combined one",
        "lock refuses every sign-in and the second step.",
        # Item 3: the limiter split claimed every signed-in operator was covered.
        "could otherwise exhaust it and deny re-authentication",
        # Item 4: the #1138 note's subject is the sign-in lock, which does not refuse verify_mfa.
        "and the lock still refuses the code leg",
        # Item 5: the Recovery paragraph missed the code and passkey legs' clear.
        "Two of the four can run while a lock is live",
        # Review round 1: the failed-attempt write runs under a live lock too.
        "Three of the four can run while a lock is live",
        # Review round 2: a directory account with TOTP cannot pass its sign-in lock either.
        "or the sign-in lock on an account with no TOTP.",
        "so that write is not reached under a live lock except by a combined",
        "A good step-up re-auth during a lock does not clear it either",
        "consults `locked_until`, the lock does not refuse this re-proof",
        # Found by the sweep: one lock named where two exist.
        "as long as an attacker sustains the lock — only the host-gated",
        "they read the lock only once the ticket",
        "The re-proofs are not refused by the lock;",
        "**not** refused by the lock; the IdP step-up",
        "the re-proofs are not refused by it,",
        "and the account lock does not refuse it.",
        "The account lock does not refuse this password re-proof",
        # BACKLOG #2293 items b and c: one start leg, one answer.
        "which the start leg turns into a **303 redirect",
        "flooding the OIDC start leg (`POST /ui/oidc/start`",
        "limiter 2 (the same routes charge `allow_login_attempt` first)",
        # BACKLOG #3374: the callback no longer charges the sign-in window on a step-up return.
        "**An `oidc` session's step-up is not covered, and that is a residual of the shipped code.**",
        "`allow_login_attempt` runs ahead of `oidc_flow_is_step_up`",
        "and the callback draws the sign-in window, so a flood that fills that window also refuses",
        "and the IdP's return to `GET /ui/oidc/callback` draws the sign-in window",
        "which charges the sign-in window as above",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; against the two-lock code it is false or "
            "incomplete (BACKLOG #1133, #2293)."
        )

    # The lock table, row by row. Keyed on its header, so a restructure reds rather than passes.
    lock_tables = [
        t
        for t in _tables(_section())
        if t[0]
        == [
            "Leg",
            "Sign-in lock (`locked_until`)",
            "Second-step lock (`second_step_locked_until`)",
        ]
    ]
    assert len(lock_tables) == 1, "the lockout paragraph's two-lock table is gone."
    rows = {r[0]: (r[1], r[2]) for r in lock_tables[0][1:]}
    no, yes = "does **not** refuse", "refuses"
    expected = {
        "Local password-only sign-in": (yes, yes),
        "Combined sign-in (password and TOTP code), local account with TOTP enrolled": (no, yes),
        "Kerberos and OIDC sign-in (`_directory_login_refusal`)": (yes, yes),
        "TOTP/recovery leg (`verify_mfa`, through `_mfa_lock_refused`)": (no, yes),
        "Passkey assertion leg (`finish_webauthn_assertion`)": (no, yes),
        "The two password re-proofs, and an `oidc` session's IdP step-up": (no, no),
    }
    assert rows == expected, f"the two-lock table now reads {rows}."

    table_a = next(
        line
        for line in raw.splitlines()
        if line.startswith("| Consecutive credential failures on one account")
    )
    for token in ("The sign-in lock has **two** exceptions", "it refuses **no** second-factor leg"):
        assert token in table_a, f"Table A's failures row must state {token!r}."
    for token in (
        "**An `oidc` session's step-up draws limiter 3 at both of its legs (BACKLOG #3374).**",
        "`oidc_step_up_flow` runs ahead of both limiters",
        "Only a callback whose cookie names no live step-up flow charges limiter 2",
        "Only the second-step lock refuses the code leg.",
        "Three of the four can end a lock that is still live",
        "it clears only its own counter's lock, and only once that lock has lapsed",
        "the sign-in lock on any account except a local one with TOTP enrolled",
        "Only the second-step lock refuses those last two legs",
        "turns it into a **429** that re-renders the step-up page",
    ):
        assert token in text, f"docs/SECURITY.md must state {token!r} (BACKLOG #1133, #2293)."
    # BACKLOG #8242: both sentences were false, since the local sign-in's no-compare clear can end a
    # live second-step lock and a password-only sign-in also reaches it; they were deleted.
    for retired in (
        "The successful-login write can end a live **sign-in** lock only",
        "a sign-in reaches the successful-login write under a live sign-in lock only as a combined",
    ):
        assert retired not in text, (
            f"docs/SECURITY.md says {retired!r} again; the code contradicts it."
        )

    # BACKLOG #2293 item a: POST /ui/reauth/oidc among the routes that send no Retry-After.
    none_clause = text.split("`POST /ui/mfa` (control 3);", 1)[1].split("carry none.", 1)[0]
    assert "`POST /ui/reauth/oidc`" in none_clause, (
        "the 6.1.1 paragraph's no-Retry-After list must name POST /ui/reauth/oidc."
    )
    # Items b and c: control 7 names the step-up start, and what remains under it.
    control7 = next(line for line in raw.splitlines() if line.startswith("| 7 | **Federated"))
    for token in ("`POST /ui/reauth/oidc`", "`begin_oidc_step_up`", "`allow_reauth_attempt`"):
        assert token in control7, f"control 7 must name {token!r}."
    # Item d: the console sign-in section states the combined sign-in.
    console = " ".join(_heading_block("## Web console sign-in").split())
    for token in ("**combined sign-in**", "**authenticator code**", "never a recovery code"):
        assert token in console, f"the web console sign-in section must state {token!r}."


# NOTE: test_the_mtls_runbook_and_the_table_cannot_diverge moved to tests/test_off_loopback_runbook.py (2026-07-26). They asserted against
# the deny-listed off-loopback runbook, so on the public mirror they failed at runtime and took
# this whole module's required test leg red — while the rest of this file guards shipped
# behaviour that must keep running publicly. The new home already carries the doc-absent guard.


#: Every ``AuthService`` method the 6.8.4 table's Where column cites. An exact set, so a dropped or
#: added citation forces a re-read of the rows rather than passing on a count.
_FALLBACK_CITES = frozenset(
    {
        "_login_local",
        "verify_mfa",
        "finish_webauthn_assertion",
        # BACKLOG #3061: the enrolment sentences of the TOTP and passkey rows.
        "confirm_mfa_enrollment",
        "finish_webauthn_registration",
        "_authenticate_kerberos",
        "_complete_ad_login",
        "_unverified_session_owes_factor",
        "reauth",
        "_authenticate_oidc",
        "begin_oidc_step_up",
        "complete_oidc_step_up",
    }
)

_H_FALLBACK = (
    "### With no strength or recency from the identity provider, the engine assumes the minimum"
)


def _calls_method(func: Any, name: str) -> bool:
    """Whether ``func``'s own body calls ``name`` (a call, not a mention): :func:`_called` on its
    source."""
    return _called(ast.parse(textwrap.dedent(inspect.getsource(func))), name)


def test_the_6_8_4_fallback_statement_names_live_code_and_states_its_minimum() -> None:
    """ASVS 6.8.4's documented fallback (BACKLOG #2031) cites code by name, so pin the names and the
    facts its rows rest on. A renamed symbol or a flipped constant reds here instead of leaving the
    vault's 6.8.4 cell reading a statement that is no longer true.

    NOT PINNED, stated so nobody reads the test as wider than it is: a directory leg that stamps the
    step-up window through some other call AFTER ``_complete_ad_login`` mints; the local leg's
    ``seed_reauth`` expression; and ``pyspnego`` surfacing no strength (the engine reads only the
    principal, which is a property of the library and not of this repository).
    """
    from messagefoundry.auth import webauthn as webauthn_module
    from messagefoundry.auth.oidc import claims as claims_module

    block = _heading_block(_H_FALLBACK)
    cited = set(re.findall(r"`AuthService\.(\w+)`", block))
    assert cited == _FALLBACK_CITES, (
        f"the 6.8.4 table's AuthService citations changed: {sorted(cited ^ _FALLBACK_CITES)}. "
        "Re-read the rows against the code, then update _FALLBACK_CITES."
    )
    for name in sorted(cited):
        assert hasattr(AuthService, name), f"the 6.8.4 fallback cites AuthService.{name}, gone"
    for name in ("_check_auth_time", "_check_mfa_gate"):
        assert f"`{name}`" in block and hasattr(claims_module, name), name
    # The BACKLOG #2032 paragraph cites the load refusal and the check advisory by name.
    from messagefoundry import checks as checks_module

    assert "`AuthSettings._require_oidc_fields`" in block
    assert hasattr(AuthSettings, "_require_oidc_fields")
    assert "`_check_oidc_auth_params`" in block and hasattr(
        checks_module, "_check_oidc_auth_params"
    )
    for slug in ("auth_time_missing", "auth_time_stale", "mfa_claim_missing"):
        assert f"`{slug}`" in block and slug in claims_module.REASONS, slug
    assert f"`{service_module.STEP_UP_NOT_FRESH}`" in block
    # BACKLOG #2143: the OIDC step-up row cites the IdP-clock test's two reasons by slug.
    for slug in (
        service_module.STEP_UP_IDP_AUTH_TIME_NOT_LATER,
        service_module.STEP_UP_IDP_AUTH_TIME_MISSING,
    ):
        assert f"`{slug}`" in block, slug

    # Kerberos minting at the minimum is pinned by
    # test_the_directory_rows_disclose_what_each_leg_actually_grants. This pins the OIDC half more
    # tightly than "not a constant": the grant is a name bound to the claim-gate setting itself.
    oidc_grant = mfa_grant_values(AuthService._authenticate_oidc)
    assert oidc_grant and all(isinstance(v, ast.Name) for v in oidc_grant)
    oidc_tree = ast.parse(textwrap.dedent(inspect.getsource(AuthService._authenticate_oidc)))
    bound = [
        n.value
        for n in ast.walk(oidc_tree)
        if isinstance(n, ast.Assign)
        and any(isinstance(g, ast.Name) and g.id == "mfa_verified" for g in n.targets)
    ]
    assert bound and all(
        isinstance(v, ast.Attribute) and v.attr == "oidc_require_mfa_claim" for v in bound
    ), "the OIDC grant is no longer [auth].oidc_require_mfa_claim; re-word the strength row"
    # "No directory sign-in opens the step-up window": the seed is a constant False in the one seam.
    seeds = keyword_values(AuthService._complete_ad_login, "seed_reauth")
    assert seeds and all(isinstance(v, ast.Constant) and v.value is False for v in seeds), (
        "_complete_ad_login no longer mints every directory session with seed_reauth=False; the "
        "6.8.4 fallback says no directory sign-in opens the step-up window."
    )
    # The AD re-bind and the IdP step-up stamp the window and never mark the second factor; the
    # TOTP leg does both, and since vault BACKLOG #2964 item 14 the passkey does both in its one
    # factor write, through its anchor (the window only with the UV flag).
    for func in (AuthService.reauth, AuthService.complete_oidc_step_up):
        assert _calls_method(func, "mark_session_reauthed"), func.__name__
        assert not _calls_method(func, "mark_session_mfa_verified"), func.__name__
    assert _calls_method(AuthService.finish_webauthn_assertion, "mark_session_mfa_verified")
    assert not _calls_method(AuthService.finish_webauthn_assertion, "mark_session_reauthed")
    assert _anchored_factor_writes(_service_func("finish_webauthn_assertion"))
    assert _calls_method(AuthService.verify_mfa, "mark_session_mfa_verified")
    assert _calls_method(AuthService.verify_mfa, "mark_session_reauthed")
    # User verification is asked for at PREFERRED and never required to verify an assertion.
    assert "`verify_assertion`" in block
    uv_required = keyword_values(webauthn_module.verify_assertion, "require_user_verification")
    assert all(isinstance(v, ast.Constant) and v.value is False for v in uv_required), (
        "passkey assertions now require user verification; re-word the row"
    )
    uv_asked = keyword_values(webauthn_module.assertion_options, "user_verification")
    assert uv_asked and all(
        isinstance(v, ast.Attribute) and v.attr == "PREFERRED" for v in uv_asked
    ), "passkey assertions no longer ask for user_verification=preferred; re-word the row"
    # The defaults the rows quote.
    auth = AuthSettings()
    assert auth.oidc_require_mfa_claim is True
    assert auth.oidc_required_acr_values == []
    assert auth.oidc_mfa_amr_values == ["mfa"]


#: Every package that could declare an engine-API or console route.
_ROUTE_PACKAGES = (_ROOT / "messagefoundry", _ROOT / "messagefoundry_webconsole")


def _service_cert_call_sites() -> list[tuple[str, str, list[str]]]:
    """Each ``require_service_cert(...)`` call: its file, the nearest enclosing function, and that
    function's decorators. Found by AST over every source file, so a second gated route reds."""
    out: list[tuple[str, str, list[str]]] = []
    for pkg in _ROUTE_PACKAGES:
        for path in sorted(pkg.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            parent = {
                child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
            }
            for n in ast.walk(tree):
                if not (
                    isinstance(n, ast.Call)
                    and ast.unparse(n.func).split(".")[-1] == "require_service_cert"
                ):
                    continue
                up: ast.AST | None = parent.get(n)
                while up is not None and not isinstance(up, ast.AsyncFunctionDef | ast.FunctionDef):
                    up = parent.get(up)
                name, decorators = ("<module>", []) if up is None else (up.name, up.decorator_list)
                rel = path.relative_to(_ROOT).as_posix()
                out.append((rel, name, [ast.unparse(d) for d in decorators]))
    return out


def _name_reference_sites(name: str) -> list[tuple[str, str]]:
    """Each Name or Attribute reference to ``name`` in code (not in a string or a comment): its file
    and the MODULE-LEVEL function or class holding it, so a closure reports its factory."""
    out: list[tuple[str, str]] = []
    for pkg in _ROUTE_PACKAGES:
        for path in sorted(pkg.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for top in tree.body:
                holder = getattr(top, "name", "<module>")
                for n in ast.walk(top):
                    if (
                        (isinstance(n, ast.Name) and n.id == name)
                        or (isinstance(n, ast.Attribute) and n.attr == name)
                        or (isinstance(n, ast.alias) and name in (n.name, n.asname))
                    ):
                        out.append((path.relative_to(_ROOT).as_posix(), holder))
    return out


def test_the_seventh_sweep_offers_no_mtls_remedy_and_states_which_locks_double() -> None:
    """ASVS 6.1.3 was held at partial a sixth time (BACKLOG #1133, vault PR 2036) on two sentences.

    1. The L5b paragraph told an MFA-pending bearer-token service account it could move to the mTLS
       service-identity plane. It cannot: ``require_service_cert`` gates one route,
       ``GET /service/identity``. The paragraph also called the ``require_mfa_scope`` row the
       authority on "why mTLS is not a third" remedy, having just offered it as one of two.
    2. The Local pathway row said "each lock doubles ... where the owner has that way past it".
       ``lockout_escalates`` doubles the second-step lock on every local account and the sign-in lock
       only on a local account with TOTP enrolled.

    The reviewer also found the ``administrators`` scope is no remedy for an Administrator-role
    account, and that ``require_mfa = false`` is one. Each is pinned against the code below.
    """
    # 1a. require_service_cert guards exactly one route, and it is GET /service/identity.
    sites = _service_cert_call_sites()
    assert sites == [
        ("messagefoundry/api/app.py", "service_identity", ["app.get('/service/identity')"])
    ], (
        f"require_service_cert is now called from {sites}; restate the L5b paragraph and the mTLS row."
    )
    # The primitive that admits a certificate identity is referenced only inside that dependency, so
    # an aliased import or a direct call on a second route cannot widen the plane unseen.
    refs = _name_reference_sites("resolve_client_cert_identity")
    assert refs == [("messagefoundry/api/security.py", "require_service_cert")], (
        f"resolve_client_cert_identity is now referenced from {refs}; a certificate identity may "
        "reach a route other than GET /service/identity."
    )

    # 1b. _mfa_required_for: the Administrator role stays in scope under both values, and
    # require_mfa = false frees any un-enrolled account. Called on a stand-in self, so this pins the
    # rule the doc states rather than a whole AuthService.
    admin, other = frozenset({Role.ADMINISTRATOR}), frozenset({Role.OPERATOR})
    # A placeholder user: _mfa_required_for reads no field off it, provider included (BACKLOG #1144).
    user: UserRecord = SimpleNamespace(auth_provider=AuthProvider.LOCAL.value)  # type: ignore[assignment]

    def required(scope: str, roles: frozenset[Role], *, on: bool, enrolled: bool) -> bool:
        fake = SimpleNamespace(_settings=SimpleNamespace(require_mfa=on, require_mfa_scope=scope))
        return bool(
            AuthService._mfa_required_for(
                fake,  # type: ignore[arg-type]
                user,
                roles,
                second_factor_enrolled=enrolled,
            )
        )

    for scope in ("administrators", "every_local_account"):
        assert required(scope, admin, on=True, enrolled=False), (
            f"an un-enrolled Administrator is no longer MFA-required under {scope!r}; the L5b "
            "paragraph and the require_mfa_scope row say the scope frees no Administrator."
        )
        assert not required(scope, admin, on=False, enrolled=False), (
            "require_mfa = false no longer frees an un-enrolled Administrator; the doc names it as "
            "the remedy for that account."
        )
        for roles in (admin, other):
            assert required(scope, roles, on=False, enrolled=True), (
                "an enrolled account no longer owes its factor with require_mfa off; the doc says "
                "it must satisfy it under either setting."
            )
    assert required("every_local_account", other, on=True, enrolled=False)
    assert not required("administrators", other, on=True, enrolled=False), (
        "the administrators scope no longer frees a local non-Administrator; the doc names it as "
        "that account's remedy."
    )
    assert not required("administrators", other, on=False, enrolled=False)
    assert not required("every_local_account", other, on=False, enrolled=False)

    # What an UNSTAMPED session owes, which is what the MFA gate asks. It adds the directory floor,
    # so the directory half of both remedies is pinned here: under `administrators` an un-enrolled
    # directory session stays pending, and require_mfa = false frees it.
    def owes(
        provider: str, scope: str, roles: frozenset[Role], *, on: bool, enrolled: bool
    ) -> bool:
        async def second_factor(_user: object) -> bool:
            return enrolled

        fake = SimpleNamespace(
            _settings=SimpleNamespace(require_mfa=on, require_mfa_scope=scope),
            _second_factor_enrolled=second_factor,
        )
        fake._mfa_required_for = functools.partial(
            AuthService._mfa_required_for,
            fake,  # type: ignore[arg-type]
        )
        # The roles ride on the checked account record (BACKLOG #2592), not a second store read.
        account = SimpleNamespace(
            id="u1", auth_provider=provider, role_ids=tuple(r.value for r in roles)
        )
        return bool(
            asyncio.run(
                AuthService._unverified_session_owes_factor(
                    fake,  # type: ignore[arg-type]
                    account,  # type: ignore[arg-type]
                )
            )
        )

    ad, local = AuthProvider.AD.value, AuthProvider.LOCAL.value
    assert owes(ad, "administrators", other, on=True, enrolled=False), (
        "an unstamped directory session is no longer MFA-pending under administrators; the L5b "
        "paragraph and the require_mfa_scope row say it stays pending under both values."
    )
    assert not owes(local, "administrators", other, on=True, enrolled=False)
    for provider, scope, roles in itertools.product(
        (ad, local), ("administrators", "every_local_account"), (admin, other)
    ):
        assert not owes(provider, scope, roles, on=False, enrolled=False), (
            f"require_mfa = false no longer frees an un-enrolled {provider} session; the doc "
            "says it frees any account that has not enrolled a factor, whatever its role."
        )
        assert owes(provider, scope, roles, on=False, enrolled=True), (
            f"an enrolled {provider} account no longer owes its factor with require_mfa off."
        )

    # 2. lockout_escalates: the whole truth table, so a third condition or a dropped one reds.
    counters = typing.get_args(LockoutCounter)
    assert set(counters) == {"sign_in", "second_step"}
    for counter in counters:
        for provider in ("local", "ad"):
            for totp, passkey in itertools.product((False, True), repeat=2):
                want = provider == "local" and (counter == "second_step" or totp or passkey)
                got = lockout_escalates(
                    counter, auth_provider=provider, totp_enabled=totp, passkey_way_past=passkey
                )
                assert got is want, (
                    f"lockout_escalates({counter!r}, {provider!r}, totp={totp}, passkey={passkey}) "
                    f"is now {got}; the Local row, control 1 and Table A say only the second-step "
                    "lock on a local account and the sign-in lock on a local account with TOTP or "
                    "a discoverable passkey double (BACKLOG #3937)."
                )

    security = " ".join(_doc_text().split())
    configuration = " ".join(
        (_ROOT / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8").split()
    )
    settings_src = " ".join(
        (_ROOT / "messagefoundry" / "config" / "settings.py").read_text(encoding="utf-8").split()
    )
    for label, text in (
        ("SECURITY.md", security),
        ("CONFIGURATION.md", configuration),
        ("settings.py", settings_src),
    ):
        for retired in (
            "account moves to the mTLS service-identity plane",
            "why mTLS is not a third",
            "move it to mTLS",
            "where the owner has that way past it",
            "The one remaining fix is **set this to `administrators`**",
            "(or keeps the bind on loopback)",
            "**There is one remedy.** Set `require_mfa_scope",
            "when the API is bound **off-loopback** with `require_mfa`",
        ):
            assert retired not in text, (
                f"{label} says {retired!r} again; against the code it is false (BACKLOG #1133)."
            )
        assert not re.search(r"\bmoves? (?:it |the account )?to (?:the )?mTLS", text), (
            f"{label} offers mTLS as a place to move an account again; it serves one route."
        )

    for token in (
        "two settings answer it, each with a limit. Setting the scope to `administrators` frees "
        "only a **local** account that does not hold the Administrator role.",
        "The Administrator role stays in scope under either value (`AuthService._mfa_required_for`)",
        "Setting `[security].require_mfa = false` frees any account that has not enrolled a factor",
        "Nor is the mTLS service-identity plane: a certificate identity is admitted on one route "
        "only, `GET /service/identity`",
        "why neither AD nor mTLS is a third",
        # An enrolled factor binds only while it is kept: with the requirement off, or outside the
        # scope, the removal guards (_mfa_required_for with second_factor_enrolled=False) let the
        # holder remove the last one.
        "An account that has enrolled a factor owes it while it keeps one, under either setting, "
        "and an OIDC sign-in meets it while `[auth].oidc_require_mfa_claim` is on, the default.",
        "the holder may remove its last factor.",
    ):
        assert token in security, f"docs/SECURITY.md must state {token!r} (BACKLOG #1133)."
    local_row = next(r for r in _primary_table()[1:] if r[0].startswith("**Local**"))
    doubling = (
        "The second-step lock doubles per cycle up to `lockout_max_minutes` on every local "
        "account, and the sign-in lock does so on a local account with a TOTP enrolled unless "
        "the engine KNOWS this release refuses that enrolment (at least a marker it refuses, "
        "BACKLOG #3422, a key under 160 bits, BACKLOG #5340, or no secret): a TOTP it cannot "
        "judge, as [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068) says, still escalates. "
        "It does so too on a local account "
        "holding a discoverable passkey under the configured relying party (BACKLOG #3937). "
        "Every other lock keeps "
        "`lockout_minutes`. A local account whose enrolment is known to be refused, and that holds "
        "no such passkey, keeps it for "
        "serial failures only: a race listed under [WebAuthn passkeys]"
    )
    assert doubling in " ".join(local_row[2].split()), (
        "the Local row's brute-force cell must state which locks double, as lockout_escalates "
        "and lockout_increment's refused-TOTP rule do."
    )
    for token in (
        "**Set this to `administrators`**, which frees only a **local** account that does not "
        "hold the Administrator role",
        "Or **set `require_mfa = false`**, which frees any account that has not enrolled a factor",
        "**With `require_mfa` kept on, there is one remedy.** Set `require_mfa_scope",
    ):
        assert token in configuration, (
            f"docs/CONFIGURATION.md must state {token!r} (BACKLOG #1133)."
        )


def test_the_eighth_sweep_names_both_ways_past_the_intake_revocation_refusal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """ASVS 6.1.3 was held at partial a seventh time (BACKLOG #1133, vault PR 2064) on one cell.

    The HTTP intake row's Revocation cell said an ``mtls_subject`` listener under enforcement "must
    also set ``tls_crl_file``, or it is refused at start". ``check_inbound_revocation`` has a second
    way past that refusal: a per-connection ``tls_revocation_attested`` with its mandatory reason,
    which starts the listener and logs a WARNING carrying the reason instead. The code is probed
    first, so a change to the gate reds here before the cell can drift from it.
    """
    settings = {"tls": True, "tls_cert_file": "c.pem", "tls_ca_file": "ca.pem"}
    enforcing = HopPosture(enforcing=True)

    def gate(**fields: Any) -> None:
        check_inbound_revocation(
            Source(type=ConnectorType.HTTP, name="intake-in", **fields),
            "intake-in",
            posture=enforcing,
        )

    with pytest.raises(WiringError):
        gate(settings=settings)
    gate(settings={**settings, "tls_crl_file": "crl.pem"})
    reason = "the partner PKI checks revocation at its gateway"
    # The fragment log_attested_crossing writes; the cell quotes it so an operator can grep for it.
    marker = "on operator attestation"
    with caplog.at_level(logging.WARNING):
        gate(
            settings=settings,
            tls_revocation_attested=True,
            tls_revocation_attested_reason=reason,
        )
    crossings = [
        r
        for r in caplog.records
        if r.levelno == logging.WARNING and marker in r.getMessage() and reason in r.getMessage()
    ]
    assert len(crossings) == 1, (
        f"an attested mTLS listener no longer starts with exactly one WARNING reading {marker!r}; "
        "check_inbound_revocation or log_attested_crossing changed, so restate the HTTP intake "
        "Revocation cell in docs/SECURITY.md to match."
    )

    companion = next(
        t
        for t in _tables(_section())
        if t[0][:2] == ["Pathway", "Phishing resistance"] and "Revocation" in t[0]
    )
    intake = next(r for r in companion[1:] if r[0] == "**HTTP intake**")
    cell = " ".join(intake[-1].split())
    assert "must also set `tls_crl_file`, or it is refused at start" not in cell, (
        "the HTTP intake Revocation cell claims a CRL is the only way past the enforcing refusal "
        "again; check_inbound_revocation also honours tls_revocation_attested (BACKLOG #1133)."
    )
    for token in (
        "`tls_crl_file`",
        "`tls_revocation_attested = true`",
        "`tls_revocation_attested_reason`",
        f"each start logs a WARNING that reads `{marker}` and carries the reason",
    ):
        assert token in cell, (
            f"the HTTP intake Revocation cell must state {token!r}: the enforcing refusal clears on "
            "a CRL file or on the revocation attestation, and the attestation is logged "
            "(BACKLOG #1133)."
        )


_CONFIG_DOC = _ROOT / "docs" / "CONFIGURATION.md"
_H_TABLE_A = "#### Table A — control plane (operator API + web console)"


def _flat(text: str) -> str:
    return " ".join(text.split())


#: Sentences CONFIGURATION.md carried about a CRL's signature that the code does not bear out
#: (vault BACKLOG #3506). ``tests/test_crl_signature_at_start.py`` holds a test for each fact.
_RETRACTED_CRL_SIGNATURE_CLAIMS = (
    # Not when the engine cannot check with that key, nor when the name differs only in case.
    "A start refuses it when the CRL names the CA's key and that key did not sign it",
    # A version that returns after another that was logged is logged again.
    "logged once per engine process for each version of the file",
    # Too wide the other way: a version that returns after one that logged nothing is not.
    "an earlier version that returns is logged again",
    # A CA file that a CRL setting also names is signature-checked.
    "The engine never checks its signature",
)
#: Sentences the guide must keep, each for a fact a reader acts on.
_REQUIRED_CRL_SIGNATURE_SENTENCES = (
    "an earlier version is logged again when it returns after another version that was logged",
    # Finding (f): the older wording read as if nothing checked it, the expiry scan included.
    "neither a start nor a reload checks its signature",
    # Finding (b) and the Manager's item 4: a staging retry is not a file to fix, and a start
    # can refuse it too.
    "The private copy is about the temporary directory, not the CRL.",
)


def test_the_guide_keeps_the_corrected_crl_signature_sentences() -> None:
    """Here, not beside the behaviour tests, so the docs-only lane runs it (``DOC_GUARDS``)."""
    text = _flat(_CONFIG_DOC.read_text(encoding="utf-8"))
    # Control: the guide still has the paragraph these sentences sit in.
    assert "A start checks each CRL's signature too" in text
    for claim in _RETRACTED_CRL_SIGNATURE_CLAIMS:
        assert claim not in text, f"CONFIGURATION.md makes a retracted claim again: {claim!r}"
    for sentence in _REQUIRED_CRL_SIGNATURE_SENTENCES:
        assert sentence in text, f"CONFIGURATION.md no longer says: {sentence!r}"


def _table_a_row(attribute: str) -> str:
    """One Table A row, whitespace-flattened, found by its Attribute cell."""
    table = next(t for t in _tables(_heading_block(_H_TABLE_A)) if t[0][0] == "Attribute")
    row = next(r for r in table[1:] if r[0] == attribute)
    return _flat(" | ".join(row))


def _config_row(key: str, kind: str) -> str:
    """The CONFIGURATION.md table row for ``key`` whose Type cell is ``kind``, whitespace-flattened.
    The type tells a live row from a retired alias row, which leaves its Type cell empty."""
    text = _CONFIG_DOC.read_text(encoding="utf-8")
    prefix = f"| `{key}` | {kind} |"
    return _flat(next(line for line in text.splitlines() if line.startswith(prefix)))


def test_the_ninth_sweep_probes_the_amendment_a_order_in_the_code() -> None:
    """The code half of the ninth 6.1.3 re-read (BACKLOG #1133). Each probe is a fact the doc
    sentences below state, so a change here reds before the prose can drift from it."""
    from messagefoundry.auth.service import TOTP_REMOVAL_REFUSED, FactorEnrolmentRequired
    from messagefoundry.store.store import MessageStore, WebAuthnCredential, lockout_arms

    assert (
        frozenset(
            {
                ("POST", "/me/reauth"),
                ("GET", "/me/mfa"),
                ("POST", "/me/mfa/enroll"),
                ("POST", "/me/mfa/confirm"),
            }
        )
        == api_security._ENROL_FIRST_ROUTES
    ), "the enrol-first admitted set moved; restate Table A's must-change row to match"
    assert (
        frozenset({"/auth/logout", "/auth/me", "/auth/mfa-verify", "/me/password"})
        == api_security._MUST_CHANGE_EXEMPT_PATHS
    ), "the must-change exempt set moved; restate Table A's must-change row to match"
    assert not lockout_arms("sign_in", password_generated=True)
    assert lockout_arms("sign_in", password_generated=False)
    assert lockout_arms("second_step", password_generated=True)
    # Item 8: a combined sign-in owes nothing more. ``mfa_required = not combined and ...`` is read
    # from the parsed code, so a comment or docstring cannot keep it green.
    owes = [
        node.value
        for node in ast.walk(_service_func("_login_local"))
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "mfa_required" for t in node.targets)
    ]
    assert len(owes) == 1 and isinstance(owes[0], ast.BoolOp), owes
    first = owes[0].values[0]
    assert (
        isinstance(owes[0].op, ast.And)
        and isinstance(first, ast.UnaryOp)
        and isinstance(first.op, ast.Not)
        and isinstance(first.operand, ast.Name)
        and first.operand.id == "combined"
    ), "a combined sign-in no longer owes nothing more; restate item 8 in Table A"

    async def probe() -> None:
        store = await MessageStore.open(":memory:")
        try:
            service = AuthService(store, AuthSettings())  # require_mfa on, the shipped default
            await service.initialize()
            created = await service.create_local_user(
                username="holder",
                display_name=None,
                email="holder@example.org",
                roles=["viewer"],
                actor="test-admin",
            )
            out = await service.login("holder", created.credential.password)
            assert out.ok and out.identity is not None and out.token is not None
            identity = out.identity
            # Items 1-3: a covered account with no TOTP enrols before it rotates.
            with pytest.raises(FactorEnrolmentRequired):
                await service.change_password(identity, "a-brand-new-chosen-passphrase")
            # Items 2 and 5 moved in wave 2 (ADR 0197 Amendment A): its first factor may be a
            # passkey, because the registration requires a discoverable one. The twelfth sweep's
            # probe pins that order.
            off = AuthService(store, AuthSettings(require_mfa=False))
            assert not await off.must_enrol_before_rotating(identity), (
                "with require_mfa off the account should rotate first"
            )
            # Item 6: once TOTP is on, a covered account cannot remove it while no DISCOVERABLE
            # passkey remains; this one is not discoverable ...
            # (enable_totp needs a staged secret, BACKLOG #2224.)
            staged_cell = await store.set_totp_secret(
                identity.user_id, secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
            )
            assert await store.enable_totp(
                identity.user_id, expected_secret_cell=staged_cell, recovery_code_hashes=[]
            )
            await store.add_webauthn_credential(
                WebAuthnCredential(
                    credential_id_hash="ninth-sweep-hash",
                    credential_id="ninth-sweep-id",
                    user_id=identity.user_id,
                    rp_id="localhost",
                    public_key="cose-public-key-b64url",
                    sign_count=0,
                    transports=None,
                    device_type="multi_device",
                    backed_up=True,
                    label="key",
                    aaguid=None,
                    created_at=1000.0,
                )
            )
            with pytest.raises(ValueError) as refused:
                await service.disable_mfa(identity)
            assert str(refused.value) == TOTP_REMOVAL_REFUSED
            # ... while the passkey, which is not its last factor, can go.
            assert await service.delete_webauthn_credential(identity, "ninth-sweep-hash")
            # A local account the requirement does not cover removes TOTP freely.
            await off.disable_mfa(identity)
            row = await store.get_user(identity.user_id)
            assert row is not None and not row.totp_enabled
        finally:
            await store.close()

    asyncio.run(probe())


def test_the_ninth_sweep_states_the_local_pathway_after_amendment_a() -> None:
    """ASVS 6.1.3 was held at partial a ninth time (BACKLOG #1133) on eight sentences left stale by
    ADR 0197 Amendment A wave 1. Under the shipped ``require_mfa`` a covered local account with no
    TOTP enrols TOTP before it may rotate, and a passkey cannot be its first factor. Each assertion
    reds if one of the eight old sentences returns; the probes above pin the code they describe."""
    doc = _flat(_doc_text())
    config = _flat(_CONFIG_DOC.read_text(encoding="utf-8"))

    # 1. The must-change CONFINE row names the enrol-first set and the new order.
    confine = _table_a_row("Account state — credential rotation pending")
    conditional = "With the requirement off, an account with no factor rotates first"
    assert confine.count("no factor rotates first") == confine.count(conditional), (
        "item 1: the must-change row says an account with no factor rotates first, unconditionally"
    )
    for route in ("`POST /me/reauth`", "`GET /me/mfa`", "`POST /me/mfa/enroll`"):
        assert route in confine, f"item 1: the must-change row must name {route}"
    assert "`_ENROL_FIRST_ROUTES`" in confine and "enrols TOTP" in confine

    # 2. The factor-binding row no longer lets a no-factor account rotate from a pending session.
    binding = _table_a_row("Binding a NEW second factor, ending sessions, or changing the password")
    assert "ends its own sessions and changes its password from a password-only session" not in (
        binding
    ), "item 2: the factor-binding row says a no-factor account changes its password pending"
    assert "first factor must be TOTP or a discoverable passkey" in binding

    # 3. A pending no-factor session cannot rotate, in any configuration.
    assert "An account with no factor still changes its password from a pending session" not in doc
    assert "it cannot rotate from a pending session either" in doc

    # 4. A reset passkey-only account rotates only once it holds a way past; from wave 2 a
    #    discoverable passkey is one (ADR 0197 Amendment A).
    assert "A passkey-only account has to do this on the console" not in doc
    assert "must also enrol TOTP before it rotates" not in doc
    assert "`_has_way_past` counts TOTP or a passkey recorded as discoverable" in doc

    # 5. CONFIGURATION.md's require_mfa row: a factor with a way past first for a covered local
    #    account, TOTP or (wave 2) a discoverable passkey.
    assert "to enrol TOTP or a passkey." not in config, (
        "item 5: the require_mfa row offers a passkey as a covered local account's first factor"
    )
    assert "enrols **TOTP or a discoverable passkey first**" in _config_row("require_mfa", "bool")

    # 6. TOTP removal refuses on its own condition, and the MFA section says so.
    assert "the same refusal, on the same condition, as the passkey removal path" not in doc
    assert "`DELETE /me/mfa` disables it; an administrator clears" not in doc
    assert "no longer refuse on the same condition" in doc

    # 7. The generated-credential exception, in all three lockout statements.
    lockout = _table_a_row("Consecutive credential failures on one account")
    assert "engine-generated" in lockout and "arm no sign-in lock" in lockout, (
        "item 7: Table A's lockout row omits the generated-credential exception"
    )
    limit_row = _flat(
        next(line for line in _doc_text().splitlines() if line.startswith("| Account lockout |"))
    )
    assert "engine-generated" in limit_row, "item 7: the limits table's lockout row omits it"
    assert "engine-generated" in _config_row("lockout_threshold", "int"), (
        "item 7: CONFIGURATION.md's lockout_threshold row omits it"
    )

    # 8. A combined sign-in is not the owes-a-factor path.
    assert "this is the path every local sign-in takes" not in doc
    assert "every password-only local sign-in takes" in doc


def test_the_tenth_sweep_probes_the_directory_floor_under_both_scopes() -> None:
    """The code half of the tenth 6.1.3 re-read (BACKLOG #1133). The MFA section's scope sentence
    and its directory sentence state these facts, so a change here reds before the prose drifts."""
    from messagefoundry.auth.oidc.claims import ClaimsError, OidcClaimPolicy, _check_mfa_gate

    admin, other = frozenset({Role.ADMINISTRATOR}), frozenset({Role.OPERATOR})
    ad, local = AuthProvider.AD.value, AuthProvider.LOCAL.value

    def satisfied(
        provider: str,
        scope: str,
        roles: frozenset[Role],
        *,
        stamped: bool,
        enrolled: bool = False,
        on: bool = True,
    ) -> bool:
        """``_mfa_satisfied_hash`` for one session, on a stand-in self that supplies every read."""
        # The roles ride on the checked account record (BACKLOG #2592), not a second store read.
        account = SimpleNamespace(
            id="u1", auth_provider=provider, role_ids=tuple(r.value for r in roles)
        )
        session = SimpleNamespace(
            user_id="u1",
            revoked_at=None,
            mfa_verified_at="2026-09-30T00:00:00Z" if stamped else None,
        )

        async def load_session(_hash: str) -> object:
            # The service's one session loader (BACKLOG #2592), which checks the row's seal.
            return session

        async def load_user(_user_id: str) -> object:
            # The service's user loader (BACKLOG #2592), which checks the account's seal.
            return account

        async def second_factor(_user: object) -> bool:
            return enrolled

        fake = SimpleNamespace(
            _settings=SimpleNamespace(require_mfa=on, require_mfa_scope=scope),
            _load_session=load_session,
            _load_user=load_user,
            _second_factor_enrolled=second_factor,
        )
        fake._mfa_required_for = functools.partial(
            AuthService._mfa_required_for,
            fake,  # type: ignore[arg-type]
        )
        fake._unverified_session_owes_factor = functools.partial(
            AuthService._unverified_session_owes_factor,
            fake,  # type: ignore[arg-type]
        )
        # The rule _mfa_satisfied_hash and _owes_enrolled_factor_hash share (BACKLOG #3690 item 7).
        fake._session_satisfaction = functools.partial(
            AuthService._session_satisfaction,
            fake,  # type: ignore[arg-type]
        )
        return bool(asyncio.run(AuthService._mfa_satisfied_hash(fake, "h")))  # type: ignore[arg-type]

    scopes = ("administrators", "every_local_account")
    # 1. A directory session that proved no factor (every Kerberos session, and an OIDC one minted
    #    while the claim gate is off) stays pending under BOTH scope values, a non-admin included.
    for scope in scopes:
        for roles in (admin, other):
            assert not satisfied(ad, scope, roles, stamped=False), (
                f"an unstamped directory session is satisfied under {scope!r}; the MFA section says "
                "a directory session that proved no factor owes one under either scope value."
            )
    # 2. `administrators` takes only a local non-Administrator out of scope.
    assert satisfied(local, "administrators", other, stamped=False)
    assert not satisfied(local, "administrators", admin, stamped=False)
    assert not satisfied(local, "every_local_account", other, stamped=False)
    # 3. An enrolled account owes its factor under either value, the freed local non-admin included.
    #    With require_mfa on, the directory floor answers an `ad` row before enrolment is read, so
    #    the off arm is the one that tests the enrolled-factor rule for a directory account.
    for provider in (ad, local):
        for scope in scopes:
            for on in (True, False):
                assert not satisfied(provider, scope, other, stamped=False, enrolled=True, on=on), (
                    f"an enrolled {provider} session is satisfied under {scope!r} (require_mfa "
                    f"{on}) with no stamp; the MFA section says an account that has enrolled a "
                    "factor owes it under either value."
                )
    # 4. The directory floor holds only while require_mfa is on: off, an un-enrolled directory
    #    session is satisfied, which is why the directory sentence opens "While require_mfa is on".
    for scope in scopes:
        for roles in (admin, other):
            assert satisfied(ad, scope, roles, stamped=False, on=False), (
                "require_mfa = false no longer frees an un-enrolled directory session; restate the "
                "MFA section's directory sentence and its opt-out."
            )
    # 5. A session minted with its factor met (the OIDC leg with the claim gate on) is satisfied,
    #    whatever the scope says.
    for scope in scopes:
        assert satisfied(ad, scope, other, stamped=True)

    # 6. The OIDC leg's grant IS the claim-gate setting, so the stamp in 5 is what a federated
    #    session with the claim required gets, and 1 is what it gets with the gate off. The gate
    #    is on by default, as the directory sentence says.
    tree = ast.parse(textwrap.dedent(inspect.getsource(AuthService._authenticate_oidc)))
    grant_sources = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "mfa_verified" for t in node.targets)
    ]
    assert [ast.unparse(v) for v in grant_sources] == ["self._settings.oidc_require_mfa_claim"], (
        "the OIDC leg's mfa_verified is no longer the oidc_require_mfa_claim setting; restate the "
        "MFA section's directory sentence."
    )
    assert [ast.unparse(v) for v in mfa_grant_values(AuthService._authenticate_oidc)] == [
        "mfa_verified"
    ]

    assert AuthSettings.model_fields["oidc_require_mfa_claim"].default is True

    # 7. With the claim required, a token with no configured amr/acr is refused, and one with it passes.
    policy = OidcClaimPolicy(
        issuer="https://idp.example",
        client_id="c",
        signing_algorithms=(),
        nonce="n",
        max_age_seconds=300,
        require_mfa_claim=True,
    )
    with pytest.raises(ClaimsError):
        _check_mfa_gate({"amr": ["pwd"]}, policy)
    assert _check_mfa_gate({"amr": ["mfa"]}, policy) == (("mfa",), None)


def test_the_tenth_sweep_states_the_mfa_scope_reach_for_both_account_kinds() -> None:
    """ASVS 6.1.3 was held at partial a tenth time (BACKLOG #1133) on one contradiction in the MFA
    section. One sentence said `administrators` narrows the requirement to the Administrator role,
    and the next said a directory account is in scope like any other. Under that scope a directory
    session that proved no factor still owes one, so it is in scope more than a local account is.
    The probe above pins the code; these assertions red if either old sentence returns."""
    doc = _flat(_doc_text())
    for retired in (
        "and `administrators` narrows it to the **Administrator** role",
        "**A directory account is in scope like any other**",
        "is refused outright while the knob is on",
    ):
        assert retired not in doc, (
            f"docs/SECURITY.md says {retired!r} again; `_unverified_session_owes_factor` keeps a "
            "directory session with no proven factor pending under either scope (BACKLOG #1133)."
        )
    for token in (
        "Setting the scope to `administrators` frees only a **local** account without the "
        "Administrator role from the access gate.",
        "a directory session that proved no factor stays MFA-pending under both "
        "(`AuthService._unverified_session_owes_factor`).",
        "A directory account without the Administrator role does leave scope for the `required` "
        "flag of `GET /me/mfa` and for the last-factor removal guard",
        "An account that has enrolled a factor owes it under either value while the factor stays "
        "enrolled; an OIDC sign-in meets it at mint while `[auth].oidc_require_mfa_claim` is on, "
        "the default.",
        "**While `require_mfa` is on, a directory session that proved no factor owes one under "
        "either scope value** (BACKLOG #1144). That is every Kerberos session, and an OIDC session "
        "minted while `[auth].oidc_require_mfa_claim` is off.",
        "With the claim required, the default, the engine refuses a token that carries no "
        "configured `amr`/`acr`, and one that carries it mints the session with its factor met.",
    ):
        assert token in doc, f"docs/SECURITY.md must state {token!r} (BACKLOG #1133)."
    guide = _flat((_ROOT / "docs" / "EARLY-ADOPTER-GUIDE.md").read_text(encoding="utf-8"))
    assert "a directory account is in scope like any other" not in guide.lower(), (
        "docs/EARLY-ADOPTER-GUIDE.md says a directory account is in scope like any other again; "
        "under `administrators` a directory session with no proven factor owes more (BACKLOG #1133)."
    )


def test_the_eleventh_sweep_says_no_doc_delegates_directory_mfa() -> None:
    """ASVS 6.1.3 was held at partial an eleventh time (BACKLOG #1133) on one SECURITY.md sentence:
    the engine's own second factor "binds a directory account like any other". Under
    `administrators` a directory session that proved no factor owes more than a local account does,
    and an OIDC sign-in meets its factor on the IdP's claim, so it is not the local rule. At least
    seven sentences in five other operator docs said directory MFA is delegated, which
    `_unverified_session_owes_factor` contradicts while `require_mfa` is on. A second review round
    found the claim in more files, with two neighbours: a lockout said to cover local accounts only,
    which `verify_mfa` and the step-up re-bind contradict, and container comments keying the
    MFA-at-exposure gate on local admins and the PHI tier, neither of which the `admin_exposed`
    block in `__main__.py` reads. The probes earlier in this file pin the MFA code. They do not pin
    the lockout or the gate: `tests/test_cli.py` tests the gate. These assertions red if an old
    phrasing returns. ADRs are dated records and are not read here."""
    retired_by_doc = {
        "docs/SECURITY.md": ("binds a directory account like any other",),
        "docs/DEPLOYMENT.md": (
            "AD/Entra MFA stays delegated",
            "so MEFOR does not re-implement",
            "workstation logon was already MFA'd",
        ),
        "docs/PHI.md": ("AD MFA delegated", "native TOTP MFA built for local accounts"),
        "docs/CLOUD-PHI-HIPAA.md": ("AD/Entra MFA stays delegated",),
        "docs/EARLY-ADOPTER-GUIDE.md": (
            "AD/Entra MFA is enforced by your directory;",
            "lockout covers local accounts only",
        ),
        "docker/README.md": ("AD-only shops delegate MFA",),
        # Round two of the same sweep: the delegation claim, and the account-kind gate wording it
        # carried, survived in at least these files too.
        "docs/FEATURE-MAP.md": (
            "directory-delegated",
            "TOTP MFA (local users)",
            "passkeys (local users, browser)",
        ),
        "docs/MENTAL-MODEL.md": (
            "the \\[webauthn\\] extra) for local accounts,",
            "the [webauthn] extra) for local accounts,",
            "as a second factor for local accounts.",
        ),
        "docs/CONTAINER-EXPOSURE-EVALUATION.md": (
            "Production-PHI + local accounts",
            "production-PHI MFA refusal",
            "required on a production PHI instance with local admins",
            "quiet on synthetic",
        ),
        "docs/REMOTE-CONSOLE.md": ("TOTP MFA) or AD/LDAP", "A non-PHI instance is silent."),
        "docker/compose.yaml": (
            "required for local Administrator accounts on an exposed PHI bind",
            "MFA-for-local-admins",
        ),
        "docker/k8s/ha-postgres.yaml": ("local-admin MFA on an exposed PHI bind",),
        "docker/k8s/statefulset.yaml": ("local-admin MFA on an exposed PHI bind",),
    }
    for name, retired in retired_by_doc.items():
        text = _flat((_ROOT / name).read_text(encoding="utf-8"))
        for phrase in retired:
            assert phrase not in text, (
                f"{name} says {phrase!r} again (BACKLOG #1133). Each retired phrase said one of: "
                "directory MFA is delegated, the lockout covers local accounts only, or the "
                "MFA-at-exposure gate keys on local admins or the PHI tier. The code says none."
            )
    doc = _flat(_doc_text())
    assert (
        "First, while `[security].require_mfa` is on, a directory session that proved no factor "
        "at sign-in owes an engine factor under either `require_mfa_scope` value. That includes "
        "at least every Kerberos session and an OIDC session minted while "
        "`[auth].oidc_require_mfa_claim` is off." in doc
    ), (
        "docs/SECURITY.md's Browser AD login paragraph must state the directory rule (BACKLOG #1133)."
    )


#: A sentence saying a capability is absent or still to come. Matched on text with the Markdown
#: emphasis stripped, so "*not* there yet" and "**MFA**" read as plain words.
_ABSENT = re.compile(
    r"\broadmap\b|\bnot there yet\b|n't built\b|\bnot (?:yet )?built\b|\bremaining\b[^.]*\bgaps?\b"
    r"|\bplanned\b|\bdeferred\b",
    re.IGNORECASE,
)

#: The engine's second factor under any name a doc gives it.
_SECOND_FACTOR = re.compile(
    r"\bMFA\b|\bTOTP\b|\bpasskeys?\b|second factor|two-factor|multi-factor", re.IGNORECASE
)

#: Off-box logs and the de-identification framework, under the names the docs give them.
_BUILT_ELSEWHERE = re.compile(
    r"off-box log|log shipping|log forwarding|de-identification framework|\bde-identification\)",
    re.IGNORECASE,
)


def _clauses(text: str) -> list[str]:
    """``text`` flattened and cut at sentence ends, semicolons and table-cell bars, with emphasis and
    blockquote markers removed.

    The unit a claim lives in. A cut at ``;`` keeps "X is built; Y is on the roadmap" from reading
    as a claim that X is on the roadmap. A blockquote's ``>`` would otherwise split a phrase that
    wraps across its lines."""
    plain = _flat(re.sub(r"(?m)^[ \t]*>[ \t]?", "", text)).replace("*", "")
    return [c for c in re.split(r"(?<=[.!?;])\s+|\s*\|\s*", plain) if c]


def _doc(name: str) -> str:
    return (_ROOT / name).read_text(encoding="utf-8")


# One table states which security controls are built, which are on by default and which are not
# built (vault BACKLOG #2970, SDS-3.5). README.md, sections 1 and 6 of the early-adopter guide and
# docs/PHI.md section 1 each restated those facts, and engine PR 2015 guarded each copy. The copies
# are links now, so the guards that read a deleted sentence read the table's rows instead. Each
# still reds on the retired claim, in the table or in the words it was retired in. The linking
# test further down refuses at least the wordings its two patterns know, and no more than those.

_GUIDE = "docs/EARLY-ADOPTER-GUIDE.md"
_H_SECURITY_TABLE = "### Security controls: built, on by default, and not built"

#: The two words the Status column may hold. A third word is a status the guards cannot read.
_STATUSES = frozenset({"Built", "Not built"})


def _github_anchor(heading: str) -> str:
    """The fragment GitHub gives ``heading``: lower case, punctuation dropped, spaces to hyphens."""
    words = re.sub(r"[^\w\- ]", "", heading.lstrip("#").strip().lower())
    return "#" + words.replace(" ", "-")


_SECURITY_TABLE_ANCHOR = _github_anchor(_H_SECURITY_TABLE)


def _doc_section(name: str, heading: str, until: str = "\n## ") -> str:
    """``name`` from the line that starts with ``heading`` up to the next ``until``."""
    text = _doc(name)
    start = text.index("\n" + heading)
    return text[start : text.index(until, start + 1)]


def _phi_off_loopback_paragraphs() -> list[str]:
    """The docs/PHI.md section 1 paragraph on the controls that matter off loopback, unflattened."""
    return [
        p
        for p in re.split(r"\n\s*\n", _doc("docs/PHI.md"))
        if "only become material off-loopback" in _flat(p)
    ]


def _security_table() -> dict[str, list[str]]:
    """The guide's security controls table, as label -> the row's four cells, emphasis removed.

    Read through ``_doc``, as every prose check here is. The floor is 8 rows against 12 on
    2026-10-12: enough to tell the table from a stub."""
    guide = _doc(_GUIDE)
    assert guide.count(_H_SECURITY_TABLE) == 1, (
        f"{_GUIDE} must hold the heading {_H_SECURITY_TABLE!r} once. README.md, docs/PHI.md and "
        "the guide's own sections 1 and 6 link to it; rename it and those links together."
    )
    block = _doc_section(_GUIDE, _H_SECURITY_TABLE, until="\n### ")
    tables = [t for t in _tables(block) if t[0][:2] == ["Control", "Status"]]
    assert len(tables) == 1, f"{_GUIDE}'s security controls section must hold one table"
    body = [[_flat(cell).replace("*", "") for cell in row] for row in tables[0][1:]]
    # A pipe inside a cell would shift every cell after it.
    uneven = [row[0] for row in body if len(row) != 4]
    assert not uneven, f"these security controls rows do not have four cells: {uneven}"
    rows = {row[0]: row for row in body}
    # A dict keeps the last of two rows with one label, so a second row would go unread.
    assert len(rows) == len(body), f"the security controls table repeats a label: {sorted(rows)}"
    assert len(rows) >= 8, f"the security controls table has {len(rows)} row(s), floor 8"
    odd = {label: row[1] for label, row in rows.items() if row[1] not in _STATUSES}
    assert not odd, f"the security controls table's Status column holds {odd}; use {_STATUSES}"
    return rows


def _security_row(label: str) -> list[str]:
    """The one row whose label matches ``label``. No row, or two, fails here."""
    hits = [row for name, row in _security_table().items() if re.search(label, name, re.I)]
    assert len(hits) == 1, f"the security controls table has {len(hits)} row(s) for {label!r}"
    return hits[0]


def test_the_twelfth_sweep_probes_mfa_and_the_first_factor_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The code half of the twelfth 6.1.3 re-read (BACKLOG #1133). Four docs outside the three the
    earlier sweeps read still said MFA was not built, that the sign-in form offers an AD provider,
    and that a first factor may be a passkey. The test below refuses those claims; this pins the
    code they contradict, so a change that makes an old claim true again reds here first."""
    # 1. MFA is built and on: the default, both factor kinds, and the access gate on `require`.
    assert AuthSettings.model_fields["require_mfa"].default is True
    for enrol in ("begin_mfa_enrollment", "begin_webauthn_registration"):
        assert inspect.iscoroutinefunction(getattr(AuthService, enrol, None)), (
            f"AuthService.{enrol} is gone; the README and the early-adopter guide say TOTP and "
            "passkeys are built."
        )
    # `require` delegates its checks to `_admit`, which every derived gate shares (BACKLOG #1197).
    assert _called(ast.parse(textwrap.dedent(inspect.getsource(api_security.require))), "_admit"), (
        "api.security.require no longer runs _admit, where the factor access gate lives."
    )
    assert _called(
        ast.parse(textwrap.dedent(inspect.getsource(api_security._admit))), "mfa_satisfied"
    ), (
        "api.security._admit no longer asks mfa_satisfied; the docs say the factor is an access gate."
    )

    # 2. Wave 2 (ADR 0197 Amendment A): the first factor of an account the requirement covers is
    #    TOTP or a passkey, since a registration requires a discoverable credential, so every arm
    #    passes the begin gate; a covered local account is refused only a passkey its client reports
    #    is not discoverable, at the finish. A directory account and a local account outside the
    #    requirement may register a passkey first, as before. A real
    #    service and store, with the account row swapped and the first store read past the gate
    #    raising a sentinel, so "passed the gate" is told from "refused at it" with no WebAuthn extra.
    from messagefoundry.store.store import MessageStore

    class _PastTheGate(Exception):
        pass

    async def past_the_gate(_user_id: str) -> list[object]:
        raise _PastTheGate

    async def probe() -> dict[str, str]:
        store = await MessageStore.open(":memory:")
        try:
            on = AuthService(store, AuthSettings())  # require_mfa on, the shipped default
            await on.initialize()
            off = AuthService(store, AuthSettings(require_mfa=False))
            created = await on.create_local_user(
                username="holder12",
                display_name=None,
                email="holder12@example.org",
                roles=["viewer"],
                actor="test-admin",
            )
            out = await on.login("holder12", created.credential.password)
            assert out.ok and out.identity is not None and out.token is not None
            identity, token = out.identity, out.token
            row = await store.get_user(identity.user_id)
            assert row is not None and not row.totp_enabled
            monkeypatch.setattr(store, "list_webauthn_credentials", past_the_gate)
            arms = {
                "covered local, no TOTP": (on, row),
                "covered local, TOTP": (on, dataclasses.replace(row, totp_enabled=True)),
                "local, requirement off": (off, row),
                "directory, no TOTP": (on, dataclasses.replace(row, auth_provider="ad")),
            }
            seen: dict[str, str] = {}
            for arm, (service, record) in arms.items():

                async def get_user(_user_id: str, _record: UserRecord = record) -> UserRecord:
                    return _record

                monkeypatch.setattr(store, "get_user", get_user)
                try:
                    await service.begin_webauthn_registration(
                        identity, token=token, rp_id="localhost", rp_name="t"
                    )
                    seen[arm] = "returned"
                except service_module.FactorEnrolmentRequired:
                    seen[arm] = "refused"
                except _PastTheGate:
                    seen[arm] = "passed"
            return seen
        finally:
            await store.close()

    assert asyncio.run(probe()) == {
        "covered local, no TOTP": "passed",
        "covered local, TOTP": "passed",
        "local, requirement off": "passed",
        "directory, no TOTP": "passed",
    }, (
        "the first-passkey order changed. docs/REMOTE-CONSOLE.md and docs/BROWSER-SUPPORT.md say a "
        "covered local account enrols TOTP or a discoverable passkey first, and a directory account "
        "or a local account outside the requirement may register a passkey first."
    )
    # ...and a covered account cannot then drop the TOTP that came first.
    disable = ast.parse(textwrap.dedent(inspect.getsource(AuthService.disable_mfa)))
    assert _called(disable, "_covered_by_requirement"), (
        "disable_mfa no longer refuses a covered account's TOTP removal; docs/BROWSER-SUPPORT.md "
        "says a covered local account keeps its TOTP."
    )
    # A session owing a factor it already holds cannot enrol another (so a passkey-only account in a
    # browser with no WebAuthn cannot add TOTP to get past the gate).
    assert service_module.STEP_UP_ACTION_MFA_ENROLL in AuthService._PENDING_REFUSED_ACTIONS

    # 3. A TOTP or recovery code at the MFA gate opens a step-up window, so a Windows SSO session's
    #    first sensitive action does not always force the directory-password step-up.
    assert _called(_service_func("verify_mfa"), "mark_session_reauthed")

    # 4. No serve-time refusal reads oidc_require_mfa_claim. The modules that read it are derived, so
    #    a new reader anywhere in the engine (a serve gate in __main__ or api/app.py, say) reds here
    #    until someone decides whether it refuses the off value. In every reader, no ``if`` that
    #    tests the claim for OFF holds a ``raise`` anywhere in its body. The settings check that
    #    does raise refuses the ON value with nothing to match. A refusal written another way (an
    #    exit code, a ``not (a or b)``) still slips past; this is a tripwire, not a proof.
    from messagefoundry.config import settings as settings_module

    claim = "oidc_require_mfa_claim"

    def _is_the_claim(node: ast.AST) -> bool:
        return isinstance(node, ast.Attribute) and node.attr == claim

    def _tests_for_off(test: ast.AST) -> bool:
        return any(
            (isinstance(u, ast.UnaryOp) and isinstance(u.op, ast.Not) and _is_the_claim(u.operand))
            or (
                isinstance(u, ast.Compare)
                and _is_the_claim(u.left)
                and any(isinstance(c, ast.Constant) and c.value is False for c in u.comparators)
            )
            for u in ast.walk(test)
        )

    trees = {
        rel: ast.parse((_ROOT / rel).read_text(encoding="utf-8"))
        for rel in {site for site, _holder in _name_reference_sites(claim)}
    }
    assert sorted(trees) == [
        "messagefoundry/auth/service.py",
        # BACKLOG #2325: the `check` advisory on a required acr reads it to word its note. It is an
        # advisory and never gates, and the scan below still walks it for a refusal.
        "messagefoundry/checks.py",
        "messagefoundry/config/settings.py",
        "messagefoundry/verify/federation.py",
    ], (
        f"the modules reading {claim} changed: {sorted(trees)}. If a new one refuses the off value "
        "at serve, docs/SECURITY-LOOSENING.md's scope note (no serve-time refusal of its own) is stale."
    )
    refusing: list[tuple[str, ast.If]] = [
        (name, n)
        for name, tree in trees.items()
        for n in ast.walk(tree)
        if isinstance(n, ast.If)
        and any(_is_the_claim(a) for a in ast.walk(n.test))
        and any(isinstance(r, ast.Raise) for s in n.body for r in ast.walk(s))
    ]
    # The off-value scan below walks these, so it must have something to walk.
    assert len(refusing) >= 1, (
        f"no `if` in {sorted(trees)} tests {claim} and raises, so the scan for a refusal of the "
        "off value reads nothing; re-derive it."
    )
    assert any(name.endswith("config/settings.py") for name, _ in refusing), (
        f"the settings check that refuses {claim} = true with nothing to match is gone"
    )

    # BACKLOG #2325 added ONE load refusal that tests the claim for off: an `oidc_acr_values`
    # request beside it, which nothing would check. Turning the gate off still loads, so the scope
    # note stays true, and it names this combination. Only that exact shape is set aside, and it
    # must still exist, so a second off-value refusal still reds here.
    def _is_the_acr_combination(name: str, test: ast.AST) -> bool:
        # Exactly `requested_acr and not self.<claim>`: an AND of the two, nothing else. An OR, or
        # a third operand, would refuse more than the combination and must red below.
        return (
            name.endswith("config/settings.py")
            and isinstance(test, ast.BoolOp)
            and isinstance(test.op, ast.And)
            and len(test.values) == 2
            and isinstance(test.values[0], ast.Name)
            and test.values[0].id == "requested_acr"
            and isinstance(test.values[1], ast.UnaryOp)
            and isinstance(test.values[1].op, ast.Not)
            and _is_the_claim(test.values[1].operand)
        )

    combined = [n for name, n in refusing if _is_the_acr_combination(name, n.test)]
    assert len(combined) == 1, (
        "the BACKLOG #2325 refusal of an acr request while the claim gate is off moved or changed; "
        "re-derive this set-aside and docs/SECURITY-LOOSENING.md's scope note."
    )
    assert "beside an `oidc_acr_values` request" in _doc("docs/SECURITY-LOOSENING.md"), (
        "docs/SECURITY-LOOSENING.md's scope note no longer names the one combination load refuses "
        "with the claim gate off (BACKLOG #2325)."
    )
    off_refusals = [
        f"{name}:{n.lineno}"
        for name, n in refusing
        if _tests_for_off(n.test) and not _is_the_acr_combination(name, n.test)
    ]
    assert not off_refusals, (
        f"{off_refusals} now raise when {claim} is off; restate docs/SECURITY-LOOSENING.md's "
        "scope note."
    )
    # 5. The posture registry DOES report require_mfa off, so the scope note must not list it among
    #    the switches it leaves out.
    loosenings = ast.parse(textwrap.dedent(inspect.getsource(settings_module.security_loosenings)))
    assert any(
        isinstance(n, ast.Tuple)
        and n.elts
        and isinstance(n.elts[0], ast.Constant)
        and n.elts[0].value == "require_mfa"
        for n in ast.walk(loosenings)
    ), "security_loosenings no longer reports require_mfa; restate docs/SECURITY-LOOSENING.md."


# The twelfth 6.1.3 re-read (BACKLOG #1133) held the cell at partial on four shipped docs outside
# SECURITY.md, CONFIGURATION.md and CONNECTIONS.md (owner ruling 2026-10-02: those count), and raised
# four lower-confidence lines, each confirmed wrong against the code before it was changed. The probe
# above pins the code. Each test below refuses one CLAIM rather than one sentence wherever the claim
# can be told apart from its correction, so a reworded return of it still reds.


@pytest.mark.parametrize(
    ("name", "subject"),
    [
        (doc, subject)
        for doc in ("README.md", "docs/EARLY-ADOPTER-GUIDE.md")
        for subject in ("second factor", "off-box logs or de-identification")
    ],
)
def test_the_twelfth_sweep_no_doc_says_a_built_control_is_missing(name: str, subject: str) -> None:
    """README.md said MFA and off-box log shipping "remain on the roadmap". The early-adopter guide
    said MFA, off-box logs and the de-identification framework are not there yet, not built, a
    remaining gap, or deferred. All three are built (the probes above).

    Two units are read. A clause may not pair the control, under any of its names, with absence.
    A table row may not name the control in its label cell and absence in a later cell, which a
    clause cut at the cell bars cannot see.

    The guide holds the one table that states these facts, so the subject must occur there. Its row
    marked "Not built" reds through the row unit. README.md links to that table and names neither
    control now (vault BACKLOG #2970). So for README.md the scan has a clause floor, and a sentence
    that brings the claim back still reds. The linking test below holds README.md's link."""
    pattern = {
        "second factor": _SECOND_FACTOR,
        "off-box logs or de-identification": _BUILT_ELSEWHERE,
    }[subject]
    text = _doc(name)
    clauses = _clauses(text)
    floor = {"README.md": 100, _GUIDE: 300}[name]
    assert len(clauses) >= floor, (
        f"{name} cut into {len(clauses)} clause(s), floor {floor}: the scan reads too little to "
        "clear it."
    )
    if name == _GUIDE:
        assert any(pattern.search(c) for c in clauses), (
            f"{name} no longer names the {subject} at all, and it holds the table that states it"
        )
    stale = [c for c in clauses if pattern.search(c) and _ABSENT.search(c)]
    for line in text.splitlines():
        cells = [c.strip().replace("*", "") for c in line.strip().strip("|").split("|")]
        if line.lstrip().startswith("|") and len(cells) > 1 and pattern.search(cells[0]):
            stale += [line.strip() for c in cells[1:] if _ABSENT.search(c)][:1]
    assert not stale, (
        f"{name} says the {subject} is missing or still to come: {stale}. It is built "
        "(BACKLOG #1133)."
    )


def test_the_twelfth_sweep_user_guide_offers_no_provider_choice() -> None:
    """docs/USER-GUIDE.md told the operator to pick a Provider, with Active Directory shown when the
    engine advertises it. The form has no selector, and the steps must name the links it does
    render, read from the form itself."""
    guide = _doc("docs/USER-GUIDE.md")
    start = guide.index("### Opening and signing in to the console")
    signing_in = guide[start : guide.index("\n### ", start + 1)]
    # The section must still hold steps to read, or the scan below clears a heading and no more.
    # Floor 4, against 18 clauses on 2026-10-12: it only has to tell steps from a bare heading or
    # a stub, so a fair shortening of the section does not red here (vault BACKLOG #2993, item 7).
    # The link check at the end of this test holds the content.
    steps = _clauses(signing_in)
    assert len(steps) >= 4, (
        f"docs/USER-GUIDE.md's sign-in section cut into {len(steps)} clause(s), floor 4: the "
        "provider-choice scan reads too little to clear it."
    )
    # A choice on the form, worded with or without the word "provider": a choosing word, or the
    # old "appears", beside a provider or one of the two provider names.
    chooser = [
        c
        for c in steps
        if re.search(r"(?i:\bproviders?\b)|\bActive Directory\b|\bAD\b|\bLocal\b", c)
        and re.search(r"\b(pick|choose|select|selector|dropdown|appears)\b", c, re.IGNORECASE)
    ]
    assert not chooser, (
        f"docs/USER-GUIDE.md's sign-in steps offer a provider choice again: {chooser}. The form has "
        "no selector and the engine refuses provider=ad (BACKLOG #1137)."
    )
    from messagefoundry_webconsole import pages

    form = str(pages.login(None, sso_enabled=True, oidc_enabled=True))
    links = re.findall(r"<a [^>]*>([^<]+)</a>", form)
    assert links, "the sign-in form renders no directory link; re-derive the USER-GUIDE step"
    for link in links:
        assert link in _flat(signing_in), (
            f"docs/USER-GUIDE.md's sign-in steps must name the form's {link!r} link."
        )


def test_the_twelfth_sweep_remote_console_sends_a_covered_account_to_totp_first() -> None:
    """docs/REMOTE-CONSOLE.md's X-MFA-Required row said "Enrol TOTP or a passkey". A covered local
    account's first factor must be one with a way past the sign-in lock: TOTP, or from ADR 0197
    Amendment A wave 2 a passkey the browser stores as discoverable, which the row now names."""
    row = _flat(
        next(
            line
            for line in _doc("docs/REMOTE-CONSOLE.md").splitlines()
            if line.startswith("| Signed in, but every route returns `403` with `X-MFA-Required")
        )
    )
    assert not re.search(r"TOTP or a passkey", row), (
        "docs/REMOTE-CONSOLE.md offers TOTP or a passkey as the first factor again; "
        "begin_webauthn_registration refuses a covered local account's first passkey."
    )
    # The refusal is quoted as the text the operator sees, read from the code that sends it.
    assert "TOTP first" in row and f"`{service_module.ENROL_AUTHENTICATOR_FIRST}`" in row, (
        "docs/REMOTE-CONSOLE.md's X-MFA-Required row must say TOTP comes first and quote the "
        "refusal the engine sends."
    )


def test_the_twelfth_sweep_phi_does_not_delegate_mfa() -> None:
    """docs/PHI.md listed MFA among controls "delegated to the org's environment (IdP/AD, ...)"."""
    clauses = _clauses(_doc("docs/PHI.md"))
    assert len(clauses) >= 1000, (
        f"docs/PHI.md cut into {len(clauses)} clause(s), floor 1000: the MFA scan reads too little "
        "to clear it."
    )
    delegated = [c for c in clauses if re.search(r"\bMFA\b", c) and re.search(r"\bdelegated\b", c)]
    assert not delegated, (
        f"docs/PHI.md delegates MFA to the org's environment again: {delegated}. The engine's own "
        "factor gates local and directory accounts while require_mfa is on (BACKLOG #1133)."
    )


def test_the_twelfth_sweep_feature_map_sso_row_names_the_mfa_window() -> None:
    """docs/FEATURE-MAP.md said a Windows SSO session's first sensitive action forces the
    directory-password step-up. A code proved at /ui/mfa stamps a window first (`verify_mfa`)."""
    sso_row = _flat(
        next(
            line
            for line in _doc("docs/FEATURE-MAP.md").splitlines()
            if line.startswith("| Passwordless Windows SSO (Kerberos / SPNEGO)")
        )
    )
    assert "first sensitive action forces" not in sso_row and "`/ui/mfa`" in sso_row, (
        "docs/FEATURE-MAP.md's Windows SSO row must say a code proved at /ui/mfa opens the step-up "
        "window, not that the first sensitive action always forces one."
    )
    # The window does not reach an action-bound route: its grant comes only from a step-up (the
    # fifth sweep pins the two minters), so the row must keep that caveat beside the /ui/mfa clause.
    assert "require_action_step_up" in sso_row, (
        "docs/FEATURE-MAP.md's Windows SSO row must say an action-bound route still asks for the "
        "step-up after a code at /ui/mfa."
    )


def test_the_twelfth_sweep_loosening_note_gives_the_claim_gate_no_refusal() -> None:
    """docs/SECURITY-LOOSENING.md said `oidc_require_mfa_claim` is gated by its own serve-time
    refusal, and listed `require_mfa` among the switches the registry does not report. No serve gate
    reads the first, and the registry reports the second (the probe above)."""
    clauses = _clauses(_doc("docs/SECURITY-LOOSENING.md"))
    assert len(clauses) >= 500, (
        f"docs/SECURITY-LOOSENING.md cut into {len(clauses)} clause(s), floor 500: the require_mfa "
        "scan reads too little to clear it."
    )
    unreported = [c for c in clauses if "not reported" in c and "`require_mfa`" in c]
    assert not unreported, (
        f"docs/SECURITY-LOOSENING.md says require_mfa is not reported again: {unreported}. "
        "security_loosenings() reports it."
    )
    loosening = [c for c in clauses if "oidc_require_mfa_claim" in c and "serve-time refusal" in c]
    assert loosening and all("no serve-time refusal of its own" in c for c in loosening), (
        f"docs/SECURITY-LOOSENING.md gives oidc_require_mfa_claim a serve-time refusal of its own "
        f"again: {loosening}. No serve gate reads it."
    )


def test_the_twelfth_sweep_browser_support_does_not_say_a_passkey_is_never_alone() -> None:
    """docs/BROWSER-SUPPORT.md said "A passkey is never the only factor". A directory account and a
    local account outside the requirement can register one with no TOTP (the probe above)."""
    assert not re.search(
        r"passkey (?:is|can) never (?:be )?the only factor",
        _flat(_doc("docs/BROWSER-SUPPORT.md")),
        re.IGNORECASE,
    ), (
        "docs/BROWSER-SUPPORT.md says a passkey is never the only factor again; a directory account "
        "and a local account outside the requirement can hold one alone."
    )


# The twelfth sweep's second round. The first round removed MFA from sentences that also called
# off-box log forwarding and the de-identification framework missing, called at-rest encryption
# opt-in, called mTLS and off-box logs delegated, and named a removed key. Each was checked against
# the code before it was changed; the probe below pins what was checked.


def test_the_twelfth_sweep_second_round_probes_what_is_built() -> None:
    """The code facts the second round's sentences now state."""
    from messagefoundry.config import ai_policy
    from messagefoundry.config import settings as settings_module
    from messagefoundry.config.wiring import X12, Tcp
    from messagefoundry.logging_setup import SyslogForward
    from messagefoundry_toolkit import anon

    # 1. Off-box log forwarding is built and wired: serve builds a SyslogForward handler.
    main_tree = ast.parse((_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8"))
    assert inspect.isclass(SyslogForward) and _called(main_tree, "SyslogForward"), (
        "serve no longer builds the SyslogForward handler; README and the early-adopter guide say "
        "off-box log forwarding is built."
    )
    # 2. The de-identification framework is built; only the AI-assist path lacks it, and the guide's
    #    row says that path's scope falls back to code_only.
    assert callable(getattr(anon, "anonymize_checked", None)), (
        "messagefoundry_toolkit.anon lost its entry"
    )
    deid = ai_policy.resolve_effective_policy(
        mode=ai_policy.AiMode.MANAGED_CLAUDE_BAA,
        data_scope=ai_policy.AiDataScope.DEIDENTIFIED,
        production=True,
    )
    assert deid.data_scope is ai_policy.AiDataScope.CODE_ONLY, (
        "the AI deidentified scope is live now; restate the early-adopter guide's de-identification row."
    )
    # 3. At-rest encryption is required by default: with no key and no opt-out the gate refuses.
    assert (
        settings_module.keyless_opt_out_refusal(
            settings_module.StoreSettings(), settings_module.SecuritySettings()
        )
        == settings_module.KEYLESS_REFUSED_BY_NO_OPT_OUT
    ), "a keyless store opens by default now; the guide says encryption is required by default."
    #    `[store].require_encryption` does not create that refusal. It keeps it when the audited
    #    opt-out, with its second acknowledgment under `enforce`, would otherwise lift it.
    opted_out = settings_module.StoreSettings(allow_unencrypted_phi=True)
    acknowledged = settings_module.SecuritySettings(
        allow_unencrypted_phi_under_strict_enforcement=True
    )
    assert (
        settings_module.keyless_opt_out_refusal(opted_out, settings_module.SecuritySettings())
        == settings_module.KEYLESS_REFUSED_BY_NO_STRICT_ACK
    ), "the opt-out alone lifts the keyless refusal under `enforce` now; restate docs/PHI.md §3."
    assert settings_module.keyless_opt_out_refusal(opted_out, acknowledged) is None, (
        "the audited opt-out no longer lifts the keyless refusal; restate the `require_encryption` "
        "sentences in every doc test_no_doc_credits_require_encryption_with_the_keyless_refusal reads."
    )
    assert (
        settings_module.keyless_opt_out_refusal(
            opted_out.model_copy(update={"require_encryption": True}), acknowledged
        )
        == settings_module.KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION
    ), (
        "`[store].require_encryption` no longer wins over the opt-out; the same sentences say it does."
    )
    # 4. Raw TCP and X12 take no TLS setting, so they are the remaining transport gap. A factory
    #    cut down to ``**settings`` shows one name, so each has a floor of 10 (Tcp() showed 22 and
    #    X12() 19 on 2026-10-12). The joint floor of 30 would pass that factory once the other
    #    held 30 names alone (vault BACKLOG #2993, item 8). It stays because the absence lint
    #    counts only a top-level guard on the list the scan walks.
    for factory in (Tcp, X12):
        shown = len(inspect.signature(factory).parameters)
        assert shown >= 10, (
            f"{factory.__name__}() shows {shown} parameter(s), floor 10: the TLS scan reads too "
            "little of it to clear it."
        )
    parameters = [
        (factory.__name__, name)
        for factory in (Tcp, X12)
        for name in inspect.signature(factory).parameters
    ]
    assert len(parameters) >= 30, (
        f"Tcp() and X12() show {len(parameters)} parameter(s) between them, floor 30: the TLS scan "
        "reads too little to clear them."
    )
    tls = [f"{factory}({name})" for factory, name in parameters if "tls" in name.lower()]
    assert not tls, (
        f"{tls} are TLS settings now; the guide's security controls table marks raw TCP and X12 "
        "transport TLS not built."
    )
    # 5. `[auth].enabled`, and the `[security].require_sign_in` it had moved to, are removed keys,
    #    refused at load: no config turns sign-in off.
    for key in (("auth", "enabled"), ("security", "require_sign_in")):
        assert key in settings_module._REMOVED_KEYS, (
            f"{key} is no longer refused as removed; restate docs/SECURITY-LOOSENING.md and the "
            "guide's API checklist item."
        )


#: `[store].require_encryption`, and not `[security].require_encryption_for_remote`. Any case,
#: so the environment spelling `MEFOR_STORE_REQUIRE_ENCRYPTION` names the key too.
_REQUIRE_ENCRYPTION = re.compile(r"require_encryption(?!_for_remote)", re.IGNORECASE)

#: The first guard's whole phrase, kept as it was: it reds whatever else the unit says.
_RETIRED_REQUIRE_PHRASE = "so the engine refuses to start unencrypted"

#: A keyless start being refused, or encryption being made to happen, in the words a doc gives
#: it. "without a restart" is not among them: only a key can be the thing that is missing.
_KEYLESS_REFUSAL = re.compile(
    r"\brefus|\bfail\w*[ -]closed\b|\bkeyless\b|\bunencrypted\b|\bcleartext\b|\bplaintext\b"
    r"|\bwithout (?:it|one|(?:a |an |the |its )?(?:\w+ )?key)\b|\b(?:no|empty) key\b"
    r"|\babsent\b|\bmissing\b|\bmandatory\b|(?:\b(?:not|cannot)|n't) start\b"
    r"|\bencryption (?:is )?on\b",
    re.IGNORECASE,
)

#: The audited opt-out, by either key that sets it or by that word.
_KEYLESS_OPT_OUT = re.compile(
    r"allow_unencrypted_phi|encrypt_stored_data|\bopt-out\b", re.IGNORECASE
)


def _clauses_and_rows(text: str) -> list[str]:
    """``_clauses(text)``, then each table row whole.

    A clause is cut at the cell bars. So a row that names its subject in one cell and says what it
    does in another shows the pair only as a row."""
    rows = [
        _flat(line).replace("*", "") for line in text.splitlines() if line.lstrip().startswith("|")
    ]
    return _clauses(text) + rows


def _credits_require_encryption_with_the_refusal(units: list[str]) -> list[str]:
    """The clauses or rows that put `[store].require_encryption` beside the keyless refusal and
    leave the audited opt-out out.

    The retired claim is that setting the key is what makes a keyless start refuse. A keyless start
    is refused by default, and the key only keeps that refusal when the opt-out would lift it (the
    second-round probe pins both). So a unit that names the key beside the refusal must name the
    opt-out too. The first guard went red on one phrase, "so the engine refuses to start
    unencrypted", and a reworded return passed it (vault BACKLOG #2993, item 6).

    It reads one unit at a time. A reworded return of the claim that also names the opt-out in
    the same unit still passes. The first guard's own phrase does not."""
    return [
        u
        for u in units
        if _REQUIRE_ENCRYPTION.search(u)
        and (
            _RETIRED_REQUIRE_PHRASE in u
            or (_KEYLESS_REFUSAL.search(u) and not _KEYLESS_OPT_OUT.search(u))
        )
    ]


#: The first guard's whole pattern, kept as it was. It clears no clause for a denial, so nothing
#: that guard caught passes now.
_AUTH_DISABLED = re.compile(r"\bauth(?:entication)? (?:is )?disabled\b", re.IGNORECASE)

#: The noun spellings. "sign in" with a space is left out: it is also the verb, and "sign in off
#: the corporate network" is not the claim.
_SIGN_IN = r"(?:auth|authentication|sign-?in|log-?in)"

#: One sign-in leg can be off, and so can a second factor or another system's auth. So one of
#: these names ahead of the subject is not the claim. "factor" stands for "two-factor" and
#: "multi-factor".
_SIGN_IN_LEGS = (
    "Kerberos",
    "Windows",
    "OIDC",
    "SSO",
    "AD",
    "LDAP",
    "directory",
    "federated",
    "local",
    "password",
    "passkey",
    "intake",
    "factor",
    "SMTP",
)

#: Sign-in described as something that can be off: "auth disabled", "sign-in is optional",
#: "authentication may be switched off", "auth is not required", "auth is enabled by default",
#: "disable auth", "turn off auth", "without auth", "with no auth", "no-auth". Only the words
#: listed may stand between the subject and its state, so a denial there ("sign-in cannot be
#: turned off") does not match at all. "off-loopback" and "off-box" are not the state.
_NOT_ONE_LEG = "".join(rf"(?<!\b{leg} )" for leg in _SIGN_IN_LEGS)
_SIGN_IN_OFF = re.compile(
    rf"\b{_NOT_ONE_LEG}{_SIGN_IN}\b"
    r"(?: (?:is|can|may|be|currently|turned|switched)){0,3} "
    r"(?:disabled|optional|opt-in|off(?![-\w])|not (?:required|needed)|(?:enabled|on) by default)"
    rf"|\b(?:disabl\w+|turn\w* off|switch\w* off) (?:the |any )?{_SIGN_IN}\b"
    rf"|\b(?:without|with no) {_SIGN_IN}\b"
    r"|\bno-auth\b",
    re.IGNORECASE,
)

#: The words a doc gives a default, a requirement and a verb "to be", for ``_SIGN_IN_DEFAULT``.
_DEFAULTED = r"(?:by default|out of the box|as shipped)"
_REQUIRED = r"(?:required|mandatory|enforced|needed)"
_BE = r"(?:is|are|be|stays|remains)"
#: A word, a backticked name such as `serve`, or a path such as /ui.
_WORD = r"[\w'.`/-]+"
#: A word that opens a second clause. A subject never runs across one, so "binds 127.0.0.1 by
#: default and requires auth" ties the default to the bind.
_JOIN = r"(?:and|or|but|then|which|that|while|when|if|unless|so)"
_NOT_JOIN = rf"(?!{_JOIN}\b)"
_NOUN = rf"(?P<noun>{_SIGN_IN}s?)\b"
_UP_TO_TWO = rf"(?:{_NOT_JOIN}{_WORD} ){{0,2}}?"

#: Sign-in REQUIRED only by default, in any of these word orders. Calling it a default says a
#: setting can change it, which no setting can (vault BACKLOG #3477, #4179). A denial makes it
#: worse, not true ("does not require auth by default"), so no denial clears these patterns.
_SIGN_IN_DEFAULT = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        # "authentication is required by default", "Authentication: required (by default)"
        rf"\b{_NOUN}:?(?: {_BE})? {_REQUIRED},? \(?{_DEFAULTED}\b",
        # "authentication is, by default, required"
        rf"\b{_NOUN} {_BE},? {_DEFAULTED},? {_REQUIRED}\b",
        # "by default, authentication is required", "by default sign-in required"
        rf"\b{_DEFAULTED},? (?:(?:the|an?|every|all|any) )?{_NOUN}(?: {_BE})? {_REQUIRED}\b",
        # "requires a sign-in by default", "requires authentication and TLS (by default)",
        # "requires authentication for every route by default"
        rf"\brequire[sd]? {_UP_TO_TWO}{_NOUN}(?: (?:and|or) {_WORD})?"
        rf"(?: {_NOT_JOIN}{_WORD}){{0,3}}?,? \(?{_DEFAULTED}\b",
        # "requires users to sign in by default"
        rf"\brequire[sd]? (?:{_NOT_JOIN}{_WORD} ){{1,2}}to (?P<noun>sign|log) ?in\b,? \(?{_DEFAULTED}\b",
        # "by default the engine's API requires sign-in", "the API by default requires sign-in"
        rf"\b{_DEFAULTED},? (?P<subject>(?:{_NOT_JOIN}{_WORD} ){{0,4}}?)"
        rf"(?:(?:may|must|will|does|also) )?requires? {_UP_TO_TWO}{_NOUN}",
        # "authentication defaults to on", "the default is to require sign-in"
        rf"\b{_NOUN} defaults? to (?:on|required|enabled|mandatory|true)\b",
        rf"\bthe default is to require {_UP_TO_TWO}{_NOUN}",
        # "every request is authenticated by default", "requests are, by default, authenticated"
        rf"\b{_BE} (?P<noun>authenticated),? \(?{_DEFAULTED}\b",
        rf"\b{_BE},? {_DEFAULTED},? (?P<noun>authenticated)\b",
    )
)

#: Another system that may require its own sign-in by default: "the SMTP relay requires
#: authentication by default" is about the relay, and "Vault requires a token login by default" is
#: about Vault. A list, so a system it does not name still reds.
_OTHER_SYSTEMS = (
    "Vault",
    "prox(?:y|ies)",
    "Postgres(?:QL)?",
    "SQL Server",
    "SMTP",
    "LDAP",
    "AD",
    "Kerberos",
    "OIDC",
    "SSO",
)
#: Another system as a whole word of the subject, or a possessive: "the SMTP relay", "Vault's
#: server". Not a part of a compound: "the SSO-enabled API" is the engine's API.
_OTHER_SYSTEM = re.compile(
    r"(?<!\S)(?:" + "|".join(_OTHER_SYSTEMS) + r")(?:'s)?(?!\S)", re.IGNORECASE
)
#: A leg or another system named as the word right before the sign-in noun: "two-factor
#: authentication", "LDAP authentication", "SQL Server authentication". A count of failures is
#: not a sign-in requirement: "the lockout requires five failed logins by default".
_ONE_LEG = re.compile(
    r"\b(?:" + "|".join((*_SIGN_IN_LEGS, *_OTHER_SYSTEMS, "failed")) + r")(?:'s)?$", re.IGNORECASE
)


def _stretch(c: str, end: int) -> str:
    """``c`` up to ``end``, back to the last comma, colon, dash or bracket."""
    return re.split(r"[,:(—–]", c[:end])[-1]


def _subject_ahead(c: str, end: int) -> str:
    """The last three words of ``c`` before ``end``, in its stretch and after its last join word,
    with any closed bracket left out: the subject a verb at ``end`` reads as. In "the engine reads
    Vault and requires sign-in" the subject of "requires" is the engine, so this is empty there,
    and in "the API (unlike Vault) requires sign-in" it is "the API"."""
    unbracketed = re.sub(r"\([^()]*\)", " ", c[:end])
    words = _stretch(unbracketed, len(unbracketed)).split()
    start = max((i + 1 for i, w in enumerate(words) if re.fullmatch(_JOIN, w, re.I)), default=0)
    return " ".join(words[start:][-3:])


def _about_another_leg_or_system(c: str, m: re.Match[str]) -> bool:
    """Whether a ``_SIGN_IN_DEFAULT`` match is about a leg's or another system's sign-in, or a
    second factor's.

    Yes when the words right before the noun end in a leg or system ("LDAP authentication is
    required by default"), or when the subject names another system or a second factor: the last
    words ahead of the match ("the proxy requires authentication by default", "MFA is required
    for sign-in by default"; "Vault, by default, requires a token login") or the subject the
    pattern read ("by default PostgreSQL requires a login"). A leg that is not also a listed
    system is never a subject: "the local API requires sign-in by default" is about the engine's
    API."""
    before_noun = " ".join(c[: m.start("noun")].split()[-2:])
    if _ONE_LEG.search(before_noun):
        return True
    ahead = c[: m.start()]
    if re.match(_DEFAULTED, m.group(0), re.IGNORECASE):
        ahead = ahead.rstrip(", ")
    subject = _subject_ahead(ahead, len(ahead)) + " " + m.groupdict("").get("subject", "")
    return bool(_OTHER_SYSTEM.search(subject) or _SECOND_FACTOR.search(subject))


#: A denial just ahead of the phrase: "no flag turns sign-in off", "no bind runs without sign-in".
_DENIED_BEFORE = re.compile(r"\b(?:no|not|never|cannot|nothing)\b|n't\b", re.IGNORECASE)


def _says_sign_in_can_be_off(clauses: list[str]) -> list[str]:
    """The clauses that describe sign-in as off, or as a default, without denying it.

    The retired claim is that auth can be disabled. `serve` always requires sign-in, and the load
    refuses both keys that once turned it off (the second-round probe). The first guard went red
    on "auth disabled" and "auth is disabled" only, and a reworded return passed it (vault BACKLOG
    #2993, item 6). That pattern still reds by itself.

    A denial clears a rewording only from inside the same stretch of the clause, back to the last
    comma, colon, dash or bracket. So a return of the claim behind a "no" or "not" in that stretch
    still passes, and so does one joined on by "and". A true sentence can trip it, at least "that
    account's sign-in is disabled" and "a request without authentication is answered 401": that is
    loud, and rewording clears it.

    ``_SIGN_IN_DEFAULT`` is read apart: no denial clears it, and ``_about_another_leg_or_system``
    does. It flags every match of its patterns that does not name a listed leg or system in the
    places that function reads. So it reds a true sentence about a system
    ``_OTHER_SYSTEMS`` does not list ("the Redis cache requires authentication by default"), and
    one whose system sits ahead of a relative clause ("a proxy that the engine trusts requires
    authentication by default"). What
    it misses is at least a claim in other words ("sign-in is the default"), one whose subject
    runs across a join word ("by default the web console and the API require sign-in"), and one
    that names a leg as the noun's modifier or a system in its subject ("the API requires a
    password login by default", "the API behind the proxy requires sign-in by default")."""
    return [
        c
        for c in clauses
        if _AUTH_DISABLED.search(c)
        or any(not _DENIED_BEFORE.search(_stretch(c, m.start())) for m in _SIGN_IN_OFF.finditer(c))
        or any(
            not _about_another_leg_or_system(c, m)
            for pattern in _SIGN_IN_DEFAULT
            for m in pattern.finditer(c)
        )
    ]


def test_the_widened_twelfth_sweep_guards_read_the_claim_and_not_one_phrase() -> None:
    """Both helpers above go red on the retired sentence and on rewordings of it, and stay green
    on the corrected sentences. A guard that only its own retired phrase can trip is what vault
    BACKLOG #2993 item 6 reported."""
    credited = [
        "set `[store].require_encryption = true` so the engine refuses to start unencrypted.",
        "`require_encryption=true` refuses start without a key;",
        "Set `[store].require_encryption = true` so the engine fails closed if the key is absent.",
        "Turn on `require_encryption` to make a keyless start fail-closed.",
        "| `MEFOR_STORE_REQUIRE_ENCRYPTION` | `[store].require_encryption` | refuse to start keyless |",
        "encryption on (`require_encryption=true`);",
        "Set `[store].require_encryption = true` to make encryption mandatory.",
        "Set `require_encryption` so the engine will not start with an empty key.",
        "Set `require_encryption` so a PHI instance cannot start in cleartext.",
        "Set `MEFOR_STORE_REQUIRE_ENCRYPTION=true` so the engine refuses to start without a key.",
        # The first guard's own phrase reds whatever else the unit says.
        "Set `require_encryption` so the engine refuses to start unencrypted (there is no opt-out).",
    ]
    assert _credits_require_encryption_with_the_refusal(credited) == credited
    corrected = [
        "Also set `[store].require_encryption = true`, so the audited opt-out "
        "(`[security].allow_unencrypted_phi`) cannot start it unencrypted either.",
        "encryption on (a store key set, and `require_encryption=true` so the audited opt-out "
        "cannot lift the refusal);",
        "`require_encryption` keeps the refusal even past `[security].encrypt_stored_data = false`.",
        "`require_encryption` can be changed without a restart.",
        "`[security].require_encryption_for_remote = false` is refused under `enforce`.",
        "The engine already refuses to start without one by default.",
    ]
    assert _credits_require_encryption_with_the_refusal(corrected) == []

    off = [
        "(With auth disabled, a non-loopback bind is refused unconditionally.)",
        "With authentication turned off, a non-loopback bind is refused.",
        "If you disable auth, the bind is refused.",
        "If you turn off authentication, the bind is refused.",
        "Sign-in is optional on a loopback bind.",
        "Login is optional on a loopback bind.",
        "A dev box can run without auth.",
        "Use the no-auth mode for a first look.",
        "Run with no auth on a dev box.",
        "Authentication may be switched off for a loopback bind.",
        "Auth is currently disabled.",
        "Auth is not required on loopback.",
        "Authentication is opt-in.",
        "Auth is enabled by default, and the engine creates no account on its own.",
        "The console prompts for sign-in (authentication is on by default).",
        # docs/USER-GUIDE.md's network paragraph, as engine PR 2303 left it (vault BACKLOG #3477).
        "The API binds 127.0.0.1:8765, serves HTTPS, and requires authentication by default.",
        # Its rewordings, in either word order, and with a denial, which only makes it worse.
        "Authentication is required by default.",
        "sign-in is required by default",
        "By default the API requires authentication.",
        "The API requires auth, by default.",
        "The engine requires a sign-in by default.",
        "The API does not require authentication by default.",
        "The engine no longer requires sign-in by default.",
        "The API doesn't require auth by default.",
        # docs/CONFIGURATION.md's `[auth]` lead, as engine PR 2526 left it (vault BACKLOG #4177).
        "Authentication is required by default;",
        # The rewordings the first patterns missed (vault BACKLOG #4179), one for each pattern.
        "By default, authentication is required.",
        "authentication is, by default, required",
        "Sign-in is mandatory by default.",
        "Logins are required out of the box.",
        "The API requires authentication (by default).",
        "The API requires authentication and TLS by default.",
        "The engine requires users to sign in by default.",
        "By default the engine's API requires authentication.",
        "By default, every route requires authentication.",
        "The API by default requires sign-in.",
        "Sign-in defaults to on.",
        "The default is to require authentication.",
        "Every request is authenticated by default.",
        # A leg named ahead of the subject, not as the noun's modifier, no longer exempts it.
        "The local API requires sign-in by default.",
        "On Windows the API requires sign-in by default.",
        # A system named before a join word is not the subject of the verb after it.
        "The engine reads its key from Vault and requires sign-in by default.",
        # Code review round 1: a backticked subject, a system in brackets or in a compound, more
        # words between the noun and the default, and a colon or no verb.
        "By default `serve` requires sign-in.",
        "By default the `/ui` console requires sign-in.",
        "The API (unlike Vault) requires sign-in by default.",
        "The SSO-enabled API requires sign-in by default.",
        "The API requires authentication for every route by default.",
        "Authentication: required by default.",
        "By default sign-in required.",
        "Requests are, by default, authenticated.",
        # A denial in an earlier stretch of the clause is about something else.
        "`--allow-insecure-bind` does not relax this: with sign-in off, the bind is refused.",
        "TLS is not needed on loopback, where sign-in is optional.",
        "TLS is not needed on loopback — sign-in is optional there.",
        # The first guard's own phrase reds whatever stands ahead of it.
        "TLS is not needed where auth is disabled.",
    ]
    assert _says_sign_in_can_be_off(off) == off
    # Every default pattern reads at least one of those, so none is dead. The floor is the count of
    # patterns on 2026-11-04, so a tuple that lost its patterns cannot pass this on nothing.
    assert len(_SIGN_IN_DEFAULT) >= 10, f"_SIGN_IN_DEFAULT holds {len(_SIGN_IN_DEFAULT)} pattern(s)"
    idle = [p.pattern for p in _SIGN_IN_DEFAULT if not any(p.search(c) for c in off)]
    assert not idle, f"these _SIGN_IN_DEFAULT patterns match no control: {idle}"
    denied = [
        "(`serve` always requires sign-in;",
        "there is no switch that turns it off.)",
        "No bind runs without sign-in, whatever `--allow-insecure-bind` says.",
        "It stays fail-closed, and no flag turns sign-in off.",
        "Sign-in cannot be turned off.",
        "Auth is never optional.",
        "An exposed bind needs an operator certificate and sign-in off-loopback.",
        "Wrong passwords arm no sign-in lock.",
        "Sign-in is always required, and the engine creates no account on its own.",
        "`intake_auth` defaults to `none`, so the listener checks no credential.",
        "Off-box log forwarding needs a collector on another host.",
        "Two-factor authentication is on by default.",
        "The API serves HTTPS, and always requires sign-in: no setting turns it off.",
        "The API binds 127.0.0.1:8765 by default and requires auth.",
        "The SMTP relay requires authentication by default.",
        # Each matches ``_SIGN_IN_DEFAULT``, and the named system exempts it.
        "The LDAP server requires authentication by default.",
        "By default LDAP requires authentication.",
        "Two-factor authentication is required by default.",
        # True sentences about Vault, a proxy and PostgreSQL that the first patterns flagged
        # (vault BACKLOG #4179): the system is the subject, or the noun's modifier.
        "Vault requires a token login by default.",
        "By default Vault requires authentication.",
        "A forward proxy may require authentication by default.",
        "Proxy authentication is required by default on that host.",
        "PostgreSQL requires password authentication by default.",
        "By default PostgreSQL requires a login.",
        "By default the engine binds loopback and requires sign-in.",
        # Code review round 1: a system set off by commas or as a two-word modifier, and a second
        # factor or a failure count, which are real defaults.
        "Vault, by default, requires a token login.",
        "The store requires SQL Server authentication by default.",
        "MFA is required for sign-in by default.",
        "The account lockout requires five failed logins by default.",
        *(f"{leg} sign-in is off unless configured." for leg in _SIGN_IN_LEGS),
    ]
    assert _says_sign_in_can_be_off(denied) == []


def test_the_twelfth_sweep_guide_names_the_real_transport_gap_and_encryption_default() -> None:
    """The guide named off-box log shipping as the remaining transport gap (raw TCP and X12 are at
    least two), called at-rest encryption opt-in twice, and said auth can be disabled (`serve`
    always requires sign-in). It also told the reader to set `require_encryption` to get the
    keyless refusal; the test below reads that claim, in this guide and one more document."""
    clauses = _clauses(_doc("docs/EARLY-ADOPTER-GUIDE.md"))
    assert len(clauses) >= 300, (
        f"docs/EARLY-ADOPTER-GUIDE.md cut into {len(clauses)} clause(s), floor 300: the opt-in and "
        "auth-disabled scans read too little to clear it."
    )
    # The sentence that named the gap is a link to the security controls table now (vault BACKLOG
    # #2970), so the table's row carries the fact: raw TCP and X12 are the transport rows marked
    # "Not built", and no other transport row is. A sentence that comes back must still name them.
    gap = [c for c in clauses if re.search(r"\bremaining transport gaps?\b", c, re.IGNORECASE)]
    assert all("raw TCP and X12" in c for c in gap), (
        f"the guide's remaining-transport-gap sentence must name raw TCP and X12: {gap}"
    )
    transport = {
        label: row[1] for label, row in _security_table().items() if re.search(r"\bm?TLS\b", label)
    }
    assert len(transport) >= 4, f"the table has {len(transport)} TLS row(s), floor 4: {transport}"
    assert [label for label, status in transport.items() if status == "Not built"] == [
        "Transport TLS for raw TCP and X12"
    ], f"the table must mark raw TCP and X12, and only them, as the transport gap: {transport}"
    opt_in = [
        c
        for c in clauses
        if re.search(r"at-rest (?:body )?encryption", c, re.IGNORECASE)
        and re.search(r"\bopt-in\b", c, re.IGNORECASE)
    ]
    assert not opt_in, f"the guide calls at-rest encryption opt-in again: {opt_in}"
    disabled = _says_sign_in_can_be_off(clauses)
    assert not disabled, (
        f"the guide says auth can be turned off again: {disabled}. `serve` always requires sign-in."
    )


@pytest.mark.parametrize(
    ("name", "floor"),
    [
        ("docs/EARLY-ADOPTER-GUIDE.md", 300),
        ("docs/CONTAINER-EXPOSURE-EVALUATION.md", 150),
        ("docs/CLOUD-DEPLOYMENT.md", 250),
        ("docs/CLOUD-PHI-HIPAA.md", 110),
        ("docs/CONFIGURATION.md", 5000),
        ("docker/README.md", 150),
    ],
)
def test_no_doc_credits_require_encryption_with_the_keyless_refusal(name: str, floor: int) -> None:
    """The early-adopter guide told the reader to set `[store].require_encryption` to get the
    keyless refusal, and engine PR 2015 retired that. docs/CONTAINER-EXPOSURE-EVALUATION.md said
    the same in three places, and no guard read that file for it (vault BACKLOG #2993, items 5 and
    6). docs/CLOUD-DEPLOYMENT.md, docs/CLOUD-PHI-HIPAA.md and docs/CONFIGURATION.md said it too, and
    no guard read them either (vault BACKLOG #3477). docker/README.md said it too (vault BACKLOG
    #4178). A keyless start is refused by default. The key keeps the refusal past the audited
    opt-out. Each floor sits below the file's count on 2026-10-26, docker/README.md's on
    2026-11-03."""
    units = _clauses_and_rows(_doc(name))
    assert len(units) >= floor, (
        f"{name} cut into {len(units)} clause(s) and row(s), floor {floor}: the require_encryption "
        "scan reads too little to clear it."
    )
    require = [u for u in units if _REQUIRE_ENCRYPTION.search(u)]
    assert require, f"{name} no longer names `require_encryption`, so this check reads nothing"
    credited = _credits_require_encryption_with_the_refusal(require)
    assert not credited, (
        f"{name} says require_encryption creates the keyless refusal again: {credited}. A keyless "
        "start is refused by default; the key keeps that refusal past the audited opt-out."
    )


def test_the_docker_manifests_say_what_require_encryption_does() -> None:
    """docker/compose.yaml said `MEFOR_STORE_REQUIRE_ENCRYPTION` makes the engine fail closed with
    no store key, and three more manifest lines set it with no word on what it does (vault BACKLOG
    #4178). A keyless store is refused by default; the key keeps that refusal past the audited
    opt-out. A manifest is not prose, so each line that sets it is read alone, and must name the
    opt-out. The floor is the count of such lines on 2026-11-03."""
    lines = [
        f"{path.relative_to(_ROOT).as_posix()}: {line.strip()}"
        for path in sorted((_ROOT / "docker").rglob("*.y*ml"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if "MEFOR_STORE_REQUIRE_ENCRYPTION" in line
    ]
    assert len(lines) >= 4, f"docker/ sets MEFOR_STORE_REQUIRE_ENCRYPTION on {len(lines)} line(s)"
    # The control: compose.yaml's retired comment reds both reads below.
    retired = 'MEFOR_STORE_REQUIRE_ENCRYPTION: "true"  # fail closed if no store key'
    assert not _KEYLESS_OPT_OUT.search(retired)
    assert _credits_require_encryption_with_the_refusal([retired]) == [retired]
    bare = [line for line in lines if not _KEYLESS_OPT_OUT.search(line)]
    assert not bare, (
        f"these manifest lines set MEFOR_STORE_REQUIRE_ENCRYPTION without naming the audited opt-out "
        f"it keeps the refusal past: {bare}"
    )
    assert _credits_require_encryption_with_the_refusal(lines) == []


#: True sentences in docs/CONFIGURATION.md that the sign-in scan reds: a federated account, an SMTP
#: relay and an alert hop "with no login" or "with no sign-in", none about the engine's own
#: sign-in. Each is cut out of its unit before the scan, so the rest of that unit is still read.
_CONFIGURATION_TRUE_SIGN_IN_PHRASES = (
    "turning this off leaves a bound account with no sign-in until it is unbound",
    "A relay with no login takes no revocation guard",
    "It covers a hop with no login only",
)


@pytest.mark.parametrize(
    ("name", "floor", "true_phrases"),
    [
        ("docs/USER-GUIDE.md", 600, ()),
        ("docs/CLOUD-DEPLOYMENT.md", 250, ()),
        ("docs/CLOUD-PHI-HIPAA.md", 110, ()),
        ("docker/README.md", 150, ()),
        ("docs/CONFIGURATION.md", 6400, _CONFIGURATION_TRUE_SIGN_IN_PHRASES),
    ],
)
def test_these_docs_do_not_say_sign_in_can_be_off(
    name: str, floor: int, true_phrases: tuple[str, ...]
) -> None:
    """docs/USER-GUIDE.md said the API requires authentication "by default" and that it is "on by
    default", and no guard read that file for it (vault BACKLOG #3477). docs/CONFIGURATION.md's
    `[auth]` lead said it too (vault BACKLOG #4177). `serve` always requires sign-in: the load
    refuses both keys that once turned it off (the second-round probe above).

    docs/CLOUD-PHI-HIPAA.md section 6 states the posture; docs/CLOUD-DEPLOYMENT.md states none, so
    for it this is a floor against a claim arriving. A table row is read whole, but the patterns
    need their words side by side, so a claim split across cells ("| Sign-in | optional |") still
    passes. ``true_phrases`` are cut out of the units before the scan. Each must sit in a unit of
    the file that the scan reds, and must red the scan by itself, so the list cannot go stale or
    carry a phrase the scan no longer flags there. Each floor sits below the file's count on
    2026-10-26, docs/CONFIGURATION.md's and docker/README.md's on 2026-11-03."""
    clauses = _clauses_and_rows(_doc(name))
    assert len(clauses) >= floor, (
        f"{name} cut into {len(clauses)} clause(s) and row(s), floor {floor}: the sign-in scan reads "
        "too little to clear it."
    )
    flagged = _says_sign_in_can_be_off(clauses)
    for phrase in true_phrases:
        assert any(phrase in c for c in flagged), (
            f"no unit of {name} holding {phrase!r} reds the sign-in scan now; drop it here"
        )
        assert _says_sign_in_can_be_off([phrase]) == [phrase], (
            f"the sign-in scan no longer reds {phrase!r} by itself; drop it here"
        )
        clauses = [c.replace(phrase, " ") for c in clauses]
    disabled = _says_sign_in_can_be_off(clauses)
    assert not disabled, (
        f"{name} says sign-in can be off, or is only a default, again: {disabled}. `serve` always "
        "requires sign-in."
    )


def test_phi_egress_and_the_feature_map_forwarding_row_state_what_the_code_does() -> None:
    """docs/PHI.md section 4 called the `[egress]` allowlist opt-in, empty meaning unrestricted, and
    docs/FEATURE-MAP.md section 8 marked JSON logs and off-box forwarding deferred (vault BACKLOG
    #3477). Egress is deny-by-default, and both log features are built; only structlog is not."""
    from messagefoundry.config import settings as settings_module
    from messagefoundry.logging_setup import SyslogForward

    assert settings_module.EgressSettings.model_fields["deny_by_default"].default is True, (
        "egress is not deny-by-default any more; restate docs/PHI.md section 4."
    )
    # The paragraph, not the section: the section's MLLP row says "opt-in mTLS", which is true.
    egress = [
        p
        for p in re.split(r"\n\s*\n", _doc_section("docs/PHI.md", "## 4. Data in transit"))
        if "Outbound destination allowlist" in p
    ]
    assert len(egress) == 1, f"docs/PHI.md section 4 must hold one egress paragraph: {egress}"
    clauses = _clauses(egress[0])
    assert len(clauses) >= 4, f"docs/PHI.md's egress paragraph cut into {len(clauses)}, floor 4"
    assert "(CONFIGURATION.md#egress)" in egress[0], (
        "docs/PHI.md's egress paragraph must link to CONFIGURATION.md#egress, which states the rule"
    )
    assert any(re.search(r"\bdeny-by-default\b", c, re.IGNORECASE) for c in clauses), (
        "docs/PHI.md's egress paragraph no longer says the allowlist is deny-by-default"
    )
    # At least the words the retired claim used, and its plainest rewordings. Others pass.
    open_words = re.compile(
        r"\bopt-in\b|\bunrestricted\b|\boptional\b|\ballow(?:s|ed)? (?:any|all|every)\b"
        r"|\ballow-(?:any|all)\b",
        re.IGNORECASE,
    )
    opt_in = [c for c in clauses if open_words.search(c)]
    assert not opt_in, f"docs/PHI.md section 4 calls the egress allowlist opt-in again: {opt_in}"

    # The row names `[logging].format` and `[logging].forward_host`, and says serve forwards.
    assert settings_module.LogFormat("json") is settings_module.LogFormat.JSON
    assert {"format", "forward_host"} <= set(settings_module.LoggingSettings.model_fields)
    assert "allowed_syslog" in settings_module.EgressSettings.model_fields
    main_tree = ast.parse((_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8"))
    assert inspect.isclass(SyslogForward) and _called(main_tree, "SyslogForward"), (
        "serve no longer builds the SyslogForward handler; docs/FEATURE-MAP.md section 8 says "
        "off-box forwarding is built."
    )
    section = _doc_section("docs/FEATURE-MAP.md", "## 8. PHI / Compliance")
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in section.splitlines()
        if line.lstrip().startswith("|") and re.search(r"off-box|JSON log", line, re.IGNORECASE)
    ]
    assert rows, "docs/FEATURE-MAP.md section 8 no longer has its off-box forwarding row"
    # The legend's shipped mark, or its word. The word keeps the new-glyph hook level, since the hook
    # counts a swap of one glyph for another as an added codepoint. Read the cell's first word, so a
    # trailing "(PR #N)", as section 9 writes it, still reads as shipped.
    shipped = {"\u2705", "Shipped"}
    stale = [row for row in rows if (row[1].split() or [""])[0] not in shipped]
    assert not stale, (
        f"docs/FEATURE-MAP.md section 8 marks JSON logs or off-box forwarding other than shipped: "
        f"{stale}. Both are built (`[logging].format`, `SyslogForward`)."
    )


def test_the_guide_points_at_section_2_for_the_deidentification_framework_only_if_listed() -> None:
    """Section 1 of docs/EARLY-ADOPTER-GUIDE.md said the HL7 v2 de-identification framework is
    "built too (§2)". Section 2 names the framework only inside a not-built row,
    "De-identification on the AI-assist path", so the pointer sent a reader to a not-built row for
    a built feature (vault BACKLOG #2993, item 4). A pointer to section 2 is right only while that
    section lists the framework as built.

    Section 2's security controls table lists it now (vault BACKLOG #2970), so this reads that
    table: a row whose label names the framework and whose status is "Built". The row for the
    AI-assist path is "Not built" and does not count."""
    guide = _doc("docs/EARLY-ADOPTER-GUIDE.md")
    listed = any(
        re.search(r"de-identification framework|anonymi[sz]", label, re.IGNORECASE)
        and row[1] == "Built"
        for label, row in _security_table().items()
    )
    about = [
        c for c in _clauses(guide) if re.search(r"de-identification framework", c, re.IGNORECASE)
    ]
    assert about, (
        "the guide no longer names the de-identification framework, so this check reads nothing"
    )
    # "§2" alone, or at a sentence end: not "§20" and not a subsection such as "§2.1".
    pointed = [c for c in about if re.search(r"§2(?!\.?\d)", c)]
    assert listed or not pointed, (
        f"the guide points at §2 for the de-identification framework: {pointed}. Section 2's "
        "security controls table does not list it as built; docs/PHI.md section 9 documents it."
    )


def test_the_security_controls_table_states_what_the_code_does() -> None:
    """The one table of built and not-built security facts (vault BACKLOG #2970) is read against
    the code, row by row: the status, and the first word of the shipped default. The pages that
    used to restate these facts link here, so a row that drifts has no second copy to hide behind.

    Most rows are tied to a setting or a callable. The API TLS and log redaction rows are checked
    for status and opening words only; `tests/test_api_tls.py` and the thirteenth sweep's
    second-round probe hold their behaviour. The revocation row is tied to one CRL setting, not to
    which hops are covered. Some probes repeat ones the sweeps above hold."""
    from messagefoundry.config import ai_policy
    from messagefoundry.config import settings as settings_module
    from messagefoundry.config.wiring import MLLP, X12, Tcp
    from messagefoundry_toolkit import anon

    read: set[str] = set()

    def row(label: str, status: str, default: str = "") -> str:
        cells = _security_row(label)
        read.add(cells[0])
        assert cells[1] == status, (
            f"the table marks {cells[0]!r} {cells[1]!r}; the code says {status}"
        )
        assert cells[2].startswith(default), (
            f"the table's default for {cells[0]!r} must start {default!r}: {cells[2][:80]!r}"
        )
        return cells[2]

    # Sign-in has no off switch: both keys that once turned it off are refused at load.
    for key in (("auth", "enabled"), ("security", "require_sign_in")):
        assert key in settings_module._REMOVED_KEYS
    row(r"^Sign-in", "Built", "Always on.")
    # A keyless start is refused unless the audited opt-out is taken.
    assert (
        settings_module.keyless_opt_out_refusal(
            settings_module.StoreSettings(), settings_module.SecuritySettings()
        )
        == settings_module.KEYLESS_REFUSED_BY_NO_OPT_OUT
    )
    assert "opt-out" in row(r"^At-rest body encryption", "Built", "Required.")
    row(r"^API TLS", "Built", "Always served")
    assert inspect.signature(MLLP).parameters["tls"].default is False
    row(r"^MLLP-over-TLS", "Built", "Off.")
    assert ApiSettings.model_fields["tls_client_ca_file"].default is None
    assert "`[api].tls_client_ca_file`" in row(r"^mTLS\b", "Built", "Off.")
    # Revocation is not an estate-wide control (docs/DEPLOYMENT.md, "Revocation-guard behavior"),
    # so the row must open by saying so. The CRL setting it names as its example must exist.
    assert settings_module.LoggingSettings.model_fields["forward_tls_crl_file"].default is None
    assert "`[logging].forward_tls_crl_file`" in row(r"revocation", "Built", "Not on every hop.")
    # Raw TCP and X12 take no TLS setting. The second-round probe floors each signature at 10.
    assert not any(
        "tls" in name.lower() for f in (Tcp, X12) for name in inspect.signature(f).parameters
    )
    row(r"raw TCP and X12", "Not built")
    on = AuthSettings.model_fields["require_mfa"].default is True
    row(r"second factor", "Built", "On." if on else "Off.")
    # No collector by default, and serve's forwarding gate refuses that default.
    assert settings_module.LoggingSettings.model_fields["forward_host"].default is None
    assert settings_module.forwarding_gate_refusal(settings_module.LoggingSettings()) is not None
    forwarding = row(r"^Off-box log", "Built", "No collector is named")
    assert "refuse to start" in forwarding and "`[logging].forward_host`" in forwarding
    row(r"^PHI redaction", "Built", "Always on")
    assert callable(getattr(anon, "anonymize_checked", None))
    row(r"de-identification framework", "Built")
    deid = ai_policy.resolve_effective_policy(
        mode=ai_policy.AiMode.MANAGED_CLAUDE_BAA,
        data_scope=ai_policy.AiDataScope.DEIDENTIFIED,
        production=True,
    )
    assert deid.data_scope is ai_policy.AiDataScope.CODE_ONLY
    assert "`code_only`" in row(r"AI-assist", "Not built")
    # A row nobody reads here is a fact with no guard. Add its probe with the row.
    assert read == set(_security_table()), (
        f"the security controls table has row(s) this test does not read: "
        f"{sorted(set(_security_table()) - read)}"
    )


#: A control the table states, under the names the pages gave it.
_TABLE_CONTROL = re.compile(
    rf"{_SECOND_FACTOR.pattern}|{_BUILT_ELSEWHERE.pattern}"
    r"|at-rest (?:body )?encryption|encryption[- ]at[- ]rest"
    r"|\bmTLS\b|MLLP-over-TLS|(?:native|transport) TLS|\bRBAC\b"
    r"|\bauth(?:entication)?\b|\baudit\b|\bredaction\b|\brevocation\b|\blog forward\w*",
    re.IGNORECASE,
)

#: A status or a default, in at least the words the retired copies used. A copy that comes back
#: in other words passes, so this is a floor and not a proof that no copy exists.
_TABLE_STATUS = re.compile(
    rf"\bbuilt\b|\bby default\b|\bships?\b|\bshipped\b|\bfirst-class\b"
    rf"|\b(?:acts|starts) (?:only )?once\b|\brefus\w+ to start\b|{_ABSENT.pattern}",
    re.IGNORECASE,
)


#: Each place that restated the table's facts, with how to cut it out of its page, the link it
#: must carry, and a clause floor below its count on 2026-10-12.
_LINKING_SCOPES: dict[str, tuple[Callable[[], str], str, int]] = {
    "README.md": (lambda: _doc("README.md"), _GUIDE, 100),
    "guide section 1": (lambda: _doc_section(_GUIDE, "## 1. What MessageFoundry is"), "](", 10),
    "guide section 6 opening": (
        lambda: _doc_section(_GUIDE, "## 6. Security & PHI hardening", until="\n- [ ]"),
        "](",
        3,
    ),
    "docs/PHI.md off-loopback paragraph": (
        lambda: "\n\n".join(_phi_off_loopback_paragraphs()),
        "(EARLY-ADOPTER-GUIDE.md",
        3,
    ),
    "docs/PHI.md known limitations": (
        lambda: _doc_section("docs/PHI.md", "## 12. Known limitations"),
        "(EARLY-ADOPTER-GUIDE.md",
        5,
    ),
}


@pytest.mark.parametrize("scope", sorted(_LINKING_SCOPES))
def test_the_pages_that_restated_the_security_facts_link_to_the_table(scope: str) -> None:
    """README.md, sections 1 and 6 of the early-adopter guide and docs/PHI.md sections 1 and 12
    each said which security controls are built. The copies drifted, and engine PR 2015 had to
    correct and guard each one (vault BACKLOG #2970, SDS-3.5). Each now links to the one table. A
    clause there that names a control beside a status or a default is a copy coming back.

    It reads the places in ``_LINKING_SCOPES`` only. Other pages still state some of the same
    facts, and so do other sections of docs/PHI.md."""
    cut, link_prefix, floor = _LINKING_SCOPES[scope]
    text = cut()
    clauses = _clauses(text)
    assert len(clauses) >= floor, f"{scope} cut into {len(clauses)} clause(s), floor {floor}"
    assert f"{link_prefix}{_SECURITY_TABLE_ANCHOR})" in text, (
        f"{scope} must link to the security controls table in {_GUIDE}"
    )
    # A link target is not prose: the table's own anchor holds the word "built".
    restated = [
        c
        for c in clauses
        if _TABLE_CONTROL.search(c) and _TABLE_STATUS.search(re.sub(r"\]\([^)]*\)", "]", c))
    ]
    assert not restated, (
        f"{scope} states a security control's status or default again: {restated}. The security "
        f"controls table in {_GUIDE} states it; link to it."
    )


def test_the_twelfth_sweep_phi_does_not_delegate_built_controls() -> None:
    """docs/PHI.md said mTLS, certificate revocation and off-box logs are "delegated to the org's
    environment", and its threat table said to delegate off-box log shipping to the SIEM. The engine
    builds each; the org supplies the PKI and the SIEM."""
    clauses = _clauses(_doc("docs/PHI.md"))
    assert len(clauses) >= 1000, (
        f"docs/PHI.md cut into {len(clauses)} clause(s), floor 1000: the built-controls scan reads "
        "too little to clear it."
    )
    delegated = [
        c
        for c in clauses
        if re.search(r"\bdelegat", c, re.IGNORECASE) and re.search(r"mTLS|off-box log", c)
    ]
    assert not delegated, f"docs/PHI.md delegates built controls again: {delegated}"


def test_the_twelfth_sweep_loosening_note_does_not_gate_a_removed_key() -> None:
    """docs/SECURITY-LOOSENING.md listed `[auth].enabled` among switches gated by their own
    serve-time refusals. The key is gone: it is refused at load (the probe above)."""
    clauses = _clauses(_doc("docs/SECURITY-LOOSENING.md"))
    assert len(clauses) >= 500, (
        f"docs/SECURITY-LOOSENING.md cut into {len(clauses)} clause(s), floor 500: the removed-key "
        "scan reads too little to clear it."
    )
    gated = [c for c in clauses if "`[auth].enabled`" in c and "serve-time refusal" in c]
    assert not gated, f"docs/SECURITY-LOOSENING.md gates the removed [auth].enabled again: {gated}"


# The thirteenth 6.1.3 re-read (BACKLOG #1133, vault PR 2242) held the cell at partial on four more
# sentences in shipped docs outside the three the early sweeps read, and asked whether "nobody can
# sign in before `provision-admin`" holds for a directory sign-in. Each was checked against the code
# before it was changed; the probe below pins what was checked, and each test after it refuses the
# CLAIM rather than one sentence.


def test_the_thirteenth_sweep_probes_the_code_the_docs_now_state(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The code facts the thirteenth sweep's sentences now state."""
    from messagefoundry.auth.ldap import AdPrincipal
    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.store.store import MessageStore
    from messagefoundry_webconsole import _auth as console_auth

    # 1. A pending browser session is redirected to /ui/mfa, not held there. The page forwards an
    #    account with no factor to the account page, and the account page and the enrolment
    #    factory both admit a pending session.
    routes = _console_route_funcs()
    assert any(
        isinstance(n, ast.Constant) and n.value == "/ui/account?m=enroll_first"
        for n in ast.walk(routes["GET /ui/mfa"])
    ), "GET /ui/mfa no longer forwards an account with no factor to /ui/account"
    for where, values in (
        (
            "GET /ui/account",
            [
                kw.value
                for n in ast.walk(routes["GET /ui/account"])
                if isinstance(n, ast.Call)
                for kw in n.keywords
                if kw.arg == "allow_mfa_pending"
            ],
        ),
        (
            "require_ui_reauth_only_action",
            keyword_values(console_auth.require_ui_reauth_only_action, "allow_mfa_pending"),
        ),
    ):
        flags = [v for v in values if isinstance(v, ast.Constant) and v.value is True]
        assert flags, f"{where} no longer admits an MFA-pending session"
    assert _called(routes["POST /ui/account/mfa/enroll"], "require_ui_reauth_only_action")

    # 2. HTTP intake: three partner-authentication modes, no Basic, and a peer-control gate that
    #    refuses under enforce, warns otherwise, runs at build and at check, and ignores the
    #    cleartext escape.
    with pytest.raises(WiringError, match="intake_auth must be one of"):
        Http(port=8080, intake_auth="basic")  # type: ignore[arg-type]
    exposed = {"host": "0.0.0.0", "tls": True, "tls_cert_file": "c.pem", "tls_key_file": "k.pem"}

    def gate(enforcing: bool, **settings: Any) -> None:
        wiring_runner.check_http_intake_auth(
            Source(type=ConnectorType.HTTP, name="intake-in", settings={**exposed, **settings}),
            "intake-in",
            posture=HopPosture(enforcing=enforcing),
        )

    # The allow-list floors, probed on both sides of each. docs/DEPLOYMENT.md links to the rule
    # text in netaddr.py rather than quoting them.
    assert (
        wiring_runner._INTAKE_ALLOWLIST_MIN_PREFIX_V4,
        wiring_runner._INTAKE_ALLOWLIST_MIN_PREFIX_V6,
    ) == (
        8,
        32,
    ), "the intake allow-list floors moved; update the probes below"
    for refused in (
        {},
        {"tls_ca_file": "ca.pem"},
        {"source_ip_allowlist": ["0.0.0.0/0"]},
        {"source_ip_allowlist": ["10.0.0.0/7"]},
        {"source_ip_allowlist": ["2001:db8::/31"]},
    ):
        with pytest.raises(WiringError):
            gate(True, **refused)
    with caplog.at_level(logging.WARNING):
        gate(False)  # warned, not refused
    assert any(
        r.levelno == logging.WARNING and "no effective peer control" in r.getMessage()
        for r in caplog.records
    ), "check_http_intake_auth no longer warns under warn; restate docs/DEPLOYMENT.md"
    gate(True, intake_auth="api_key", intake_api_key="k")
    gate(True, intake_auth="bearer", intake_api_key="k")
    gate(
        True,
        intake_auth="mtls_subject",
        tls_ca_file="ca.pem",
        intake_client_subjects={"CN=Partner CA": ["CN:p"]},
    )
    gate(True, source_ip_allowlist=["10.0.0.0/8", "2001:db8::/32"])
    # Once intake_auth names a mode, only that mode is judged: a narrow allow-list does not rescue
    # a key mode with no key (docs/DEPLOYMENT.md says the allow-list is then not consulted).
    for incomplete in (
        {"intake_auth": "bearer", "intake_api_key": ""},
        {"intake_auth": "mtls_subject", "tls_ca_file": "ca.pem", "intake_client_subjects": {}},
    ):
        with pytest.raises(WiringError):
            gate(True, source_ip_allowlist=["10.0.0.0/24"], **incomplete)
    assert (
        "allow_insecure_bind"
        not in inspect.signature(wiring_runner.check_http_intake_auth).parameters
    )
    for caller in (
        wiring_runner.RegistryRunner._start_inbound_unsafe,
        wiring_runner._build_check_connectors,
    ):
        tree = ast.parse(textwrap.dedent(inspect.getsource(caller)))
        assert _called(tree, "check_http_intake_auth"), f"{caller.__name__} lost the intake gate"

    # 3. The only directory bind a user's password reaches is the step-up re-bind. Two layers. In
    #    the LDAP client, a connection is opened only by the service-account helper and by
    #    `authenticate` (with its timing-equaliser, which only `authenticate` calls). In the engine,
    #    only `_reauth_ad` reaches `authenticate`; simple-bind sign-in is retired.
    ldap_tree = ast.parse(
        (_ROOT / "messagefoundry" / "auth" / "ldap.py").read_text(encoding="utf-8")
    )
    ldap_funcs = [
        f for f in ast.walk(ldap_tree) if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    openers = sorted({f.name for f in ldap_funcs if _called(f, "Connection")})
    assert openers == ["_equalizing_bind", "_service_conn", "authenticate"], (
        f"the LDAP functions that open a connection changed: {openers}. Re-derive which binds carry "
        "a user's password before trusting docs/SECURITY-LOOSENING.md's cleartext-LDAP loss."
    )
    assert sorted(f.name for f in ldap_funcs if _called(f, "_equalizing_bind")) == ["authenticate"]
    # Every reference to the name, whatever its receiver, in the engine and the console. The two
    # api/security.py holders are a parameter of that name, unrelated to the directory.
    sites = sorted(set(_name_reference_sites("authenticate")))
    assert sites == [
        ("messagefoundry/api/security.py", "_gate"),
        ("messagefoundry/api/security.py", "require_phi_read"),
        ("messagefoundry/auth/service.py", "AuthService"),
    ], (
        f"the code referring to `authenticate` changed: {sites}. Re-derive which paths bind a "
        "directory user before trusting docs/SECURITY-LOOSENING.md's cleartext-LDAP loss."
    )
    service_tree = ast.parse(textwrap.dedent(inspect.getsource(AuthService)))
    binders = sorted(
        {
            f.name
            for f in ast.walk(service_tree)
            if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef)
            and any(isinstance(n, ast.Attribute) and n.attr == "authenticate" for n in ast.walk(f))
        }
    )
    assert binders == ["_reauth_ad"], (
        f"the AuthService methods binding a directory user changed: {binders}. Restate the "
        "cleartext-LDAP loss in docs/SECURITY-LOOSENING.md."
    )

    # 4. With the claim gate on, the default, an OIDC session is minted as having met the factor.
    #    The tenth sweep's probe pins the grant to the setting; this pins the default it reads.
    assert AuthSettings.model_fields["oidc_require_mfa_claim"].default is True

    # 5. On a store with no Administrator a Windows sign-in is not refused: it mints a session on a
    #    new directory row holding no role, still owing its factor. The role map and the federated
    #    binding are both administrator-only, so nothing grants that row a role, and an OIDC
    #    sign-in finds no account to sign in to.
    principal = AdPrincipal(
        username="jdoe",
        display_name="J Doe",
        email="jdoe@example.org",
        dn="CN=jdoe,DC=x",
        groups=frozenset({"cn=mf-admins,dc=x"}),
        directory_object_id="0f0e0d0c-0b0a-0908-0706-050403020100",
    )

    class _OneUserDirectory:
        def resolve_principal(self, username: str, **_: object) -> AdPrincipal | None:
            return principal if username == "jdoe" else None

    monkeypatch.setattr(service_module, "kerberos_principal", lambda _t, _s: "jdoe")

    async def probe() -> tuple[bool, frozenset[Permission], bool, list[str], bool]:
        store = await MessageStore.open(":memory:")
        try:
            settings = AuthSettings(
                ad_enabled=True,
                kerberos_enabled=True,
                kerberos_realm="EXAMPLE.COM",
                ad_server="ldaps://x",
                ad_user_search_base="DC=x",
                ad_bind_dn="CN=svc,DC=x",
                ad_bind_password="x",
            )
            service = AuthService(store, settings, ldap=_OneUserDirectory())  # type: ignore[arg-type]
            await service.initialize()
            assert not await service.has_enabled_administrator()
            assert list(await store.list_ad_group_role_map()) == []
            out = await service.authenticate_kerberos(b"spnego-token")
            assert out.identity is not None
            row = await store.get_user_by_username("jdoe")
            assert row is not None and row.auth_provider == AuthProvider.AD.value
            return (
                out.ok,
                out.identity.permissions,
                out.mfa_required,
                list(await store.get_user_role_ids(row.id)),
                await service.has_enabled_administrator(),
            )
        finally:
            await store.close()

    assert asyncio.run(probe()) == (True, frozenset(), True, [], False), (
        "a Windows sign-in on a store with no Administrator changed shape; restate the "
        "provisioning passages in docs/DEPLOYMENT.md, docs/INSTALL-GUIDE.md and docs/SERVICE.md."
    )
    routes_tree = ast.parse(
        (_ROOT / "messagefoundry" / "api" / "auth_routes.py").read_text(encoding="utf-8")
    )
    for route in ("set_ad_group_map", "bind_user_federated_identity"):
        func = next(
            n
            for n in ast.walk(routes_tree)
            if isinstance(n, ast.AsyncFunctionDef) and n.name == route
        )
        assert "Permission.USERS_MANAGE" in ast.unparse(func.args), f"{route} is not admin-only now"
    assert [
        r.value for r, p in BUILTIN_ROLE_PERMISSIONS.items() if Permission.USERS_MANAGE in p
    ] == [Role.ADMINISTRATOR.value]
    # ...and no custom role can hold it either: the write-time validator refuses it.
    assert Permission.USERS_MANAGE in CUSTOM_ROLE_FORBIDDEN_PERMISSIONS
    with pytest.raises(CustomRoleError, match="not assignable"):
        validate_custom_role_permissions([Permission.USERS_MANAGE.value])
    assert "FEDERATED_SUBJECT_NOT_BOUND" in {
        n.id for n in ast.walk(_service_func("_authenticate_oidc")) if isinstance(n, ast.Name)
    }, "_authenticate_oidc no longer refuses a federated identity bound to no account"


def test_the_thirteenth_sweep_remote_console_redirects_rather_than_confines() -> None:
    """docs/REMOTE-CONSOLE.md said a pending browser session "is confined to `/ui/mfa`". The gate
    redirects it there, the page forwards an account with no factor to `/ui/account`, and the
    account and enrolment pages admit it (the probe above)."""
    row = _flat(
        next(
            line
            for line in _doc("docs/REMOTE-CONSOLE.md").splitlines()
            if line.startswith("| Signed in, but every route returns `403` with `X-MFA-Required")
        )
    )
    held = re.findall(
        r"\b(?:confined|restricted|limited|locked|kept|held)\b[^.;|]*`/ui/mfa`|\bonly `/ui/mfa`",
        row,
        re.IGNORECASE,
    )
    assert not held, f"docs/REMOTE-CONSOLE.md holds a pending session at /ui/mfa again: {held}"
    assert any("`/ui/mfa`" in c and "redirect" in c for c in _clauses(row)), (
        "docs/REMOTE-CONSOLE.md's X-MFA-Required row must say the session is redirected to /ui/mfa."
    )


def _deployment_intake_scopes() -> dict[str, str]:
    """The three places docs/DEPLOYMENT.md describes the HTTP intake listener's partner auth."""
    doc = _doc("docs/DEPLOYMENT.md")
    lines = doc.splitlines()
    start = doc.index("### Caveat — accepting inbound web-service calls")
    end = doc.index("\n## ", start)
    return {
        "plane row": next(x for x in lines if x.startswith("| **Inbound web service**")),
        "caveat": doc[start:end],
        "matrix row": next(x for x in lines if x.startswith("| **HTTP source**")),
    }


#: An intake claim the code contradicts: no bearer mode, no partner authentication built, or a
#: peer control that is optional or never enforced. The last three phrasings are true under
#: `warn`, so a clause that names `warn` may use them.
_INTAKE_STALE = re.compile(
    r"\bno bearer\b|bearer/basic|partner authentication[^.]*\bnot built\b"
    r"|\bunenforced\b|\bnot enforced\b|\bneither\b[^.]*\b(?:required|enforced)\b"
    r"|\baccepts (?:any peer|POSTs from anyone)\b|\bstarts cleanly\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("scope", ["plane row", "caveat", "matrix row"])
def test_the_thirteenth_sweep_deployment_states_the_built_intake_auth(scope: str) -> None:
    """docs/DEPLOYMENT.md said the HTTP intake listener has no bearer or basic partner auth and
    that neither peer control is enforced. `intake_auth` offers `api_key`, `bearer` and
    `mtls_subject`, and `check_http_intake_auth` refuses an off-loopback listener with no
    effective peer control under enforce (the probe above)."""
    text = _deployment_intake_scopes()[scope]
    clauses = _clauses(text)
    assert len(clauses) >= 5, (
        f"docs/DEPLOYMENT.md's intake {scope} cut into {len(clauses)} clause(s), floor 5: the scan "
        "reads too little to clear it."
    )
    stale = [
        c
        for c in clauses
        if (m := _INTAKE_STALE.search(c))
        and (re.search(r"bearer|partner authentication", m.group(0), re.I) or "`warn`" not in c)
    ]
    assert not stale, f"docs/DEPLOYMENT.md's intake {scope} contradicts the code again: {stale}"
    flat = _flat(text)
    for token in ("`intake_auth`", "`api_key`", "`bearer`", "`mtls_subject`"):
        assert token in flat, f"docs/DEPLOYMENT.md's intake {scope} must name {token}"
    if scope != "plane row":
        assert "`check_http_intake_auth`" in flat, (
            f"docs/DEPLOYMENT.md's intake {scope} must name the peer-control gate"
        )
    if scope == "caveat":
        # The controls are not "any of three": once intake_auth names a mode the allow-list is not
        # consulted (the probe above refuses a keyless bearer behind a narrow allow-list).
        assert not re.search(r"\bthree things count\b", flat, re.I), (
            "the caveat counts the controls as any one of three again"
        )
        assert any(
            re.search(r"allow-?list", c, re.I) and re.search(r"not consulted", c) for c in clauses
        ), "the caveat must say the allow-list is not consulted once intake_auth names a mode"


def test_the_loosening_guide_lists_a_plain_ldap_bind_as_refused_not_as_a_loosening() -> None:
    """Vault BACKLOG #3533 item 1 removed ``[auth].ad_allow_insecure_ldap``. Its loosening entry,
    which this test once read for a sign-in claim, went with it. The guide must not describe the
    plain bind as a lever any more, and its credential-refusal table must name it."""
    doc = _doc("docs/SECURITY-LOOSENING.md")
    assert "### `[auth].ad_allow_insecure_ldap" not in doc, (
        "docs/SECURITY-LOOSENING.md still has a loosening entry for the removed opt-in"
    )
    start = doc.index("## No escape sends a credential to an unverified peer")
    section = doc[start : doc.index("\n## ", start + 1)]
    table, _, rest = section.partition("**The rule does not reach every hop yet.**")
    assert re.search(r"^\| `\[auth\]` AD binds \| `ad_server` is a plain `ldap://`", table, re.M), (
        "the refusal table does not name the plain ldap:// AD bind"
    )
    end = rest.find("\nAn SFTP login")
    bullets = [
        line for line in rest[: end if end != -1 else None].splitlines() if line.startswith("- ")
    ]
    assert bullets, "found no bullets under the not-reached heading, so this check reads nothing"
    assert not [b for b in bullets if "ldap://" in b], (
        "the not-reached list still names the plain ldap:// bind"
    )


def test_the_thirteenth_sweep_phi_qualifies_the_second_factor_for_oidc() -> None:
    """docs/PHI.md said the engine enforces its own second factor "on any bind". With
    `oidc_require_mfa_claim` on, the default, an OIDC session meets it on the identity provider's
    claim (the probe above). A paragraph that says the factor applies everywhere must say so.

    docs/PHI.md section 1 links to the security controls table for the factor now (vault BACKLOG
    #2970), so the table's second-factor row is where the reach is stated. That row must name the
    claim, whatever else it says. PHI.md's own paragraphs are still read for the old sentence."""
    factor_row = " | ".join(_security_row(r"second factor"))
    for token in ("`[security].require_mfa`", "`[auth].oidc_require_mfa_claim`"):
        assert token in factor_row, (
            f"the security controls table's second-factor row must name {token}: an OIDC session "
            "meets the factor on the identity provider's claim."
        )
    paragraphs = [p for p in re.split(r"\n\s*\n", _doc("docs/PHI.md")) if "require_mfa`" in p]
    assert paragraphs, "docs/PHI.md names require_mfa nowhere, so this check reads nothing"
    bare = [
        _flat(p)[:120]
        for p in paragraphs
        if re.search(r"\bany bind\b|\bevery (?:sign-in|session|bind)\b", _flat(p), re.I)
        and "oidc_require_mfa_claim" not in p
    ]
    assert not bare, (
        f"docs/PHI.md says the engine's factor applies on any bind without the OIDC claim: {bare}"
    )


#: Shipped docs that carried the claim, at least, with a clause floor below each one's count today.
#: Not every carrier: the IDE extension's own strings and dated records (CHANGELOG, ADRs) are outside.
_PROVISIONING_DOCS = {
    "README.md": 100,
    "docs/SECURITY.md": 2000,
    "docs/EARLY-ADOPTER-GUIDE.md": 300,
    "docs/DEPLOYMENT.md": 250,
    "docs/INSTALL-GUIDE.md": 250,
    "docs/SERVICE.md": 250,
}


@pytest.mark.parametrize("name", sorted(_PROVISIONING_DOCS))
def test_the_thirteenth_sweep_no_doc_says_nobody_can_sign_in_before_provisioning(
    name: str,
) -> None:
    """Six docs said nobody can sign in before `provision-admin` runs. A Windows sign-in is not
    refused for want of an Administrator: it creates a directory row holding no role (the probe
    above). Nobody can MANAGE the engine; somebody can sign in."""
    clauses = _clauses(_doc(name))
    floor = _PROVISIONING_DOCS[name]
    assert len(clauses) >= floor, (
        f"{name} cut into {len(clauses)} clause(s), floor {floor}: the scan reads too little to "
        "clear it."
    )
    stale = [c for c in clauses if SIGN_IN_CLAIM.search(c)]
    assert not stale, f"{name} says nobody can sign in before provisioning again: {stale}"
    # Read in the provisioning paragraph itself: every paragraph that says the engine creates no
    # account AND who cannot manage it must carry the Kerberos note, so a passage elsewhere cannot
    # stand in for it. The README's quick-start line says only the first, and provisions nothing.
    passages = [
        flat
        for p in re.split(r"\n\s*\n", _doc(name))
        if "creates no account on its own" in (flat := _flat(p)) and "nobody can manage" in flat
    ]
    assert passages, f"{name} no longer says who cannot manage a new store; re-derive this check"
    assert all(re.search(r"Kerberos[^.]*\.?[^.]*\bno role\b", p) for p in passages), (
        f"{name} must say, where it provisions the first Administrator, that a Windows sign-in "
        "before then holds no role"
    )
    # The Kerberos note must not read as the default path. At the shipped posture a start with no
    # Administrator is refused, so a sign-in ahead of provisioning happens only if a start goes
    # ahead. A clause placing it ahead of provisioning must carry that condition itself.
    unconditional = [
        c
        for c in clauses
        if "Kerberos" in c
        and re.search(r"\b(?:before|until) (?:then|provisioning)\b", c)
        and not re.search(r"\bgoes ahead\b|\bwarn\b|\bwaive", c)
    ]
    assert not unconditional, (
        f"{name} says a Windows sign-in can come before provisioning with no condition: "
        f"{unconditional}"
    )


#: Dated records keep what they said on the day: the released changelog and its fragments, each
#: numbered ADR (the ADR index, docs/adr/README.md, is a maintained page and IS scanned), and the
#: dated benchmark and status records. Everything else tracked as Markdown is a shipped page.
_DATED_RECORDS = ("CHANGELOG.md", "changelog.d/", "docs/adr/0", "docs/benchmarks/")


def test_the_thirteenth_sweep_no_shipped_page_says_nobody_can_sign_in() -> None:
    """The six docs above carry the provisioning passage; this reads every other tracked page too,
    so a new page cannot bring the claim back unchecked. The IDE extension's TypeScript strings are
    outside it: they are not Markdown, and they are a filed follow-up of their own."""
    out = subprocess.run(
        ["git", "-C", str(_ROOT), "ls-files", "-z", "--", "*.md"], check=True, capture_output=True
    ).stdout.decode("utf-8")
    pages = [rel for rel in out.split("\0") if rel and not rel.startswith(_DATED_RECORDS)]
    assert len(pages) >= 150, (
        f"only {len(pages)} tracked pages found, floor 150; re-derive the list"
    )
    assert set(_PROVISIONING_DOCS) <= set(pages), "control: the six named docs are in the listing"
    assert "docs/adr/README.md" in pages, "control: the ADR index is a page, not a dated record"
    hits = [
        f"{rel}: {c[:120]}"
        # The six named docs are read by the parametrized test above with the same pattern.
        for rel in pages
        if rel not in _PROVISIONING_DOCS
        # Through _doc, the reader every prose check in this file uses: this is a claim about
        # pages, not about source, so it is not a source probe.
        for c in _clauses(_doc(rel))
        if SIGN_IN_CLAIM.search(c)
    ]
    assert not hits, f"a shipped page says nobody can sign in again: {hits}"


def test_the_thirteenth_sweep_second_round_probes_reply_logging_and_opt_in() -> None:
    """The code facts the thirteenth sweep's second round states: the synchronous reply is built,
    the forwarded log copy passes the same filters as stdout, and API mTLS and log forwarding act
    only once configured, with forwarding required at serve under enforce."""
    from messagefoundry import logging_setup
    from messagefoundry.config import settings as settings_module
    from messagefoundry.pipeline import wiring_runner

    # 1. The synchronous captured reply (ADR 0154 increment B).
    assert {"reply_from", "reply_timeout"} <= set(inspect.signature(Http).parameters)
    assert callable(wiring_runner.check_http_sync_reply)

    # 1b. What the blocked turn answers (ADR 0154 D5). A reply captured as anything but accepted or
    #     no-reply resolves `rejected`, and `rejected` is answered 502 WITH the partner's body. Only
    #     a dead or cancelled delivery row resolves `failed`, which is answered 502 with fixed JSON.
    from messagefoundry.pipeline import sync_reply
    from messagefoundry.store.store import OutboxStatus
    from messagefoundry.transports import rest, soap
    from messagefoundry.transports.base import InboundReply, ReplyOutcome
    from messagefoundry.transports.http_listener import HttpSource

    partner = "<soap:Fault>the partner's own words</soap:Fault>"
    listener: Any = SimpleNamespace(reply_on_empty="204", reply_on_timeout="504")
    rejected = InboundReply(outcome=ReplyOutcome.REJECTED, body=partner)
    assert HttpSource._reply_to_wire(listener, rejected, "m1") == (502, partner, None), (
        "a captured rejection is no longer answered 502 with the partner's body: re-derive the "
        "intake caveat in docs/DEPLOYMENT.md"
    )
    status, fixed, _ = HttpSource._reply_to_wire(
        listener, InboundReply(outcome=ReplyOutcome.FAILED), "m1"
    )
    assert (status, "delivery_failed" in fixed, "partner" in fixed) == (502, True, False)
    assert {OutboxStatus.DEAD.value} <= sync_reply._TERMINAL_ROW_STATES

    async def committed(outcome: str) -> InboundReply:
        async def correlate_response(message_id: str) -> list[SimpleNamespace]:
            return [
                SimpleNamespace(
                    kind="response",
                    destination_name="OB",
                    response_seq=1,
                    body=partner,
                    outcome=outcome,
                    headers={},
                )
            ]

        store: Any = SimpleNamespace(correlate_response=correlate_response)
        resolver = sync_reply.SyncReplyResolverImpl(
            store, typing.cast(Any, None), destination="OB", timeout=1.0, content_type="text/xml"
        )
        return await resolver._read_committed_reply("m1", 1, 0)

    for outcome in ("rejected", "unparseable"):
        reply = asyncio.run(committed(outcome))
        assert (reply.outcome, reply.body) == (ReplyOutcome.REJECTED, partner), outcome
    assert asyncio.run(committed("accepted")).outcome is ReplyOutcome.REPLY
    # The caveat's example and its "most": a capturing SOAP send returns a 2xx <Fault> as a
    # rejected reply, and REST retries exactly two 4xx statuses and dead-letters the rest.
    # Read from the code, not the text: some DeliveryResponse(...) call in send passes the literal
    # outcome="rejected", so a comment or docstring naming it cannot keep this green.
    send_tree = ast.parse(textwrap.dedent(inspect.getsource(soap.SoapDestination.send)))
    assert any(
        isinstance(n, ast.Call)
        and ast.unparse(n.func).split(".")[-1] == "DeliveryResponse"
        and any(
            kw.arg == "outcome"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value == "rejected"
            for kw in n.keywords
        )
        for n in ast.walk(send_tree)
    ), "SoapDestination.send no longer returns a captured <Fault> as a rejected reply"
    retried_4xx = rest._RETRYABLE_4XX
    assert retried_4xx == frozenset({408, 429})

    # 2. Each sink handler the engine builds gets the one filter chain, read per handler: every name
    #    bound to a handler constructor is passed to `_install_phi_filters` in the same function.
    sinks = {"_ForwardQueueHandler", "GuardedStreamHandler", "GuardedFileHandler", "StreamHandler"}
    tree = ast.parse(textwrap.dedent(inspect.getsource(logging_setup)))
    built: list[tuple[str, str]] = []
    filtered: set[tuple[str, str]] = set()
    for f in ast.walk(tree):
        if not isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for n in ast.walk(f):
            if (
                isinstance(n, ast.Assign)
                and isinstance(n.value, ast.Call)
                and ast.unparse(n.value.func).split(".")[-1] in sinks
            ):
                built += [(f.name, t.id) for t in n.targets if isinstance(t, ast.Name)]
            if isinstance(n, ast.Call) and ast.unparse(n.func) == "_install_phi_filters":
                filtered |= {(f.name, a.id) for a in n.args if isinstance(a, ast.Name)}
    assert len(built) >= 3, f"the forwarder, stdout and file handler builders moved: {built}"
    unfiltered = [b for b in built if b not in filtered]
    assert not unfiltered, f"{unfiltered} build a log sink without the PHI filter chain"

    # 3. Built is not on: no client CA and no collector by default, and serve's forwarding gate
    #    refuses the default configuration.
    assert settings_module.ApiSettings.model_fields["tls_client_ca_file"].default is None
    assert settings_module.LoggingSettings.model_fields["forward_host"].default is None
    assert settings_module.forwarding_gate_refusal(settings_module.LoggingSettings()) is not None


def test_the_thirteenth_sweep_deployment_does_not_call_the_sync_reply_unbuilt() -> None:
    """docs/DEPLOYMENT.md's intake caveat said the synchronous downstream reply was an ADR 0013
    follow-on, not built, respond-with-receipt only. `reply_from` builds it (the probe above), and
    CONNECTIONS.md says it shipped with ADR 0154 increment B."""
    caveat = _deployment_intake_scopes()["caveat"]
    clauses = _clauses(caveat)
    assert len(clauses) >= 5, f"the intake caveat cut into {len(clauses)} clause(s), floor 5"
    unbuilt = [
        c
        for c in clauses
        if re.search(r"synchronous|SOAP|reply", c, re.I)
        and re.search(r"not built|follow-on|receipt only", c, re.I)
    ]
    assert not unbuilt, f"docs/DEPLOYMENT.md calls the synchronous reply unbuilt again: {unbuilt}"
    flat = _flat(caveat)
    assert "`reply_from`" in flat, (
        "the intake caveat must name reply_from, the setting that builds the synchronous reply"
    )
    # ...and must not promise a partner's own body on every answer: a dead-lettered delivery is
    # answered with fixed JSON.
    assert "502" in flat, "the intake caveat must say a partner error reaches the caller as a 502"
    # Nor may it say the reverse, that every 502 is fixed JSON. The caveat said "That holds only
    # when the partner succeeds: a partner error dead-letters and the caller gets a fixed-JSON
    # `502`, not the partner's own body". A reply captured as a rejection is delivered, not
    # dead-lettered, and its 502 carries the partner's body (the probe above).
    blanket = [
        c
        for c in clauses
        if re.search(r"only when the partner succeeds|\ba partner error\b", c, re.I)
        or ("fixed-JSON" in c and not re.search(r"dead-letter", c, re.I))
    ]
    assert not blanket, (
        f"docs/DEPLOYMENT.md says every partner error is answered with fixed JSON again: {blanket}"
    )
    with_body = [
        c
        for c in clauses
        if "`502`" in c and re.search(r"\breject", c, re.I) and "carries the partner's body" in c
    ]
    assert with_body, (
        "the intake caveat must say a reply captured as a rejection comes back as a 502 that "
        "carries the partner's body"
    )


#: The retracted claim, in each phrasing a doc gave it: the forwarded log copy, or the audit rows in
#: it, called PHI-redacted or PHI-free outright. "PHI-redacted audit rows", "(PHI-redacted) audit"
#: and "PHI-redacted metadata" are the phrasings the first pattern missed. "PHI-redaction filters"
#: does not match: naming the filters is true, and calling their output PHI-redacted is the claim.
_FORWARDED_PHI_FREE = re.compile(
    r"PHI-(?:redacted|free)\)? (?:stream|copy|audit|metadata|rows?|logs?|evidence)"
    r"|redacted (?:stream|copy)"
    r"|(?:copy|stream|rows?|audit) (?:is|are) PHI-(?:redacted|free)",
    re.IGNORECASE,
)

#: A clause about the off-box copy, under the names the docs give it.
_OFF_BOX_COPY = re.compile(r"forward|collector|off-box|\bSIEM\b|syslog", re.IGNORECASE)


@pytest.mark.parametrize(
    ("name", "floor", "subject_floor"),
    [
        ("docs/EARLY-ADOPTER-GUIDE.md", 300, 5),
        ("docs/PHI.md", 1000, 30),
        ("docs/DEPLOYMENT.md", 300, 8),
        ("docs/CONFIGURATION.md", 2000, 30),
        ("docs/SECURITY.md", 2000, 25),
        ("docs/CONTAINER-EXPOSURE-EVALUATION.md", 150, 6),
    ],
)
def test_the_thirteenth_sweep_no_doc_calls_the_forwarded_copy_phi_free(
    name: str, floor: int, subject_floor: int
) -> None:
    """docs/EARLY-ADOPTER-GUIDE.md told the reader not to copy the potential-PHI log files off-box
    because forwarding sends "a PHI-redacted stream" instead, and docs/PHI.md's forwarder row said
    "the forwarded copy is PHI-redacted". The forwarded copy passes the same best-effort filters as
    stdout (the probe above), and docs/PHI.md grades the log files and the spool both "Possibly".

    That correction left the same claim standing as "PHI-redacted audit rows", "(PHI-redacted)
    audit" and "PHI-redacted metadata", here and in four more documents. The audit tee scrubs only
    HL7-shaped spans out of a row's ``detail`` (the probe above), so a forwarded audit row is no
    more PHI-free than a forwarded log line."""
    clauses = _clauses(_doc(name))
    assert len(clauses) >= floor, f"{name} cut into {len(clauses)} clause(s), floor {floor}"
    forwarded = [c for c in clauses if _OFF_BOX_COPY.search(c)]
    assert len(forwarded) >= subject_floor, (
        f"{name} has {len(forwarded)} clause(s) about the off-box copy, floor {subject_floor}: "
        "this check reads too little to clear it"
    )
    # No exemption for a clause that also says "best-effort" somewhere: "the copy is PHI-free once
    # the best-effort filters have run" is the retracted claim with one word added.
    phi_free = [c for c in forwarded if _FORWARDED_PHI_FREE.search(c)]
    assert not phi_free, f"{name} presents the forwarded log copy as PHI-free again: {phi_free}"
    if name == "docs/EARLY-ADOPTER-GUIDE.md":
        assert any("collector" in c and "potential PHI" in c for c in forwarded), (
            "the guide must say the collector's copy is potential PHI too"
        )


def test_the_thirteenth_sweep_phi_says_built_is_not_on() -> None:
    """docs/PHI.md said mTLS, revocation and off-box logs are "built into the engine" with nothing
    on what turns them on, and sent the reader to section 11 for `forward_*`, which section 7
    documents.

    That paragraph links to the security controls table now (vault BACKLOG #2970), so the table's
    rows carry what turns each control on. A PHI.md paragraph that calls the controls built again
    must carry the same three settings, as it had to before."""
    turned_on_by = (
        "`[api].tls_client_ca_file`",
        "`[logging].forward_host`",
        "`[logging].forward_tls_crl_file`",
    )
    rows = " | ".join(
        cell
        for label in (r"^mTLS\b", r"revocation", r"Off-box log")
        for cell in _security_row(label)
    )
    for token in turned_on_by:
        assert token in rows, (
            f"the security controls table's mTLS, revocation and forwarding rows must name {token}: "
            "built is not the same as on."
        )
    doc = _doc("docs/PHI.md")
    off_loopback = [_flat(p) for p in _phi_off_loopback_paragraphs()]
    assert off_loopback, "docs/PHI.md no longer has its off-loopback controls paragraph"
    paragraphs = [
        *off_loopback,
        *(
            _flat(p)
            for p in re.split(r"\n\s*\n", doc)
            if "built into the engine" in _flat(p) and "mTLS" in p and "off-box" in p
        ),
    ]
    for p in paragraphs:
        # Either the paragraph links to the table, or it states the controls and names what turns
        # each one on. The retired paragraph did neither.
        if (
            f"EARLY-ADOPTER-GUIDE.md{_SECURITY_TABLE_ANCHOR}" not in p
            or "built into the engine" in p
        ):
            for token in turned_on_by:
                assert token in p, f"docs/PHI.md's built-controls paragraph must name {token}"
        # The paragraph's own "documented per deployment" pointer names no `forward_*`, so the
        # clause scan below does not read it (vault BACKLOG #2993, item 3).
        # "§11" alone, or at a sentence end. A citation such as "ASVS §11.7" is not the pointer.
        assert not re.search(r"§11(?!\.?\d)|#11-hardening", p), (
            "docs/PHI.md's built-controls paragraph sends the reader to section 11, the roadmap, "
            "again. DEPLOYMENT.md documents each control, and section 7 documents forwarding."
        )
    clauses = _clauses(doc)
    assert len(clauses) >= 1000, f"docs/PHI.md cut into {len(clauses)} clause(s), floor 1000"
    # _clauses strips emphasis asterisks, so `forward_*` reads as `forward_` here.
    forward_rows = [c for c in clauses if "`[logging].forward_`" in c]
    assert forward_rows, "docs/PHI.md names [logging].forward_* nowhere, so this reads nothing"
    misdirected = [c for c in forward_rows if re.search(r"§11|#11-hardening", c)]
    assert not misdirected, f"docs/PHI.md sends forward_* to section 11 again: {misdirected}"


def test_the_enrolment_legs_ask_the_directory_and_the_doc_says_so() -> None:
    """BACKLOG #3061. The passkey row said registering a passkey marks the factor "and the engine
    does not ask the directory there", which was true until both enrolment legs gained the check
    the two second-factor legs share. This pins the calls, refuses the old sentence, and asks the
    rows and the step-up paragraph for the new citation. The behaviour (refused before the step,
    the recovery codes, the challenge and the stored passkey, nothing charged) is pinned in
    ``tests/test_enrolment_directory_recheck.py``, not by this AST read."""
    for name in ("confirm_mfa_enrollment", "finish_webauthn_registration"):
        assert _called(_service_func(name), "_directory_vouches_for_factor"), (
            f"{name} no longer asks the directory; the pathway rows and the step-up section say it "
            "does (BACKLOG #3061)."
        )
    text = " ".join(_doc_text().split())
    assert "and the engine does not ask the directory there" not in text, (
        "docs/SECURITY.md says passkey registration does not ask the directory again; it does."
    )
    recency = next(
        (
            t
            for t in _tables(_doc_text())
            if t[0][:2] == ["Leg", "What reaches the engine about strength or recency"]
        ),
        None,
    )
    assert recency is not None, "docs/SECURITY.md lost the recency-and-strength table"
    rows = {r[0]: " ".join(r) for r in recency[1:]}
    for leg, method in (
        ("**Engine TOTP or recovery code**", "`AuthService.confirm_mfa_enrollment`"),
        ("**WebAuthn passkey**", "`AuthService.finish_webauthn_registration`"),
    ):
        assert leg in rows, f"the recency table lost its {leg} row"
        assert "BACKLOG #3061" in rows[leg] and method in rows[leg], (
            f"the {leg} row must cite BACKLOG #3061 and name {method}"
        )
    paragraph = next(
        (
            " ".join(p.split())
            for p in re.split(r"\n\s*\n", _doc_text())
            if p.startswith("**The two enrolment legs ask the same question")
        ),
        None,
    )
    assert paragraph is not None, "the step-up section lost the enrolment legs' directory paragraph"
    for token in (
        "`auth.mfa_failed`",
        "`auth.webauthn_failed`",
        "`reason=directory_unconfirmed`",
        "`phase=enroll`",
        "mints no recovery codes",
        "stores no passkey",
        "ceremony in flight",
    ):
        assert token in paragraph, f"the enrolment legs' directory paragraph must name {token}"


def test_the_passkey_leg_asks_the_directory_and_the_doc_says_so() -> None:
    """BACKLOG #2239. The step-up section said "the passkey leg does not ask the directory", which
    was true until ``finish_webauthn_assertion`` gained the same directory check ``verify_mfa`` has
    (#2023). This pins the call, then refuses the old sentence and asks for the new citation. The
    behaviour (asked only after the assertion verifies, before the sign count moves, nothing
    charged) is pinned in
    ``tests/test_passkey_directory_recheck.py``, not by this AST read."""
    assertion = _service_func("finish_webauthn_assertion")
    helper = _service_func("_directory_vouches_for_factor")
    assert _called(assertion, "_directory_vouches_for_factor") and _called(
        helper, "_directory_step_up_refusal"
    ), (
        "finish_webauthn_assertion no longer asks the directory; the step-up section and the "
        "passkey row say it does (BACKLOG #2239)."
    )
    # Since BACKLOG #3068 the branch is the shared helper's: the leg reads no provider itself.
    provider_reads = sum(
        _provider_reads(fn) for fn in (assertion, helper, _service_func("_factor_holder_current"))
    )
    assert provider_reads == 1, (
        f"finish_webauthn_assertion and its two helpers branch on the provider {provider_reads} "
        "times; the lockout paragraph says each second-factor leg has ONE provider branch, the "
        "directory check."
    )
    text = " ".join(_doc_text().split())
    assert "the passkey leg does not ask the directory" not in text, (
        "docs/SECURITY.md says the passkey leg does not ask the directory again; it does (#2239)."
    )
    assert "BACKLOG #2239" in _section(), (
        "the pathway section no longer names the passkey leg's provider branch (BACKLOG #2239)."
    )
    paragraph = next(
        (
            " ".join(p.split())
            for p in re.split(r"\n\s*\n", _doc_text())
            if p.startswith("**The passkey leg asks the same question")
        ),
        None,
    )
    assert paragraph is not None, "the step-up section lost the passkey leg's directory paragraph"
    for token in (
        "`auth.webauthn_failed`",
        "`reason=directory_unconfirmed`",
        "only once the assertion has verified",
        "ceremony back in flight",
    ):
        assert token in paragraph, f"the passkey leg's directory paragraph must name {token}"


def test_the_stray_passkey_guidance_sends_the_user_to_the_list_before_deleting() -> None:
    """BACKLOG #3810 finding 4: a failed passkey finish does not prove the passkey was not stored
    (the paragraph read here says how). RED when SECURITY.md says again that such a passkey is not
    stored, which would lead a user to delete a registered factor, or stops sending the user to the
    account's list first."""
    block = _flat(_doc_text())
    start = block.index("**A refused registration can leave a passkey on the authenticator")
    para = block[start : block.index("Mechanics:", start)]
    assert "That passkey is not stored" not in para
    assert "**A failed finish does not prove the passkey was not stored.**" in para
    assert "check the account's Passkeys list first" in para
    assert (
        "A passkey listed there is registered, and the user keeps it on the authenticator." in para
    )
    assert "a user who cannot tell which is which keeps it" in para
