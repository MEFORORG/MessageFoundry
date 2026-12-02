# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""WP-L3-01 (ASVS 1.3.12, 1.5.3): static guards so the ReDoS posture and the single-parser-per-type
invariants can't silently regress.

* **No catastrophic regex.** No regex pattern reaching ``re.*`` in the walked packages uses a nested
  *unbounded* quantifier (the ``(a+)+`` / ``(\\d*)*`` shape that backtracks exponentially). Inbound
  HL7/X12 is size-capped *before* any regex runs (``peek.py`` / ``validate.py`` / ``x12/peek.py``) —
  **and, since ASVS 1.3.3, the value a regex actually sees is bounded too**: ``peek.py``'s aggregate
  escape-expansion budget (``enforce_expansion_budget``, backed by
  ``_builtin_hl7.escape_expansion_estimate``) rejects a message before parsing when its HL7 escapes
  could expand by more than a **fixed** 16 MiB (``DEFAULT_MAX_MESSAGE_BYTES``, whatever the
  connection's ``max_message_bytes``). Before that budget, the raw cap bounded the *raw* while an
  unescaped leaf could still grow ~256x, so a pattern ran over a value orders of magnitude larger
  than the cap suggested. Routing patterns come from the trusted code-first Handler author — but a
  planted catastrophic pattern would still be a latent CPU-DoS, so the shape is forbidden outright.
* **No unrecorded many-starts regex.** A resolved pattern of the quadratic shape of BACKLOG #4036
  (``<[^>]+>``) reds the build unless :data:`_MANY_STARTS_FULLMATCH_ONLY` records it. What the
  matcher reads, and what it does not, is in the comment above :data:`_MANY_STARTS_BOUND`.
* **One parser per type.** stdlib ``json`` is the sole JSON parser and ``urllib.parse.urlsplit`` the
  sole URL parser, so an SSRF/egress host check can never disagree with the request it guards about a
  URL's host. Importing an alternate JSON parser (orjson/ujson/...) or the inconsistent ``urlparse``
  is forbidden. **XML has four parsers** (defusedxml, ``xml.sax``, lxml, xmlschema), each hardened at
  its own construction site, so a new XML parse surface reached via any **statically imported** parser
  module in the walked packages is a build failure until it is added to
  :data:`_XML_PARSER_ALLOWLIST` with a recorded rationale — and
  ``tests/test_xml_parser_consistency.py`` holds the four to one hostile corpus.

**What the scanners cannot see** (stated so the guard is not read as more than it is):

* **Patterns the ReDoS scanner cannot resolve.** :data:`_UNSCANNABLE_RE_PATTERNS` is the checked-in
  set of every ``re.*`` call in the walked roots whose pattern argument does not resolve statically —
  pinned **as the expressions**, so both a new blind spot and a *changed* one red the build. (1) A
  pattern *composed at runtime* — ``re.escape``/``'|'.join(...)`` interpolation in
  ``config/impact.py``, ``logging_setup.py`` and ``parsing/_builtin_hl7.py``. (2) A pattern passed
  through a *wrapper parameter*. Of the two wrappers, only ``messagefoundry/parsing/consistency.py``'s
  ``matches(msg, path, pattern)`` is genuinely uncovered, and deliberately: its pattern is
  author-supplied and outside the target of evaluation per
  ``docs/security/HANDLER-CODE-SHARED-RESPONSIBILITY.md``. ``messagefoundry_webconsole/_auth.py``'s
  ``register_ui_action(pattern, …)`` is read **at its call sites** via :data:`_PATTERN_WRAPPERS`, so
  all 25 console route patterns are scanned; only its own ``re.compile(pattern)`` is unresolvable, by
  construction. None of the five is a catastrophic shape by inspection. A constant **imported from
  another module** would land in the same set: the scan is per-file, so it resolves module-,
  function- and class-scope constants and string collections in the file it is reading, and
  crosses an import only through an absolute ``from <module> import NAME`` of a module named in
  :data:`_IMPORTED_CONSTANT_MODULES`, whose string attributes it reads from the module itself.
* **Catastrophic shapes the matcher does not model.** It detects an unbounded quantifier (``+``,
  ``*``, ``{n,}``) applied to a group that contains an unbounded quantifier at **any** nesting depth.
  It does **not** detect overlapping alternation (``(a|a)*``), nor a catastrophic interaction spread
  across two *sibling* groups (``\\d+\\s*\\d+…`` styles), nor anything about the *input* a pattern is
  applied to. Those are **not** mitigated by the bounded-input precondition above: catastrophic
  backtracking is exponential in the length of the matched prefix and detonates on inputs of tens of
  characters, so no size or expansion cap bounds it. They are the accepted residual on ASVS 1.3.12
  (residual 4 of the current L3 assessment under ``docs/security/``, which is deny-listed from the
  public mirror and so is not named here), and they are the reason the shapes this matcher *can* see
  are forbidden outright rather than merely reviewed.
* **Parsers the single-parser clauses cannot see.** The JSON/URL/XML clauses match *statically
  imported* module names against a fixed set, so a parser pulled in dynamically
  (``importlib.import_module("lxml.etree")``, ``__import__``) is invisible, as is any parser module
  outside :data:`_XML_PARSER_MODULES`. The one *import-free* route that exists in this tree —
  ``parsing/xml/_deps.py``'s lazy loaders — is covered by its own clause
  (:data:`_XML_DEPS_CONSUMERS`) rather than left to the module-name matcher. Separately,
  ``transports/soap.py`` triages SOAP faults with regexes and ``str.find`` over the XML response
  body. Its fault-code patterns include at least ``_FAULTCODE_RE``/``_CODEVALUE_RE`` and, for the
  SOAP 1.2 ``Code``, ``_CODE_RE``/``_CODE_END_RE``, which soap.py describes; only a faultcode or
  Value match reaches ``_code_text``. ``_FAULTCODE_RE``/``_CODEVALUE_RE`` each match a ``<``, optional
  whitespace, an optional prefix of word characters, dots and hyphens ending in ``:``, and the name
  ``faultcode`` or ``Value`` in any case with no word character after it. So they also match a
  longer name that goes on with at least ``.``, ``-`` or ``:``, such as ``<faultcode.detail>`` or
  ``<Value-x>``.
  ``_code_text`` takes the text from the next ``>`` after a match to the next ``</``. Which match,
  inside the Fault ``_FAULT_RE`` matched, and when the code is empty instead, its docstring and
  ``_fault_code``'s say. That is an ad-hoc same-type extraction, deliberately out of the clause's scope, as are at least
  ``_FAULT_RE``, ``_WSSE_FAULT_RE``, ``_SENDER_RE`` and ``_RECEIVER_RE``. The fault-code text drives
  at least retry versus dead-letter.
"""

from __future__ import annotations

import ast
import functools
import importlib.util
import re
import re._constants as sre_constants
import re._parser as sre_parser
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

# --- the walked roots (pinned identical with the ASVS 11.1.3 crypto-discovery gate) --------------
#
# One registry with PER-CLAUSE root tuples — deliberately not one flat list, so the two items that
# share this edit cannot silently diverge and the differences are recorded rather than rediscovered:
#
# * ``_SOURCE_ROOTS`` — messagefoundry/ + messagefoundry_webconsole/ + messagefoundry_toolkit/ +
#   harness/ + tee/, the first-party Python the ReDoS and single-parser clauses walk. The toolkit
#   joined before any code moved into it (ADR 0201 section 4): code that leaves messagefoundry/ must
#   not leave these clauses, and ``corepoint_import`` parses untrusted Corepoint XML there since slice 4.
#   ``tee/`` belongs here on the same footing as the rest: it parses untrusted HL7 off the wire (``tee/mllp.py``'s segment split over
#   decoded MLLP frames, ``tee/anon/*`` over message fields), which is exactly the class these clauses
#   score. Measured before adding: zero nested-quantifier offenders, zero unscannable patterns, no
#   alternate JSON/URL/XML parser — so the coverage is free.
# * ``_CRYPTO_ROOTS`` — those five plus ``scripts/``, the target of evaluation for the ASVS 11.1.3
#   cryptographic-discovery gate. Unchanged as a TUPLE (tee/ simply moved into the shared prefix):
#   ``harness/`` and ``scripts/`` carry no crypto call site today and are walked pre-emptively, so a
#   new one cannot appear outside the inventory — which ``test_crypto_roots_carry_no_unrecorded_call_site``
#   below is what makes true (it runs the gate's own discover() over EVERY root in this tuple; the
#   shipped ``crypto_inventory_check.py`` CLI still defaults to messagefoundry/ alone, and widening it
#   is BACKLOG #282's edit — this tuple is the pin it consumes).
# * ``_XML_ROOTS`` — every root above. The XML clause is a pure IMPORT matcher, so the false positive
#   that keeps ``scripts/`` out of the ReDoS clause has no bearing on it and there is no reason to
#   leave a root unwalked for XML.
#
# ``ide/`` is in none of them because it is TypeScript — it contains zero ``.py`` files, so these
# Python-AST clauses have nothing to read there. That is a fact about the LANGUAGE, not a finding that
# ``ide/`` is free of the things these clauses look for: it ships first-party crypto in TypeScript
# (``ide/src/cspNonce.ts`` draws CSPRNG bytes from ``node:crypto``; ``ide/src/engineClient.ts`` pins a
# TLS floor and suite list), none of which any Python walker can see. The crypto gate's non-Python arms read them
# instead: randomness under the required run (BACKLOG #1172), every operation class under
# ``--non-python-operations`` in its own ``crypto-operations`` job in ci.yml (BACKLOG #1164).
# This comment previously stated the exclusion as a property of the tree and that was the wrong fact.
#
# ``scripts/`` is walked by neither the ReDoS nor the single-JSON/URL-parser clause: it is
# build/release tooling not reachable from untrusted input, and the retired release-sync checker
# carries a release-version parser (``(\d+(?:\.\d+)*)(.*)$``) that matches the nested-quantifier shape
# while backtracking linearly. The scanner has no suppression mechanism, so walking it there would red
# the build on a measured false positive instead of finding a real defect.
#
# ``tests/`` is walked by no clause, for three MEASURED reasons (each verified by running the clause
# over the tree, not assumed): (a) ``tests/test_secret_rotation_inventory.py`` carries
# ``\bMEFOR_[A-Z0-9]+(?:_[A-Z0-9]+)*\b`` — nested-quantifier-SHAPED but linearly backtracking, the same
# false-positive class as scripts/; (b) ``tests/test_auth_oidc.py`` makes a genuine
# ``urllib.parse.urlparse`` call (asserting on a redirect URL) that the single-URL-parser clause would
# flag; (c) ``test_payload_agnostic_ingress.py``, ``test_soap_body_secrets.py`` and
# ``test_xml_parser_consistency.py`` import XML parsers directly and would red the XML allowlist. Note
# what is NOT a reason: THIS file's planted catastrophic patterns are string constants handed to
# ``find_nested_quantifiers``, never to an ``re.*`` call, so the ReDoS clause resolves nothing here and
# would not fire on it — that rationale was measured false and removed.
_REPO = Path(__file__).resolve().parent.parent
_PKG = _REPO / "messagefoundry"
_SOURCE_ROOTS = (
    _PKG,
    _REPO / "messagefoundry_webconsole",
    _REPO / "messagefoundry_toolkit",
    _REPO / "harness",
    _REPO / "tee",
)
_CRYPTO_ROOTS = (*_SOURCE_ROOTS, _REPO / "scripts")
_XML_ROOTS = _CRYPTO_ROOTS
_CRYPTO_GATE = _REPO / "scripts" / "security" / "crypto_inventory_check.py"

# A greedy *unbounded* quantifier inside a group that is itself greedy-unbounded-quantified — the
# classic catastrophic-backtracking shape: (a+)+, (a*)*, (\d+)*, (a{1,}){1,}, ((a+)x)+.
#
# This is a small hand-rolled scanner rather than a regex-over-regexes, because the regex form was
# wrong in two families that are just as catastrophic and just as statically visible:
#
# * BRACE quantifiers. `{n,}` with no upper bound is semantically identical to `+`/`*`, so
#   `(a{1,}){1,}`, `(a+){1,}` and `(a{2,})+` all backtrack exponentially — and a `[+*]`-only matcher
#   saw none of them. `{n}` and `{n,m}` are bounded and correctly ignored.
# * NESTED groups. The old form fenced the group body with `[^()]*`, so ANY group containing
#   parentheses was invisible: `((a+)x)+` and `((\d+)|x)+` both passed. Tracking the group stack
#   removes the fence entirely.
#
# Possessive (`*+`, `{1,}+`) and lazy (`*?`, `{1,}?`) suffixes are the ReDoS *mitigation*, not the
# shape, and are excluded — e.g. redaction.py's `*+`. Escapes (`\(`) and character classes (`[({]`)
# are skipped so a literal paren or brace is never read as structure. Applied to actual regex literals
# (re.* call args) only, so docstring prose like "(+ SOAPAction) +" and arithmetic like `(a + b) * c`
# are never misread as a regex.
#
# Measured before shipping: over every resolved pattern in every walked root (99 of them, including
# the 25 console route patterns the wrapper table below newly resolves), the stricter matcher finds
# exactly the same offender set as the old one — empty. So this is added coverage, not a re-baseline.
_UNBOUNDED_BRACE = re.compile(r"\{\d*(,(\d+)?)?\}")


def _quantifier_at(pattern: str, i: int) -> tuple[bool, int] | None:
    """``(is_unbounded, end_index)`` for a quantifier token at ``i``, or ``None`` if there is none."""
    if i >= len(pattern):
        return None
    char = pattern[i]
    if char in "+*":
        end = i + 1
        if end < len(pattern) and pattern[end] in "+?":
            return (False, end + 1)  # possessive / lazy: the mitigation, not the shape
        return (True, end)
    if char == "?":  # `?` quantifier, or the marker in `(?:`/`(?<!` — bounded either way
        end = i + 1
        return (False, end + 1 if end < len(pattern) and pattern[end] in "+?" else end)
    if char == "{":
        match = _UNBOUNDED_BRACE.match(pattern, i)
        if match is None:
            return None  # a literal brace, not a quantifier
        end = match.end()
        if end < len(pattern) and pattern[end] in "+?":
            return (False, end + 1)
        # `{n,}` (a comma with nothing after it) is unbounded; `{n}` and `{n,m}` are not.
        return (match.group(1) is not None and match.group(2) is None, end)
    return None


def _pattern_structure(pattern: str) -> tuple[list[tuple[int, int]], list[int]]:
    """``(group (open, close) index pairs, indices of unbounded quantifiers)`` for ``pattern``."""
    groups: list[tuple[int, int]] = []
    unbounded: list[int] = []
    stack: list[int] = []
    i = 0
    in_class = False
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":  # an escaped char is data, never structure
            i += 2
            continue
        if in_class:
            in_class = char != "]"
            i += 1
            continue
        if char == "[":
            in_class = True
        elif char == "(":
            stack.append(i)
        elif char == ")":
            if stack:
                groups.append((stack.pop(), i))
        else:
            quantifier = _quantifier_at(pattern, i)
            if quantifier is not None:
                if quantifier[0]:
                    unbounded.append(i)
                i = quantifier[1]
                continue
        i += 1
    return groups, unbounded


def _has_nested_quantifier(pattern: str) -> bool:
    """True if ``pattern`` unbounded-quantifies a group that itself contains an unbounded quantifier."""
    groups, unbounded = _pattern_structure(pattern)
    for open_i, close_i in groups:
        after = close_i + 1
        while after < len(pattern) and pattern[after].isspace():  # re.VERBOSE spacing
            after += 1
        quantifier = _quantifier_at(pattern, after)
        # `any(...)`: an unbounded quantifier at ANY nesting depth inside the group counts, which is
        # what the old `[^()]*` group fence could not express.
        if (
            quantifier is not None
            and quantifier[0]
            and any(open_i < pos < close_i for pos in unbounded)
        ):
            return True
    return False


# The re module functions whose first positional argument is a regex pattern. ``prefixmatch`` is
# CPython 3.15's new name for ``match``; on 3.14 no call can name it, so listing it costs nothing.
_RE_FUNCS = frozenset(
    {
        "compile",
        "match",
        "prefixmatch",
        "search",
        "fullmatch",
        "findall",
        "finditer",
        "sub",
        "subn",
        "split",
    }
)

#: First-party functions that COMPILE a pattern handed to them, mapped to the positional index of
#: that pattern — read exactly like an ``re.*`` call, at the CALL SITE.
#:
#: Without this the widened walk was vacuous for ``messagefoundry_webconsole/``: the scanner resolved
#: ZERO patterns anywhere in that package, because its entire regex inventory is the 25 route patterns
#: passed to ``register_ui_action(...)``, which ``_auth.py`` compiles and then ``fullmatch``es against
#: the attacker-supplied ``next`` path (``is_safe_ui_action`` / ``lookup_ui_action`` /
#: ``is_unlock_action``). The console's untrusted-facing patterns had gone from "not walked" to
#: "walked, unresolvable, pinned" — a reclassification, not coverage. All 25 arguments are static
#: string literals inside the walked tree, so this was a scanner choice, never a static-analysis limit.
#:
#: ``parsing/consistency.py``'s ``matches(msg, path, pattern)`` is deliberately NOT here: its pattern
#: is supplied by the code-first Handler author and is outside the target of evaluation per
#: ``docs/security/HANDLER-CODE-SHARED-RESPONSIBILITY.md``. That is the one wrapper blind spot the
#: owner scoping decision already accepts, and it stays recorded below rather than silently covered.
_PATTERN_WRAPPERS = {"register_ui_action": 0}


def _assign_targets(node: ast.AST) -> tuple[ast.Name, ast.expr] | None:
    """``(name, value)`` for a single-target ``NAME = value`` / ``NAME: T = value``, else ``None``."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target: ast.expr = node.targets[0]
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        target = node.target
    else:
        return None
    value = node.value
    if not isinstance(target, ast.Name) or value is None:
        return None
    return target, value


#: First-party modules whose string constants the scan reads across a ``from <module> import``.
#: ``support/redact.py`` imports the masked tails (``_BEARER_TAILS``, ``_KV_TAILS``,
#: ``_MEFOR_TAILS``) and ``_BYTES_PROBE`` from ``secretscrub`` and splices them into four of its
#: patterns (BACKLOG #5546 to #5548). Read per file, those four did not resolve, so a greedy nested
#: quantifier added to a tail would have passed the scan there. Some tails are built at import time
#: (``_NO_LABEL_BEFORE`` is a ``"".join`` over the label words), so no static reading of
#: ``secretscrub.py`` resolves them: the scan reads each imported name's value from the imported
#: module instead, which is the value the importing module splices. Only a ``str`` value is read;
#: anything else stays unresolved. A module is named here rather than every first-party module,
#: so that the scan imports nothing it was not told to and the pin reads the same on every
#: platform.
_IMPORTED_CONSTANT_MODULES = frozenset({"messagefoundry.secretscrub"})


def _imported_constants(tree: ast.Module) -> tuple[dict[str, str], set[str]]:
    """``({local name: value}, shadowed)`` for what a file imports from
    :data:`_IMPORTED_CONSTANT_MODULES` by an absolute ``from <module> import``.

    The first holds each ``str`` imported that way. ``shadowed`` holds each name imported that way
    that the file also binds some other way, or whose value is not a ``str``; :func:`_string_constants`
    never maps such a name, so a pattern it composes into stays unresolved and pinned rather than
    being scanned as the imported text or as the other binding's literal. The collection, iteration
    and bytes maps do not read ``shadowed``: a shadowed name also bound to a literal list, a bytes
    literal or a loop over a table still resolves to that binding there. Other bindings seen
    are at least: a store, augmented-assign or ``del`` target, a parameter, a ``def`` or ``class``
    name, a type parameter, an ``except ... as`` name, a ``match`` capture, another import, and any
    attribute sharing the name, since :func:`_static_str` reads ``obj.NAME`` loosely as ``NAME``.
    Not seen: at least a name a star import binds, and dynamic bindings such as ``globals()``
    writes.
    """
    values: dict[str, str] = {}
    listed: set[str] = set()
    seen: set[str] = set()
    bound: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bound.add(node.id)
        elif isinstance(node, ast.Attribute):
            bound.add(node.attr)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.TypeVar,
                ast.ParamSpec,
                ast.TypeVarTuple,
            ),
        ):
            bound.add(node.name)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            if node.name:
                bound.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest:
                bound.add(node.rest)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imported = (
                importlib.import_module(node.module)
                if isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module in _IMPORTED_CONSTANT_MODULES
                else None
            )
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if imported is None:
                    bound.add(local)
                    continue
                value = getattr(imported, alias.name, None)
                if local in seen or not isinstance(value, str):
                    bound.add(local)
                seen.add(local)
                listed.add(local)
                if isinstance(value, str):
                    values[local] = value
    shadowed = listed & bound
    return {k: v for k, v in values.items() if k not in shadowed}, shadowed


def _string_constants(tree: ast.Module) -> dict[str, str]:
    """Pass 1: ``NAME = "literal"`` string constants **in every scope** (composed ones included).

    Not just ``tree.body``: a pattern hoisted to a *function-local* constant or a *class attribute* is
    exactly as invisible to an inline-literal scanner as a module-level one, and dropping it silently
    is how a catastrophic pattern would pass. A name bound to two different literals in the same file
    is discarded as ambiguous rather than resolved to whichever won — reporting the wrong literal
    would be a fabricated finding. The map starts from :func:`_imported_constants`, and a name it
    reports shadowed never enters the map.
    """
    names, shadowed = _imported_constants(tree)
    ambiguous: set[str] = set()
    for node in ast.walk(tree):
        assignment = _assign_targets(node)
        if assignment is None:
            continue
        target, value = assignment
        if target.id in shadowed:
            continue
        resolved = _static_str(value, names)
        if resolved is None:
            continue
        if names.get(target.id, resolved) != resolved:
            ambiguous.add(target.id)
        names[target.id] = resolved
    for name in ambiguous:
        names.pop(name, None)
    return names


def _string_collections(tree: ast.Module) -> dict[str, tuple[str, ...]]:
    """``NAME = [...]`` / ``(...)`` / ``{...}`` tables whose every element (dict: value) is a literal.

    A pattern *table* is a real authoring shape: ``PATTERNS = ["…", "…"]`` then ``re.compile(p)`` in a
    loop, or ``re.compile(PATTERNS["x"])``. Every element is scanned when one of them reaches ``re.*``.
    """
    out: dict[str, tuple[str, ...]] = {}
    for node in ast.walk(tree):
        assignment = _assign_targets(node)
        if assignment is None:
            continue
        target, value = assignment
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            elements: list[ast.expr] = list(value.elts)
        elif isinstance(value, ast.Dict):
            elements = [v for v in value.values if v is not None]
            if len(elements) != len(value.values):  # a ``**other`` splat: contents unknown
                continue
        else:
            continue
        strings = [s for s in (_static_str(e, {}) for e in elements) if s is not None]
        if elements and len(strings) == len(elements):
            out[target.id] = tuple(strings)
    return out


def _iteration_bindings(
    tree: ast.Module, collections: dict[str, tuple[str, ...]]
) -> dict[str, str]:
    """Loop/comprehension variables bound to a known string table -> that table's name."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            continue
        target, iterated = node.target, node.iter
        if (
            isinstance(target, ast.Name)
            and isinstance(iterated, ast.Name)
            and iterated.id in collections
        ):
            out[target.id] = iterated.id
    return out


def _static_str(node: ast.expr, names: dict[str, str]) -> str | None:
    """The string ``node`` evaluates to using only literals and already-known constants.

    Handles the composition shapes that occur in this tree — a bare name, a class-attribute reference,
    ``a + b``, and an f-string interpolating constants — and gives up (``None``) on anything
    runtime-dependent, so a pattern built from a function argument or a ``'|'.join(...)`` is reported
    as unscannable rather than mis-scanned.
    """
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        # ``C.PATTERN`` — the class body's assignment is in the name map under ``PATTERN``. Loose (an
        # unrelated object with a same-named attribute resolves to it too), but it can only ADD a
        # pattern to the scan, never hide one.
        return names.get(node.attr)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_str(node.left, names)
        right = _static_str(node.right, names)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                resolved = _static_str(value.value, names)
                if resolved is None:
                    return None
                parts.append(resolved)
            else:  # pragma: no cover - JoinedStr holds only these two node types
                return None
        return "".join(parts)
    return None


def _static_bytes(node: ast.expr, names: dict[str, str]) -> str | None:
    """A ``bytes`` pattern ``node`` evaluates to, decoded as latin-1 for the shape matcher.

    Latin-1 maps each byte to the code point of the same value, so every quantifier, group and escape
    survives exactly. Without this, a fully static ``re.compile(rb"...")`` over a byte buffer landed in
    the blind-spot pin, which records only what genuinely cannot be resolved (BACKLOG #1595's
    ``_IEA_SEGMENT`` was the first). Kept apart from :func:`_static_str`, with its own name map, on
    purpose: a bytes value interpolated into an f-string is its ``repr`` at runtime, not its text, and
    one name bound to both kinds must not make a str pattern ambiguous and drop it from the scan.
    """
    if isinstance(node, ast.Constant):
        return node.value.decode("latin-1") if isinstance(node.value, bytes) else None
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        return names.get(node.attr)  # loose, like _static_str: it can only ADD a pattern
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_bytes(node.left, names)
        right = _static_bytes(node.right, names)
        return None if left is None or right is None else left + right
    return None


def _bytes_constants(tree: ast.Module) -> dict[str, str]:
    """``NAME = b"literal"`` constants in every scope, decoded; the bytes twin of _string_constants."""
    names: dict[str, str] = {}
    ambiguous: set[str] = set()
    for node in ast.walk(tree):
        assignment = _assign_targets(node)
        if assignment is None:
            continue
        target, value = assignment
        resolved = _static_bytes(value, names)
        if resolved is None:
            continue
        if names.get(target.id, resolved) != resolved:
            ambiguous.add(target.id)
        names[target.id] = resolved
    for name in ambiguous:
        names.pop(name, None)
    return names


def _re_bindings(tree: ast.Module) -> tuple[set[str], set[str]]:
    """``(local names bound to the re MODULE, local names bound to an re FUNCTION)``.

    Resolved per file because ``import re as _re`` and ``from re import compile`` are ordinary Python:
    a matcher hardcoded to the attribute shape ``re.<func>`` walks past both, which is a forward-looking
    hole in a regression gate even when the tree contains no instance today.
    """
    modules: set[str] = set()
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {a.asname or "re" for a in node.names if a.name == "re"}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "re":
            functions |= {a.asname or a.name for a in node.names if a.name in _RE_FUNCS}
    return modules, functions


def _pattern_argument(node: ast.Call, index: int = 0) -> ast.expr | None:
    """The pattern argument of an ``re.*``/wrapper call — positional **or** ``pattern=`` keyword."""
    if len(node.args) > index:
        return node.args[index]
    for keyword in node.keywords:
        if keyword.arg == "pattern":
            return keyword.value
    return None


def _pattern_call_index(node: ast.Call, modules: set[str], functions: set[str]) -> int | None:
    """The positional index of ``node``'s pattern argument, or ``None`` if it takes no pattern."""
    fn = node.func
    if isinstance(fn, ast.Attribute) and fn.attr in _RE_FUNCS:
        return 0 if isinstance(fn.value, ast.Name) and fn.value.id in modules else None
    if isinstance(fn, ast.Name):
        if fn.id in functions:
            return 0
        return _PATTERN_WRAPPERS.get(fn.id)
    return None


def _regex_scan(source: str) -> tuple[list[str], list[str]]:
    """``(resolved patterns, unparsed arguments that could not be resolved)`` for every ``re.*`` call.

    Excludes docstrings/prose/arithmetic — only real ``re.*`` arguments are read. The second element
    is what :data:`_UNSCANNABLE_RE_PATTERNS` pins, so the guard's blind spot is enumerated instead of
    described.
    """
    tree = ast.parse(source)
    names = _string_constants(tree)
    byte_names = _bytes_constants(tree)
    collections = _string_collections(tree)
    iterated = _iteration_bindings(tree, collections)
    modules, functions = _re_bindings(tree)
    resolved: list[str] = []
    unresolved: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        index = _pattern_call_index(node, modules, functions)
        if index is None:
            continue
        argument = _pattern_argument(node, index)
        if argument is None:  # e.g. re.compile(**kwargs): no pattern expression to read at all
            unresolved.append(ast.unparse(node))
            continue
        patterns = _pattern_strings(argument, names, collections, iterated)
        if not patterns:
            as_bytes = _static_bytes(argument, byte_names)
            patterns = [] if as_bytes is None else [as_bytes]
        if patterns:
            resolved.extend(patterns)
        else:
            unresolved.append(ast.unparse(argument))
    return resolved, unresolved


def _pattern_strings(
    node: ast.expr,
    names: dict[str, str],
    collections: dict[str, tuple[str, ...]],
    iterated: dict[str, str],
) -> list[str]:
    """Every string the pattern argument ``node`` can evaluate to (empty = unresolvable)."""
    single = _static_str(node, names)
    if single is not None:
        return [single]
    if isinstance(node, ast.Name):
        if node.id in collections:
            return list(collections[node.id])
        if node.id in iterated:
            return list(collections[iterated[node.id]])
    # ``PATTERNS["x"]`` / ``PATTERNS[0]``: the index may be runtime, so scan the whole table.
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id in collections
    ):
        return list(collections[node.value.id])
    return []


def _regex_literals(source: str) -> list[str]:
    """Every statically resolvable ``re.*`` pattern in ``source``."""
    return _regex_scan(source)[0]


def find_nested_quantifiers(source: str) -> list[str]:
    """The catastrophic-shape regex patterns in ``source`` (empty list = clean)."""
    return [s for s in _regex_literals(source) if _has_nested_quantifier(s)]


@functools.cache
def _scanned(path: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """:func:`_regex_scan` of ``path``, read once per run, since the tree walks below share it.

    The result depends on the modules :data:`_IMPORTED_CONSTANT_MODULES` names, so a test that
    patches one of them calls :func:`_regex_scan` instead, or it would cache the patched reading.
    """
    resolved, unresolved = _regex_scan(path.read_text(encoding="utf-8"))
    return tuple(resolved), tuple(unresolved)


def _py_files(*roots: Path) -> list[Path]:
    """Every first-party ``.py`` under ``roots`` (default :data:`_SOURCE_ROOTS`).

    Never point this at the repo root — ``.venv/`` lives there.
    """
    return sorted(
        p
        for root in (roots or _SOURCE_ROOTS)
        for p in root.rglob("*.py")
        if "__pycache__" not in p.parts
    )


#: Every ``re.*`` call in the walked roots whose pattern this scanner CANNOT resolve, as
#: ``repo-relative path -> the exact unresolvable EXPRESSIONS``. Two classes, both explained in the
#: module docstring: a wrapper parameter, and a pattern composed at runtime. None is a catastrophic
#: shape by inspection.
#:
#: The expressions, not a count. A ``path -> how many`` pin only detects a change in ARITY: swapping
#: one unscannable pattern source for a different and more dangerous one in the same file kept the
#: count and the gate stayed green (``re.fullmatch(pattern, value)`` becoming
#: ``re.fullmatch(build_pattern(untrusted), value)``, or logging_setup's join-composed redaction
#: pattern being rebuilt from a runtime source). Pinning WHERE each blind spot comes from is the
#: property the docstring's honesty clause actually claims.
_UNSCANNABLE_RE_PATTERNS = {
    # composed at runtime (each value is `ast.unparse` of the argument, i.e. its source text):
    "messagefoundry/logging_setup.py": (
        "'(?i)\\\\b(' + '|'.join(_CREDENTIAL_QUERY_KEYS) + ')=' + _BYTES_PROBE + _QUERY_VALUE + _KV_TAILS",
    ),
    # BACKLOG #1572 -- the separator-aware redaction pass. Unresolvable BY CONSTRUCTION and that is the
    # point: the character class is the delimiter set the MESSAGE declares in MSH-1/MSH-2, read at
    # runtime, so there is no literal to write. Writing one out would mean hardcoding ``|^~&`` back into
    # the redactor, which is the exact defect #1572 fixed.
    #
    # Nothing partner-chosen reaches the pattern unescaped. The sniff admits only non-word, non-space
    # characters, and each is passed through ``re.escape`` before it is spliced, which escapes every
    # character-class metacharacter (``-`` ``^`` ``]`` ``\``), so a header cannot inject a range, a
    # negation, or a class terminator.
    #
    # The shapes are non-catastrophic by inspection. The segment pattern is a fixed ``{2}`` repetition,
    # a one-character class, and one unbounded repetition of a negated class that is quantified nowhere
    # and sits inside no quantified group. The field run's repetitions are all POSSESSIVE over
    # ``[^\s<delims>]``, the exact complement of the ``[<delims>]`` class that follows each of them, so
    # no two adjacent elements can match at one position and there is nothing to re-walk; the outer
    # ``(?:...)+`` therefore has one parse of any prefix rather than many. The leading lookbehind is
    # that same complement, so a delimiter-free run costs one match attempt rather than one per
    # character -- the linear-scan property BACKLOG #1437 bought, carried onto this path rather than
    # given back. ``tests/test_redaction.py`` times both against the scan budget, and reads both
    # with a clock-free character meter on at least the input shapes its arms name
    # (``test_the_field_run_and_segment_patterns_read_each_character_once``, BACKLOG #2958), and reads
    # both for a nested repetition from the compiled patterns
    # (``test_the_field_run_and_segment_patterns_nest_no_repetition_as_shipped``).
    "messagefoundry/redaction.py": (
        "f'\\\\b([A-Z][A-Z0-9]{{2}})([{chars}])[^\\\\r\\\\n]*'",
        "f'(?<![^\\\\s{chars}])[^\\\\s{chars}]*+[{chars}][^\\\\s{chars}]*+(?:[{chars}][^\\\\s{chars}]*+)+'",
    ),
    # BACKLOG #1478 -- the credential-label vocabulary. Unresolvable BY CONSTRUCTION and that is the
    # point: each label alternation is spliced from the SAME word tuple its admission gate is built
    # from, which is what makes gating provably non-narrowing. Writing the alternations out as
    # literals would restore static scannability and lose that property. The shapes are bounded and
    # non-catastrophic by inspection: one BOUNDED prefix repetition ``{0,6}`` (deliberately bounded --
    # unbounded it is quadratic on attacker-influenceable log text), then a literal alternation, then
    # a negated character class. That was the whole shape when this entry was written, with no nested
    # quantifier and no overlapping alternation. IT IS NOT THE SHAPE NOW: the fragments spliced in
    # since nest quantifiers and start several branches on the same quote. What keeps them linear is
    # argued below, fragment by fragment, and not by this sentence.
    #
    # ``_CREDENTIAL_KV`` gained three spliced value fragments under BACKLOG #1685, and the clause above
    # covers them all. Every repetition they add is DETERMINISTIC -- there is exactly one parse of any
    # prefix, so there is nothing to re-walk:
    #
    # * ``_ODBC_BRACED`` is ``\{(?:[^}]|\}\})*+\}(?!\})``. Its two branches cannot both match at one
    #   position, because ``[^}]`` excludes the single character ``\}\}`` needs. The quantifier is
    #   POSSESSIVE, which this scanner reads as the mitigation rather than the shape, and correctly:
    #   it is what stops the walk retrying on a brace that never closes.
    # * the plain quoted value ``'[^'\r\n]*+'|"[^"\r\n]*+"`` -- a negated class that excludes its own
    #   closer, possessive for the same reason. It is now the fast path inside ``_KV_QUOTED_VALUE``
    #   rather than a constant of its own.
    # * ``_ODBC_BRACED_OVERRUN`` is ``\{[^\r\n]*`` -- one unbounded repetition of a negated class,
    #   quantified nowhere and inside no quantified group.
    #
    # Measured 2026-09-14, minimum over 25 interleaved rounds of 20 ``sub`` passes, against a
    # reconstruction of the pre-#1685 pattern. Every shape occurring in real log text is level or
    # faster (plain line 2.18 against 2.27 us; the 6 KB adversarial run naming every family 359
    # against 357 us). The one regression is a 6 KB line whose value opens "{" and never closes, at 83
    # against 25 us -- two linear walks rather than one, recorded in full in the module's docstring.
    #
    # Every label pattern's PLAIN value class became a spliced fragment too, under the label-swallow
    # fix that also finished BACKLOG #1685's remainder: ``_PLAIN_VALUE`` and its three siblings, built
    # on ``_NOT_AT_QUOTED_LABEL`` / ``_NOT_BEFORE_QUOTED_LABEL``, plus ``_GUARDED_QUOTED_VALUE`` and
    # ``_GUARDED_BRACED_VALUE``. That is why ``_AUTH_SCHEME`` joins this list. Every repetition they
    # add is possessive (``++``, ``*+``, ``\s*+``) or bounded (``{1,6}``), and none sits under an
    # unbounded greedy quantifier. ``support/redact.py`` spells the same fragments with literal
    # keywords, so ITS copies stay resolvable, and this scanner reads them there. That is the
    # scanned twin of the expressions below that redact.py also compiles: ``_AUTH_SCHEME``, and the
    # four tailed patterns the BACKLOG #5546 paragraph below names. It is no twin of the key-block,
    # DSN, ``_CAMEL_PROBE`` or ``source`` entries, which redact.py imports compiled or does not hold,
    # nor of the camelCase fragments, which redact.py's copies leave out, so those are held by
    # inspection only. ``_KV_QUOTED_VALUE`` (``_CREDENTIAL_KV``'s quoted value, which
    # runs on past a later label's opening quote) is written as plain concatenation in both files for
    # that reason: built by a helper, the bundle copy fell out of this scan.
    #
    # Since BACKLOG #2999 four label patterns open with ``_LABEL_START``, which is ``\b`` or a
    # fixed-width lookbehind for a ``%XX`` escape. It holds no repetition, and it adds a start position
    # only right after an escape. ``support/redact.py`` spells it as a literal, so its copy still
    # resolves and is scanned.
    #
    # Since BACKLOG #5545 the three LABEL patterns open with ``_LABEL_OR_CAMEL_START`` instead:
    # ``_LABEL_START``, or a capital after a lower-case letter or digit where a label word starts and
    # ends the word run. It holds no repetition outside a lookaround, so it adds no scan prefix;
    # ``tests/test_log_redaction_secret_domain.py`` holds the containment. ``_AUTH_SCHEME`` keeps
    # ``_LABEL_START``. The start sits inside group 1, beside an empty ``camel`` group, and
    # ``_BEARER`` and ``_KEY_MATERIAL`` take a value class narrowed when that group took part.
    #
    # Two more since BACKLOG #5545's union. ``_CAMEL_PROBE`` compiles ``_CAMEL_START``'s builder
    # with a separator after the label word, which holds no repetition outside a lookaround and the
    # possessive ``\s*+``. ``_pre_camel`` compiles each shipped pattern with its
    # camelCase fragments swapped back for what ``origin/main`` held there before #5545, with the
    # masked tails and the bytes probe stripped, ``_MARKED_SCHEME_WORDS`` swapped back for
    # ``_SCHEME_WORDS`` (``secretscrub._TAIL_FRAGMENTS`` lists the swaps), and ``_PRIVATE_KEY_BLOCK``
    # compiled as a pattern that never matches. Apart from those, that is the
    # shipped pattern with each fragment replaced by text this file scanned then, not the whole of a
    # pattern scanned then: a pattern changed since #5545 comes back with its later change, and one
    # added since, such as ``_WIDE_DSN_PASSWORD``, holds no fragment and comes back as it ships.
    # ``tests/test_secretscrub_camelcase_label.py`` holds each label pattern to carrying none of
    # those fragments.
    #
    # Since the round-5 review of BACKLOG #5386 ``_WIDE_DSN_PASSWORD`` splices ``_DSN_RUN_STOP``, a
    # negative lookahead over an alternation of ``_CREDENTIAL_QUERY_KEYS`` and the label words, built
    # by ``_alternation`` so it stays derived from them. The lookahead holds no repetition. Each
    # repeated group is that lookahead and ONE character, plus, since wave 3, the bracket lookahead
    # below: the empty user's segment is possessive, and the run after it backs off one character
    # at a time to its last "@", as the literal form it replaced did. Since BACKLOG #5386's added
    # item 3 the empty user's character is a class OR a single "%" the class excludes, behind a
    # fixed-width lookahead, so the two alternatives start on disjoint characters.
    # ``tests/test_b532r_redaction_dsn.py`` holds the growth with a stopwatch. Since round 9 the
    # user's first segment is ``_DSN_USER_FIRST_SEGMENT``, an atomic group of three alternatives
    # that start on disjoint characters: a bracketed word, an angled word, or a possessive run of
    # that lookahead and one class holding neither bracket nor angle. Since BACKLOG #5386's wave 3
    # the empty user's segment is ``_DSN_EMPTY_USER_SEGMENT``, which also takes a "[" behind a
    # lookahead (a possessive run of letters then "]") and a "]", each starting on a character
    # no other alternative takes. THAT LOOKAHEAD'S ``[a-z]++`` IS A QUANTIFIER NESTED UNDER THE
    # SEGMENT'S ``*+``: it runs once per "[", stops at the first character that is not a letter,
    # and the letters it reads hold no "[", so no character is read by two of them and the cost
    # stays linear. The segment also serves a user holding one "@", whose host word
    # ``[a-z0-9.\-]++`` is possessive and stops at the ":" it needs, chosen by the conditional
    # ``(?(2)...)``, and a password that opens with a possessive run of "@", which the segment
    # cannot start with. Every widened branch takes it through ``_DSN_WIDE_SEGMENT``, an atomic
    # group whose first alternative is one bracketed or angled word of letters with "@" after it,
    # possessive as a group, then the segment. The stopwatch for these shapes is
    # ``tests/test_b532w3_redaction_5386.py``. The run after every branch is ``_DSN_RUN``, and
    # where the user's first segment is a placeholder (a conditional on its named group
    # ``dsn_placeholder``) the run is followed by tail groups (``_DSN_TAIL``), each an "@" then a
    # possessive run of ``_DSN_GROUP_CHAR`` or of ``_DSN_TAIL_CHAR``, both refusing "@", before the
    # next "@", so the repeats tile the text; the final "@" follows the tail. Since batch 20010
    # (BACKLOG #5386) the user's host words repeat, a possessive ``*+`` over an "@" and the possessive
    # host word, which holds no "@", so the repeats tile the user; and after user@host a password
    # may open with a possessive run of "@" (group ``host_lead``), which the segment cannot start
    # with. Those two readings take ``_DSN_QUALIFIED_WIDE_SEGMENT`` and ``_DSN_QUALIFIED_RUN``
    # instead, chosen by conditionals: the same shapes, with a stop lookahead that also tries
    # ``_DSN_KEY_QUALIFIER``, an optional "_" and one word or a possessive digit run, after a
    # matched word only, so the cost per character stays bounded.
    # BACKLOG #5546 to #5548: the four label patterns that take a masked tail, ``_BEARER``,
    # ``_MEFOR_SECRET``, ``_CREDENTIAL_KV`` and ``_KEY_MATERIAL``, splice ``_BYTES_PROBE`` and a tails
    # fragment, and ``_BEARER`` also ``_MARKED_SCHEME_WORDS``; the query filter in ``logging_setup``
    # splices the probe and ``_KV_TAILS``. ``support/redact.py`` imports the probe and the tails from
    # ``messagefoundry/secretscrub.py`` rather than spelling them, so that the tails' contract is
    # stated once there; :data:`_IMPORTED_CONSTANT_MODULES` says how redact.py's copies still
    # resolve. ``secretscrub.py``'s own copies stay unresolved, below: at least
    # ``_alternation(...)``, ``re.escape(...)`` and the join that builds ``_NO_LABEL_BEFORE`` are
    # runtime composition, which a reading of that file does not resolve. By inspection every
    # repetition the tails add is possessive or bounded, the label stops in ``_NO_LABEL_BEFORE`` are
    # fixed-width lookbehinds with no repetition, and each tail group is optional and possessive after the whole
    # old match. BACKLOG #5550's ``_PRIVATE_KEY_BLOCK`` splices ``_KEY_LINE``, which holds those label
    # stops; why it is linear is on the pattern. The three ``source`` entries are ``_pre_camel``'s,
    # ``_without_tails``' and ``_without_new_dsn_readings``' compiles of a shipped pattern rewritten
    # at runtime; the last only puts a ``(?!)`` at the head of two groups, which adds no repetition.
    "messagefoundry/secretscrub.py": (
        "'(?i)(-----BEGIN (?:(?!PRIVATE )[A-Z0-9]++ )*+PRIVATE KEY-----)(?P<key_body>(?:[ \\\\t]*+' + _KEY_SEPARATOR + _KEY_LINE + '[ \\\\t]*+(?=' + _KEY_SEPARATOR + '|\\\\Z))++)'",
        "'(?i)(' + _LABEL_OR_CAMEL_START + _LABEL_PREFIX + '(?:' + _alternation(_TOKEN_WORDS) + '))\\\\b(?:[\\'\\\\\"]\\\\s*:|\\\\s*[:=])\\\\s*' + _MARKED_SCHEME_WORDS + _BYTES_PROBE + '(?:' + _GUARDED_QUOTED_VALUE + '|' + _CAMEL_PLAIN_VALUE + ')' + _BEARER_TAILS",
        "'(?i)' + _LABEL_START + '(bearer)\\\\s+(?=[\\'\\\\\"]?[^\\\\s\\'\\\\\",;]{4})' + _PLAIN_SCHEME_VALUE",
        "'\\\\b(' + re.escape(_ENV_PREFIX) + '[A-Z0-9_]+)\\\\b[\\'\\\\\"]?\\\\s*[:=]\\\\s*' + _BYTES_PROBE + '(?:' + _GUARDED_BRACED_NO_SPACE + f'(?![^{_PLAIN_TERMINATORS}])' + '[\\'\\\\\"]?|' + _GUARDED_BRACED_VALUE + f'(?![^{_PLAIN_TERMINATORS}])|' + _MEFOR_GLUED_BRANCH + '|(?=' + _GUARDED_QUOTED_VALUE + ')[\\'\\\\\"][^\\\\s\\'\\\\\"]++[\\'\\\\\"]|' + _GUARDED_QUOTED_VALUE + '|' + _PLAIN_VALUE + '[\\'\\\\\"]?)' + _MEFOR_TAILS",
        "'(?i)(' + _LABEL_OR_CAMEL_START + _LABEL_PREFIX + '(?:' + _alternation(_CREDENTIAL_WORDS) + '))\\\\b[\\'\\\\\"]?\\\\s*[:=]\\\\s*' + _BYTES_PROBE + '(?:' + _ODBC_BRACED + '|' + _KV_QUOTED_VALUE + '|' + _ODBC_BRACED_OVERRUN + '|' + _PLAIN_KV_VALUE + ')' + _KV_TAILS",
        "'(?i)(' + _LABEL_OR_CAMEL_START + _LABEL_PREFIX + '(?:' + _KEY_LABEL_ALTERNATION + '))\\\\b[\\'\\\\\"]?\\\\s*[:=]\\\\s*' + _BYTES_PROBE + '(?:' + _GUARDED_BRACED_VALUE + f'(?![^{_KEY_TERMINATORS}])|' + _GUARDED_QUOTED_VALUE + '|' + _CAMEL_PLAIN_KEY_VALUE + ')' + _KV_TAILS",
        "'(?i)(?<![a-z0-9+.\\\\-])([a-z0-9+.\\\\-]+://[^\\\\s:/@]*+(?:(@)[a-z0-9.\\\\-]++(?:(?P<more_at>@)[a-z0-9.\\\\-]++)*+)?):(?(2)(?:(?P<host_lead>@++)(?!mfb64:)|(?![0-9]++(?![a-z0-9_])|@)(?(more_at)(?!mfb64:)))' + '(?(more_at)' + _DSN_QUALIFIED_WIDE_SEGMENT + '|(?(host_lead)' + _DSN_QUALIFIED_WIDE_SEGMENT + '|' + _DSN_WIDE_SEGMENT + '))' + '|(?:(?<=//:)' + _DSN_WIDE_SEGMENT + '|(?<!//:)(?:(?P<lead>@++)' + _DSN_WIDE_SEGMENT + '|' + _DSN_USER_FIRST_SEGMENT + ')))' + '(?(more_at)' + _DSN_QUALIFIED_RUN + '|(?(host_lead)' + _DSN_QUALIFIED_RUN + '|' + _DSN_RUN + '))' + _DSN_TAIL + '@'",
        "_camel_start('\\\\b[\\'\\\\\"]?\\\\s*+[:=]')",
        "source",
        "source",
        "source",
    ),
    "messagefoundry/parsing/_builtin_hl7.py": ("f'{e}\\\\.({prefixes})(?!{e})'",),  # ASVS 1.3.3
    # ADR 0030 §4h: the site-code prefix is no longer a literal in the anonymizer — it is EXTERNALIZED
    # and loaded at runtime, so the detector is composed from the loaded value rather than written out.
    # That is the POINT of §4h (the prefix is customer data and must not sit in tracked source), and it
    # necessarily makes the expression unresolvable to this static scanner. The shape is bounded and
    # non-catastrophic by inspection: an alternation of digit literals followed by a fixed ``\d{4}`` —
    # no nested quantifier, no overlapping alternation.
    #
    # BACKLOG #5632, #5654 -- the decoded-reading re-split in ``decoded_readings``. Unresolvable BY
    # CONSTRUCTION: its class is the delimiter set the message declares in MSH-1/MSH-2, read at
    # runtime and passed through ``re.escape``, plus ``\W_``, every character that is not a letter
    # or a digit, whitespace included, which every invisible character is mapped to before the
    # split. It is a
    # single character class used only by ``re.split``, with no quantifier at all, so it is linear.
    "messagefoundry_toolkit/anon/surrogates.py": (
        "f'(?:{alt})\\\\d{{4}}'",
        "f'[{breaks}{_SPLIT_CLASS}]'",
    ),
    "tee/anon/surrogates.py": ("f'(?:{alt})\\\\d{{4}}'", "f'[{breaks}{_SPLIT_CLASS}]'"),
    # BACKLOG #1678 -- the orphan sweep's temp-file shape. Unresolvable BY CONSTRUCTION, and that is
    # the point: the matcher is spliced from the SAME constants the atomic write MINTS the name from
    # (_BLOB_SUFFIX, _META_SUFFIX, _TMP_TOKEN_BYTES), which is what stops a DELETING pattern from
    # drifting wider than the writer's own spelling. Writing the escaped suffixes and the hex width
    # out as literals would restore static scannability and lose exactly that coupling. The shape is
    # bounded and non-catastrophic by inspection: every repetition is a FIXED count ({32}, and {8}
    # from _TMP_TOKEN_BYTES * 2), the single alternation is two literal suffixes with no quantifier
    # over it, and the whole pattern is anchored ^...\Z -- no nested quantifier, nothing to backtrack.
    "messagefoundry/uploads.py": (
        r"f'^\\.[0-9a-f]{{32}}(?:{re.escape(_BLOB_SUFFIX)}|{re.escape(_META_SUFFIX)})\\.[0-9a-f]{{{_TMP_TOKEN_BYTES * 2}}}\\.tmp\\Z'",
    ),
    # BACKLOG #2420 -- the DR staging refusal's trailing checks. Unresolvable BY CONSTRUCTION: the
    # matcher is spliced from constants the refusal also writes with (_CHECKS_LEAD, _TEST_PATH,
    # _PS_QUOTES), so the scanner cannot read it. Its literal form, the possessive pattern it
    # compiles to, passes the nested-quantifier detector, and the literal-form test below checks
    # that. The detector fires only when two nested levels are both greedy and unbounded, so that
    # test also walks the parsed pattern, read with the flags it was compiled with. The walk fails
    # on a greedy or lazy repetition whose count is not fixed, and on an opcode it does not know
    # that holds a sub-pattern. It still reads inside a possessive repetition. It does not judge
    # at least these: the possessive repetition itself, and a fixed count such as ``{4}`` or
    # ``{4}+``. Nor does it judge a lazy repetition alone inside an atomic group, such as
    # ``(?>a*?)``, which it reads as possessive. Neither the detector nor the walk models
    # overlapping alternation.
    #
    # Its three kinds of unbounded repetition are possessive: the quoted run, the ' + ' parts and
    # the ' ; ' checks. Possessive does not change what it matches here, because giving an
    # iteration back does not yield a match. A quoted run given back ends at a character the ASCII
    # closing quote cannot match, or at the first quote of a doubled '' pair, whose second quote
    # is not ' ; ', ' + ', ')' or the end. A ' + ' or ' ; ' iteration given back leaves a space
    # where ')' or the end must follow. The branches of each choice differ at their first
    # character. No test checks that now. On 2026-11-07 UTC, against the greedy form of the
    # pattern at commit 1ecac0d9fd, span and group did not differ on 300,000 seeded random texts
    # from a script not kept in the tree. Nor did they differ on the 12 texts either form matched
    # among the 36 calls to ``_split_checks`` made on Windows by 4 of the 17 DR test files run:
    # test_b2420_staging_truncate.py, test_backup_runner.py, test_dr_backup_staging.py and
    # test_dr_seeding.py, as they stood from 1ecac0d9fd to f35be88801. None of the 12 held a
    # [char] part or a doubled Unicode quote; the b2420 tests that split such texts came later and
    # were not part of that comparison. A seeded differential test, since removed, also compared
    # the two forms from c6daab9250 to 3de33f4f7b. The caller uses the unanchored ``.search``,
    # which starts again only where the literal lead occurs.
    #
    # At least these spellings are NOT coupled: the [char] spelling, the parentheses and ' + ' of
    # _ps_path, the quote around a literal, the space after the check, and the ' ; '
    # join_before_checks writes. Each is spelled on both sides by hand and can drift apart. The
    # b2420 staging tests split checks on plain, [char] and doubled-Unicode-quote paths, so a
    # drift that stops one of those splits fails there. That covers at least the [char] spelling,
    # the parentheses, the ' + ', the quote around a literal and the space after the check. It
    # does not cover the ' ; ' join, or a regex that reads a Unicode quote as plain text.
    "messagefoundry/pipeline/dr_backup.py": (
        "f'{re.escape(_CHECKS_LEAD)}({_CHECK}(?: ; {_CHECK})*+)\\\\Z'",
    ),
    # BACKLOG #1142 -- the icacls line-1 path echo. Unresolvable BY CONSTRUCTION: the pattern is built
    # from the trust-anchor path being checked, which is runtime configuration, so there is no literal
    # to write. The per-character template is written inside the call, so it is part of this pin and
    # an edit to it reds the build. An ASCII character goes through ``re.escape``, which escapes
    # ``? * + {`` and every other metacharacter; any other character becomes a bare ``.`` (``..``
    # outside the BMP). So the path part carries no quantifier at all. The only repetition is the
    # trailing ``\s+``, in an alternation with ``$``, inside no quantified group and followed by
    # nothing. The two branches overlap before a final newline, which is harmless for the same
    # reason: there is nothing after the group to retry against. No nested quantifier and no
    # backtracking. The caller uses the anchored ``.match``, which this scanner does not read; a
    # switch to ``.search`` would re-walk the path part at every start position.
    "messagefoundry/auth/trust_anchors.py": (
        r"""''.join((re.escape(ch) if ch.isascii() else '..' if ord(ch) > 65535 else '.' for ch in anchor_path)) + '(?:\\s+|$)'""",
    ),
    # BACKLOG #5526 item 3 -- the Authorization-name rule. Unresolvable BY CONSTRUCTION: ``_TCHARS``
    # is imported from ``transports/bounded_read.py`` so the two copies of the RFC 9110 tchar set
    # cannot drift, and this scanner does not follow an import from a module outside
    # :data:`_IMPORTED_CONSTANT_MODULES`, which does not name ``bounded_read``. ``bounded_read``
    # spells its twin, ``_PROXY_CREDENTIAL_NAME``, with a local ``_TCHARS``, so that copy resolves and
    # is scanned. The shape is linear by inspection: the leading ``[^tchar]*`` cannot match the
    # ``a`` that follows it, a tchar, so each character is read once; the optional tail is one
    # ``.*`` with nothing after it. ``is_authorization_header_name`` uses ``fullmatch``, so there is
    # one start position.
    "messagefoundry/transports/http_auth.py": ("f'[^{_TCHARS}]*authorization(?:[^{_TCHARS}].*)?'",),
    # BACKLOG #6637 item 10 -- the DICOM log line templates. Unresolvable BY CONSTRUCTION:
    # ``compile_template`` builds each pattern from one ``TEMPLATES`` entry, so the line's wording and
    # the slot grammar stay in one table the library census pins. Both are constants in that file, and
    # no log line or peer value reaches a pattern: the text around each slot goes through
    # ``re.escape``, and a slot's body comes from ``_SLOT_PATTERNS`` by its kind.
    #
    # Read on 2026-11-23 by running this file's own matchers over every built pattern:
    # ``_has_nested_quantifier`` flagged none. The patterns are applied with ``fullmatch``, at
    # ``_screened_line`` in ``transports/dicom.py``. They are safe only under ``fullmatch``: at least
    # one is slow under ``.search``. A template has at most two unbounded runs. Where
    # it has two, they cannot trade characters: ``quoted_uid`` stops at the quote that follows it,
    # and ``{indent}{hex_dump}`` is spaces then a hex digit.
    "messagefoundry/transports/_dicom_log_lines.py": ("''.join(parts)",),
    # BACKLOG #5062 -- the server schema check's EXEC-of-a-variable reading, in
    # ``_assigned_and_run``. Unresolvable because the code splices the variable name that
    # ``_ASSIGNED_LITERAL`` captured from the DDL text into an f-string. That is a choice, not a
    # necessity: a static pattern capturing ``@(\w+)`` and comparing the name after the match would
    # resolve. The name goes in through ``re.escape``, so a name holding a metacharacter matches
    # only itself (``test_a_metacharacter_in_an_exec_variable_matches_only_itself``). This pin
    # does not bind the capture: a widened capture, or a new caller passing another name, keeps
    # this test green. The source of record is ``server_schema_verify.py``.
    #
    # The text read is the engine's own checked-in DDL: ``declared_schema`` is called from
    # ``postgres.py`` and ``sqlserver.py`` over their ``_SCHEMA`` (and Postgres's migration index
    # DDL), and from nowhere else at this pin's writing. The shapes have no nested quantifier. Each
    # pattern is an alternation of literals, ``@`` and the name, joined by single ``\s*`` or
    # ``\s+`` runs. The runs pattern (the first) also holds the optional ``(?:UTE)?``, a group of
    # literals only, and a closing ``(?![\w@#$])`` lookahead, which consumes nothing. The changes
    # pattern (the second) also holds the operator class ``[-+*/|&^%]``, optional in one branch
    # and required in the other. No ``\s`` run is followed by a token that can match whitespace, so there is one way to split any prefix.
    "messagefoundry/store/server_schema_verify.py": (
        "f'\\\\b(?:EXEC(?:UTE)?\\\\s*\\\\(\\\\s*@{name}\\\\s*\\\\)|sp_executesql\\\\s+@{name}(?![\\\\w@#$]))'",
        "f'\\\\b(?:SET|SELECT)\\\\s+@{name}\\\\s*[-+*/|&^%]?=|@{name}\\\\s*[-+*/|&^%]='",
    ),
    # vault BACKLOG #4708 -- the mapped-drive reading in ``_drive_stands_for_a_folder``. Unresolvable
    # because the code splices the drive letter it was asked about (``Z:``, matched by
    # ``_DRIVE_LETTER`` from the secrets directory's own drive) into an f-string, so a redirector
    # answer must name that same letter. That is a choice, not a necessity: a static pattern
    # capturing the letter and comparing it after the match would resolve. The letter goes in
    # through ``re.escape``. The shape has no nested quantifier: the literal ``\Device\``, one
    # ``[^\\]+`` run that stops at the ``\`` after it, the literal ``\;``, the escaped letter, and
    # one ``[0-9A-Fa-f]+`` run that stops at the trailing literal ``\``, applied with the anchored
    # ``.match``. This pin records the variable name only, not the f-string assigned to it, and not
    # which ``re`` function is called, so a changed shape, a dropped ``re.escape`` or a switch to
    # ``.search`` keeps this test green. All of that is held by inspection only, and no test reads
    # the built pattern.
    "messagefoundry/engine_secrets.py": ("redirector",),
    # a wrapper's parameter. NOTE: register_ui_action's own re.compile(pattern) stays here BY
    # CONSTRUCTION — its argument is the function's parameter — but every one of its 25 call sites is
    # now resolved through _PATTERN_WRAPPERS, so no console route pattern is unscanned. consistency.py
    # is the one genuinely-uncovered wrapper: an author-supplied pattern, out of ToE.
    "messagefoundry/parsing/consistency.py": ("pattern",),
    "messagefoundry_webconsole/_auth.py": ("pattern",),
}


def test_no_dicom_log_template_has_a_nested_quantifier(monkeypatch: pytest.MonkeyPatch) -> None:
    # The scan cannot read these patterns (see the entry above), so the built ones are read here.
    from messagefoundry.transports import _dicom_log_lines as lines

    def nested(patterns: list[re.Pattern[str]]) -> list[str]:
        return [p.pattern for p in patterns if _has_nested_quantifier(p.pattern)]

    built = [template.pattern for template in lines.compiled_templates()]
    assert len(built) == len(lines.TEMPLATES)
    assert nested(built) == []
    # CONTROL: a nested quantifier in one slot's body is seen in each template that uses the slot.
    monkeypatch.setitem(lines._SLOT_PATTERNS, "hex", r"(?:[0-9A-Fa-f]+)+")
    mutated = [lines.compile_template(t).pattern for t in lines.TEMPLATES if "{hex}" in t]
    assert mutated and len(nested(mutated)) == len(mutated)


def test_no_catastrophic_regex_in_source() -> None:
    files = _py_files()
    assert files
    offenders = [
        f"{path.relative_to(_REPO)}: {pat!r}"
        for path in files
        for pat in _scanned(path)[0]
        if _has_nested_quantifier(pat)
    ]
    assert not offenders, "nested-quantifier (ReDoS) regex(es) found:\n" + "\n".join(offenders)


@pytest.mark.parametrize("name", ["_BEARER_TAILS", "_KV_TAILS", "_MEFOR_TAILS", "_BYTES_PROBE"])
def test_a_nested_quantifier_in_an_imported_tail_is_caught_in_redact(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """``support/redact.py`` splices the tails it imports from ``secretscrub``; the scan reads them.

    A greedy nested quantifier added to one of them must red the scan of redact.py, where the
    tail is spliced, not pass because the import hid it (BACKLOG #5546 to #5548).
    """
    import messagefoundry.secretscrub as secretscrub
    from messagefoundry.support import redact

    source = (_REPO / "messagefoundry" / "support" / "redact.py").read_text(encoding="utf-8")
    resolved, unresolved = _regex_scan(source)
    tailed = [redact._BEARER, redact._MEFOR_SECRET, redact._CREDENTIAL_KV, redact._KEY_MATERIAL]
    # The scanned text is the text redact.py compiled, tails included.
    assert all(pattern.pattern in resolved for pattern in tailed)
    assert len(unresolved) == 0
    assert find_nested_quantifiers(source) == []
    monkeypatch.setattr(secretscrub, name, getattr(secretscrub, name) + r"(?:x+)*")
    offenders = find_nested_quantifiers(source)
    assert offenders
    assert all(r"(?:x+)*" in pattern for pattern in offenders)


_TAILS_IMPORT = "import re\nfrom messagefoundry.secretscrub import _KV_TAILS\n"


@pytest.mark.parametrize(
    "body",
    [
        "_KV_TAILS += r'(?:x+)*'\nre.compile('a' + _KV_TAILS)\n",
        "def f():\n    _KV_TAILS = build()\n    return re.compile('a' + _KV_TAILS)\n",
        "re.compile(obj._KV_TAILS)\n",
        "def f(_KV_TAILS):\n    return re.compile('a' + _KV_TAILS)\n",
        "from messagefoundry.secretscrub import _MEFOR_TAILS as _KV_TAILS\nre.compile('a' + _KV_TAILS)\n",
        "re.compile('a' + _KV_TAILS)\nclass C:\n    _KV_TAILS = ''\n",
        "re.compile('a' + _KV_TAILS)\n_KV_TAILS = 'lit'\n",
        "P = 'a' + _KV_TAILS\nre.compile(P)\ndef f():\n    _KV_TAILS = ''\n",
        "match s:\n    case _KV_TAILS:\n        re.compile('a' + _KV_TAILS)\n",
        "match s:\n    case [*_KV_TAILS]:\n        re.compile('a' + _KV_TAILS)\n",
        "def f[_KV_TAILS]():\n    return re.compile('a' + _KV_TAILS)\n",
    ],
)
def test_an_imported_constant_the_file_also_binds_stays_unresolved(body: str) -> None:
    """For the bindings planted here, a name the file rebinds is read neither as the imported text
    nor as the other binding's string literal, so the pattern stays unresolved and pinned.

    That does not hold for every rebinding. At least a rebinding to a list literal or a bytes
    literal is read as that literal: ``def f(): _KV_TAILS = ['x']`` resolves to ``x``, because the
    collection and bytes maps do not read ``shadowed``."""
    resolved, unresolved = _regex_scan(_TAILS_IMPORT + body)
    assert len(unresolved) == 1
    assert resolved == []


def test_an_imported_constant_the_file_does_not_rebind_resolves() -> None:
    """The control for the test above: the same import, used without a rebinding, resolves."""
    import messagefoundry.secretscrub as secretscrub

    resolved, unresolved = _regex_scan(_TAILS_IMPORT + "re.compile('a' + _KV_TAILS)\n")
    assert resolved == ["a" + secretscrub._KV_TAILS]
    assert len(unresolved) == 0


# The MANY-STARTS shape (BACKLOG #4036): an unanchored pattern that opens with a literal prefix,
# then an unbounded repeat of one item that can match every character of that prefix, then more
# that cannot match empty. On a run of the prefix with nothing to end the match,
# ``search``/``sub``/``findall`` start at every copy and each start scans to the end of the run, so
# the cost is quadratic in the input. ``<[^>]+>`` was the measured case: 1,008 ms at 64,000 ``<``.
# Nested quantifiers are not involved, so the matcher above does not see it. Lazy and possessive
# repeats are no remedy here: each start still scans the run.
#
# What it reads: a group with no quantifier is read as its contents, so ``<([^>]+)>`` is read as
# ``<[^>]+>``; an optional repeat that cannot cross the prefix (``<\s*[^>]+>``) is stepped over; a
# repeat bounded above :data:`_MANY_STARTS_BOUND` counts as unbounded. The scan records no compile
# flags, so an item is read as if IGNORECASE and DOTALL were on, and a pattern that parses only
# under VERBOSE is read that way. A pattern that parses neither way is flagged.
# What it misses: at least an alternation or a class in first place, and a required repeat before
# the one that crosses the run (``<\s+[^>]+>``). It cannot see the call either, so a pattern used
# only with ``match``/``fullmatch``, which starts once and is linear, is flagged all the same; the
# ones in the tree are recorded in :data:`_MANY_STARTS_FULLMATCH_ONLY`.
_MANY_STARTS_BOUND = 1024
_CATEGORY_CLASSES = {
    sre_constants.CATEGORY_DIGIT: r"\d",
    sre_constants.CATEGORY_NOT_DIGIT: r"\D",
    sre_constants.CATEGORY_SPACE: r"\s",
    sre_constants.CATEGORY_NOT_SPACE: r"\S",
    sre_constants.CATEGORY_WORD: r"\w",
    sre_constants.CATEGORY_NOT_WORD: r"\W",
}


def _item_matches(op: Any, arg: Any, char: str) -> bool:
    """Whether the one-character item ``(op, arg)`` can match ``char`` in either case; True when it
    cannot tell, so an item this does not model is flagged rather than missed."""
    if op == sre_constants.ANY:
        return True  # DOTALL may be on
    if op not in (sre_constants.LITERAL, sre_constants.NOT_LITERAL, sre_constants.IN):
        return True
    for code in {ord(char.lower()), ord(char.upper())}:
        if op == sre_constants.LITERAL and arg == code:
            return True
        if op == sre_constants.NOT_LITERAL and arg != code:
            return True
        if op != sre_constants.IN:
            continue
        negated = bool(arg) and arg[0][0] == sre_constants.NEGATE
        hit = False
        for sub_op, sub_arg in arg:
            if sub_op == sre_constants.NEGATE:
                continue
            if sub_op == sre_constants.LITERAL:
                hit = hit or sub_arg == code
            elif sub_op == sre_constants.RANGE:
                hit = hit or sub_arg[0] <= code <= sub_arg[1]
            elif sub_op == sre_constants.CATEGORY and sub_arg in _CATEGORY_CLASSES:
                hit = hit or re.fullmatch(_CATEGORY_CLASSES[sub_arg], chr(code)) is not None
            else:
                return True
        if hit != negated:
            return True
    return False


def _ungrouped(items: Any) -> list[Any]:
    """``items`` with each group that carries no quantifier replaced by its contents, recursively."""
    out: list[Any] = []
    for op, arg in items:
        if op == sre_constants.SUBPATTERN:
            out.extend(_ungrouped(arg[3]))
        else:
            out.append((op, arg))
    return out


def _has_many_starts_shape(pattern: str) -> bool:
    """True if ``pattern`` has the many-starts shape the comment above describes."""
    try:
        parsed = sre_parser.parse(pattern)
    except re.error:
        try:
            parsed = sre_parser.parse(pattern, re.VERBOSE)
        except re.error:
            return True  # unreadable: flag rather than miss
    seq = _ungrouped(parsed)
    prefix = ""
    while len(prefix) < len(seq) and seq[len(prefix)][0] == sre_constants.LITERAL:
        prefix += chr(seq[len(prefix)][1])
    if not prefix:
        return False
    repeats = (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT, sre_constants.POSSESSIVE_REPEAT)
    for i in range(len(prefix), len(seq)):
        op, arg = seq[i]
        if op not in repeats:
            return False
        low, high, body = arg
        body = _ungrouped(body)
        crosses = len(body) == 1 and all(_item_matches(body[0][0], body[0][1], ch) for ch in prefix)
        if crosses and (high == sre_constants.MAXREPEAT or high > _MANY_STARTS_BOUND):
            rest = sre_parser.SubPattern(parsed.state, seq[i + 1 :])
            return bool(rest.getwidth()[0] > 0)
        if low != 0 or crosses:
            return False
    return False


#: Every many-starts pattern in the walked roots, as ``path -> the exact patterns``. Each is used
#: only with ``fullmatch``, which tries one start, so the shape costs it linear time; the matcher
#: cannot see the call. A new entry, or a changed one, reds the build until it is read and recorded.
_MANY_STARTS_FULLMATCH_ONLY = {
    "messagefoundry/config/atomic_edit.py": (r"\.(?P<name>.+)\.[a-z0-9_]{8}\.edit",),
    "messagefoundry/store/postgres.py": (r'"((?:[^"]|"")+)"',),
    "messagefoundry/verify/cipher_policy.py": (r'OPENSSLDIR: "(.+)"',),
}


def test_no_many_starts_regex_in_source() -> None:
    files = _py_files()
    assert files
    found: dict[str, tuple[str, ...]] = {}
    for path in files:
        shaped = tuple(pat for pat in _scanned(path)[0] if _has_many_starts_shape(pat))
        if shaped:
            found[path.relative_to(_REPO).as_posix()] = shaped
    assert found == _MANY_STARTS_FULLMATCH_ONLY, (
        "a many-starts (quadratic) regex was added or changed"
    )


@pytest.mark.parametrize(
    "pattern",
    [
        "<[^>]+>",  # the #4036 case
        "<[^>]*>",
        "<.*?>",  # lazy: each start still scans the run
        "<[^>]++>",  # possessive: same
        "<[^>]{1,}>",
        "<[^>]{1,100000}>",  # a bound past any input it would see
        "<([^>]+)>",  # a group with no quantifier is its contents
        "<(.*?)>",
        "<span[^>]*>",  # a literal prefix the repeat crosses
        "<\\s*[^>]+>",  # an optional repeat stepped over
        "(?i)a[A]+b",  # IGNORECASE: the class matches the opening char
        "(?s)\n.+x",  # DOTALL: the dot matches the newline
        "\n  <[^>]+>   # a tag (\n",  # parses only under VERBOSE
        "a\\w+b",
        "1\\d*x",
        "<[a-z<]+>",
    ],
)
def test_the_many_starts_matcher_flags_the_shape(pattern: str) -> None:
    assert _has_many_starts_shape(pattern), pattern


@pytest.mark.parametrize(
    "pattern",
    [
        "<[^<>]+>",  # the class excludes the opening char, so a run of it ends each try at once
        "<[^>]+",  # nothing required after the repeat: every start matches
        "<[^>]+>?",  # what follows can match empty: every start matches
        "#.*$",  # the same: ``$`` matches empty, at the end of the run
        "^<[^>]+>",  # anchored
        "<[^>]{1,64}>",  # bounded
        "a\\d+b",  # the class cannot match the opening char
        "ab[a]+c",  # the repeat cannot cross the whole prefix
        "(<[^>]+>|x)",  # an alternation in first place: outside this matcher, as its comment says
    ],
)
def test_the_many_starts_matcher_passes_what_it_does_not_model_as_quadratic(pattern: str) -> None:
    assert not _has_many_starts_shape(pattern), pattern


def test_the_scanners_blind_spots_are_the_recorded_ones() -> None:
    # The honesty clause, made checkable. Every re.* argument the scanner cannot resolve is recorded
    # per file AS THE EXPRESSION and compared to the pin above, so both a new blind spot and a CHANGED
    # one red the build rather than leaving a silently stale docstring.
    actual: dict[str, tuple[str, ...]] = {}
    for path in _py_files():
        _resolved, unresolved = _scanned(path)
        if unresolved:
            actual[path.relative_to(_REPO).as_posix()] = tuple(unresolved)
    assert actual == _UNSCANNABLE_RE_PATTERNS


def _holds_subpattern(arg: Any) -> bool:
    """Whether ``arg`` holds a parsed sub-pattern at any depth of nested tuples and lists."""
    if isinstance(arg, sre_parser.SubPattern):
        return True
    return isinstance(arg, (tuple, list)) and any(_holds_subpattern(a) for a in arg)


def _repeats(pattern: str, flags: int = 0) -> list[tuple[str, str]]:
    """Every repetition in ``pattern`` whose count is not fixed, read from its parsed form, as
    ``(kind, description)``: kind ``possessive`` or ``backtracking`` (greedy or lazy). The pin for
    ``messagefoundry/pipeline/dr_backup.py`` above says what that covers. An atomic group whose
    whole body is one repetition is that repetition made possessive."""
    found: list[tuple[str, str]] = []
    repeat_ops = (
        sre_constants.MAX_REPEAT,
        sre_constants.MIN_REPEAT,
        sre_constants.POSSESSIVE_REPEAT,
    )

    def walk(seq: Any) -> None:
        for op, arg in seq:
            if op in repeat_ops:
                low, high, body = arg
                if low != high:
                    kind = "possessive" if op == sre_constants.POSSESSIVE_REPEAT else "backtracking"
                    found.append((kind, f"{op} {{{low},{high}}} over {list(body)}"))
                walk(body)
            elif op == sre_constants.SUBPATTERN:
                walk(arg[3])
            elif op == sre_constants.ATOMIC_GROUP:
                if len(arg) == 1 and arg[0][0] in repeat_ops:
                    _op, (low, high, body) = arg[0]
                    walk([(sre_constants.POSSESSIVE_REPEAT, (low, high, body))])
                else:
                    walk(arg)
            elif op == sre_constants.BRANCH:
                for option in arg[1]:
                    walk(option)
            elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
                walk(arg[1])
            elif op == sre_constants.GROUPREF_EXISTS:
                walk(arg[1])
                if arg[2] is not None:
                    walk(arg[2])
            else:
                # An opcode this does not know, holding a sub-pattern, would hide what is in it.
                assert not _holds_subpattern(arg), op

    walk(sre_parser.parse(pattern, flags))
    return found


def _backtracking_repeats(pattern: str, flags: int = 0) -> list[str]:
    """Every greedy or lazy repetition in ``pattern`` whose count is not fixed (:func:`_repeats`)."""
    return [what for kind, what in _repeats(pattern, flags) if kind == "backtracking"]


def test_the_dr_staging_check_matcher_passes_the_detector_in_literal_form() -> None:
    # The pin above exempts _CHECKS_AT_END from the scan only because it is spliced. The pattern
    # it compiles to, written out as a literal, must pass the same detector, so a sub-pattern edit
    # that nests two greedy unbounded quantifiers reds here rather than hiding behind the pin.
    from messagefoundry.pipeline import dr_backup

    pattern = dr_backup._CHECKS_AT_END.pattern
    source = f"import re\nre.compile({pattern!r})\n"
    assert _regex_literals(source) == [pattern]
    assert find_nested_quantifiers(source) == []
    # The detector passes a pattern with only one greedy level, so it alone would not notice one
    # repetition made greedy again.
    flags = dr_backup._CHECKS_AT_END.flags
    assert _backtracking_repeats(pattern, flags) == []
    # The detector's control: the pattern with its ``)*+`` repetitions made greedy is flagged.
    greedy = pattern.replace(")*+", ")*")
    assert greedy != pattern
    assert find_nested_quantifiers(f"import re\nre.compile({greedy!r})\n") == [greedy]


def _one_edit(pattern: str, old: str, new: str) -> str:
    """``pattern`` with its first ``old`` replaced by ``new``, which must be there."""
    assert old in pattern
    return pattern.replace(old, new, 1)


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param((")*+", "){0,}"), id="greedy-brace-zero"),
        pytest.param(("[0-9A-F]{4}", "[0-9A-F]{4,}"), id="greedy-brace-four"),
        pytest.param(("\\Z", "\\\\+\\Z"), id="greedy-escaped-backslash-plus"),
        pytest.param((")*+", ")*"), id="greedy-star"),
        pytest.param((")*+", ")*?"), id="lazy-star"),
        pytest.param(
            (")*+)", f"){{0,{int(sre_constants.MAXREPEAT) - 1}}})"), id="greedy-large-bound"
        ),
        pytest.param(("[0-9A-F]{4}", "[0-9A-F]{4,8}"), id="greedy-small-bound"),
    ],
)
def test_the_dr_staging_check_matcher_walk_fails_on_one_greedy_repetition(
    edit: tuple[str, str],
) -> None:
    # Red before the parsed walk: the string check it replaced passed every case here but the two
    # star ones, since it looked only for `*` and `+` and stripped every `\+`, the quantifier
    # after `\\` included.
    from messagefoundry.pipeline import dr_backup

    pattern = _one_edit(dr_backup._CHECKS_AT_END.pattern, *edit)
    re.compile(pattern)
    assert len(_backtracking_repeats(pattern)) == 1


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(("\\Z", "\\+\\*\\Z"), id="escaped-plus-and-star-are-literals"),
        pytest.param(("[0-9A-F]{4}", "[0-9A-F]{6}"), id="fixed-count"),
    ],
)
def test_the_dr_staging_check_matcher_walk_passes_what_cannot_backtrack(
    edit: tuple[str, str],
) -> None:
    # The control: the pattern with a literal or fixed-count edit passes.
    from messagefoundry.pipeline import dr_backup

    pattern = _one_edit(dr_backup._CHECKS_AT_END.pattern, *edit)
    re.compile(pattern)
    assert _backtracking_repeats(pattern) == []


@pytest.mark.parametrize(
    ("opcode", "pattern"),
    [
        pytest.param("BRANCH", "x(?:a|b*)y", id="branch"),
        pytest.param("SUBPATTERN", "(b*)", id="subpattern"),
        pytest.param("ASSERT_NOT", "(?!b*)c", id="assert-not"),
        pytest.param("ATOMIC_GROUP", "(?>a*b*)", id="atomic-group"),
        pytest.param("GROUPREF_EXISTS", "(a)?(?(1)b*|c)", id="conditional"),
    ],
)
def test_the_parsed_walk_fails_on_a_container_it_does_not_know(
    opcode: str, pattern: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The control for the fail-closed branch: the walk is made not to know one container opcode,
    # as a change to the private parser could do, and must raise rather than read it as clean.
    monkeypatch.setattr(sre_constants, opcode, object())
    with pytest.raises(AssertionError):
        _repeats(pattern)


@pytest.mark.parametrize(
    ("pattern", "backtracking"),
    [
        pytest.param("(?=a*)b", 1, id="lookahead"),
        pytest.param("(?<!a)(?!b*)c", 1, id="negative-lookahead"),
        pytest.param("(a)?(?(1)b|c*)", 2, id="conditional-else"),
        pytest.param("(a)?(?(1)b*|c)", 2, id="conditional-then"),
        pytest.param("(?>a*)b", 0, id="atomic-repeat-is-possessive"),
        pytest.param("(?>a*b*)c", 2, id="atomic-group-of-two-is-not"),
        pytest.param("x*+(?:y*+)", 0, id="possessive"),
    ],
)
def test_the_parsed_walk_descends_every_container(pattern: str, backtracking: int) -> None:
    # The real matcher has no lookaround, conditional or atomic group, so these plant one each, to
    # show the walk reads inside them.
    assert len(_backtracking_repeats(pattern)) == backtracking


def test_the_blind_spot_pin_records_expressions_not_just_counts() -> None:
    # A `path -> how many` pin only ever detects a change in ARITY: swapping one unscannable pattern
    # source for a different and more dangerous one in the same file keeps the count and the gate
    # stays green. That is the weaker property, and it is the only thing standing between the
    # docstring's honesty clause and drift. Demonstrated on the exact substitution that would slip
    # past, then asserted structurally against the real pin.
    before = "import re\ndef f(p, v):\n    return re.fullmatch(p, v)\n"
    after = "import re\ndef f(p, v):\n    return re.fullmatch(build_pattern(untrusted), v)\n"
    assert len(_regex_scan(before)[1]) == len(_regex_scan(after)[1])  # a count pin sees nothing...
    assert _regex_scan(before)[1] != _regex_scan(after)[1]  # ...an expression pin reds the build
    assert all(isinstance(v, tuple) for v in _UNSCANNABLE_RE_PATTERNS.values())


def test_a_wrapper_that_compiles_its_argument_is_read_at_the_call_site() -> None:
    # The clause that makes the webconsole walk non-vacuous. Planted, so it demonstrably bites.
    planted = 'from x import register_ui_action\nregister_ui_action("(a+)+$", None)\n'
    assert find_nested_quantifiers(planted) == ["(a+)+$"]
    # ...and the same shape hoisted to a constant, since that is how a route table would grow.
    hoisted = 'from x import register_ui_action\nP = "(a+)+$"\nregister_ui_action(P, None)\n'
    assert find_nested_quantifiers(hoisted) == ["(a+)+$"]
    # Anti-vacuity for the real tree: the console's route patterns are actually REACHED, not merely
    # walked past. Before the wrapper table the scanner resolved ZERO patterns in that whole package.
    resolved: list[str] = []
    for path in _py_files(_REPO / "messagefoundry_webconsole"):
        resolved += _scanned(path)[0]
    assert len(resolved) >= 25, f"the console route table stopped resolving: {len(resolved)}"
    assert any(p.startswith("^/ui/") for p in resolved), resolved


def test_the_walk_actually_covers_the_widened_roots() -> None:
    # Anti-vacuity: a typo'd root would make every clause below pass over an empty file list.
    walked = _py_files()
    for root in _SOURCE_ROOTS:
        assert any(p.is_relative_to(root) for p in walked), f"walked nothing under {root}"
    assert not any(".venv" in p.parts or "__pycache__" in p.parts for p in walked)
    # The clauses only bite because the widening happened, so the two root sets are pinned to explicit
    # basenames: a later narrowing has to edit a literal here rather than satisfy a tautology. (The
    # previous form, `_CRYPTO_ROOTS[:len(_SOURCE_ROOTS)] == _SOURCE_ROOTS`, was true by construction —
    # _CRYPTO_ROOTS is defined as `(*_SOURCE_ROOTS, …)` a few lines above it.)
    assert tuple(p.name for p in _SOURCE_ROOTS) == (
        "messagefoundry",
        "messagefoundry_webconsole",
        "messagefoundry_toolkit",
        "harness",
        "tee",
    )
    # Unchanged as a tuple across the tee/ move, which is what BACKLOG #282's gate widening consumes.
    # The toolkit joined with ADR 0201 slice 2, and the gate's WALK_ROOTS joined it in the same change.
    assert tuple(p.name for p in _CRYPTO_ROOTS) == (
        "messagefoundry",
        "messagefoundry_webconsole",
        "messagefoundry_toolkit",
        "harness",
        "tee",
        "scripts",
    )
    assert all(p.is_dir() for p in _CRYPTO_ROOTS)
    assert _XML_ROOTS == _CRYPTO_ROOTS  # the XML clause walks everything; see the registry comment
    for root in _XML_ROOTS:
        assert any(p.is_relative_to(root) for p in _py_files(*_XML_ROOTS)), f"nothing under {root}"


def test_scanner_flags_a_planted_pattern() -> None:
    # The guard must actually catch the shape it claims to, so a real regression can't pass silently.
    planted = 'import re\nBAD = re.compile("(a+)+$")\nOK = re.compile("^[a-z]+$")\n'
    assert find_nested_quantifiers(planted) == ["(a+)+$"]


def test_scanner_reads_a_bytes_pattern_rather_than_recording_it_as_a_blind_spot() -> None:
    # A regex over a byte buffer is a static literal like any other, so it is SCANNED, not pinned as
    # unscannable. Planted both inline and hoisted to a constant, so the clause demonstrably bites.
    planted = 'import re\nBAD = re.compile(rb"(a+)+$")\nOK = re.compile(rb"^[a-z]+$")\n'
    assert find_nested_quantifiers(planted) == ["(a+)+$"]
    assert _regex_scan(planted)[1] == []
    hoisted = 'import re\nP = rb"(a+)+$"\nBAD = re.compile(P)\n'
    assert find_nested_quantifiers(hoisted) == ["(a+)+$"]
    # A bytes name inside an f-string is its repr at runtime, so resolving it to its text would scan a
    # pattern that never runs. It stays a recorded blind spot instead.
    interpolated = 'import re\nP = b"\\\\"\nBAD = re.compile(f"(a{P}+)+")\n'
    assert _regex_scan(interpolated) == ([], ["f'(a{P}+)+'"])
    # One name bound to a str pattern in one scope and to bytes in another keeps the str one scanned.
    collided = (
        'import re\ndef f():\n    P = "(a+)+$"\n    return re.compile(P)\n'
        'def g():\n    P = b"x"\n    return P\n'
    )
    assert find_nested_quantifiers(collided) == ["(a+)+$"]
    # Anti-vacuity for the real tree: the one bytes pattern in it is resolved, escapes intact.
    source = (_REPO / "messagefoundry/parsing/x12/interchange.py").read_text(encoding="utf-8")
    assert r"[ \t\r\n\x0b\x0c]*IEA" in _regex_scan(source)[0]


def test_scanner_flags_a_constant_passed_pattern() -> None:
    # The inline-literal scanner was blind to the shape below: hoist the pattern to a module constant
    # and it vanished from the guard. Pass 1 resolves it, so the same shape is caught by name...
    by_name = 'import re\nBAD = "(a+)+$"\nOK = "^[a-z]+$"\nre.compile(BAD)\nre.match(OK, "x")\n'
    assert find_nested_quantifiers(by_name) == ["(a+)+$"]
    # ...composed with `+`...
    concat = 'import re\n_P = "(a+)"\nre.compile(_P + "+$")\n'
    assert find_nested_quantifiers(concat) == ["(a+)+$"]
    # ...and interpolated into an f-string (the shape this tree actually uses for shared fragments).
    interpolated = 'import re\n_P = "(a+)"\nre.compile(f"^{_P}+$")\n'
    assert find_nested_quantifiers(interpolated) == ["^(a+)+$"]


@pytest.mark.parametrize(
    "source",
    [
        # The re module reached through a NON-literal binding: both forms are ordinary Python, and
        # an attribute-only matcher hardcoded to the name `re` walked past every one of them.
        'import re as _re\n_re.compile("(a+)+$")\n',
        'from re import compile\ncompile("(a+)+$")\n',
        'from re import compile as rc\nrc("(a+)+$")\n',
        'from re import sub\nsub("(a+)+$", "x", "y")\n',
        # The pattern passed by KEYWORD: the old loop skipped any call with no positional args.
        'import re\nre.compile(pattern="(a+)+$")\n',
        'import re\nre.sub(pattern="(a+)+$", repl="x", string="y")\n',
        # Constants outside the module top level — the only scope the old resolver looked at.
        'import re\ndef f():\n    P = "(a+)+$"\n    return re.compile(P)\n',
        'import re\nclass C:\n    P = "(a+)+$"\nre.compile(C.P)\n',
        # A pattern TABLE, reached by iteration or by subscript.
        'import re\nPATS = ["(a+)+$"]\nfor p in PATS:\n    re.compile(p)\n',
        'import re\nPATS = {"x": "(a+)+$"}\nre.compile(PATS["x"])\n',
        'import re\nPATS = ("(a+)+$",)\nCOMPILED = [re.compile(p) for p in PATS]\n',
        # A first-party wrapper that compiles what it is handed (the console's route table).
        'from x import register_ui_action\nregister_ui_action("(a+)+$", None)\n',
    ],
    ids=[
        "aliased-module",
        "from-import",
        "from-import-aliased",
        "from-import-sub",
        "keyword-pattern",
        "keyword-pattern-sub",
        "function-local-constant",
        "class-attribute",
        "table-iterated",
        "table-subscripted",
        "table-comprehension",
        "pattern-wrapper",
    ],
)
def test_scanner_flags_every_binding_and_scope_a_pattern_can_arrive_through(source: str) -> None:
    assert find_nested_quantifiers(source) == ["(a+)+$"], source


@pytest.mark.parametrize(
    "pattern",
    [
        "(a+)+$",  # the classic, kept as the control
        "(a*)*$",
        "(\\d+)*$",
        "( a+ )+",  # re.VERBOSE spacing between the group and its quantifier
        # BRACE quantifiers: `{n,}` is unbounded and identical in effect to `+`/`*`. The previous
        # `[+*]`-only matcher saw NONE of these three.
        "(a{1,}){1,}",
        "(a+){1,}",
        "(a{2,})+",
        # NESTED groups: the previous `[^()]*` fence made any group containing parens invisible.
        "((a+)x)+",
        "((\\d+)|x)+",
        "(?P<name>a+)+",
    ],
)
def test_scanner_flags_every_catastrophic_shape_not_just_the_classic_one(pattern: str) -> None:
    assert _has_nested_quantifier(pattern), pattern


@pytest.mark.parametrize(
    "pattern",
    [
        "^[a-z]+$",
        "(abc)+",  # quantified group, nothing unbounded inside
        "(a+)",  # unbounded inside, group not quantified
        "(a{1,3}){1,3}",  # both quantifiers BOUNDED
        "(a+){2}",
        "(a+){2,5}",
        "(a+)?",
        "(a*+)*+",  # possessive: the ReDoS mitigation, e.g. redaction.py
        "(a+?)+?",  # lazy
        "\\(a+\\)+",  # ESCAPED parens: literal text, not a group
        "[({]+)+",  # a character class holding a paren/brace, not structure
        "(?:ab)+",  # non-capturing group, nothing unbounded inside
    ],
)
def test_scanner_does_not_flag_shapes_that_are_not_catastrophic(pattern: str) -> None:
    # The over-flagging half. A guard that reds on `(abc)+` or on a possessive quantifier would be
    # turned off, and the escaped-paren/character-class cases are where a naive matcher invents
    # structure that is not there.
    assert not _has_nested_quantifier(pattern), pattern


def test_scanner_does_not_guess_at_runtime_patterns() -> None:
    # A wrapper's parameter is unknowable statically; reporting it as a literal would be a fabricated
    # finding (and, worse, a fabricated clean bill of health when it resolved to something benign).
    runtime = "import re\ndef f(p):\n    return re.compile(p)\n"
    resolved, unresolved = _regex_scan(runtime)
    assert resolved == []
    assert unresolved == ["p"]  # ...but it IS counted, so the blind spot stays enumerated
    # A name bound to two different literals is ambiguous, not "whichever won".
    ambiguous = 'import re\nP = "(a+)+$"\ndef f():\n    P = "^ok$"\n    return re.compile(P)\n'
    assert _regex_scan(ambiguous)[0] == []
    # Nothing that merely LOOKS like an re call is read: a same-named method on another object, and
    # an re function name that was never imported from re.
    for benign in (
        'import re\nclass X:\n    def compile(self, p): ...\nX().compile("(a+)+$")\n',
        'from mymod import compile\ncompile("(a+)+$")\n',
    ):
        assert _regex_scan(benign) == ([], []), benign


def test_single_json_parser() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+(?:orjson|ujson|simplejson|rapidjson|cjson)\b", re.M
    )
    offenders = [
        str(p.relative_to(_REPO))
        for p in _py_files()
        if forbidden.search(p.read_text(encoding="utf-8"))
    ]
    assert not offenders, f"alternate JSON parser imported (use stdlib json) in: {offenders}"


def test_single_url_parser() -> None:
    # urlparse splits params differently from urlsplit and is a classic SSRF parser-confusion source;
    # keep urlsplit as the one URL parser so the egress check and the request stay consistent.
    forbidden = re.compile(r"\burlparse\b")
    offenders = [
        str(p.relative_to(_REPO))
        for p in _py_files()
        if forbidden.search(p.read_text(encoding="utf-8"))
    ]
    assert not offenders, f"urlparse used (use urllib.parse.urlsplit) in: {offenders}"


# --- ASVS 1.5.3: the XML parse-surface allowlist -----------------------------
#
# XML is the one data type this codebase parses with FOUR libraries. 1.5.1 is Pass because each is
# hardened at its own construction site — but nothing bound them together, so a fifth surface (or an
# unhardened re-use of an existing library) could land on review alone. This clause makes any NEW XML
# parse surface in the walked packages a build failure.

#: Top-level modules that parse XML. ``signxml`` is here because it parses XML through lxml — a new
#: module importing it would otherwise slip a whole XML surface past the gate — and ``openpyxl`` and
#: its siblings because OOXML/ODF *are* XML: ``load_workbook`` parses the package's XML parts with no
#: defusing at all. openpyxl is imported in a walked root TODAY (``harness/acceptance/report.py``), so
#: leaving it out while listing five libraries that appear nowhere in the tree was the gate
#: under-stating itself; ``tests/test_csv_formula_consistency.py``'s ``_SPREADSHEET_LIBS`` already
#: enumerated the same family. The remaining names are absent from the tree and listed
#: **pre-emptively**: stdlib ``pyexpat`` is directly importable and the others are one ``uv add`` away,
#: so naming them now means an added dependency trips the gate instead of sliding past. The clause
#: still matches *statically imported* module names only — see the docstring's blind-spot section.
#: Entries match as dotted prefixes, which is what lets the engine's vendored defusedxml copy, whose
#: top level is ``messagefoundry``, be one entry here.
_VENDORED_DEFUSEDXML = "messagefoundry._vendor.defusedxml"
_XML_PARSER_MODULES = frozenset(
    {
        "xml",
        "lxml",
        "defusedxml",
        _VENDORED_DEFUSEDXML,
        "xmlschema",
        "signxml",
        "pyexpat",
        "xmltodict",
        "bs4",
        "untangle",
        "xmlsec",
        "zeep",
        # OOXML / ODF readers and writers — XML under the wrapper. Kept in step with
        # tests/test_csv_formula_consistency.py's _SPREADSHEET_LIBS.
        "openpyxl",
        "xlsxwriter",
        "xlwt",
        "odf",
        "odfpy",
        "pyexcel",
    }
)

#: The sanctioned XML parse surfaces, each with the hardening that makes it safe. Written against
#: ACTUAL import statements: a module that reaches a parser only through ``parsing/xml/_deps.py``
#: (``harden.py``, ``schema.py``, ``signature.py``, ``wsdl.py``, ``parsing/xml/message.py``) is NOT
#: listed — listing it would record a parse surface where there is none and make the stale-entry
#: check below unenforceable.
_XML_PARSER_ALLOWLIST = {
    "messagefoundry/parsing/message.py": (
        "the vendored defusedxml copy (messagefoundry/_vendor/defusedxml) ElementTree.fromstring with "
        "forbid_dtd/forbid_entities/forbid_external in RawMessage.xml(); the xml.etree import beside it is TYPE_CHECKING-only (Element, for hints)"
    ),
    "messagefoundry_toolkit/corepoint_import.py": (
        "the vendored defusedxml copy's ElementTree.fromstring with forbid_dtd/forbid_entities/"
        "forbid_external, isolated "
        "in _hardened_fromstring() so tests/test_xml_parser_consistency.py drives THAT surface "
        "directly rather than the whole import (a structural 'no <ActionList>' refusal would make the "
        "hostile-corpus leg vacuous); the xml.etree import beside it is the ParseError type plus a "
        "TYPE_CHECKING-only Element hint. A Corepoint <Package> export is untrusted operator-supplied "
        "data (ADR 0086 §2(a'))"
    ),
    "messagefoundry/api/svg_sanitize.py": (
        "the vendored defusedxml copy with forbid_entities/forbid_external (forbid_dtd OFF, so an entity-free SVG 1.1 "
        "DOCTYPE parses) over an SVG attachment's bytes, for the download route's served copy only "
        "(ASVS 1.3.4, ADR 0105 amendment 2026-09-28); the xml.etree import beside it is the "
        "ParseError type plus the Element hint. tests/test_svg_sanitize.py drives the shared hostile "
        "corpus of tests/test_xml_parser_consistency.py through it and records the one accepted entry"
    ),
    "messagefoundry/_vendor/defusedxml/common.py": (
        "the vendored defusedxml 0.7.1 itself (messagefoundry/_vendor/defusedxml/README.md): it imports "
        "xml.parsers.expat only to check that pyexpat is present. It also builds the parse, "
        "iterparse and fromstring wrappers ElementTree.py exports, and parses nothing itself"
    ),
    "messagefoundry/_vendor/defusedxml/ElementTree.py": (
        "the vendored defusedxml 0.7.1 itself: DefusedXMLParser subclasses the stdlib pure-Python "
        "XMLParser and installs the DTD, entity and external-reference handlers that raise. Its "
        "bytes are pinned to upstream by tests/test_vendored_defusedxml.py, and the refusal each "
        "caller relies on is pinned by tests/test_xml_refusal_guard.py"
    ),
    "messagefoundry/parsing/xml/_deps.py": (
        "the single lazy loader for the [xml] extra (lxml, xmlschema, signxml) — every consumer in "
        "parsing/xml/ goes through it, and lxml parsing is hardened once in harden.py"
    ),
    "messagefoundry/parsing/x12/_deps.py": (
        "the vendored defusedxml copy's ElementTree.parse with forbid_dtd/forbid_entities/"
        "forbid_external, isolated in _parse_map_xml() so tests/test_xml_parser_consistency.py "
        "drives THAT surface directly (the reader around it turns a refusal into an empty set). Its "
        "input is the map XML inside the installed pyx12 package, never interchange data; the "
        "ParseError import beside it is the exception type"
    ),
    "messagefoundry/transports/soap.py": (
        "xml.sax well-formedness gate with external general/parameter entities off; it has no "
        "extraction API (a no-op ContentHandler), so it accepts or refuses and returns nothing"
    ),
    "harness/acceptance/runner.py": (
        "xml.etree over pytest's junit.xml, which the harness generates itself into its own "
        "TemporaryDirectory moments earlier — trusted, locally-produced input that never leaves the "
        "harness process. It is a HARNESS surface: no engine data reaches it"
    ),
    "harness/acceptance/report.py": (
        "openpyxl load_workbook over the operator's own acceptance spreadsheet, opened from a path "
        "the operator passes on the harness command line — trusted, locally-supplied input, and a "
        "HARNESS surface no engine data reaches. The formula-injection half of this write-back is "
        "ASVS 1.2.10's, held by tests/test_csv_formula_consistency.py"
    ),
    "scripts/hooks/runbook_take_prompt.py": (
        "openpyxl load_workbook(read_only=True, data_only=True) over the owner's own local runbook "
        "workbook, in read_book() — a dev hook under scripts/ that the wheel does not ship, and a "
        "surface no engine data reaches. NOT fully defused: openpyxl uses defusedxml only where it "
        "is installed, and on the tools interpreter that runs the hook (openpyxl 3.1.5, checked "
        "2026-11-28) it is not. There openpyxl reads workbook-level parts with lxml under "
        "resolve_entities=False, but worksheet and shared-string parts with the stdlib "
        "xml.etree iterparse, which expands an internal DTD entity (measured). load_workbook takes "
        "no keyword that changes this. A DOCTYPE or ENTITY in any XML part refuses the workbook "
        "before openpyxl parses it, so the entity expansion is unreachable through this hook. "
        "Recorded by owner decision 2026-11-28; "
        "tests/test_xml_parser_consistency.py records it as outside the corpus"
    ),
    "scripts/ci/tooling_receipt.py": (
        "the vendored defusedxml copy's ElementTree.parse over pytest's junit.xml, written by the `tooling` job's own "
        "pytest invocation seconds earlier in the same runner workspace — the same shape as "
        "harness/acceptance/runner.py above, and a CI surface no engine data reaches. defusedxml "
        "rather than the stdlib parser that entry uses: its parse() forbids entity expansion and "
        "external references by default, so the XXE class is closed at the construction site even "
        "though the input is locally produced. Trusted-input arguments are the ones that rot when a "
        "file is later reused, so the safe parser is the entry's justification and the provenance is "
        "only why the residual risk is nil"
    ),
}

#: Modules allowed to reach lxml through ``parsing/xml/_deps.py``'s lazy loaders. The import clause
#: above matches XML *module names*, and the canonical in-tree route to lxml imports none:
#: ``from messagefoundry.parsing.xml._deps import load_lxml``. A new file could therefore call
#: ``load_lxml().fromstring(untrusted_body)`` — lxml's permissive defaults, no DOCTYPE refusal — and
#: the module-name clause would stay green, which is exactly the "unhardened re-use of an existing
#: library" the allowlist claims to catch. Five files already reach lxml this way, so the pattern is
#: established rather than hypothetical.
_XML_DEPS_CONSUMERS = frozenset(
    {
        "messagefoundry/parsing/xml/harden.py",
        "messagefoundry/parsing/xml/message.py",
        "messagefoundry/parsing/xml/schema.py",
        "messagefoundry/parsing/xml/signature.py",
        "messagefoundry/parsing/xml/wsdl.py",
    }
)

#: The lxml entry points that construct or run a parser. They must appear in ``harden.py`` ONLY —
#: that is the allowlist's own recorded rationale for the ``_deps.py`` entry ("lxml parsing is
#: hardened once in harden.py"), turned into a checked fact instead of a comment.
#:
#: At least these, across ``lxml.etree``, ``lxml.html`` and ``lxml.objectify``. The set held four
#: names until vault BACKLOG #2703, so a streaming parse, a pull parser, an HTML parser or an XSLT
#: transform built beside the hardened parser read as no parse at all. It is a deny-list, so an entry
#: point lxml adds later is outside it. :data:`_LXML_NON_PARSING_READS` is what catches that one.
_LXML_PARSE_CALLS = frozenset(
    {
        # Parser classes, and the functions that hand one out or make one the process default.
        "XMLParser",
        "ETCompatXMLParser",
        "HTMLParser",
        "XHTMLParser",
        "XMLPullParser",
        "HTMLPullParser",
        "makeparser",
        "get_default_parser",
        "set_default_parser",
        # Functions that parse a document, a fragment or a stream.
        "fromstring",
        "fromstringlist",
        "parse",
        "parseid",
        "iterparse",
        "XML",
        "HTML",
        "XMLID",
        "XMLDTDID",
        "document_fromstring",
        "fragment_fromstring",
        "fragments_fromstring",
        # ``ElementTree(file=...)`` and the validators parse the file they are handed.
        "ElementTree",
        "DTD",
        "XMLSchema",
        "RelaxNG",
        "Schematron",
        # A transform compiles a stylesheet that can read files and the network, and XInclude pulls
        # other documents in.
        "XSLT",
        "XInclude",
    }
)
#: Methods of a parsed lxml tree that transform it or pull further documents into it. The receiver
#: is whatever ``harden.py`` returned, which no static walk can type, so these match on any receiver.
#: ``xmlschema`` and ``relaxng`` are here because the schema they are handed can include another
#: document. NOT COVERED, at least: a tree's own ``parse`` and a parser's ``feed``, which also read
#: a new document. Either name on any receiver would match ``ast.parse`` and every other parser in
#: the tree, so the walk does not look for them.
_LXML_TREE_METHODS = frozenset({"xslt", "xinclude", "xmlschema", "relaxng"})
#: lxml's own modules. A read of one off an lxml binding is a hop to that module, and the name read
#: off the hop is the one reported.
_LXML_SUBMODULES = frozenset({"etree", "html", "objectify"})
#: What the walk reports for an lxml star import and for a ``getattr`` on an lxml binding. Neither
#: names an entry point, and either one reaches every entry point.
_LXML_STAR_IMPORT = "import *"
_LXML_GETATTR = "getattr"
_LXML_REPORTED = _LXML_PARSE_CALLS | _LXML_TREE_METHODS | {_LXML_STAR_IMPORT, _LXML_GETATTR}
#: Everything a file outside ``harden.py`` reads off an lxml binding today. None of it parses:
#: ``tostring`` serialises a tree, and ``XPathError`` and ``C14NError`` are exception classes
#: (``parsing/xml/signature.py`` catches the second, BACKLOG #2816). This is the allow-list
#: behind the deny-list above, so an entry point that :data:`_LXML_PARSE_CALLS` does not name still
#: fails until someone reads what it does and adds it to one of the two.
_LXML_NON_PARSING_READS = frozenset({"tostring", "XPathError", "C14NError"})
#: The ``_deps.py`` loader that returns the ``lxml.etree`` module.
_LXML_LOADERS = frozenset({"load_lxml"})
_LXML_PARSE_HOME = "messagefoundry/parsing/xml/harden.py"


def _xml_parser_imports(source: str, package: str = "") -> set[str]:
    """XML-parser modules imported by ``source`` (AST, so indentation is irrelevant).

    An AST walk rather than a line-anchored regex on purpose: four of this tree's ten XML imports are
    indented — one inside ``if TYPE_CHECKING:`` and three inside function-local ``try`` blocks — and a
    ``^(?:import|from)`` matcher would miss every ``_deps.py`` loader while still reporting green.

    Every name is matched as a dotted prefix, and a ``from X import Y`` also offers ``X.Y``. A dotted
    entry such as the vendored defusedxml copy is also matched by an import of any package between
    its top level and itself (``from messagefoundry import _vendor``), because attribute access
    reaches the parser from there. Its bare top level (``messagefoundry``) is not, or every engine
    module would match. ``package`` is the dotted package ``source`` sits in; a relative import is
    resolved against it, and skipped when ``package`` is not given.
    """
    names: set[str] = set()
    #: What the import makes reachable by attribute access: the module an `import` names, or each
    #: `X.Y` a `from X import Y` binds. Only these can lead on to a parser below them.
    bound: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            bound |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            if node.level and not package:
                continue
            base = package.rsplit(".", node.level - 1)[0] if node.level else ""
            module = ".".join(p for p in (base, node.module or "") if p)
            names.add(module)
            bound |= {f"{module}.{a.name}" for a in node.names}
    names |= bound
    return {
        entry
        for entry in _XML_PARSER_MODULES
        if any(name == entry or name.startswith(entry + ".") for name in names)
        or any("." in name and entry.startswith(name + ".") for name in bound)
    }


def _package_of(path: Path) -> str:
    """The dotted package a repository file sits in, for resolving its relative imports."""
    return ".".join(path.relative_to(_REPO).parent.parts)


def test_xml_parsers_are_confined_to_the_allowlist() -> None:
    offenders = sorted(
        f"{path.relative_to(_REPO).as_posix()}: {sorted(mods)}"
        for path in _py_files(*_XML_ROOTS)
        if (mods := _xml_parser_imports(path.read_text(encoding="utf-8"), _package_of(path)))
        and path.relative_to(_REPO).as_posix() not in _XML_PARSER_ALLOWLIST
    )
    assert not offenders, (
        "new XML parse surface(s) outside the ASVS 1.5.3 allowlist. Harden the parser at its "
        "construction site, add it to tests/test_xml_parser_consistency.py's corpus, and record it "
        f"in _XML_PARSER_ALLOWLIST: {offenders}"
    )


_XML_DEPS_LOADERS = frozenset({"load_lxml", "load_xmlschema", "load_signxml"})


def _deps_loader_users(source: str) -> set[str]:
    """References to ``parsing/xml/_deps``'s lazy loaders — the import-free route to a raw parser.

    Matches all three spellings: the ``from … import load_lxml`` (absolute or relative), a bare
    ``load_lxml`` name, and the ``_deps.load_lxml`` attribute form.
    """
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("_deps"):
            found |= {a.name for a in node.names if a.name in _XML_DEPS_LOADERS}
        elif isinstance(node, ast.Name) and node.id in _XML_DEPS_LOADERS:
            found.add(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in _XML_DEPS_LOADERS:
            found.add(node.attr)
    return found


def test_the_deps_loader_route_to_a_raw_parser_is_confined_too() -> None:
    # The bypass the module-name clause structurally cannot see: `from ..._deps import load_lxml`
    # imports no XML module, so `load_lxml().fromstring(untrusted)` would keep the gate green.
    offenders = sorted(
        f"{rel}: {sorted(names)}"
        for path in _py_files(*_XML_ROOTS)
        if (names := _deps_loader_users(path.read_text(encoding="utf-8")))
        and (rel := path.relative_to(_REPO).as_posix()) not in _XML_DEPS_CONSUMERS
    )
    assert not offenders, (
        "a module outside parsing/xml/ reaches an XML parser through the _deps lazy loaders, "
        "bypassing the import allowlist. Parse through messagefoundry.parsing.xml.harden instead, or "
        f"record it in _XML_DEPS_CONSUMERS: {offenders}"
    )
    # Anti-vacuity: the matcher really does see the shape, in every spelling it could arrive in.
    for planted in (
        "from messagefoundry.parsing.xml._deps import load_lxml\nx = load_lxml()\n",
        "from ._deps import load_lxml\nx = load_lxml().fromstring(body)\n",
        "from messagefoundry.parsing.xml import _deps\nx = _deps.load_lxml()\n",
    ):
        assert _deps_loader_users(planted) == {"load_lxml"}, planted
    assert _deps_loader_users("import os\nload_config()\n") == set()


def _dotted(node: ast.AST) -> str | None:
    """``a.b.c`` for a ``Name`` or an ``Attribute`` chain that ends in one, else ``None``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join(reversed([*parts, node.id]))


def _lxml_reads(source: str) -> set[str]:
    """Every name ``source`` reads off an lxml binding or imports from an lxml module.

    A binding is any of:

    * the name ``etree``, which is what every consumer in this tree calls the module, unless the
      file imports something that is not lxml under that name;
    * a name an ``import lxml...`` or a ``from lxml... import`` binds, under any alias;
    * what a :data:`_LXML_LOADERS` call returns: called in place, awaited, picked by ``or`` or by
      a conditional expression, bound by ``:=``, assigned to a name, given as a parameter's
      default, or returned by a function or a lambda defined in the file;
    * a name assigned from another binding.

    Three kinds of name match as an attribute of ANY receiver, because no static walk can type the
    receiver: an attribute a binding was assigned to (``self._lx = load_lxml()`` makes ``c._lx``
    lxml too), a name bound in a class body, and a decorated function that returns a binding, which
    is how a property looks. A function that returns a binding counts as a loader when it is called
    on any receiver, for the same reason, and so does a loader kept on an attribute. The name
    ``etree`` is the exception: ``xml.etree`` is the stdlib's, so an attribute called ``etree``
    matches only on the receiver it was assigned through.

    The name reported is the first one read off the binding. A hop through
    :data:`_LXML_SUBMODULES` is not a read (``lxml.etree.parse`` reports ``parse``), and neither is
    anything further down the chain (``etree.XPathError.__name__`` reports ``XPathError``). A read
    counts whether or not it is called. Three more shapes are reported under their own names: a
    :data:`_LXML_TREE_METHODS` name read off any receiver, ``getattr`` on a binding, and a star
    import from an lxml module.

    THIS ERRS TOWARDS ACCUSING, AND IT STILL MISSES THINGS. It reads one file and ignores scope, so
    a name bound to lxml anywhere in the file counts everywhere in it, and a method that shares its
    name with a loader counts as one. It does not follow, at least, a binding passed as an argument,
    returned through a call that wraps it (``cast(Any, load_lxml())``), unpacked from a tuple,
    bound by ``with`` or ``for``, stored in a container, or imported from another first-party
    module. Only the bare name ``etree`` survives those.
    """
    nodes = list(ast.walk(ast.parse(source)))
    bindings: set[str] = set()
    on_any_receiver: set[str] = set()
    loaders = set(_LXML_LOADERS)
    found: set[str] = set()

    def is_loader(node: ast.AST) -> bool:
        if isinstance(node, ast.Attribute) and node.attr in loaders:
            return True
        return _dotted(node) in loaders

    def is_lxml(node: ast.AST) -> bool:
        if isinstance(node, (ast.NamedExpr, ast.Await)):
            return is_lxml(node.value)
        if isinstance(node, ast.IfExp):
            return is_lxml(node.body) or is_lxml(node.orelse)
        if isinstance(node, ast.BoolOp):
            return any(is_lxml(value) for value in node.values)
        if isinstance(node, ast.Call):
            return is_loader(node.func)
        if _dotted(node) in bindings:
            return True
        if not isinstance(node, ast.Attribute):
            return False
        if node.attr in on_any_receiver:
            return True
        return node.attr in _LXML_SUBMODULES and is_lxml(node.value)

    functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    returned: list[ast.expr] = []
    assigned: list[tuple[list[ast.expr], ast.expr]] = []
    class_level: set[int] = set()
    etree_is_foreign = False
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "lxml" or alias.name.startswith("lxml."):
                    bindings.add(alias.asname or "lxml")
                elif (alias.asname or alias.name) == "etree":
                    etree_is_foreign = True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            from_lxml = not node.level and (module == "lxml" or module.startswith("lxml."))
            for alias in node.names:
                local = alias.asname or alias.name
                if not from_lxml:
                    if alias.name in _LXML_LOADERS:
                        loaders.add(local)
                    etree_is_foreign = etree_is_foreign or local == "etree"
                elif alias.name == "*":
                    found.add(_LXML_STAR_IMPORT)
                else:
                    bindings.add(local)
                    if not (module == "lxml" and alias.name in _LXML_SUBMODULES):
                        found.add(alias.name)
        elif isinstance(node, ast.Return) and node.value is not None:
            returned.append(node.value)
        elif (assignment := _assignment(node)) is not None:
            assigned.append(assignment)
        elif isinstance(node, ast.ClassDef):
            class_level |= {
                id(target)
                for stmt in node.body
                if (in_body := _assignment(stmt)) is not None
                for target in in_body[0]
            }
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if not isinstance(node, ast.Lambda):
                functions.append(node)
            # A parameter's default binds its name, exactly as an assignment would.
            spec = node.args
            positional = [*spec.posonlyargs, *spec.args]
            defaults: list[tuple[ast.arg, ast.expr | None]] = [
                *zip(
                    positional[len(positional) - len(spec.defaults) :], spec.defaults, strict=True
                ),
                *zip(spec.kwonlyargs, spec.kw_defaults, strict=True),
            ]
            for arg, default in defaults:
                if default is not None:
                    assigned.append(([ast.Name(id=arg.arg, ctx=ast.Store())], default))
    if not etree_is_foreign:
        bindings.add("etree")

    # To a fixed point, because `E = etree` can sit above the line that binds `etree`.
    grew = True
    while grew:
        before = len(bindings) + len(on_any_receiver) + len(loaders)
        # Almost no file returns an lxml binding, so the per-function walk is paid only where one does.
        if any(is_lxml(value) for value in returned):
            for function in functions:
                if any(
                    isinstance(inner, ast.Return)
                    and inner.value is not None
                    and is_lxml(inner.value)
                    for inner in ast.walk(function)
                ):
                    loaders.add(function.name)
                    if function.decorator_list:
                        on_any_receiver.add(function.name)
        for targets, value in assigned:
            if is_lxml(value):
                for target in targets:
                    if (name := _dotted(target)) is None:
                        continue
                    bindings.add(name)
                    # `xml.etree` is the stdlib's, so `etree` never matches on a bare receiver.
                    if isinstance(target, ast.Attribute) and target.attr != "etree":
                        on_any_receiver.add(target.attr)
                    elif id(target) in class_level and name != "etree":
                        on_any_receiver.add(name)
            elif is_loader(value) or (isinstance(value, ast.Lambda) and is_lxml(value.body)):
                loaders |= {name for target in targets if (name := _dotted(target)) is not None}
                # A loader kept on an attribute is called through any receiver, like a method.
                loaders |= {target.attr for target in targets if isinstance(target, ast.Attribute)}
        grew = len(bindings) + len(on_any_receiver) + len(loaders) > before

    for node in nodes:
        if isinstance(node, ast.Attribute):
            # A hop to a submodule is not itself a read. A tree method counts on any receiver,
            # called or not, like every other name here.
            if node.attr in _LXML_TREE_METHODS or (
                node.attr not in _LXML_SUBMODULES and is_lxml(node.value)
            ):
                found.add(node.attr)
        elif (
            isinstance(node, ast.Call)
            and _dotted(node.func) == "getattr"
            and node.args
            and is_lxml(node.args[0])
        ):
            found.add(_LXML_GETATTR)
    return found


def _assignment(node: ast.AST) -> tuple[list[ast.expr], ast.expr] | None:
    """``(targets, value)`` for an assignment, an annotated one or a ``:=``, else ``None``."""
    if isinstance(node, ast.Assign):
        return node.targets, node.value
    if isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
        return [node.target], node.value
    return None


def _lxml_parse_call_sites(source: str) -> set[str]:
    """The lxml parse entry points ``source`` reaches, by name: the :func:`_lxml_reads` that are in
    :data:`_LXML_PARSE_CALLS` or are one of the three shapes reported under their own names."""
    return _lxml_reads(source) & _LXML_REPORTED


#: The one shape the guard caught before vault BACKLOG #2703: a four-name set, matched as a call on
#: a binding named ``etree``. It is the baseline the planted shapes further down are measured against.
_LXML_PLANTED_BASELINE = ("etree = load_lxml()\nr = etree.fromstring(body)\n", {"fromstring"})


def test_lxml_parsing_really_is_hardened_in_exactly_one_place() -> None:
    # _XML_PARSER_ALLOWLIST's rationale for the _deps.py entry is "lxml parsing is hardened once in
    # harden.py". That was a comment; this makes it a fact. An lxml parse entry point reached from
    # anywhere else is an unhardened parse, whatever the file calls the module.
    reads = {
        rel: _lxml_reads(path.read_text(encoding="utf-8"))
        for path in _py_files(*_XML_ROOTS)
        if (rel := path.relative_to(_REPO).as_posix()) != _LXML_PARSE_HOME
    }
    assert reads, f"no python files under {_XML_ROOTS}; the walk would pass over nothing"
    offenders = sorted(
        f"{rel}: {sorted(found & _LXML_REPORTED)}"
        for rel, found in reads.items()
        if found & _LXML_REPORTED
    )
    assert not offenders, (
        f"lxml parsed outside {_LXML_PARSE_HOME} (its hardened parser is the only sanctioned "
        f"construction site): {offenders}"
    )
    # The deny-list names the entry points somebody thought of. This catches the rest: a name read
    # off an lxml binding that nobody has classified yet.
    unclassified = sorted(
        f"{rel}: {sorted(found - _LXML_NON_PARSING_READS)}"
        for rel, found in reads.items()
        if found - _LXML_NON_PARSING_READS
    )
    assert not unclassified, (
        f"read off an lxml binding outside {_LXML_PARSE_HOME} and not yet classified. If it "
        "constructs or runs a parser, move the call into harden.py and add the name to "
        f"_LXML_PARSE_CALLS; if it cannot, add it to _LXML_NON_PARSING_READS: {unclassified}"
    )
    stale = sorted(_LXML_NON_PARSING_READS - set().union(*reads.values()))
    assert not stale, f"allowed as a non-parsing lxml read, and no file reads it any more: {stale}"
    # Anti-vacuity in both directions: harden.py really does hold them, and the matcher really bites.
    home = (_REPO / _LXML_PARSE_HOME).read_text(encoding="utf-8")
    assert {"XMLParser", "fromstring"} <= _lxml_parse_call_sites(home)
    source, expected = _LXML_PLANTED_BASELINE
    assert _lxml_parse_call_sites(source) == expected
    assert not _LXML_NON_PARSING_READS & _LXML_REPORTED


#: Shapes the guard returned nothing for before vault BACKLOG #2703, each with what the walk must
#: now report. Measured by running the old matcher over these same sources before it was widened:
#: it missed every one.
_LXML_PLANTED_SHAPES: tuple[tuple[str, set[str]], ...] = (
    # An entry point outside the old four-name set, on the binding the old guard did key on.
    ("etree = load_lxml()\nfor _ in etree.iterparse(src):\n    pass\n", {"iterparse"}),
    ("etree = load_lxml()\np = etree.XMLPullParser()\n", {"XMLPullParser"}),
    ("etree = load_lxml()\np = etree.HTMLParser()\n", {"HTMLParser"}),
    ("etree = load_lxml()\nt = etree.XSLT(doc)\n", {"XSLT"}),
    # The access control argument changes nothing: the transform is still built outside harden.py.
    (
        "etree = load_lxml()\nt = etree.XSLT(doc, access_control=etree.XSLTAccessControl.DENY_ALL)\n",
        {"XSLT"},
    ),
    ("etree = load_lxml()\ns = etree.XMLSchema(file=path)\n", {"XMLSchema"}),
    # One of the old four names, on a binding that is not called `etree`.
    ("import lxml.etree as ET\nr = ET.fromstring(body)\n", {"fromstring"}),
    ("from lxml import etree as E\nr = E.parse(src)\n", {"parse"}),
    ("import lxml.etree\nr = lxml.etree.XML(body)\n", {"XML"}),
    ("from lxml import html\nr = html.document_fromstring(body)\n", {"document_fromstring"}),
    ("lx = load_lxml()\nr = lx.fromstring(body)\n", {"fromstring"}),
    ("lx = _deps.load_lxml()\np = lx.XMLParser()\n", {"XMLParser"}),
    ("r = load_lxml().XML(body)\n", {"XML"}),
    ("r = (lx := load_lxml()).fromstring(body)\n", {"fromstring"}),
    ("from ._deps import load_lxml as ll\nr = ll().fromstring(body)\n", {"fromstring"}),
    ("def _lx():\n    return load_lxml()\n\n\nr = _lx().fromstring(body)\n", {"fromstring"}),
    ("mk = lambda: load_lxml()\nr = mk().fromstring(body)\n", {"fromstring"}),
    (
        "class C:\n"
        "    def __init__(self):\n"
        "        self._lx = load_lxml()\n"
        "    def go(self, body):\n"
        "        return self._lx.fromstring(body)\n",
        {"fromstring"},
    ),
    # The same attribute read through another receiver, and one bound in the class body.
    (
        "class C:\n"
        "    def __init__(self):\n"
        "        self._lx = load_lxml()\n\n\n"
        "def go(c, body):\n"
        "    return c._lx.fromstring(body)\n",
        {"fromstring"},
    ),
    (
        "class C:\n"
        "    _lx = load_lxml()\n"
        "    def go(self, body):\n"
        "        return self._lx.fromstring(body)\n",
        {"fromstring"},
    ),
    # A property: a decorated function that returns the module, read and never called.
    (
        "class C:\n"
        "    @cached_property\n"
        "    def lx(self):\n"
        "        return load_lxml()\n"
        "    def go(self, body):\n"
        "        return self.lx.fromstring(body)\n",
        {"fromstring"},
    ),
    # The loader's result reached through a conditional, an `or`, a default and an await.
    ("lx = load_lxml() if enabled else None\nr = lx.fromstring(body)\n", {"fromstring"}),
    ("lx = cached or load_lxml()\nr = lx.fromstring(body)\n", {"fromstring"}),
    ("def go(body, lx=load_lxml()):\n    return lx.fromstring(body)\n", {"fromstring"}),
    ("def go(body, *, lx=load_lxml()):\n    return lx.fromstring(body)\n", {"fromstring"}),
    (
        "async def aload():\n"
        "    return load_lxml()\n\n\n"
        "async def go(body):\n"
        "    lx = await aload()\n"
        "    return lx.fromstring(body)\n",
        {"fromstring"},
    ),
    # A second-order alias, written above the line that binds the name it copies.
    ("def go(body):\n    return E.fromstring(body)\n\n\nE = etree\n", {"fromstring"}),
    # The entry point imported by name, so no attribute access is left to match.
    ("from lxml.etree import iterparse\nr = iterparse(src)\n", {"iterparse"}),
    ("from lxml.etree import fromstring as fs\nr = fs(body)\n", {"fromstring"}),
    ("from lxml.etree import *\nr = fromstring(body)\n", {_LXML_STAR_IMPORT}),
    # Read but not called on that line, and looked up by a name the walk cannot see.
    ("etree = load_lxml()\nmake = etree.XMLParser\np = make()\n", {"XMLParser"}),
    ("etree = load_lxml()\nr = getattr(etree, name)(body)\n", {_LXML_GETATTR}),
    # A transform, an inclusion or a schema run as a method of an already-parsed tree, and the
    # same method read first and called later.
    ("out = tree.xslt(sheet)\n", {"xslt"}),
    ("tree.xinclude()\n", {"xinclude"}),
    ("ok = tree.xmlschema(schema)\n", {"xmlschema"}),
    ("ok = tree.relaxng(grammar)\n", {"relaxng"}),
    ("run = tree.xslt\nout = run(sheet)\n", {"xslt"}),
    # An entry point read off the module where the file also keeps a binding under that name.
    (
        "etree = load_lxml()\nns.iterparse = etree\nfor _ in etree.iterparse(src):\n    pass\n",
        {"iterparse"},
    ),
    # The loader itself kept on an attribute, and called through another receiver.
    (
        "class C:\n"
        "    def __init__(self):\n"
        "        self._load = load_lxml\n\n\n"
        "def go(c, body):\n"
        "    return c._load().fromstring(body)\n",
        {"fromstring"},
    ),
)

#: Sources the deny-list must stay silent on, each with every name the walk reads off an lxml
#: binding in it. That second half is what the allow-list sees: one name per chain, a hop through
#: an lxml module is not a read, and a binding that is not lxml reads nothing.
_LXML_PLANTED_CLEAN: tuple[tuple[str, set[str]], ...] = (
    # What the four other ``_deps.py`` consumers do with the module.
    ("etree = load_lxml()\nout = etree.tostring(root, encoding='utf-8')\n", {"tostring"}),
    ("etree = load_lxml()\ntry:\n    pass\nexcept etree.XPathError:\n    pass\n", {"XPathError"}),
    ("etree = load_lxml()\nroot = etree.Element('probe')\n", {"Element"}),
    ("etree = load_lxml()\nname = etree.XPathError.__name__\n", {"XPathError"}),
    ("import lxml.etree\nout = lxml.etree.tostring(root)\n", {"tostring"}),
    ("from lxml import etree\nout = etree.tostring(root)\n", {"tostring"}),
    ("from lxml.etree import tostring\nout = tostring(root)\n", {"tostring"}),
    (
        "etree = load_lxml()\nserialise = etree.tostring\nout = serialise.__call__(root)\n",
        {"tostring"},
    ),
    # The same entry point names on a binding that is not lxml.
    ("import ast\ntree = ast.parse(source)\n", set()),
    ("import json\nvalue = json.loads(text)\n", set()),
    ("from html.parser import HTMLParser\np = HTMLParser()\n", set()),
    ("from xml.sax import make_parser\np = make_parser()\n", set()),
    ("from messagefoundry.parsing.xml import harden\nroot = harden.parse_xml(body)\n", set()),
    ("value = getattr(settings, name)\n", set()),
    # The stdlib's ElementTree under the name every lxml consumer uses. The import allow-list
    # above is what holds a stdlib parser, so this walk must not call it lxml.
    ("import xml.etree.ElementTree as etree\nroot = etree.fromstring(body)\n", set()),
    ("import xml.etree.ElementTree\nroot = xml.etree.ElementTree.fromstring(body)\n", set()),
)


@pytest.mark.parametrize(("source", "expected"), [_LXML_PLANTED_BASELINE, *_LXML_PLANTED_SHAPES])
def test_the_lxml_guard_sees_every_planted_shape(source: str, expected: set[str]) -> None:
    assert _lxml_parse_call_sites(source) == expected, source


@pytest.mark.parametrize(("source", "expected"), _LXML_PLANTED_CLEAN)
def test_the_lxml_guard_stays_silent_on_a_non_parsing_use(source: str, expected: set[str]) -> None:
    reads = _lxml_reads(source)
    assert reads == expected, source
    assert not reads & _LXML_REPORTED, source


def test_the_planted_lxml_shapes_cover_the_names_the_guard_was_widened_for() -> None:
    # The four names the old guard knew, on a new binding, and the four it was widened for.
    planted = set().union(*(expected for _source, expected in _LXML_PLANTED_SHAPES))
    assert {"XMLParser", "fromstring", "parse", "XML"} <= planted
    assert {"iterparse", "XMLPullParser", "XSLT", "HTMLParser"} <= planted
    # The loader the walk follows is one the _deps clause above already confines.
    assert _LXML_LOADERS <= _XML_DEPS_LOADERS


def test_every_lxml_entry_point_name_exists_in_lxml() -> None:
    # A misspelt name in a deny-list matches nothing and reads as coverage. Each name must be an
    # attribute of the installed lxml, or the guard is watching for a call nobody can make.
    etree = pytest.importorskip("lxml.etree")
    lxml_html = pytest.importorskip("lxml.html")
    objectify = pytest.importorskip("lxml.objectify")
    assert len(_LXML_PARSE_CALLS) >= 8
    missing = sorted(
        name
        for name in _LXML_PARSE_CALLS
        if not any(hasattr(module, name) for module in (etree, lxml_html, objectify))
    )
    assert not missing, f"not an lxml.etree, lxml.html or lxml.objectify attribute: {missing}"
    tree = etree.ElementTree(etree.Element("probe"))
    assert all(hasattr(tree, name) for name in _LXML_TREE_METHODS), sorted(_LXML_TREE_METHODS)


def test_xml_allowlist_has_no_stale_entries() -> None:
    # An entry for a file that no longer imports a parser is a false record of where XML is parsed.
    stale = sorted(
        rel
        for rel in _XML_PARSER_ALLOWLIST
        if not (_REPO / rel).is_file()
        or not _xml_parser_imports(
            (_REPO / rel).read_text(encoding="utf-8"), _package_of(_REPO / rel)
        )
    )
    assert not stale, f"allowlisted file(s) no longer import an XML parser: {stale}"
    stale_deps = sorted(
        rel
        for rel in _XML_DEPS_CONSUMERS
        if not (_REPO / rel).is_file()
        or not _deps_loader_users((_REPO / rel).read_text(encoding="utf-8"))
    )
    assert not stale_deps, f"recorded _deps consumer(s) no longer use a loader: {stale_deps}"


def test_xml_import_scanner_sees_indented_imports() -> None:
    # The failure mode a line-anchored matcher would ship green with: _deps.py's three loaders are all
    # function-local, and parsing/message.py's xml.etree import sits inside `if TYPE_CHECKING:`.
    nested = (
        "def load():\n"
        "    try:\n"
        "        import lxml.etree as etree\n"
        "    except ImportError:\n"
        "        raise\n"
        "    return etree\n"
        "if TYPE_CHECKING:\n"
        "    from xml.etree.ElementTree import Element\n"
    )
    assert _xml_parser_imports(nested) == {"lxml", "xml"}
    assert _xml_parser_imports("from html import escape\nimport htmlmin\n") == set()


def test_xml_import_scanner_sees_the_vendored_defusedxml() -> None:
    # Its top level is `messagefoundry`, so a top-level-only match would read these as no parser.
    for planted, package in (
        ("from messagefoundry._vendor.defusedxml.ElementTree import fromstring\n", ""),
        ("import messagefoundry._vendor.defusedxml.common\n", ""),
        ("from messagefoundry._vendor.defusedxml import ElementTree\n", ""),
        ("from messagefoundry._vendor import defusedxml\n", ""),
        ("from ._vendor.defusedxml.ElementTree import fromstring\n", "messagefoundry"),
        ("from .._vendor import defusedxml\n", "messagefoundry.api"),
        # The parent package: `_vendor.defusedxml.ElementTree` is then one attribute chain away.
        ("from messagefoundry import _vendor\n", ""),
        ("import messagefoundry._vendor\n", ""),
        ("from . import _vendor\n", "messagefoundry"),
    ):
        assert _xml_parser_imports(planted, package) == {_VENDORED_DEFUSEDXML}, planted
    # Control: the rest of the engine package is not a parser, including a sibling spelled alike,
    # the bare top level every engine module imports, and a relative import that resolves elsewhere
    # or that cannot be resolved because no package was given.
    assert _xml_parser_imports("from messagefoundry._vendor import other\n") == set()
    assert _xml_parser_imports("import messagefoundry._vendor.defusedxmlish\n") == set()
    assert _xml_parser_imports("import messagefoundry\nfrom messagefoundry import x\n") == set()
    assert _xml_parser_imports("from .xml import harden\n", "messagefoundry.parsing") == set()
    assert _xml_parser_imports("from .xml import harden\n") == set()


def test_no_file_imports_the_upstream_defusedxml_package() -> None:
    """The engine no longer installs defusedxml; only the ``x12`` extra's ``pyx12`` does.

    So an import of it works only where that extra happens to be installed. Everything in these
    roots parses through the vendored copy instead."""
    files = _py_files(*_XML_ROOTS)
    assert files, f"no python files under {_XML_ROOTS}; the walk would pass over nothing"
    offenders = sorted(
        path.relative_to(_REPO).as_posix()
        for path in files
        if "defusedxml" in (text := path.read_text(encoding="utf-8"))
        and "defusedxml" in _xml_parser_imports(text, _package_of(path))
    )
    assert not offenders, f"import messagefoundry._vendor.defusedxml instead: {offenders}"
    assert _xml_parser_imports("from defusedxml.common import X\n") == {"defusedxml"}


# --- WP-L3-02 (ASVS 11.1.3): cryptographic-discovery gate --------------------

#: Crypto call sites in :data:`_CRYPTO_ROOTS` that live OUTSIDE ``messagefoundry/``, kept as a
#: hand-maintained duplicate of the corresponding slice of ``crypto_inventory_check.py``'s own
#: ``INVENTORY`` so drift between the two is caught rather than assumed.
#:
#: STALE CLAIM CORRECTED (measured 2026-08-25): this docstring used to say the gate's own INVENTORY
#: "does not cover" these paths "because the shipped CLI still defaults to" messagefoundry/ alone,
#: and that BACKLOG #282 widening the walk would make this set redundant. #282 already landed --
#: WALK_ROOTS is ``("messagefoundry", "messagefoundry_webconsole", "harness", "tee", "scripts")``
#: on that date (ADR 0201 slice 2 later added "messagefoundry_toolkit"), and every entry below
#: already has a matching entry in the gate's own INVENTORY (confirmed by grep, not assumed). So this set is not filling a gap the gate misses; it is a second,
#: independently-maintained copy of one slice of it -- the same redundant-check shape #1301's and
#: #1338's banner guards use elsewhere in this ledger. Left as a TODO rather than deleted here: doing
#: that properly means confirming every remaining entry really is duplicated (not just the one this
#: commit is adding) and is a separate, larger cleanup from the fix this commit is landing.
_CRYPTO_SITES_OUTSIDE_THE_PACKAGE = {
    # ADR 0156: SHA-256 over the ASVS corpus FILE to pin it to the tagged release. No key.
    "scripts/asvs/scorecard.py": frozenset({"hashlib"}),
    # ADR 0156: SHA-256 over the ASVS SCORECARD file, printed truncated so a --prove-absences run
    # states which revision of the record it read. No key.
    "scripts/asvs/prove_report.py": frozenset({"hashlib"}),
    # BACKLOG #1405: SHA-256 over the ASVS SCORECARD file, printed truncated so an anchor report
    # states which revision of the record it read. The record is in another repository, so a commit
    # ref would name something the reader cannot resolve. No key.
    "scripts/asvs/anchor_report.py": frozenset({"hashlib"}),
    # Vault BACKLOG #3411 wave 3.1: the AppContainer spike signs a SHA-256 of a synthetic constant
    # with a key it makes for the run and deletes -- see the INVENTORY row this duplicates.
    "scripts/ci/appcontainer_spike_worker.py": frozenset({"hashlib"}),
    "messagefoundry_webconsole/_security.py": frozenset({"secrets"}),
    # BACKLOG #1276 part A: the harness supplies its own TLS certificate for a spawned engine rather
    # than chasing the one the engine mints -- see crypto_inventory_check.py's INVENTORY entry for
    # the same file, which this duplicates.
    "harness/load/tlsmat.py": frozenset({"ssl"}),
    # Vault BACKLOG #2719: the rig Administrator's per-run password draw, and the verifying TLS
    # context its sign-in uses -- see the INVENTORY row this duplicates.
    "harness/load/rigadmin.py": frozenset({"secrets", "ssl"}),
    # Vault BACKLOG #2354: two rigs pass an explicit warn HopPosture when they open a server store
    # against a self-signed dev container. A value type only; see the INVENTORY rows they duplicate.
    "harness/load/connscale/runner.py": frozenset({"messagefoundry.config.tls_policy"}),
    "harness/load/shardcert.py": frozenset({"messagefoundry.config.tls_policy"}),
    "tee/__main__.py": frozenset({"ssl"}),
    # ADR 0030's keyed BLAKE2b, moved out of messagefoundry/ by ADR 0201 slice 6. Its vendored twin
    # is the next row. See the INVENTORY row this duplicates.
    "messagefoundry_toolkit/anon/keying.py": frozenset({"hashlib"}),
    "tee/anon/keying.py": frozenset({"hashlib"}),
    "tee/mefor_api.py": frozenset({"ssl"}),
    # ADR 0155: the DAST scan target mints a throwaway per-run password for the two ephemeral scan
    # identities it provisions into a temp-directory store it destroys with the run.
    "scripts/security/dast_target.py": frozenset({"secrets"}),
    # BACKLOG #1220: SHA-256 over the discovered engine/console seam surface, giving ENGINE_UI_SEAM an
    # identity nobody picks by hand. A change detector over public type signatures and field names --
    # no key, no secret, nothing user- or PHI-derived.
    "scripts/webconsole_seam_snapshot.py": frozenset({"hashlib"}),
    # BACKLOG #1433: SHA-256 over the shipped common-password corpus, recorded in the generated
    # block of its .NOTICE so the notice cannot describe a file that no longer exists. A change
    # detector over a published third-party wordlist -- no key, no secret, nothing PHI-derived.
    "scripts/security/build_password_corpus.py": frozenset({"hashlib"}),
    # BACKLOG #1578: the vendored CLA action's provenance builder. It hashes third-party code to
    # detect change and holds no key -- see crypto_inventory_check.py's INVENTORY entry for the same
    # file, which this duplicates and which names the digests.
    "scripts/security/build_cla_action_provenance.py": frozenset({"hashlib"}),
    # BACKLOG #1426: `secrets.token_hex` names a symbol that CANNOT be on the ref, for the negative
    # arm of the subject-exists screen's own control. ABSENCE is the property bought here, not
    # unpredictability -- a random 128-bit tail is the cheapest way to be sure the name was never
    # committed, and generating it is what keeps it out of the file the probe greps. No key, no
    # secret, no message authentication, nothing user- or PHI-derived: a string asserted to be absent.
}


def _crypto_gate_module() -> ModuleType:
    """Import ``scripts/security/crypto_inventory_check.py`` (not on ``sys.path``) by file path.

    Reusing the gate's OWN ``discover()`` rather than re-implementing the matcher here is the point:
    the two cannot disagree about what counts as a crypto call site.
    """
    spec = importlib.util.spec_from_file_location("mf_crypto_inventory_check", _CRYPTO_GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_crypto_roots_carry_no_unrecorded_call_site() -> None:
    # What makes _CRYPTO_ROOTS load-bearing instead of decorative: every root in the tuple is actually
    # walked here, so adding or removing one changes what is scanned. A `hashlib`/`ssl`/`secrets`
    # import appearing in harness/ or scripts/ — which carry none today — reds this.
    gate = _crypto_gate_module()
    discovered: dict[str, frozenset[str]] = {}
    for root in _CRYPTO_ROOTS:
        assert root.is_dir(), f"walk root does not exist: {root}"
        discovered |= gate.discover(root)
    documented = set(gate.INVENTORY) | set(_CRYPTO_SITES_OUTSIDE_THE_PACKAGE)
    undocumented = sorted(set(discovered) - documented)
    assert not undocumented, (
        "crypto call site(s) in the walked roots that no inventory covers — document them in "
        f"scripts/security/crypto_inventory_check.py (or here, for non-package roots): {undocumented}"
    )
    outside = {
        path: mods for path, mods in discovered.items() if not path.startswith("messagefoundry/")
    }
    assert outside == _CRYPTO_SITES_OUTSIDE_THE_PACKAGE


def test_the_crypto_seam_set_is_not_confined_to_one_package() -> None:
    """A single-package seam set is blind BY CONSTRUCTION to seams anywhere else (BACKLOG #1323).

    Before this pin, all five first-party seams were ``messagefoundry.store.*``, so no import made by
    a first-party TLS seam in another package could trigger a review — and a required, merge-blocking
    gate reported the same green whether that surface was sound or not.

    This asserts the SHAPE rather than a membership list, so it keeps biting as seams are added: a
    future narrowing back to one package reds it without anyone having to remember why.
    """
    gate = _crypto_gate_module()
    first_party = {s for s in gate.CRYPTO_SEAM_MODULES if s.startswith("messagefoundry.")}
    assert first_party, "no first-party seams at all — CRYPTO_SEAM_MODULES parse drifted"
    packages = {s.split(".")[1] for s in first_party}
    assert len(packages) > 1, (
        "every first-party crypto seam lives under messagefoundry."
        f"{next(iter(packages))}, so the gate cannot see a delegated-crypto seam in any other "
        f"package: {sorted(first_party)}"
    )


def test_the_alert_smtp_tls_seam_is_visible_to_the_gate() -> None:
    """BACKLOG #1323's worked example, pinned so the widening cannot silently revert.

    ``pipeline/alert_sinks.py`` imports ``smtplib`` and ``config.tls_policy`` and none of the six
    stdlib crypto modules. MEASURED before the fix: the gate reported GREEN over 64 sites with this
    file INVISIBLE — not undocumented, UNSEEN, which is the state a green cannot report. Adding the
    TLS-policy seam made it and ten siblings visible, taking the gate to 75 sites, still green.

    Asserts BOTH limbs on purpose: discovered (the gate can see it) and inventoried (it is accounted
    for). Either alone can hold while the other fails, and they fail for opposite reasons.
    """
    gate = _crypto_gate_module()
    discovered: dict[str, frozenset[str]] = {}
    for root in _CRYPTO_ROOTS:
        discovered |= gate.discover(root)

    target = "messagefoundry/pipeline/alert_sinks.py"
    assert (_REPO / target).is_file(), f"{target} has moved — re-derive this pin from the symbol"
    assert target in discovered, (
        f"{target} is a first-party TLS seam the crypto gate cannot SEE. It imports smtplib and "
        "messagefoundry.config.tls_policy but no stdlib crypto module, so it is only reachable "
        "through the seam set — check that messagefoundry.config.tls_policy is still in "
        "CRYPTO_SEAM_MODULES."
    )
    assert target in gate.INVENTORY, f"{target} is seen by the gate but carries no inventory row"


def test_the_jws_signing_seam_is_visible_to_the_gate() -> None:
    """BACKLOG #1164's worked example, pinned so the widening cannot silently revert.

    ``transports/fhir.py`` resolves a signer through ``transports/signing.py`` and emits detached JWS
    headers per request, while importing none of the six stdlib crypto modules itself. MEASURED
    before the fix: the gate reported GREEN over 77 sites with this file appearing NOWHERE in it --
    not undocumented, UNSEEN. Adding the signing seam made it and five siblings visible, taking the
    gate to 78 sites, still green.

    **Being inventoried is not being a seam, and that distinction is the whole defect.**
    ``transports/signing.py`` already carried an inventory row, which records what THAT file uses; a
    seam entry is what makes its IMPORTERS visible. A reader who checked only that signing.py was
    inventoried would have concluded the signature surface was covered.

    Asserts BOTH limbs on purpose: discovered (the gate can see it) and inventoried (it is accounted
    for). Either alone can hold while the other fails, and they fail for opposite reasons.
    """
    gate = _crypto_gate_module()
    discovered: dict[str, frozenset[str]] = {}
    for root in _CRYPTO_ROOTS:
        discovered |= gate.discover(root)

    target = "messagefoundry/transports/fhir.py"
    assert (_REPO / target).is_file(), f"{target} has moved -- re-derive this pin from the symbol"
    assert target in discovered, (
        f"{target} is a first-party signature seam the crypto gate cannot SEE. It reaches signature "
        "crypto only through messagefoundry.transports.signing, so it is reachable only through the "
        "seam set -- check that messagefoundry.transports.signing is still in CRYPTO_SEAM_MODULES."
    )
    assert target in gate.INVENTORY, f"{target} is seen by the gate but carries no inventory row"


def test_crypto_inventory_gate_clean_on_real_tree() -> None:
    # The maintained inventory matches the actual crypto call sites — no drift.
    r = subprocess.run(
        [sys.executable, str(_CRYPTO_GATE)], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_crypto_inventory_gate_flags_undocumented(tmp_path: Path) -> None:
    # A new module that imports crypto but isn't in the inventory trips the gate (a real regression
    # would too). Mirrors the WP-L3-02 acceptance: "a planted import hashlib trips the gate".
    pkg = tmp_path / "plantpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "sneaky.py").write_text("import hashlib\n", encoding="utf-8")
    r = subprocess.run(
        [sys.executable, str(_CRYPTO_GATE), "--package", str(pkg)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1
    assert "sneaky.py" in r.stdout and "hashlib" in r.stdout
