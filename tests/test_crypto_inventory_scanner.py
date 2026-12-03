# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 11.1.3 (WP-L3-02) scanner-behaviour guard for the widened crypto-discovery gate.

Sibling of ``tests/test_crypto_inventory_doc.py`` (the §4 doc-truth guard) and #283's
``tests/test_security_static.py`` (which runs the gate's own ``discover()`` over every walk root).
Those cover the *inventory truth*; this file freezes the *scanner's widened detection* (BACKLOG #282):

* a module that delegates crypto **through the Transit seam with ZERO of the six stdlib crypto
  modules** must still be discovered and — when absent from the inventory — reported undocumented (the
  regression the un-widened scanner could not catch, and the reason ``store/crypto_transit.py`` was
  invisible before);
* the third-party crypto libraries (hvac / truststore / webauthn / signxml) and every seam import
  form are detected;
* the walk-set is the pinned six roots (no ``samples/``); and
* the ``ide/``-is-TypeScript exclusion is an **enforced** invariant, not a silent drop.

The last group (BACKLOG #1172, ASVS 11.5.1) freezes the **non-Python randomness arm** the Python
scanner structurally could not provide. Three properties, and a scan missing any one of them proves
nothing: it must FIND a planted ``Math.random()`` in a ``.ts`` file, it must NOT flag the legitimate
``randomBytes`` draw in ``ide/src/cspNonce.ts``, and it must REFUSE an empty walk rather than let one
render as clean.

A fourth property joined them in the ASVS 11.5.1 **scope-completeness pass**: the arm must reach
EVERY root that holds non-Python source, not only the root someone remembered. It previously walked
``ide/`` alone, and a sibling test asserted the non-Python roots were DISJOINT from the Python ones —
which quietly asserted that no first-party root is mixed-language. ``messagefoundry_webconsole`` is,
so its shipped ``static/*.js`` was read by neither arm while the root reported green off its ``.py``.
The disjointness assertion is gone and the walk covers both roots; a weak draw planted in the real
console now reds the gate (measured, then reverted).

PHI-free: it reads only code *names/paths*, never a secret value. The gate script is not an importable
package (``scripts/`` has no ``__init__``), so load it standalone by file path like the doc guard does.
"""

from __future__ import annotations

import ast
import gc
import importlib.util
import inspect
import random
import re
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_CRYPTO_GATE = _ROOT / "scripts" / "security" / "crypto_inventory_check.py"

# A seam import that pulls in NONE of the six stdlib crypto modules — the exact shape the un-widened
# scanner was blind to (store/crypto_transit.py is the real-world instance).
_TRANSIT_SEAM_DELEGATOR = "from messagefoundry.store.crypto_transit import build_transit_cipher\n"


def _gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_crypto_inventory_check_scanner", _CRYPTO_GATE)
    assert spec is not None and spec.loader is not None, f"cannot load {_CRYPTO_GATE}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_transit_seam_delegator_has_zero_of_the_six_stdlib_modules() -> None:
    # Precondition for the regression: the fixture really imports none of the six — otherwise the
    # un-widened scanner would have caught it and the seam trigger would prove nothing.
    gate = _gate()
    found = gate.crypto_imports_in(_TRANSIT_SEAM_DELEGATOR)
    assert found & gate.CRYPTO_MODULES == set(), f"fixture leaked a stdlib crypto import: {found}"
    assert found == {"messagefoundry.store.crypto_transit"}


def test_seam_only_delegator_is_reported_undocumented(tmp_path: Path, capsys) -> None:
    # The regression fixture: a brand-new module that performs crypto ONLY through the Transit seam,
    # absent from the inventory, must trip the gate (return 1) and be named in the output. This is the
    # coverage the six-module scanner could never provide.
    gate = _gate()
    pkg = tmp_path / "seampkg"
    pkg.mkdir()
    (pkg / "delegator.py").write_text(_TRANSIT_SEAM_DELEGATOR, encoding="utf-8")

    rc = gate.main(["--package", str(pkg)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "delegator.py" in out
    assert "messagefoundry.store.crypto_transit" in out


def test_third_party_crypto_libraries_are_detected() -> None:
    gate = _gate()
    for lib in ("hvac", "truststore", "webauthn", "signxml"):
        assert gate.crypto_imports_in(f"import {lib}\n") == {lib}, lib
        assert gate.crypto_imports_in(f"from {lib} import thing\n") == {lib}, lib
    assert set(gate.CRYPTO_LIBRARY_MODULES) == {"hvac", "truststore", "webauthn", "signxml"}


@pytest.mark.parametrize(
    "source",
    [
        "from messagefoundry.store.crypto import Cipher\n",  # from <seam> import X
        "from messagefoundry.store import crypto\n",  # from <parent> import <leaf>
        "import messagefoundry.store.crypto\n",  # import <seam>
        "import messagefoundry.store.crypto as c\n",  # import <seam> as alias
    ],
)
def test_every_seam_import_form_is_detected(source: str) -> None:
    gate = _gate()
    assert "messagefoundry.store.crypto" in gate.crypto_imports_in(source), source


def test_a_plain_non_crypto_store_import_is_not_a_false_positive() -> None:
    # store.base is not a seam — importing it must not be read as a crypto site (guards the leaf-name
    # matcher against over-triggering on any `messagefoundry.store.*`).
    gate = _gate()
    assert gate.crypto_imports_in("from messagefoundry.store import base\n") == set()


def test_walk_roots_are_the_pinned_six_with_no_samples() -> None:
    # Byte-identical to tests/test_security_static.py's _CRYPTO_ROOTS basenames (#283's pin). A later
    # narrowing (or a stray samples/) has to edit this literal rather than pass a tautology.
    gate = _gate()
    assert gate.WALK_ROOTS == (
        "messagefoundry",
        "messagefoundry_webconsole",
        "messagefoundry_toolkit",  # ADR 0201: moved code must not leave the walk
        "harness",
        "tee",
        "scripts",
    )
    assert "samples" not in gate.WALK_ROOTS


def test_ide_typescript_invariant_holds_on_the_real_tree() -> None:
    gate = _gate()
    assert gate._assert_ide_is_typescript(_ROOT) == []


def test_ide_invariant_flags_a_planted_python_file(tmp_path: Path) -> None:
    # The exclusion rationale is enforced, not decorative: a .py appearing under ide/ reds the gate so
    # a new crypto site there cannot escape the walk silently.
    gate = _gate()
    (tmp_path / "ide").mkdir()
    (tmp_path / "ide" / "sneaky.py").write_text("import hashlib\n", encoding="utf-8")
    violations = gate._assert_ide_is_typescript(tmp_path)
    assert violations and "ide/sneaky.py" in violations[0]


def test_gate_is_clean_on_the_real_tree() -> None:
    # End-to-end: the widened walk over the six real roots matches the maintained inventory (no drift).
    gate = _gate()
    assert gate.main([]) == 0


# --- BACKLOG #1172 / ASVS 11.5.1: the cross-language randomness arm -------------------------------
#
# The Python arm is ``import ast`` over ``*.py``, so it cannot see a weak-PRNG draw in another
# language however its walk-set is spelled. These tests pin the arm that can. Each fixture repo is
# built on disk rather than mocked, because the property under test is what the WALK reaches.

#: The real anchor, reproduced in miniature. Fixtures carry it by default so the arm's stale
#: direction (which fires when an inventory row is unbacked) does not drown the assertion under
#: test. The tests that want that direction ask for it explicitly. Every other shipped row gets a
#: stub drawing exactly its documented sources (_ROW_STUB_MARK), for the same reason.
_ANCHOR_REL = "ide/src/cspNonce.ts"
_ANCHOR_SRC = (
    'import { randomBytes } from "node:crypto";\n'
    'export function nonce(): string {\n  return randomBytes(18).toString("base64url");\n}\n'
)


#: One inert placeholder source per DECLARED non-Python walk root that a fixture does not otherwise
#: populate. Needed because the arm refuses a declared root that is missing from the tree — which is
#: a control worth keeping, not a nuisance to route around, so the fixture satisfies it rather than
#: the gate relaxing it. Derived from the gate's own tuple so a third root added later cannot leave
#: these fixtures silently red.
_PLACEHOLDER_SRC = "// inert fixture placeholder: no randomness draw\nexport const x = 1;\n"

#: The first line of a stub standing in for a shipped inventory row other than the anchor.
_ROW_STUB_MARK = "// fixture stub for a shipped inventory row"


def _ts_repo(tmp_path: Path, files: dict[str, str], *, with_anchor: bool = True) -> Path:
    """Write ``files`` (repo-relative path -> text) into a throwaway repo root and return it.

    Every declared non-Python walk root the caller did not write into gets one inert placeholder, so
    the missing-root and empty-walk refusals stay armed for the root under test without firing on the
    others. ``with_anchor`` seeds the anchor and a stub for every other shipped inventory row, so no
    row reads as stale; with it False, every shipped row the caller did not write reads as stale."""
    written = dict(files)
    if with_anchor:
        written.setdefault(_ANCHOR_REL, _ANCHOR_SRC)
        for rel, tokens in _gate().NON_PYTHON_INVENTORY.items():
            if rel != _ANCHOR_REL:
                draws = "".join(f"{token}(x);\n" for token in sorted(tokens))
                written.setdefault(rel, f"{_ROW_STUB_MARK}\n{draws}")
    touched = {rel.split("/", 1)[0] for rel in written}
    for root in _gate().NON_PYTHON_WALK_ROOTS:
        if root not in touched:
            written.setdefault(f"{root}/_placeholder.js", _PLACEHOLDER_SRC)
    for rel, text in written.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _placeholders_in(repo: Path) -> int:
    """How many inert placeholders and inventory-row stubs :func:`_ts_repo` seeded, so a
    ``scanned`` expectation stays derivable rather than a transcribed constant that drifts when a
    root or a row is added."""
    stubs = sum(
        1
        for rel in _gate().NON_PYTHON_INVENTORY
        if (repo / rel).is_file()
        and (repo / rel).read_text(encoding="utf-8").startswith(_ROW_STUB_MARK)
    )
    return len(list(repo.rglob("_placeholder.js"))) + stubs


@pytest.mark.parametrize(
    "call",
    [
        "const n = Math.random();",
        "const n = Math . random ();",  # spacing must not hide it
        "const n = window.Math.random();",  # a qualified reference is the same draw
        "const n = crypto.pseudoRandomBytes(18);",  # node's own non-cryptographic sibling
    ],
)
def test_a_planted_weak_draw_in_a_ts_file_is_flagged(tmp_path: Path, call: str) -> None:
    # THE ARM'S REASON TO EXIST. Without this assertion its green is worth nothing: a scanner that
    # cannot be made to fire is indistinguishable from one reading an empty corpus.
    gate = _gate()
    repo = _ts_repo(
        tmp_path, {"ide/src/planted.ts": f"export function bad(): string {{\n  {call}\n"}
    )
    violations, scanned = gate.check_non_python_randomness(repo)

    assert scanned == 2 + _placeholders_in(repo), (
        f"the fixture walk should have read both files, it read {scanned}"
    )
    weak = [v for v in violations if "WEAK randomness source" in v]
    assert len(weak) == 1, violations
    assert "ide/src/planted.ts" in weak[0], weak[0]


def test_a_weak_draw_in_a_js_webview_asset_is_flagged_too(tmp_path: Path) -> None:
    # The webview scripts shipped as static assets rather than as .ts are the same kind of code and
    # the same blind spot; a nonce minted there is as capability-granting as one minted in src/.
    gate = _gate()
    repo = _ts_repo(tmp_path, {"ide/media/panel.js": "const nonce = Math.random().toString(36);\n"})
    violations, _ = gate.check_non_python_randomness(repo)
    assert any("ide/media/panel.js" in v and "WEAK" in v for v in violations), violations


def test_a_weak_draw_cannot_be_registered_away(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE DISQUALIFIED MOVE, pinned. #1172 rules out narrowing the declared scope so a weak-PRNG hit
    # stops being visible. An inventory row is exactly that move in miniature, so the weak check runs
    # BEFORE the inventory diff and no row can silence it. Mutating the inventory here proves the
    # ordering rather than asserting it: the gate must still red with the site fully "documented".
    gate = _gate()
    monkeypatch.setattr(
        gate,
        "NON_PYTHON_INVENTORY",
        {"ide/src/planted.ts": frozenset({"Math.random", "randomBytes"})},
    )
    repo = _ts_repo(
        tmp_path,
        {"ide/src/planted.ts": "const n = Math.random();\n"},
        with_anchor=False,
    )
    violations, _ = gate.check_non_python_randomness(repo)
    assert any("WEAK randomness source" in v and "ide/src/planted.ts" in v for v in violations), (
        violations
    )


def test_no_weak_token_is_documentable_in_the_shipped_inventory() -> None:
    # The structural half of the same property: the shipped inventory may not name a weak source.
    gate = _gate()
    documented = set().union(*gate.NON_PYTHON_INVENTORY.values())
    assert documented & set(gate.WEAK_RANDOMNESS_PATTERNS) == set(), documented


def test_the_real_cspnonce_draw_is_not_a_false_positive() -> None:
    # THE OTHER HALF OF A USEFUL SCANNER. One that flags everything is as useless as one that flags
    # nothing, and cspNonce.ts is the hard case on purpose: its header NAMES Math.random twice in
    # prose to explain why it is unusable. The tokens must be exactly the sound draw it makes.
    gate = _gate()
    tokens = gate.randomness_tokens_in((_ROOT / _ANCHOR_REL).read_text(encoding="utf-8"))
    assert tokens == {"randomBytes"}, tokens


def test_prose_naming_a_weak_source_is_not_a_hit() -> None:
    gate = _gate()
    prose = (
        "// WHY Math.random() cannot be used here: it is xorshift128+.\n"
        "/**\n"
        " * A doc comment mentioning Math.random() is not a call.\n"
        " */\n"
        "/* Math.random() in a block comment is not a call either. */\n"
    )
    assert gate.randomness_tokens_in(prose) == set()


def test_a_trailing_comment_cannot_hide_a_call() -> None:
    # The conservative direction of _js_views's per-line view, asserted rather than assumed: a code
    # line is scanned whole, so putting a // later on a code line does not launder the draw.
    gate = _gate()
    assert gate.randomness_tokens_in("const n = Math.random(); // harmless, honest\n") == {
        "Math.random"
    }


def test_an_undocumented_strong_source_is_flagged(tmp_path: Path) -> None:
    # A sound draw is inventoried, not merely tolerated, so a NEW CSPRNG site is reviewed. This is
    # the same bidirectional discipline the Python arm applies, reusing the same diff function.
    gate = _gate()
    repo = _ts_repo(tmp_path, {"ide/src/other.ts": "const k = randomBytes(32);\n"})
    violations, _ = gate.check_non_python_randomness(repo)
    assert any(
        "ide/src/other.ts" in v and "undocumented randomness use" in v for v in violations
    ), violations
    # ...and the anchor itself, which IS documented, must not be flagged in the same run.
    assert not any(_ANCHOR_REL in v for v in violations), violations


def test_an_empty_walk_is_refused_rather_than_reported_clean(tmp_path: Path) -> None:
    # THE NAMED FAILURE SHAPE. An empty scan and a clean scan must not look alike -- and this whole
    # item exists because a gate could not see half its corpus while reporting green.
    gate = _gate()
    (tmp_path / "ide" / "src").mkdir(parents=True)
    (tmp_path / "ide" / "README.md").write_text("no sources here\n", encoding="utf-8")
    violations, scanned = gate.check_non_python_randomness(tmp_path)
    assert scanned == 0
    assert any("ZERO" in v and "VACUOUS" in v for v in violations), violations


def test_a_missing_walk_root_is_refused(tmp_path: Path) -> None:
    gate = _gate()
    violations, scanned = gate.check_non_python_randomness(tmp_path)
    assert scanned == 0
    assert any("is not a directory" in v for v in violations), violations


def test_a_broken_walk_reds_through_the_stale_anchor(tmp_path: Path) -> None:
    # THE MUST-FIRE CONTROL, and the reason the inventory carries an anchor row at all. If the walk
    # ever stops reaching cspNonce.ts -- a moved file, a wrong suffix list, an over-eager prune --
    # the row is unbacked and the arm reds instead of reporting a clean tree it never read.
    gate = _gate()
    repo = _ts_repo(tmp_path, {"ide/src/plain.ts": "export const x = 1;\n"}, with_anchor=False)
    violations, scanned = gate.check_non_python_randomness(repo)
    assert scanned == 1 + _placeholders_in(repo), (
        "the walk must have run; this is not the empty-scan case"
    )
    assert any(_ANCHOR_REL in v and "no longer draws from" in v for v in violations), violations


def test_vendor_and_build_trees_are_pruned(tmp_path: Path) -> None:
    # node_modules is not first-party source, and walking it would bury a real finding under vendor
    # hits. Pruned here rather than filtered later so the walk stays fast on a developer checkout.
    gate = _gate()
    repo = _ts_repo(
        tmp_path,
        {
            "ide/node_modules/pkg/index.js": "const n = Math.random();\n",
            "ide/out/extension.js": "const n = Math.random();\n",
            "ide/dist/extension.js": "const n = Math.random();\n",
        },
    )
    violations, scanned = gate.check_non_python_randomness(repo)
    assert scanned == 1 + _placeholders_in(repo), (
        f"only the anchor is first-party source; scanned {scanned}"
    )
    assert violations == [], violations


def test_the_real_tree_passes_and_the_scan_is_non_trivial() -> None:
    # END-TO-END on the shipped tree, with the corpus size asserted so a silently-emptied walk can
    # never satisfy this test by returning no violations.
    gate = _gate()
    violations, scanned = gate.check_non_python_randomness(_ROOT)
    assert violations == [], violations
    assert scanned > 40, f"the extension's source corpus looks truncated: {scanned} file(s)"


def test_the_walk_reaches_both_halves_of_the_extension_corpus() -> None:
    # Second positive control, for the half of the corpus that does not live under src/: the webview
    # scripts shipped as static assets. Mirrors the shipped extension-hardening test's own control.
    gate = _gate()
    found = {p.relative_to(_ROOT).as_posix() for p in gate.non_python_sources(_ROOT / "ide")}
    assert _ANCHOR_REL in found
    assert "ide/media/stepsWebview.js" in found, sorted(found)[:20]


def test_the_shipped_anchor_is_both_discovered_and_inventoried() -> None:
    # Both limbs on purpose (the shape #283 uses for the Python arm): the arm can SEE the site, and
    # the site is accounted for. Either alone would pass while the other silently rotted.
    gate = _gate()
    discovered = gate.discover_non_python(_ROOT / "ide", repo=_ROOT)
    assert discovered.get(_ANCHOR_REL) == frozenset({"randomBytes"}), discovered.get(_ANCHOR_REL)
    assert _ANCHOR_REL in gate.NON_PYTHON_INVENTORY


def test_non_python_walk_roots_are_declared_and_each_holds_the_source_it_claims() -> None:
    # THIS ASSERTION REPLACED A DISJOINTNESS ONE, and the replacement is the finding (BACKLOG #1172).
    # The old test asserted ``NON_PYTHON_WALK_ROOTS`` shared no member with ``WALK_ROOTS``, reasoning
    # that "merging the walk-sets would let one arm's green stand in for the other's silence". That
    # reasoning is sound and it justifies keeping the two ARMS separate -- different instruments,
    # separately reported corpus sizes. It does NOT justify requiring the two ROOT SETS to be
    # disjoint, and conflating the two claims is what hid a real gap: disjointness silently asserts
    # that no first-party root is MIXED-language, and ``messagefoundry_webconsole`` is exactly that.
    # Its Python sat in WALK_ROOTS, so the root rendered green and looked covered, while its shipped
    # first-party JavaScript was read by NEITHER arm -- ``discover()`` rglobs ``*.py``, and the
    # randomness arm walked only ``ide/``. The greenness was a fact about the root's ``.py`` alone.
    #
    # The invariant that actually earns its place: a root is declared here only if it really holds
    # non-Python source, so a declared root can never report clean on a corpus it never reached.
    gate = _gate()
    assert gate.NON_PYTHON_WALK_ROOTS == ("ide", "messagefoundry_webconsole")
    for name in gate.NON_PYTHON_WALK_ROOTS:
        assert gate.non_python_sources(_ROOT / name), (
            f"{name}/ is declared a non-Python walk root but holds no "
            f"{'/'.join(gate.NON_PYTHON_SUFFIXES)} source"
        )


def test_the_walk_reaches_the_operator_consoles_shipped_javascript() -> None:
    # The regression this arm could not catch before (BACKLOG #1172, ASVS 11.5.1 scope pass). Both
    # files are first-party, shipped, and served to an authenticated operator's browser at /ui, and
    # ``csp-probe.js`` IS a security control (the ASVS 3.7.5 CSP-enforcement canary) rather than a
    # cosmetic asset. A weak draw added to either would have merged green.
    gate = _gate()
    found = {
        p.relative_to(_ROOT).as_posix()
        for p in gate.non_python_sources(_ROOT / "messagefoundry_webconsole")
    }
    assert "messagefoundry_webconsole/static/app.js" in found, sorted(found)[:20]
    assert "messagefoundry_webconsole/static/csp-probe.js" in found, sorted(found)[:20]


def test_a_weak_draw_in_the_operator_console_is_caught(tmp_path: Path) -> None:
    # The arm must FAIL on a planted weak source in the console, not merely walk past it. Planted in
    # a copy so the shipped tree is never mutated; the console's real JS is clean today (measured),
    # which is why this control is what proves the arm can see it at all.
    gate = _gate()
    console = tmp_path / "messagefoundry_webconsole" / "static"
    console.mkdir(parents=True)
    (console / "app.js").write_text("var nonce = Math.random().toString(36);\n", encoding="utf-8")
    (tmp_path / "ide").mkdir()
    (tmp_path / "ide" / "cspNonce.ts").write_text("// placeholder\n", encoding="utf-8")

    violations, scanned = gate.check_non_python_randomness(tmp_path)

    assert scanned >= 2, scanned
    assert any("WEAK randomness source" in v and "app.js" in v for v in violations), violations


# --- BACKLOG #1164 / ASVS 11.1.3: the OPERATION arm ---------------------------------------------
#
# The import arm answers "which files import crypto". These pin the finer instrument that answers
# "where are the operations", and above all the three things that make a green from it mean
# something: it prints what it read, it has a positive control that fires on every run, and it reds
# on an operation the import arm is structurally blind to.


def _write_repo(root: Path, files: dict[str, str]) -> list[Path]:
    """Write ``files`` (repo-relative path -> text) under ``root`` and return the paths, sorted."""
    out: list[Path] = []
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        out.append(path)
    return sorted(out)


def test_every_rule_maps_into_the_taxonomy() -> None:
    ops = _gate().crypto_operations
    classes = set(ops.OPERATION_CLASSES)
    assert set(ops.EXACT_RULES.values()) <= classes
    assert set(ops.PREFIX_RULES.values()) <= classes
    assert set(ops.METHOD_RULES.values()) <= classes
    assert all(prefix.endswith(".") for prefix in ops.PREFIX_RULES), ops.PREFIX_RULES
    for fixed, _reason in ops.METHOD_OVERRIDES.values():
        assert fixed is None or fixed in classes


def test_every_allow_list_entry_carries_a_reason() -> None:
    # An allow-list entry with no reason is a silencer, not a claim a reviewer can check.
    gate = _gate()
    ops = gate.crypto_operations
    for table in (ops.NOT_OPERATIONS, ops.OPAQUE_PROVIDERS, gate.IMPORT_ONLY):
        for key, reason in table.items():
            assert isinstance(reason, str) and len(reason.split()) >= 5, (key, reason)
    for key, (_fixed, reason) in ops.METHOD_OVERRIDES.items():
        assert len(reason.split()) >= 5, (key, reason)


def test_every_opaque_provider_names_a_real_function() -> None:
    # An opaque entry that names nothing hides nothing today, but it would silently hide whatever is
    # later written under that name. So each must resolve to a module-level function in the tree.
    for qualified in _gate().crypto_operations.OPAQUE_PROVIDERS:
        module, _, name = qualified.rpartition(".")
        path = _ROOT / (module.replace(".", "/") + ".py")
        assert path.is_file(), qualified
        tree = ast.parse(path.read_text(encoding="utf-8"))
        defined = {
            n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        assert name in defined, qualified


def test_the_positive_control_fires_on_the_shipped_instrument() -> None:
    assert _gate().operations_self_test() == []


def test_the_positive_control_reds_when_the_matcher_is_dead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control is only a control if breaking the instrument breaks it. Kill every rule and it must
    # report, rather than letting a matcher that finds nothing render as a clean tree.
    gate = _gate()
    monkeypatch.setattr(gate.crypto_operations, "EXACT_RULES", {})
    monkeypatch.setattr(gate.crypto_operations, "PREFIX_RULES", {})
    violations = gate.operations_self_test()
    assert violations and "POSITIVE CONTROL" in violations[0], violations


def test_a_planted_operation_the_import_arm_cannot_see_reds_the_operation_arm(
    tmp_path: Path,
) -> None:
    # THE DISCRIMINATING CASE. redaction.py is inventoried for `hashlib` and hashes with sha256. Plant
    # md5 beside it: the file, its imports and its operation CLASSES are all unchanged, so the import
    # arm stays green, and only the operation arm's callee-bearing token can see the new algorithm.
    gate = _gate()
    rel = "messagefoundry/redaction.py"
    assert gate.OPERATION_INVENTORY[rel] == frozenset({"hash:hashlib.sha256"})
    files = _write_repo(
        tmp_path,
        {
            rel: (
                "import hashlib\n\n\n"
                "def label(b: bytes) -> str:\n    return hashlib.sha256(b).hexdigest()\n\n\n"
                "def planted(b: bytes) -> str:\n    return hashlib.md5(b).hexdigest()\n"
            )
        },
    )

    imports = gate.discover(tmp_path / "messagefoundry")
    import_undocumented, _ = gate.find_violations(imports, gate.INVENTORY, check_stale=False)
    assert import_undocumented == [], "the import arm should be blind to this; the test is moot"

    violations, _ops, _judged = gate.check_operations(files, tmp_path, check_stale=False)
    assert violations == [
        f"{rel}: undocumented crypto operation use ['hash:hashlib.md5'] "
        "(documented: ['hash:hashlib.sha256'])"
    ]


def test_crypto_through_an_unregistered_first_party_helper_is_found() -> None:
    # The #1164 shape, with no seam list to lean on: a helper in a package nobody registered builds a
    # context, and modules that import no crypto at all call it through a package re-export and a
    # RELATIVE import. The direct site and both crossings must be reported.
    ops = _gate().crypto_operations
    sources = {
        "newpkg/__init__.py": "from .tlshelp import make_ctx\n",
        "newpkg/tlshelp.py": (
            "import ssl\n\n\ndef _inner():\n    return ssl.create_default_context()\n\n\n"
            "def make_ctx():\n    return _inner()\n"
        ),
        "newpkg/sender.py": "from newpkg import make_ctx\n\n\ndef send():\n    make_ctx()\n",
        "newpkg/other.py": "from . import tlshelp\n\n\ndef go():\n    tlshelp.make_ctx()\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found == {
        "newpkg/tlshelp.py": frozenset({"tls_context:ssl.create_default_context"}),
        "newpkg/sender.py": frozenset({"tls_context:via newpkg.tlshelp"}),
        "newpkg/other.py": frozenset({"tls_context:via newpkg.tlshelp"}),
    }


def test_the_alert_sink_smtp_hop_is_an_operation_site_on_the_real_tree() -> None:
    # The worked example the item was filed about. alert_sinks.py imports no crypto trigger of its own
    # and reaches its verifying STARTTLS context through tls_policy.build_smtp_tls_context.
    gate = _gate()
    files = [p for root in gate.WALK_ROOTS for p in gate.python_sources(_ROOT / root)]
    operations = gate.crypto_operations.discover_operations(files, _ROOT)
    sites = [
        op
        for op in operations
        if op.path == "messagefoundry/pipeline/alert_sinks.py"
        and op.via == "messagefoundry.config.tls_policy.build_smtp_tls_context"
    ]
    assert "tls_context" in {op.op_class for op in sites}, sites


def test_an_unbacked_operation_row_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The other direction of the diff: a documented token the file no longer backs must red, or the
    # inventory drifts into a list of things that used to be true.
    gate = _gate()
    rel = "pkg/a.py"
    files = _write_repo(tmp_path, {rel: "import hashlib\n\nhashlib.sha256(b'')\n"})
    monkeypatch.setattr(
        gate, "OPERATION_INVENTORY", {rel: frozenset({"hash:hashlib.sha256", "mac:hmac.new"})}
    )
    monkeypatch.setattr(gate, "INVENTORY", {})
    monkeypatch.setattr(gate, "IMPORT_ONLY", {})
    violations, _ops, _judged = gate.check_operations(files, tmp_path, check_stale=True)
    assert violations == [
        f"{rel}: inventory lists ['mac:hmac.new'] but the file no longer performs it"
    ]


def test_import_only_is_diffed_both_ways(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _gate()
    files = _write_repo(
        tmp_path,
        {
            "pkg/typesonly.py": "from ssl import SSLContext\n\nx: SSLContext | None = None\n",
            "pkg/does.py": "import ssl\n\nssl.create_default_context()\n",
        },
    )
    monkeypatch.setattr(
        gate,
        "OPERATION_INVENTORY",
        {"pkg/does.py": frozenset({"tls_context:ssl.create_default_context"})},
    )
    monkeypatch.setattr(
        gate,
        "INVENTORY",
        {"pkg/typesonly.py": frozenset({"ssl"}), "pkg/does.py": frozenset({"ssl"})},
    )

    # An INVENTORY row whose file performs no operation, with no IMPORT_ONLY reason: red.
    monkeypatch.setattr(gate, "IMPORT_ONLY", {})
    violations, _, _ = gate.check_operations(files, tmp_path, check_stale=True)
    assert len(violations) == 1 and violations[0].startswith("pkg/typesonly.py: INVENTORY lists")

    # Explained: green.
    monkeypatch.setattr(gate, "IMPORT_ONLY", {"pkg/typesonly.py": "a type annotation only"})
    assert gate.check_operations(files, tmp_path, check_stale=True)[0] == []

    # An IMPORT_ONLY claim the tree contradicts: red.
    monkeypatch.setattr(
        gate,
        "IMPORT_ONLY",
        {"pkg/typesonly.py": "a type annotation only", "pkg/does.py": "claims no operation"},
    )
    violations, _, _ = gate.check_operations(files, tmp_path, check_stale=True)
    assert len(violations) == 1 and violations[0].startswith("pkg/does.py: IMPORT_ONLY says")


def test_the_scanned_line_prints_before_the_verdict_with_every_class(
    capsys: pytest.CaptureFixture[str],
) -> None:
    gate = _gate()
    assert gate.main([]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("crypto-inventory: scanned "), lines[0]
    for name in gate.crypto_operations.OPERATION_CLASSES:
        assert f"{name}=" in lines[0], (name, lines[0])
    assert lines[-1].startswith("crypto-inventory: OK - "), lines[-1]
    assert "AT LEAST" in lines[-1]


def test_a_method_rule_is_not_guessed_on_a_resolvable_first_party_call() -> None:
    # `.encrypt()` on an unknown receiver is counted, but a first-party function that merely happens
    # to be NAMED like a crypto verb is left to provider propagation, which knows whether it does any.
    ops = _gate().crypto_operations
    sources = {
        "messagefoundry/fake.py": "def verify():\n    return True\n",
        "messagefoundry/caller.py": (
            "from messagefoundry import fake\n\n\ndef go(cipher):\n"
            "    fake.verify()\n    return cipher.encrypt(b'x')\n"
        ),
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found == {"messagefoundry/caller.py": frozenset({"cipher:.encrypt()"})}


# --- BACKLOG #1164: the NON-PYTHON operation arm ---------------------------------------------------
#
# Every test here runs over a FIXTURE repo, never the real tree. These pin the instrument's
# mechanics. Whether the real tree is clean is the report of the `crypto-operations` job in ci.yml,
# which the owner chose on 2026-09-24 as this arm's gate.


def test_non_python_operation_patterns_map_into_the_taxonomy() -> None:
    gate = _gate()
    classes = set(gate.crypto_operations.OPERATION_CLASSES)
    assert {cls for _p, cls in gate.NON_PYTHON_OPERATION_PATTERNS.values()} <= classes
    for tokens in gate.NON_PYTHON_OPERATION_INVENTORY.values():
        for token in tokens:
            cls, _, name = token.partition(":")
            name = name.removesuffix(gate.NOT_CODE).split("[", 1)[0]
            assert cls in classes and name in gate.NON_PYTHON_OPERATION_PATTERNS, token


@pytest.mark.parametrize(
    ("line", "token"),
    [
        ('const h = createHash("sha256");', "hash:createHash[sha256]"),
        ("const m = crypto.createHmac('sha256', key);", "mac:createHmac[sha256]"),
        ("if (timingSafeEqual(a, b)) {", "compare:timingSafeEqual"),
        ("const c = createCipheriv('aes-256-gcm', k, iv);", "cipher:createCipheriv[aes-256-gcm]"),
        ("await crypto.subtle.sign('HMAC', key, data);", "sign_verify:subtle.sign"),
        ("pbkdf2Sync(pw, salt, 1e5, 32, 'sha256');", "kdf:pbkdf2"),
        ("const k = createPrivateKey(pem);", "key_cert:createKey"),
        ("return { minVersion: TLS_MIN_VERSION, ca };", "tls_context:minVersion"),
        ("const agent = new https.Agent({ keepAlive: true });", "tls_context:https.Agent"),
        ("opts = { rejectUnauthorized: false };", "tls_context:rejectUnauthorized"),
        ("return randomBytes(18).toString('base64url');", "csprng:randomBytes"),
        (
            "var cred = await navigator.credentials.get({ publicKey: o });",
            "sign_verify:navigator.credentials.get",
        ),
    ],
)
def test_each_non_python_operation_pattern_fires(line: str, token: str) -> None:
    assert token in _gate().non_python_operation_tokens_in(line + "\n")


def test_a_comment_naming_an_operation_is_not_an_operation() -> None:
    gate = _gate()
    text = "// we do not call createHash( here\n/*\n * rejectUnauthorized: false is refused\n */\n"
    assert gate.non_python_operation_tokens_in(text) == set()


def test_a_planted_ts_operation_reds_the_non_python_arm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _gate()
    monkeypatch.setattr(
        gate, "NON_PYTHON_OPERATION_INVENTORY", {"ide/src/a.ts": frozenset({"csprng:randomBytes"})}
    )
    _write_repo(
        tmp_path,
        {
            "ide/src/a.ts": "export const n = randomBytes(18);\nconst h = createHash('md5');\n",
            "messagefoundry_webconsole/static/app.js": "var x = 1;\n",
        },
    )
    violations, scanned, _actual = gate.check_non_python_operations(tmp_path)
    assert scanned == 2
    assert violations == [
        "ide/src/a.ts: undocumented crypto operation use ['hash:createHash[md5]'] "
        "(documented: ['csprng:randomBytes'])"
    ]


def test_the_non_python_arm_refuses_an_empty_walk_and_reports_stale_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A walk that reaches nothing must not render as clean, and a row the tree no longer backs is the
    # stale direction that makes a broken walk visible even when some files were read.
    gate = _gate()
    monkeypatch.setattr(
        gate,
        "NON_PYTHON_OPERATION_INVENTORY",
        {"ide/src/gone.ts": frozenset({"tls_context:minVersion"})},
    )
    _write_repo(tmp_path, {"ide/src/other.ts": "export const x = 1;\n"})
    violations, _scanned, _actual = gate.check_non_python_operations(tmp_path)
    assert any("messagefoundry_webconsole/" in v and "ZERO" in v for v in violations), violations
    assert any(v.startswith("ide/src/gone.ts: inventory lists") for v in violations), violations


# --- BACKLOG #1164: the PowerShell operation arm (same mode, fixtures only) -----------------------


def test_powershell_patterns_and_inventory_map_into_the_taxonomy() -> None:
    gate = _gate()
    classes = set(gate.crypto_operations.OPERATION_CLASSES)
    assert {cls for _p, cls in gate.POWERSHELL_OPERATION_PATTERNS.values()} <= classes
    for tokens in gate.POWERSHELL_OPERATION_INVENTORY.values():
        for token in tokens:
            cls, _, name = token.partition(":")
            name = name.split("[", 1)[0]
            assert cls in classes and name in gate.POWERSHELL_OPERATION_PATTERNS, token


@pytest.mark.parametrize(
    ("line", "token"),
    [
        ("$sha = [System.Security.Cryptography.SHA256]::Create()", "hash:SHA256"),
        ("$h = [System.Security.Cryptography.md5]::HashData($b)", "hash:MD5"),
        ("$hash = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash", "hash:Get-FileHash[SHA256]"),
        (
            "$r = [Security.Cryptography.RandomNumberGenerator]::GetBytes(4)",
            "csprng:RandomNumberGenerator",
        ),
        (
            "$c = [Security.Cryptography.X509Certificates.X509Certificate2]::new($p)",
            "key_cert:X509",
        ),
        (
            "$b = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection",
            "key_cert:X509",
        ),
        ("Import-Certificate -FilePath $p -CertStoreLocation $s", "key_cert:Import-Certificate"),
        (
            "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
            "tls_context:SecurityProtocolType[TLS12]",
        ),
        (
            "Invoke-WebRequest $u -SkipCertificateCheck",
            "tls_context:CertificateValidation",
        ),
        ("$enc = ConvertFrom-SecureString $s", "cipher:ConvertFrom-SecureString"),
    ],
)
def test_each_powershell_pattern_fires(line: str, token: str) -> None:
    assert token in _gate().powershell_operation_tokens_in(line + "\n")


def test_powershell_help_blocks_and_comments_are_not_operations() -> None:
    # import-db-ca.ps1 names Import-Certificate inside its <# .EXAMPLE #> help. That is prose.
    gate = _gate()
    text = (
        "<#\n.EXAMPLE\n    Import-Certificate -FilePath C:\\x.crt\n#>\n"
        "# Get-FileHash would be wrong here\n"
        "<# one-line block: [Net.SecurityProtocolType]::Tls12 #>\n"
        "$x = 1\n"
    )
    assert gate.powershell_operation_tokens_in(text) == set()
    assert gate.powershell_operation_tokens_in(text + "Get-FileHash -Path $p\n") == {
        "hash:Get-FileHash"
    }


def test_get_random_is_not_a_crypto_operation() -> None:
    # Deliberately unmatched: Get-Random is not a CSPRNG, so it is not an instance of cryptography.
    assert _gate().powershell_operation_tokens_in("$r = Get-Random -Maximum 36\n") == set()


def test_a_planted_powershell_operation_reds_and_an_unbacked_row_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _gate()
    monkeypatch.setattr(
        gate,
        "POWERSHELL_OPERATION_INVENTORY",
        {
            "scripts/a.ps1": frozenset({"hash:SHA256"}),
            "scripts/gone.ps1": frozenset({"hash:Get-FileHash"}),
        },
    )
    _write_repo(
        tmp_path,
        {
            "scripts/a.ps1": (
                "$s = [System.Security.Cryptography.SHA256]::Create()\n"
                "$m = [System.Security.Cryptography.MD5]::Create()\n"
            ),
            "scripts/b.ps1": "Write-Host hi\n",
        },
    )
    violations, scanned, _actual = gate.check_powershell_operations(tmp_path)
    assert scanned == 2
    assert violations == [
        "scripts/a.ps1: undocumented crypto operation use ['hash:MD5'] (documented: ['hash:SHA256'])",
        "scripts/gone.ps1: inventory lists ['hash:Get-FileHash'] but the file no longer performs it",
    ]


def test_the_powershell_arm_refuses_an_empty_walk(tmp_path: Path) -> None:
    violations, scanned, _actual = _gate().check_powershell_operations(tmp_path)
    assert scanned == 0
    assert any("PowerShell arm" in v and "ZERO files" in v for v in violations), violations


# --- Repair round 1 of the #1164 review: each test pins one false negative the review measured ---


@pytest.mark.parametrize(
    ("source", "token"),
    [
        # A tuple target switching verification off in one statement.
        (
            "import ssl\n\ndef f(ctx):\n    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE\n",
            "tls_context:.verify_mode = CERT_NONE",
        ),
        # setattr, and a TLS key-log file, which writes session secrets to disk.
        (
            "def f(ctx):\n    setattr(ctx, 'check_hostname', False)\n",
            "tls_context:.check_hostname = False",
        ),
        (
            "import os\n\ndef f(ctx):\n    ctx.keylog_filename = os.environ['K']\n",
            "tls_context:.keylog_filename =",
        ),
        # Option bits set by augmented assignment.
        (
            "import ssl\n\ndef f(ctx):\n    ctx.options |= ssl.OP_NO_TLSv1\n",
            "tls_context:.options |= OP_NO_TLSv1",
        ),
        # An algorithm named only in an ARGUMENT.
        (
            "import hashlib, hmac\n\ndef f(k, m):\n    return hmac.new(k, m, hashlib.md5)\n",
            "mac:hmac.new[md5]",
        ),
        (
            "import hashlib\n\ndef f(m):\n    return hashlib.new('md5', m)\n",
            "hash:hashlib.new[md5]",
        ),
        # The COSE public-key parse at WebAuthn registration.
        (
            "from webauthn.helpers import decode_credential_public_key\n\n"
            "def f(k):\n    return decode_credential_public_key(k)\n",
            "key_cert:webauthn.helpers.decode_credential_public_key",
        ),
    ],
)
def test_review_false_negatives_are_now_found(source: str, token: str) -> None:
    ops = _gate().crypto_operations
    found = ops.aggregate(ops.discover_operations_in({"pkg/m.py": source}))
    assert token in found.get("pkg/m.py", frozenset()), found


def test_a_first_party_class_method_is_not_dropped_by_the_method_rule() -> None:
    # Before the fix, any call that RESOLVED into a first-party package skipped the method rule on
    # the theory that provider propagation would follow it, which it cannot for a class or instance.
    ops = _gate().crypto_operations
    sources = {
        "messagefoundry/c.py": "class Box:\n    pass\n\nCIPHER = Box()\n",
        "messagefoundry/u.py": (
            "from messagefoundry import c\n\n\ndef go():\n"
            "    c.Box.encrypt(1)\n    return c.CIPHER.decrypt(2)\n"
        ),
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found == {"messagefoundry/u.py": frozenset({"cipher:.encrypt()", "cipher:.decrypt()"})}


def test_a_bare_sibling_import_under_scripts_is_followed() -> None:
    # scripts/ files import siblings through sys.path (`import scorecard`). Without the sibling rule
    # a helper there that starts hashing is invisible to every caller.
    ops = _gate().crypto_operations
    sources = {
        "scripts/asvs/scorecard.py": "import hashlib\n\n\ndef digest(b):\n    return hashlib.sha256(b)\n",
        "scripts/asvs/report.py": "import scorecard\n\n\ndef go(b):\n    return scorecard.digest(b)\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found["scripts/asvs/report.py"] == frozenset({"hash:via scripts.asvs.scorecard"})


@pytest.mark.parametrize(
    "rule_table", ["METHOD_RULES", "TLS_POSTURE_ATTRIBUTES", "_ALGORITHM_KEYS"]
)
def test_the_positive_control_covers_the_method_posture_and_algorithm_matchers(
    rule_table: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The review found the first control exercised only the exact and prefix rules, so the method
    # and posture matchers, which produce most cipher and tls_context tokens, could die silently.
    gate = _gate()
    empty: object = {} if rule_table in ("METHOD_RULES", "_ALGORITHM_KEYS") else frozenset()
    monkeypatch.setattr(gate.crypto_operations, rule_table, empty)
    assert gate.operations_self_test(), rule_table


@pytest.mark.parametrize(
    ("line", "token"),
    [
        ("$m = New-Object System.Security.Cryptography.MD5CryptoServiceProvider", "hash:MD5"),
        ("$s = [System.Security.Cryptography.SHA1Managed]::new()", "hash:SHA1"),
        (
            "$h = [System.Security.Cryptography.HashAlgorithm]::Create('MD5')",
            "hash:HashAlgorithm[MD5]",
        ),
        ("certutil -addstore -f Root $ca", "key_cert:certutil"),
        (
            "[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy",
            "tls_context:CertificateValidation",
        ),
        ("Invoke-WebRequest $u -SslProtocol Tls", "tls_context:SslProtocol[TLS]"),
        (
            "$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root')",
            "key_cert:X509Store",
        ),
    ],
)
def test_review_powershell_idioms_are_now_found(line: str, token: str) -> None:
    assert token in _gate().powershell_operation_tokens_in(line + "\n")


def test_code_after_a_powershell_block_comment_close_is_scanned() -> None:
    gate = _gate()
    assert gate.powershell_operation_tokens_in("<# note #> Get-FileHash -Path $p\n") == {
        "hash:Get-FileHash"
    }
    text = "<#\n.SYNOPSIS\n#> ; Get-FileHash -Path $p\n"
    assert gate.powershell_operation_tokens_in(text) == {"hash:Get-FileHash"}


def test_the_powershell_walk_reads_psm1_and_upper_case_suffixes(tmp_path: Path) -> None:
    gate = _gate()
    _write_repo(
        tmp_path,
        {"scripts/a.psm1": "Get-FileHash -Path $p\n", "scripts/B.PS1": "Write-Host hi\n"},
    )
    found = {p.name for p in gate.powershell_sources(tmp_path / "scripts")}
    assert found == {"a.psm1", "B.PS1"}


def test_the_non_python_mode_refuses_flags_it_would_ignore() -> None:
    with pytest.raises(SystemExit):
        _gate().main(["--non-python-operations", "--list-operations"])


# --- Repair round 2 of the #1164 review: each pins one measured false negative or false label ---


def test_a_weakening_bit_clear_is_not_the_same_token_as_a_hardening_bit_set() -> None:
    ops = _gate().crypto_operations
    sources = {
        "pkg/a.py": "import ssl\n\ndef f(ctx):\n    ctx.options |= ssl.OP_NO_TLSv1\n",
        "pkg/b.py": "import ssl\n\ndef f(ctx):\n    ctx.options &= ~ssl.OP_NO_TLSv1\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found["pkg/a.py"] == frozenset({"tls_context:.options |= OP_NO_TLSv1"})
    assert found["pkg/b.py"] == frozenset({"tls_context:.options &= ~OP_NO_TLSv1"})


def test_a_bit_clear_through_int_names_the_flag_it_clears() -> None:
    """Vault BACKLOG #5511: ``~int(FLAG)`` names FLAG rather than reading as an unlabelled ``&=``,
    and keeps a token apart from ``~FLAG``, which also clears the bits VerifyFlags does not name."""
    ops = _gate().crypto_operations
    sources = {
        "pkg/a.py": "import ssl\n\ndef f(ctx):\n"
        "    ctx.verify_flags &= ~int(ssl.VERIFY_X509_PARTIAL_CHAIN)\n",
        "pkg/b.py": "import ssl\n\ndef f(ctx):\n"
        "    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found["pkg/a.py"] == frozenset(
        {"tls_context:.verify_flags &= ~int(VERIFY_X509_PARTIAL_CHAIN)"}
    )
    assert found["pkg/b.py"] == frozenset(
        {"tls_context:.verify_flags &= ~VERIFY_X509_PARTIAL_CHAIN"}
    )


def test_an_algorithm_in_a_method_calls_nested_arguments_is_carried() -> None:
    ops = _gate().crypto_operations
    source = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import ec\n\n"
        "def f(k, d):\n    return k.sign(d, ec.ECDSA(hashes.SHA1()))\n"
    )
    found = ops.aggregate(ops.discover_operations_in({"pkg/m.py": source}))
    assert found["pkg/m.py"] == frozenset({"sign_verify:.sign()[sha1]"})


@pytest.mark.parametrize("spelling", ["SHA-256", "sha_256", "SHA2-256", "sha256"])
def test_every_spelling_hashlib_accepts_is_one_algorithm(spelling: str) -> None:
    ops = _gate().crypto_operations
    source = f"import hashlib\n\ndef f(m):\n    return hashlib.new({spelling!r}, m)\n"
    found = ops.aggregate(ops.discover_operations_in({"pkg/m.py": source}))
    assert found["pkg/m.py"] == frozenset({"hash:hashlib.new[sha256]"})


def test_an_init_under_scripts_does_not_turn_stdlib_imports_into_siblings() -> None:
    # Measured in review: with scripts/tools/__init__.py present, `import hashlib` was rewritten to
    # scripts.tools.hashlib and every operation in the file vanished.
    ops = _gate().crypto_operations
    sources = {
        "scripts/tools/__init__.py": "",
        "scripts/tools/x.py": "import hashlib, ssl\n\ndef f(b):\n    ssl.create_default_context()\n    return hashlib.md5(b)\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found["scripts/tools/x.py"] == frozenset(
        {"hash:hashlib.md5", "tls_context:ssl.create_default_context"}
    )


@pytest.mark.parametrize(
    "text",
    [
        "# the help block uses <# syntax\n$h = [System.Security.Cryptography.MD5]::Create()\n",
        "$x = 1 # see <# above\n$h = [System.Security.Cryptography.MD5]::Create()\n",
        "$s = '<#'\n$h = [System.Security.Cryptography.MD5]::Create()\n",
    ],
)
def test_a_mid_line_block_opener_does_not_hide_the_next_line(text: str) -> None:
    assert "hash:MD5" in _gate().powershell_operation_tokens_in(text)


@pytest.mark.parametrize(
    ("line", "token"),
    [
        ("[System.Security.Cryptography.HashAlgorithm]::Create($name)", "hash:HashAlgorithm"),
        (
            "[System.Security.Cryptography.HashAlgorithm]::Create('SHA-256')",
            "hash:HashAlgorithm[SHA-256]",
        ),
        ("Invoke-WebRequest $u -SslProtocol $p", "tls_context:SslProtocol"),
        ("Invoke-WebRequest $u -SslProtocol:Tls", "tls_context:SslProtocol[TLS]"),
        ("Get-FileHash $f -Alg MD5", "hash:Get-FileHash[MD5]"),
        ("Get-FileHash $f -Algorithm:MD5", "hash:Get-FileHash[MD5]"),
        ("$h = New-Object System.Security.Cryptography.HMACMD5", "mac:HMAC[MD5]"),
    ],
)
def test_round_two_powershell_idioms(line: str, token: str) -> None:
    assert token in _gate().powershell_operation_tokens_in(line + "\n")


def test_two_get_filehash_calls_on_one_line_keep_their_own_algorithms() -> None:
    tokens = _gate().powershell_operation_tokens_in(
        "Get-FileHash $a; Get-FileHash $b -Algorithm MD5\n"
    )
    assert tokens == {"hash:Get-FileHash", "hash:Get-FileHash[MD5]"}


def test_a_tls_floor_and_a_tls_cap_are_different_tokens() -> None:
    gate = _gate()
    assert gate.non_python_operation_tokens_in("x = { minVersion: 'TLSv1' };\n") == {
        "tls_context:minVersion[TLSv1]"
    }
    assert gate.non_python_operation_tokens_in("x = { maxVersion: 'TLSv1' };\n") == {
        "tls_context:maxVersion[TLSv1]"
    }
    # `NULL` is also a cipher-string element (the null-encryption suites), BACKLOG #2020.
    assert gate.non_python_operation_tokens_in("x = { ciphers: 'NULL' };\n") == {
        "tls_context:ciphers[NULL]",
        "tls_context:cipher_string[NULL]",
    }


# --- BACKLOG #2020: the suite pin is value-aware -------------------------------------------------


def test_a_colon_joined_cipher_literal_is_carried_whole_and_split_into_elements() -> None:
    # The `ciphers:` value used to tokenize bare because the literal pattern stopped at `:`.
    tokens = _gate().non_python_operation_tokens_in(
        "x = { ciphers: 'ECDHE-RSA-AES256-SHA384:TLS_AES_128_GCM_SHA256:!aNULL' };\n"
    )
    assert tokens == {
        "tls_context:ciphers[ECDHE-RSA-AES256-SHA384:TLS_AES_128_GCM_SHA256:!aNULL]",
        "tls_context:suite[ECDHE-RSA-AES256-SHA384]",
        "tls_context:suite[TLS_AES_128_GCM_SHA256]",
        "tls_context:cipher_string[!aNULL]",
    }


@pytest.mark.parametrize(
    ("line", "token"),
    [
        # A constant is named, so swapping the constant a pin uses changes the token.
        ("x = { ciphers: TLS_CIPHERS };", "tls_context:ciphers[=TLS_CIPHERS]"),
        # A literal is carried whole, whatever separators and directives it uses.
        ('x = { ciphers: "DEFAULT:@SECLEVEL=0" };', "tls_context:ciphers[DEFAULT:@SECLEVEL=0]"),
        ('x = { ciphers: "A, B C" };', "tls_context:ciphers[A, B C]"),
        ("x = { ciphers: `${TLS_CIPHERS}:HIGH` };", "tls_context:ciphers[${TLS_CIPHERS}:HIGH]"),
    ],
)
def test_a_ciphers_value_is_in_its_token(line: str, token: str) -> None:
    assert token in _gate().non_python_operation_tokens_in(line + "\n")


@pytest.mark.parametrize(
    ("line", "token"),
    [
        # BACKLOG #300: a number is the value, so lowering the floor changes the token.
        ("x = { minDHSize: 2048 };", "tls_context:minDHSize[2048]"),
        ("x = { minDHSize: 1024 };", "tls_context:minDHSize[1024]"),
        # A name is a reference, kept apart from a literal.
        ("x = { minDHSize: FLOOR };", "tls_context:minDHSize[=FLOOR]"),
    ],
)
def test_a_min_dh_size_value_is_in_its_token(line: str, token: str) -> None:
    assert token in _gate().non_python_operation_tokens_in(line + "\n")


@pytest.mark.parametrize("value", ["2048 / 2", "2048 >> 1", "2048 - 1024"])
def test_a_min_dh_size_expression_is_not_read_as_its_leading_number(value: str) -> None:
    # The leading 2048 must not pass for the documented literal while the value is lower.
    tokens = _gate().non_python_operation_tokens_in(f"x = {{ minDHSize: {value} }};\n")
    assert "tls_context:minDHSize" in tokens
    assert "tls_context:minDHSize[2048]" not in tokens


@pytest.mark.parametrize(
    ("literal", "suites"),
    [
        ('"ECDHE-ECDSA-AES256-GCM-SHA384"', {"ECDHE-ECDSA-AES256-GCM-SHA384"}),
        ("'ECDHE-RSA-CHACHA20-POLY1305'", {"ECDHE-RSA-CHACHA20-POLY1305"}),
        ('"AES128-SHA"', {"AES128-SHA"}),
        ("`DES-CBC3-SHA:RC4-MD5`", {"DES-CBC3-SHA", "RC4-MD5"}),
        ('"AES128-SHA, RC4-MD5 NULL-SHA256"', {"AES128-SHA", "RC4-MD5", "NULL-SHA256"}),
        ('"ECDHE-SM4-GCM-SM3"', {"ECDHE-SM4-GCM-SM3"}),
        ('"GOST2012-GOST8912-GOST8912"', {"GOST2012-GOST8912-GOST8912"}),
        ('"TLS_CHACHA20_POLY1305_SHA256"', {"TLS_CHACHA20_POLY1305_SHA256"}),
        ('"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"', {"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}),
        ('"TLS_DH_anon_WITH_AES_128_CBC_SHA"', {"TLS_DH_anon_WITH_AES_128_CBC_SHA"}),
        ('"TLS_AES_128_CCM_8_SHA256"', {"TLS_AES_128_CCM_8_SHA256"}),
        ('"TLS_SM4_GCM_SM3"', {"TLS_SM4_GCM_SM3"}),
        # Not suites: an error code, a bare keyword, a lower-case string, an identifier.
        ('"ERR_TLS_CERT_ALTNAME_INVALID"', set()),
        ("'NULL'", set()),
        ('"ecdhe-rsa-aes256-gcm-sha384"', set()),
        ("TLS_13_SUITES", set()),
    ],
)
def test_the_suite_pattern_names_each_suite_a_literal_spells(
    literal: str, suites: set[str]
) -> None:
    tokens = _gate().non_python_operation_tokens_in(f"const s = [{literal}];\n")
    assert {t for t in tokens if ":suite[" in t} == {f"tls_context:suite[{s}]" for s in suites}


_PIN_LINE = "x = { ciphers: TLS_CIPHERS };\n"


@pytest.mark.parametrize(
    ("literal", "elements"),
    [
        ('"DEFAULT"', {"DEFAULT"}),
        ('"ALL"', {"ALL"}),
        ('"ECDHE"', {"ECDHE"}),
        ('"RSA"', {"RSA"}),
        ('"kRSA"', {"kRSA"}),
        ('"AESGCM"', {"AESGCM"}),
        ('"!MD5"', {"!MD5"}),
        ('"+RSA"', {"+RSA"}),
        ('"ECDHE+AESGCM"', {"ECDHE+AESGCM"}),
        ('"!TLSv1"', {"!TLSv1"}),
        ('"TLSv1.2+AESGCM"', {"TLSv1.2+AESGCM"}),
        ('"HIGH:!aNULL:@STRENGTH"', {"HIGH", "!aNULL", "@STRENGTH"}),
        ('"DEFAULT:@SECLEVEL=0"', {"DEFAULT", "@SECLEVEL=0"}),
        ('"DEFAULT@SECLEVEL=0"', {"DEFAULT@SECLEVEL=0"}),
        ('"AES128-SHA DEFAULT,HIGH"', {"DEFAULT", "HIGH"}),
        # A bare protocol is far more often a minVersion value, and these are not cipher strings.
        ('"TLSv1.2"', set()),
        ('"Ctrl+Shift+P"', set()),
        ('"!important"', set()),
    ],
)
def test_the_cipher_string_pattern_names_each_selecting_element(
    literal: str, elements: set[str]
) -> None:
    tokens = _gate().non_python_operation_tokens_in(_PIN_LINE + f"const s = [{literal}];\n")
    found = {t for t in tokens if ":cipher_string[" in t}
    assert found == {f"tls_context:cipher_string[{e}]" for e in elements}


def test_a_cipher_string_word_counts_only_in_a_file_that_pins_or_names_suites() -> None:
    # A "HIGH" severity or an "ALL" filter in the web console is not a cipher string.
    gate = _gate()
    body = 'const levels = ["ALL", "HIGH", "LOW"];\n'
    assert gate.non_python_operation_tokens_in(body) == set()
    assert gate.non_python_operation_tokens_in('const s = ["AES128-SHA"];\n' + body) == {
        "tls_context:suite[AES128-SHA]",
        "tls_context:cipher_string[ALL]",
        "tls_context:cipher_string[HIGH]",
        "tls_context:cipher_string[LOW]",
    }


def test_the_suite_patterns_stay_linear_on_a_long_line() -> None:
    # Bounded repetition: an 80 KB near-miss line takes about 0.03 s. An unbounded pattern took
    # about 2 s on 32 KB, so the bound catches a quadratic regression with room for a busy runner.
    import time

    gate = _gate()
    for line in ('"' + "AES-" * 20000, '"TLS_' + "AES_" * 20000, '"' + "RSA+" * 20000):
        start = time.perf_counter()
        gate.non_python_operation_tokens_in(line)
        assert time.perf_counter() - start < 0.5, line[:20]


def _ide_client_plant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gate: ModuleType, old: str, new: str
) -> list[str]:
    """Run the non-Python arm over a fixture repo holding the REAL ``engineClient.ts`` with ``old``
    replaced by ``new``, against the REAL inventory row for that file. Returns the violations."""
    rel = "ide/src/engineClient.ts"
    text = (_ROOT / rel).read_text(encoding="utf-8")
    assert text.count(old) == 1, f"plant anchor {old!r} is not unique in {rel}"
    monkeypatch.setattr(
        gate, "NON_PYTHON_OPERATION_INVENTORY", {rel: gate.NON_PYTHON_OPERATION_INVENTORY[rel]}
    )
    _write_repo(
        tmp_path,
        {rel: text.replace(old, new), "messagefoundry_webconsole/static/app.js": "var x = 1;\n"},
    )
    violations, _scanned, _actual = gate.check_non_python_operations(tmp_path)
    return list(violations)


_LAST_SUITE = '  "DHE-RSA-AES256-GCM-SHA384",\n'
_PIN = "ciphers: TLS_CIPHERS,"
_DH_FLOOR = "minDHSize: 2048,"


def test_control_the_real_ide_suite_list_is_clean_against_its_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CONTROL for the plants below: the same fixture with the text unchanged is clean, so a red
    there is the plant and not the fixture."""
    gate = _gate()
    assert _ide_client_plant(tmp_path, monkeypatch, gate, _LAST_SUITE, _LAST_SUITE) == []
    assert _ide_client_plant(tmp_path, monkeypatch, gate, _PIN, _PIN) == []
    assert _ide_client_plant(tmp_path, monkeypatch, gate, _DH_FLOOR, _DH_FLOOR) == []


@pytest.mark.parametrize(
    ("old", "new", "direction", "names"),
    [
        # Drop a suite: its row token is left unbacked.
        (_LAST_SUITE, "", "inventory lists", "DHE-RSA-AES256-GCM-SHA384"),
        # Add a CBC suite by its full name: a token no row names.
        (
            _LAST_SUITE,
            _LAST_SUITE + '  "ECDHE-RSA-AES256-SHA384",\n',
            "undocumented",
            "ECDHE-RSA-AES256-SHA384",
        ),
        # Add a cipher-string group that OpenSSL expands to CBC and RSA key-exchange suites.
        (_LAST_SUITE, _LAST_SUITE + '  "DEFAULT",\n', "undocumented", "cipher_string[DEFAULT]"),
        # Add a bare key-exchange selector, which pulls in every ECDHE suite, CBC ones included.
        (_LAST_SUITE, _LAST_SUITE + '  "ECDHE",\n', "undocumented", "cipher_string[ECDHE]"),
        # Point the pin at a different constant, with every suite literal left alone.
        (_PIN, "ciphers: OTHER_CIPHERS,", "undocumented", "ciphers[=OTHER_CIPHERS]"),
        # Lower the DHE group floor to Node's own default (BACKLOG #300).
        (_DH_FLOOR, "minDHSize: 1024,", "undocumented", "minDHSize[1024]"),
        # Drop the DHE group floor: its row token is left unbacked.
        (_DH_FLOOR, "", "inventory lists", "minDHSize[2048]"),
    ],
)
def test_a_planted_weaker_ide_suite_pin_reds_the_inventory_gate(
    old: str,
    new: str,
    direction: str,
    names: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    violations = _ide_client_plant(tmp_path, monkeypatch, _gate(), old, new)
    assert violations and all(v.startswith("ide/src/engineClient.ts: ") for v in violations)
    assert any(
        v.startswith("ide/src/engineClient.ts: ") and direction in v and names in v
        for v in violations
    ), violations


def test_the_plant_is_invisible_to_the_pre_2020_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-#2020 scanner, reconstructed: the old ``ciphers`` pattern, no ``suite`` or
    ``cipher_string`` pattern, and the old row. The same dropped suite, and the same added
    ``DEFAULT``, are both clean. This is the blindness the fix closes, and it shows the plant test
    above reds on the new tokens and nothing else. The later ``minDHSize`` pattern (BACKLOG #300)
    is removed too, since the old row predates it."""
    gate = _gate()
    patterns = dict(gate.NON_PYTHON_OPERATION_PATTERNS)
    del patterns["suite"], patterns["cipher_string"], patterns["minDHSize"]
    patterns["ciphers"] = (re.compile(gate._B + r"ciphers\s*:" + gate._LIT), "tls_context")
    monkeypatch.setattr(gate, "NON_PYTHON_OPERATION_PATTERNS", patterns)
    # The reconstruction has no ``suite`` pattern, so the lexer-verdict control's planted suite
    # sources (BACKLOG #5578) are not part of it either.
    monkeypatch.setattr(
        gate,
        "_VERDICT_SELF_TEST_OPERATIONS",
        {
            src: views
            for src, views in gate._VERDICT_SELF_TEST_OPERATIONS.items()
            if not any(t.startswith("tls_context:suite[") for t in views[0])
        },
    )
    rel = "ide/src/engineClient.ts"
    old_row = frozenset({"tls_context:minVersion", "tls_context:ciphers"})
    monkeypatch.setattr(gate, "NON_PYTHON_OPERATION_INVENTORY", {rel: old_row})
    assert _ide_client_plant(tmp_path, monkeypatch, gate, _LAST_SUITE, "") == []
    plant = _LAST_SUITE + '  "DEFAULT",\n'
    assert _ide_client_plant(tmp_path, monkeypatch, gate, _LAST_SUITE, plant) == []


@pytest.mark.parametrize("rule_table", ["SIBLING_IMPORT_ROOTS", "TLS_AUGMENTED_ATTRIBUTES"])
def test_the_positive_control_covers_sibling_and_augmented_matchers(
    rule_table: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _gate()
    empty = () if rule_table == "SIBLING_IMPORT_ROOTS" else frozenset()
    monkeypatch.setattr(gate.crypto_operations, rule_table, empty)
    assert gate.operations_self_test(), rule_table


# --- BACKLOG #5578: a line that merely STARTS with /* or * is not thereby a comment -----------------


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("/* seed */ const n = Math.random();\n", id="after-an-inline-block"),
        pytest.param("/* a */ /* b */ const n = Math.random();\n", id="after-two-inline-blocks"),
        pytest.param("const n = 1000\n  * Math.random();\n", id="star-continuation-line"),
        pytest.param("/*\n * prose\n */ const n = Math.random();\n", id="after-a-block-close"),
        pytest.param("const a = 1; /* opens\nconst n = Math.random();\n", id="mid-line-opener"),
        pytest.param("const u = 'http://x/*';\nconst n = Math.random();\n", id="opener-in-string"),
    ],
)
def test_a_weak_draw_on_a_line_starting_with_a_comment_token_is_found(text: str) -> None:
    # Found, and confirmed (#5578 added step 1): a genuine shape is never marked "(not code)".
    assert _gate().randomness_token_views(text) == ({"Math.random"}, {"Math.random"})


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("/* legacy */ createHash('md5')\n", id="after-an-inline-block"),
        pytest.param("const d = x\n  * createHash('md5')\n", id="star-continuation-line"),
    ],
)
def test_an_operation_on_a_line_starting_with_a_comment_token_is_found(text: str) -> None:
    found, verified = _gate().non_python_operation_token_views(text)
    assert "hash:createHash[md5]" in found
    assert "hash:createHash[md5]" in verified


_COMMENT_LED = [
    pytest.param("/* seed */ {call}\n", id="after-an-inline-block"),
    pytest.param("/** doc */ {call}\n", id="after-an-inline-doc-block"),
    pytest.param("const n = 1000\n  * {call}\n", id="star-continuation-line"),
    pytest.param("const n = 1000\n*{call}\n", id="unspaced-star-continuation-line"),
]


@pytest.mark.parametrize("shape", _COMMENT_LED)
def test_the_randomness_arm_fails_a_weak_draw_on_a_comment_led_line(
    tmp_path: Path, shape: str
) -> None:
    """BACKLOG #5578's original claim, pinned through the whole arm rather than one view: a weak
    draw on a line that starts with ``/*`` or ``*`` reds the run."""
    gate = _gate()
    repo = _ts_repo(tmp_path, {"ide/src/planted.ts": shape.format(call="Math.random();")})
    violations, _ = gate.check_non_python_randomness(repo)
    weak = [v for v in violations if "WEAK randomness source" in v]
    assert len(weak) == 1 and "ide/src/planted.ts" in weak[0], violations


@pytest.mark.parametrize("shape", _COMMENT_LED)
def test_the_operation_arm_fails_an_uninventoried_call_on_a_comment_led_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str
) -> None:
    """The same claim for the operation arm: an uninventoried call there is undocumented."""
    gate = _gate()
    monkeypatch.setattr(gate, "NON_PYTHON_OPERATION_INVENTORY", {})
    _write_repo(
        tmp_path,
        {
            "ide/src/a.ts": shape.format(call="createHash('md5');"),
            "messagefoundry_webconsole/static/app.js": "var x = 1;\n",
        },
    )
    violations, _scanned, _actual = gate.check_non_python_operations(tmp_path)
    assert violations == [
        "ide/src/a.ts: undocumented crypto operation use ['hash:createHash[md5]'] "
        "(documented: (file not in inventory))"
    ]


def test_control_both_arms_pass_the_same_calls_inside_a_real_block_comment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control for the two arm-level pins above: the same calls named on ``*`` prose
    lines inside a real block comment red neither arm, so those pins are not a mention-matcher."""
    gate = _gate()
    prose = "/**\n * Math.random() is weak.\n * createHash('md5') too.\n */\nexport const x = 1;\n"
    repo = _ts_repo(tmp_path / "r", {"ide/src/planted.ts": prose})
    violations, _ = gate.check_non_python_randomness(repo)
    assert [v for v in violations if "ide/src/planted.ts" in v] == [], violations
    monkeypatch.setattr(gate, "NON_PYTHON_OPERATION_INVENTORY", {})
    _write_repo(
        tmp_path / "o",
        {"ide/src/a.ts": prose, "messagefoundry_webconsole/static/app.js": "var x = 1;\n"},
    )
    violations, _scanned, _actual = gate.check_non_python_operations(tmp_path / "o")
    assert violations == [], violations


def test_a_multi_line_block_comment_still_hides_its_prose() -> None:
    # The other half: inside a real block, a call named on a *-led prose line is not a call.
    # cspNonce.ts depends on this; test_the_real_cspnonce_draw_is_not_a_false_positive holds it on
    # the real file. A prose line with no leading * still counts, as it did before #5578.
    text = "/**\n * Math.random() is xorshift128+.\n * createHash('md5') too.\n */\n"
    gate = _gate()
    assert gate.randomness_tokens_in(text) == set()
    assert gate.non_python_operation_tokens_in(text) == set()


# --- BACKLOG #5579: a name imported twice keeps both bindings ---------------------------------------


@pytest.mark.parametrize(
    ("source", "token"),
    [
        pytest.param(
            "import hashlib\n\n\ndef a(b):\n    return hashlib.md5(b)\n\n\n"
            "def other():\n    from mylib import thing as hashlib\n    return hashlib\n",
            "hash:hashlib.md5",
            id="local-import-reuses-a-crypto-module-name",
        ),
        pytest.param(
            "from mylib import thing as secrets\n\n\ndef a():\n    import secrets\n"
            "    return secrets.token_bytes(16)\n",
            "csprng:secrets.token_bytes",
            id="module-import-shadows-a-local-crypto-import",
        ),
        pytest.param(
            "try:\n    import hashlib as h\nexcept ImportError:\n    import mylib as h\n\n\n"
            "def a(b):\n    return h.sha1(b)\n",
            "hash:hashlib.sha1",
            id="fallback-import-of-the-same-name",
        ),
    ],
)
def test_a_reused_import_name_does_not_hide_a_crypto_call(source: str, token: str) -> None:
    ops = _gate().crypto_operations
    found = ops.aggregate(ops.discover_operations_in({"messagefoundry/x.py": source}))
    assert token in found.get("messagefoundry/x.py", frozenset()), found


def test_a_reused_provider_name_does_not_hide_the_provider_call() -> None:
    # The provider half of #5579: a function-local import that reuses a first-party provider's name
    # used to replace the module-level binding, so the call through the provider vanished.
    ops = _gate().crypto_operations
    sources = {
        "messagefoundry/seam.py": "import ssl\n\n\ndef build():\n    return ssl.create_default_context()\n",
        "messagefoundry/plain.py": "def build():\n    return 1\n",
        "messagefoundry/user.py": (
            "from messagefoundry.seam import build\n\n\ndef go():\n    return build()\n\n\n"
            "def other():\n    from messagefoundry.plain import build\n    return build\n"
        ),
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert found.get("messagefoundry/user.py") == frozenset({"tls_context:via messagefoundry.seam"})


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "// note\x85/* x\nconst n = Math.random();\n/** doc */\n", id="nel-in-a-line-comment"
        ),
        pytest.param(
            "const s = 'a\x0c/* b';\nconst n = Math.random();\n/** doc */\n",
            id="form-feed-in-a-string",
        ),
        pytest.param("// c\rconst n = Math.random();\n", id="lone-cr-ends-a-line-comment"),
        # Discriminating: the per-line view skips the /*-led second line, and an unfolded lexer
        # blanks the whole comment, so only the folding finds the call.
        pytest.param(
            "// c\u2028/* x */ const n = Math.random();\n", id="u2028-then-comment-led-code"
        ),
        pytest.param("// c\r/* x */ const n = Math.random();\n", id="cr-then-comment-led-code"),
        pytest.param("// c\u2028const n = Math.random();\n", id="u2028-ends-a-line-comment"),
        pytest.param("// c\u2029const n = Math.random();\n", id="u2029-ends-a-line-comment"),
    ],
)
def test_a_non_newline_line_break_cannot_open_a_phantom_block(text: str) -> None:
    # A form feed or NEL is not a JS line terminator, so the /* after one is inside the comment or
    # string and opens nothing; the later */ would close a phantom block if it did. A lone CR, U+2028
    # or U+2029 IS one, so it ends the // comment before the call.
    assert _gate().randomness_tokens_in(text) == {"Math.random"}


def test_a_bom_led_file_keeps_its_doc_comment_prose_out_of_the_randomness_arm(
    tmp_path: Path,
) -> None:
    root = tmp_path / "ide"
    root.mkdir()
    (root / "a.ts").write_text(
        "\ufeff/**\n * Math.random() is weak\n */\nconst k = 1;\n", encoding="utf-8"
    )
    # Positive control: the same BOM-led walk does reach a real draw after the comment.
    (root / "b.ts").write_text(
        "\ufeff/**\n * header\n */\nconst k = Math.random();\n", encoding="utf-8"
    )
    gate = _gate()
    assert gate.discover_non_python(root, repo=tmp_path) == {"ide/b.ts": frozenset({"Math.random"})}
    # The BOM is dropped for the lexer only. A BOM-led /*-led first line whose code the lexer
    # misreads (a TypeScript ``!`` before a division) is still scanned by the per-line view, as
    # origin/main scans it; dropping the BOM there too hid this draw.
    text = (
        '\ufeff/* hdr */ const r = m.get(k)! / total; const s = "a/b"; '
        'const u = "http://y"; const n = Math.random();\n'
    )
    assert gate.randomness_tokens_in(text) == {"Math.random"}


def test_a_tls_value_under_a_second_binding_reaches_its_token() -> None:
    # The weakening binding is the MODULE-level one, so last-write-wins (the function-local import
    # is walked later) dropped it: this fails on origin/main's import_aliases.
    ops = _gate().crypto_operations
    source = (
        "from ssl import CERT_NONE as mode\n\n\ndef f(ctx):\n"
        "    from ssl import CERT_REQUIRED as mode\n    ctx.verify_mode = mode\n"
    )
    found = ops.aggregate(ops.discover_operations_in({"messagefoundry/x.py": source}))
    assert "tls_context:.verify_mode = CERT_NONE" in found["messagefoundry/x.py"], found


def test_a_name_reexported_to_a_library_and_a_first_party_def_keeps_the_method_rule() -> None:
    # a.verify is bound twice: to the library's verify at module level and to a first-party def by a
    # function-local import. Last-write-wins kept only the def, so the call read as first-party and
    # the method rule was skipped. The rule is skipped only when EVERY binding ends first-party.
    ops = _gate().crypto_operations
    sources = {
        "messagefoundry/c.py": "def verify(x):\n    return x\n",
        "messagefoundry/a.py": (
            "from nacl.signing import verify\n\n\ndef other():\n"
            "    from messagefoundry.c import verify\n    return verify\n"
        ),
        "messagefoundry/b.py": "from messagefoundry import a\n\n\ndef go(s):\n    a.verify(s)\n",
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert "sign_verify:.verify()" in found.get("messagefoundry/b.py", frozenset()), found


def test_a_crypto_binding_does_not_mask_another_bindings_method_rule() -> None:
    # The signer is the MODULE-level binding and secrets the function-local one, so last-write-wins
    # read the call as secrets.sign only: this fails on origin/main.
    ops = _gate().crypto_operations
    source = (
        "from mylib import signer as s\n\n\ndef f(data):\n    import secrets as s\n"
        "    return s.sign(data)\n"
    )
    found = ops.aggregate(ops.discover_operations_in({"messagefoundry/x.py": source}))
    assert "sign_verify:.sign()" in found["messagefoundry/x.py"], found


def test_an_unterminated_block_opener_in_a_string_does_not_hide_the_rest_of_the_file() -> None:
    text = (
        "const help = `\n/* matches every file\n`;\n"
        "const n = Math.random();\nconst d = createHash('md5');\n"
    )
    gate = _gate()
    assert gate.randomness_tokens_in(text) == {"Math.random"}
    assert "hash:createHash[md5]" in gate.non_python_operation_tokens_in(text)


@pytest.mark.parametrize(
    "closer",
    [
        pytest.param('const g = "src/**/*.ts";\n', id="later-glob-string"),
        pytest.param("/** doc */\nfunction f() {}\n", id="later-jsdoc"),
    ],
)
def test_a_template_line_starting_a_comment_opener_does_not_hide_later_code(closer: str) -> None:
    # BACKLOG #5578 re-cut. A template-literal line that starts with /* is string text. The
    # line-rule stripper read it as a block comment and hid every line up to the next */ anywhere
    # in the file, here a glob string or a JSDoc; origin/main's per-line rule and the lexer both see
    # the calls.
    text = (
        "const tpl = `\n/* rules\n`;\nconst n = Math.random();\n"
        "const d = createHash('md5');\n" + closer
    )
    gate = _gate()
    assert gate.randomness_tokens_in(text) == {"Math.random"}
    assert "hash:createHash[md5]" in gate.non_python_operation_tokens_in(text)


def test_a_lexer_misread_cannot_hide_a_line_the_per_line_view_scanned() -> None:
    # A TypeScript non-null ``!`` before a division reads as a regex opener to the lexer, which
    # then loses string parity and blanks real code. The per-line view still scans the line.
    text = 'const r = m.get(k)! / total; const s = "a/b"; const u = "http://y"; const n = Math.random();\n'
    assert _gate().randomness_tokens_in(text) == {"Math.random"}


def test_the_lexer_reads_a_regex_after_await_and_default() -> None:
    from scripts.security.js_lexer import blank_js_comments

    for text in (
        "export default /\\/\\//; const n = 1;\n",
        "const z = await /\\/\\//; const n = 1;\n",
    ):
        assert "const n = 1;" in blank_js_comments(text), text


def test_a_provider_def_its_module_also_imports_is_still_followed() -> None:
    # #5579 on the provider side: a.build is a crypto def, and a function-local import in a.py binds
    # the same name. The call from x.py reaches the def at runtime, so it must stay a provider call.
    ops = _gate().crypto_operations
    nl = chr(10)
    sources = {
        "messagefoundry/a.py": nl.join(
            [
                "import ssl",
                "",
                "",
                "def build():",
                "    return ssl.create_default_context()",
                "",
                "",
                "def legacy():",
                "    from old import build",
                "    return build",
                "",
            ]
        ),
        "messagefoundry/x.py": nl.join(
            ["from messagefoundry.a import build", "", "", "def go():", "    return build()", ""]
        ),
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert "tls_context:via messagefoundry.a" in found.get("messagefoundry/x.py", frozenset()), (
        found
    )


@pytest.mark.parametrize("loop", ["cycle", "self-link"])
def test_a_binding_that_never_ends_first_party_keeps_the_method_rule(loop: str) -> None:
    # b.verify is bound to a first-party def AND, by a function-local import, to a chain that never
    # ends: a cycle between d and e, or a self-link. Only every branch ending first-party may skip
    # the method rule; origin/main reports the .verify() here, and so must this.
    ops = _gate().crypto_operations
    nl = chr(10)
    if loop == "cycle":
        far = {
            "messagefoundry/d.py": "from messagefoundry.e import verify" + nl,
            "messagefoundry/e.py": "from messagefoundry.d import verify" + nl,
        }
    else:
        far = {"messagefoundry/d.py": "from messagefoundry.d import verify" + nl}
    sources = {
        **far,
        "messagefoundry/c.py": nl.join(["def verify(x):", "    return x", ""]),
        "messagefoundry/b.py": nl.join(
            [
                "from messagefoundry.c import verify",
                "",
                "",
                "def other():",
                "    from messagefoundry.d import verify",
                "    return verify",
                "",
            ]
        ),
        "messagefoundry/x.py": nl.join(
            ["from messagefoundry import b", "", "", "def go(s):", "    b.verify(s)", ""]
        ),
    }
    found = ops.aggregate(ops.discover_operations_in(sources))
    assert "sign_verify:.verify()" in found.get("messagefoundry/x.py", frozenset()), found


# --- BACKLOG #5578 added step 1: an extra token alone does not keep a stale row green --------------
#
# The JS/TS arms find tokens in the union of the per-line view and the lexer view, and the Python
# arm under every import binding of a name. Each such token is now judged: one the stricter reading
# does not confirm is still found, but under a marked spelling, so a plain inventory row it alone
# backs reads stale. Each "alone" case below fails on origin/main, where the extra token keeps the
# row green; each control, a genuine find, stays green on both.

# The text of a template literal on a *-led line. The per-line view skips the line; the lexer view
# keeps literal text, so only it finds the call, and the lexer's verdict on it is "not code".
_TEMPLATE_DRAW = "export const help = `\n * call randomBytes(16) for a nonce\n`;\n"
# A genuine *-continuation draw: also found by the lexer view alone, and the lexer calls it code.
_STAR_DRAW = "export const n = 1\n  * randomBytes(1)[0];\n"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            _TEMPLATE_DRAW,
            [
                "ide/src/a.ts: undocumented randomness use ['randomBytes (not code)'] "
                "(documented: ['randomBytes'])",
                "ide/src/a.ts: inventory lists ['randomBytes'] but the file no longer draws from it",
            ],
            id="extra-lexer-token-alone",
        ),
        pytest.param(_STAR_DRAW, [], id="control-genuine-star-continuation"),
    ],
)
def test_an_extra_lexer_token_alone_does_not_keep_a_randomness_row_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, expected: list[str]
) -> None:
    gate = _gate()
    monkeypatch.setattr(gate, "NON_PYTHON_INVENTORY", {"ide/src/a.ts": frozenset({"randomBytes"})})
    repo = _ts_repo(tmp_path, {"ide/src/a.ts": text}, with_anchor=False)
    violations, _ = gate.check_non_python_randomness(repo)
    assert violations == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "export const help = `\n * createHash('md5')\n`;\n",
            [
                "ide/src/a.ts: undocumented crypto operation use "
                "['hash:createHash[md5] (not code)'] (documented: ['hash:createHash[md5]'])",
                "ide/src/a.ts: inventory lists ['hash:createHash[md5]'] but the file no longer "
                "performs it",
            ],
            id="extra-lexer-token-alone",
        ),
        pytest.param(
            "const d = x\n  * createHash('md5')\n", [], id="control-genuine-star-continuation"
        ),
        pytest.param("/* legacy */ createHash('md5')\n", [], id="control-after-an-inline-block"),
    ],
)
def test_an_extra_lexer_token_alone_does_not_keep_an_operation_row_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, expected: list[str]
) -> None:
    gate = _gate()
    monkeypatch.setattr(
        gate,
        "NON_PYTHON_OPERATION_INVENTORY",
        {"ide/src/a.ts": frozenset({"hash:createHash[md5]"})},
    )
    _write_repo(
        tmp_path,
        {"ide/src/a.ts": text, "messagefoundry_webconsole/static/app.js": "var x = 1;\n"},
    )
    violations, _scanned, found = gate.check_non_python_operations(tmp_path)
    assert violations == expected
    # The corpus line still counts what was found, unmarked.
    assert found == {"ide/src/a.ts": frozenset({"hash:createHash[md5]"})}


def test_an_unlisted_extra_lexer_token_is_still_reported() -> None:
    # The mark changes the spelling, not whether the token is found: origin/main reports the
    # template's draw as undocumented, and so does this, so nothing it reported goes quiet.
    gate = _gate()
    assert gate.randomness_token_views(_TEMPLATE_DRAW) == ({"randomBytes"}, set())
    assert gate.randomness_token_views(_STAR_DRAW) == ({"randomBytes"}, {"randomBytes"})
    assert gate.judge_tokens({"randomBytes"}, set(), gate.NOT_CODE) == {"randomBytes (not code)"}


def test_a_suite_named_only_in_template_text_does_not_admit_a_confirmed_cipher_word() -> None:
    # The cipher-string rule reads each view on its own: a suite the lexer calls text must not let
    # a cipher-string word through on the confirmed side.
    gate = _gate()
    text = "const help = `\n * ECDHE-RSA-AES256-GCM-SHA384,\n`;\nconst c = 'DEFAULT';\n"
    found, verified = gate.non_python_operation_token_views(text)
    assert "tls_context:cipher_string[DEFAULT]" in found
    assert not any(t.startswith("tls_context:cipher_string[") for t in verified), verified


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            "import hashlib\n\n\ndef other(b):\n    from mylib import thing as hashlib\n"
            "    return hashlib.sha1(b)\n",
            [
                "pkg/a.py: undocumented crypto operation use ['hash:hashlib.sha1 (out of scope)'] "
                "(documented: ['hash:hashlib.sha1'])",
                "pkg/a.py: inventory lists ['hash:hashlib.sha1'] but the file no longer performs it",
            ],
            id="extra-multi-binding-token-alone",
        ),
        pytest.param(
            "import hashlib\n\n\ndef a(b):\n    return hashlib.sha1(b)\n\n\n"
            "def other(b):\n    from mylib import thing as hashlib\n    return hashlib.sha1(b)\n",
            [],
            id="control-genuine-call-in-scope",
        ),
    ],
)
def test_an_extra_multi_binding_token_alone_does_not_keep_an_operation_row_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, expected: list[str]
) -> None:
    gate = _gate()
    files = _write_repo(tmp_path, {"pkg/a.py": source})
    monkeypatch.setattr(gate, "OPERATION_INVENTORY", {"pkg/a.py": frozenset({"hash:hashlib.sha1"})})
    monkeypatch.setattr(gate, "INVENTORY", {})
    monkeypatch.setattr(gate, "IMPORT_ONLY", {})
    violations, _ops, _judged = gate.check_operations(files, tmp_path, check_stale=True)
    assert violations == expected


def test_the_positive_control_reds_when_the_scope_aware_reading_is_dead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _gate()
    ops = gate.crypto_operations
    assert gate.operations_self_test() == []
    real = ops.discover_operations_in_modules
    monkeypatch.setattr(
        ops, "discover_operations_in_modules", lambda modules, scope_aware=False: real(modules)
    )
    assert gate.operations_self_test()


@pytest.mark.parametrize(
    ("source", "union", "scoped"),
    [
        pytest.param(
            "def f():\n    global hashlib\n    import hashlib\n\n\n"
            "def g(b):\n    return hashlib.sha1(b)\n",
            {"hash:hashlib.sha1"},
            {"hash:hashlib.sha1"},
            id="global-import-binds-the-module",
        ),
        pytest.param(
            "class C:\n    import hashlib\n\n    def m(self, b):\n        return hashlib.sha1(b)\n",
            {"hash:hashlib.sha1"},
            set(),
            id="class-body-does-not-enclose-its-methods",
        ),
        pytest.param(
            "class C:\n    import hashlib\n    d = hashlib.sha1(b'')\n",
            {"hash:hashlib.sha1"},
            {"hash:hashlib.sha1"},
            id="class-body-sees-its-own-import",
        ),
        pytest.param(
            "def outer():\n    def inner():\n        nonlocal h\n        import hashlib as h\n"
            "    h = None\n    inner()\n    return h.sha1(b'')\n",
            {"hash:hashlib.sha1"},
            {"hash:hashlib.sha1"},
            id="nonlocal-import-binds-the-enclosing-function",
        ),
        pytest.param(
            "import hashlib\n\n\ndef f(xs):\n    from mylib import thing as hashlib\n"
            "    return [hashlib.sha1(x) for x in xs]\n",
            {"hash:hashlib.sha1"},
            set(),
            id="comprehension-sees-its-function-import",
        ),
        pytest.param(
            "import hashlib\n\n\ndef f(h=hashlib.sha1(b'')):\n"
            "    from mylib import thing as hashlib\n    return h\n",
            {"hash:hashlib.sha1"},
            {"hash:hashlib.sha1"},
            id="default-runs-in-the-enclosing-scope",
        ),
        pytest.param(
            "import hashlib\n\n\ndef f(hashlib):\n    return hashlib.sha1(b'')\n",
            {"hash:hashlib.sha1"},
            {"hash:hashlib.sha1"},
            id="a-parameter-is-not-a-binding",
        ),
    ],
)
def test_the_scope_aware_reading_follows_python_scoping_for_imports(
    source: str, union: set[str], scoped: set[str]
) -> None:
    ops = _gate().crypto_operations
    modules = ops.parse_sources({"messagefoundry/x.py": source})
    got_union = ops.aggregate(ops.discover_operations_in_modules(modules))
    got_scoped = ops.aggregate(ops.discover_operations_in_modules(modules, scope_aware=True))
    assert got_union.get("messagefoundry/x.py", frozenset()) == union
    assert got_scoped.get("messagefoundry/x.py", frozenset()) == scoped


def test_the_lexer_verdict_marks_literals_comments_and_code() -> None:
    from scripts.security import js_lexer

    text = "a = 'q' /* c */ + `t\n*` // d\n"
    blanked, verdicts = js_lexer.classify_js(text)
    assert blanked == js_lexer.blank_js_comments(text)
    assert len(verdicts) == len(text)
    assert [i for i, c in enumerate(text) if c == "\n"] == [
        i for i, c in enumerate(verdicts) if c == "\n"
    ]
    assert verdicts[text.index("a")] == js_lexer.CODE
    assert verdicts[text.index("q")] == js_lexer.LITERAL
    assert verdicts[text.index("c")] == js_lexer.COMMENT
    assert verdicts[text.index("t\n")] == js_lexer.LITERAL
    assert verdicts[text.index("*`")] == js_lexer.CONTINUED
    assert verdicts[text.index("d")] == js_lexer.COMMENT


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("const s = [\n  /* 1.3 */ 'TLS_AES_256_GCM_SHA384',\n];\n", id="quoted"),
        pytest.param("const s = [\n  /* 1.3 */ `TLS_AES_256_GCM_SHA384`,\n];\n", id="template"),
    ],
)
def test_a_suite_pinned_after_an_inline_comment_is_confirmed(text: str) -> None:
    # A suite's match is a literal's own text. Opened on its own line, it is a genuine pin, so the
    # lexer's LITERAL verdict confirms it; only a template's later line is refused.
    found, verified = _gate().non_python_operation_token_views(text)
    token = "tls_context:suite[TLS_AES_256_GCM_SHA384]"
    assert token in found and token in verified, (found, verified)


def test_a_call_only_the_scope_aware_reading_gives_is_not_added() -> None:
    # The stricter reading judges what is found and never finds on its own, so the diff, the
    # corpus line and --list-operations name the same tokens.
    gate = _gate()
    ops = gate.crypto_operations
    sources = {
        "messagefoundry/helper.py": "def verify(x):\n    return x\n",
        "messagefoundry/x.py": (
            "def f(sig, d):\n    return sig.verify(d)\n\n\n"
            "def g():\n    from messagefoundry import helper as sig\n    return sig\n"
        ),
    }
    modules = ops.parse_sources(sources)
    discovered = ops.discover_operations_in_modules(modules)
    found = ops.aggregate(discovered)
    scoped = ops.aggregate(ops.discover_operations_in_modules(modules, scope_aware=True))
    assert "messagefoundry/x.py" not in found
    assert scoped.get("messagefoundry/x.py") == frozenset({"sign_verify:.verify()"})
    assert gate.judge_operations(modules, discovered) == found


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "def outer():\n    h = None\n\n    def middle():\n        def inner():\n"
            "            nonlocal h\n            import hashlib as h\n\n        inner()\n\n"
            "    middle()\n    return h.sha1(b'')\n",
            id="nonlocal-reaches-past-a-function-that-does-not-bind-it",
        ),
        pytest.param(
            "def outer():\n    h = None\n\n    class C:\n        nonlocal h\n"
            "        import hashlib as h\n\n    return h.sha1(b'')\n",
            id="nonlocal-in-a-class-body",
        ),
    ],
)
def test_a_nonlocal_import_binds_the_nearest_function_that_binds_the_name(source: str) -> None:
    ops = _gate().crypto_operations
    modules = ops.parse_sources({"messagefoundry/x.py": source})
    scoped = ops.aggregate(ops.discover_operations_in_modules(modules, scope_aware=True))
    assert scoped.get("messagefoundry/x.py") == frozenset({"hash:hashlib.sha1"}), scoped


def test_a_deeply_nested_expression_does_not_crash_the_scope_aware_reading() -> None:
    # origin/main walks with the iterative ast.walk; the scope walk must not recurse per AST level.
    ops = _gate().crypto_operations
    source = "import hashlib\n\nx = " + " + ".join(["1"] * 3000) + "\nhashlib.sha1(b'')\n"
    modules = ops.parse_sources({"messagefoundry/x.py": source})
    scoped = ops.aggregate(ops.discover_operations_in_modules(modules, scope_aware=True))
    assert scoped["messagefoundry/x.py"] == frozenset({"hash:hashlib.sha1"})


def test_the_lexer_verdict_positive_control_reds_when_the_verdict_is_dead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _gate()
    assert (
        gate.lexer_verdict_self_test("randomness")
        == gate.lexer_verdict_self_test("operations")
        == []
    )

    real = gate.js_lexer.classify_js

    def every_character_is_code(source: str) -> tuple[str, str]:
        blanked, verdicts = real(source)
        return blanked, "".join(c if c == "\n" else gate.js_lexer.CODE for c in verdicts)

    monkeypatch.setattr(gate.js_lexer, "classify_js", every_character_is_code)
    assert gate.lexer_verdict_self_test("randomness")
    assert gate.lexer_verdict_self_test("operations")
    violations, _ = gate.check_non_python_randomness(_ROOT)
    assert any("lexer verdict POSITIVE CONTROL" in v for v in violations), violations


def test_the_positive_control_reds_when_the_scope_aware_reading_marks_a_genuine_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control compares the whole judged map, so a scope-aware reading that loses a genuine
    # call (here the bare sibling import under scripts/) reds it, not only the planted fixture.
    gate = _gate()
    ops = gate.crypto_operations
    real = ops.discover_operations_in_modules

    def drops_a_sibling(modules: list[object], scope_aware: bool = False) -> list[object]:
        found = real(modules, scope_aware=scope_aware)
        return [op for op in found if not (scope_aware and op.path == "scripts/st/user.py")]

    monkeypatch.setattr(ops, "discover_operations_in_modules", drops_a_sibling)
    assert gate.operations_self_test()


def test_an_over_resolved_algorithm_label_does_not_mark_a_real_call() -> None:
    # The scope-aware reading confirms the call; the union reading's label merges both bindings of
    # ``alg``. A real hmac.new must not be spelled "(out of scope)" for that.
    gate = _gate()
    ops = gate.crypto_operations
    source = (
        "import hmac\n\n\ndef f(k, m):\n    from hashlib import md5 as alg\n"
        "    return hmac.new(k, m, alg)\n\n\ndef g():\n    from hashlib import sha256 as alg\n"
        "    return alg\n"
    )
    modules = ops.parse_sources({"messagefoundry/x.py": source})
    discovered = ops.discover_operations_in_modules(modules)
    found = ops.aggregate(discovered)
    assert found["messagefoundry/x.py"] == frozenset({"mac:hmac.new[md5,sha256]"})
    assert gate.judge_operations(modules, discovered) == found


def test_an_out_of_scope_tls_value_is_still_marked() -> None:
    # A posture value is part of its token's callee text, so the label rule above does not cover it.
    gate = _gate()
    ops = gate.crypto_operations
    source = (
        "from ssl import CERT_NONE as mode\n\n\ndef f(ctx):\n"
        "    from ssl import CERT_REQUIRED as mode\n    ctx.verify_mode = mode\n"
    )
    modules = ops.parse_sources({"messagefoundry/x.py": source})
    discovered = ops.discover_operations_in_modules(modules)
    assert gate.judge_operations(modules, discovered)["messagefoundry/x.py"] == frozenset(
        {
            "tls_context:.verify_mode = CERT_REQUIRED",
            "tls_context:.verify_mode = CERT_NONE (out of scope)",
        }
    )


# --- BACKLOG #5578 added items 2, 3, 6, 7 and 8 ------------------------------------------------------

_HOOK_IMPORT = "    from messagefoundry.sec.impl import seal\n"


def _hook_caller_tokens(init_source: str) -> frozenset[str]:
    """The judged tokens of a caller that reaches ``sec.seal`` through ``init_source``."""
    gate = _gate()
    ops = gate.crypto_operations
    sources = {
        "messagefoundry/sec/__init__.py": init_source,
        "messagefoundry/sec/impl.py": "import hashlib\n\n\ndef seal(b):\n    return hashlib.sha256(b)\n",
        "messagefoundry/caller.py": "from messagefoundry import sec\n\n\ndef f(b):\n    return sec.seal(b)\n",
    }
    modules = ops.parse_sources(sources)
    discovered = ops.discover_operations_in_modules(modules)
    found = ops.aggregate(discovered)
    assert found["messagefoundry/caller.py"] == frozenset({"hash:via messagefoundry.sec.impl"})
    judged: frozenset[str] = gate.judge_operations(modules, discovered)["messagefoundry/caller.py"]
    return judged


@pytest.mark.parametrize(
    "init_source",
    [
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    return seal\n", id="unguarded"
        ),
        pytest.param(
            "def __getattr__(name):\n    if name == 'seal':\n    "
            + _HOOK_IMPORT
            + "        return seal\n    raise AttributeError(name)\n",
            id="eq-seal-guard",
        ),
        pytest.param(
            "def __getattr__(name):\n    if name in ('seal', 'old'):\n    "
            + _HOOK_IMPORT
            + "        return seal\n    raise AttributeError(name)\n",
            id="in-tuple-guard",
        ),
        pytest.param(
            "def __getattr__(name):\n    if name == 'a':\n        from messagefoundry.sec.impl"
            " import a\n        return a\n" + _HOOK_IMPORT + "    return seal\n",
            id="fall-through-after-another-names-return",
        ),
    ],
)
def test_a_pep562_hook_export_reaches_the_scope_aware_reading(init_source: str) -> None:
    # Added item 3: an import a package's PEP 562 ``__getattr__`` serves was dropped from the
    # scope-aware exports, so a genuine call through it was marked out of scope on origin/main.
    assert _hook_caller_tokens(init_source) == frozenset({"hash:via messagefoundry.sec.impl"})


_OUT = frozenset({"hash:via messagefoundry.sec.impl (out of scope)"})


@pytest.mark.parametrize(
    "init_source",
    [
        pytest.param(
            "def __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    if name != 'legacy':\n        raise AttributeError(name)\n    return seal\n",
            id="ne-legacy-raise",
        ),
        pytest.param("def __getattr__(*a):\n" + _HOOK_IMPORT + "    return seal\n", id="star-args"),
        pytest.param(
            "def __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    key = name.lower()\n    if key != 'legacy':\n        raise AttributeError(name)\n"
            "    return seal\n",
            id="key-from-param",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    _OK[name]\n    return seal\n",
            id="subscript-lookup",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    v = seal\n    return v\n",
            id="return-through-a-variable",
        ),
        pytest.param(
            "def __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    match name:\n        case 'seal':\n            return seal\n",
            id="return-under-match",
        ),
        pytest.param(
            "def __getattr__(name):\n    try:\n    "
            + _HOOK_IMPORT
            + "        return seal\n    except ImportError:\n        raise AttributeError(name)\n",
            id="return-under-try",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    return wrap(seal)\n", id="wrapped"
        ),
        pytest.param(
            "def __getattr__(name):\n    if name == 'x':\n    "
            + _HOOK_IMPORT
            + "        return seal\n    raise AttributeError(name)\n",
            id="eq-other-name-guard",
        ),
        pytest.param(
            "async def __getattr__(name):\n" + _HOOK_IMPORT + "    return seal\n", id="async"
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    yield seal\n    return seal\n",
            id="generator",
        ),
        pytest.param(
            "import functools\n\n\n@functools.cache\ndef __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    return seal\n",
            id="decorated",
        ),
        pytest.param(
            "if True:\n\n    def __getattr__(name):\n    " + _HOOK_IMPORT + "        return seal\n",
            id="hook-under-an-if",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    return seal\n\n\n"
            "def other(name):\n    raise AttributeError(name)\n\n\n__getattr__ = other\n",
            id="hook-rebound-later",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    name = 'seal'\n    return seal\n",
            id="param-reassigned",
        ),
        pytest.param(
            "def __getattr__(name):\n    if name == 'other':\n    "
            + _HOOK_IMPORT
            + "        raise AttributeError(name)\n    return seal\n",
            id="import-in-a-sibling-branch",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    seal = other\n    return seal\n",
            id="rebound-before-the-return",
        ),
        pytest.param(
            "class C:\n    def __getattr__(self, name):\n    "
            + _HOOK_IMPORT
            + "        return seal\n",
            id="class-level-getattr",
        ),
        pytest.param("def loader(name):\n" + _HOOK_IMPORT + "    return seal\n", id="not-the-hook"),
        pytest.param(
            "def seal(b):\n    return b\n\n\ndef __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    return seal\n",
            id="module-level-def-of-the-name",
        ),
        pytest.param(
            "seal = None\n\n\ndef __getattr__(name):\n" + _HOOK_IMPORT + "    return seal\n",
            id="module-level-assignment-of-the-name",
        ),
        pytest.param(
            "from messagefoundry.compat import *\n\n\ndef __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    return seal\n",
            id="module-level-star-import",
        ),
        pytest.param(
            "def __getattr__(name):\n"
            + _HOOK_IMPORT
            + "    while True:\n        raise AttributeError\n    return seal\n",
            id="raise-in-a-loop-before-the-return",
        ),
        pytest.param(
            "def __getattr__(name):\n" + _HOOK_IMPORT + "    abort()\n    return seal\n",
            id="call-before-the-return",
        ),
    ],
)
def test_a_pep562_hook_shape_the_reading_does_not_follow_stays_out_of_scope(
    init_source: str,
) -> None:
    # As on origin/main: every shape the hook reading does not follow exports nothing.
    assert _hook_caller_tokens(init_source) == _OUT


def test_a_long_elif_chain_in_a_pep562_hook_does_not_crash_the_reading() -> None:
    arms = "".join(
        f"    elif name == 'n{k}':\n        from x import n{k}\n        return n{k}\n"
        for k in range(1500)
    )
    source = "def __getattr__(name):\n    if name == 'a':\n        raise AttributeError(name)\n"
    init = (
        source
        + arms
        + _HOOK_IMPORT.replace("    ", "    else:\n        ", 1)
        + "        return seal\n"
    )
    assert _hook_caller_tokens(init) == frozenset({"hash:via messagefoundry.sec.impl"})


@pytest.mark.parametrize(
    ("text", "confirmed"),
    [
        pytest.param(
            "const z = x! / y; const help = `\n * createHash('md5')\n`;\n",
            False,
            id="division-misread-swallows-a-templates-backtick",
        ),
        pytest.param("const d = x\n  * createHash('md5')\n", True, id="control-continuation-call"),
        pytest.param(
            "const t = `a\n * ${createHash('md5')}\n`;\n", False, id="control-call-in-a-hole"
        ),
        pytest.param(
            "const t = `x ${\"}\"} y\n * createHash('md5')\n`;\n",
            False,
            id="control-mention-after-a-quoted-brace-in-a-hole",
        ),
    ],
)
def test_the_template_scan_can_only_withhold_a_verdict(text: str, confirmed: bool) -> None:
    # Added item 2: a division read as an unclosed regex swallowed a template's opening backtick,
    # so the template's later lines read as code and a mention there was confirmed on origin/main.
    found, verified = _gate().non_python_operation_token_views(text)
    token = "hash:createHash[md5]"
    assert token in found
    assert (token in verified) is confirmed, (found, verified)


def test_strict_verdicts_confirm_only_what_both_scans_confirm() -> None:
    from scripts.security import js_lexer

    kinds = (js_lexer.CODE, js_lexer.LITERAL, js_lexer.CONTINUED, js_lexer.COMMENT)
    for a in kinds:
        for b in kinds:
            got = js_lexer.strict_verdicts(a, b)
            for accept in ((js_lexer.CODE,), (js_lexer.CODE, js_lexer.LITERAL)):
                assert (got in accept) == (a in accept and b in accept), (a, b, got)


def test_blank_js_comments_keeps_its_text() -> None:
    # Added item 8: blank_js_comments no longer builds verdicts; its text is classify_js's.
    from scripts.security import js_lexer

    for text in (
        "a = 'q' /* c */ + `t\n*` // d\n",
        "const z = x! / y; const t = `\n// in\n`;\n",
        "const t = `${a ? '`' : ''}`;\n// c\n",
    ):
        assert js_lexer.blank_js_comments(text) == js_lexer.classify_js(text)[0]


def test_a_patched_weak_pattern_table_reaches_the_randomness_arm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Added item 6: the tables were merged once at import, so a patched table never reached the
    # arm on origin/main.
    gate = _gate()
    monkeypatch.setattr(
        gate, "WEAK_RANDOMNESS_PATTERNS", {"plantedDraw": re.compile(r"\bplantedDraw\(")}
    )
    repo = _ts_repo(tmp_path, {"ide/src/planted.ts": "const n = plantedDraw();\n"})
    violations, _ = gate.check_non_python_randomness(repo)
    assert any("WEAK randomness source ['plantedDraw']" in v for v in violations), violations


def test_a_weak_draw_read_as_text_still_fails_and_names_the_reword_remedy(tmp_path: Path) -> None:
    gate = _gate()
    repo = _ts_repo(
        tmp_path, {"ide/src/planted.ts": "export const help = `\n * never call Math.random()\n`;\n"}
    )
    weak = [v for v in gate.check_non_python_randomness(repo)[0] if "WEAK randomness" in v]
    assert len(weak) == 1 and "Math.random (not code)" in weak[0] and "reword" in weak[0], weak
    repo = _ts_repo(tmp_path / "b", {"ide/src/planted.ts": "const n = Math.random();\n"})
    weak = [v for v in gate.check_non_python_randomness(repo)[0] if "WEAK randomness" in v]
    assert len(weak) == 1 and "(not code)" not in weak[0] and "reword" not in weak[0], weak


def test_the_lexer_verdict_positive_control_covers_the_in_literal_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Added item 7: no planted source exercised the suite/cipher-string path on origin/main.
    gate = _gate()
    assert gate.lexer_verdict_self_test("operations") == []
    monkeypatch.setattr(gate, "_LITERAL_PATTERNS", frozenset())
    assert gate.lexer_verdict_self_test("operations")


def test_the_lexer_verdict_positive_control_reds_when_the_template_scan_is_dead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _gate()
    real = gate.js_lexer.template_verdicts

    def every_character_is_code(source: str) -> str:
        return "".join(c if c == "\n" else gate.js_lexer.CODE for c in real(source))

    monkeypatch.setattr(gate.js_lexer, "template_verdicts", every_character_is_code)
    assert gate.lexer_verdict_self_test("randomness")
    assert gate.lexer_verdict_self_test("operations")


def test_list_operations_prints_each_tokens_verdict_at_every_site(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Added item 7: --list-operations printed no verdict on origin/main. It prints each token's
    # verdict at every site that carries the token, not each site's own.
    gate = _gate()
    package = tmp_path / "selftest"
    package.mkdir()
    (package / "scoped.py").write_text(
        gate._SELF_TEST_SOURCES[gate._SELF_TEST_SCOPED_PATH], encoding="utf-8"
    )
    gate.main(["--package", str(package), "--list-operations"])
    lines = capsys.readouterr().out.splitlines()
    md5 = [line for line in lines if "(hashlib.md5)" in line]
    sha1 = [line for line in lines if "(hashlib.sha1)" in line]
    assert md5 and not md5[0].endswith(gate.OUT_OF_SCOPE), lines
    assert sha1 and sha1[0].endswith(gate.OUT_OF_SCOPE), lines


# --- BACKLOG #5578 added item 4, and #8299 items 22 and 24 ------------------------------------------


def test_an_out_of_scope_label_variant_is_judged_at_its_own_site() -> None:
    # Added item 4: origin/main confirmed by callee file-wide, so the in-scope sha256 call in f kept
    # green the md5 variant in g, which the union reading gives through the stdlib ``hmac`` that g's
    # first-party ``hmac`` shadows.
    gate = _gate()
    ops = gate.crypto_operations
    source = (
        "import hmac\n\n\ndef f(k, m):\n    return hmac.new(k, m, 'sha256')\n\n\n"
        "def g(k, m):\n    from messagefoundry import helper as hmac\n"
        "    return hmac.new(k, m, 'md5')\n"
    )
    modules = ops.parse_sources(
        {"messagefoundry/x.py": source, "messagefoundry/helper.py": "def new(*a):\n    return a\n"}
    )
    discovered = ops.discover_operations_in_modules(modules)
    assert ops.aggregate(discovered)["messagefoundry/x.py"] == frozenset(
        {"mac:hmac.new[sha256]", "mac:hmac.new[md5]"}
    )
    assert gate.judge_operations(modules, discovered)["messagefoundry/x.py"] == frozenset(
        {"mac:hmac.new[sha256]", "mac:hmac.new[md5] (out of scope)"}
    )


def test_the_positive_control_reds_when_judgment_is_file_wide(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The gate's own control must notice a revert to judging by callee file-wide (added item 4).
    gate = _gate()
    assert gate.operations_self_test() == []
    real = gate._site_key
    monkeypatch.setattr(gate, "_site_key", lambda op: (*real(op)[:1], 0, real(op)[2]))
    assert gate.operations_self_test()
    # A key that drops the callee lets an in-scope call confirm another on its line.
    monkeypatch.setattr(gate, "_site_key", lambda op: (*real(op)[:2], ""))
    assert gate.operations_self_test()


def test_list_operations_judges_the_scanned_operations_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # #8299 item 22: origin/main judged the scanned tree's operations twice under --list-operations.
    gate = _gate()
    package = tmp_path / "listed"
    package.mkdir()
    (package / "x.py").write_text("import hashlib\n\nhashlib.sha256(b'')\n", encoding="utf-8")
    real = gate.judge_operations
    calls: list[set[str]] = []

    def counted(modules: Any, operations: Any) -> dict[str, frozenset[str]]:
        # origin/main passed the aggregated map, so read the paths either way.
        calls.append(
            set(operations) if isinstance(operations, dict) else {o.path for o in operations}
        )
        result: dict[str, frozenset[str]] = real(modules, operations)
        return result

    monkeypatch.setattr(gate, "judge_operations", counted)
    gate.main(["--package", str(package), "--list-operations"])
    assert [paths for paths in calls if "listed/x.py" in paths] == [{"listed/x.py"}], calls


def test_a_weak_call_marked_not_code_names_both_remedies(tmp_path: Path) -> None:
    # #8299 item 24: on origin/main the message offered only rewording for a real call it marks.
    gate = _gate()
    repo = _ts_repo(tmp_path, {"ide/src/planted.ts": "const t = `a\n * ${Math.random()}\n`;\n"})
    weak = [v for v in gate.check_non_python_randomness(repo)[0] if "WEAK randomness" in v]
    assert len(weak) == 1 and "Math.random (not code)" in weak[0], weak
    assert "THE RESIDUAL" in weak[0] and "only if it is prose, reword" in weak[0], weak


# --- The hook's cost, pinned by structure and not by a clock ------------------------------------
# The crypto-inventory pre-commit hook runs on every commit, so how much work one run does is
# pinned here as counts. The speedups that made these true must not change a verdict, so the
# tests after the first check each fast path against the slower one it replaced.


def test_one_gate_run_parses_each_python_file_once_and_walks_each_tree_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _gate()
    ops = gate.crypto_operations
    package = tmp_path / "costpkg"
    package.mkdir()
    sources = {
        "a.py": "import hashlib\n\n\ndef h():\n    return hashlib.sha256()\n",
        "b.py": "from costpkg.a import h\n\n\ndef g():\n    return h()\n",
        "c.py": "import ssl\n\nctx = ssl.create_default_context()\nctx.check_hostname = True\n",
    }
    for name, text in sources.items():
        (package / name).write_text(text, encoding="utf-8")

    parsed: Counter[str] = Counter()
    walked: list[ast.AST] = []
    indexed: list[ast.Module] = []
    rewalked: list[ast.Module] = []
    real_parse, real_children = ast.parse, ast.iter_child_nodes
    # Read with a default so the code before ``_index`` existed fails this test by assertion,
    # not by AttributeError: it then counts no index call at all.
    real_index, real_owners = getattr(ops, "_index", None), ops._enclosing_functions

    def counting_parse(source: Any, *args: Any, **kwargs: Any) -> Any:
        parsed[source] += 1
        return real_parse(source, *args, **kwargs)

    def counting_children(node: ast.AST) -> Any:
        walked.append(node)
        return real_children(node)

    def counting_index(tree: ast.Module) -> Any:
        indexed.append(tree)
        assert real_index is not None
        return real_index(tree)

    def counting_owners(tree: ast.Module) -> dict[int, str]:
        rewalked.append(tree)
        return real_owners(tree)

    monkeypatch.setattr(ast, "parse", counting_parse)
    monkeypatch.setattr(ast, "iter_child_nodes", counting_children)
    monkeypatch.setattr(ops, "_index", counting_index, raising=False)
    monkeypatch.setattr(ops, "_enclosing_functions", counting_owners)

    # CONTROL: every counter is live, so a zero below is the gate's and not a dead patch.
    ops._enclosing_functions(real_parse("def f():\n    pass\n"))
    list(ast.walk(ast.parse("x = 1\n")))
    if real_index is not None:
        ops._index(real_parse("x = 1\n"))
    assert parsed and walked and rewalked and (indexed or real_index is None)
    parsed.clear()
    walked.clear()
    indexed.clear()
    rewalked.clear()

    assert gate.main(["--package", str(package)]) in (0, 1)
    # Each file is read and parsed ONCE per run, for both Python arms. Before, --package parsed
    # every file twice, once for the import arm and once for the operation arm.
    assert [parsed[text] for text in sources.values()] == [1, 1, 1], parsed
    # Each tree is walked once, by the gate's own index. No pass re-walks a module, or any of its
    # statements, through ``ast.walk``, and the owner map comes from the index, not a walk of every
    # function per reading. What is still walked is expressions: a crypto call's arguments, for
    # the algorithm they name. Only a module with a PEP 562 ``__getattr__`` takes a statement
    # walk, and neither the fixture nor the gate's own positive control has one.
    statements = [type(node).__name__ for node in walked if isinstance(node, (ast.mod, ast.stmt))]
    assert statements == [], Counter(statements)
    assert walked, "the argument walk should still be counted, or the counter is dead"
    assert rewalked == [], f"{len(rewalked)} owner-map walks"
    planted = {id(tree) for tree in indexed}
    assert len(indexed) == len(planted) == len(sources) + len(gate._SELF_TEST_SOURCES), indexed


def _isinstance_types(function: Any, module: ModuleType) -> set[type]:
    """Every type ``function`` tests a variable named ``node`` against with ``isinstance``, other
    than through ``_SCOPED_NODES``, the tuple these tests check against what the branches test."""
    found: set[type] = set()

    def resolve(expr: ast.expr) -> None:
        if isinstance(expr, ast.Tuple):
            for element in expr.elts:
                resolve(element)
        elif isinstance(expr, ast.Starred):
            resolve(expr.value)
        elif isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            assert expr.value.id == "ast", ast.unparse(expr)
            found.add(getattr(ast, expr.attr))
        elif isinstance(expr, ast.Name):
            named = getattr(module, expr.id)
            found.update(named if isinstance(named, tuple) else (named,))
        else:
            raise AssertionError(f"unread isinstance argument {ast.unparse(expr)}")

    for call in ast.walk(ast.parse(inspect.getsource(function).strip())):
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "isinstance"
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id == "node"
            and not (isinstance(call.args[1], ast.Name) and call.args[1].id == "_SCOPED_NODES")
        ):
            resolve(call.args[1])
    return found


def test_each_hand_kept_node_type_list_names_exactly_the_types_its_readers_test() -> None:
    # The speedups keep three tuples of AST node types: the nodes the scope-aware reading does more
    # for than walk past, and the import and assignment statements the index collects. Each must
    # name exactly what its readers' own ``isinstance`` tests name, or a node type dropped from one
    # silently stops being read. The readers are parsed here, so an entry dropped from a tuple, or a
    # branch added to a reader without one, reds this.
    ops = _gate().crypto_operations
    scoped = _isinstance_types(ops.scoped_bindings, ops)
    assert {ast.Name, ast.ClassDef, ast.Lambda, ast.ImportFrom} <= scoped  # the parse reads them
    assert set(ops._SCOPED_NODES) == scoped
    imports = _isinstance_types(ops._import_bindings, ops)
    assert set(ops._IMPORT_NODES) == imports == {ast.Import, ast.ImportFrom}
    assigns = _isinstance_types(ops._posture_targets, ops)
    assert set(ops._ASSIGN_NODES) == assigns == {ast.Assign, ast.AnnAssign, ast.AugAssign}
    # The pass that reads the index's op_nodes tests no type the index does not collect, so a
    # branch added there for another node type reds here rather than never running.
    assert _isinstance_types(ops._direct_operations, ops) == {ast.Call, *ops._ASSIGN_NODES}
    # What the index collects is what a full walk filtered by those types gives, in walk order,
    # and its owner of each collected node is the one the per-function walk gives.
    source = _SCOPE_FIXTURE
    tree = ast.parse(source)
    module = ops.parse_sources({"messagefoundry/fx.py": source})[0]
    walk = list(ast.walk(module.tree))
    assert [type(n) for n in module.nodes] == [type(n) for n in walk]
    assert all(a is b for a, b in zip(module.nodes, walk, strict=True))
    assert module.import_nodes == [n for n in walk if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert module.calls == [n for n in walk if isinstance(n, ast.Call)]
    assert module.op_nodes == [
        n for n in walk if isinstance(n, (ast.Call, ast.Assign, ast.AnnAssign, ast.AugAssign))
    ]
    owners = ops._enclosing_functions(module.tree)
    assert module.owners == {id(n): owners[id(n)] for n in module.op_nodes if id(n) in owners}
    assert len(module.owners) > 3 and len(module.op_nodes) > len(module.owners)
    # A module built without the index derives the same lists from its nodes.
    rebuilt = ops.ParsedModule(
        path=module.path,
        mod=module.mod,
        tree=tree,
        nodes=list(ast.walk(tree)),
        aliases={},
        local_defs=set(),
        functions=set(),
    )
    assert [type(n) for n in rebuilt.op_nodes] == [type(n) for n in module.op_nodes]
    assert [type(n) for n in rebuilt.import_nodes] == [type(n) for n in module.import_nodes]


#: Every binding shape the scope-aware reading treats specially, plus a call and an assignment in
#: each kind of place an owner is taken from.
_SCOPE_FIXTURE = (
    "import hashlib\nfrom os import urandom as u\n"
    "async def af(x=hashlib.md5(), *a, k=u(1), **kw) -> hashlib.sha1:\n"
    "    global g\n    import hmac as g\n"
    "    async with x as y:\n        pass\n"
    "    return [hashlib.sha256(i) for i in a], {i: i for i in a}, (lambda q: q.sign())(x)\n"
    "def outer():\n    import ssl\n    def inner():\n        nonlocal ssl\n"
    "        ssl.verify_mode = 1\n    try:\n        pass\n    except ImportError as e:\n"
    "        ctx: int = ssl.create_default_context()\n        ctx.options |= 4\n"
    "    return {hashlib.sha224(i) for i in []}, (hashlib.md5(i) for i in [] if i)\n"
    "class C:\n    import secrets\n    z = secrets.token_hex()\n    def m(self):\n"
    "        return secrets.token_hex()\n"
    "type T = int\nw = hashlib.blake2b()\n"
)


def test_the_scope_aware_reading_is_unchanged_when_every_node_takes_the_slow_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The reading skips the isinstance chain for a node of none of _SCOPED_NODES' types. With every
    # type sent down the chain instead, it must read every name and import the same.
    ops = _gate().crypto_operations
    tree = ast.parse(_SCOPE_FIXTURE)
    fast = ops.scoped_bindings(tree, "messagefoundry.fx", False)
    monkeypatch.setattr(ops, "_SCOPED_NODES", (ast.AST,))
    slow = ops.scoped_bindings(tree, "messagefoundry.fx", False)
    assert fast == slow
    # The fixture resolves names, reaches the module, and exports.
    assert fast[0] and fast[1] and fast[2]
    # CONTROL: a tuple missing one branch's type changes the reading, so the comparison can fail.
    every = _isinstance_types(ops.scoped_bindings, ops)
    monkeypatch.setattr(ops, "_SCOPED_NODES", tuple(t for t in every if t is not ast.Global))
    assert ops.scoped_bindings(tree, "messagefoundry.fx", False) != fast


def test_the_lexer_runs_match_the_per_character_tests_on_every_code_point() -> None:
    # js_lexer matches identifier and plain-code runs with a regex where it once tested one
    # character at a time. That is the same only if the classes agree on every code point.
    lexer = _gate().js_lexer
    word_run, plain_run = lexer._WORD_RUN, lexer._PLAIN_RUN
    words = 0
    for code in range(sys.maxunicode + 1):
        char = chr(code)
        is_word = char.isalnum() or char in "_$"
        words += is_word
        assert (word_run.fullmatch(char) is not None) is is_word, hex(code)
        assert (plain_run.fullmatch(char) is not None) is (not is_word and char not in "'\"`/{}"), (
            hex(code)
        )
        # A plain run sets ``prev`` to its last character ``rstrip`` keeps, where the
        # per-character loop skipped each character ``isspace`` called whitespace.
        assert (char.rstrip() == "") is char.isspace(), hex(code)
    assert 0 < words < sys.maxunicode


def _old_quoted_end(source: str, i: int) -> int:
    """The quoted-literal loop js_lexer ran before its body became a regex, verbatim."""
    char, n, end = source[i], len(source), i + 1
    while end < n and source[end] != char and (char == "`" or source[end] != "\n"):
        end += 2 if source[end] == "\\" else 1
    return end + 1


def _old_template_text(source: str, start: int) -> tuple[int, bool]:
    """The template-text loop js_lexer ran before it became a regex, verbatim."""
    j, n = start, len(source)
    while j < n:
        if source[j] == "\\":
            j += 2
        elif source[j] == "`":
            return j + 1, False
        elif source[j] == "$" and source[j + 1 : j + 2] == "{":
            return j + 2, True
        else:
            j += 1
    return n, False


def test_the_literal_runs_end_where_the_per_character_loops_ended() -> None:
    lexer = _gate().js_lexer
    rng = random.Random(1164)
    alphabet = ["a", " ", "\\", "\n", "'", '"', "`", "$", "{", "}", "\u2028"]
    checked = 0
    for _ in range(20000):
        source = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
        for i, char in enumerate(source):
            if char in "'\"`":
                end = lexer._match_end(lexer._QUOTED_BODY[char], source, i + 1)
                end = (end + 2 if source[end : end + 1] == "\\" else end) + 1
                assert end == _old_quoted_end(source, i), repr(source)
                checked += 1
            # What js_lexer's ``template_text`` makes of where the run stops.
            scanned = lexer._match_end(lexer._TEMPLATE_TEXT, source, i)
            stop = source[scanned : scanned + 1]
            if stop == "`":
                new = (scanned + 1, False)
            elif stop == "$":
                new = (scanned + 2, True)
            else:
                new = (len(source), False)
            assert new == _old_template_text(source, i), repr(source)
    assert checked > 10000  # the trailing-backslash and escaped-newline cases are in there too


def test_strict_verdicts_by_block_is_the_per_character_merge() -> None:
    lexer = _gate().js_lexer
    both = (lexer.CODE, lexer.LITERAL)

    def per_character(a: str, b: str) -> str:
        return "".join(
            x if x == y else lexer.LITERAL if x in both and y in both else lexer.CONTINUED
            for x, y in zip(a, b, strict=True)
        )

    rng = random.Random(5578)
    for size in (1, 63, 64, 65, 129, 4097, 20000):
        first = "".join(rng.choice("clt#\n") for _ in range(size))
        second = list(first)
        for _ in range(rng.randint(1, 6)):
            at = rng.randrange(size)
            second[at] = rng.choice([v for v in "clt#\n" if v != first[at]])
        changed = "".join(second)
        assert changed != first  # CONTROL: a block differs, so the per-block merge runs
        assert lexer.strict_verdicts(first, changed) == per_character(first, changed)
    assert lexer.strict_verdicts("", "") == ""
    with pytest.raises(ValueError):
        lexer.strict_verdicts("c" * 5000, "l" * 5001)


def test_the_randomness_screen_drops_no_line_a_pattern_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _gate()
    patterns = (*gate.STRONG_RANDOMNESS_PATTERNS.values(), *gate.WEAK_RANDOMNESS_PATTERNS.values())
    screen = gate._any_match_screen(patterns)
    assert screen is not None, "the real tables should be screened"
    rng = random.Random(1172)
    pieces = [
        "randomBytes",
        "Math",
        ".",
        "random",
        " ",
        "(",
        "x",
        "$",
        "_",
        "\t",
        "getRandomValues",
    ]
    pieces += ["randomUUID", "randomInt", "randomFillSync", "pseudoRandomBytes", "\n", "/"]
    hits = 0
    for _ in range(20000):
        line = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 8)))
        anyone = any(p.search(line) for p in patterns)
        hits += anyone
        assert (screen.search(line) is not None) is anyone, repr(line)
    assert hits > 500  # both answers are well represented (about 730 of 20000 lines match)
    # A table the screen cannot stand in for exactly gets none.
    assert gate._any_match_screen((re.compile(r"(a)\1"), re.compile("b"))) is None
    assert gate._any_match_screen((re.compile("a", re.I), re.compile("b"))) is None
    assert gate._any_match_screen((re.compile("a # x", re.X),)) is None
    assert gate._any_match_screen((re.compile("(?i)a"),)) is None  # a global flag mid-pattern
    assert gate._any_match_screen(()) is None
    # On the real corpus, screened and unscreened views agree, file by file.
    texts = [
        path.read_text(encoding="utf-8")
        for root in gate.NON_PYTHON_WALK_ROOTS
        for path in gate.non_python_sources(_ROOT / root)
    ]
    screened = [gate.randomness_token_views(text) for text in texts]
    monkeypatch.setattr(gate, "_any_match_screen", lambda _patterns: None)
    assert screened == [gate.randomness_token_views(text) for text in texts]
    assert any(found for found, _ in screened)


def test_main_pauses_the_garbage_collector_and_restores_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _gate()
    package = tmp_path / "gcpkg"
    package.mkdir()
    (package / "x.py").write_text("x = 1\n", encoding="utf-8")
    seen: list[bool] = []
    real = gate._main

    def spy(argv: list[str] | None) -> int:
        seen.append(gc.isenabled())
        return int(real(argv))

    monkeypatch.setattr(gate, "_main", spy)
    was_enabled = gc.isenabled()
    gc.enable()
    try:
        gate.main(["--package", str(package)])
        assert seen == [False] and gc.isenabled()
        # Restored when the run raises, too: argparse exits on a bad flag.
        with pytest.raises(SystemExit):
            gate.main(["--no-such-flag"])
        assert gc.isenabled()
        gc.disable()
        gate.main(["--package", str(package)])
        assert not gc.isenabled()  # a caller's own setting is left as it was
    finally:
        if was_enabled:
            gc.enable()
        else:
            gc.disable()
