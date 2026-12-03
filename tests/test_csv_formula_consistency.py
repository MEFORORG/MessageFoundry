# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 1.2.10 — one spreadsheet formula-injection rule, enforced across every writer in the tree.

The finding this closes was not "the escaping is missing" but "the escaping **diverges**": the engine
audit export triggered on ``= + - @ TAB CR LF`` (**no NUL**) while four copies triggered on
``= + - @ TAB CR NUL`` (**no LF**) and tested only ``value[:1]``, so ``"   =evil()"`` rode through
them. The attacker-influenced writer — the audit CSV, whose actor/action/client/detail come from
authenticated user input and request headers — was the one missing NUL.

Copy-paste is what let the rule drift, so this module is the gate that a copy cannot pass:

* every writer's trigger set is *the* canonical set, and
* every writer produces **identical output** over one shared vector list, and
* every module in the repo that constructs a ``csv`` writer — through **any** binding of the module
  (``import csv``, ``import csv as _csv``, ``from csv import writer``) — or imports a spreadsheet
  library (``openpyxl``/``xlsxwriter``/…) is a recorded one, so a **sixth** writer cannot appear
  outside the gate. (What that matcher does *not* prove: it reads static import statements, so a
  dynamically-imported writer — ``importlib.import_module("csv")`` — or a spreadsheet library outside
  :data:`_SPREADSHEET_LIBS` is invisible to it, as it is to any static scan.) And
* the requirement's "or other spreadsheet formats (such as XLS, XLSX, or ODF)" half is covered: the
  acceptance harness's ``.xlsx`` write-back must not store a detail as a live formula — asserted by a
  test that **stubs** openpyxl, because openpyxl is in no extra, no lock file and no CI workflow, so
  an ``importorskip`` test for it never executes anywhere.

The engine and the harness keep separate modules on purpose (a test harness must not import engine
internals, CLAUDE.md §4/§10); the tests below are what hold the two mirrors together.
"""

from __future__ import annotations

import ast
import csv
import io
import sys
import types
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import harness._spreadsheet as harness_rule
import messagefoundry.spreadsheet as engine_rule
from harness._spreadsheet import xlsx_cell_text
from harness.acceptance import report as acceptance_report
from harness.acceptance.matrix import MATRIX, Status
from harness.acceptance.report import render_csv, write_xlsx_status
from harness.acceptance.runner import RowResult
from harness.load import report as load_report
from harness.load.connscale import report as connscale_report
from messagefoundry.api import auth_routes
from messagefoundry.config import codeset_edit

_REPO = Path(__file__).resolve().parent.parent

#: The canonical rule: ``= + - @`` (a spreadsheet evaluates them) plus TAB / CR / LF / NUL (an
#: importer can strip one and expose the trigger behind it).
_CANONICAL = frozenset("=+-@\t\r\n\x00")

#: The five spreadsheet writers, each as ``(label, trigger set, escape helper)``. Named through the
#: writer modules' own attributes — an alias swapped back to a local copy fails the identity tests.
# Any in: the helpers are annotated str, and _NON_STR below feeds them other types on purpose.
_WRITERS: list[tuple[str, frozenset[str], Callable[[Any], object]]] = [
    ("api/auth_routes (audit export)", auth_routes._CSV_FORMULA_TRIGGERS, auth_routes._csv_safe),
    ("config/codeset_edit", codeset_edit._CSV_FORMULA_TRIGGERS, codeset_edit._spreadsheet_safe),
    (
        "harness/acceptance/report",
        acceptance_report._CSV_FORMULA_TRIGGERS,
        acceptance_report._spreadsheet_safe,
    ),
    ("harness/load/report", load_report._CSV_FORMULA_TRIGGERS, load_report._spreadsheet_safe),
    (
        "harness/load/connscale/report",
        connscale_report._CSV_FORMULA_TRIGGERS,
        connscale_report._spreadsheet_safe,
    ),
]

#: One shared vector list, run through every writer. The first block is exactly the set that used to
#: diverge; the second is the importer-strips-it class the raw-first-character rule alone misses; the
#: third must pass through untouched (over-escaping a benign cell is its own defect).
_HOSTILE = [
    "=cmd|'/c calc'!A1",
    "+1+1",
    "-2+3",
    "@SUM(A1)",
    "\t=evil()",
    "\r=evil()",
    "\n=evil()",  # LF: escaped only by the engine writer before this change
    "\x00=evil()",  # NUL: escaped only by the four copies before this change
    "\x00",
    "   =evil()",  # trigger behind spaces: escaped only by the engine writer before this change
    "\t   =evil()",
    "=",
    " =evil()",  # NBSP (Unicode whitespace)
    "​=evil()",  # zero-width space — not whitespace, so str.lstrip does not reach the "="
    "﻿=evil()",  # BOM / ZWNBSP
    "\x01=evil()",  # SOH: a C0 control, in the same importer-drops-it class as NUL
]
_BENIGN = ["alice", "message_view", '{"n": 1}', "", " ", "12345", "PASS", "n/a", "a=b", "x - y"]
#: Non-strings a writer may pipe through (the audit export writes a float ts; the load reports write
#: ints/floats): they must pass through, not raise — which is why the rule takes ``object``.
_NON_STR: list[object] = [100.0, 7, True, None]


def test_every_writer_uses_the_canonical_trigger_set() -> None:
    for label, triggers, _helper in _WRITERS:
        assert set(triggers) == set(_CANONICAL), label


def test_every_writer_produces_identical_output_over_the_shared_vectors() -> None:
    # The real gate: not "each is non-empty" but "all five agree, cell for cell".
    for vector in [*_HOSTILE, *_BENIGN, *_NON_STR]:
        outputs = {label: helper(vector) for label, _t, helper in _WRITERS}
        distinct = set(outputs.values())
        assert len(distinct) == 1, f"writers disagree on {vector!r}: {outputs}"


def test_hostile_vectors_are_actually_neutralized() -> None:
    # Anti-vacuity for the identity test above — five writers could agree by all being broken.
    for vector in _HOSTILE:
        for label, _t, helper in _WRITERS:
            assert helper(vector) == "'" + vector, f"{label} did not neutralize {vector!r}"


def test_benign_and_non_string_cells_pass_through_untouched() -> None:
    for vector in [*_BENIGN, *_NON_STR]:
        for label, _t, helper in _WRITERS:
            assert helper(vector) == vector, f"{label} over-escaped {vector!r}"


def test_neutralization_is_idempotent() -> None:
    # A report regenerated from an already-escaped value must not grow a second apostrophe.
    for vector in _HOSTILE:
        for _label, _t, helper in _WRITERS:
            once = helper(vector)
            assert helper(once) == once


def test_the_connscale_harvest_writer_emits_the_canonical_rule_cell_for_cell(
    tmp_path: Path,
) -> None:
    # scripts/connscale_harvest.py calls the engine rule rather than keeping a helper of its own, so
    # it is checked here on its OUTPUT: every shared vector, written as a payload-derived cell and
    # read back, must come out exactly as the canonical rule renders it. A local copy swapped into
    # write_csvs, or a cell that skips the rule, reds here whatever the import says.
    from scripts import connscale_harvest as harvest

    vectors = [*_HOSTILE, *_BENIGN]
    rows = [
        harvest.BaseReading(
            population="post_2024",
            leg="ubuntu-latest py3.14",
            lane=vector,
            count=12,
            value=-1.5,
            job_conclusion="success",
            run_id=1,
            run_attempt=1,
            job_id=1,
            head_sha="0",
            artifact_created_at="2026-10-01T00:00:00Z",
        )
        for vector in vectors
    ]
    jobs = [
        harvest.JobOutcome(
            leg=vector,
            conclusion="success",
            status="harvested",
            reason=vector,
            population=None,
            run_id=1,
            run_attempt=1,
            job_id=1,
            artifact_id=None,
            per_lane_wake=vector,
        )
        for vector in vectors
    ]
    unjoined = [
        {"run_id": 1, "artifact_id": 2, "name": vector, "reason": vector} for vector in vectors
    ]
    result = harvest.Harvest(
        "r", "w", None, "s", "u", readings=rows, jobs=jobs, unjoined_artifacts=unjoined
    )
    harvest.write_csvs(result, tmp_path)

    def column(name: str, key: str) -> list[str]:
        with (tmp_path / name).open(encoding="utf-8", newline="") as handle:
            return [row[key] for row in csv.DictReader(handle)]

    expected = [engine_rule.spreadsheet_safe(v) for v in vectors]
    # Every text column the record names as CI-artifact text, in all three files.
    for name, key in (
        ("readings.csv", "lane"),
        ("jobs.csv", "leg"),
        ("jobs.csv", "reason"),
        ("jobs.csv", "per_lane_wake"),
        ("unjoined.csv", "name"),
        ("unjoined.csv", "reason"),
    ):
        assert column(name, key) == expected, (name, key)
    assert set(column("readings.csv", "value")) == {"-1.5"}, "a number is never quoted"


def test_engine_and_harness_mirrors_agree() -> None:
    # The two modules are separate by design (CLAUDE.md §4/§10 keeps the harness off engine
    # internals); this is what keeps the copy honest.
    assert engine_rule.SPREADSHEET_FORMULA_TRIGGERS == harness_rule.SPREADSHEET_FORMULA_TRIGGERS
    assert engine_rule._LEADING_NOISE == harness_rule._LEADING_NOISE
    for vector in [*_HOSTILE, *_BENIGN, *_NON_STR]:
        assert engine_rule.spreadsheet_safe(vector) == harness_rule.spreadsheet_safe(vector)
    for text in [*_HOSTILE, *_BENIGN]:
        assert engine_rule.spreadsheet_lead(text) == harness_rule.spreadsheet_lead(text)


# --- RFC 4180 §2.6/2.7 quoting: asserted, not changed ------------------------


@pytest.mark.parametrize("dialect_kwargs", [{}, {"lineterminator": "\n"}], ids=["default", "lf"])
def test_stdlib_quoting_is_uniform_across_the_writers_dialects(dialect_kwargs: dict) -> None:
    # Both dialects in use (harness/acceptance/report.py passes lineterminator="\n"; the other four
    # take the default) already quote an embedded comma / quote / CR / LF and round-trip it intact, so
    # neutralization is the only thing this cell has to add. Asserted so a dialect change is visible.
    for cell in ["a,b", 'a"b', "a\nb", "a\rb", "a\r\nb"]:
        buf = io.StringIO(newline="")
        csv.writer(buf, **dialect_kwargs).writerow([cell, "z"])
        rendered = buf.getvalue()
        assert rendered.startswith('"'), (cell, rendered)
        assert next(csv.reader(io.StringIO(rendered, newline="")))[0] == cell


# --- the sixth-writer gate ---------------------------------------------------

#: Every spreadsheet writer in the repo — ``csv`` writers **and** spreadsheet-library importers — with
#: why it is safe. A new writer must be added here deliberately, which is the moment to route its
#: free-text cells through the rule.
_RECORDED_SPREADSHEET_WRITERS = {
    "messagefoundry/api/auth_routes.py": "escapes every cell via _csv_safe (attacker-influenced)",
    "messagefoundry/config/codeset_edit.py": "escapes the header row and every cell",
    "harness/acceptance/report.py": (
        "CSV: escapes title/detail/evidence; other columns are enum/ids. XLSX: the detail goes "
        "through xlsx_cell_text and the written cell is pinned to data_type 's'"
    ),
    "harness/load/report.py": "escapes profile/phase/kind; other columns are numeric",
    "harness/load/connscale/report.py": "escapes profile/claim_mode/sweep_mode; others numeric",
    "scripts/connscale_harvest.py": (
        "--csv-dir: every cell of readings/jobs/unjoined goes through the engine's canonical "
        "messagefoundry.spreadsheet.spreadsheet_safe (lane, reason and name come from CI artifacts), "
        "checked on its output over the shared vectors for the CI-artifact text columns; "
        "numbers and None pass through it untouched (BACKLOG #1415)"
    ),
    "scripts/security/vuln_metrics.py": (
        "no free-text cell: every value is an ISO date, a formatted number, a count, or an 'n/a: …' "
        "string, so no cell can begin with '=', '+', '@', TAB/CR/LF or NUL. A formatted median CAN "
        "begin with '-' (a clock-skewed createdAt->mergedAt delta renders as e.g. -0.1) — a benign "
        "negative number in a metrics file, not a DDE payload. It is also stdlib-only by design (the "
        "vuln-metrics workflow runs it with no install), so it cannot import the engine rule. Route "
        "it through spreadsheet_safe if a free-text column, or the engine on sys.path, ever lands."
    ),
    "scripts/hooks/runbook_take_prompt.py": (
        "READ-ONLY, not a writer: it imports openpyxl only to read the owner's local runbook "
        "workbook with load_workbook(read_only=True, data_only=True) and never saves one; it "
        "writes no spreadsheet. Recorded by owner decision 2026-11-28. If it "
        "ever writes a workbook, its free-text cells go through the rule like any other writer's"
    ),
}

#: Libraries that write a *binary* spreadsheet format. The ASVS text covers "CSV **or other
#: spreadsheet formats (such as XLS, XLSX, or ODF)**", so a module importing one of these is a
#: spreadsheet writer for this gate's purposes even though it constructs no ``csv`` writer.
_SPREADSHEET_LIBS = frozenset({"openpyxl", "xlsxwriter", "xlwt", "odf", "odfpy", "pyexcel"})

#: `.claude` matters and is not cosmetic: the documented parallel-session workflow (docs/WORKTREES.md)
#: places sibling worktrees at `.claude/worktrees/<name>/`, i.e. NESTED INSIDE this checkout. This gate
#: walks `_REPO.rglob("*.py")`, so with a sibling session active it scanned a SECOND FULL COPY of the
#: repo — 5,712 extra .py files, at a DIFFERENT COMMIT — and failed on writers registered over there.
#: CI never sees this (no nested worktrees), so it reds only the local run, which is where people
#: iterate; the natural response is to learn to ignore this test, and then it guards nothing.
_SKIP_DIRS = {
    ".venv",
    ".git",
    ".claude",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
}


#: Every module name ``_parsed_writer_site_in`` can fire on. It returns True only after an
#: ``import`` or ``from ... import`` of ``csv`` or of a root in ``_SPREADSHEET_LIBS``, so a module
#: whose source never spells one of these names cannot be a site. A trigger added to the parse that
#: is NOT such an import (a string argument, a method call such as ``to_excel``) must widen
#: ``_could_be_a_writer_site`` too, or the skip hides it.
_WRITER_MODULE_NAMES = frozenset({"csv"} | _SPREADSHEET_LIBS)


def _could_be_a_writer_site(source: str) -> bool:
    """False only when ``_parsed_writer_site_in(source)`` is certain to be False, so the gate can
    skip parsing that module.

    WHY: before this skip the gate's walk parsed every one of about 2,900 modules, and took 25 to
    45 s on the CI test legs (``--durations`` in the merge-queue logs of 2026-12-02). On a loaded
    ubuntu runner that crossed the leg's per-test ``--timeout`` (ci.yml's ``pytest_timeout``
    matrix), and the thread-method timeout ends the worker with ``os._exit``, which xdist reports
    as a crashed worker and the merge queue as a red entry.

    Sound for at least these reasons. An import names its module by identifiers, never by a string
    or an escape, so an ASCII spelling of the name appears in the source as written. The one other
    way to write the name is a character the parser folds under NFKC (identifiers are
    NFKC-normalized) to ASCII identifier characters, such as a fullwidth letter, and any such
    character sends the module to the parser. A character whose NFKC form is not all ASCII cannot
    be part of an identifier that folds to one of these all-ASCII names, and a pure-ASCII source
    holds no character that folds."""
    if any(name in source for name in _WRITER_MODULE_NAMES):
        return True
    if source.isascii():
        return False
    for ch in set(source):
        if ch.isascii():
            continue
        folded = unicodedata.normalize("NFKC", ch)
        if folded.isascii() and any(c.isalnum() or c == "_" for c in folded):
            return True
    return False


def _spreadsheet_writer_sites_in(source: str) -> bool:
    """Whether ``source`` constructs a ``csv`` writer or imports a spreadsheet library.

    The answer is the parse's (``_parsed_writer_site_in``, AST, not grep). A text check
    (``_could_be_a_writer_site``) only skips parsing a module the parse could never flag."""
    return _could_be_a_writer_site(source) and _parsed_writer_site_in(source)


def _parsed_writer_site_in(source: str) -> bool:
    """``_spreadsheet_writer_sites_in``'s answer from the parse alone, with no skip.

    The ``csv`` binding is resolved **per module** first. Matching only ``ast.Attribute`` on the
    literal name ``csv`` — as this gate first did — walks straight past ``import csv as _csv`` (a
    pattern that already exists in this tree) and ``from csv import writer, DictWriter``, so a new
    writer could land in either form with the gate green.
    """
    tree = ast.parse(source)
    csv_modules: set[str] = set()  # local names bound to the csv MODULE
    csv_writers: set[str] = set()  # local names bound to csv.writer / csv.DictWriter directly
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if alias.name == "csv":
                    csv_modules.add(alias.asname or "csv")
                if root in _SPREADSHEET_LIBS:
                    return True
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module == "csv":
                csv_writers |= {
                    alias.asname or alias.name
                    for alias in node.names
                    if alias.name in {"writer", "DictWriter"}
                }
            if node.module.split(".")[0] in _SPREADSHEET_LIBS:
                return True
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if (
            isinstance(fn, ast.Attribute)
            and fn.attr in {"writer", "DictWriter"}
            and isinstance(fn.value, ast.Name)
            and fn.value.id in csv_modules
        ):
            return True
        if isinstance(fn, ast.Name) and fn.id in csv_writers:
            return True
    return False


def _is_skipped(path: Path, root: Path = _REPO) -> bool:
    """True if `path` lies under a skipped directory, judged RELATIVE TO `root`.

    Relative is load-bearing, and the absolute form is actively wrong. docs/WORKTREES.md puts sibling
    worktrees at `.claude/worktrees/<name>/`, so when the suite runs FROM one of them the checkout
    ITSELF sits under `.claude/` — every absolute path in the repo then contains `.claude`, the filter
    matches everything, and the walk collapses to zero files. Measured here: 5712 .py files found,
    0 kept.

    Both directions still work relatively: from the main checkout a sibling worktree's file is
    `.claude/worktrees/<x>/foo.py` and is excluded; from inside a worktree the same file is
    `harness/foo.py` and is kept.

    `root` is a PARAMETER rather than a hardcoded `_REPO` so the guard below can drive this exact
    function from both vantage points using synthetic paths. That matters more than it looks: with
    `_REPO` baked in, a test can only re-implement the rule and assert against its own copy — which
    passes no matter what this function does. The two forms are also indistinguishable from the main
    checkout (measured: both keep the same 960 files), so CI cannot tell them apart either, and a
    silent revert to `path.parts` would go unnoticed everywhere. `scripts/security/scan_forbidden.py`
    settled on the same repo-relative rule for the same reason.
    """
    return bool(_SKIP_DIRS & set(path.relative_to(root).parts))


def _spreadsheet_writer_sites() -> set[str]:
    """Repo-relative paths of every module that writes a spreadsheet format."""
    found: set[str] = set()
    for path in _REPO.rglob("*.py"):
        if _is_skipped(path):
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:  # pragma: no cover - not expected in-tree
            continue
        try:
            if _spreadsheet_writer_sites_in(source):
                found.add(path.relative_to(_REPO).as_posix())
        except SyntaxError:  # pragma: no cover - not expected in-tree
            continue
    return found


def test_no_unrecorded_spreadsheet_writer_exists() -> None:
    sites = _spreadsheet_writer_sites() - {Path(__file__).relative_to(_REPO).as_posix()}
    unrecorded = sorted(sites - _RECORDED_SPREADSHEET_WRITERS.keys())
    assert not unrecorded, (
        "new spreadsheet writer(s) outside the ASVS 1.2.10 gate — route free-text cells through the "
        f"canonical rule and record them here: {unrecorded}"
    )
    stale = sorted(_RECORDED_SPREADSHEET_WRITERS.keys() - sites)
    assert not stale, f"recorded spreadsheet writer(s) that no longer exist: {stale}"


def test_the_runbook_hook_recorded_as_read_only_writes_no_workbook() -> None:
    # Its record above says READ-ONLY. This checks that the hook makes no `.save(` call, builds no
    # openpyxl Workbook, opens nothing write_only, and still opens its workbook read_only.
    def save_lines(calls: list[ast.Call]) -> list[int]:
        return [
            c.lineno for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr == "save"
        ]

    def calls_in(tree: ast.AST) -> list[ast.Call]:
        return [node for node in ast.walk(tree) if isinstance(node, ast.Call)]

    # Negative control: the detector does catch a planted save.
    assert save_lines(calls_in(ast.parse("wb = load()\nwb.save(p)\n"))) == [2]
    rel = "scripts/hooks/runbook_take_prompt.py"
    source = (_REPO / rel).read_text(encoding="utf-8")
    tree = ast.parse(source)
    calls = calls_in(tree)
    assert len(calls) >= 20, f"{rel}: the walk found only {len(calls)} calls"
    saves = save_lines(calls)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
    }
    assert not saves, f"{rel} calls .save( at line(s) {saves}; it is recorded as read-only"
    assert "Workbook" not in names and "write_only" not in source, rel
    assert "load_workbook(io.BytesIO(data), read_only=True, data_only=True)" in source, rel


#: Sources the gate must flag, one vector per bypass the attribute-only matcher had.
_FLAGGED_SOURCES = (
    "import csv\ncsv.writer(f)\n",
    "import csv as _csv\n_csv.writer(f)\n",
    "import csv as _csv\n_csv.DictWriter(f, fieldnames=[])\n",
    "from csv import writer\nwriter(f)\n",
    "from csv import DictWriter as DW\nDW(f, fieldnames=[])\n",
    "import openpyxl\nopenpyxl.Workbook()\n",
    "from openpyxl import load_workbook\nload_workbook(p)\n",
    "def f():\n    import xlsxwriter\n    return xlsxwriter\n",
)

#: Sources the gate must flag although no name in ``_WRITER_MODULE_NAMES`` appears in them as
#: written: each spells its module name with one character the parser folds to ASCII under NFKC
#: (a fullwidth c or o), so only the NFKC branch of the skip keeps them.
_NFKC_FLAGGED_SOURCES = (
    "import \N{FULLWIDTH LATIN SMALL LETTER C}sv as w\nw.writer(f)\n",
    "from \N{FULLWIDTH LATIN SMALL LETTER C}sv import writer\nwriter(f)\n",
    "import \N{FULLWIDTH LATIN SMALL LETTER O}penpyxl\n",
)


def test_the_writer_gate_sees_every_binding_of_the_csv_module() -> None:
    # Anti-vacuity for the gate above. The aliased-import form is not hypothetical: it is already
    # used in tests/test_acceptance_framework.py.
    for source in _FLAGGED_SOURCES + _NFKC_FLAGGED_SOURCES:
        assert _spreadsheet_writer_sites_in(source), source
    # ...and does not fire on a csv READER, a same-named attribute on something else, or a shadow.
    # The parse is asked directly as well: the pre-parse skip alone already drops the last two, so
    # without it they would not test the parse's binding logic.
    for source in (
        "import csv\ncsv.reader(f)\n",
        "import shapefile\nshapefile.writer(f)\n",
        "from mymod import writer\nwriter(f)\n",
    ):
        assert not _spreadsheet_writer_sites_in(source), source
        assert not _parsed_writer_site_in(source), source


def test_the_pre_parse_skip_keeps_every_module_the_parse_flags() -> None:
    # The skip must keep every module the parse alone flags, so it never hides a writer.
    for source in _FLAGGED_SOURCES + _NFKC_FLAGGED_SOURCES:
        assert _parsed_writer_site_in(source), source  # the control: the parse flags it
        assert _could_be_a_writer_site(source), source
    # The NFKC vectors reach the NFKC branch: the ASCII names are absent from them.
    for source in _NFKC_FLAGGED_SOURCES:
        assert not any(name in source for name in _WRITER_MODULE_NAMES), source
    # ...and it does skip a module that names no writer library, including one whose only non-ASCII
    # characters fold to no identifier character (an em dash, and an ellipsis that folds to three
    # full stops), so the skip is not vacuous.
    for source in (
        "import json\njson.dumps(x)\n",
        "# a comment \N{EM DASH} with a dash\nimport os\n",
        "x = 1  # wait\N{HORIZONTAL ELLIPSIS}\n",
    ):
        assert not _parsed_writer_site_in(source), source
        assert not _could_be_a_writer_site(source), source


# --- the XLSX half ("or other spreadsheet formats") --------------------------


def test_xlsx_cell_text_neutralizes_a_leading_equals() -> None:
    # openpyxl stores any '='-leading string as a FORMULA cell, so an '='-leading detail executed on
    # open. Dependency-free by design: openpyxl appears in no extra, no lock file and no CI workflow —
    # it is installed by hand only on the WIN2025 acceptance box (docs/testing/WIN2025-ACCEPTANCE.md),
    # so an `importorskip("openpyxl")` test never executes ANYWHERE, in CI or locally. The regression
    # for this defect therefore must not need the library.
    assert xlsx_cell_text("=cmd|'/c calc'!A1") == "'=cmd|'/c calc'!A1"
    assert xlsx_cell_text("=") == "'="
    assert not xlsx_cell_text("=1+1").startswith("=")


def test_xlsx_cell_text_leaves_the_csv_only_triggers_alone() -> None:
    # The XLSX threat scope is genuinely narrower than CSV's: openpyxl stores '+'/'-'/'@'/TAB-leading
    # strings as inline strings and Excel does not re-parse them the way it re-parses a CSV import.
    # Escaping them here would mutate report text that was never dangerous.
    for text in ["+1+1", "-2+3", "@SUM(A1)", "\t=evil()", "   =evil()", "alice", ""]:
        assert xlsx_cell_text(text) == text


def test_xlsx_cell_text_drops_characters_openpyxl_refuses_to_store() -> None:
    # A NUL (or any of \x01-\x08, \x0b, \x0c, \x0e-\x1f) in a detail made openpyxl raise
    # IllegalCharacterError, which derives straight from Exception and so escaped the acceptance CLI's
    # (RuntimeError, OSError) handler — killing the run with a traceback instead of "xlsx write-back
    # failed" + exit 2. TAB/LF/CR are legal and preserved.
    assert xlsx_cell_text("\x00=evil()") == "'=evil()"
    assert xlsx_cell_text("a\x01b\x1fc") == "abc"
    assert xlsx_cell_text("a\tb\nc\rd") == "a\tb\nc\rd"


def test_acceptance_csv_neutralizes_a_formula_detail_end_to_end() -> None:
    results = [RowResult(MATRIX[0], Status.FAIL, "=cmd|'/c calc'!A1", "\x00=evidence()")]
    rows = list(csv.reader(io.StringIO(render_csv(results), newline="")))
    assert rows[1][6] == "'=cmd|'/c calc'!A1"
    assert rows[1][7] == "'\x00=evidence()"


# --- write_xlsx_status's WIRING, asserted without the library ----------------
#
# The three tests above pin the helper; these pin that ``write_xlsx_status`` actually CALLS it. Without
# them, reverting the call site to ``value=result.detail`` and deleting the ``data_type`` pin is green
# everywhere, because the two end-to-end tests below (and the pre-existing one in
# tests/test_acceptance_framework.py) importorskip a library that is installed on no CI leg. openpyxl
# is stubbed rather than skipped: the fake records what the writer asked to store.


class _FakeCell:
    """The two attributes ``write_xlsx_status`` touches on a cell it wrote."""

    def __init__(self, row: int, column: int, value: object) -> None:
        self.row = row
        self.column = column
        self.value = value
        self.data_type: str | None = None


class _FakeSheet:
    def __init__(self, rows: list[list[object]]) -> None:
        self._grid = [
            [_FakeCell(r, c, v) for c, v in enumerate(values, start=1)]
            for r, values in enumerate(rows, start=1)
        ]
        self.written: dict[tuple[int, int], _FakeCell] = {}

    @property
    def max_row(self) -> int:
        return len(self._grid)

    def iter_rows(
        self, min_row: int = 1, max_row: int | None = None
    ) -> list[tuple[_FakeCell, ...]]:
        end = self.max_row if max_row is None else min(max_row, self.max_row)
        return [tuple(row) for row in self._grid[min_row - 1 : end]]

    def cell(self, row: int, column: int, value: object = None) -> _FakeCell:
        written = _FakeCell(row, column, value)
        self.written[(row, column)] = written
        return written


class _FakeWorkbook:
    def __init__(self, rows: list[list[object]]) -> None:
        self.active = _FakeSheet(rows)
        self.saved = False

    def save(self, path: Path) -> None:
        self.saved = True


def _stub_openpyxl(monkeypatch: pytest.MonkeyPatch) -> _FakeWorkbook:
    """Install a fake ``openpyxl`` whose ``load_workbook`` returns a recording workbook."""
    workbook = _FakeWorkbook([["ID", "Status", "Result / evidence"], [MATRIX[0].id, "", ""]])
    module = types.ModuleType("openpyxl")
    module.load_workbook = lambda _path: workbook  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "openpyxl", module)
    return workbook


def test_xlsx_write_back_routes_the_detail_through_the_neutralizer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workbook = _stub_openpyxl(monkeypatch)
    results = [RowResult(MATRIX[0], Status.FAIL, "=cmd|'/c calc'!A1")]

    assert write_xlsx_status(results, tmp_path / "matrix.xlsx") == 1

    written = workbook.active.written[(2, 3)]
    assert written.value == "'=cmd|'/c calc'!A1", "the detail was stored unneutralized"
    assert written.data_type == "s", "the cell was not pinned to the string type"
    assert workbook.saved


def test_xlsx_write_back_drops_a_control_character_the_library_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workbook = _stub_openpyxl(monkeypatch)
    results = [RowResult(MATRIX[0], Status.ERROR, "\x00=evil()")]

    assert write_xlsx_status(results, tmp_path / "matrix.xlsx") == 1

    written = workbook.active.written[(2, 3)]
    assert written.value == "'=evil()"  # NUL dropped, and the exposed '=' neutralized
    assert "\x00" not in str(written.value)
    assert written.data_type == "s"


def test_xlsx_write_back_never_stores_a_live_formula(tmp_path: Path) -> None:
    # End-to-end confirmation against the real library where it is installed (the WIN2025 acceptance
    # box only — see above). The stub tests are what hold the wiring in CI; this proves the stub's
    # expectations match openpyxl's actual behaviour.
    openpyxl = pytest.importorskip("openpyxl")
    xlsx = tmp_path / "matrix.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["ID", "Status", "Result"])
    ws.append([MATRIX[0].id, "", ""])
    wb.save(xlsx)

    results = [RowResult(MATRIX[0], Status.FAIL, "=cmd|'/c calc'!A1")]
    assert write_xlsx_status(results, xlsx) == 1

    cell = openpyxl.load_workbook(xlsx).active.cell(row=2, column=3)
    assert cell.data_type == "s", "detail was stored as a live formula"
    assert "cmd" in str(cell.value)  # anti-vacuity: the detail really was written


def test_xlsx_write_back_survives_a_control_character_detail(tmp_path: Path) -> None:
    openpyxl = pytest.importorskip("openpyxl")
    xlsx = tmp_path / "matrix.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["ID", "Status", "Result"])
    ws.append([MATRIX[0].id, "", ""])
    wb.save(xlsx)

    # Pre-fix this raised openpyxl.utils.exceptions.IllegalCharacterError out of the CLI.
    results = [RowResult(MATRIX[0], Status.ERROR, "\x00=evil()")]
    assert write_xlsx_status(results, xlsx) == 1
    cell = openpyxl.load_workbook(xlsx).active.cell(row=2, column=3)
    assert cell.data_type == "s"
    assert "\x00" not in str(cell.value)


def test_repo_root_scans_exclude_nested_worktrees() -> None:
    """Any gate that walks from the REPO ROOT must skip `.claude/`, or it scans a second checkout.

    docs/WORKTREES.md puts sibling worktrees at `.claude/worktrees/<name>/` — inside this tree. A
    repo-root `rglob` therefore sees another session's entire working copy, at a different commit.
    Both directions are wrong: it can fail on a file this checkout does not contain (which is how this
    was found — 5,712 stray .py files), and a gate that searches for a REQUIRED registration could find
    it over there and pass while this checkout lacks it. The second is the dangerous one, and it is
    invisible in CI because CI has no nested worktrees.

    Scoped deliberately to repo-root walkers. Narrow roots (`messagefoundry/`, `samples/messages/`)
    cannot reach `.claude/` and are left alone rather than blanket-patched. A first pass at sizing this
    counted 13 files "using rglob"; only ONE walks from the repo root, which is the question that
    matters.

    SCOPE OF THE TWO ASSERTIONS, stated because they differ. The `_SKIP_DIRS` membership check is the
    always-on guard and is what mutation-testing confirms. The `leaked` check below only has teeth in a
    tree that actually HAS a nested worktree — in a sibling worktree (or in CI) there is nothing under
    `.claude/` to find, so it passes trivially. That is acceptable for a belt-and-braces assertion, but
    it is not evidence on its own, and it should not be read as one.
    """
    assert ".claude" in _SKIP_DIRS, (
        "a repo-root scan that does not skip .claude/ will walk a sibling worktree's full checkout"
    )
    # And prove the exclusion actually bites: no scanned path may sit under .claude/.
    scanned = [p for p in _REPO.rglob("*.py") if not _is_skipped(p)]
    # REPO-RELATIVE parts here too. Against absolute parts this check inverts when the suite runs from
    # a worktree — the checkout lives under `.claude/`, so every kept file would read as "leaked" and
    # the assertion would fail on a correct scan.
    leaked = [str(p.relative_to(_REPO)) for p in scanned if ".claude" in p.relative_to(_REPO).parts]
    assert not leaked, f"nested-worktree files reached the scan: {leaked[:5]}"
    # Non-vacuity: the scan must actually be finding this repo's own files.
    assert len(scanned) > 500, (
        f"only {len(scanned)} files scanned — the walk collapsed, so a pass proves nothing"
    )


def test_the_skip_filter_is_judged_relative_to_the_repo_root() -> None:
    """The exclusion must be repo-RELATIVE, or it inverts when the suite runs from a worktree.

    docs/WORKTREES.md puts sibling worktrees at `.claude/worktrees/<name>/`. Running from one, the
    checkout itself sits under `.claude/`, so an ABSOLUTE-parts filter matches every path in the repo
    and the walk collapses to zero — which is exactly what happened: 5712 .py files found, 0 kept, and
    every recorded spreadsheet writer read as "no longer exists".

    Both directions are asserted here because fixing only one is what makes this subtle: the guard
    must still exclude a sibling worktree when run from the MAIN checkout, which is its whole purpose.
    Neither case is observable from the other, and CI only ever sees the main-checkout one.

    Every assertion drives the SHIPPED `_is_skipped` via its `root` parameter, never a local
    re-implementation of the rule. A copy of the rule inside the test would pass however the real
    function behaves, which is the same defect one level up: a check that holds because of how it is
    written rather than because of what the code does. Synthetic paths keep it filesystem-free, so
    unlike `test_repo_root_scans_exclude_nested_worktrees` — which can only catch this when the suite
    happens to run FROM a worktree — this one has teeth in CI.
    """
    main = Path("/repo")
    sibling = main / ".claude" / "worktrees" / "other" / "harness" / "report.py"
    own = main / "harness" / "report.py"

    # From the main checkout: a sibling worktree's file is excluded, our own is not.
    assert _is_skipped(sibling, main), "a sibling worktree must not be scanned"
    assert not _is_skipped(own, main), "the repo's own files must be scanned"

    # From INSIDE that worktree the same file is `harness/report.py` — it must be scanned, not skipped.
    worktree = main / ".claude" / "worktrees" / "other"
    assert not _is_skipped(sibling, worktree), (
        "running from a worktree must not exclude that worktree's own files"
    )

    # And the absolute form this replaced fails that last case — pinned so it cannot come back.
    assert _SKIP_DIRS & set(sibling.parts), (
        "sanity: the absolute path does contain a skipped part, which is why matching on it is wrong"
    )
