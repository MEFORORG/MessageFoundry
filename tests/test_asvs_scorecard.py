# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ADR 0156 — the ASVS scorecard verifier.

Every check here is proved to go RED before it is trusted green. That is not ceremony: this project
has shipped several guards that could not fail, and the defect this tool exists to catch survived
precisely because a total that closed to 345 was read as proof of completeness.

The tool is data-free by design (ADR 0156 §7), so these tests run against fixtures in the public repo
while the vault runs the same code against the real posture data.
"""

from __future__ import annotations

import ast
import itertools
import json
import os
import random
import re
import subprocess
import time
import types
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any, Final, get_args

import pytest

import scripts.asvs.scorecard as scorecard_module
from scripts.asvs.scorecard import (
    _DESCEND_ONLY,
    _TRANSPARENT,
    VERDICT_ORDER,
    VERDICTS,
    Absence,
    Anchor,
    Cell,
    Findings,
    ReviewedBy,
    ScorecardError,
    Verdict,
    _base_line,
    _code_only,
    _code_only_view,
    _copy_scratch,
    _humanise_age,
    _md_cell,
    _signature,
    anchor_form,
    audit_reviewers,
    base_spread,
    check_absences,
    check_anchors,
    check_completeness,
    check_pinning,
    check_reviewers,
    corpus_digest,
    count,
    derive_sym_ctx,
    form_summary,
    load_corpus,
    load_reviewer_exceptions,
    load_scorecard,
    main,
    malformed_sym_ctx,
    prove_absences,
    provenance_lines,
    render_current,
    repo_stamp,
    status_lines,
    verdict_breakdown,
    verify,
)

CORPUS = {"1.1.1": 1, "1.1.2": 2, "2.1.1": 3}


def _corpus_file(tmp_path: Path, ids: dict[str, int] | None = None) -> Path:
    p = tmp_path / "corpus.json"
    reqs = [{"req_id": f"V{k}", "L": str(v)} for k, v in (ids or CORPUS).items()]
    p.write_text(json.dumps({"requirements": reqs}), encoding="utf-8")
    return p


def _scorecard_file(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "asvs-scorecard.toml"
    p.write_text(body, encoding="utf-8")
    return p


#: A graded cell fed to `verify` must record a reviewer, or `check_reviewers` refuses it (BACKLOG
#: #1889). Fixtures about something else carry this line so that refusal stays out of their way.
#: It is the structured form, because the loader refuses a legacy plain string (BACKLOG #2168).
_FIXTURE_REVIEWER = (
    'reviewed_by = { reviewer = "fixture", ref = "unrecorded", date = "unrecorded" }\n'
)

#: A structured value that names a reviewer, for cells built in code.
_A_PASS = ReviewedBy(reviewer="a pass", ref="unrecorded", date="unrecorded")


def _cells(*specs: tuple[str, int, str]) -> list[Cell]:
    """Fixture cells for the id / level / count checks.

    Decided verdicts carry a placeholder anchor because `check_completeness` now refuses an
    unevidenced one. These fixtures are about ids and levels, so the anchor keeps them focused rather
    than tripping a rule they do not test; `check_anchors` is never called on them.
    """
    decided = {"pass", "partial", "fail", "na"}
    return [
        Cell(
            id=i,
            level=lv,
            verdict=v,  # type: ignore[arg-type]
            evidence=(Anchor("messagefoundry/m.py", 1, "x"),) if v in decided else (),
            residual="rationale" if v == "na" else "",
        )
        for i, lv, v in specs
    ]


# --- completeness: the check whose absence cost ten cells ---------------------------------------


def test_completeness_passes_when_every_corpus_id_appears_once() -> None:
    cells = _cells(("1.1.1", 1, "pass"), ("1.1.2", 2, "partial"), ("2.1.1", 3, "fail"))
    assert check_completeness(cells, CORPUS) == []


def test_completeness_catches_a_dropped_cell() -> None:
    """The 2026-08-01 defect, in miniature: a count that sums correctly while a cell is missing."""
    cells = _cells(("1.1.1", 1, "pass"), ("1.1.2", 2, "partial"))  # 2.1.1 dropped
    problems = check_completeness(cells, CORPUS)
    assert any("have NO cell" in p and "2.1.1" in p for p in problems)


def test_completeness_catches_a_duplicate_cell() -> None:
    cells = _cells(
        ("1.1.1", 1, "pass"), ("1.1.1", 1, "partial"), ("1.1.2", 2, "pass"), ("2.1.1", 3, "pass")
    )
    assert any("appears 2 times" in p for p in check_completeness(cells, CORPUS))


def test_completeness_catches_an_id_that_is_not_in_the_standard() -> None:
    """11.7.2 was scored against ASVS 4.0.3 V8.3.6, deleted in 5.0. This is that class of error."""
    cells = _cells(
        ("1.1.1", 1, "pass"), ("1.1.2", 2, "pass"), ("2.1.1", 3, "pass"), ("8.3.6", 2, "partial")
    )
    assert any(
        "not ASVS 5.0.0 requirement ids" in p and "8.3.6" in p
        for p in check_completeness(cells, CORPUS)
    )


def test_completeness_catches_a_level_that_disagrees_with_the_corpus() -> None:
    cells = _cells(("1.1.1", 3, "pass"), ("1.1.2", 2, "pass"), ("2.1.1", 3, "pass"))
    assert any("but the corpus says L1" in p for p in check_completeness(cells, CORPUS))


# --- the count is computed, never typed ----------------------------------------------------------


def test_count_is_derived_from_the_cells() -> None:
    cells = _cells(("1.1.1", 1, "pass"), ("1.1.2", 2, "partial"), ("2.1.1", 3, "unverified"))
    n = count(cells)
    assert (n["pass"], n["partial"], n["unverified"]) == (1, 1, 1)
    assert sum(n.values()) == len(cells)


# --- the printed distribution reconciles against its own total (BACKLOG #1012) --------------------
#
# The gate's summary line enumerated FIVE verdict states and stated a total that counted SIX states'
# worth of cells: 344 components against a stated 345, with `needs-review` omitted. Nothing compared
# the two numbers, so the line could not be reconciled against itself, and it is the line people quote.
# These pin the three properties that make the class unrepeatable: the enumeration is derived from the
# type, every state is printed, and the components are checked against the population before printing.


def test_the_verdict_enumeration_is_the_type_and_not_a_second_list() -> None:
    """`VERDICT_ORDER` is what every breakdown walks. If it were retyped beside `Verdict`, a state
    added to one and not the other is exactly #1012 again -- so it is derived, and this says so.

    Falsified by replacing the `get_args(Verdict)` derivation with a hand-written tuple missing
    `needs-review`: this goes RED on the set comparison. Restored.
    """
    assert set(VERDICT_ORDER) == set(get_args(Verdict))
    assert set(VERDICT_ORDER) == set(VERDICTS)
    assert len(VERDICT_ORDER) == len(set(VERDICT_ORDER))  # order, so no state can appear twice
    assert "needs-review" in VERDICT_ORDER  # the state that vanished


def test_the_breakdown_carries_every_state_and_closes_to_the_cell_count() -> None:
    """One cell per state, so a dropped state is a dropped 1 -- and the parts must sum to 6."""
    cells = _cells(*((f"1.1.{i}", 1, v) for i, v in enumerate(VERDICT_ORDER, start=1)))
    parts, total = verdict_breakdown(cells)
    assert [v for v, _ in parts] == list(VERDICT_ORDER)
    assert total == len(cells) == 6
    assert sum(c for _, c in parts) == total


def test_a_state_with_no_landing_site_REFUSES_rather_than_printing_344_of_345() -> None:
    """The live positive control: a cell carrying a verdict outside the enumeration.

    This is #1012's shape reproduced in the data instead of in the format string -- a state present in
    the population with nowhere to land -- and the components then sum SHORT of the total. Printing it
    anyway is what the gate did. `load_scorecard` refuses such a verdict on the way in, so this
    constructs the Cell directly: the point is that the fence behind the fence also holds.
    """
    cells = [
        *_cells(("1.1.1", 1, "pass")),
        Cell(id="1.1.2", level=1, verdict="mostly-fine"),  # type: ignore[arg-type]
    ]
    with pytest.raises(ScorecardError) as exc:
        verdict_breakdown(cells)
    assert "does not reconcile" in str(exc.value)
    assert "mostly-fine" in str(exc.value)  # names the state, not just the arithmetic
    assert "1" in str(exc.value) and "2" in str(exc.value)  # the components and the total


def test_the_gate_summary_line_prints_all_six_states_and_states_a_total_they_sum_to(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """End-to-end through `main`, because the defect was on the rendered line and not in a helper.

    Falsified by restoring the old hand-written five-state f-string in `main`: the `needs-review`
    assertion goes RED and the reconciliation below it goes RED with a real arithmetic gap. Restored.
    """
    corpus = _corpus_file(tmp_path, {"1.1.1": 1, "1.1.2": 1, "2.1.1": 1})
    # The engine tree is a SIBLING of the record, matching production: the record lives in the vault
    # and `--root` names a separate engine checkout. A fixture that put the scorecard inside its own
    # `--root` is now refused by `main`, and rightly -- that shape is the wrong-tree defect.
    engine = tmp_path / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text("SIZE = 64\n", encoding="utf-8")
    sc = _scorecard_file(
        tmp_path,
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n'
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        + _FIXTURE_REVIEWER
        + "  [[cell.evidence]]\n"
        '  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n'
        '[[cell]]\nid = "1.1.2"\nlevel = 1\nverdict = "needs-review"\n'
        '[[cell]]\nid = "2.1.1"\nlevel = 1\nverdict = "unverified"\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    out = capsys.readouterr().out
    assert rc == 0
    # Every state named, including the one that used to have no landing site.
    for verdict in VERDICT_ORDER:
        assert f" {verdict}" in out, f"{verdict} is missing from the summary line"
    assert "1 needs-review" in out
    # And the components reconcile against the stated total, read back off the printed line.
    line = next(ln for ln in out.splitlines() if ln.startswith("scanned "))
    stated = int(re.match(r"scanned (\d+) cells", line).group(1))  # type: ignore[union-attr]
    components = [int(m) for m in re.findall(r"(\d+) [a-z-]+", line.split("(", 1)[1].split(")")[0])]
    assert len(components) == len(VERDICT_ORDER)
    assert sum(components) == stated == 3


def test_status_and_the_gate_summary_report_the_same_distribution() -> None:
    """Two renderings of one population must not disagree, which is how the defect stayed invisible:
    `--status` printed six states and the gate line five, in the same module, over the same cells.

    **What this does NOT pin, said so it is not read as more:** it builds its population FROM
    `VERDICT_ORDER`, so a state dropped from that tuple is dropped from both sides and this stays
    green. Measured -- it is the one arm of these five that survives that mutation. The completeness
    of the enumeration is pinned by `test_the_verdict_enumeration_is_the_type_and_not_a_second_list`;
    this pins only that the two renderings agree.
    """
    cells = _cells(*((f"1.1.{i}", 1, v) for i, v in enumerate(VERDICT_ORDER, start=1)))
    parts, total = verdict_breakdown(cells)
    status = "\n".join(status_lines(cells))
    assert f"cells {total}: " in status
    for verdict, n in parts:
        assert f"{n} {verdict}" in status


def test_the_rendered_table_rows_sum_to_the_Total_row_it_prints(tmp_path: Path) -> None:
    """The same class, one file over: six hand-written rows above a hand-written Total. Parsed back
    out of the rendered markdown rather than asserted of the inputs, so the check reads what a human
    reads.

    Falsified by deleting the `needs-review` entry from `_VERDICT_ROW`: the render refuses outright
    (ScorecardError) instead of quietly emitting five rows over a six-state Total. Restored.
    """
    cells = _cells(*((f"1.1.{i}", 1, v) for i, v in enumerate(VERDICT_ORDER, start=1)))
    page = render_current(cells, anchor_sha="deadbeef")
    rows = [ln for ln in page.splitlines() if ln.startswith("| ") and "---" not in ln]
    counts = {}
    total = None
    for row in rows:
        cols = [c.strip().strip("*") for c in row.strip("|").split("|")]
        if len(cols) != 3 or not cols[1].isdigit():
            continue
        if cols[0] == "Total":
            total = int(cols[1])
        else:
            counts[cols[0]] = int(cols[1])
    assert total == len(cells)
    assert len(counts) == len(VERDICT_ORDER), f"rendered state rows: {sorted(counts)}"
    assert sum(counts.values()) == total


# --- evidence anchors -----------------------------------------------------------------------------


def test_anchor_resolves_when_the_token_is_present(tmp_path: Path) -> None:
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "a\nb\ntls_cert_file = None\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 3, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok and f.checked_anchors == 1


def test_anchor_goes_red_when_the_token_is_gone(tmp_path: Path) -> None:
    """The twelve-false-residuals defect: the code moved and the sentence stayed."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text("nothing here\n", encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 1, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok and "no longer contains" in f.problems[0]


def test_a_gone_token_is_not_offered_a_replacement_anchor(tmp_path: Path) -> None:
    """The refusal is ENFORCED, not a convention, because the convention is what decays.

    A GONE token has four possible causes and only two are re-anchors: it moved, it was renamed, THE
    GAP IT CERTIFIED WAS CLOSED, or its control was removed. A tool that helpfully suggests the
    nearest similar line collapses all four into the first, and the (c) case is the dangerous one --
    re-anchoring to the code that CLOSED a gap, while the residual still narrates the gap, yields an
    anchor that resolves forever while asserting the opposite of the truth.

    Measured instance: 3.7.5 at engine `71dfc2ce`. The file below reproduces its shape -- the old
    token is gone and a plausible near-match sits right there, which is exactly when a fuzzy
    suggestion would be most tempting and most wrong.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        'testpaths = ["tests", "packaging/messagefoundry-webconsole/tests"]\n', encoding="utf-8"
    )
    cells = [
        Cell(
            id="3.7.5",
            level=3,
            verdict="partial",
            evidence=(Anchor("messagefoundry/m.py", 1, 'testpaths = ["tests"]'),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok
    msg = f.problems[0]
    # It must NOT name a line to move to, nor tell the reader to re-anchor.
    assert "did you mean" not in msg.lower()
    assert "re-anchor to" not in msg.lower()
    assert "Do not re-anchor by default" in msg
    # And it must put the retire-vs-rescore fork in front of the reader.
    assert "CLOSED" in msg and "re-score" in msg


def test_a_unique_token_that_drifted_is_advisory_not_fatal(tmp_path: Path) -> None:
    """DRIFT is not INVALIDATION. The token sits far below its recorded line but occurs exactly once.

    Execution only reaches the drift branch PAST the ``occurrences > 1`` guard, so uniqueness is what
    pins the evidence and the line number is navigation. Failing here would assert that the claim sits
    where it sat, which is a different proposition from the one this gate exists to check.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = "\n".join(["filler"] * 300 + ["tls_cert_file = None"] + ["tail"] * 5)
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 5, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok and f.problems == []
    assert len(f.advisories) == 1
    # The advisory carries BOTH numbers and the signed delta, because "it moved" is not actionable and
    # "301 not 5" is. A re-anchor pass reads this line and needs no second lookup.
    assert "recorded at line 5" in f.advisories[0]
    assert "actually at 301" in f.advisories[0]
    assert "+296" in f.advisories[0]


def test_an_ambiguous_token_stays_fatal_even_when_it_drifted(tmp_path: Path) -> None:
    """Where the line IS load-bearing, drift must not soften it.

    With two occurrences a re-anchor to the WRONG one cannot be detected — the defect this module's
    uniqueness rule exists to catch. Advisory treatment is reserved for the case where the token
    itself certifies the evidence.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = "\n".join(["filler"] * 200 + ["dupe_token"] + ["filler"] * 200 + ["dupe_token"])
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 1, "dupe_token"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok and "AMBIGUOUS" in f.problems[0]
    assert f.advisories == []


def test_a_small_movement_is_advisory_too_not_silent(tmp_path: Path) -> None:
    """CONTRACT CHANGE 2026-08-09, and this test previously asserted the opposite.

    It used to be named ``test_ordinary_small_movement_is_neither_problem_nor_advisory`` and pinned a
    six-line offset as reporting NOTHING, because a 40-line window absorbed it. That silence was the
    defect: measured against a green record, 725 of 1,980 anchors (36.6%) were inside the window and
    therefore invisible, with the worst at 39 against a limit of 40. An advisory that fires only past
    the window merges into an empty list and prevents the next recurrence while surfacing none of the
    accumulation.

    So the rule is now: any nonzero offset is advisory. The window is gone from the decision path.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = "\n".join(["filler"] * 20 + ["tls_cert_file = None"] + ["filler"] * 20)
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 15, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.problems == []  # still not fatal
    assert len(f.advisories) == 1 and "+6" in f.advisories[0]


def test_an_exactly_located_anchor_reports_nothing(tmp_path: Path) -> None:
    """The control, in the shape the new contract needs.

    Its predecessor guarded against "the window stopped absorbing anything and nothing said so". That
    risk is retired with the window. The live risk now is the mirror image: a resolver that reports
    drift for EVERY anchor — an off-by-one in the line derivation would do it — while the advisory
    tests above still pass, because they only assert that an advisory appears. This asserts the zero.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = "\n".join(["filler"] * 20 + ["tls_cert_file = None"] + ["filler"] * 20)
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            # 20 filler lines, so the token is line 21. Recorded exactly.
            evidence=(Anchor("messagefoundry/m.py", 21, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.problems == [] and f.advisories == []


def test_a_multi_line_expect_token_resolves_and_reports_its_start_line(tmp_path: Path) -> None:
    """42 of the ~1,980 live ``expect`` tokens SPAN A NEWLINE.

    The old check matched against joined text, so nothing ever forbade a multi-line token and 42
    accumulated. Deriving the line by scanning ``splitlines()`` finds none of them and raises on the
    lookup — measured, it bit the parallel session's first measurement script. Counting newlines before
    the character offset handles a multi-line token as naturally as a single-line one, and the line it
    reports is the token's FIRST line, which is what a reader navigating to it wants.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = "\n".join(["filler"] * 10 + ["def f(", "    x: int,", ") -> None:"] + ["tail"] * 5)
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 3, "def f(\n    x: int,"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.problems == []  # it resolves; a line-scanning implementation would not find it at all
    assert len(f.advisories) == 1
    assert "actually at 11" in f.advisories[0]  # the token's FIRST line, not its last


def test_anchor_goes_red_when_the_file_is_gone(tmp_path: Path) -> None:
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/gone.py", 1, "x"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok and "does not exist" in f.problems[0]


# --- derived anchor `form`: what does the evidence actually resolve INTO? --------------------------
#
# Measured 2026-08-09, vault `origin/main` (1a59e4a1) scorecard against engine tree `c383eeab`:
# 1,980 anchors, 1,979 located, split 1,479 code / 233 doc / 267 foreign / 0 undetermined. So 500 of
# the located 1,979 (25.3%) resolve into prose or a non-Python file that no structural or executable
# check reaches, and the record presented all 1,980 as code evidence.
#
# Every test below names the classification rule it pins, because the rule is where the judgement is.
# The load-bearing one is `..._that_is_not_a_docstring_stays_code`: it is the case a token mask gets
# wrong, and it is the reason this classifies by POSITION rather than by what the text looks like.

_CSP_MODULE = '''\
"""Security headers for the web console."""

# The report path is public; the nonce is not.
CSP_REPORT_PATH = "/ui/csp-report"

_POLICY = (
    "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; "
    "base-uri 'none'; form-action 'self'; object-src 'none'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'"
)


def header(nonce: str) -> str:
    """Return the Content-Security-Policy header value."""
    return _POLICY.format(nonce=nonce)
'''

_DDL_MODULE = '''\
"""SQL Server store."""


def _schema() -> str:
    return """
        CREATE TABLE sessions (
            token_hash NVARCHAR(64) NOT NULL PRIMARY KEY,
            user_id NVARCHAR(255) NOT NULL,
            revoked_at DATETIME2 NULL
        )
    """
'''


def test_form_classifies_module_class_and_function_docstrings_as_doc() -> None:
    src = '"""Module prose here."""\n\n\nclass C:\n    """Class prose here."""\n\n    def m(self):\n        """Method prose here."""\n        return 1\n'
    for token in ("Module prose", "Class prose", "Method prose"):
        assert anchor_form("messagefoundry/m.py", src, src.index(token)) == "doc", token


def test_form_classifies_a_hash_comment_as_doc() -> None:
    src = "# why this constant is 64 and not 32\nSIZE = 64\n"
    assert anchor_form("messagefoundry/m.py", src, src.index("why this constant")) == "doc"
    assert anchor_form("messagefoundry/m.py", src, src.index("SIZE = 64")) == "code"


def test_form_keeps_a_prose_shaped_string_that_is_not_a_docstring_as_code() -> None:
    """THE case that decides the classification rule, and the reason a token mask was rejected.

    A Content-Security-Policy fragment and a block of SQL DDL are long, quoted, space-separated and
    operator-free, so a "does this look like code?" mask reads them as English -- while they are the
    literal subject of the control the cell cites. Measured, a token mask misfiled every CSP fragment
    in `messagefoundry_webconsole/_security.py` and the whole SQL Server and Postgres DDL as prose.

    Position cannot make that mistake: neither string is the first statement of any scope, so neither
    is a docstring, whatever it reads like. Falsified by relaxing `_prose_spans` to treat ANY string
    token as a docstring (drop the `doc_rows` membership test): all four assertions here go RED while
    the docstring tests above stay green. Restored.
    """
    for token in (
        "script-src 'nonce-{nonce}' 'strict-dynamic'",
        "base-uri 'none'; form-action 'self'; object-src 'none'; ",
    ):
        assert (
            anchor_form(
                "messagefoundry_webconsole/_security.py", _CSP_MODULE, _CSP_MODULE.index(token)
            )
            == "code"
        ), token
    for token in ("token_hash NVARCHAR(64) NOT NULL PRIMARY KEY", "CREATE TABLE sessions"):
        assert (
            anchor_form("messagefoundry/store/sqlserver.py", _DDL_MODULE, _DDL_MODULE.index(token))
            == "code"
        ), token


def test_form_does_not_mistake_a_hash_inside_a_string_for_a_comment() -> None:
    """`#` is a comment character to a `#`-scan and an ordinary byte to `tokenize`.

    A CSP fragment or a URL fragment carries `#` routinely. Comments therefore come from `tokenize`,
    which knows it is inside a string literal, rather than from a scan of the line.
    """
    src = 'URL = "https://example.test/page#anchor-name"\nVALUE = 1\n'
    assert anchor_form("messagefoundry/m.py", src, src.index("anchor-name")) == "code"


def test_form_classifies_a_non_python_file_as_foreign_without_parsing_it() -> None:
    """198 `.md`, 17 `.ts`, 16 `.js` and 13 `.yml` anchors are in the live record. No `ast` reaches
    any of them, ever, so the honest label is `foreign` rather than a Python verdict about them."""
    md = "# SECURITY.md\n\nThe engine binds 127.0.0.1 by default.\n"
    assert anchor_form("docs/SECURITY.md", md, md.index("binds 127")) == "foreign"
    # It is the SUFFIX that decides, not the content: this would parse as Python and must not be tried.
    assert anchor_form("scripts/x.yml", "VALUE = 1\n", 0) == "foreign"


def test_form_is_undetermined_when_the_python_will_not_parse_never_code() -> None:
    """The dangerous default is `code`, because it inflates the exact number this split deflates.

    Falsified by changing `_form_from_spans` to `return "code"` when `spans is None`: this test goes
    RED and the "no prose" negative control below stays green. Restored.
    """
    broken = "def f(\n"  # unterminated: neither ast nor tokenize can complete it
    assert anchor_form("messagefoundry/m.py", broken, 0) is None


def test_form_is_decided_by_the_tokens_start_not_by_any_overlap() -> None:
    """An `expect` that begins in code and runs into a trailing comment is CODE.

    Measured on the live record: a START rule and an OVERLAP rule disagree on 57 of 1,712 Python
    anchors, and every one of those is a code statement whose recorded token happens to run past the
    end of the statement. Falsified by dropping the LOWER bound from `_form_from_spans` --
    `any(start < hi ...)`, the left-overlap rule, and a plausible slip -- which classifies this
    fixture as `doc`: this test goes RED. Restored.
    """
    src = "VALUE = 64  # tuned against the 2026-08 bench\n"
    token = "VALUE = 64  # tuned"
    assert src.count(token) == 1  # the token really does straddle the boundary
    assert anchor_form("messagefoundry/m.py", src, src.index(token)) == "code"


def test_form_negative_control_a_file_with_no_prose_yields_no_doc(tmp_path: Path) -> None:
    """The count's negative control: a form that CANNOT occur must come back zero.

    A classifier that returned `doc` on some fixed fraction, or that leaked spans between files
    through the per-run cache, would show up here and nowhere else -- the positive tests above only
    assert that `doc` appears.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "SIZE = 64\nNAME = 'x'\n\n\ndef f():\n    return SIZE\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(
                Anchor("messagefoundry/m.py", 1, "SIZE = 64"),
                Anchor("messagefoundry/m.py", 2, "NAME = 'x'"),
                Anchor("messagefoundry/m.py", 5, "def f():"),
            ),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.anchor_forms["code"] == 3
    assert f.anchor_forms["doc"] == 0
    assert f.anchor_forms["foreign"] == 0
    assert f.anchor_forms["undetermined"] == 0


def test_check_anchors_counts_a_form_for_every_anchor_that_located(tmp_path: Path) -> None:
    """The split's parts must sum to the located population, or the printed denominator is a fiction."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        '"""Prose about the gate."""\n\nSIZE = 64\n', encoding="utf-8"
    )
    (tmp_path / "docs" / "SECURITY.md").write_text(
        "The gate is deny-by-default.\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(
                Anchor("messagefoundry/m.py", 3, "SIZE = 64"),
                Anchor("messagefoundry/m.py", 1, "Prose about the gate"),
                Anchor("docs/SECURITY.md", 1, "deny-by-default"),
            ),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok
    assert dict(f.anchor_forms) == {"code": 1, "doc": 1, "foreign": 1}
    assert sum(f.anchor_forms.values()) == f.checked_anchors


def test_an_anchor_that_did_not_locate_gets_no_form_at_all(tmp_path: Path) -> None:
    """GONE and AMBIGUOUS anchors have no landing site, so classifying them would be an invented
    number inside the one figure whose whole purpose is to stop the record overstating itself.

    Falsified by moving the `anchor_forms` increment above the occurrence guards in `check_anchors`:
    the sum then reaches 3 and both assertions here go RED. Restored.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "SIZE = 64\ndupe\nfiller\ndupe\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(
                Anchor("messagefoundry/m.py", 1, "SIZE = 64"),
                Anchor("messagefoundry/m.py", 2, "dupe"),  # AMBIGUOUS
                Anchor("messagefoundry/m.py", 3, "vanished_token"),  # GONE
            ),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert len(f.problems) == 2
    assert sum(f.anchor_forms.values()) == 1
    assert f.checked_anchors == 3  # scanned three; classified one. Both numbers get printed.


def test_form_doc_is_a_label_and_never_a_demotion(tmp_path: Path) -> None:
    """17 cells rest genuinely on documentation, which is legitimate ground for a documentation
    requirement. A cell evidenced ONLY by prose must therefore stay green and stay complete.

    This is the fence against the obvious next move -- wiring `form` into the gate. If someone adds
    `if form != "code": problems.append(...)`, or teaches `check_completeness` that a doc-only cell
    is unevidenced, this test goes RED and says why.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        '"""Session records are never written to the general log."""\n', encoding="utf-8"
    )
    (tmp_path / "docs" / "PHI.md").write_text(
        "Full payloads go only to the store.\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(
                Anchor("messagefoundry/m.py", 1, "never written to the general log"),
                Anchor("docs/PHI.md", 1, "Full payloads go only to the store"),
            ),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok and f.problems == [] and f.advisories == []
    assert f.anchor_forms["code"] == 0 and f.anchor_forms["doc"] + f.anchor_forms["foreign"] == 2
    # ... and the completeness check, which decides what counts as evidence, is untouched by form.
    assert check_completeness(cells, {"1.1.1": 1}) == []


def test_form_summary_prints_its_denominator_and_the_population_it_never_saw() -> None:
    """A broken run and a clean run must not look alike, so the split prints what it SCANNED.

    Parts, the located total, the unlocated remainder, and the derived percentage all appear. A bare
    "1,479 code" is unreadable: unreadable against what?
    """
    f = Findings(checked_anchors=10)
    f.anchor_forms.update({"code": 5, "doc": 2, "foreign": 2})
    text = "\n".join(form_summary(f))
    assert "form of the 9 anchor(s) that located" in text
    assert "5 code" in text and "2 doc" in text and "2 foreign" in text
    assert "1 further anchor(s) did NOT locate" in text
    assert "4 of 9 (44.4%)" in text
    assert "LABEL and not a demotion" in text


def test_form_summary_negative_control_says_zero_rather_than_dividing_by_zero() -> None:
    """Nothing located: every part is zero, the percentage is 0.0, and no line is silently omitted."""
    text = "\n".join(form_summary(Findings()))
    assert "form of the 0 anchor(s) that located" in text
    assert "0 code" in text and "0 doc" in text and "0 foreign" in text
    assert "0 of 0 (0.0%)" in text
    assert "did NOT locate" not in text  # nothing was scanned, so nothing went unclassified


# --- absence claims: the class this project is worst at -------------------------------------------


def test_absence_holds_when_pattern_is_quiet_and_control_speaks(tmp_path: Path) -> None:
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "class ScanRejected: pass\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            absence=(Absence("clamav|clamd", "ScanRejected", "import clamd"),),
        )
    ]
    f = Findings()
    check_absences(cells, tmp_path, f)
    assert f.ok and f.checked_absences == 1


def test_absence_is_rejected_as_BLIND_when_the_positive_control_matches_nothing(
    tmp_path: Path,
) -> None:
    """A grep naming the wrong token returns zero and reads exactly like proof. This is the fence."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text("unrelated\n", encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            absence=(Absence("clamav", "ScanRejected", "import clamav"),),
        )
    ]
    f = Findings()
    check_absences(cells, tmp_path, f)
    assert not f.ok and "BLIND" in f.problems[0]


def test_absence_is_rejected_as_FALSE_when_the_thing_now_exists(tmp_path: Path) -> None:
    """Five residuals of record were absence claims that had silently stopped being true."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "import clamd\nclass ScanRejected: pass\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            absence=(Absence("clamd", "ScanRejected", "import clamd"),),
        )
    ]
    f = Findings()
    check_absences(cells, tmp_path, f)
    assert not f.ok and "FALSE" in f.problems[0]


def test_absence_is_rejected_as_INERT_when_the_pattern_is_prose_not_a_pattern(
    tmp_path: Path,
) -> None:
    """The real defect: an entire chapter was authored as narrations of shell commands.

    The field's type is ``str`` and prose is a valid ``str``, so the shape permitted it. Prose greps
    to nothing, which is indistinguishable from a true absence -- nine claims would have shipped
    proving nothing. Requiring the pattern to fire on a stated reintroduction makes prose unwritable.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "class ScanRejected: pass\n", encoding="utf-8"
    )
    prose = "rg -n 'tar.extractall' messagefoundry/ -> exit 1 (zero hits)"
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            absence=(Absence(prose, "ScanRejected", "tar.extractall(dest)"),),
        )
    ]
    f = Findings()
    check_absences(cells, tmp_path, f)
    assert not f.ok and "INERT" in f.problems[0]


def test_absence_INERT_is_decided_before_the_corpus_is_consulted(tmp_path: Path) -> None:
    """A live positive control must not launder a pattern that cannot fire.

    BLIND and INERT are different failures: BLIND means the search could not have seen the thing,
    INERT means the pattern could not have matched it. A prose claim whose control happens to speak
    would otherwise pass every existing check while measuring nothing.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "class ScanRejected: pass\n", encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            absence=(Absence("zero hits for pyclamd", "ScanRejected", "import pyclamd"),),
        )
    ]
    f = Findings()
    check_absences(cells, tmp_path, f)
    assert not f.ok and "INERT" in f.problems[0]
    assert not any("BLIND" in p for p in f.problems)


# --- the absence corpus reads tooling as CODE ONLY (BACKLOG #2040) ------------------------------
#
# Tooling under scripts/ names the tokens it hunts for. A raw grep read a crypto detector table's
# KDF strings as a KDF call and turned a claim about shipped code FALSE. The fix blanks comments and
# string contents under scripts/ only, and must not blind the pattern to a real call. harness/ ships,
# so it stays raw.

_KDF = r"PBKDF2HMAC|pbkdf2_hmac|Scrypt\(|hashlib\.scrypt"


def _absence_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in {"messagefoundry/m.py": "class Control: pass\n", **files}.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return tmp_path


def _absence_findings(
    root: Path, pattern: str, mutation: str, control: str = "Control", mutation_path: str = ""
) -> Findings:
    absence = Absence(pattern, control, mutation, mutation_path=mutation_path)
    cells = [Cell(id="1.1.1", level=1, verdict="fail", absence=(absence,))]
    f = Findings()
    check_absences(cells, root, f)
    assert f.checked_absences == 1
    return f


def _absence_problems(
    root: Path, pattern: str, mutation: str, control: str = "Control"
) -> list[str]:
    return _absence_findings(root, pattern, mutation, control).problems


def test_absence_detector_table_strings_under_scripts_stay_quiet(tmp_path: Path) -> None:
    """The 11.4.4 shape: a table MAPPING the KDF call names to a label is not a KDF call."""
    root = _absence_tree(
        tmp_path,
        {
            "scripts/security/ops.py": (
                '"""Detects hashlib.pbkdf2_hmac and hashlib.scrypt."""\n'
                "TABLE = {\n"
                '    "hashlib.pbkdf2_hmac": "kdf",  # hashlib.scrypt too\n'
                '    "hashlib.scrypt": "kdf",\n'
                "}\n"
            ),
            "scripts/ci/h.py": "# the API is GraphQL\nNAME = 'graphql'\n",
        },
    )
    assert _absence_problems(root, _KDF, "hashlib.pbkdf2_hmac(pw, salt, 1)") == []
    assert _absence_problems(root, "(?i)graphql", "import graphql") == []


def test_absence_real_kdf_call_under_scripts_still_reads_FALSE(tmp_path: Path) -> None:
    """The route's stated benefit: a real call in a script stays visible."""
    root = _absence_tree(
        tmp_path,
        {"scripts/tool.py": "import hashlib\nk = hashlib.pbkdf2_hmac('sha256', b'p', b's', 1)\n"},
    )
    problems = _absence_problems(root, _KDF, "hashlib.pbkdf2_hmac(pw, salt, 1)")
    assert len(problems) == 1 and "FALSE" in problems[0]


def test_absence_dotted_call_under_scripts_still_reads_FALSE(tmp_path: Path) -> None:
    """Blanking is IN PLACE. A token re-join spaces ``hashlib.md5`` out and this goes quiet."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "import hashlib\nd = hashlib.md5(x)\n"})
    problems = _absence_problems(root, r"hashlib\.md5", "hashlib.md5(b)")
    assert len(problems) == 1 and "FALSE" in problems[0]


def test_absence_call_inside_fstring_braces_under_scripts_still_reads_FALSE(tmp_path: Path) -> None:
    """Only the literal parts of an f- or t-string are blanked; the code in its braces is code."""
    for n, src in enumerate(
        ('m = f"digest {hashlib.md5(x)!r:>{w}}"\n', 'm = t"{hashlib.md5(x)}"\n')
    ):
        root = _absence_tree(tmp_path / str(n), {"scripts/tool.py": src})
        problems = _absence_problems(root, r"hashlib\.md5", "hashlib.md5(b)")
        assert len(problems) == 1 and "FALSE" in problems[0], src


def test_absence_shipped_roots_still_read_raw(tmp_path: Path) -> None:
    """The code-only view is for tooling. A detector-table string in shipped code still counts."""
    root = _absence_tree(
        tmp_path, {"messagefoundry/crypto.py": 'TABLE = {"hashlib.scrypt": "kdf"}\n'}
    )
    problems = _absence_problems(root, _KDF, "hashlib.pbkdf2_hmac(pw, salt, 1)")
    assert len(problems) == 1 and "FALSE" in problems[0]


def test_absence_string_argument_under_harness_still_reads_FALSE(tmp_path: Path) -> None:
    """harness/ ships, so it reads RAW: a pattern naming a string argument must still fire there.

    Under scripts/ the same line goes quiet, because the code-only view blanks the argument.
    """
    pattern, mutation = r"samesite\s*=\s*[\"']none", 'samesite="none"'
    line = 'resp.set_cookie("s", v, samesite="none")\n'
    root = _absence_tree(tmp_path / "h", {"harness/app.py": line})
    problems = _absence_problems(root, pattern, mutation)
    assert len(problems) == 1 and "FALSE" in problems[0]
    root = _absence_tree(tmp_path / "s", {"scripts/app.py": line})
    assert _absence_problems(root, pattern, mutation) == []


def test_absence_positive_control_still_reads_raw_under_scripts(tmp_path: Path) -> None:
    """Never narrow the control corpus: a control that speaks only from a script comment speaks.

    It speaks, and it is also NAMED (BACKLOG #2210): the pattern cannot read the text the control
    was sighted in, so the sighting proves nothing about the pattern's search. Named as an
    advisory, not a BLIND problem, because the control corpus stays raw.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "t.py").write_text("# ScanRejected lives here\n", encoding="utf-8")
    f = _absence_findings(tmp_path, "clamd", "import clamd", control="ScanRejected")
    assert f.problems == []
    assert f.advisory_kinds == {"view-blind": 1}
    assert "1.1.1" in f.advisories[0] and "ScanRejected" in f.advisories[0]


def test_absence_control_in_script_CODE_is_not_named_view_blind(tmp_path: Path) -> None:
    """Negative control on REACH: the view keeps code, so a control in a script's code is sighted."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "t.py").write_text("class ScanRejected: pass\n", encoding="utf-8")
    f = _absence_findings(tmp_path, "clamd", "import clamd", control="ScanRejected")
    assert f.problems == [] and f.advisories == []


# --- INERT under the view the pattern is matched on (BACKLOG #2210) -----------------------------
#
# The INERT check asked whether the pattern fires on the RAW mutation. Under scripts/ the pattern
# reads the code-only view, so a claim whose mutation that view blanks could never fire there, and
# nothing said so. The verifier now names each one; a run prints how many.

_SAMESITE = (r"samesite\s*=\s*[\"']none", 'samesite="none"')


def test_absence_mutation_the_view_hides_is_named_view_inert(tmp_path: Path) -> None:
    """A claim with no mutation_path covers every root, so shipped roots still see it: advisory."""
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, *_SAMESITE)
    assert f.problems == []
    assert f.advisory_kinds == {"view-inert": 1}
    assert "1.1.1" in f.advisories[0] and "INERT" in f.advisories[0]


def test_absence_mutation_that_survives_the_view_is_not_named(tmp_path: Path) -> None:
    """Negative control: a dotted call is code, so the view keeps it and nothing is named."""
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, r"hashlib\.md5", "hashlib.md5(b)")
    assert f.problems == [] and f.advisories == []


def test_absence_mutation_landing_under_scripts_that_the_view_hides_is_INERT(
    tmp_path: Path,
) -> None:
    """A mutation_path under scripts/ places the reintroduction where the view hides it: a FAIL."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "class Control: pass\n"})
    f = _absence_findings(root, *_SAMESITE, mutation_path="scripts/tool.py")
    assert len(f.problems) == 1 and "INERT" in f.problems[0], f.problems
    assert "scripts/tool.py" in f.problems[0]


def test_absence_mutation_landing_in_a_shipped_root_is_not_INERT(tmp_path: Path) -> None:
    """Negative control on REACH: a shipped root reads raw, so the same claim there is sighted."""
    root = _absence_tree(tmp_path, {"harness/app.py": "x = 1\n"})
    f = _absence_findings(root, *_SAMESITE, mutation_path="harness/app.py")
    assert f.problems == []
    assert f.advisory_kinds == {"view-inert": 1}


def test_absence_control_sighted_only_where_the_view_hides_it_is_BLIND_when_it_lands_there(
    tmp_path: Path,
) -> None:
    """Under a code-only root the view is the only text the pattern reads, so this is BLIND."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "t.py").write_text("# ScanRejected lives here\n", encoding="utf-8")
    f = _absence_findings(
        tmp_path, "clamd", "import clamd", control="ScanRejected", mutation_path="scripts/t.py"
    )
    assert len(f.problems) == 1 and "BLIND" in f.problems[0], f.problems
    assert f.advisories == []


#: Tokenize stops at the unclosed string, before the match ends, and the text past it stays raw.
_STOPS_EARLY = 'set_cookie("sid", samesite="none'
#: Tokenize stops only at the end, on the unclosed bracket, so every string was blanked first.
_STOPS_AT_END = 'set_cookie("sid", samesite="none"'


def test_absence_mutation_that_will_not_tokenize_is_named_undetermined(tmp_path: Path) -> None:
    """A raw fallback would clear it, so it is named as UNDETERMINED instead."""
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, _SAMESITE[0], _STOPS_EARLY)
    assert f.problems == []
    assert f.advisory_kinds == {"view-undetermined": 1}


def test_absence_mutation_that_stops_tokenizing_only_at_its_end_is_view_inert(
    tmp_path: Path,
) -> None:
    """Nothing past the stop was left raw, so the view is whole: INERT, not UNDETERMINED (#2275)."""
    view, cut = _code_only_view(_STOPS_AT_END)
    assert cut == len(_STOPS_AT_END) and "none" not in view
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, _SAMESITE[0], _STOPS_AT_END)
    assert f.problems == []
    assert f.advisory_kinds == {"view-inert": 1}


def test_absence_end_stop_mutation_landing_under_scripts_is_INERT(tmp_path: Path) -> None:
    """Where the claim lands in the view, the same whole view is a FAIL (BACKLOG #2275)."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "class Control: pass\n"})
    f = _absence_findings(root, _SAMESITE[0], _STOPS_AT_END, mutation_path="scripts/tool.py")
    assert len(f.problems) == 1 and "INERT" in f.problems[0], f.problems
    assert f.advisories == []


def test_absence_end_stop_mutation_the_view_keeps_is_not_named(tmp_path: Path) -> None:
    """Negative control: a whole view that still matches settles the claim, and nothing is named."""
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, r"hashlib\.md5", "hashlib.md5(b,")
    assert f.problems == [] and f.advisories == []


def test_absence_match_before_tokenizing_stops_settles_the_view(tmp_path: Path) -> None:
    """A code prefix followed by a prose tail: the match ends before tokenize stops, so it counts."""
    root = _absence_tree(tmp_path, {})
    f = _absence_findings(root, r"hashlib\.md5", 'hashlib.md5(b) then a "prose tail')
    assert f.problems == [] and f.advisories == []


def test_absence_undetermined_mutation_landing_under_scripts_stays_an_advisory(
    tmp_path: Path,
) -> None:
    """Pinned as chosen, not as proven right: UNDETERMINED is not a FAIL even where it lands."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "class Control: pass\n"})
    f = _absence_findings(root, _SAMESITE[0], _STOPS_EARLY, mutation_path="scripts/tool.py")
    assert f.problems == []
    assert f.advisory_kinds == {"view-undetermined": 1}


def test_absence_view_INERT_still_reports_a_FALSE_hit(tmp_path: Path) -> None:
    """The pattern is well-formed, so a real hit in shipped code is reported beside the INERT."""
    root = _absence_tree(
        tmp_path,
        {
            "scripts/tool.py": "class Control: pass\n",
            "harness/app.py": 'set_cookie("s", samesite="none")\n',
        },
    )
    f = _absence_findings(root, *_SAMESITE, mutation_path="scripts/tool.py")
    assert [p.split(" — ")[0] for p in f.problems] == [
        "1.1.1: absence claim is INERT",
        "1.1.1: absence claim is FALSE",
    ], f.problems


def test_absence_landing_under_scripts_needs_its_control_in_a_code_only_view(
    tmp_path: Path,
) -> None:
    """Sighted in shipped code only, the control proves nothing about the view the claim lands in."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "x = 1\n"})
    f = _absence_findings(root, "clamd", "import clamd", mutation_path="scripts/tool.py")
    assert len(f.problems) == 1 and "BLIND" in f.problems[0], f.problems
    # The search covers every code-only view, so the text names the root, never the one file the
    # claim lands in (BACKLOG #2275).
    assert "every scripts/ file" in f.problems[0], f.problems
    assert "scripts/tool.py" not in f.problems[0], f.problems
    f = _absence_findings(
        root, "clamd", "import clamd", control="x = 1", mutation_path="scripts/tool.py"
    )
    assert f.problems == [] and f.advisories == []


def test_absence_mutation_path_to_an_untokenizable_script_is_read_raw(tmp_path: Path) -> None:
    """The corpus reads a script that will not tokenize RAW, so it is not a view the claim lands in."""
    root = _absence_tree(tmp_path, {"scripts/broken.py": 's = """never closed\n'})
    f = _absence_findings(root, *_SAMESITE, mutation_path="scripts/broken.py")
    # So the FAIL text saying the file is read through the view is never printed for it, and the
    # advisory claims quiet only for a file the view does read (BACKLOG #2275).
    assert f.problems == []
    assert f.advisory_kinds == {"view-inert": 1}
    assert "file the view reads would stay quiet" in f.advisories[0], f.advisories


def test_view_FAIL_lines_keep_the_INERT_and_BLIND_shapes_a_parser_reads(tmp_path: Path) -> None:
    """The vault's baseline parser reads these two shapes; a view FAIL must not invent a third."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "x = 1\n"})
    inert = _absence_findings(root, *_SAMESITE, mutation_path="scripts/tool.py").problems[0]
    assert re.search(r"absence claim is INERT\s+\S+\s+.+?\s+does not match its own", inert)
    blind = _absence_findings(
        root, "clamd", "import clamd", mutation_path="scripts/tool.py"
    ).problems[0]
    assert re.search(
        r"absence claim is BLIND\s+\S+\s+its positive control\s+.+?\s+matches "
        r"nothing, so a zero result for\s+(.+?)\s+proves nothing\s*$",
        blind,
    )


@pytest.mark.parametrize(
    ("mutation_path", "kind"),
    [
        (".", "view-inert"),
        ("./", "view-inert"),
        # An existing directory is not judged unread.
        ("scripts", "view-inert"),
        ("scripts/absent.py", "view-inert"),
        # A file the corpus would never read asks no view question and is named instead.
        ("tests/test_x.py", "unread-path"),
        ("samples/config/x.py", "unread-path"),
        ("docker/Dockerfile", "unread-path"),
        ("messagefoundry/../tests/x.py", "unread-path"),
    ],
)
def test_absence_mutation_path_the_view_does_not_read_is_never_INERT_by_the_view(
    tmp_path: Path, mutation_path: str, kind: str
) -> None:
    """Only a file the corpus read through the view counts; nothing else may crash."""
    root = _absence_tree(tmp_path, {"scripts/keep.py": "y = 2\n"})
    f = _absence_findings(root, *_SAMESITE, mutation_path=mutation_path)
    assert f.problems == []
    assert f.advisory_kinds == {kind: 1}


def test_absence_mutation_path_with_a_backslash_is_read_through_the_view(tmp_path: Path) -> None:
    """An authored Windows separator names the same file on every platform."""
    root = _absence_tree(tmp_path, {"scripts/tool.py": "class Control: pass\n"})
    f = _absence_findings(root, *_SAMESITE, mutation_path="scripts\\tool.py")
    assert len(f.problems) == 1 and "INERT" in f.problems[0], f.problems


def test_absence_blank_fill_over_reports_and_never_goes_quiet(tmp_path: Path) -> None:
    """The fill is a space. That can over-report, and it must never go quiet (BACKLOG #2210).

    A real call with a trailing comment still fires an end-anchored pattern: a non-space fill for
    the comment would hide it. The pinned over-report is the known limit: ``\\s`` between quotes
    fires on a blanked string. No fill is neutral, because any non-space fires ``\\S`` instead.
    """
    root = _absence_tree(
        tmp_path / "q", {"scripts/tool.py": "requests.get(u, verify=False)  # noqa\n"}
    )
    f = _absence_findings(root, r"(?m)verify=False\)\s*$", "requests.get(u, verify=False)")
    assert len(f.problems) == 1 and "FALSE" in f.problems[0], f.problems
    root = _absence_tree(tmp_path / "s", {"scripts/tool.py": 'y = "abc"\n'})
    f = _absence_findings(root, r'y = "\s*"', 'y = ""')
    assert len(f.problems) == 1 and "FALSE" in f.problems[0], f.problems


def test_absence_untokenizable_script_falls_back_to_raw(tmp_path: Path) -> None:
    """A source that will not tokenize is read raw: over-reporting is the safe direction.

    The hit sits BEFORE the tokenize failure, so a half-blanked text would go quiet here.
    """
    root = _absence_tree(tmp_path, {"scripts/broken.py": '# hashlib.md5\ns = """never closed\n'})
    problems = _absence_problems(root, r"hashlib\.md5", "hashlib.md5(b)")
    assert len(problems) == 1 and "FALSE" in problems[0]


# --- the absence corpus reads the in-scope non-Python sources (BACKLOG #2040, #1164) -------------
#
# The corpus read *.py only, so an absence claim never saw the operator-run PowerShell that owner
# ruling R3 (2026-10-02) puts in the assessed scope, nor the IDE's TypeScript or the web console's
# JavaScript. tee/ stays out, by owner ruling R4 of the same day.

_PS_CERT = (r"(?i)\bImport-Certificate\b", "Import-Certificate -FilePath $ca")
_SERVICE_PS = "scripts/service/install-service.ps1"


def test_absence_reads_a_call_in_operator_powershell_as_FALSE(tmp_path: Path) -> None:
    """Positive control: before the widening, this hit sat in a file the corpus never opened."""
    root = _absence_tree(tmp_path, {_SERVICE_PS: "Import-Certificate -FilePath $ca\n"})
    problems = _absence_problems(root, *_PS_CERT)
    assert len(problems) == 1 and "FALSE" in problems[0], problems


def test_absence_reads_a_string_argument_in_operator_powershell(tmp_path: Path) -> None:
    """Operator scripts ship, so their strings stay visible, unlike a Python script's."""
    root = _absence_tree(tmp_path, {_SERVICE_PS: "$p = 'SameSite=None'\n"})
    problems = _absence_problems(root, r"(?i)samesite=none", "x = 'SameSite=None'")
    assert len(problems) == 1 and "FALSE" in problems[0], problems


@pytest.mark.parametrize(
    "text",
    [
        "# Import-Certificate -FilePath $ca\n",
        "    # Import-Certificate\n",
        "<#\n.EXAMPLE\n  Import-Certificate -FilePath ca.cer\n#>\n$x = 1\n",
        "<# Import-Certificate #>\n",
    ],
)
def test_absence_quiet_on_a_powershell_comment(tmp_path: Path, text: str) -> None:
    """Negative control: help text and comments name the cmdlet without calling it."""
    root = _absence_tree(tmp_path, {_SERVICE_PS: text})
    assert _absence_problems(root, *_PS_CERT) == []


@pytest.mark.parametrize(
    "rel",
    [
        "scripts/coord/tool.ps1",
        "tee/run.ps1",
        "samples/install.ps1",
    ],
)
def test_absence_quiet_on_powershell_outside_the_assessed_scope(tmp_path: Path, rel: str) -> None:
    """Negative control: R3 puts tooling out, R4 tee/, and samples/ ships in no wheel."""
    root = _absence_tree(tmp_path, {rel: "Import-Certificate -FilePath $ca\n"})
    assert _absence_problems(root, *_PS_CERT) == []


def test_absence_reads_web_console_javascript_and_ide_typescript_raw(tmp_path: Path) -> None:
    """Raw, so a comment counts too: the known limit, over-reporting rather than going quiet."""
    for n, rel in enumerate(
        (
            "messagefoundry_webconsole/static/app.js",
            "ide/src/extension.ts",
            "ide/media/view.js",
        )
    ):
        root = _absence_tree(tmp_path / str(n), {rel: "// fetch('/ui/logs/tail')\n"})
        problems = _absence_problems(root, r"/ui/logs/tail", "fetch('/ui/logs/tail')")
        assert len(problems) == 1 and "FALSE" in problems[0], (rel, problems)


@pytest.mark.parametrize(
    "rel",
    [
        "ide/node_modules/dep/index.js",
        "ide/out/extension.js",
        "ide/src/test/suite/a.test.ts",
        "messagefoundry_webconsole/static/app.css",
        "tee/static/app.js",
    ],
)
def test_absence_quiet_on_scripts_the_corpus_does_not_read(tmp_path: Path, rel: str) -> None:
    """Negative control: dependency and build trees, the IDE's tests, other suffixes, tee/."""
    root = _absence_tree(tmp_path, {rel: "fetch('/ui/logs/tail')\n"})
    assert _absence_problems(root, r"/ui/logs/tail", "fetch('/ui/logs/tail')") == []


def test_absence_landing_in_operator_powershell_is_read_through_its_view(tmp_path: Path) -> None:
    """A claim landing in an operator script is asked of the PowerShell view, never the Python one.

    A comment mutation there could never fire, so it is INERT. A code mutation is not, and its
    PowerShell syntax must not leave the Python tokenizer to call it undetermined.
    """
    root = _absence_tree(tmp_path, {_SERVICE_PS: "$x = 1\n"})
    f = _absence_findings(root, r"(?i)Import-Certificate", "# Import-Certificate", control="x")
    assert f.problems == [] and f.advisory_kinds == {"view-inert": 1}, f.problems
    f = _absence_findings(
        root, r"(?i)Import-Certificate", "# Import-Certificate", "x", mutation_path=_SERVICE_PS
    )
    assert len(f.problems) == 1 and "INERT" in f.problems[0], f.problems
    f = _absence_findings(
        root, *_PS_CERT, control=r"\$x = 1", mutation_path=_SERVICE_PS.replace("/", "\\")
    )
    assert f.problems == [] and f.advisories == [], (f.problems, f.advisories)


def test_absence_view_is_chosen_by_the_claims_path_even_when_the_file_is_absent(
    tmp_path: Path,
) -> None:
    """A PowerShell path gets the PowerShell view, a TS or JS path gets none: both read their kind.

    The file need not exist yet. An in-scope operator script is read only through its view, so a
    claim naming a new one lands there, with the same INERT and BLIND checks as an existing one.
    """
    root = _absence_tree(tmp_path, {_SERVICE_PS: "$x = 1\n"})
    new_ps = "scripts/service/new.ps1"
    f = _absence_findings(root, r"(?i)Import-Certificate", "# Import-Certificate", "x", new_ps)
    assert len(f.problems) == 1 and "INERT" in f.problems[0], f.problems
    f = _absence_findings(root, *_PS_CERT, control=r"\$x = 1", mutation_path=new_ps)
    assert f.problems == [] and f.advisories == [], f.advisories
    # The control must be sighted in a PowerShell view; the Python fixture's class does not count.
    f = _absence_findings(root, *_PS_CERT, mutation_path=new_ps)
    assert len(f.problems) == 1 and "BLIND" in f.problems[0], f.problems
    # Outside the scope, the claim does not land and asks no view question. The corpus never
    # reads the file, so that is named rather than judged silently (BACKLOG #3566).
    f = _absence_findings(
        root, r"(?i)Import-Certificate", "# Import-Certificate", "x", "scripts/coord/tool.ps1"
    )
    assert f.problems == [] and f.advisory_kinds == {"unread-path": 1}, f.advisories
    assert "'scripts/coord/tool.ps1', a file the absence corpus never reads" in f.advisories[0]
    for rel in ("messagefoundry_webconsole/static/app.js", "ide/src/x.ts"):
        f = _absence_findings(root, *_SAMESITE, mutation_path=rel)
        assert f.problems == [] and f.advisories == [], (rel, f.advisories)
        f = _absence_findings(root, "zq", "`${zq}", mutation_path=rel)
        assert f.problems == [] and f.advisories == [], (rel, f.advisories)


def test_absence_landing_control_must_be_sighted_in_the_same_kind_of_view(tmp_path: Path) -> None:
    """A string a PowerShell view keeps proves nothing about a Python view that blanks it."""
    root = _absence_tree(
        tmp_path,
        {"scripts/tool.py": "x = 1\n", _SERVICE_PS: "$p = 'SameSite=None'\n"},
    )
    f = _absence_findings(
        root, "clamd", "import clamd", control="SameSite=None", mutation_path="scripts/tool.py"
    )
    assert len(f.problems) == 1 and "BLIND" in f.problems[0], f.problems
    f = _absence_findings(root, *_PS_CERT, control="SameSite=None", mutation_path=_SERVICE_PS)
    assert f.problems == [] and f.advisories == [], (f.problems, f.advisories)


def test_absence_reads_the_store_access_measurement_as_operator_powershell(
    tmp_path: Path,
) -> None:
    """Owner ruling R1 (2026-10-05) put the measurement in scope, so a call in it reads FALSE."""
    rel = "scripts/service/measure-store-access.ps1"
    root = _absence_tree(tmp_path, {rel: "Import-Certificate -FilePath $ca\n"})
    problems = _absence_problems(root, *_PS_CERT)
    assert len(problems) == 1 and "FALSE" in problems[0], problems
    assert rel in {p.relative_to(root).as_posix() for p in scorecard_module._absence_sources(root)}
    # A claim landing in it is asked of the PowerShell view, so a comment mutation is INERT.
    f = _absence_findings(root, r"(?i)Import-Certificate", "# Import-Certificate", "FilePath", rel)
    assert [p.split(" — ")[0] for p in f.problems] == [
        "1.1.1: absence claim is INERT",
        "1.1.1: absence claim is FALSE",
    ], f.problems


def test_absence_powershell_landing_names_the_comment_blanking_view(tmp_path: Path) -> None:
    """A claim judged against the PowerShell view says so, never the Python code-only view."""
    root = _absence_tree(tmp_path, {_SERVICE_PS: "$x = 1\n"})
    f = _absence_findings(
        root, r"(?i)Import-Certificate", "# Import-Certificate", "x", mutation_path=_SERVICE_PS
    )
    assert len(f.problems) == 1, f.problems
    assert f"once the comment-blanking view '{_SERVICE_PS}'" in f.problems[0], f.problems
    assert "code-only" not in f.problems[0], f.problems
    # The control is sighted only in shipped Python, read raw, so no PowerShell view holds it.
    f = _absence_findings(root, *_PS_CERT, control="Control", mutation_path=_SERVICE_PS)
    assert len(f.problems) == 1 and "BLIND" in f.problems[0], f.problems
    assert (
        "searched in the comment-blanking view of every scripts/service/ PowerShell file that "
        "tokenizes," in f.problems[0]
    ), f.problems
    # The Python wording is unchanged, word for word, because the vault's baseline parser reads it.
    root = _absence_tree(tmp_path / "py", {"scripts/tool.py": "x = 1\n"})
    f = _absence_findings(root, "clamd", "import clamd", mutation_path="scripts/tool.py")
    assert (
        "searched in the code-only view of every scripts/ file that tokenizes," in (f.problems[0])
    ), f.problems


def test_absence_view_blind_names_the_view_that_hid_the_control(tmp_path: Path) -> None:
    """A control hidden by the PowerShell view says so; the Python wording is unchanged."""
    root = _absence_tree(tmp_path, {_SERVICE_PS: "# ZqControl\n$x = 1\n"})
    f = _absence_findings(root, "clamd", "import clamd", control="ZqControl")
    assert f.advisory_kinds == {"view-blind": 1}, f.advisories
    assert (
        "only in scripts/service/ PowerShell comments, which the comment-blanking"
        in (f.advisories[0])
    )
    assert "string contents" not in f.advisories[0], f.advisories
    root = _absence_tree(tmp_path / "py", {"scripts/tool.py": "# ZqControl\nx = 1\n"})
    f = _absence_findings(root, "clamd", "import clamd", control="ZqControl")
    assert (
        "only in scripts/ comments or string contents, which the code-only view hides from "
        "'clamd', so the sighting proves nothing about that search" in f.advisories[0]
    ), f.advisories


@pytest.mark.parametrize(
    ("rel", "read"),
    [
        ("messagefoundry/a.py", True),
        ("harness/x/b.py", True),
        ("scripts/coord/c.py", True),
        ("scripts/Tool.PY", True),
        ("messagefoundry/__pycache__/a.py", False),
        ("tests/test_a.py", False),
        ("tee/a.py", False),
        ("scripts/service/install-service.ps1", True),
        ("scripts/service/measure-store-access.ps1", True),
        ("scripts/service/sub/x.PSM1", True),
        ("scripts/coord/tool.ps1", False),
        ("ide/src/extension.ts", True),
        ("ide/media/view.js", True),
        ("messagefoundry_webconsole/static/app.js", True),
        ("ide/esbuild.js", True),
        ("ide/node_modules/dep/index.js", False),
        ("ide/out/extension.js", False),
        ("ide/src/test/suite/a.test.ts", False),
        ("tee/static/app.js", False),
        ("messagefoundry_webconsole/static/app.css", False),
        ("README.md", False),
    ],
)
def test_corpus_reads_answers_by_the_walks_rules(tmp_path: Path, rel: str, read: bool) -> None:
    """The one-path rule agrees with the walk, file by file, read or not."""
    assert scorecard_module._corpus_reads(PurePosixPath(rel)) is read
    root = _absence_tree(tmp_path, {rel: "x = 1\n"})
    walked = {p.relative_to(root).as_posix() for p in scorecard_module._absence_sources(root)}
    assert (rel in walked) is read, walked


def test_corpus_reads_agrees_with_the_walk_over_the_real_tree() -> None:
    """Both ways, over every tracked file: the one-path rule reads exactly what the walk reads."""
    repo = Path(__file__).resolve().parents[1]
    walked = [p.relative_to(repo).as_posix() for p in scorecard_module._absence_sources(repo)]
    assert walked
    assert [r for r in walked if not scorecard_module._corpus_reads(PurePosixPath(r))] == []
    tracked = (
        subprocess.run(["git", "ls-files", "-z"], cwd=repo, capture_output=True, check=True)
        .stdout.decode("utf-8")
        .split("\0")
    )
    said = {r for r in tracked if r and scorecard_module._corpus_reads(PurePosixPath(r))}
    assert said == set(walked) & set(tracked), said ^ (set(walked) & set(tracked))
    # Owner ruling R1 (2026-10-05): the store-access measurement is operator PowerShell, and read.
    assert "scripts/service/measure-store-access.ps1" in walked


def test_absence_corpus_reads_the_ides_build_script(tmp_path: Path) -> None:
    """esbuild.js does not ship, but its banner and defines land in the bundle, which is not read."""
    root = _absence_tree(tmp_path, {"ide/esbuild.js": "fetch('/ui/logs/tail')\n"})
    problems = _absence_problems(root, r"/ui/logs/tail", "fetch('/ui/logs/tail')")
    assert len(problems) == 1 and "FALSE" in problems[0], problems


def test_absence_corpus_pairs_with_its_source_list(tmp_path: Path) -> None:
    """Callers pair `_absence_sources` with `_absence_corpus` by position, so both must agree."""
    root = _absence_tree(
        tmp_path,
        {
            _SERVICE_PS: "# c\n$x = 1\n",
            "scripts/tool.py": "x = 1  # c\n",
            "messagefoundry_webconsole/static/app.js": "// c\n",
        },
    )
    sources = scorecard_module._absence_sources(root)
    raw, view, viewed = scorecard_module._absence_corpus(root)
    rels = [p.relative_to(root).as_posix() for p in sources]
    assert len(rels) == len(raw) == len(view) == len(viewed) == 4, rels
    by_rel = dict(zip(rels, viewed, strict=True))
    assert by_rel[_SERVICE_PS] == _SERVICE_PS
    assert by_rel["scripts/tool.py"] == "scripts/tool.py"
    assert by_rel["messagefoundry_webconsole/static/app.js"] is None
    assert by_rel["messagefoundry/m.py"] is None


def test_powershell_view_blanks_in_place_and_keeps_line_structure() -> None:
    text = "# a\r\n$x = 1 # t\n<# b\nc #> $y = 2\n\fz\n"
    out = scorecard_module._powershell_code_only(text)
    assert len(out) == len(text)
    assert out.splitlines(keepends=True)[1] == "$x = 1 # t\n"  # a trailing comment is kept
    assert [ln.strip() for ln in out.splitlines()] == ["", "$x = 1 # t", "", "$y = 2", "", "z"]
    assert [i for i, ch in enumerate(text) if ch in "\r\n\f"] == [
        i for i, ch in enumerate(out) if ch in "\r\n\f"
    ]


_PS_PARITY_SAMPLES = (
    "# only a comment\n",
    "$a = 1 # trailing\n",
    "<# one-line #> $b = 2\n",
    "  <# opens\n still in #> $c = 3\n<# x #> # then a comment\n",
    "$s = '<# not a block'\n$d = 4\n",
    "<# a #> <# b #> $e = 5\n<# unclosed\n$hidden = 6\n",
)


def test_powershell_view_makes_the_crypto_gates_decisions() -> None:
    """Parity: the verifier cannot import the gate (it runs bare in the vault), so it copies it.

    Every real ``.ps1`` and ``.psm1`` under ``scripts/``, plus edge cases, must keep exactly the
    code lines the gate's ``_powershell_code`` keeps.
    """
    from scripts.security import crypto_inventory_check as gate

    repo = Path(__file__).resolve().parents[1]
    real = gate.powershell_sources(repo / "scripts")
    assert len(real) >= 5, real  # an empty walk would prove nothing
    texts = [p.read_text(encoding="utf-8", errors="replace") for p in real]
    for text in (*texts, *_PS_PARITY_SAMPLES):
        mine = [ln.strip() for ln in scorecard_module._powershell_code_only(text).splitlines()]
        theirs = [ln.strip() for ln in gate._powershell_code(text)]
        assert [ln for ln in mine if ln] == theirs, text[:200]


def test_script_walk_matches_the_crypto_gates_walk() -> None:
    """Parity: the same roots, suffixes and pruned directories as the gate, less the IDE's tests."""
    from scripts.security import crypto_inventory_check as gate

    assert scorecard_module._SCRIPT_ROOTS == gate.NON_PYTHON_WALK_ROOTS
    assert scorecard_module._SCRIPT_SUFFIXES == gate.NON_PYTHON_SUFFIXES
    assert scorecard_module._SCRIPT_SKIP_DIRS == gate.NON_PYTHON_SKIP_DIRS
    assert scorecard_module._POWERSHELL_SUFFIXES == gate.POWERSHELL_SUFFIXES
    repo = Path(__file__).resolve().parents[1]
    theirs = {
        p.relative_to(repo).as_posix()
        for name in gate.NON_PYTHON_WALK_ROOTS
        for p in gate.non_python_sources(repo / name)
    }
    mine = {p.relative_to(repo).as_posix() for p in scorecard_module._script_sources(repo)}
    tests = {p for p in theirs if p.startswith("ide/src/test/")}
    assert tests and mine, (len(tests), len(mine))  # both sides read something
    assert mine == theirs - tests


def test_code_only_blanks_in_place_and_keeps_line_structure() -> None:
    src = (
        'a = rb"""x\ny"""  # c\nb = f"{q}lit{{"\nc = f"a}}{{b\\N{BULLET}"\n'
        'd = f"{x:\\N{BULLET}}"\nhashlib.md5(z)\n'
    )
    out = _code_only(src)
    assert len(out) == len(src)
    # A literal part runs to the next token's start. A doubled brace is blanked whole, though
    # tokenize reports that part's end one short, and a named escape at the end of a format spec
    # leaves the brace that closes the field, which is code.
    assert out.splitlines() == [
        'a = rb""" ',
        ' """     ',
        'b = f"{q}     "',
        'c = f"' + " " * 16 + '"',
        'd = f"{x:' + " " * 10 + '}"',
        "hashlib.md5(z)",
    ]


# --- fail closed, never skip ----------------------------------------------------------------------


def test_missing_scorecard_raises_rather_than_skipping(tmp_path: Path) -> None:
    """15.1.3 in one line: the guards skip when the document is absent, so green proves nothing."""
    with pytest.raises(ScorecardError, match="refusing to report a pass on a missing file"):
        load_scorecard(tmp_path / "absent.toml")


def test_missing_corpus_raises(tmp_path: Path) -> None:
    with pytest.raises(ScorecardError, match="cannot check completeness"):
        load_corpus(tmp_path / "absent.json")


def test_unknown_verdict_is_refused(tmp_path: Path) -> None:
    sc = _scorecard_file(
        tmp_path, '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "conditional-pass"\n'
    )
    with pytest.raises(ScorecardError, match="not one of"):
        load_scorecard(sc)


# --- end to end -----------------------------------------------------------------------------------


def test_verify_end_to_end_clean(tmp_path: Path) -> None:
    # Engine tree as a SIBLING of the record. `verify` itself now refuses a root that CONTAINS the
    # scorecard, so this fixture's old shape -- record and code in one directory -- is the wrong-tree
    # defect. It was accepted here for as long as the guard lived only in `main`.
    engine = tmp_path / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text("tls_cert_file = None\n", encoding="utf-8")
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(
        tmp_path,
        f"""
[scorecard]
asvs_version = "5.0.0"
corpus_sha256 = "{corpus_digest(corpus)}"

[[cell]]
id = "1.1.1"
level = 1
verdict = "pass"
last_verified = "2026-08-01"
reviewed_by = {{ reviewer = "fixture", ref = "unrecorded", date = "unrecorded" }}
[[cell.evidence]]
path = "messagefoundry/m.py"
line = 1
expect = "tls_cert_file"

[[cell]]
id = "1.1.2"
level = 2
verdict = "unverified"

[[cell]]
id = "2.1.1"
level = 3
verdict = "partial"
residual = "ships off"
reviewed_by = {{ reviewer = "fixture", ref = "unrecorded", date = "unrecorded" }}
[[cell.evidence]]
path = "messagefoundry/m.py"
line = 1
expect = "tls_cert_file"
""",
    )
    findings = verify(sc, corpus, engine)
    assert findings.ok, findings.problems


def test_render_leads_with_survey_progress_not_a_headline_score() -> None:
    """Phase 0: a count folding in not-yet-re-verified cells is not a measurement, so not the headline.

    The wording is asserted, not just the numbers, and that is deliberate. `unverified` measures
    RE-VERIFICATION DEBT: the earlier lineage graded these cells against the requirement verb as
    paraphrased in our own scorecards, because the ASVS 5.0.0 text was not held until 2026-07-31.
    Rendering them as "never examined" overstates the deficit and misdescribes the lineage, and the
    rendered page is where every downstream reader picks the phrase up.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01"),
        Cell(id="1.1.2", level=2, verdict="unverified"),
        Cell(
            id="2.1.1", level=3, verdict="partial", residual="ships off", last_verified="2026-08-01"
        ),
    ]
    out = render_current(cells, anchor_sha="deadbeef")
    assert (
        "**2 of 3 requirements have been verified against the pinned ASVS requirement text "
        "(66.7%).** 1 carry a verdict that has not been re-verified against it." in out
    )
    assert "There is deliberately no headline score here" in out
    assert "not re-verified against the requirement text — not a Pass" in out
    assert "never examined" not in out  # the overstatement must not come back
    assert "deadbeef" in out


def test_render_counts_a_needs_review_cell_as_read_not_as_unexamined() -> None:
    """Survey progress counts what was READ; `needs-review` was read and then parked on purpose.

    Latent from the day the renderer was written and invisible until the scorecard acquired its first
    `needs-review` cell: with none present, "decided" and "examined" are the same set, so nothing
    could distinguish them. The symptom was two numbers for one quantity on the page that IS the
    record — a survey line saying N have *not* been read, directly above a table whose `unverified`
    row said N-1.

    The assertion that matters is the LAST one: the two figures the page prints must agree, because a
    reader comparing them is the only thing that ever noticed.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-02"),
        Cell(id="1.1.2", level=2, verdict="unverified"),
        Cell(id="2.1.1", level=3, verdict="needs-review", last_verified="2026-08-02"),
    ]
    out = render_current(cells, anchor_sha="x")

    assert (
        "**2 of 3 requirements have been verified against the pinned ASVS requirement text "
        "(66.7%).** 1 carry a verdict that has not been re-verified against it." in out
    )
    # ...and it stays OUT of the verdict counts, which is why the two sets differ at all.
    assert "| Needs review | 1 |" in out
    assert "| **Unverified** | **1** |" in out


def test_render_heads_the_date_Last_verified_and_prints_the_reviewer_state() -> None:
    """BACKLOG #1889: the column headed "Reviewed" carried ``last_verified``, a date, not a reviewer.

    Absent and blank both read ``unrecorded``: the record cannot say whether a review happened. A
    recorded value is the structured table (BACKLOG #2168), printed pipe-escaped, because a label
    can hold a literal pipe.
    """
    structured = ReviewedBy(reviewer="Reviewer A | pass", ref="0123456789abcdef", date="2026-09-02")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="fail",
            last_verified="2026-09-01",
            residual="pattern a\\|b\nstill open",
        ),
        Cell(id="1.1.2", level=2, verdict="partial", last_verified="2026-09-02", reviewed_by="  "),
        Cell(id="2.1.1", level=3, verdict="partial", reviewed_by=structured),
    ]
    out = render_current(cells, anchor_sha="x")

    assert "| Cell | L | Verdict | Last verified | Reviewer | Residual |" in out
    assert "| Reviewed |" not in out
    assert "unreviewed" not in out
    rows = {
        line.split(" | ")[0]: line
        for line in out.splitlines()
        if line.startswith("| 1.") or line.startswith("| 2.")
    }
    assert "| 2026-09-01 | unrecorded |" in rows["| 1.1.1"]
    # The residual's own backslash is doubled, then its pipe escaped, and its newline collapsed.
    assert rows["| 1.1.1"].endswith("| pattern a\\\\\\|b still open |")
    assert "| 2026-09-02 | unrecorded (blank) |" in rows["| 1.1.2"]
    assert "| Reviewer A \\| pass, 012345678, 2026-09-02 |" in rows["| 2.1.1"]
    # Every row keeps the header's column count once escaped pipes are set aside.
    assert all(r.replace("\\|", "").count("|") == 7 for r in rows.values())


def test_render_flags_a_decided_verdict_carrying_no_verified_date_as_inherited() -> None:
    cells = [Cell(id="1.1.1", level=1, verdict="pass")]  # decided, but never dated
    out = render_current(cells, anchor_sha="x")
    assert "carry a decided verdict with no `last_verified` date" in out


# --- the one MUST in ASVS's assessment chapter ----------------------------------------------------


def test_na_without_a_rationale_is_refused(tmp_path: Path) -> None:
    """Recording the reason for non-applicability is the only 'must' ASVS 5.0 states."""
    sc = _scorecard_file(tmp_path, '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "na"\n')
    with pytest.raises(ScorecardError, match="requires a written rationale"):
        load_scorecard(sc)


def test_na_with_a_rationale_is_accepted(tmp_path: Path) -> None:
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "na"\nresidual = "no WebRTC surface"\n',
    )
    assert load_scorecard(sc)[0].verdict == "na"


def test_a_closed_cell_whose_verdict_still_matches_its_pin_loads(tmp_path: Path) -> None:
    """The green half. Without this, the red tests below could pass by refusing every closed cell."""
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "11.7.1"\nlevel = 3\nverdict = "na"\nresidual = "out of declared scope"\n'
        'decision_closed = true\ndecision_closed_verdict = "na"\n'
        'decision_closed_on = "2026-08-02"\ndecision_closed_by = "owner"\n',
    )
    assert load_scorecard(sc)[0].verdict == "na"


def test_rescoring_a_closed_cell_is_refused(tmp_path: Path) -> None:
    """The whole point: a survey cannot quietly re-grade a cell the owner closed.

    This was prose before it was a gate, and prose is not what stops a sweep — the cell this rule
    exists for moved FOUR times in eighteen days, each pass believing it was doing careful work. A
    rationale they could read was never the thing that stopped them.
    """
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "11.7.1"\nlevel = 3\nverdict = "fail"\nresidual = "re-graded by a sweep"\n'
        'decision_closed = true\ndecision_closed_verdict = "na"\n',
    )
    with pytest.raises(ScorecardError, match="CLOSED at"):
        load_scorecard(sc)


def test_a_closure_without_a_pinned_verdict_is_refused(tmp_path: Path) -> None:
    """A closure with nothing to compare against is a comment, not a control.

    The failure mode it forecloses: someone writes `decision_closed = true`, believes the cell is
    protected, and the checker has no way to tell a re-score from the original verdict.
    """
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "11.7.1"\nlevel = 3\nverdict = "na"\nresidual = "out of declared scope"\n'
        "decision_closed = true\n",
    )
    with pytest.raises(ScorecardError, match="the pin is what makes the closure checkable"):
        load_scorecard(sc)


def test_a_closed_cell_is_rendered_even_when_its_verdict_is_not_an_open_state() -> None:
    """The regression this exists for: a closure visible only while the verdict is open.

    11.7.1 was closed while it was a `fail`, so its stop text surfaced in the open-cells table — then
    the same ruling moved it to `na`, it dropped out of `open_states`, and the rendered record went
    silent about the one cell that had just been ruled on. Closure visibility must not depend on which
    verdict the cell happens to hold.
    """
    out = render_current(
        [
            Cell(
                id="11.7.1",
                level=3,
                verdict="na",
                residual="out of declared scope",
                decision_closed=True,
                decision_closed_on="2026-08-02",
                decision_closed_by="owner",
            )
        ],
        anchor_sha="x",
    )
    assert "Closed by owner decision" in out
    assert "| 11.7.1 | L3 | **na** | 2026-08-02 | owner |" in out


def test_the_closed_table_escapes_a_pipe_in_decision_closed_by() -> None:
    """A pipe in the By column split the row: the Closed table wrote the field raw (BACKLOG #2210)."""
    out = render_current(
        [
            Cell(
                id="11.7.1",
                level=3,
                verdict="na",
                residual="out of declared scope",
                decision_closed=True,
                decision_closed_on="2026-08-02",
                decision_closed_by="owner | via the Lander",
            )
        ],
        anchor_sha="x",
    )
    row = next(line for line in out.splitlines() if line.startswith("| 11.7.1 "))
    assert row == "| 11.7.1 | L3 | **na** | 2026-08-02 | owner \\| via the Lander |"
    assert row.replace("\\|", "").count("|") == 6


def test_render_escapes_but_never_cuts_a_closure_attribution_or_a_verified_date() -> None:
    """The Closed table's By column is the attribution itself, so it is escaped and never cut."""
    who = "owner ruling given in session " + "x" * 200
    out = render_current(
        [
            Cell(
                id="11.7.1",
                level=3,
                verdict="na",
                residual="out of declared scope",
                decision_closed=True,
                decision_closed_on="2026-08-02",
                decision_closed_by=who,
            ),
            Cell(id="1.1.1", level=1, verdict="fail", last_verified="2026-09-01 | re-read"),
        ],
        anchor_sha="x",
    )
    assert f"| {who} |" in out
    blank = render_current(
        [
            Cell(
                id="11.7.1",
                level=3,
                verdict="na",
                residual="out of declared scope",
                decision_closed=True,
                decision_closed_by="   ",
            )
        ],
        anchor_sha="x",
    )
    # A blank attribution prints blank, never as the owner: the reviewer gate treats it as nobody.
    assert "| 11.7.1 | L3 | **na** | — |  |" in blank
    row = next(line for line in out.splitlines() if line.startswith("| 1.1.1 "))
    assert "| 2026-09-01 \\| re-read |" in row
    assert row.replace("\\|", "").count("|") == 7


def test_md_cell_leaves_backslashes_inside_a_code_span_as_written() -> None:
    """Inside a code span markdown shows a backslash literally, so doubling it printed two."""
    assert _md_cell("pattern `a\\.b` fired", 80) == "pattern `a\\.b` fired"
    # Outside a span the doubling stays: a lone backslash there is an escape, not a character.
    assert _md_cell("a\\.b", 80) == "a\\\\.b"
    # A pipe still escapes inside a span; GFM splits the row on it otherwise.
    assert _md_cell("`a|b`", 80) == "`a\\|b`"
    # GFM drops only the backslash right before a pipe, so a span's own backslashes need no padding.
    out = _md_cell("`a\\|b` and ``c\\\\|d``", 80)
    assert out == "`a\\\\|b` and ``c\\\\\\|d``"
    # An unclosed backtick is not a span, so its text is escaped like any other.
    assert _md_cell("`a\\.b", 80) == "`a\\\\.b"


def test_the_closed_section_is_absent_when_no_cell_is_closed() -> None:
    """Negative control on REACH: the heading must not appear for a scorecard with no closures."""
    out = render_current([Cell(id="1.1.1", level=1, verdict="pass")], anchor_sha="x")
    assert "Closed by owner decision" not in out


def test_an_unclosed_cell_is_unaffected_by_the_closure_rule(tmp_path: Path) -> None:
    """Negative control on the rule's REACH: it must not police cells that never opted in."""
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "fail"\nresidual = "no control"\n',
    )
    assert load_scorecard(sc)[0].verdict == "fail"


def test_needs_review_is_a_valid_verdict(tmp_path: Path) -> None:
    """Parking a contested cell beats forcing a premature verdict — that is what flip-flops."""
    sc = _scorecard_file(tmp_path, '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "needs-review"\n')
    assert load_scorecard(sc)[0].verdict == "needs-review"


# --- pinning: ids re-point across ASVS versions ----------------------------------------------------


def test_pinning_requires_a_declared_asvs_version(tmp_path: Path) -> None:
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(tmp_path, f'[scorecard]\ncorpus_sha256 = "{corpus_digest(corpus)}"\n')
    assert any("asvs_version is missing" in p for p in check_pinning(sc, corpus))


def test_pinning_catches_a_corpus_that_changed_underneath_the_scorecard(tmp_path: Path) -> None:
    """bare 1.2.5 is Architecture in 4.0.3 and Encoding in 5.0.0 — a moved corpus re-points ids."""
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(tmp_path, '[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "0" \n')
    assert any("corpus digest mismatch" in p for p in check_pinning(sc, corpus))


def test_pinning_passes_when_version_and_digest_are_declared(tmp_path: Path) -> None:
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(
        tmp_path,
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n',
    )
    assert check_pinning(sc, corpus) == []


def test_pinning_refuses_an_abbreviated_anchor_sha(tmp_path: Path) -> None:
    """actions/checkout resolves a short ref as a BRANCH OR TAG name, so an abbreviated anchor fails
    with "A branch or tag with the name ... could not be found" -- a gate failing for a reason with
    nothing to do with what it measures. Caught in CI twice before it was refused here."""
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(
        tmp_path,
        '[scorecard]\nasvs_version = "5.0.0"\nanchor_commit = "8f01cef8"\n'
        f'corpus_sha256 = "{corpus_digest(corpus)}"\n',
    )
    assert any("must be a FULL 40-character SHA" in p for p in check_pinning(sc, corpus))


def test_pinning_accepts_a_full_anchor_sha(tmp_path: Path) -> None:
    corpus = _corpus_file(tmp_path)
    sc = _scorecard_file(
        tmp_path,
        '[scorecard]\nasvs_version = "5.0.0"\n'
        'anchor_commit = "28d186b5d85b10c8e0ce3fc35adc01b7269bcb28"\n'
        f'corpus_sha256 = "{corpus_digest(corpus)}"\n',
    )
    assert check_pinning(sc, corpus) == []


def test_load_refuses_an_absence_claim_with_no_mutation(tmp_path: Path) -> None:
    """Authored, never inferred: a mutation derived from its pattern would pass by construction."""
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "fail"\n'
        '  [[cell.absence]]\n  pattern = "clamd"\n'
        '  positive_control = "ScanRejected"\n',
    )
    with pytest.raises(ScorecardError, match="has no `mutation`"):
        load_scorecard(sc)


def test_the_module_does_not_contaminate_the_corpus_it_scans() -> None:
    """scorecard.py lives INSIDE the corpus that absence patterns are searched over.

    A literal code example in this module therefore becomes a real corpus hit. The first draft of
    the `mutation` guidance carried one, and it broke two live absence claims (5.2.5, 5.3.3) the
    moment they were backfilled -- the documentation OF a check contaminated the check.

    This is an INSTANCE lock, not a class lock. It pins the one literal that has actually bitten;
    the general rule -- write examples in escaped-regex form, which cannot self-match -- is stated
    in the Absence docstring and is not mechanically enforceable.
    """
    import scripts.asvs.scorecard as mod

    src = Path(mod.__file__).read_text(encoding="utf-8")
    for literal in (".extractall(", "unpack_archive("):
        assert literal not in src, (
            f"scorecard.py contains the literal {literal!r}. This module is inside the scanned "
            "corpus, so that literal is a corpus hit and will read as FALSE for any absence claim "
            "excluding it. Write the example in escaped-regex form instead."
        )


def test_anchor_is_rejected_as_AMBIGUOUS_when_the_token_is_not_unique(tmp_path: Path) -> None:
    """A token occurring many times resolves from almost anywhere, so it certifies nothing.

    Measured on the real scorecard: 46 of 292 anchors (15%) had a non-unique token, and the worst
    occurred 101 times in one file -- meaning ANY line number in that file landed within the window.
    Those were not anchors at risk of going hollow; they were already hollow, and passing.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "await conn.rollback()" + chr(10) + "x = 1" + chr(10) + "await conn.rollback()" + chr(10),
        encoding="utf-8",
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 1, "await conn.rollback()"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok and "AMBIGUOUS" in f.problems[0] and "occurs 2 times" in f.problems[0]


def test_anchor_holds_when_the_token_is_unique(tmp_path: Path) -> None:
    """The uniqueness rule must not reject a legitimate anchor -- proved alongside its negative."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "a" + chr(10) + "tls_cert_file = None" + chr(10) + "b" + chr(10), encoding="utf-8"
    )
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 2, "tls_cert_file"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok and f.checked_anchors == 1


def test_completeness_catches_a_decided_verdict_with_no_evidence_at_all() -> None:
    """The gate could only validate evidence that EXISTED, never assert that it must.

    check_anchors iterates the anchors a cell has, so a cell with none is skipped and fails nothing.
    Measured when this landed: 14 of 59 decided cells carried zero anchors and zero absence claims --
    verdicts inherited from the prose lineage that were reached but never anchored. That is precisely
    the guess-wearing-a-verdict conflation this tool exists to prevent.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", evidence=(Anchor("m.py", 1, "x"),)),
        Cell(id="1.1.2", level=2, verdict="partial"),  # no anchor, no absence
        Cell(id="2.1.1", level=3, verdict="unverified"),  # unverified needs none
    ]
    problems = check_completeness(cells, CORPUS)
    hit = [p for p in problems if "carry NO anchor" in p]
    assert len(hit) == 1, problems
    assert "1.1.2" in hit[0] and "1.1.1" not in hit[0] and "2.1.1" not in hit[0]


def test_completeness_accepts_a_decided_cell_evidenced_only_by_an_absence_claim() -> None:
    """A `fail` is often proved by absence, not presence -- the rule must not demand a presence anchor."""
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", evidence=(Anchor("m.py", 1, "x"),)),
        Cell(
            id="1.1.2",
            level=2,
            verdict="fail",
            absence=(Absence("clamd", "ScanRejected", "import clamd"),),
        ),
        Cell(id="2.1.1", level=3, verdict="unverified"),
    ]
    assert not [p for p in check_completeness(cells, CORPUS) if "carry NO anchor" in p]


# --- --prove-absences: a mutation that matches is not a mutation that BITES (#1006) ---------------
#
# check_absences proves a mutation's pattern fires on it; it never applies the mutation. So a
# well-formed reintroduction that would change nothing observable passes every check. prove_absences
# closes that hole by EXECUTING the claim: mutate a scratch copy, run the named observable, require it
# to go red -- and fail closed on any exit code that is not an honest test failure. Every fixture tree
# lives in tmp_path (never in the scanned packages), and the mutation is applied only to a scratch
# copy in a system TemporaryDirectory, so nothing here touches the committed corpus or tmp_path.

_SCANNER = "def scan(p):\n    return 'clean'\n"
_OBS_TEST = "from scanner import scan\n\n\ndef test_clean():\n    assert scan('x') == 'clean'\n"


def _module(tmp_path: Path, name: str, body: str) -> Path:
    """Write a code module fixture into tmp_path (the code the reintroduction lands in)."""
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


def _obs_test(tmp_path: Path, name: str, body: str) -> Path:
    """Write an observable pytest module fixture into tmp_path."""
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


def _live_claim(mutation: str, mutation_path: str, observable: str) -> Cell:
    # pattern/positive_control are irrelevant to prove_absences (they drive check_absences); supply
    # harmless values so the required fields are present.
    return Cell(
        id="1.1.1",
        level=1,
        verdict="fail",
        absence=(
            Absence(
                pattern="x",
                positive_control="y",
                mutation=mutation,
                mutation_path=mutation_path,
                observable=observable,
            ),
        ),
    )


def test_prove_absences_proves_a_claim_when_the_mutation_reddens_its_observable(
    tmp_path: Path,
) -> None:
    """The positive half: a mutation that shadows `scan` reddens the observable, so the claim BITES.

    Falsified by making `_apply_mutation` a no-op: the observable stays green, the mode reports
    UNPROVEN, and the `.ok`/`proved_absences == 1` assertions go RED. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'def scan(p): return "infected"', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert findings.ok, findings.problems
    assert findings.proved_absences == 1


def test_prove_absences_fails_when_the_mutation_reddens_nothing(tmp_path: Path) -> None:
    """The negative control the brief requires: a mutation to a file the observable never imports
    reddens nothing, so the claim is UNPROVEN and the mode FAILS.

    Falsified by making the mode accept a mutated exit==0 as a pass (dropping the exit==1
    requirement): the non-biting claim then reports ok, and `not findings.ok` goes RED -- proving the
    mode can actually fail. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _module(
        tmp_path, "unrelated.py", "VALUE = 1\n"
    )  # exists, but the observable does not import it
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'def scan(p): return "infected"', "unrelated.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("UNPROVEN" in p for p in findings.problems), findings.problems
    assert findings.proved_absences == 0


def test_prove_absences_fails_closed_when_the_observable_is_already_red(tmp_path: Path) -> None:
    """An observable that fails on the pristine tree cannot attribute its red to the mutation.

    Falsified by removing the baseline-green check: the already-red observable stays red under the
    mutation, is miscounted as `proved`, and this test's `not findings.ok` goes RED. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(
        tmp_path,
        "test_scanner.py",
        "from scanner import scan\n\n\ndef test_clean():\n    assert scan('x') == 'DIFFERENT'\n",
    )
    claim = _live_claim(
        'def scan(p): return "infected"', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "baseline" in p for p in findings.problems), findings.problems
    assert findings.proved_absences == 0


def test_prove_absences_fails_closed_when_the_mutation_errors_instead_of_failing(
    tmp_path: Path,
) -> None:
    """A mutation that breaks IMPORT of the observable's module errors at collection (pytest exit 4),
    not a test failure (exit 1). A collection/usage error must NEVER count as the control biting --
    otherwise a typo'd node or an import-breaking mutation rebuilds the exact vacuity being fixed.

    Falsified by changing the mutated-run requirement from `exit == 1` to `exit != 0`: the exit-4
    collection error then masquerades as `proved`, and this test's `not findings.ok` goes RED.
    Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    # Appended at module level, this raises when `scanner` is imported -> collection error, not a
    # failing assertion.
    claim = _live_claim(
        'raise RuntimeError("reintroduced")', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "errored" in p for p in findings.problems), findings.problems
    assert findings.proved_absences == 0


def test_prove_absences_static_backstop_flags_a_raise_into_a_swallowing_file(
    tmp_path: Path,
) -> None:
    """With no observable, the static backstop flags a `raise` landing in a file whose try/except
    swallows (bare/Exception, log-only body). A screen, not a proof -- but it fails the mode.

    Falsified by forcing `_landing_swallows` to return False: the swallow is not flagged, `findings.ok`
    becomes True, and this test's `not findings.ok` goes RED. Restored.
    """
    _module(
        tmp_path,
        "caller.py",
        "import logging\n\nlog = logging.getLogger(__name__)\n\n\n"
        "def reconcile():\n    try:\n        work()\n    except Exception:\n"
        "        log.exception('reconcile failed')\n",
    )
    claim = Cell(
        id="13.3.4",
        level=3,
        verdict="fail",
        absence=(
            Absence(
                pattern="x",
                positive_control="y",
                mutation='raise RuntimeError("reintroduced")',
                mutation_path="caller.py",
                observable="",  # no observable -> static backstop
            ),
        ),
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("SUSPECT" in p and "swallow" in p for p in findings.problems), findings.problems
    assert findings.static_screened == 1


def test_prove_absences_static_backstop_passes_a_non_swallowing_file(tmp_path: Path) -> None:
    """REACH control: the static backstop must NOT flag a `raise` into a handler that re-raises --
    proving the heuristic reads the handler body, not merely the presence of a try/except.

    Falsified by forcing `_landing_swallows` to return True: the re-raising file is flagged, and this
    test's `assert findings.ok` goes RED. Restored.
    """
    _module(
        tmp_path,
        "plain.py",
        "def reconcile():\n    try:\n        work()\n    except Exception:\n        raise\n",
    )
    claim = Cell(
        id="13.3.4",
        level=3,
        verdict="fail",
        absence=(
            Absence(
                pattern="x",
                positive_control="y",
                mutation='raise RuntimeError("reintroduced")',
                mutation_path="plain.py",
                observable="",
            ),
        ),
    )
    findings = prove_absences([claim], tmp_path)
    assert findings.ok, findings.problems
    assert findings.static_screened == 1
    assert not any("SUSPECT" in p for p in findings.problems)


def test_prove_absences_leaves_the_root_tree_untouched(tmp_path: Path) -> None:
    """The mode must run OUT of the tracked tree: mutation lands only on the scratch copy.

    Falsified by pointing `_apply_mutation` at `root` instead of the scratch copy: root's scanner.py
    changes, `after == before` goes RED (and the claim also drops to UNPROVEN). Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    before = {p: p.read_bytes() for p in sorted(tmp_path.rglob("*")) if p.is_file()}
    claim = _live_claim(
        'def scan(p): return "infected"', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert findings.proved_absences == 1, findings.problems
    after = {p: p.read_bytes() for p in sorted(tmp_path.rglob("*")) if p.is_file()}
    assert after == before


def test_load_reads_optional_mutation_path_and_observable_and_omitting_them_still_loads(
    tmp_path: Path,
) -> None:
    """Round-trip: the two new fields load when present, and OMITTING them still loads (vault-safety --
    the ~81 existing absence claims carry neither and must stay loadable).

    Falsified by dropping the `.get` wiring in load_scorecard (hardcoding ``mutation_path=""``): half
    (a) then reads "" and its assertion goes RED, while half (b) stays green -- proving the round-trip
    is actually asserted. Restored.
    """
    with_fields = tmp_path / "with.toml"
    with_fields.write_text(
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "fail"\n'
        "  [[cell.absence]]\n"
        '  pattern = "clamd"\n'
        '  positive_control = "ScanRejected"\n'
        '  mutation = "import clamd"\n'
        '  mutation_path = "messagefoundry/scan.py"\n'
        '  observable = "tests/test_scan.py::test_rejects"\n',
        encoding="utf-8",
    )
    a = load_scorecard(with_fields)[0].absence[0]
    assert a.mutation_path == "messagefoundry/scan.py"
    assert a.observable == "tests/test_scan.py::test_rejects"

    without_fields = tmp_path / "without.toml"
    without_fields.write_text(
        '[[cell]]\nid = "1.1.2"\nlevel = 2\nverdict = "fail"\n'
        "  [[cell.absence]]\n"
        '  pattern = "clamd"\n'
        '  positive_control = "ScanRejected"\n'
        '  mutation = "import clamd"\n',
        encoding="utf-8",
    )
    b = load_scorecard(without_fields)[0].absence[0]
    assert b.mutation_path == "" and b.observable == ""


def test_prove_absences_refuses_a_mutation_path_that_escapes_the_scratch_tree(
    tmp_path: Path,
) -> None:
    """`mutation_path` is authored data. An absolute path or a `..` escape would let the mutation land
    OUTSIDE the scratch copy (defeating the 'never touches root' guarantee), so the mode refuses it as
    a PROVE-ERROR before applying anything -- it never counts as a proof.

    Falsified by making `_is_within_tree` return True unconditionally: the `..` path is no longer
    refused, the run falls through to the is_file probe with a different message, and this test's
    `any("repo-relative" in p ...)` assertion goes RED. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'def scan(p): return "infected"',
        "../escape.py",  # a `..` that would climb out of the scratch copy
        "test_scanner.py::test_clean",
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "repo-relative" in p for p in findings.problems), (
        findings.problems
    )
    assert findings.proved_absences == 0


# --- pre-flight screens: a red observable is not a proof unless the MUTATION is what reddened it ---
#
# Application is append-based, so a reintroduction bites by redefinition shadowing. Two mutations that
# shadow nothing semantic still redden the observable at exit 1 -- indistinguishable from a surgical
# proof to every check that existed before these screens. Both holes were MEASURED with the screen
# neutered, and both reported `proved=1, problems=0`: a clean green false proof.


def test_prove_absences_refuses_a_mutation_whose_signature_does_not_match_the_symbol(
    tmp_path: Path,
) -> None:
    """A wrong-arity reintroduction raises TypeError at every call site. Every test touching the
    symbol fails, exit 1, and the claim would be counted as PROVED -- having demonstrated that calling
    a function with the wrong number of arguments breaks it, which is true of every function in the
    repository and is evidence about no control at all.

    This is not a hypothetical shape: the mutation is authored in a TOML file in a DIFFERENT
    REPOSITORY from the signature it copies, and nothing keeps the two in step.

    Falsified by making `_screen_mutation` return True unconditionally (the pre-change behaviour):
    `proved_absences` becomes 1 and `problems` empty, so `not findings.ok` and the
    `proved_absences == 0` assertion both go RED. Measured, not reasoned. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'def scan():\n    return "infected"',  # real symbol is scan(p)
        "scanner.py",
        "test_scanner.py::test_clean",
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "different signature" in p for p in findings.problems), (
        findings.problems
    )
    assert findings.proved_absences == 0


def test_prove_absences_refuses_a_mutation_that_is_not_valid_python(tmp_path: Path) -> None:
    """Appending invalid Python breaks IMPORT of the target rather than reintroducing anything.

    When the observable imports at module scope pytest reports a collection error (exit 2) and the
    shipped fail-closed branch already catches it. This fixture imports INSIDE the test body, where
    the same breakage surfaces as an ordinary test failure at exit 1 -- and was counted as a proof.
    That difference is the whole reason the screen is static rather than left to exit codes.

    Falsified by making `_screen_mutation` return True unconditionally: `proved_absences` becomes 1
    with no problems recorded. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(
        tmp_path,
        "test_scanner.py",
        "def test_clean():\n    from scanner import scan\n\n    assert scan('x') == 'clean'\n",
    )
    claim = _live_claim(
        'def scan(p) return "infected"',  # missing colon
        "scanner.py",
        "test_scanner.py::test_clean",
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "not valid Python" in p for p in findings.problems), (
        findings.problems
    )
    assert findings.proved_absences == 0


def test_the_screens_do_not_refuse_an_honest_claim(tmp_path: Path) -> None:
    """The negative control the two tests above need. A screen that refused everything would satisfy
    both of them while destroying the mode, and neither would notice.

    A matching signature and valid Python must still prove. Falsified by making `_screen_mutation`
    return False unconditionally: this goes RED while both refusal tests stay green.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'def scan(p):\n    return "infected"', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert findings.ok, findings.problems
    assert findings.proved_absences == 1


def test_signature_compares_names_not_only_counts() -> None:
    """A parameter RENAME breaks every keyword call, the same wrecking-ball failure as a wrong count
    and invisible to an arity-only comparison. Defaults are compared by COUNT, never by value: a
    mutation legitimately changes what a default IS, which can be the entire reintroduction.

    Falsified by reducing `_signature` to argument counts: the rename pair compares EQUAL and the
    first assertion goes RED, while the default-value pair stays equal either way.
    """

    assert _sig("def f(path): ...") != _sig("def f(p): ...")
    assert _sig("def f(a, *, b): ...") != _sig("def f(a, b): ...")
    assert _sig("def f(a, timeout=1): ...") == _sig("def f(a, timeout=999): ...")


def _sig(src: str) -> tuple[object, ...]:
    fn = ast.parse(src).body[0]
    assert isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
    return _signature(fn)


def test_signature_tells_async_from_sync() -> None:
    """Swapping ``async def`` for ``def`` (or back) keeps every parameter and still breaks every call
    site: an awaiting caller gets a non-awaitable, a plain caller gets a coroutine it never runs. Either
    way the observable reddens for the swap, not for the reintroduction.

    Falsified by dropping the async flag from `_signature`: the pair compares EQUAL. BACKLOG #5590.
    """
    assert _sig("async def f(a): ...") != _sig("def f(a): ...")
    assert _sig("async def f(a): ...") == _sig("async def f(a): return 1")


def test_signature_tells_which_keyword_only_parameter_has_the_default() -> None:
    """Moving a keyword-only default from one parameter to another keeps the COUNT and the names, and
    makes a call that omitted the formerly-defaulted one raise TypeError.

    Falsified by comparing keyword-only defaults by count again: the first pair compares EQUAL.
    BACKLOG #5590.
    """
    assert _sig("def f(*, a=1, b): ...") != _sig("def f(*, a, b=1): ...")
    assert _sig("def f(*, a, b=1): ...") == _sig("def f(*, a, b=2): ...")


_STATEFUL_OBS_TEST = (
    "from pathlib import Path\n\nfrom scanner import scan\n\n\n"
    "def test_clean():\n"
    "    marker = Path(__file__).parent / {marker!r}\n"
    "    assert not marker.exists()\n"
    "    {write}\n"
    "    assert scan('x') == 'clean'\n"
)


@pytest.mark.parametrize(
    ("marker", "write"),
    [
        ("ran.txt", "marker.write_text('1', encoding='utf-8')"),
        ("ran_dir", "marker.mkdir()"),
        (
            "__pycache__/ran.txt",
            "marker.parent.mkdir(exist_ok=True); marker.write_text('1', encoding='utf-8')",
        ),
    ],
    ids=["file", "directory", "file-under-pycache"],
)
def test_prove_absences_rebuilds_the_tree_a_baseline_run_wrote_into(
    tmp_path: Path, marker: str, write: str
) -> None:
    """An observable that fails once something it wrote exists is green on the baseline and red on
    a mutated run in the same tree, whatever the mutation does. On main the mutated run used the
    tree the baseline wrote into, so a mutation that changes nothing was counted as a proof; the
    directory and ``__pycache__`` forms were not seen at all. BACKLOG #5590, the dirty-scratch half.

    The tree is rebuilt before the mutated run, so the do-nothing mutation is UNPROVEN, and a
    mutation that does bite is still proved in the rebuilt tree."""
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _STATEFUL_OBS_TEST.format(marker=marker, write=write))
    node = "test_scanner.py::test_clean"
    idle = _live_claim("def scan(p):\n    return 'clean'", "scanner.py", node)
    findings = prove_absences([idle], tmp_path)
    assert findings.proved_absences == 0
    assert any("UNPROVEN" in p for p in findings.problems), findings.problems
    assert any("baseline run" in a and "rebuilt" in a for a in findings.advisories), (
        findings.advisories
    )
    assert not (tmp_path / marker).exists()  # the run never touches the root
    biting = _live_claim("def scan(p):\n    return 'dirty'", "scanner.py", node)
    assert prove_absences([biting], tmp_path).proved_absences == 1


def test_prove_absences_refuses_an_async_swap(tmp_path: Path) -> None:
    """End to end: a mutation that redefines the symbol as ``async def`` with the same parameters makes
    the observable red because `scan` now returns a coroutine, and was counted as a proof.

    Falsified by dropping the async flag from `_signature`: `proved_absences` becomes 1. BACKLOG #5590.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    claim = _live_claim(
        'async def scan(p):\n    return "clean"', "scanner.py", "test_scanner.py::test_clean"
    )
    findings = prove_absences([claim], tmp_path)
    assert not findings.ok
    assert any("PROVE-ERROR" in p and "different signature" in p for p in findings.problems), (
        findings.problems
    )
    assert findings.proved_absences == 0


# --- BACKLOG #5590 item 79: generator, decorator and nested swaps ----------------------------------
#
# The pre-change screen compared module-level functions only, and its signature carried neither a
# generator flag nor decorators. So most "refuses" tests below are red on it; where one is green on
# it, its docstring says so. Each "accepts" test is green on it, and pins a shape an earlier attempt
# at this item, or a review of this one, found wrongly refused.


def _screen(mutation: str, target_source: str, tmp_path: Path) -> list[str]:
    """The problems `_screen_mutation` records for `mutation` appended to `target_source`."""
    target = tmp_path / "target.py"
    target.write_text(target_source, encoding="utf-8")
    claim = _live_claim(mutation, "target.py", "test_target.py::test_x").absence[0]
    findings = Findings()
    passed = scorecard_module._screen_mutation(claim, "1.1.1", target, findings)
    assert passed is (not findings.problems)
    return findings.problems


def _refused(mutation: str, target_source: str, tmp_path: Path) -> bool:
    return any("PROVE-ERROR" in p for p in _screen(mutation, target_source, tmp_path))


def test_signature_tells_a_generator_from_a_function() -> None:
    """A function that now yields keeps every parameter and hands each caller a generator object in
    place of its value. A ``yield`` in a NESTED function's body is that function's, not the outer's.
    """
    assert _sig("def f(a):\n    return a") != _sig("def f(a):\n    yield a")
    assert _sig("def f(a):\n    return a") != _sig("def f(a):\n    yield from a")
    assert _sig("async def f(a):\n    return a") != _sig("async def f(a):\n    yield a")
    assert _sig("def f(a):\n    return a") == _sig(
        "def f(a):\n    def g():\n        yield a\n    return g"
    )


def test_signature_counts_a_yield_in_a_nested_defs_default_for_the_outer() -> None:
    """A nested function's defaults and decorators run in the enclosing function, so a ``yield``
    there makes the enclosing one a generator."""
    assert _sig("def f():\n    def g(x=(yield)):\n        pass\n    return g") != _sig(
        "def f():\n    def g(x=None):\n        pass\n    return g"
    )


def test_prove_absences_screen_refuses_a_generator_swap(tmp_path: Path) -> None:
    assert _refused("def f(a):\n    yield a\n", "def f(a):\n    return a\n", tmp_path)
    assert not _refused("def f(a):\n    return 2\n", "def f(a):\n    return a\n", tmp_path)


def test_prove_absences_screen_refuses_dropping_a_bare_functools_cache(tmp_path: Path) -> None:
    target = "from functools import cache\n\n@cache\ndef f(a): ...\n"
    assert _refused("def f(a):\n    return 1\n", target, tmp_path)
    assert not _refused("@cache\ndef f(a):\n    return 1\n", target, tmp_path)


def test_prove_absences_screen_refuses_dropping_an_aliased_module_cache(tmp_path: Path) -> None:
    target = "import functools as ft\n\n@ft.cache\ndef f(a): ...\n"
    assert _refused("def f(a):\n    return 1\n", target, tmp_path)
    # The same decorator spelled another way is the same decorator.
    assert not _refused(
        "from functools import cache\n\n@cache\ndef f(a):\n    return 1\n", target, tmp_path
    )


def test_prove_absences_screen_refuses_adding_a_property(tmp_path: Path) -> None:
    target = "class C:\n    def m(self): ...\n"
    assert _refused("class C(C):\n    @property\n    def m(self): ...\n", target, tmp_path)
    assert not _refused("class C(C):\n    def m(self):\n        return 1\n", target, tmp_path)


def test_prove_absences_screen_refuses_an_overload_stub_over_a_live_def(tmp_path: Path) -> None:
    target = "from typing import overload\n\ndef get(key, default=None): ...\n"
    assert _refused("@overload\ndef get(key, default=None): ...\n", target, tmp_path)


def test_prove_absences_screen_refuses_a_def_class_swap(tmp_path: Path) -> None:
    assert _refused("class scan: ...\n", "def scan(p): ...\n", tmp_path)
    assert _refused("def Scanner(p): ...\n", "class Scanner:\n    pass\n", tmp_path)


def test_prove_absences_screen_refuses_a_reshaped_method_in_a_redefined_class(
    tmp_path: Path,
) -> None:
    target = (
        "class Scanner:\n    def scan(self, p): ...\n\n"
        "    class Inner:\n        def go(self, x): ...\n"
    )
    assert _refused("class Scanner(Scanner):\n    def scan(self): ...\n", target, tmp_path)
    assert _refused(
        "class Scanner:\n    class Inner:\n        def go(self): ...\n", target, tmp_path
    )
    assert not _refused(
        "class Scanner(Scanner):\n    def scan(self, p):\n        return 1\n", target, tmp_path
    )


def test_prove_absences_screen_refuses_a_mutation_wrapped_in_try(tmp_path: Path) -> None:
    target = "def scan(p):\n    return 'clean'\n"
    wrapped = "try:\n    def scan():\n        return 'infected'\nexcept Exception:\n    pass\n"
    assert _refused(wrapped, target, tmp_path)
    honest = "try:\n    def scan(p):\n        return 'infected'\nexcept Exception:\n    pass\n"
    assert not _refused(honest, target, tmp_path)


def test_prove_absences_screen_refuses_the_dead_stub_under_not_type_checking(
    tmp_path: Path,
) -> None:
    target = "if not TYPE_CHECKING:\n    def f(x, y=None): ...\nelse:\n    def f(x): ...\n"
    assert _refused("def f(x): ...\n", target, tmp_path)
    assert not _refused("def f(x, y=None): ...\n", target, tmp_path)


def test_prove_absences_screen_refuses_a_copy_of_a_shadowed_def(tmp_path: Path) -> None:
    """A later ``def`` replaces an earlier one, so a mutation copied from the shadowed one breaks
    every call the live one takes. An earlier attempt let it pass by matching any definition.

    The module-level pair is green on the pre-change screen, which compared the last module-level
    def; the pairs under ``if`` and in a class body are read only by the second check."""
    target = "def f(a): ...\ndef f(a, b): ...\n"
    assert _refused("def f(a): ...\n", target, tmp_path)
    assert not _refused("def f(a, b): ...\n", target, tmp_path)
    guarded = "if X:\n    def f(a): ...\n    def f(a, b): ...\n"
    assert _refused("def f(a): ...\n", guarded, tmp_path)
    member = "class C:\n    def m(self, a): ...\n    def m(self, a, b): ...\n"
    assert _refused("class C(C):\n    def m(self, a): ...\n", member, tmp_path)
    assert not _refused("class C(C):\n    def m(self, a, b): ...\n", member, tmp_path)


def test_prove_absences_screen_accepts_an_override_of_one_inherited_accessor(
    tmp_path: Path,
) -> None:
    """``@C.x.setter`` in a subclass builds a property on the inherited one, so callers of ``obj.x``
    and ``obj.x = v`` see the same shape. Found refused by review of this item."""
    prop = "class C:\n    @property\n    def x(self): ...\n    @x.setter\n    def x(self, v): ...\n"
    setter = "class C(C):\n    @C.x.setter\n    def x(self, v):\n        self._x = v\n"
    assert _screen(setter, prop, tmp_path) == []
    getter = "class C(C):\n    @C.x.getter\n    def x(self):\n        return 2\n"
    assert _screen(getter, prop, tmp_path) == []


def _accessor_refused(mutation: str, target_source: str, tmp_path: Path) -> bool:
    return any("as an accessor of" in p for p in _screen(mutation, target_source, tmp_path))


def test_prove_absences_screen_refuses_an_accessor_of_a_binding_that_is_not_a_property(
    tmp_path: Path,
) -> None:
    """``@C.x.setter`` where the live ``C.x`` is a plain method reads ``setter`` from something
    with none, so building the class raises before any call runs. Accepted on main,
    which took any ``@C.x.setter`` as an accessor, as PR 3144 finding 2 found. BACKLOG #5590.

    The refusal does not rest on the signature or on a live definition to compare: it holds for a
    same-signature getter, for a later def that shadows the accessor, for a live class with no
    such member, and for a bare ``@x.getter`` over a plain def in the mutation's own class body."""
    plain = "class C:\n    def x(self): ...\n"
    setter = "class C(C):\n    @C.x.setter\n    def x(self, v): ...\n"
    problems = _screen(setter, plain, tmp_path)
    assert len(problems) == 1 and "as an accessor of C.x" in problems[0], problems
    assert _accessor_refused(
        "class C(C):\n    @C.x.getter\n    def x(self): ...\n", plain, tmp_path
    )
    nested = "class C:\n    class x:\n        pass\n"
    assert _refused(  # a nested class is not read as either, so it is compared as a class
        "class C(C):\n    @C.x.deleter\n    def x(self): ...\n", nested, tmp_path
    )
    shadowed = "class C(C):\n    @C.x.setter\n    def x(self, v): ...\n    def x(self): ...\n"
    assert _accessor_refused(shadowed, plain, tmp_path)
    memberless = plain + "\nclass D(C):\n    pass\n"
    assert _accessor_refused(
        "class D(D):\n    @C.x.setter\n    def x(self, v): ...\n", memberless, tmp_path
    )
    bare = "class C(C):\n    def x(self): ...\n    @x.getter\n    def x(self): ...\n"
    assert _accessor_refused(bare, plain, tmp_path)


def test_prove_absences_screen_reads_an_inherited_accessor_as_binding_a_property(
    tmp_path: Path,
) -> None:
    """``@B.x.setter`` binds a property built on ``B.x``. Over a live property that is the same
    shape, and is accepted, as on main. Over a live plain method it makes ``obj.x()`` call what
    ``obj.x`` now returns, and is refused, where main compared nothing for it."""
    base = "class B:\n    @property\n    def x(self): ...\n\n"
    override = "class C(C):\n    @B.x.setter\n    def x(self, v): ...\n"
    assert (
        _screen(override, base + "class C(B):\n    @property\n    def x(self): ...\n", tmp_path)
        == []
    )
    assert _screen(override, base + "class C(B):\n    pass\n", tmp_path) == []
    problems = _screen(override, base + "class C(B):\n    def x(self): ...\n", tmp_path)
    assert len(problems) == 1 and "binds a property where" in problems[0], problems
    # A live inherited accessor still accepts a property over it, and refuses a plain method.
    live = base + "class C(B):\n    @B.x.setter\n    def x(self, v): ...\n"
    assert _screen("class C(C):\n    @property\n    def x(self): ...\n", live, tmp_path) == []
    assert _refused("class C(C):\n    def x(self): ...\n", live, tmp_path)


_ACCESSOR_BASE = "class B:\n    @property\n    def x(self):\n        return 1\n\n\n"
_ACCESSOR_SETTER = "    @B.x.setter\n    def x(self, v):\n        pass\n"


@pytest.mark.parametrize(
    "getter",
    ["    @property\n    def x(self):\n        return 1\n", "    def x(self):\n        return 1\n"],
    ids=["property-getter", "plain-def"],
)
def test_prove_absences_compares_the_getter_an_inherited_accessor_replaces(
    tmp_path: Path, getter: str
) -> None:
    """End to end: a live ``class C(B)`` binds ``x`` and then ``@B.x.setter def x``, and the
    mutation redefines ``x`` as a property whose getter plain attribute access cannot call, so the
    observable goes red on the TypeError, not on a reintroduction. The screen before BACKLOG #5590's
    accessor change read the accessor as binding nothing, compared the mutation with the def before
    it, and refused it. Reading the accessor as replacing that def, compared only by whether each
    binds a property, recorded a proof for both forms of that def, as the Lander's hold on PR 3458
    found."""
    _module(tmp_path, "props.py", _ACCESSOR_BASE + "class C(B):\n" + getter + _ACCESSOR_SETTER)
    _obs_test(
        tmp_path, "test_props.py", "from props import C\n\n\ndef test_x():\n    assert C().x == 1\n"
    )
    mutation = "class C(C):\n    @property\n    def x(self, extra):\n        return 1\n"
    claim = _live_claim(mutation, "props.py", "test_props.py::test_x")
    findings = prove_absences([claim], tmp_path)
    assert findings.proved_absences == 0
    assert any("PROVE-ERROR" in p for p in findings.problems), findings.problems


def test_prove_absences_screen_accepts_an_accessor_it_cannot_read_as_not_a_property(
    tmp_path: Path,
) -> None:
    """Where the reading cannot see that ``C.x`` is not a property, the accessor is accepted, as on
    main: a property bound by assignment or attribute assignment, by ``setattr``, through a class
    decorator or metaclass, through an inherited member, or from an imported class."""
    setter = "class C(C):\n    @C.x.setter\n    def x(self, v): ...\n"
    targets = [
        "class C:\n    @property\n    def x(self): ...\n",
        "class C:\n    x = property(lambda self: 1)\n",
        "class C:\n    def x(self): ...\n\nC.x = property(C.x)\n",
        "class C:\n    def x(self): ...\n\nsetattr(C, 'x', property(C.x))\n",
        "@props\nclass C:\n    def x(self): ...\n",
        "class C(metaclass=Props):\n    def x(self): ...\n",
        "class C:\n    def x(self): ...\n\nK = C\nK.x = property(K.x)\n",
        "class C:\n    def x(self): ...\n\ntype.__setattr__(C, 'x', property(C.x))\n",
        "class B:\n    @property\n    def x(self): ...\n\nclass C(B):\n    pass\n",
    ]
    for target in targets:
        assert _screen(setter, target, tmp_path) == [], target
    imported = "from base import C\n\nclass D(C):\n    pass\n"
    assert (
        _screen("class D(D):\n    @C.x.setter\n    def x(self, v): ...\n", imported, tmp_path) == []
    )


def test_prove_absences_screen_reads_a_global_in_a_method_as_a_module_name(
    tmp_path: Path,
) -> None:
    """``global scan`` in a method names the MODULE's ``scan``, so it must not hide the class's own
    ``scan`` from the comparison."""
    target = "class S:\n    def scan(self, p): ...\n    def reset(self):\n        global scan\n"
    assert _refused("class S(S):\n    def scan(self): ...\n", target, tmp_path)


def test_prove_absences_screen_reads_a_walrus_in_a_lambda_as_the_lambdas(tmp_path: Path) -> None:
    """A ``:=`` inside a lambda binds in the lambda, so it must not hide the module's ``f``."""
    target = "if X:\n    def f(a): ...\ng = lambda: (f := 1)\n"
    assert _refused("def f(): ...\n", target, tmp_path)
    # Control: a walrus in the module's own expression does rebind f.
    rebound = "if X:\n    def f(a): ...\ng = (f := 1)\n"
    assert not _refused("def f(): ...\n", rebound, tmp_path)


def test_prove_absences_screen_names_the_first_mismatch_in_source_order(tmp_path: Path) -> None:
    """The refusal names the first mismatching definition in source order, not one picked by string
    hashing, so the same input gives the same message on every run."""
    names = ("alpha", "beta", "gamma", "delta", "eps", "zeta", "eta", "theta")
    target = "".join(f"def {n}(a): ...\n" for n in names)
    mutation = "if X:\n" + "".join(f"    def {n}(): ...\n" for n in names)
    problems = _screen(mutation, target, tmp_path)
    assert len(problems) == 1 and "redefines alpha()" in problems[0], problems


def test_prove_absences_screen_reads_cache_as_an_unbounded_lru_cache(tmp_path: Path) -> None:
    """``functools.cache`` is ``lru_cache(maxsize=None)``, so swapping one for the other changes no
    call site. Found refused by review of this item."""
    target = "import functools\n\n@functools.lru_cache(maxsize=128)\ndef f(a): ...\n"
    assert _screen("@functools.cache\ndef f(a):\n    return 1\n", target, tmp_path) == []
    assert _refused("def f(a):\n    return 1\n", target, tmp_path)


def test_prove_absences_screen_reads_a_decorator_name_at_the_point_its_def_runs(
    tmp_path: Path,
) -> None:
    """A local ``def cache`` that a later functools import replaces does not make the ``@cache``
    after both a local decorator."""
    target = (
        "def cache(fn):\n    return fn\n\nfrom functools import cache\n\n@cache\ndef f(a): ...\n"
    )
    assert _refused("def f(a): ...\n", target, tmp_path)


def test_prove_absences_screen_accepts_call_compatible_shapes(tmp_path: Path) -> None:
    """Shapes the pre-change screen accepted and an earlier attempt at this item refused."""
    prop = "class C:\n    @property\n    def x(self): ...\n    @x.setter\n    def x(self, v): ...\n"
    getter = "class C(C):\n    @property\n    def x(self):\n        return 2\n"
    assert _screen(getter, prop, tmp_path) == []
    method = "class C:\n    def m(self, a): ...\n"
    assert _screen("class C(C):\n    def m(this, a): ...\n", method, tmp_path) == []
    loop = "for _ in r:\n    def f(a): ...\n    break\nelse:\n    def f(a, b): ...\n"
    assert _screen("def f(a): ...\n", loop, tmp_path) == []
    assert _screen("def f(a, b): ...\n", loop, tmp_path) == []
    alternatives = "try:\n    def f(x): ...\nexcept ImportError:\n    def f(x, y): ...\n"
    assert _screen("def f(x): ...\n", alternatives, tmp_path) == []
    assert _screen("def f(x, y): ...\n", alternatives, tmp_path) == []
    assert _screen("@acl.define('admin')\ndef f(a): ...\n", "def f(a): ...\n", tmp_path) == []
    assert _screen("def f(a): ...\n", "@acl.define('admin')\ndef f(a): ...\n", tmp_path) == []
    routed = "@router.getter\ndef handler(a): ...\n"
    assert _screen("def handler(a): ...\n", routed, tmp_path) == []
    local = "def cache(fn):\n    return fn\n\n@cache\ndef f(a): ...\n"
    assert _screen("def f(a): ...\n", local, tmp_path) == []
    bare = "from acl import define\n\n@define('admin')\ndef f(a): ...\n"
    assert _screen("def f(a): ...\n", bare, tmp_path) == []
    abstract = (
        "from abc import ABC, abstractmethod\n\n"
        "class Base(ABC):\n    @abstractmethod\n    def run(self, x): ...\n"
    )
    override = "class Base(Base):\n    def run(self, x):\n        return 1\n"
    assert _screen(override, abstract, tmp_path) == []


def test_prove_absences_screen_reads_a_decorator_name_in_its_own_scope(tmp_path: Path) -> None:
    """A ``def cache`` nested in another function binds nothing at module level, so a module-level
    ``@cache`` from functools stays a shape decorator."""
    target = (
        "from functools import cache\n\n"
        "def outer():\n    def cache(fn):\n        return fn\n    return cache\n\n"
        "@cache\ndef f(a): ...\n"
    )
    assert _screen("@cache\ndef f(a):\n    return 1\n", target, tmp_path) == []
    assert _refused("def f(a):\n    return 1\n", target, tmp_path)


def test_prove_absences_screen_keeps_builtins_after_a_star_import(tmp_path: Path) -> None:
    """A ``from m import *`` is read as rebinding the names already bound, not ``property``: a
    getter override stays accepted, and dropping ``@property`` stays refused. Found by review of
    this item, where a star import turned builtins off."""
    prop = (
        "from os import *\n\nclass C:\n    @property\n    def x(self): ...\n"
        "    @x.setter\n    def x(self, v): ...\n"
    )
    getter = "class C(C):\n    @property\n    def x(self):\n        return 2\n"
    assert _screen(getter, prop, tmp_path) == []
    assert _refused("class C(C):\n    def x(self): ...\n", prop, tmp_path)


def test_prove_absences_screen_survives_nesting_deeper_than_the_stack(tmp_path: Path) -> None:
    """A long ``elif`` chain nests deeper than the interpreter's stack. The second check is skipped
    there rather than aborting the pass, and the first still runs."""
    chain = "if v == 0:\n    pass\n" + "".join(
        f"elif v == {i}:\n    pass\n" for i in range(1, 1500)
    )
    target = "def scan(p): ...\n" + chain
    assert _screen("def scan(p):\n    return 1\n", target, tmp_path) == []
    assert _refused("def scan(): ...\n", target, tmp_path)


def test_prove_absences_screen_reads_a_positional_only_self_as_a_bound_parameter(
    tmp_path: Path,
) -> None:
    """``self, /`` and ``self`` are one bound parameter to every caller through the instance, while a
    method that loses its bound parameter breaks every such call."""
    target = "class C:\n    def m(self, /, a): ...\n"
    assert _screen("class C(C):\n    def m(self, a):\n        return 1\n", target, tmp_path) == []
    plain = "class C:\n    def m(self): ...\n"
    assert _refused("class C(C):\n    def m(): ...\n", plain, tmp_path)


def test_prove_absences_screen_reads_star_args_as_taking_the_bound_parameter(
    tmp_path: Path,
) -> None:
    """A mutation's ``def m(*args)`` takes the bound argument as ``args[0]``, so it accepts every
    call a live ``def m(self, *args)`` accepts, through the instance or the class. Refused on main,
    as PR 3144 finding 3 found. BACKLOG #5590.

    The fold is one way: a mutation's ``def m(self, *args)`` over a live ``def m(*args)`` refuses
    the call ``C.m()``, and is refused. The other controls: a ``*args`` method still differs from
    a method with no ``*args`` or with a named parameter after ``self``, and nothing is folded
    where there is no bound parameter, in a ``staticmethod`` or at module level."""
    starred = "class C:\n    def m(self, *args): ...\n"
    assert _screen("class C(C):\n    def m(*args):\n        return 1\n", starred, tmp_path) == []
    keyword = "class C:\n    def m(self, /, *args, k=1): ...\n"
    assert _screen("class C(C):\n    def m(*args, k=2): ...\n", keyword, tmp_path) == []
    bare = "class C:\n    def m(*args): ...\n"
    assert _screen("class C(C):\n    def m(*args):\n        return 1\n", bare, tmp_path) == []
    assert _refused("class C(C):\n    def m(self, *args): ...\n", bare, tmp_path)
    assert _refused(
        "class C(C):\n    def m(*args): ...\n", "class C:\n    def m(self): ...\n", tmp_path
    )
    assert _refused(
        "class C(C):\n    def m(*args): ...\n",
        "class C:\n    def m(self, a, *args): ...\n",
        tmp_path,
    )
    static = "class C:\n    @staticmethod\n    def m(a, *args): ...\n"
    assert _refused("class C(C):\n    @staticmethod\n    def m(*args): ...\n", static, tmp_path)
    assert _refused("def m(*args): ...\n", "def m(a, *args): ...\n", tmp_path)


def test_prove_absences_screen_reads_a_walrus_in_a_match_guard(tmp_path: Path) -> None:
    """A ``:=`` in a ``case`` guard binds in the enclosing scope, so the name may no longer be the
    target's ``def`` and there is nothing to compare it against."""
    target = "if X:\n    def f(a): ...\nmatch v:\n    case 1 if (f := 2):\n        pass\n"
    assert _screen("def f(): ...\n", target, tmp_path) == []


def test_prove_absences_screen_reads_both_overload_spellings_as_one(tmp_path: Path) -> None:
    """``typing_extensions.overload`` and ``typing.overload`` give a call site the same stub."""
    target = "from typing_extensions import overload\n\n@overload\ndef f(a: int): ...\n"
    mutation = "from typing import overload\n\n@overload\ndef f(a: int): ...\n"
    assert _screen(mutation, target, tmp_path) == []


def test_prove_absences_screen_reads_a_partial_run_of_the_target_as_live(tmp_path: Path) -> None:
    """A ``with`` body an ``__exit__`` may cut short, a loop broken mid-body, and a compound
    statement interrupted inside a ``try`` each leave an earlier definition live, so a copy of it
    is accepted, as the pre-change screen accepted it. Each was refused by the second check before
    the target was read with its prefixes. The control in each case: a wrong-arity copy is still
    refused."""
    suppressed = (
        "import contextlib\ndef f(a): ...\n"
        "with contextlib.suppress(ImportError):\n    import fastthing\n    def f(a, b): ...\n"
    )
    broken = "for x in r:\n    def f(a): ...\n    if x:\n        break\n    def f(a, b): ...\n"
    interrupted = (
        "try:\n    if X:\n        def f(a): ...\n        import missing\n        def f(a, b): ...\n"
        "except ImportError:\n    pass\n"
    )
    for target in (suppressed, broken, interrupted):
        assert _screen("def f(a): ...\n", target, tmp_path) == [], target
        assert _refused("def f(): ...\n", target, tmp_path), target
    # The first check compares the last module-level def, as the pre-change screen did, so in
    # `suppressed` only the copy of f(a) is accepted.
    for target in (broken, interrupted):
        assert _screen("def f(a, b): ...\n", target, tmp_path) == [], target


def test_prove_absences_screen_reads_nested_loop_elses_in_linear_time(tmp_path: Path) -> None:
    """Each loop's ``else`` is read once, so loop-elses nested 18 deep do not cost 2**18 reads."""
    depth = 18
    target = (
        "".join(
            f"{'    ' * i}for _ in r:\n{'    ' * (i + 1)}pass\n{'    ' * i}else:\n"
            for i in range(depth)
        )
        + f"{'    ' * depth}def f(a): ...\n"
    )
    started = time.monotonic()
    assert _refused("def f(): ...\n", target, tmp_path)
    assert time.monotonic() - started < 5


def test_prove_absences_screen_keeps_an_import_bound_inside_a_with_body(tmp_path: Path) -> None:
    """A prefix of a ``with`` body where a name is not bound yet gives it no origin of its own, so
    a decorator naming it after the ``with`` still resolves, and an exact copy is accepted."""
    target = (
        "import contextlib\nwith contextlib.suppress(ImportError):\n    import functools\n"
        "@functools.lru_cache\ndef scan(a): ...\n"
    )
    copy = "import functools\n@functools.lru_cache\ndef scan(a):\n    return 1\n"
    assert _screen(copy, target, tmp_path) == []
    assert _refused("def scan(a):\n    return 1\n", target, tmp_path)


def test_prove_absences_screen_reads_a_400_branch_chain_with_both_checks(tmp_path: Path) -> None:
    """Nesting about 400 deep stays inside the stack, so an exact decorated copy is accepted. Found
    refused by review once the walk spent an extra frame per level."""
    chain = "if v == 0:\n    pass\n" + "".join(f"elif v == {i}:\n    pass\n" for i in range(1, 400))
    target = "import functools\n@functools.lru_cache\ndef scan(a): ...\n" + chain
    copy = "import functools\n@functools.lru_cache\ndef scan(a):\n    return 1\n"
    assert _screen(copy, target, tmp_path) == []


def test_prove_absences_screen_reads_a_continue_mid_body_as_ending_the_loop(
    tmp_path: Path,
) -> None:
    """A ``continue`` on the last pass ends the loop at its prefix, as a ``break`` does."""
    target = "for x in r:\n    def f(a): ...\n    if x:\n        continue\n    def f(a, b): ...\n"
    assert _screen("def f(a): ...\n", target, tmp_path) == []
    assert _refused("def f(): ...\n", target, tmp_path)


def test_prove_absences_screen_skips_decorators_one_side_cannot_resolve(tmp_path: Path) -> None:
    """The appended mutation's decorator resolves against the target's final state. Where that
    state no longer names the decorator's module, the two records would differ for want of a
    reading, so an exact copy is accepted, as before decorators were compared."""
    head = "import functools\n@functools.lru_cache\ndef f(a): ...\n"
    copy = "@functools.lru_cache\ndef f(a):\n    return 1\n"
    for tail in (
        "try:\n    from x import *\nexcept ImportError:\n    pass\n",
        "if DEBUG:\n    functools = None\n",
        "def g():\n    global functools\n",
    ):
        assert _screen(copy, head + tail, tmp_path) == [], tail


def test_prove_absences_screen_skips_decorators_after_the_recursion_fallback(
    tmp_path: Path,
) -> None:
    """After a walk too deep for the stack, the decorators were not all read, so none is compared."""
    chain = "if v == 0:\n    pass\n" + "".join(f"elif v == {i}:\n    pass\n" for i in range(1, 700))
    target = "import functools\n@functools.lru_cache\ndef scan(a): ...\n" + chain
    copy = "import functools\n@functools.lru_cache\ndef scan(a):\n    return 1\n"
    assert _screen(copy, target, tmp_path) == []
    assert _refused("def scan(): ...\n", target, tmp_path)


# --- BACKLOG #5590 follow-up: the PR 3144 review findings on the decorator rule -----------------
#
# The first assertion of each test below is red on the screen PR 3144 merged. Every other
# assertion is a control that is green on it.


def test_prove_absences_screen_compares_shape_decorators_beside_the_same_unnamed_one(
    tmp_path: Path,
) -> None:
    """A decorator the screen cannot name cancels where both sides hold the same one, so dropping
    ``@cache`` beside it is still a shape change. Where the unnamed decorators differ, none is
    compared, as before."""
    target = "from functools import cache\n\ndef deco(f):\n    return f\n\n@deco\n@cache\ndef f(a): ...\n"
    assert _refused("@deco\ndef f(a):\n    return 1\n", target, tmp_path)
    assert _screen("@deco\n@cache\ndef f(a):\n    return 1\n", target, tmp_path) == []
    # Dropping the unnamed decorator too: the two sides' unnamed decorators differ.
    assert _screen("@cache\ndef f(a):\n    return 1\n", target, tmp_path) == []
    assert _screen("def f(a):\n    return 1\n", target, tmp_path) == []
    # The same text naming another binding is another decorator: here the new one caches.
    rebound = "from functools import lru_cache\n\ndef deco(f):\n    return lru_cache(f)\n\n"
    assert _screen(rebound + "@deco\ndef f(a):\n    return 1\n", target, tmp_path) == []


def test_prove_absences_screen_keeps_a_staticmethod_beside_an_unnamed_decorator(
    tmp_path: Path,
) -> None:
    """A ``staticmethod``'s first parameter is passed by its callers, so renaming it breaks a
    keyword call even when decorators beside it cannot be named and differ. Only one side read as
    a ``staticmethod`` is compared as before."""
    target = (
        "def deco(f):\n    return f\n\ndef deco2(f):\n    return f\n\n"
        "class C:\n    @staticmethod\n    @deco\n    def m(x): ...\n"
    )
    renamed = "class C(C):\n    @staticmethod\n    @deco2\n    def m(y): ...\n"
    assert _refused(renamed, target, tmp_path)
    # Control: a decorator that returns a staticmethod is a staticmethod the screen cannot name.
    wraps = "def deco(f):\n    return staticmethod(f)\n\nclass C:\n    @deco\n    def m(x): ...\n"
    assert _screen("class C(C):\n    @staticmethod\n    def m(x): ...\n", wraps, tmp_path) == []
    same = "class C(C):\n    @staticmethod\n    @deco\n    def m(x):\n        return 1\n"
    assert _screen(same, target, tmp_path) == []
    # Control: a method's first parameter is still bound, so its name is not part of the shape.
    method = "def deco(f):\n    return f\n\nclass C:\n    @deco\n    def m(self, x): ...\n"
    assert _screen("class C(C):\n    @deco\n    def m(this, x): ...\n", method, tmp_path) == []


# --- BACKLOG #5590: the outermost shape decorator beside one the screen cannot name ---------------
#
# `_Reading.pair` compares no decorators where the two sides' unnamed decorators differ, so a
# mutation could drop `@property` or swap `@staticmethod` beside an unnamed `@w` unseen.
# `_Reading.outer_mismatch` refuses where the outermost shape decorator differs and no decorator
# but a passthrough one is applied over it on either side. The first two tests below are red on the
# screen without it.

_DECORATOR_POOL: Final = (
    "property",
    "staticmethod",
    "classmethod",
    "functools.cache",
    "contextlib.contextmanager",
    "w",
    "functools.wraps(g)",
)
#: `w` bound by an assignment, which the screen cannot follow, or by a def it can (PR 3165).
_W_BINDINGS: Final = ("w = WRAP\n", "def w(f):\n    return WRAP(f)\n")


def _decorated(decorators: tuple[str, ...], *, method: bool) -> str:
    indent = "    " if method else ""
    lines = "".join(f"{indent}@{d}\n" for d in decorators)
    params = "self, a" if method else "a"
    return (
        f"{'class C:\n' if method else ''}{lines}{indent}def f({params}):\n{indent}    return 1\n"
    )


def _passthrough(fn: Any) -> Any:
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)

    return wrapper


#: What the oracle sets `w` to in turn: identity, a passthrough wrapper, and `property`.
_W_VALUES: Final = (lambda fn: fn, _passthrough, property)


def _bound_shape(source: str, wrap: Any, *, method: bool) -> tuple[str, str]:
    """The type of what `source` binds `f` to, and for a plain function the type of what a call
    returns, since ``contextmanager`` hands back a plain function too. Where running `source`
    raises, ``("raises", <exception type>)``."""
    namespace: dict[str, Any] = {"WRAP": wrap}
    try:
        exec(compile(source, "<oracle>", "exec"), namespace)
    except Exception as exc:
        return "raises", type(exc).__name__
    bound = namespace["C"].__dict__["f"] if method else namespace["f"]
    returned = ""
    if isinstance(bound, types.FunctionType):
        try:
            returned = type(bound(None, 1) if method else bound(1)).__name__
        except Exception as exc:
            returned = f"raises {type(exc).__name__}"
    return type(bound).__name__, returned


def _differs_under_every_w(
    target: str, mutation: str, *, method: bool, failures: list[str] | None = None
) -> bool | None:
    """Whether the mutation binds `f` to a different shape than the target does under every `w`
    the oracle tries. A `w` the target itself fails under is not one the live code can have; its
    exception type goes to `failures`. ``None`` means the target fails under every one, so it is
    no live code at all."""
    seen = False
    for wrap in _W_VALUES:
        live = _bound_shape(target, wrap, method=method)
        if live[0] == "raises":
            if failures is not None:
                failures.append(live[1])
            continue
        seen = True
        if _bound_shape(target + mutation, wrap, method=method) == live:
            return False
    return True if seen else None


def _decorator_pairs() -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    """Every pair of decorator lists holding at most three between them, and a fixed sample of
    the pairs of up to three each."""
    lists = [c for n in range(4) for c in itertools.product(_DECORATOR_POOL, repeat=n)]
    rng = random.Random(5590)
    return [(a, b) for a in lists for b in lists if len(a) + len(b) <= 3] + [
        (rng.choice(lists), rng.choice(lists)) for _ in range(500)
    ]


def test_prove_absences_screen_outer_rule_only_adds_sound_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over the same def, at module level and as a method: everything the screen refused without
    the rule it still refuses, and each refusal the rule adds holds under every `w` the oracle
    tries; a target that fails to run under every one is no live code, and is not counted. The count
    of added refusals is a positive control: a rule that adds none passes vacuously. So is the set
    of exceptions a target fails with: a fault in how the sources are built would show there.
    """
    added = 0
    failures: list[str] = []
    for binding, method, (live, mut) in itertools.product(
        _W_BINDINGS, (False, True), _decorator_pairs()
    ):
        target = "import functools\nimport contextlib\n\ndef g(): ...\n\n" + binding + "\n"
        target += _decorated(live, method=method)
        mutation = _decorated(mut, method=method)
        refused = _refused(mutation, target, tmp_path)
        with monkeypatch.context() as patch:
            patch.setattr(scorecard_module._Reading, "outer_mismatch", lambda *_, **__: None)
            refused_before = _refused(mutation, target, tmp_path)
        assert refused or not refused_before, (live, mut, method, binding)
        if refused and not refused_before:
            sound = _differs_under_every_w(target, mutation, method=method, failures=failures)
            assert sound is not False, (live, mut, method, binding)
            added += sound is True
    assert added > 100
    assert set(failures) <= {"TypeError", "AttributeError"}, sorted(set(failures))


@pytest.mark.parametrize("method", [False, True])
def test_prove_absences_screen_refuses_a_dropped_or_swapped_outer_shape_decorator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: bool
) -> None:
    """``@property @w`` dropped to a bare def, and ``@staticmethod`` swapped for
    ``@classmethod @w``: the outermost shape decorator differs and no other decorator is applied
    over it, so the name is bound to another kind of object whatever `w` is."""
    target = "w = WRAP\n\n" + _decorated(("property", "w"), method=method)
    dropped = _decorated((), method=method)
    swapped_from = "w = WRAP\n\n" + _decorated(("staticmethod",), method=method)
    swapped = _decorated(("classmethod", "w"), method=method)
    with monkeypatch.context() as patch:
        patch.setattr(scorecard_module._Reading, "outer_mismatch", lambda *_, **__: None)
        assert not _refused(dropped, target, tmp_path)
        assert not _refused(swapped, swapped_from, tmp_path)
    assert _refused(dropped, target, tmp_path)
    assert _refused(swapped, swapped_from, tmp_path)
    assert _differs_under_every_w(target, dropped, method=method)
    assert _differs_under_every_w(swapped_from, swapped, method=method)


def test_prove_absences_screen_outer_rule_passes_an_unnamed_outermost_decorator(
    tmp_path: Path,
) -> None:
    """An unnamed decorator applied over the shape decorator on either side may bind the name to
    anything, so the rule tells nothing and the screen accepts as before: ``@property @w`` dropped
    to ``@w`` is a property again when `w` is ``property``. So may a resolved decorator that is not
    a shape decorator, unless it hands back what it is given, as ``functools.wraps(g)`` does."""
    target = "w = WRAP\n\n" + _decorated(("property", "w"), method=False)
    assert _screen(_decorated(("w",), method=False), target, tmp_path) == []
    assert _differs_under_every_w(target, _decorated(("w",), method=False), method=False) is False
    swapped_from = "w = WRAP\n\n" + _decorated(("staticmethod",), method=True)
    assert _screen(_decorated(("w", "classmethod"), method=True), swapped_from, tmp_path) == []
    # A resolved decorator that may hand back anything: `abstractproperty` is a property.
    named = "import abc\nimport functools\nfrom lib import deco\n\nw = WRAP\n\n"
    prop = named + _decorated(("property", "w"), method=True)
    assert _screen(_decorated(("abc.abstractproperty",), method=True), prop, tmp_path) == []
    cached = named + _decorated(("deco", "functools.cache", "w"), method=False)
    assert _screen(_decorated(("deco",), method=False), cached, tmp_path) == []
    # A passthrough decorator is passed over, so the cache below it is still the shape.
    wraps = "import functools\n\ndef g(): ...\n\nw = WRAP\n\n"
    wraps += _decorated(("functools.wraps(g)", "functools.cache", "w"), method=False)
    over = _decorated(("functools.wraps(g)",), method=False)
    assert _refused(over, wraps, tmp_path)
    assert _differs_under_every_w(wraps, over, method=False)


def test_prove_absences_screen_outer_rule_reads_only_a_shape_that_is_fixed_and_live(
    tmp_path: Path,
) -> None:
    """The rule tells nothing where the outermost shape decorator may call an implementation
    registered on it in place of what it wraps (``singledispatch``), where a decorator is called
    that is not used that way, where ``functools.wraps`` is left uncalled, or where the target's
    def is not the live binding; each of these is accepted, as without the rule. A
    ``typing_extensions`` passthrough is passed over like the ``typing`` one."""
    head = "import functools\nimport typing_extensions\n\ndef g(): ...\n\nw = WRAP\n\n"
    plain = _decorated((), method=False)
    for live in (
        ("functools.singledispatch", "w"),
        ("staticmethod(w)", "w"),
        ("functools.wraps", "functools.cache", "w"),
    ):
        assert _screen(plain, head + _decorated(live, method=False), tmp_path) == [], live
    rebound = head + _decorated(("functools.cache", "w"), method=False) + "f = f.__wrapped__\n"
    assert _screen(plain, rebound, tmp_path) == []
    override = head + _decorated(("typing_extensions.override", "property", "w"), method=True)
    assert _refused(_decorated((), method=True), override, tmp_path)
    # The refusal names the decorator as the source spells its origin, not as `_SAME_SHAPE` reads it.
    cached = head + _decorated(("functools.cache", "w"), method=False)
    assert any("functools.cache" in p for p in _screen(plain, cached, tmp_path))


# The five tests below are red on 18f06c570af, the head before the outer rule read call forms, loop
# bodies and its own refusal text.

_OUTER_HEAD: Final = (
    "import functools\n\ndef g(): ...\n\ndef h(fn):\n    return fn.__wrapped__\n\n"
    "def ident(fn):\n    return fn\n\nw = WRAP\n\n"
)


def test_prove_absences_screen_outer_rule_reads_a_call_of_a_call_as_unnamed(
    tmp_path: Path,
) -> None:
    """``@functools.wraps(g)(h)`` applies what ``h`` returns, and ``@lru_cache(maxsize=1)(ident)``
    binds ``ident(f)``, so neither tells what the name is bound to."""
    plain = _decorated((), method=False)
    for live in (
        ("functools.wraps(g)(h)", "functools.cache", "w"),
        ("functools.lru_cache(maxsize=1)(ident)", "w"),
    ):
        target = _OUTER_HEAD + _decorated(live, method=False)
        assert _screen(plain, target, tmp_path) == [], live
        assert _differs_under_every_w(target, plain, method=False) is False, live


def test_prove_absences_screen_outer_rule_reads_lru_cache_given_a_callable_as_unnamed(
    tmp_path: Path,
) -> None:
    """``lru_cache(ident)`` and ``lru_cache(maxsize=ident)`` wrap ``ident`` and bind ``ident(f)``.
    Control: ``lru_cache(maxsize=1)`` and ``lru_cache(None)`` return a decorator, and still refuse."""
    plain = _decorated((), method=False)
    for size in ("ident", "maxsize=ident"):
        target = _OUTER_HEAD + _decorated((f"functools.lru_cache({size})", "w"), method=False)
        assert _screen(plain, target, tmp_path) == [], size
        assert _differs_under_every_w(target, plain, method=False) is False, size
    # A ** mapping may carry a callable maxsize.
    mapped = _OUTER_HEAD + "opts = {'maxsize': ident}\n\n"
    mapped += _decorated(("functools.lru_cache(**opts)", "w"), method=False)
    assert _screen(plain, mapped, tmp_path) == []
    assert _differs_under_every_w(mapped, plain, method=False) is False
    for size in ("maxsize=1", "None"):
        target = _OUTER_HEAD + _decorated((f"functools.lru_cache({size})", "w"), method=False)
        assert _refused(plain, target, tmp_path), size
        assert _differs_under_every_w(target, plain, method=False), size


def test_prove_absences_screen_outer_rule_distrusts_a_decorator_rebound_in_its_loop(
    tmp_path: Path,
) -> None:
    """The reading takes a loop body's first pass, where ``deco`` is ``property``; the second pass
    binds a cache. A name rebound anywhere in an enclosing loop body tells nothing."""
    target = (
        "import functools\n\nw = WRAP\ndeco = property\n\nfor i in range(2):\n"
        "    for j in range(1):\n        @deco\n        @w\n        def f(a):\n"
        "            return 1\n    deco = functools.cache\n"
    )
    mutation = "@functools.cache\ndef f(a):\n    return 1\n"
    assert _screen(mutation, target, tmp_path) == []
    assert _differs_under_every_w(target, mutation, method=False) is False
    # Control: a name the loop does not bind is still read.
    steady = target.replace("    deco = functools.cache\n", "    other = functools.cache\n")
    assert _refused(mutation, steady, tmp_path)
    # A name a function declares `global` may be rebound by any call of it, wherever it runs.
    called = (
        "import functools\n\nw = WRAP\n\ndef rebind():\n    global deco\n"
        "    deco = functools.cache\n\ndeco = property\nrebind()\n\n@deco\n@w\ndef f(a):\n"
        "    return 1\n"
    )
    assert _screen(mutation, called, tmp_path) == []
    assert _differs_under_every_w(called, mutation, method=False) is False


def test_prove_absences_screen_outer_rule_reads_a_module_level_staticmethod_as_none(
    tmp_path: Path,
) -> None:
    """Outside a class a ``staticmethod`` is called as the function under it is, so dropping one
    beside an unnamed decorator is accepted; inside one it is still refused."""
    plain = _decorated((), method=False)
    target = "w = WRAP\n\n" + _decorated(("staticmethod", "w"), method=False)
    assert _screen(plain, target, tmp_path) == []
    method = "w = WRAP\n\n" + _decorated(("staticmethod", "w"), method=True)
    assert _refused(_decorated((), method=True), method, tmp_path)
    # Swapped for a property, the refusal names the staticmethod it reads.
    (problem,) = _screen(_decorated(("property",), method=False), target, tmp_path)
    assert "builtins.staticmethod" in problem


def test_prove_absences_screen_outer_refusal_names_only_the_decorators_compared(
    tmp_path: Path,
) -> None:
    """A dropped cache beside an unnamed decorator is refused with a text naming the two outermost
    shape decorators compared and nothing about what either binds the name to, and not the
    signature refusal's text."""
    plain = _decorated((), method=False)
    cached = _OUTER_HEAD + _decorated(("functools.cache", "w"), method=False)
    (problem,) = _screen(plain, cached, tmp_path)
    assert "where a value was expected" not in problem
    assert "with no shape decorator as its outermost decorator" in problem
    assert "has shape decorator functools.cache" in problem
    assert "reads those outermost shape decorators as different" in problem
    assert "binds the name to a" not in problem
    assert "the function the def itself makes" not in problem
    # A property swapped for a cached_property: each side's decorator is named on its own side.
    prop = _OUTER_HEAD + _decorated(("property", "w"), method=True)
    (swapped,) = _screen(_decorated(("functools.cached_property",), method=True), prop, tmp_path)
    assert swapped.index("shape decorator functools.cached_property as its outermost") < (
        swapped.index("has shape decorator builtins.property")
    )
    assert "which is not callable" not in swapped
    # Control: a signature refusal keeps its own text.
    bare = _OUTER_HEAD + plain
    (renamed,) = _screen("def f(b):\n    return 1\n", bare, tmp_path)
    assert "where a value was expected" in renamed
    assert "code that inspects the name can see it" in renamed


def test_prove_absences_screen_outer_refusal_with_two_live_definitions_claims_no_comparison(
    tmp_path: Path,
) -> None:
    """Where the name has two live definitions, the screen refuses only when the mutation matches
    neither, and reports the last one's reason. Here that is the outer clause, though the first
    definition was refused on its signature, so the text must not say only the decorators were
    compared. Copying the decorators is refused again, now on the signature."""
    target = (
        "import functools\nimport os\n\nw = WRAP\n\nif os.environ.get('X'):\n"
        "    def f(a):\n        return 1\nelse:\n    @functools.cache\n    @w\n"
        "    def f(a):\n        return 1\n"
    )
    (problem,) = _screen("def f(b):\n    return 1\n", target, tmp_path)
    assert "has shape decorator functools.cache" in problem
    assert "compared only" not in problem
    assert "The screen refused because" not in problem
    assert "it may not have compared the rest of the signature" in problem
    assert "each of the others was refused too, perhaps for another reason" in problem
    assert "Copy the live signature and decorators" in problem
    copied = "import functools\n\n@functools.cache\n@w\ndef f(b):\n    return 1\n"
    (again,) = _screen(copied, target, tmp_path)
    assert "where a value was expected" in again
    # Control: a mutation matching one live definition is accepted.
    assert _screen("def f(a):\n    return 1\n", target, tmp_path) == []
    # Two live classes: the first's `f` matches and it is refused on `g`, so the text names the
    # class as well as the name.
    classes = (
        "import functools\nimport os\n\nw = WRAP\n\nif os.environ.get('X'):\n    class C:\n"
        "        def f(self, a):\n            return 1\n        def g(self, a):\n"
        "            return 1\nelse:\n    class C:\n        @functools.cache\n        @w\n"
        "        def f(self, a):\n            return 1\n        def g(self, a):\n"
        "            return 1\n"
    )
    member = (
        "class C:\n    def f(self, a):\n        return 1\n    def g(self, b):\n        return 1\n"
    )
    (nested,) = _screen(member, classes, tmp_path)
    assert "redefines C.f() with no shape decorator" in nested
    assert "Where the name, or a class that holds it, has more than one live definition" in nested
    assert "or on another member" in nested


def test_prove_absences_screen_outer_refusal_on_new_claims_no_binding(tmp_path: Path) -> None:
    """Python's ``type()`` makes an undecorated ``__new__`` a staticmethod, so a mutation dropping
    the decorator binds what the live one does. The screen still refuses it (it reads the
    undecorated side as none), but the refusal must not say the two bind different things."""
    live = (
        "class C:\n    @staticmethod\n    def __new__(cls):\n        return object.__new__(cls)\n"
    )
    mutation = "class C:\n    def __new__(cls):\n        return object.__new__(cls)\n"
    # The premise: both bind a staticmethod.

    class Decorated:
        @staticmethod
        def __new__(cls: type[Decorated]) -> Decorated:
            return object.__new__(cls)

    class Plain:
        def __new__(cls) -> Plain:
            return object.__new__(cls)

    assert isinstance(Decorated.__dict__["__new__"], staticmethod)
    assert isinstance(Plain.__dict__["__new__"], staticmethod)
    (problem,) = _screen(mutation, live, tmp_path)
    assert "has shape decorator builtins.staticmethod" in problem
    assert "the function the def itself makes" not in problem
    assert "bind the name to different shapes" not in problem
    assert "may bind the same thing" in problem


def test_signature_fields_name_every_signature_value() -> None:
    """The refusal labels each value by `_SIGNATURE_FIELDS`, so the two must stay the same length."""
    assert len(scorecard_module._SIGNATURE_FIELDS) == len(_sig("def f(a): ..."))


def test_prove_absences_runs_one_baseline_per_observable_and_one_tree_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two claims naming the same observable pay for ONE baseline and ONE tree copy.

    The baseline is a property of the pristine tree and the node, so re-measuring it per claim spent a
    pytest subprocess re-deriving a constant; the tree was re-copied per claim to apply a few lines and
    then thrown away. Both are counted here rather than asserted in prose.

    Falsified by reverting to a `_copy_scratch` per claim: `copies` becomes 2. Falsified separately by
    dropping the `baselines` cache: the run count becomes 4. Each moves ONE counter, so the two
    changes are independently pinned.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _module(tmp_path, "other.py", "def other(q):\n    return 'clean'\n")
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)

    copies = 0
    real_copy = scorecard_module._copy_scratch

    def counting_copy(root: Path, dest: Path) -> Path:
        nonlocal copies
        copies += 1
        return real_copy(root, dest)

    runs: list[str] = []
    real_run = scorecard_module._run_node

    def counting_run(scratch: Path, node: str, python: str, timeout: float) -> int:
        runs.append(node)
        return real_run(scratch, node, python, timeout)

    monkeypatch.setattr(scorecard_module, "_copy_scratch", counting_copy)
    monkeypatch.setattr(scorecard_module, "_run_node", counting_run)

    claims = [
        _live_claim(
            'def scan(p):\n    return "infected"', "scanner.py", "test_scanner.py::test_clean"
        ),
        _live_claim(
            'def other(q):\n    return "infected"', "other.py", "test_scanner.py::test_clean"
        ),
    ]
    findings = prove_absences(claims, tmp_path)

    assert copies == 1, f"expected one pristine copy, saw {copies}"
    # 1 baseline + 2 mutated runs. The second claim reuses the cached baseline.
    assert len(runs) == 3, runs
    assert findings.proved_absences == 1, findings.problems
    # The SECOND claim mutates a module the observable never imports, so it is honestly UNPROVEN --
    # and that verdict is only trustworthy if claim one's mutation was restored before it ran. This
    # assertion is therefore the restore check: a leaked mutation would keep the observable red and
    # claim two would come back PROVED.
    assert any("UNPROVEN" in p for p in findings.problems), findings.problems


def test_prove_absences_keys_the_baseline_cache_on_the_OBSERVABLE_not_the_claim(
    tmp_path: Path,
) -> None:
    """The baseline cache must be keyed on the observable NODE ID. Coarsening that key does not slow
    the prover down -- it manufactures a FALSE PROOF, which is the worst outcome this tool has.

    The mechanism: a claim whose observable is already red on the pristine tree must be refused,
    because a red that was already there cannot be attributed to the mutation. That refusal is
    reached only via the claim's OWN baseline. Under a coarser key the second claim below inherits
    the first's green baseline, sails past the refusal, mutates, watches an already-failing test fail,
    and books it as proof of a control that never fired.

    The fixture is one cell carrying two claims with the SAME `mutation_path` and DIFFERENT
    observables, so it collides under every coarsening that was actually plausible here -- a constant
    slot, `cell_id` (`_live_claim` hardcodes 1.1.1, so cell id does not separate claims at all), and
    `mutation_path`. Only the node id separates them.

    Falsified by re-keying the cache to a constant (`baselines.get("k")` / `baselines["k"] = ...`):
    MEASURED RED here, `proved_absences` 2 instead of 1 and no "not green on the pristine tree"
    problem -- i.e. the false proof, observed. The whole rest of the prover suite stayed GREEN under
    that same injection, which is what makes this test worth its lines. Restored, `git status` clean.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    # Red on the PRISTINE tree, before any mutation is applied.
    _obs_test(tmp_path, "test_broken.py", "def test_already_red():\n    assert False\n")

    two_observables = Cell(
        id="1.1.1",
        level=1,
        verdict="fail",
        absence=(
            Absence(
                pattern="x",
                positive_control="y",
                mutation='def scan(p):\n    return "infected"',
                mutation_path="scanner.py",
                observable="test_scanner.py::test_clean",  # green: baseline 0, caches under ITS id
            ),
            Absence(
                pattern="x2",
                positive_control="y2",
                mutation="UNUSED_CONSTANT = 1",
                mutation_path="scanner.py",  # same path on purpose: a path key would collide
                observable="test_broken.py::test_already_red",  # red: must be refused, not proved
            ),
        ),
    )

    findings = prove_absences([two_observables], tmp_path)

    assert findings.proved_absences == 1, (
        "the already-red observable was scored as a proof, so the baseline cache handed it a "
        f"baseline belonging to a different node: {findings.problems}"
    )
    assert any(
        "not green on the pristine tree" in p and "test_broken.py::test_already_red" in p
        for p in findings.problems
    ), findings.problems


def test_prove_absences_restores_the_scratch_target_between_claims(tmp_path: Path) -> None:
    """One shared tree is only sound while it stays pristine, so the restore is asserted rather than
    assumed. Two claims against the SAME file: the second must see the original bytes.

    Falsified by deleting the `finally:` restore: claim two's baseline is taken on an already-mutated
    tree, comes back red, and the run reports PROVE-ERROR "not green on the pristine tree" instead of
    the expected UNPROVEN -- so this test's assertion goes RED and names exactly what leaked.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    # First mutates scanner.py and bites; second appends something inert to the same file.
    claims = [
        _live_claim(
            'def scan(p):\n    return "infected"', "scanner.py", "test_scanner.py::test_clean"
        ),
        _live_claim("UNUSED_CONSTANT = 1", "scanner.py", "test_scanner.py::test_clean"),
    ]
    findings = prove_absences(claims, tmp_path)
    assert findings.proved_absences == 1, findings.problems
    assert any("UNPROVEN" in p for p in findings.problems), findings.problems
    assert not any("not green on the pristine tree" in p for p in findings.problems), (
        findings.problems
    )


def test_copy_scratch_excludes_secrets_store_and_vault_posture(tmp_path: Path) -> None:
    """The scratch copy the vault mutation-run reads must never carry secrets, the local store, or the
    vault posture tree -- CLAUDE.md §9 forbids this module reading them at all. `_copy_scratch` skips
    `.env*`, `*.db`(+WAL sidecars), and `docs/security`, while ordinary sources are still copied.

    Falsified by reverting `_scratch_ignore` to the bare VCS/venv/cache patterns: the `.env`, `*.db`
    and `docs/security` fixtures are then copied into the scratch dir and every `not (dest/...).exists()`
    assertion goes RED, while the `keep.py` assertion stays green. Restored.
    """
    (tmp_path / ".env").write_text("EXAMPLE_PLACEHOLDER=not-a-secret\n", encoding="utf-8")
    (tmp_path / "local.db").write_text("binary-store\n", encoding="utf-8")
    (tmp_path / "local.db-wal").write_text("wal\n", encoding="utf-8")
    (tmp_path / "docs" / "security").mkdir(parents=True)
    (tmp_path / "docs" / "security" / "posture.toml").write_text("real = true\n", encoding="utf-8")
    (tmp_path / "docs" / "PUBLIC.md").write_text("# public\n", encoding="utf-8")
    (tmp_path / "keep.py").write_text("KEEP = 1\n", encoding="utf-8")

    dest = tmp_path.parent / "scratch_out"
    _copy_scratch(tmp_path, dest)

    assert not (dest / ".env").exists()
    assert not (dest / "local.db").exists()
    assert not (dest / "local.db-wal").exists()
    assert not (dest / "docs" / "security").exists()
    # ordinary sources and other docs survive the copy
    assert (dest / "keep.py").read_text(encoding="utf-8") == "KEEP = 1\n"
    assert (dest / "docs" / "PUBLIC.md").exists()


def _biting_scorecard(sc: Path, mutation_path: str) -> None:
    """Write a one-claim scorecard whose live absence claim points at `mutation_path`."""
    sc.write_text(
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "fail"\n'
        "  [[cell.absence]]\n"
        '  pattern = "x"\n'
        '  positive_control = "y"\n'
        "  mutation = 'def scan(p): return \"infected\"'\n"
        f'  mutation_path = "{mutation_path}"\n'
        '  observable = "test_scanner.py::test_clean"\n',
        encoding="utf-8",
    )


def test_main_prove_absences_returns_0_on_a_biting_claim(tmp_path: Path) -> None:
    """The CLI contract CI depends on: `--prove-absences` exits 0 when every claim's mutation reddens
    its observable. Exercises `main` -> `_run_prove_absences` end to end, not just `prove_absences`.

    Falsified by changing `_run_prove_absences`'s `return 0 if findings.ok else 1` to `return 1`: this
    test's `rc == 0` goes RED while the non-biting test below stays green. Restored.
    """
    tree = tmp_path / "tree"
    tree.mkdir()
    _module(tree, "scanner.py", _SCANNER)
    _obs_test(tree, "test_scanner.py", _OBS_TEST)
    sc = tmp_path / "sc.toml"
    _biting_scorecard(sc, "scanner.py")
    rc = main(["--scorecard", str(sc), "--root", str(tree), "--prove-absences"])
    assert rc == 0


def test_main_prove_absences_returns_1_on_a_nonbiting_claim(tmp_path: Path) -> None:
    """The other half of the contract: `--prove-absences` exits 1 when a claim is UNPROVEN (its
    mutation reddens nothing). Proves the CLI's non-zero failure path, not only the library's.

    Falsified by changing `_run_prove_absences`'s `return 0 if findings.ok else 1` to `return 0`:
    this test's `rc == 1` goes RED while the biting test above stays green. Restored.
    """
    tree = tmp_path / "tree"
    tree.mkdir()
    _module(tree, "scanner.py", _SCANNER)
    _module(tree, "unrelated.py", "VALUE = 1\n")  # present, but the observable never imports it
    _obs_test(tree, "test_scanner.py", _OBS_TEST)
    sc = tmp_path / "sc.toml"
    _biting_scorecard(sc, "unrelated.py")
    rc = main(["--scorecard", str(sc), "--root", str(tree), "--prove-absences"])
    assert rc == 1


def test_main_summary_says_RESOLVED_not_VERIFIED_and_carries_the_form_split(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rendered face of the record must not assert something the check does not establish.

    The summary line used to read "verified N evidence anchors". The run did not verify them; it
    RESOLVED them -- the token is present and unique in the file, which is not evidence that the
    control operates. Measured instance: 15.3.1 sat at `pass` with every anchor resolving while the
    control it named had a hole, found only by executing the code. That distinction lives on the one
    line most readers will ever read, so it is pinned here end-to-end through `main`, not asserted of
    a helper.

    The split rides beside it for the same reason: "resolved 1,980" reads as 1,980 pieces of code
    evidence, and roughly a quarter of them are prose or a non-Python file.

    Falsified by restoring the word "verified" in `main`'s summary: the first two assertions go RED.
    Falsified independently by deleting the `for line in form_summary(findings)` loop: the split
    assertions go RED while the wording ones stay green. Both restored.
    """
    corpus = _corpus_file(tmp_path, {"1.1.1": 1})
    # Engine tree as a SIBLING of the record -- see the note in the six-states test above.
    engine = tmp_path / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text(
        '"""Prose about the gate."""\n\nSIZE = 64\n', encoding="utf-8"
    )
    sc = _scorecard_file(
        tmp_path,
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n'
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        + _FIXTURE_REVIEWER
        + "  [[cell.evidence]]\n"
        '  path = "messagefoundry/m.py"\n  line = 3\n  expect = "SIZE = 64"\n'
        "  [[cell.evidence]]\n"
        '  path = "messagefoundry/m.py"\n  line = 1\n  expect = "Prose about the gate"\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "resolved 2 evidence anchors" in out
    assert "verified 2 evidence anchors" not in out
    assert "NOT proof the control operates" in out
    assert "form of the 2 anchor(s) that located: 1 code, 1 doc" in out
    assert "1 of 2 (50.0%) resolve into prose or a non-Python file" in out


def test_main_verify_without_corpus_returns_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify mode needs the corpus; omitting `--corpus` (without `--prove-absences`) must exit 2 --
    could-not-measure, never confused with a clean 0. Proves the argparse-independent guard in `main`.

    Falsified by deleting the `if args.corpus is None: ... return 2` branch in `_dispatch`: it then
    falls through to `verify(...)` with `corpus=None`, which raises. `main`'s catch-all maps that to
    exit 2 as well (BACKLOG #5462), so `rc == 2` alone stays green; the guard's own message is what
    goes RED. Restored.
    """
    sc = tmp_path / "sc.toml"
    sc.write_text(
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "fail"\n'
        "  [[cell.absence]]\n"
        '  pattern = "x"\n'
        '  positive_control = "y"\n'
        '  mutation = "import x"\n',
        encoding="utf-8",
    )
    # A SIBLING root, not `tmp_path`. With the scorecard inside the root, `verify`'s containment
    # refusal pre-empts the corpus guard and this test returns 2 for a reason it does not name --
    # green with the corpus branch deleted, which reads as coverage and is not.
    engine = tmp_path / "engine"
    engine.mkdir()
    rc = main(["--scorecard", str(sc), "--root", str(engine)])
    assert rc == 2
    assert "--corpus is required to verify the scorecard" in capsys.readouterr().err


# --- provenance and `--status`: a count is a fact about a (file x ref) PAIR -----------------------
#
# Three wrong-base errors occurred in one working thread on 2026-08-08/09. In every one the NUMBER was
# right and the REF was unnamed, so two readings taken from different places printed identically.
# These tests exist to make that specific silence impossible, and they lean on real git repositories
# rather than a mocked one: the failure being prevented is a fact about remote-tracking refs, fetch
# recency and worktree layout, so a stub would reproduce my assumptions instead of git's behaviour.

_GIT_ID = ("-c", "user.name=t", "-c", "user.email=t@t.invalid", "-c", "commit.gpgsign=false")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *_GIT_ID, *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _commit(repo: Path, name: str) -> None:
    (repo / name).write_text(name, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", name)


def _origin_and_clone(tmp_path: Path) -> tuple[Path, Path]:
    """A real bare origin plus a real clone tracking `origin/main`, both on disk."""
    origin = tmp_path / "origin.git"
    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "--quiet")
    _git(seed, "checkout", "--quiet", "-b", "main")
    _commit(seed, "a.txt")
    subprocess.run(
        ["git", "init", "--bare", "--quiet", str(origin)], check=True, capture_output=True
    )
    _git(seed, "remote", "add", "origin", str(origin))
    _git(seed, "push", "--quiet", "-u", "origin", "main")
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "--quiet", str(origin), str(clone)], check=True, capture_output=True
    )
    _git(clone, "checkout", "--quiet", "main")
    return seed, clone


def test_git_is_available_so_no_provenance_test_can_silently_skip() -> None:
    """None of the tests below is marked skipif, on purpose. A provenance guard that quietly
    evaporates on a machine without git is the same class of defect as a gate that cannot go red."""
    assert subprocess.run(["git", "--version"], capture_output=True, check=True).returncode == 0


def test_provenance_stamps_a_clean_checkout_with_its_sha_and_a_named_upstream(
    tmp_path: Path,
) -> None:
    _, clone = _origin_and_clone(tmp_path)
    stamp = repo_stamp(clone)
    assert stamp.sha == _git(clone, "rev-parse", "--short", "HEAD")
    assert stamp.dirty is False
    assert stamp.ref() == stamp.sha and "+dirty" not in stamp.ref()
    assert stamp.freshness == "CURRENT"
    assert stamp.upstream == "origin/main"  # named, because BEHIND n is not a claim without it


def test_provenance_marks_a_dirty_tree_so_it_cannot_pass_for_a_reproducible_one(
    tmp_path: Path,
) -> None:
    """A measurement taken against uncommitted changes is not reproducible and must not look like one
    that is. Falsified by hardcoding `dirty=False` in `repo_stamp`: this goes RED. Restored."""
    _, clone = _origin_and_clone(tmp_path)
    assert repo_stamp(clone).dirty is False  # control: clean first, so the flag means something
    (clone / "a.txt").write_text("edited", encoding="utf-8")
    stamp = repo_stamp(clone)
    assert stamp.dirty is True
    assert stamp.ref().endswith("+dirty")


def test_freshness_reports_BEHIND_with_its_count_and_needs_no_network(tmp_path: Path) -> None:
    """THE measured case. The vault checkout that caused the original wrong-base error in this
    programme reads BEHIND 37 with remote knowledge 23 minutes old; re-measured while building this,
    the same checkout read BEHIND 38 at 36 minutes. Either line stops the error dead.

    The count comes from `git rev-list --left-right --count HEAD...origin/main`, which counts against
    the LAST-FETCHED remote-tracking ref -- a purely local object. The fetch below is the test setting
    up remote knowledge; the tool itself never fetches (see the no-mutation test further down).
    """
    seed, clone = _origin_and_clone(tmp_path)
    _commit(seed, "b.txt")
    _commit(seed, "c.txt")
    _git(seed, "push", "--quiet", "origin", "main")
    _git(clone, "fetch", "--quiet", "origin")
    stamp = repo_stamp(clone)
    assert stamp.freshness == "BEHIND 2"
    assert stamp.upstream == "origin/main"


def test_freshness_reports_AHEAD_with_its_count(tmp_path: Path) -> None:
    _, clone = _origin_and_clone(tmp_path)
    _commit(clone, "local.txt")
    assert repo_stamp(clone).freshness == "AHEAD 1"


def test_freshness_reports_DIVERGED_when_both_sides_moved(tmp_path: Path) -> None:
    """DIVERGED is its own value and must not collapse into AHEAD or BEHIND: a branch that is both is
    the state in which "am I on the right base?" is hardest and most often answered wrongly."""
    seed, clone = _origin_and_clone(tmp_path)
    _commit(seed, "remote.txt")
    _git(seed, "push", "--quiet", "origin", "main")
    _git(clone, "fetch", "--quiet", "origin")
    _commit(clone, "local.txt")
    assert repo_stamp(clone).freshness == "DIVERGED"


def test_freshness_is_NO_UPSTREAM_and_is_never_an_omitted_field(tmp_path: Path) -> None:
    """A repo with no remote at all. The field is POPULATED, not dropped: an absent qualifier is
    exactly what produced all three wrong-base errors.

    Falsified by returning an empty string from `_freshness` in this branch: the emptiness assertion
    goes RED and the printed line silently loses its qualifier. Restored.
    """
    solo = tmp_path / "solo"
    solo.mkdir()
    _git(solo, "init", "--quiet")
    _git(solo, "checkout", "--quiet", "-b", "main")
    _commit(solo, "a.txt")
    stamp = repo_stamp(solo)
    assert stamp.freshness == "NO-UPSTREAM"
    assert stamp.upstream == "none"
    assert stamp.freshness != "" and stamp.remote_knowledge != ""


def test_a_path_outside_any_work_tree_is_NO_GIT_and_not_NO_UPSTREAM(tmp_path: Path) -> None:
    """The two are different statements and conflating them is a lie in the safer-sounding direction.

    NO-UPSTREAM says "this repo tracks nothing"; NO-GIT says "this is not a repo, so no ref exists to
    quote at all". A copy of the scorecard extracted by `git show` into a temp directory reads the
    second, and reporting it as the first would let it pass for a checkout.
    """
    loose = tmp_path / "loose"
    loose.mkdir()
    stamp = repo_stamp(loose)
    assert stamp.sha == "NO-GIT"
    assert stamp.freshness == "NO-GIT"
    assert stamp.upstream == "none"


def test_remote_knowledge_is_NEVER_FETCHED_before_any_fetch_has_happened(tmp_path: Path) -> None:
    solo = tmp_path / "solo"
    solo.mkdir()
    _git(solo, "init", "--quiet")
    _git(solo, "checkout", "--quiet", "-b", "main")
    _commit(solo, "a.txt")
    assert repo_stamp(solo).remote_knowledge == "NEVER-FETCHED"


def test_remote_knowledge_reports_the_AGE_of_the_last_fetch_not_merely_that_one_happened(
    tmp_path: Path,
) -> None:
    """BEHIND 0 from a six-hour-old fetch and BEHIND 0 from a one-minute-old fetch are DIFFERENT
    CLAIMS and must not print identically. That is the whole reason this field sits beside the count.

    Falsified by returning a constant from `_remote_knowledge`: the two ages below become equal and
    this goes RED. Restored.
    """
    seed, clone = _origin_and_clone(tmp_path)
    _git(clone, "fetch", "--quiet", "origin")
    fresh = repo_stamp(clone).remote_knowledge
    assert fresh.endswith("s")  # seconds old, just now

    head = Path(_git(clone, "rev-parse", "--path-format=absolute", "--git-dir")) / "FETCH_HEAD"
    assert head.is_file()
    old = time.time() - 6 * 3600
    os.utime(head, (old, old))
    stale = repo_stamp(clone).remote_knowledge
    assert stale == "6h"
    assert stale != fresh


def test_humanise_age_covers_each_unit_boundary() -> None:
    assert _humanise_age(0) == "0s"
    assert _humanise_age(89) == "89s"
    assert _humanise_age(90) == "1m"
    assert _humanise_age(23 * 60) == "23m"
    assert _humanise_age(90 * 60) == "1h"
    assert _humanise_age(47 * 3600) == "47h"
    assert _humanise_age(48 * 3600) == "2d"


def test_status_issues_no_write_and_no_network_git_subcommand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """THE NEGATIVE CONTROL, and the one that matters most here.

    A query tool that fetches mutates repo state as a side effect of being asked a question, and on
    this machine the vault remote is intermittently unauthenticated, so a network dependency would
    fire constantly and the tool would be bypassed inside a day. So every git subcommand this mode
    issues is captured and checked against a read-only allowlist, and the mutating verbs must appear
    ZERO times: a pattern that cannot occur must come back zero.

    It also checks the OUTCOME and not only the intent -- the remote-tracking refs and the FETCH_HEAD
    mtime are compared across the run. Asserting on the argv alone would pass a tool that reached the
    network some other way.

    Falsified by adding a fetch to `repo_stamp`: the allowlist assertion goes RED naming the verb, and
    the FETCH_HEAD mtime assertion goes RED independently of it. Restored.
    """
    seed, clone = _origin_and_clone(tmp_path)
    _commit(seed, "b.txt")
    _git(seed, "push", "--quiet", "origin", "main")
    _git(clone, "fetch", "--quiet", "origin")

    refs_before = _git(clone, "for-each-ref", "refs/remotes")
    head = Path(_git(clone, "rev-parse", "--path-format=absolute", "--git-dir")) / "FETCH_HEAD"
    mtime_before = head.stat().st_mtime

    seen: list[list[str]] = []
    real_run = subprocess.run

    def spy(cmd: Any, *a: Any, **kw: Any) -> Any:
        seen.append(list(cmd))
        return real_run(cmd, *a, **kw)

    # Patched on the `subprocess` module itself, which is the same object the verifier imported. That
    # also means the helper `_git` below is spied, so `verbs` is snapshotted before any helper call.
    monkeypatch.setattr(subprocess, "run", spy)

    sc = _scorecard_file(clone, '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "unverified"\n')
    rc = main(["--status", "--scorecard", str(sc), "--root", str(clone)])
    capsys.readouterr()

    assert rc == 0
    assert seen, "the spy captured nothing -- this test would otherwise pass vacuously"
    verbs = {cmd[3] for cmd in seen if len(cmd) > 3}
    assert verbs <= {"rev-parse", "status", "rev-list"}, f"non-read-only git verb: {verbs}"
    for forbidden in ("fetch", "pull", "push", "remote", "gc", "prune", "commit", "checkout"):
        assert forbidden not in verbs

    assert _git(clone, "for-each-ref", "refs/remotes") == refs_before
    assert head.stat().st_mtime == mtime_before


def test_provenance_lines_always_carry_every_mandated_field(tmp_path: Path) -> None:
    """Non-suppressible and never partially populated. Each field is checked by NAME, so dropping one
    is a red rather than a shorter line nobody notices."""
    _, clone = _origin_and_clone(tmp_path)
    sc = _scorecard_file(clone, '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "unverified"\n')
    text = "\n".join(provenance_lines(sc, clone))
    assert text.startswith("# asvs-status scorecard=")
    assert " engine=" in text
    assert "scorecard: freshness=" in text and "engine:" in text
    assert text.count("freshness=") == 2  # one per repo: a single field could not say WHICH repo
    assert text.count("upstream=") == 2
    assert text.count("remote-knowledge=") == 2
    assert "generated=" in text


def test_two_readings_of_the_same_filename_at_different_refs_do_not_print_identically(
    tmp_path: Path,
) -> None:
    """THE POINT OF THE WHOLE FEATURE, reproduced in miniature.

    Live instance measured 2026-08-09 while building this: the vault working tree and vault
    `origin/main` both hold a file called `asvs-scorecard.toml`, and they disagree -- 105 partial /
    3 fail / 1,978 anchors against 106 partial / 2 fail / 1,980 anchors. Without a ref stamp those are
    two plausible readings of "the scorecard" and nothing in either output says which is which. That
    is exactly how three wrong-base errors happened in one thread.

    Here the same file name is read from a stale checkout and a current one. The COUNTS are identical
    by construction; only the provenance differs, which is the property under test.
    """
    seed, clone = _origin_and_clone(tmp_path)
    body = '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "unverified"\n'
    sc_current = _scorecard_file(seed, body)
    sc_stale = _scorecard_file(clone, body)
    _commit(seed, "b.txt")
    _git(seed, "push", "--quiet", "origin", "main")
    _git(clone, "fetch", "--quiet", "origin")

    current = "\n".join(provenance_lines(sc_current, seed))
    stale = "\n".join(provenance_lines(sc_stale, clone))

    assert sc_current.name == sc_stale.name  # identical file names, as in the live instance
    assert status_lines(load_scorecard(sc_current)) == status_lines(load_scorecard(sc_stale))
    assert "BEHIND 1" in stale
    assert "BEHIND" not in current
    assert current != stale


def test_status_reports_every_verdict_including_needs_review() -> None:
    """`needs-review` is absent from the verify summary line and present here. A cell that was read
    and then parked on purpose is not a cell that does not exist, and the record's own renderer once
    contradicted itself over exactly this distinction."""
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-09"),
        Cell(id="1.1.2", level=2, verdict="needs-review", last_verified="2026-08-09"),
        Cell(id="2.1.1", level=3, verdict="unverified"),
    ]
    text = "\n".join(status_lines(cells))
    assert "cells 3: 1 pass, 0 partial, 0 fail, 0 na, 1 needs-review, 1 unverified" in text
    assert "examined 2 of 3 (66.7%)" in text


def test_status_names_what_it_did_NOT_check() -> None:
    """A cheap answer that looks like a full one is worse than no answer. `--status` never opens the
    engine tree, so it must say so rather than let a structural tally read as anchor health.

    Falsified by deleting the final line of `status_lines`: this goes RED. Restored.
    """
    text = "\n".join(status_lines([Cell(id="1.1.1", level=1, verdict="unverified")]))
    assert "NOT CHECKED here" in text
    assert "whether any anchor still resolves" in text
    assert "run verify" in text


# --- reviewed_by: three states, reported by --status and refused by verify (BACKLOG #1889) ------
#
# Each state is driven through the LOADER from TOML text, not by constructing a Cell, because the
# defect was in the loader: `raw.get("reviewed_by", "")` turned an absent key into a blank one before
# any classifier could see the difference.
#
# Every id here is synthetic. Real cell ids paired with a gap are vaulted content (CLAUDE.md
# section 12), which is also why the exception list lives in the record and not in this module.

_REVIEWER_CELL = '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'


def _one_loaded(tmp_path: Path, extra: str) -> Cell:
    (cell,) = load_scorecard(_scorecard_file(tmp_path, _REVIEWER_CELL + extra))
    return cell


def test_reviewer_state_absent_when_the_key_is_missing(tmp_path: Path) -> None:
    cell = _one_loaded(tmp_path, "")
    assert cell.reviewed_by is None
    assert cell.reviewer_state == "absent"


@pytest.mark.parametrize("value", ["", "   "])
def test_reviewer_state_blank_when_the_key_is_present_but_empty(tmp_path: Path, value: str) -> None:
    """The arm a truthiness filter destroys: it would call this cell absent."""
    cell = _one_loaded(tmp_path, f'reviewed_by = "{value}"\n')
    assert cell.reviewed_by == value
    assert cell.reviewer_state == "blank"


@pytest.mark.parametrize("value", ["a named pass", "unrecorded", " x "])
def test_a_legacy_plain_string_reviewed_by_is_refused_at_load(tmp_path: Path, value: str) -> None:
    """The record is migrated, so the legacy free-text form is refused, naming the cell (#2168)."""
    with pytest.raises(ScorecardError) as exc:
        _one_loaded(tmp_path, f'reviewed_by = "{value}"\n')
    assert "cell '1.1.1'" in str(exc.value)
    assert "legacy plain-string `reviewed_by`" in str(exc.value), str(exc.value)
    assert "{ reviewer, ref, date }" in str(exc.value), str(exc.value)


@pytest.mark.parametrize(
    ("notes", "want_notes"),
    [
        ("", "a named pass"),
        ('review_notes = "kept"\n', "kept"),
        ('review_notes = " "\n', "a named pass"),
    ],
    ids=["notes-from-legacy", "existing-notes-kept", "blank-notes-replaced"],
)
def test_a_historical_load_admits_a_legacy_string_as_notes_not_as_a_reviewer(
    tmp_path: Path, notes: str, want_notes: str
) -> None:
    """For a tool reading an OLD copy of the record (BACKLOG #2168). The same text the live loader
    refuses loads, with the key absent, so it never reads as a structured value nobody wrote."""
    path = _scorecard_file(tmp_path, _REVIEWER_CELL + 'reviewed_by = "a named pass"\n' + notes)
    with pytest.raises(ScorecardError, match="legacy plain-string"):
        load_scorecard(path)
    (cell,) = load_scorecard(path, historical=True)
    assert cell.reviewed_by is None and cell.reviewer_state == "absent"
    assert cell.review_notes == want_notes


def test_a_legacy_plain_string_reviewed_by_is_refused_when_built_directly() -> None:
    """The same rule holds for a Cell built in code, so no caller can hold the retired state."""
    with pytest.raises(ScorecardError, match="cell '1.1.1': a legacy plain-string"):
        Cell(id="1.1.1", level=1, verdict="pass", reviewed_by="a pass")


@pytest.mark.parametrize("value", ["false", "0", "[]"])
def test_a_non_string_reviewed_by_is_refused_at_load(tmp_path: Path, value: str) -> None:
    """`str(false)` is "False", which would read as a named reviewer and pass the gate."""
    with pytest.raises(ScorecardError, match="`reviewed_by` must be a structured"):
        _one_loaded(tmp_path, f"reviewed_by = {value}\n")


def test_status_reports_graded_cells_with_no_recorded_reviewer_by_state(tmp_path: Path) -> None:
    """Counts graded cells only, splits absent from blank, and names every id.

    `needs-review` and `unverified` cells with no reviewer are deliberately excluded: they carry no
    verdict, so they are outside the population the score counts. The ids are listed in numeric
    order, so 10.2.1 must follow 2.1.1 rather than precede it as a string sort would.
    """
    body = "".join(
        f'[[cell]]\nid = "{cid}"\nlevel = 1\nverdict = "{verdict}"\n{extra}'
        for cid, verdict, extra in (
            ("10.2.1", "partial", ""),
            ("2.1.1", "partial", ""),
            ("1.1.1", "pass", _FIXTURE_REVIEWER),
            ("1.1.2", "fail", 'reviewed_by = " "\n'),
            ("1.1.3", "needs-review", ""),
            ("1.1.4", "unverified", ""),
        )
    )
    cells = load_scorecard(_scorecard_file(tmp_path, body))
    text = "\n".join(status_lines(cells))
    assert (
        "reviewer 3 of 4 graded cells record no reviewer: "
        "2 with no reviewed_by key (2.1.1, 10.2.1), 1 with it blank (1.1.2). "
        "Unrecorded is not unreviewed" in text
    ), text


def test_status_prints_the_reviewer_line_when_nothing_is_missing() -> None:
    """A zero must print, so 'none missing' and 'the line was dropped' cannot look alike."""
    text = "\n".join(status_lines([Cell(id="1.1.1", level=1, verdict="pass", reviewed_by=_A_PASS)]))
    assert "reviewer 0 of 1 graded cells record no reviewer: 0 with no reviewed_by key, " in text
    assert "0 with it blank." in text
    assert "0 verify would refuse" in text


def _graded(cid: str, **kw: Any) -> Cell:
    return Cell(id=cid, level=1, verdict="partial", **kw)


def _closed(cid: str, **kw: Any) -> Cell:
    return _graded(cid, decision_closed=True, decision_closed_by="owner", **kw)


@pytest.mark.parametrize(
    ("kw", "state"),
    [({}, "absent"), ({"reviewed_by": ""}, "blank"), ({"reviewed_by": " "}, "blank")],
)
def test_check_reviewers_refuses_a_graded_cell_with_no_recorded_reviewer(
    kw: dict[str, str], state: str
) -> None:
    findings = Findings()
    check_reviewers([_graded("1.1.1", **kw)], findings, exceptions={})
    assert len(findings.problems) == 1, findings.problems
    assert findings.problems[0].startswith(
        f"1.1.1: graded cell records no reviewer (reviewed_by {state})"
    )
    assert not findings.advisories


def test_check_reviewers_ignores_ungraded_cells_and_passes_a_recorded_reviewer() -> None:
    """Negative control for the refusal above: same classifier, cells it must NOT refuse."""
    findings = Findings()
    cells = [
        _graded("1.1.1", reviewed_by=_A_PASS),
        Cell(id="1.1.2", level=1, verdict="needs-review"),
        Cell(id="1.1.3", level=1, verdict="unverified"),
    ]
    check_reviewers(cells, findings, exceptions={})
    assert findings.ok and not findings.advisories


def test_check_reviewers_passes_a_cell_on_the_exception_list() -> None:
    findings = Findings()
    check_reviewers([_graded("1.1.1")], findings, exceptions={"1.1.1": "known provenance"})
    assert findings.ok and not findings.advisories
    assert audit_reviewers([_graded("1.1.1")], {"1.1.1": "x"}).by_exception == ("1.1.1",)


def test_check_reviewers_passes_an_owner_closed_cell_whose_decision_closed_by_names_the_grader() -> (
    None
):
    """No reviewed_by, but the owner's closure records who settled it."""
    cell = _closed("1.1.1", reviewed_by="")
    findings = Findings()
    check_reviewers([cell], findings, exceptions={})
    assert findings.ok and not findings.advisories
    assert audit_reviewers([cell], {}).by_decision == ("1.1.1",)


def test_a_leftover_decision_closed_by_on_a_cell_that_is_not_closed_waives_nothing() -> None:
    """A reopened cell can keep its old `decision_closed_by`. Without the closure it covers nothing."""
    findings = Findings()
    check_reviewers([_graded("1.1.1", decision_closed_by="owner")], findings, exceptions={})
    assert len(findings.problems) == 1, findings.problems


@pytest.mark.parametrize(
    ("cells", "why"),
    [
        ([_graded("1.1.1", reviewed_by=_A_PASS)], "cell now records a reviewer"),
        ([_closed("1.1.1")], "an owner closure already covers it"),
        ([Cell(id="1.1.1", level=1, verdict="needs-review")], "cell is needs-review, not graded"),
        ([], "no such cell in the record"),
    ],
)
def test_a_stale_exception_entry_is_reported_and_not_fatal(cells: list[Cell], why: str) -> None:
    """The list may only shrink. An honest re-score makes an entry stale; that must be SAID, and it
    must not red the gate, because the re-score is the change that should land."""
    findings = Findings()
    check_reviewers(cells, findings, exceptions={"1.1.1": "known provenance"})
    assert findings.ok, findings.problems
    assert findings.advisory_kinds["reviewer"] == 1
    assert f"1.1.1: [[reviewer_exception]] entry is stale ({why})" in findings.advisories[0]


_EXC = '[[reviewer_exception]]\nid = "1.1.1"\nprovenance = "graded at seed commit abc"\n'


def test_the_exception_list_is_read_from_the_record(tmp_path: Path) -> None:
    sc = _scorecard_file(tmp_path, _EXC + _REVIEWER_CELL)
    assert load_reviewer_exceptions(sc) == {"1.1.1": "graded at seed commit abc"}
    assert load_reviewer_exceptions(_scorecard_file(tmp_path, _REVIEWER_CELL)) == {}


@pytest.mark.parametrize(
    ("entries", "match"),
    [
        ('[[reviewer_exception]]\nid = "1.1.1"\n', "non-blank `provenance`"),
        ('[[reviewer_exception]]\nid = "1.1.1"\nprovenance = "  "\n', "non-blank `provenance`"),
        ('[[reviewer_exception]]\nprovenance = "graded at abc"\n', "`id` must be a bare"),
        ('[[reviewer_exception]]\nid = "V1.1.1"\nprovenance = "a"\n', "`id` must be a bare"),
        ('[[reviewer_exception]]\nid = "1.1.1 "\nprovenance = "a"\n', "`id` must be a bare"),
        (
            '[[reviewer_exception]]\nid = "1.1.1"\nprovenance = "a"\n'
            '[[reviewer_exception]]\nid = "1.1.1"\nprovenance = "b"\n',
            "listed more than once",
        ),
        ('[reviewer_exception]\nid = "1.1.1"\nprovenance = "a"\n', "array of tables"),
        ('reviewer_exception = ["1.1.1"]\n', "array of tables"),
    ],
)
def test_a_malformed_exception_entry_fails_closed(tmp_path: Path, entries: str, match: str) -> None:
    """A malformed entry must not waive a refusal, and must raise ScorecardError (exit 2, could not
    measure), never a traceback. Each arm is placed BEFORE the cell so placement is not what fires."""
    with pytest.raises(ScorecardError, match=match):
        load_reviewer_exceptions(_scorecard_file(tmp_path, entries + _REVIEWER_CELL))


def test_an_exception_table_after_the_first_cell_is_refused(tmp_path: Path) -> None:
    """apply.py reads a table sitting after a [[cell]] as part of that cell, and a rewrite drops it."""
    with pytest.raises(ScorecardError, match="must come before the first"):
        load_reviewer_exceptions(_scorecard_file(tmp_path, _REVIEWER_CELL + _EXC))


@pytest.mark.parametrize("value", ["false", "0", "[]"])
def test_a_non_string_decision_closed_by_is_refused_at_load(tmp_path: Path, value: str) -> None:
    """`str(false)` would read as a name and waive the reviewer gate through the closure arm."""
    body = (
        _REVIEWER_CELL + 'decision_closed = true\ndecision_closed_verdict = "pass"\n'
        f"decision_closed_by = {value}\n"
    )
    with pytest.raises(ScorecardError, match="`decision_closed_by` must be a string"):
        load_scorecard(_scorecard_file(tmp_path, body))


_ANCHOR = (
    '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n'
)


def test_verify_exits_1_and_prints_FAIL_for_an_uncovered_cell(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """End to end through `main`: the refusal is a problem, so the gate goes red."""
    sc, corpus, engine = _sibling_fixture(tmp_path, "SIZE = 64\n", _ANCHOR, reviewer="")
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    assert rc == 1
    assert (
        "FAIL 1.1.1: graded cell records no reviewer (reviewed_by absent)"
        in capsys.readouterr().err
    )


def test_verify_passes_a_cell_the_record_lists_as_an_exception(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The same record plus one `[[reviewer_exception]]` entry: verify reads it and goes green."""
    sc, corpus, engine = _sibling_fixture(
        tmp_path, "SIZE = 64\n", _ANCHOR, reviewer="", preamble=_EXC
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    assert rc == 0, capsys.readouterr().err


def test_status_reports_coverage_and_what_verify_would_refuse() -> None:
    cells = [
        _graded("2.1.1"),
        _closed("3.1.1"),
        _graded("1.1.1", reviewed_by=""),
        _graded("4.1.1", reviewed_by=_A_PASS),
    ]
    exceptions = {"2.1.1": "graded at seed abc", "4.1.1": "graded at seed abc"}
    text = "\n".join(status_lines(cells, exceptions))
    assert (
        "Covered: 1 by an owner closure (3.1.1), 1 by the record's [[reviewer_exception]] list "
        "(2.1.1); 1 verify would refuse (1.1.1); "
        "STALE exception entries, remove them: 4.1.1 (cell now records a reviewer)" in text
    ), text


def test_main_status_needs_no_corpus_and_prints_provenance_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--status` is a pure scorecard read, so requiring `--corpus` would be friction with no purpose,
    and the provenance header is the FIRST thing on stdout -- before any number it qualifies."""
    _, clone = _origin_and_clone(tmp_path)
    sc = _scorecard_file(
        clone,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\nlast_verified = "2026-08-09"\n',
    )
    rc = main(["--status", "--scorecard", str(sc), "--root", str(clone)])
    out = capsys.readouterr().out.splitlines()
    assert rc == 0
    assert out[0].startswith("# asvs-status scorecard=")
    assert any(line.startswith("cells 1:") for line in out)


def test_main_status_exits_2_on_an_unreadable_scorecard_and_still_prints_provenance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 2 is could-not-measure. NEVER 1: a query that borrows the gate's failure code gets wired
    into CI as a gate, and this one checks nothing about the posture.

    The header still prints, so even the failure is attributable to a ref.
    """
    _, clone = _origin_and_clone(tmp_path)
    rc = main(["--status", "--scorecard", str(clone / "absent.toml"), "--root", str(clone)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out.startswith("# asvs-status scorecard=")
    assert "refusing to report a pass on a missing file" in captured.err


def test_status_does_not_run_the_gate_and_cannot_return_the_gates_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative control on the exit code: a scorecard whose anchor is broken still exits 0 under
    `--status`, because `--status` does not check anchors. If someone later wires verification into
    this path, the 41-second cost and this assertion land at the same moment."""
    _, clone = _origin_and_clone(tmp_path)
    sc = _scorecard_file(
        clone,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        "  [[cell.evidence]]\n"
        '  path = "nowhere/absent.py"\n  line = 1\n  expect = "token_that_does_not_exist"\n',
    )
    rc = main(["--status", "--scorecard", str(sc), "--root", str(clone)])
    capsys.readouterr()
    assert rc == 0


# --- prove-absences: the counters must be reconcilable against the population they came from ------


def test_prove_absences_records_the_population_it_saw(tmp_path: Path) -> None:
    """`checked_absences` is set BEFORE any outcome branch, so it is right whichever branch is taken.

    Falsified by moving the increment inside `_prove_one` after the `mutation_path` guard: the skipped
    claim then goes uncounted and the first assertion goes RED. Restored.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)
    proved = _live_claim(
        'def scan(p): return "infected"', "scanner.py", "test_scanner.py::test_clean"
    )
    skipped = Cell(
        id="1.1.2",
        level=1,
        verdict="fail",
        absence=(Absence(pattern="x", positive_control="y", mutation="import x"),),
    )
    findings = prove_absences([proved, skipped], tmp_path)
    assert findings.checked_absences == 2
    assert findings.proved_absences == 1
    assert findings.skipped_absences == 1


def test_prove_absences_counters_close_against_the_population(tmp_path: Path) -> None:
    """The accounting identity on `Findings`, with BOTH sides computed from a real run::

        checked_absences - proved_absences - static_screened - skipped_absences
            == claims that ended in a problem-only branch

    The left side is the counters. The right side is DERIVED FROM `problems` -- the set of distinct
    cell ids that raised one -- rather than typed in as a constant, and that difference is the whole
    point of this test. The version it replaces asserted `remainder == 1` against a hand-chosen
    fixture: true of that fixture, silent about the identity. It is exactly why three more
    problem-only branches could be added (the two mutation screens and the restore verification)
    while the prose enumerating them went stale, and nothing moved.

    The derivation is valid only while no claim is BOTH counted and problem-bearing -- the static
    backstop's SUSPECT finding is precisely that shape -- so the screened claim here deliberately
    carries no `raise`, and the assertion below pins that it stayed out of `problems`. Cell 1.1.2
    carries TWO claims and every other cell carries one; because both of 1.1.2's end in a COUNTED
    branch, no cell id can reach `problems` twice, so a cell id still names at most one problem-only
    claim and the set-dedupe below stays exact. A cell with two PROBLEM-only claims would break that
    derivation silently, which is why the multi-claim cell is a counted one on purpose.

    What is NOT asserted, and must not be: that `len(problems)` is the right-hand side. It is not,
    for the SUSPECT reason above; asserting that equality would pin a false identity.

    Falsified by giving a `_screen_mutation` refusal a counter (`static_screened += 1` beside the
    PROVE-ERROR -- the fold this design rejected): MEASURED RED at the identity assertion, reporting
    "counters leave 2 unaccounted for, but 3 claim(s) ended in a problem-only branch". Falsified
    again by guarding the `checked_absences` increment on `a.mutation_path`, which undercounts the
    population: MEASURED RED at the fixture-shape assertion below (5 != 6), and the identity would
    have caught it a line later (remainder 2 against 3 problem-only claims) had the shape check not
    named it first. Falsified a third time, independently, by giving the not-a-file PROVE-ERROR a
    counter (`skipped_absences += 1`): MEASURED RED at the identity assertion, "counters leave 2
    unaccounted for, but 3 claim(s) ended in a problem-only branch: ['1.1.4', '1.1.5', '1.1.6']".
    Falsified a fourth time by degenerating the prover's inner loop to `c.absence[:1]`, which is what
    the two-claim cell exists to catch: MEASURED RED at the fixture-shape assertion (6 != 7). All
    injections applied to the code and removed after measuring, each verified by a clean `git status`.
    """
    _module(tmp_path, "scanner.py", _SCANNER)
    _module(tmp_path, "quiet.py", "VALUE = 1\n")
    _obs_test(tmp_path, "test_scanner.py", _OBS_TEST)

    def _cell(cell_id: str, **absence: str) -> Cell:
        return Cell(
            id=cell_id,
            level=1,
            verdict="fail",
            absence=(Absence(pattern="x", positive_control="y", **absence),),
        )

    # Three counted outcomes, one per counter.
    proved = _cell(
        "1.1.1",
        mutation='def scan(p): return "infected"',
        mutation_path="scanner.py",
        observable="test_scanner.py::test_clean",
    )
    # 1.1.2 carries TWO claims, and it is the only fixture in this file that carries more than one:
    # every other `absence=` tuple in the suite has length 1, so the prover's inner `for a in
    # c.absence` loop is otherwise never driven past its first element and `checked_absences`
    # counting CLAIMS is indistinguishable from it counting CELLS. That is the one property of
    # #304's `test_the_prove_summary_reports_the_total_it_saw` this test did not supersede when it
    # replaced it. Both claims are `skipped` (no `mutation_path`) so the cell stays out of
    # `problems` -- see the docstring on why the multi-claim cell must be a counted one.
    skipped = Cell(
        id="1.1.2",
        level=1,
        verdict="fail",
        absence=(
            Absence(pattern="x", positive_control="y", mutation="import x"),
            Absence(pattern="x2", positive_control="y2", mutation="import y"),
        ),
    )
    screened = _cell("1.1.3", mutation="VALUE = 2", mutation_path="quiet.py")  # no `raise`

    # Three of the eight problem-only branches, chosen to span the pre-existing and the new: a
    # mutation_path that is not a file, one that escapes the tree, and a screen refusal.
    not_a_file = _cell("1.1.4", mutation="import x", mutation_path="not_a_file.py")
    escapes = _cell(
        "1.1.5",
        mutation='def scan(p): return "infected"',
        mutation_path="../escape.py",
        observable="test_scanner.py::test_clean",
    )
    refused = _cell(
        "1.1.6",
        mutation='def scan():\n    return "infected"',  # real symbol is scan(p)
        mutation_path="scanner.py",
        observable="test_scanner.py::test_clean",
    )

    f = prove_absences([proved, skipped, screened, not_a_file, escapes, refused], tmp_path)

    # Non-vacuity: the identity holds trivially over an empty population, so pin the fixture shape
    # before asserting anything derived from it. SEVEN claims across SIX cells -- the inequality is
    # the point, and it is what makes a claim/cell confusion in the prover reddable.
    assert f.checked_absences == 7

    # THE IDENTITY, asserted before the per-counter checks below so that it -- and not a narrower
    # assertion that happens to sit earlier in the file -- is what a miscount reddens.
    problem_claims = {p.split(":", 1)[0] for p in f.problems}
    assert "1.1.3" not in problem_claims, (
        "the screened claim raised a problem too, so it is counted AND problem-bearing and the "
        f"right-hand side below is no longer derivable this way: {f.problems}"
    )
    remainder = f.checked_absences - f.proved_absences - f.static_screened - f.skipped_absences
    assert remainder == len(problem_claims), (
        f"identity broken: counters leave {remainder} unaccounted for, but "
        f"{len(problem_claims)} claim(s) ended in a problem-only branch: {sorted(problem_claims)}"
    )

    # Attribution, not the identity: which counter moved, so a break names itself. `skipped` is 2,
    # not 1, because cell 1.1.2 carries two claims -- a prover that iterated cells instead of claims
    # would read 1 here even with the identity closing, since it would undercount both sides.
    assert f.proved_absences == 1 and f.skipped_absences == 2 and f.static_screened == 1


def test_prove_absences_summary_prints_the_population_before_the_parts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A run that scanned N claims and a run that scanned zero must not print equally plausible
    counter sets. Without `saw N` they do: all four numbers are zero in both.

    Falsified by deleting the `saw ... absence claim(s);` term from `_run_prove_absences`: both
    assertions go RED. Restored.
    """
    # The record sits beside the tree, not in it: a root that holds the record is refused (#5461).
    tree = tmp_path / "tree"
    tree.mkdir()
    _module(tree, "scanner.py", _SCANNER)
    _obs_test(tree, "test_scanner.py", _OBS_TEST)
    sc = tmp_path / "sc.toml"
    _biting_scorecard(sc, "scanner.py")
    rc = main(["--scorecard", str(sc), "--root", str(tree), "--prove-absences"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "prove-absences: saw 1 absence claim(s);" in out
    assert "proved 1 by mutation" in out


def test_prove_absences_summary_negative_control_an_empty_run_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The negative control: a scorecard with NO absence claims must say so, not print four zeroes
    that read like a clean pass over a real population. It REFUSES, exit 2: a `saw 0` summary on
    exit 0 still read as a pass to a CI step that only checks the code (BACKLOG #5461)."""
    sc = tmp_path / "sc.toml"
    sc.write_text(
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "unverified"\n',
        encoding="utf-8",
    )
    tree = tmp_path / "tree"
    tree.mkdir()
    rc = main(["--scorecard", str(sc), "--root", str(tree), "--prove-absences"])
    assert rc == 2
    assert "no absence claims" in capsys.readouterr().err


# --- sym + ctx: WHERE in the structure, and it is a DISPLACEMENT signal ---------------------------
#
# Measured 2026-08-09, vault origin/main 1a59e4a1's anchors against engine tree 4667e945: over the
# 1,712 Python anchors that locate and parse, 536 (31.3%) sit in a (sym, ctx) region wider than the
# 81 lines the retired +/-40 window covered -- so sym/ctx alone is LOOSER for those, and this is
# additive to the drift advisory rather than a replacement for it. The brief's 38.4%/639 reproduces
# at 634 under the looser symbol-only region definition; both support the same conclusion.

_NESTED = '''\
"""Module docstring."""

TOP = 1


class Store:
    """A store."""

    def revoke(self, keep):
        rows = []
        try:
            rows = self.query()
        except OSError:
            rows = []
        if keep:
            for r in rows:
                if r.stale:
                    self.drop(r)
        return rows


def loose():
    return TOP
'''


def _sym_ctx(text: str, token: str) -> tuple[str, str] | None:
    return derive_sym_ctx(text, text.count("\n", 0, text.index(token)) + 1)


def test_sym_ctx_derives_module_level_as_two_empty_strings() -> None:
    """`""` is the assertion "module level, unnested" -- a real claim, not a missing value."""
    assert _sym_ctx(_NESTED, "TOP = 1") == ("", "")


def test_sym_ctx_derives_the_enclosing_symbol_dotted() -> None:
    assert _sym_ctx(_NESTED, "rows = self.query()") == ("Store.revoke", "Try.body")
    assert _sym_ctx(_NESTED, "return TOP") == ("loose", "")


def test_sym_ctx_names_the_handler_limb_not_the_body_limb() -> None:
    """`Try.body` and `Try.handlers` are different regions and a statement moving between them is
    exactly the displacement this field exists to notice.

    The handler's own `ExceptHandler.body` is deliberately NOT a second chain element: it is reachable
    only through `Try.handlers`, so recording it would double every handler chain for no added
    discrimination.
    """
    assert _sym_ctx(_NESTED, "rows = self.query()") == ("Store.revoke", "Try.body")
    assert _sym_ctx(_NESTED, "except OSError") == ("Store.revoke", "Try.handlers")


def test_sym_ctx_chains_nested_blocks_outermost_first() -> None:
    assert _sym_ctx(_NESTED, "self.drop(r)") == ("Store.revoke", "If.body>For.body>If.body")


def test_sym_ctx_resets_the_chain_at_a_symbol_boundary() -> None:
    """A block chain is meaningful only inside the symbol holding it. A nested function inside a
    `try` must not inherit `Try.body`, or every helper defined in a guarded block reads as guarded.

    Falsified by deleting the `ctx.clear()` in `sym_ctx_at`: the inner function's ctx becomes
    `Try.body` and this goes RED. Restored.
    """
    src = "def outer():\n    try:\n        def inner():\n            return 1\n    except OSError:\n        pass\n"
    assert derive_sym_ctx(src, 4) == ("outer.inner", "")


def test_sym_ctx_is_None_when_the_file_will_not_parse() -> None:
    assert derive_sym_ctx("def f(\n", 1) is None


def test_sym_ctx_is_not_indentation_the_12_3_5_non_event(tmp_path: Path) -> None:
    """CELL 12.3.5's SHAPE, and the reason this field is `ctx` rather than an indent check.

    12.3.5 carries the identical 4-versus-8 indent mismatch as 10.5.4 and is a NON-EVENT: a
    hand-trimming slip, with the statement's position in the control flow unchanged at both ends.
    Here the same statement is re-indented under a block that already contained it. Indentation
    changed; `ctx` did not, and correctly does not fire.

    Falsified by deriving from `len(line) - len(line.lstrip())` instead of the block chain: the two
    derivations differ and this goes RED. Restored.
    """
    before = "def f():\n    if x:\n        do_it()\n"
    after = "def f():\n    if x:\n            do_it()\n"  # slipped indent, same block
    assert _sym_ctx(before, "do_it()") == _sym_ctx(after, "do_it()") == ("f", "If.body")


def test_sym_ctx_DOES_fire_when_a_statement_is_welded_into_a_try_the_10_5_4_shape() -> None:
    """The other half: 10.5.4's shape, where the statement really did change control-flow region.

    And the honest reading of it -- that change was a HARDENING. The signal fired correctly and the
    finding was "your reasoning is stale", not "something is broken". Its security-relevant precision
    on the only datum the corpus offers is 0 of 1.
    """
    before = "def f():\n    conn.rollback()\n"
    after = "def f():\n    try:\n        conn.rollback()\n    except OSError:\n        pass\n"
    assert _sym_ctx(before, "conn.rollback()") == ("f", "")
    assert _sym_ctx(after, "conn.rollback()") == ("f", "Try.body")


# --- validation: malformed is FATAL, mismatched is ADVISORY ---------------------------------------


def test_malformed_ctx_names_an_unknown_node_type() -> None:
    assert "not a block statement" in (malformed_sym_ctx(None, "Tyr.body") or "")


def test_malformed_ctx_names_a_field_the_node_does_not_have() -> None:
    """`With` has no `orelse`. The table that validates is the table the deriver walks, so an accepted
    chain is one the deriver can actually produce."""
    assert "does not have" in (malformed_sym_ctx(None, "With.orelse") or "")


def test_malformed_sym_rejects_a_non_identifier() -> None:
    assert "dotted Python identifier" in (malformed_sym_ctx("Store revoke()", None) or "")


def test_wellformed_sym_and_ctx_pass_validation() -> None:
    assert malformed_sym_ctx("Store.revoke", "Try.body>If.orelse") is None
    assert malformed_sym_ctx("", "") is None  # module level, unnested: a claim, and a valid one
    assert malformed_sym_ctx(None, None) is None  # not asserted


def test_a_malformed_ctx_is_FATAL_because_no_code_movement_can_cause_it(tmp_path: Path) -> None:
    """The only fatal outcome in this feature. A chain the deriver cannot produce would advise
    forever without ever matching, and the fix is unambiguous.

    Falsified by downgrading the `malformed_sym_ctx` branch in `_check_sym_ctx` to an advisory:
    `not f.ok` goes RED. Restored.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text("def f():\n    do_it()\n", encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 2, "do_it()", ctx="Nope.body"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok
    assert "not a block statement" in f.problems[0]


def test_sym_ctx_on_a_non_python_file_is_FATAL(tmp_path: Path) -> None:
    """Markdown has no enclosing symbol. Recording one is an authoring error no derivation can ever
    confirm or deny, so it is refused rather than left as a permanent silent pass."""
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "SECURITY.md").write_text("deny by default\n", encoding="utf-8")
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="pass",
            evidence=(Anchor("docs/SECURITY.md", 1, "deny by default", sym="f"),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert not f.ok and "non-Python file" in f.problems[0]


def test_a_MISMATCHED_ctx_is_ADVISORY_never_fatal(tmp_path: Path) -> None:
    """THE severity decision, and it is load-bearing.

    A mismatch means the token moved into a different control-flow region. On the only datum the
    corpus offers -- 10.5.4 -- that movement was a HARDENING. A check that redded the gate on it
    would have demanded a rollback of a security improvement. So: advisory.

    Falsified by appending to `problems` instead of `advisories` in `_check_sym_ctx`: `f.ok` goes RED.
    Restored.
    """
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "def f():\n    try:\n        conn.rollback()\n    except OSError:\n        pass\n",
        encoding="utf-8",
    )
    cells = [
        Cell(
            id="10.5.4",
            level=3,
            verdict="pass",
            evidence=(Anchor("messagefoundry/m.py", 3, "conn.rollback()", sym="f", ctx=""),),
        )
    ]
    f = Findings()
    check_anchors(cells, tmp_path, f)
    assert f.ok and f.problems == []
    assert len(f.advisories) == 1
    assert "DISPLACEMENT, not a defect" in f.advisories[0]
    assert "HARDENING" in f.advisories[0]
    assert "ctx=''" in f.advisories[0] and "ctx='Try.body'" in f.advisories[0]


def test_sym_and_ctx_are_validated_INDEPENDENTLY(tmp_path: Path) -> None:
    """An anchor may assert one and not the other, and asserting neither is not agreement."""
    (tmp_path / "messagefoundry").mkdir()
    (tmp_path / "messagefoundry" / "m.py").write_text(
        "def f():\n    if x:\n        do_it()\n", encoding="utf-8"
    )
    sym_only = Anchor("messagefoundry/m.py", 3, "do_it()", sym="WRONG")
    ctx_only = Anchor("messagefoundry/m.py", 3, "do_it()", ctx="If.body")
    neither = Anchor("messagefoundry/m.py", 3, "do_it()")

    f = Findings()
    check_anchors([Cell(id="1.1.1", level=1, verdict="pass", evidence=(sym_only,))], tmp_path, f)
    assert len(f.advisories) == 1 and "sym=" in f.advisories[0]

    g = Findings()
    check_anchors([Cell(id="1.1.1", level=1, verdict="pass", evidence=(ctx_only,))], tmp_path, g)
    assert g.advisories == []  # ctx is right, so nothing to say

    h = Findings()
    check_anchors([Cell(id="1.1.1", level=1, verdict="pass", evidence=(neither,))], tmp_path, h)
    assert h.advisories == [] and h.checked_sym_ctx == 0


def test_sym_ctx_is_ADDITIVE_to_the_drift_advisory_and_neither_replaces_the_other(
    tmp_path: Path,
) -> None:
    """THE MANDATED PROPERTY, asserted rather than asserted-in-prose. Three anchors, three outcomes:

      - moved a long way, same region        -> drift only    (sym/ctx would have missed it)
      - did not move, region changed         -> sym/ctx only  (drift would have missed it)
      - moved AND region changed             -> both

    Measured, 536 of 1,712 Python anchors sit in a (sym, ctx) region wider than the retired 81-line
    window, so replacing drift with this loses detection on roughly a third of the record.

    Falsified by making `_check_sym_ctx` return early whenever the line drifted (i.e. treating them as
    alternatives): the second and third counts go RED. Restored.
    """
    (tmp_path / "messagefoundry").mkdir()
    body = (
        "def f():\n"
        + "".join(f"    pad_{i} = {i}\n" for i in range(200))
        + "    moved_far = 1\n"
        + "def g():\n    try:\n        welded = 2\n    except OSError:\n        pass\n"
    )
    (tmp_path / "messagefoundry" / "m.py").write_text(body, encoding="utf-8")

    # moved a long way, still in `f` and still unnested: drift fires, sym/ctx does not.
    drift_only = Anchor("messagefoundry/m.py", 3, "moved_far = 1", sym="f", ctx="")
    # Recorded at its TRUE line, so drift stays silent and only the region change speaks.
    # def f=1, 200 pads=2..201, moved_far=202, def g=203, try=204, welded=205.
    region_only = Anchor("messagefoundry/m.py", 205, "welded = 2", sym="g", ctx="")

    f1 = Findings()
    check_anchors([Cell(id="1.1.1", level=1, verdict="pass", evidence=(drift_only,))], tmp_path, f1)
    assert len(f1.advisories) == 1 and "navigation aid" in f1.advisories[0]

    f2 = Findings()
    check_anchors(
        [Cell(id="1.1.2", level=1, verdict="pass", evidence=(region_only,))], tmp_path, f2
    )
    assert len(f2.advisories) == 1 and "DISPLACEMENT" in f2.advisories[0]

    both = Anchor("messagefoundry/m.py", 1, "welded = 2", sym="g", ctx="")
    f3 = Findings()
    check_anchors([Cell(id="1.1.3", level=1, verdict="pass", evidence=(both,))], tmp_path, f3)
    assert len(f3.advisories) == 2
    assert any("navigation aid" in x for x in f3.advisories)
    assert any("DISPLACEMENT" in x for x in f3.advisories)


def test_load_reads_sym_and_ctx_and_absent_stays_None(tmp_path: Path) -> None:
    """ABSENT and EMPTY are different claims. Defaulting absent to `""` would turn every one of the
    1,980 un-backfilled anchors into an assertion of "module level, unnested" overnight.

    Falsified by changing the loader to `str(e.get("sym", ""))`: the `is None` assertions go RED.
    Restored.
    """
    sc = _scorecard_file(
        tmp_path,
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        "  [[cell.evidence]]\n"
        '  path = "m.py"\n  line = 1\n  expect = "x"\n'
        "  [[cell.evidence]]\n"
        '  path = "m.py"\n  line = 2\n  expect = "y"\n  sym = "f"\n  ctx = "Try.body"\n'
        "  [[cell.evidence]]\n"
        '  path = "m.py"\n  line = 3\n  expect = "z"\n  sym = ""\n  ctx = ""\n',
    )
    absent, filled, empty = load_scorecard(sc)[0].evidence
    assert absent.sym is None and absent.ctx is None
    assert filled.sym == "f" and filled.ctx == "Try.body"
    assert empty.sym == "" and empty.ctx == ""


def test_the_summary_reports_how_much_of_the_record_sym_ctx_actually_reached(
    tmp_path: Path,
) -> None:
    """Coverage is printed because backfill has not happened yet. A structural check that reaches 1 of
    3 anchors while printing like a whole-corpus result is the overstatement this pass keeps fixing.

    Falsified by deleting the `sym/ctx asserted on` line from `form_summary`: this goes RED. Restored.
    """
    f = Findings(checked_anchors=3, checked_sym_ctx=1)
    f.anchor_forms.update({"code": 3})
    text = "\n".join(form_summary(f))
    assert "sym/ctx asserted on 1 of 3 anchor(s)" in text
    assert "absence of the field is NOT agreement" in text


def test_summary_sym_ctx_negative_control_says_nothing_extra_at_full_coverage() -> None:
    """The qualifier appears only when coverage is partial, so it cannot become wallpaper."""
    f = Findings(checked_anchors=2, checked_sym_ctx=2)
    f.anchor_forms.update({"code": 2})
    text = "\n".join(form_summary(f))
    assert "sym/ctx asserted on 2 of 2 anchor(s)" in text
    assert "NOT agreement" not in text


def test_the_walk_descends_THROUGH_a_handler_into_its_nested_blocks() -> None:
    """DESCENT, which is a different property from whether the handler is RECORDED.

    Added after an injection that should have failed did not: deleting `ExceptHandler` from
    `_TRANSPARENT` silently stopped the walk descending instead of starting to record, so the chain
    came out identical by a different route and no test could tell. Descent and recording now come
    from two tables, and this test drives descent -- a statement nested inside an `if` inside an
    `except` body is only reachable if the walk goes THROUGH the handler.

    Falsified by removing `ExceptHandler` from `_DESCEND_ONLY`: the chain truncates to
    `Try.handlers` and this goes RED. Restored.
    """
    src = (
        "def f():\n"
        "    try:\n"
        "        risky()\n"
        "    except OSError:\n"
        "        if retry:\n"
        "            recover()\n"
    )
    assert derive_sym_ctx(src, 6) == ("f", "Try.handlers>If.body")


def test_a_handler_contributes_no_chain_element_of_its_own() -> None:
    """RECORDING, the other half. `ExceptHandler.body` would double every handler chain for no added
    discrimination, because a handler is reachable by exactly one route its parent already names.

    Falsified by removing `ExceptHandler` from `_TRANSPARENT`: the chain becomes
    `Try.handlers>ExceptHandler.body>If.body` and this goes RED. Restored.
    """
    src = (
        "def f():\n"
        "    try:\n"
        "        risky()\n"
        "    except OSError:\n"
        "        if retry:\n"
        "            recover()\n"
    )
    _, ctx = derive_sym_ctx(src, 6) or ("", "")
    assert "ExceptHandler" not in ctx


def test_descent_and_transparency_tables_do_not_drift_apart() -> None:
    """They are separate by design, so nothing else would notice one gaining an entry the other
    lacks. A node in `_DESCEND_ONLY` but not `_TRANSPARENT` would start emitting a chain element
    nobody authored; the reverse would make a transparent node undescendable."""
    assert frozenset(_DESCEND_ONLY) == _TRANSPARENT


# --- the structured blocker record (owner ruling, G19 part b, 2026-08-11) ------------------------
#
# A `fail` cannot, on its own, distinguish "we have not got to it" from "no correct code can move
# it". The blocker record says which, and -- the part that matters -- carries a re-probe cadence so
# the external condition cannot rot invisibly. These tests exist because the ruling was made on a
# probe that was already three weeks stale with no cadence recorded.

_BLOCKED_CELL = """
[[cell]]
id = "1.1.1"
level = 1
verdict = "fail"
residual = "held down by something outside our control"
  [cell.blocker]
  blocked_by = "upstream-stdlib"
  reason = "the interpreter exposes no API for it"
  evidence = "a ctypes probe found zero symbols, against a live control"
  unblock_signal = "the stdlib ships the API"
  unblock_probe = "python -c 'import ssl; print(dir(ssl))'"
  checked_on = "2026-07-20"
  recheck_days = 90
  [[cell.evidence]]
  path = "messagefoundry/m.py"
  line = 1
  expect = "x"
"""


def test_a_well_formed_blocker_loads_and_attaches(tmp_path: Path) -> None:
    cell = load_scorecard(_scorecard_file(tmp_path, _BLOCKED_CELL))[0]
    assert cell.blocker is not None
    assert cell.blocker.blocked_by == "upstream-stdlib"
    assert cell.blocker.recheck_days == 90


@pytest.mark.parametrize(
    "field",
    [
        "blocked_by",
        "reason",
        "evidence",
        "unblock_signal",
        "unblock_probe",
        "checked_on",
        "recheck_days",
    ],
)
def test_a_partial_blocker_record_is_refused(tmp_path: Path, field: str) -> None:
    """Every field is load-bearing. A reason with no probe, or a probe with no date, reads as
    diligence and carries none -- the compensating-control-on-a-false-premise shape arriving
    through the fix."""
    body = _BLOCKED_CELL.replace(f"  {field} = ", f"  removed_{field} = ", 1)
    with pytest.raises(ScorecardError, match="partial blocker record is a comment"):
        load_scorecard(_scorecard_file(tmp_path, body))


def test_a_blocker_on_a_non_fail_verdict_is_refused(tmp_path: Path) -> None:
    """A blocked PARTIAL is a real thing; admitting one is a ruling, not a default."""
    body = _BLOCKED_CELL.replace('verdict = "fail"', 'verdict = "partial"', 1)
    with pytest.raises(ScorecardError, match="only meaningful on verdict 'fail'"):
        load_scorecard(_scorecard_file(tmp_path, body))


def test_a_non_iso_checked_on_is_refused(tmp_path: Path) -> None:
    body = _BLOCKED_CELL.replace('checked_on = "2026-07-20"', 'checked_on = "last July"', 1)
    with pytest.raises(ScorecardError, match="must be an ISO date"):
        load_scorecard(_scorecard_file(tmp_path, body))


def test_a_cadence_that_never_comes_due_is_refused(tmp_path: Path) -> None:
    """recheck_days = 0 is indistinguishable from having no cadence, which is the defect."""
    body = _BLOCKED_CELL.replace("recheck_days = 90", "recheck_days = 0", 1)
    with pytest.raises(ScorecardError, match="never comes due"):
        load_scorecard(_scorecard_file(tmp_path, body))


def test_overdue_is_computed_not_asserted(tmp_path: Path) -> None:
    """Overdue is a REPORTING state, not a load error -- a stale probe must not red the gate and
    block unrelated pull requests on a calendar date. So it loads, and the staleness is a number."""
    import datetime

    stale = (datetime.date.today() - datetime.timedelta(days=400)).isoformat()
    body = _BLOCKED_CELL.replace('checked_on = "2026-07-20"', f'checked_on = "{stale}"', 1)
    cell = load_scorecard(_scorecard_file(tmp_path, body))[0]
    assert cell.blocker is not None
    assert cell.blocker.days_overdue(datetime.date.today()) == 400 - 90
    # And a current one reports zero rather than a negative number.
    fresh = load_scorecard(_scorecard_file(tmp_path, _BLOCKED_CELL))[0]
    assert fresh.blocker is not None
    assert fresh.blocker.days_overdue(datetime.date.fromisoformat("2026-07-21")) == 0


# ---------------------------------------------------------------------------------------------
# The coordinates of a number: --root required in verify mode, the ratio's real numerator and
# denominator, and both refs inside the sentence.
#
# All three close ONE mechanism. Measured across 60 incidents in the vault history, not one ASVS
# number was arithmetically wrong; every one was correct output published without the coordinates
# that make it a fact. So these do not make the tool more accurate -- it was already accurate --
# they make a correct number harder to transcribe into a false one.
# ---------------------------------------------------------------------------------------------


def _sibling_fixture(
    tmp_path: Path,
    module_body: str,
    cell_body: str,
    *,
    reviewer: str = _FIXTURE_REVIEWER,
    preamble: str = "",
) -> tuple[Path, Path, Path]:
    """Record and engine tree as SIBLINGS, which is the production topology.

    The record lives in the vault; ``--root`` names a separate engine checkout. Returns
    (scorecard, corpus, engine). ``reviewer=""`` leaves the cell's ``reviewed_by`` key OUT (absent,
    not blank). ``preamble`` goes between the ``[scorecard]`` header and the cell, which is where a
    ``[[reviewer_exception]]`` table must sit.
    """
    corpus = _corpus_file(tmp_path, {"1.1.1": 1})
    engine = tmp_path / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text(module_body, encoding="utf-8")
    sc = _scorecard_file(
        tmp_path,
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n'
        + preamble
        + '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        + reviewer
        + cell_body,
    )
    return sc, corpus, engine


def test_verify_refuses_to_run_without_an_explicit_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--root`` used to default to ``Path.cwd()``, so a verify pass that named no tree still
    produced a confident, self-consistent number about whatever tree the shell happened to be in.

    Measured 2026-08-18 from the vault, which carries its own tracked copy of ``messagefoundry/``:
    the explicit root gave 183 stale / 0 fatal / exit 0, the default gave 1273 stale / 269 fatal /
    exit 1. Both printed without naming a tree.

    Falsified by restoring ``default=Path.cwd()``: this returns 0 or 1 instead of 2.
    """
    sc, corpus, _engine = _sibling_fixture(
        tmp_path,
        "SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus)])
    err = capsys.readouterr().err
    # 2 is "could not measure", never 0 and never confused with clean.
    assert rc == 2
    assert "--root is required to verify" in err
    assert "unattributable" in err


def test_verify_refuses_a_root_that_contains_the_scorecard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second half: an EXPLICIT ``--root`` that happens to be the tree holding the record.

    That resolves the anchors against the repo which stores the record rather than the engine --
    the same wrong answer, arrived at deliberately instead of by default.

    Falsified by deleting the ``is_relative_to`` guard: this returns 0.
    """
    sc, corpus, _engine = _sibling_fixture(
        tmp_path,
        "SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n',
    )
    # tmp_path holds the scorecard, so it is exactly the tree that must be refused.
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(tmp_path)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "CONTAINS the scorecard" in err
    assert "self-consistent, wrong answer" in err


def test_the_containment_guard_permits_the_shape_ci_actually_runs(tmp_path: Path) -> None:
    """CONTAINMENT, not same-repository, and the difference decides whether the gate can run at all.

    The vault's own workflow runs from the vault root with ``--root engine`` and
    ``--scorecard docs/security/asvs-scorecard.toml``. Those share a workspace, so a same-repo or
    common-ancestor test would refuse the sanctioned run and the gate would fail closed forever on
    its own correct invocation. ``vault/engine`` does not CONTAIN ``vault/docs/security/...``, so
    this shape must pass.

    Falsified by widening the guard to a common-ancestor test: this returns 2.
    """
    workspace = tmp_path / "workspace"
    engine = workspace / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text("SIZE = 64\n", encoding="utf-8")
    record_dir = workspace / "docs" / "security"
    record_dir.mkdir(parents=True)
    corpus = _corpus_file(tmp_path, {"1.1.1": 1})
    sc = record_dir / "asvs-scorecard.toml"
    sc.write_text(
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n'
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        + _FIXTURE_REVIEWER
        + '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n',
        encoding="utf-8",
    )
    assert main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)]) == 0


def test_status_still_defaults_the_root(tmp_path: Path) -> None:
    """``--status`` is the one-second answer to "what does the record say" and needs NO engine tree.

    Requiring ``--root`` there would put an engine checkout between a person and the only fast,
    correct read of the record -- which is the other half of the problem this change exists to fix.
    So the requirement is scoped to verify mode, and that scoping is pinned here.

    Falsified by moving the ``args.root is None`` check above the ``--status`` branch: returns 2.
    """
    sc = _scorecard_file(
        tmp_path,
        '[scorecard]\nasvs_version = "5.0.0"\n[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "na"\n'
        'residual = "not applicable, with a reason"\n',
    )
    assert main(["--scorecard", str(sc), "--status"]) == 0


def test_a_sym_mismatch_does_not_inflate_the_stale_line_count(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """THE HEADLINE DEFECT. The sentence divided ``len(advisories)`` by an anchor count while saying
    "anchors carry a stale line number". ``advisories`` holds five different facts.

    Measured 2026-08-18 against the live record: injecting ONE wrong ``sym`` moved the printed figure
    from 183 to 184 while 183 anchors still carried a stale line. The 184th was a displacement -- a
    different fact about a different property -- and the label absorbed it silently.

    Here the anchor's line is CORRECT and only its ``sym`` is wrong, so the honest stale-line count
    is ZERO. Falsified by restoring ``len(findings.advisories)`` as the numerator: it reports 1.
    """
    sc, corpus, engine = _sibling_fixture(
        tmp_path,
        "def real_home():\n    SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 2\n'
        '  expect = "SIZE = 64"\n  sym = "not_the_real_home"\n  ctx = ""\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    err = capsys.readouterr().err
    assert rc == 0  # a displacement is advisory, never fatal
    # The line number is right, so NO anchor carries a stale line number.
    assert "0 of 1 LOCATED anchors" in err
    # And the displacement is still reported -- counted apart, not dropped.
    assert "NOT line drift" in err and "1 sym" in err


def test_the_stale_line_sentence_carries_both_refs_inside_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The refs go INSIDE the sentence, not in a header above it.

    Two independent reasons. ``form_summary`` prints to stdout and this prints to stderr, so a header
    attaches the coordinates to a different stream. And a number leaves a log by being copied as a
    sentence, never as a neighbourhood -- every transcription defect on record kept the figure and
    dropped the qualification that bounded it.

    Falsified by moving the refs into their own ``print`` above: ``measured at`` leaves the sentence
    and the substring assertion goes RED.
    """
    sc, corpus, engine = _sibling_fixture(
        tmp_path,
        "SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 99\n'
        '  expect = "SIZE = 64"\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    err = capsys.readouterr().err
    assert rc == 0
    line = next(x for x in err.splitlines() if "carry a stale line number" in x)
    # ONE sentence, carrying the count, the population it is over, and both refs.
    assert "1 of 1 LOCATED anchors" in line
    assert "measured at scorecard=" in line and "engine=" in line
    assert "DIFFERENT MEASUREMENT" in line


def test_the_denominator_is_located_anchors_not_checked_anchors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A GONE anchor is CHECKED but never LOCATED, and cannot contribute a line-drift advisory.

    Counting it in the denominator understated the ratio. The two populations agree only while GONE
    and AMBIGUOUS are both zero, which is why no run against the clean live record could tell them
    apart -- the same shape as the anchor totals, which agree at 2,090 for exactly that reason.

    Falsified by restoring ``findings.checked_anchors`` as the denominator: this reads "1 of 2".
    """
    sc, corpus, engine = _sibling_fixture(
        tmp_path,
        "SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 99\n'
        '  expect = "SIZE = 64"\n'
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n'
        '  expect = "THIS TOKEN IS NOT IN THE FILE"\n',
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    err = capsys.readouterr().err
    assert rc == 1  # the GONE anchor is fatal, as it should be
    # Two anchors CHECKED, one LOCATED. The ratio is over the one that could have drifted.
    assert "1 of 1 LOCATED anchors" in err


# ---------------------------------------------------------------------------------------------
# The rendered entry point: written even when anchors are red, and honest about how many trees the
# record's verdicts were actually decided against.
# ---------------------------------------------------------------------------------------------


def test_the_render_is_written_even_when_anchors_are_red(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--render` used to be gated on `findings.ok`, coupling two unrelated things.

    The render is derived from CELLS -- verdicts, levels, dates. `problems` is overwhelmingly about
    ANCHORS: a token that moved, went ambiguous, or vanished. An anchor problem changes no number in
    the rendered table, yet it made the only sanctioned command refuse to write it. So anchor red
    became render red, render red became a stale committed entry point, and that is what reddened the
    scheduled arm for eight consecutive days through 2026-08-18 -- the fix for a drifted render was to
    run the render, and the drift was blocking it.

    Falsified by restoring `and findings.ok`: the file is not written and this goes RED.
    """
    sc, corpus, engine = _sibling_fixture(
        tmp_path,
        "SIZE = 64\n",
        '  [[cell.evidence]]\n  path = "messagefoundry/m.py"\n  line = 1\n'
        '  expect = "THIS TOKEN IS NOT IN THE FILE"\n',
    )
    out = tmp_path / "CURRENT.md"
    rc = main(
        [
            "--scorecard",
            str(sc),
            "--corpus",
            str(corpus),
            "--root",
            str(engine),
            "--render",
            str(out),
        ]
    )
    # The exit code is UNCHANGED -- this makes the artifact current, it does not make a failing run
    # look clean.
    assert rc == 1
    assert out.is_file(), "the render must be written even though the anchor is GONE"
    assert "| **Total** |" in out.read_text(encoding="utf-8")


def test_the_base_line_reports_the_spread_not_one_commit(tmp_path: Path) -> None:
    """The header led with `**Anchor commit:** <sha>` in bold, which reads as THE base of the record.

    Measured 2026-08-18 against the live record: 345 cells carry 24 distinct `verified_at` SHAs,
    spanning 1 to 501 commits behind the checked tree, and exactly 2 of 345 sit at `anchor_commit`.
    The bolded ref described 0.6% of the record, and a reader dating the record by it is wrong in both
    directions at once.

    Falsified by restoring the single-commit line: the spread assertions go RED.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01", verified_at="a" * 40),
        Cell(id="1.1.2", level=1, verdict="pass", last_verified="2026-08-02", verified_at="b" * 40),
        Cell(id="2.1.1", level=1, verdict="pass", last_verified="2026-08-03", verified_at="a" * 40),
    ]
    spread = base_spread(cells, "a" * 40)
    assert spread.refs == 2  # two DISTINCT trees, not three cells
    assert spread.with_ref == 3 and spread.without_ref == 0
    assert spread.at_anchor == 2
    line = _base_line("a" * 40, spread)
    assert "2 distinct engine tree(s) across 3 of 3 cell(s)" in line
    assert "where 2 of 3 cell(s) sit" in line
    # The anchor is DEMOTED, not deleted -- it is still a real fact about the evidence.
    assert "evidence last re-anchored at" in line

    # AND THE WIRING, which the assertions above do not touch. Calling `_base_line` directly proves
    # the helper works and proves NOTHING about whether `render_current` uses it: the first version of
    # this test passed with the old single-commit line still hard-coded at the call site, because the
    # mutation lived somewhere the test never executed. A guard that cannot see the line it guards is
    # the "green that never ran" this file exists to refuse.
    doc = render_current(cells, anchor_sha="a" * 40, spread=spread)
    assert "**Verdict bases:**" in doc
    assert "**Anchor commit:**" not in doc


def test_the_rendered_line_never_carries_a_commit_distance(tmp_path: Path) -> None:
    """A COMMITTED artifact may only carry facts derived from the RECORD.

    The first version of this line printed "spanning N to M commit(s) behind the checked tree", where
    the checked tree is engine `main` -- which moves. Measured against one real `verified_at`:
    459 commits behind `origin/main`, 458 behind `main~1`, 457 behind `main~2`. So every engine commit
    changed a committed file, and `render-drift` would have gone red on every unrelated engine merge:
    a gate whose resting state is red, which is the antipattern filed as BACKLOG #1765 the same day.

    The distance is not discarded -- it prints to stderr in the verify summary. It just cannot live in
    a file.

    Falsified by restoring the `spanning ... behind the checked tree` clause in `_base_line`.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01", verified_at="a" * 40),
    ]
    spread = base_spread(cells, "a" * 40)
    # Even when distances ARE supplied, the rendered line must not mention them.
    line = _base_line("a" * 40, replace(spread, behind={"a" * 40: 459}))
    assert "459" not in line
    assert "behind" not in line
    assert "spanning" not in line
    # The record-derived facts are still there, and they move only when the record moves.
    assert "1 distinct engine tree(s) across 1 of 1 cell(s)" in line
    assert "where 1 of 1 cell(s) sit" in line


def test_at_anchor_compares_on_the_prefix_because_the_two_fields_have_different_widths(
    tmp_path: Path,
) -> None:
    """`verified_at` is normalised to 40 characters by the vault's `asvs-verified-at.py`;
    `anchor_commit` is written short. A raw string comparison reports 0 at-anchor cells FOREVER.

    That is the worst possible failure for this figure, because 0 is exactly the number it exists to
    make surprising -- it would read as a finding rather than as a units error.

    Falsified by comparing `c.verified_at == anchor_sha`: `at_anchor` goes to 0 and this goes RED.
    """
    full = "c" * 40
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01", verified_at=full)
    ]
    assert base_spread(cells, full[:8]).at_anchor == 1  # short anchor, full verified_at
    assert base_spread(cells, full).at_anchor == 1  # both full
    assert base_spread(cells, "d" * 8).at_anchor == 0  # genuinely different commit


def test_cells_with_no_recorded_base_are_counted_and_named(tmp_path: Path) -> None:
    """A cell carrying no `verified_at` has no recorded base at all, which is a DIFFERENT gap from a
    stale one and must not be folded into the distinct-tree count.

    Falsified by counting `total` instead of `with_ref` in the denominator: the line then claims every
    cell has a base.
    """
    cells = [
        Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01", verified_at="a" * 40),
        Cell(id="1.1.2", level=1, verdict="pass", last_verified="2026-08-02"),
    ]
    spread = base_spread(cells, "a" * 40)
    assert spread.with_ref == 1 and spread.without_ref == 1 and spread.refs == 1
    line = _base_line("a" * 40, spread)
    assert "1 distinct engine tree(s) across 1 of 2 cell(s)" in line
    assert "1 cell(s) record no base at all" in line


def test_render_without_a_spread_still_renders_the_old_single_commit_form(tmp_path: Path) -> None:
    """A caller holding only the cells -- every existing unit test, and any future one -- must still
    get a true line rather than a crash or an empty header.

    Falsified by making `spread` a required argument: every render test in this file goes RED.
    """
    cells = [Cell(id="1.1.1", level=1, verdict="pass", last_verified="2026-08-01")]
    doc = render_current(cells, anchor_sha="deadbeef")
    assert "**Anchor commit:** `deadbeef`" in doc


def test_the_rendered_file_is_LF_on_every_platform(tmp_path: Path) -> None:
    """The committed render is LF, so the writer must not translate to `os.linesep`.

    WHY THIS IS WORTH A TEST AND NOT A CONVENTION. `write_text` without `newline=""` emits
    `os.linesep`, which is `\n` on the CI runner and `\r\n` on Windows. The bug is therefore
    INVISIBLE to CI by construction -- every assertion here passes on Linux whether or not the
    fix is present. What it costs is paid by a maintainer re-rendering on Windows: all 163 lines
    of the committed file are rewritten, and the real change hides inside a diff that reads like
    a legitimate large edit rather than like corruption. Measured before the fix: 163 CRLF.

    It also gates a decision. `render-drift` re-renders and fails on any diff, so promoting it to
    a REQUIRED context -- the obvious fix for the published view going stale -- would make this
    re-render mandatory on every verdict-moving PR and march every Windows contributor into the
    corruption. The tool has to be right first.

    Falsified by dropping `newline=""` from `main`'s render write: this goes RED on Windows and
    stays green on Linux, which is exactly why the assertion is on BYTES rather than on text.
    """
    corpus = _corpus_file(tmp_path, {"1.1.1": 1})
    engine = tmp_path / "engine"
    (engine / "messagefoundry").mkdir(parents=True)
    (engine / "messagefoundry" / "m.py").write_text("SIZE = 64\n", encoding="utf-8")
    sc = _scorecard_file(
        tmp_path,
        f'[scorecard]\nasvs_version = "5.0.0"\ncorpus_sha256 = "{corpus_digest(corpus)}"\n'
        '[[cell]]\nid = "1.1.1"\nlevel = 1\nverdict = "pass"\n'
        + _FIXTURE_REVIEWER
        + "  [[cell.evidence]]\n"
        '  path = "messagefoundry/m.py"\n  line = 1\n  expect = "SIZE = 64"\n',
    )
    out = tmp_path / "ASVS-CURRENT.md"
    rc = main(
        [
            "--scorecard",
            str(sc),
            "--corpus",
            str(corpus),
            "--root",
            str(engine),
            "--render",
            str(out),
        ]
    )
    assert rc == 0

    raw = out.read_bytes()
    assert raw, "the renderer wrote nothing, so the assertions below would pass vacuously"
    assert b"\r\n" not in raw, (
        f"the rendered file carries {raw.count(bytes([13, 10]))} CRLF line ending(s); the committed "
        "blob is LF, so this rewrites every line of it. Pass newline='' to write_text."
    )
    assert bytes([13]) not in raw, "the rendered file carries a lone CR"


# --- reviewed_by: the STRUCTURED form (BACKLOG #2168) -------------------------------------------
#
# Owner ruling 2026-09-27: reviewed_by becomes a short structured value (reviewer identity, ref,
# date) and its free text moves to `review_notes`. The vault record is migrated, so a legacy string
# is refused at load like a malformed table, naming the cell.

_STRUCTURED = 'reviewed_by = { reviewer = "pass-a", ref = "5ccff7cb38cd", date = "2026-09-24" }\n'


def test_a_structured_reviewed_by_loads_as_a_ReviewedBy(tmp_path: Path) -> None:
    cell = _one_loaded(tmp_path, _STRUCTURED + 'review_notes = "re-read at the pinned text"\n')
    assert cell.reviewed_by == ReviewedBy(reviewer="pass-a", ref="5ccff7cb38cd", date="2026-09-24")
    assert cell.reviewer_state == "structured"
    assert cell.records_reviewer
    assert cell.review_notes == "re-read at the pinned text"


def test_review_notes_is_None_when_absent_and_a_non_string_is_refused(tmp_path: Path) -> None:
    assert _one_loaded(tmp_path, _STRUCTURED).review_notes is None
    with pytest.raises(ScorecardError, match="`review_notes` must be a string"):
        _one_loaded(tmp_path, "review_notes = 3\n")


@pytest.mark.parametrize(
    "table",
    [
        '{ reviewer = "unrecorded", ref = "unrecorded", date = "unrecorded" }',
        '{ reviewer = "pass-a", ref = "unrecorded", date = "2026-09-24" }',
        '{ reviewer = "unrecorded", ref = "abcdef0", date = "unrecorded" }',
        '{ reviewer = "pass-a", ref = "' + "a" * 40 + '", date = "2026-02-28" }',
        '{ reviewer = "' + "a" * 80 + '", ref = "abcdef0", date = "2026-09-24" }',
    ],
    ids=["all-unrecorded", "ref-unrecorded", "reviewer-and-date-unrecorded", "full-sha", "max-len"],
)
def test_unrecorded_literals_and_edge_values_are_accepted(tmp_path: Path, table: str) -> None:
    """Each part may say the record does not show it. Never reconstruct a value to fill one."""
    cell = _one_loaded(tmp_path, f"reviewed_by = {table}\n")
    assert cell.reviewer_state == "structured"


#: Every malformed shape, with the phrase its refusal must carry. Each is refused at load, so verify
#: exits 2 and names the cell.
_MALFORMED = [
    ("{}", "missing ['reviewer', 'ref', 'date']"),
    ('{ reviewer = "a", ref = "abcdef0" }', "missing ['date']"),
    ('{ ref = "abcdef0", date = "2026-09-24" }', "missing ['reviewer']"),
    (
        '{ reviewer = "a", ref = "abcdef0", date = "2026-09-24", note = "x" }',
        "extra ['note']",
    ),
    ('{ reviewer = "a", ref = "abcdef", date = "2026-09-24" }', "`reviewed_by.ref`"),
    ('{ reviewer = "a", ref = "ABCDEF0", date = "2026-09-24" }', "`reviewed_by.ref`"),
    ('{ reviewer = "a", ref = "abcdefg", date = "2026-09-24" }', "`reviewed_by.ref`"),
    ('{ reviewer = "a", ref = "' + "a" * 41 + '", date = "2026-09-24" }', "`reviewed_by.ref`"),
    ('{ reviewer = "a", ref = "", date = "2026-09-24" }', "`reviewed_by.ref`"),
    ('{ reviewer = "a", ref = "abcdef0", date = "2026-13-01" }', "`reviewed_by.date`"),
    ('{ reviewer = "a", ref = "abcdef0", date = "20260924" }', "`reviewed_by.date`"),
    ('{ reviewer = "a", ref = "abcdef0", date = "yesterday" }', "`reviewed_by.date`"),
    ('{ reviewer = "a", ref = "abcdef0", date = 2026-09-24 }', "`reviewed_by.date` must be a str"),
    ('{ reviewer = "", ref = "abcdef0", date = "2026-09-24" }', "`reviewed_by.reviewer`"),
    ('{ reviewer = " a", ref = "abcdef0", date = "2026-09-24" }', "`reviewed_by.reviewer`"),
    ('{ reviewer = "a\\nb", ref = "abcdef0", date = "2026-09-24" }', "`reviewed_by.reviewer`"),
    ('{ reviewer = 1, ref = "abcdef0", date = "2026-09-24" }', "`reviewed_by.reviewer` must be a"),
    ('{ reviewer = "' + "a" * 81 + '", ref = "abcdef0", date = "2026-09-24" }', "at most 80"),
    ('{ reviewer = "Unrecorded", ref = "abcdef0", date = "2026-09-24" }', "lowercase, exactly"),
    ('{ reviewer = "a", ref = "UNRECORDED", date = "2026-09-24" }', "lowercase, exactly"),
]
_MALFORMED_IDS = [
    "empty",
    "no-date",
    "no-reviewer",
    "extra-key",
    "ref-short",
    "ref-upper",
    "ref-not-hex",
    "ref-long",
    "ref-blank",
    "date-impossible",
    "date-basic-format",
    "date-word",
    "date-toml-date",
    "reviewer-blank",
    "reviewer-padded",
    "reviewer-multiline",
    "reviewer-int",
    "reviewer-too-long",
    "reviewer-sentinel-near-miss",
    "ref-sentinel-near-miss",
]


@pytest.mark.parametrize(("table", "phrase"), _MALFORMED, ids=_MALFORMED_IDS)
def test_a_malformed_structured_reviewed_by_is_refused_naming_the_cell(
    tmp_path: Path, table: str, phrase: str
) -> None:
    with pytest.raises(ScorecardError) as exc:
        _one_loaded(tmp_path, f"reviewed_by = {table}\n")
    assert "cell '1.1.1'" in str(exc.value)
    assert phrase in str(exc.value), str(exc.value)


@pytest.mark.parametrize(("table", "phrase"), _MALFORMED[:5], ids=_MALFORMED_IDS[:5])
def test_verify_refuses_a_malformed_structured_reviewed_by_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], table: str, phrase: str
) -> None:
    """Through `main`: exit 2, and the message names the cell. The control below is the same
    record with a well-formed table, which must pass, so the refusal is attributable to the table."""
    sc, corpus, engine = _sibling_fixture(
        tmp_path, "SIZE = 64\n", _ANCHOR, reviewer=f"reviewed_by = {table}\n"
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    err = capsys.readouterr().err
    assert rc == 2, err
    assert "cell '1.1.1'" in err and phrase in err, err


def test_verify_accepts_a_well_formed_structured_reviewed_by(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The positive control for the refusals above."""
    sc, corpus, engine = _sibling_fixture(tmp_path, "SIZE = 64\n", _ANCHOR, reviewer=_STRUCTURED)
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    assert rc == 0, capsys.readouterr().err


def test_verify_refuses_a_legacy_reviewed_by_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through `main`: exit 2, naming the cell (BACKLOG #2168). The well-formed control is
    `test_verify_accepts_a_well_formed_structured_reviewed_by` above: same fixture, a table."""
    sc, corpus, engine = _sibling_fixture(
        tmp_path, "SIZE = 64\n", _ANCHOR, reviewer='reviewed_by = "a named pass"\n'
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    err = capsys.readouterr().err
    assert rc == 2, err
    assert "cell '1.1.1'" in err and "legacy plain-string `reviewed_by`" in err, err


def test_check_reviewers_passes_a_structured_cell_and_keeps_the_absent_arm() -> None:
    structured = ReviewedBy(reviewer="pass-a", ref="unrecorded", date="unrecorded")
    findings = Findings()
    check_reviewers(
        [_graded("1.1.1", reviewed_by=structured), _graded("1.1.2")], findings, exceptions={}
    )
    assert findings.problems == [
        "1.1.2: graded cell records no reviewer (reviewed_by absent), and neither an owner "
        "closure nor a [[reviewer_exception]] entry covers it. Record who graded it, from a real "
        "re-grade: unrecorded is not unreviewed, so never write a reconstructed value, and the "
        "exception list only shrinks (BACKLOG #1889)"
    ]


# A structured table records a reviewer when its `reviewer` is named, OR when a non-blank
# `review_notes` sits behind it (Manager decision, BACKLOG #2168 review finding 1). The migration
# moves each legacy string into `review_notes`, so the second arm keeps today's behaviour exactly;
# an all-unrecorded table with nothing behind it must not dodge the gate a missing key would hit.

_NOBODY = ReviewedBy(reviewer="unrecorded", ref="unrecorded", date="unrecorded")
_NOBODY_TOML = (
    'reviewed_by = { reviewer = "unrecorded", ref = "unrecorded", date = "unrecorded" }\n'
)


@pytest.mark.parametrize(
    "notes", [None, "", "  \n "], ids=["notes-absent", "notes-empty", "notes-whitespace"]
)
def test_a_structured_table_naming_nobody_with_no_notes_records_no_reviewer(
    notes: str | None,
) -> None:
    cell = _graded("1.1.1", reviewed_by=_NOBODY, review_notes=notes)
    assert cell.reviewer_state == "structured"
    assert cell.names_no_reviewer
    assert not cell.records_reviewer
    findings = Findings()
    check_reviewers([cell], findings, exceptions={})
    assert findings.problems == [
        "1.1.1: graded cell records no reviewer (reviewed_by unnamed: reviewer is 'unrecorded' "
        "and review_notes is empty), and neither an owner closure nor a [[reviewer_exception]] "
        "entry covers it. Record who graded it, from a real re-grade: unrecorded is not "
        "unreviewed, so never write a reconstructed value, and the exception list only shrinks "
        "(BACKLOG #1889)"
    ]
    a = audit_reviewers([cell], {})
    assert (a.absent, a.blank, a.unnamed, a.refused) == ((), (), ("1.1.1",), ("1.1.1",))


@pytest.mark.parametrize(
    ("reviewed_by", "notes"),
    [
        (_NOBODY, "re-read at the pinned text by a named pass"),
        (ReviewedBy(reviewer="unrecorded", ref="abcdef0", date="2026-09-24"), "migrated text"),
        (ReviewedBy(reviewer="pass-a", ref="unrecorded", date="unrecorded"), None),
        (ReviewedBy(reviewer="pass-a", ref="abcdef0", date="2026-09-24"), ""),
    ],
    ids=["nobody-with-notes", "ref-and-date-with-notes", "named-no-notes", "named-empty-notes"],
)
def test_a_structured_table_records_a_reviewer_when_named_or_backed_by_notes(
    reviewed_by: ReviewedBy, notes: str | None
) -> None:
    """The negative control for the refusal above: the same classifier, tables it must pass."""
    cell = _graded("1.1.1", reviewed_by=reviewed_by, review_notes=notes)
    assert cell.records_reviewer and not cell.names_no_reviewer
    findings = Findings()
    check_reviewers([cell], findings, exceptions={})
    assert findings.ok and not findings.advisories


def test_the_exception_list_and_an_owner_closure_still_cover_a_table_naming_nobody() -> None:
    by_exception = _graded("1.1.1", reviewed_by=_NOBODY)
    by_closure = _closed("1.1.2", reviewed_by=_NOBODY)
    findings = Findings()
    check_reviewers([by_exception, by_closure], findings, exceptions={"1.1.1": "provenance"})
    assert findings.ok and not findings.advisories, (findings.problems, findings.advisories)
    a = audit_reviewers([by_exception, by_closure], {"1.1.1": "provenance"})
    assert a.unnamed == ("1.1.1", "1.1.2")
    assert a.by_exception == ("1.1.1",) and a.by_decision == ("1.1.2",) and a.refused == ()


def test_an_exception_entry_goes_stale_once_notes_back_a_table_naming_nobody() -> None:
    cell = _graded("1.1.1", reviewed_by=_NOBODY, review_notes="migrated legacy text")
    assert audit_reviewers([cell], {"1.1.1": "x"}).stale == (
        ("1.1.1", "cell now records a reviewer"),
    )


def test_status_names_a_table_naming_nobody_in_the_reviewer_line(tmp_path: Path) -> None:
    body = "".join(
        f'[[cell]]\nid = "{cid}"\nlevel = 1\nverdict = "pass"\n{extra}'
        for cid, extra in (
            ("1.1.1", _NOBODY_TOML),
            ("1.1.2", _NOBODY_TOML + 'review_notes = "migrated"\n'),
            ("1.1.3", ""),
        )
    )
    text = "\n".join(status_lines(load_scorecard(_scorecard_file(tmp_path, body))))
    assert (
        "reviewer 2 of 3 graded cells record no reviewer: 1 with no reviewed_by key (1.1.3), "
        "0 with it blank, "
        "1 with a structured value naming no reviewer and no review_notes (1.1.1). " in text
    ), text
    assert "2 verify would refuse (1.1.1, 1.1.3)" in text, text


def test_verify_refuses_a_table_naming_nobody_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through `main`, exit 1. The control is the same record with notes added, which passes."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    sc, corpus, engine = _sibling_fixture(
        tmp_path / "a", "SIZE = 64\n", _ANCHOR, reviewer=_NOBODY_TOML
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    out = capsys.readouterr()
    assert rc == 1, out.err
    assert "graded cell records no reviewer (reviewed_by unnamed" in out.out + out.err
    sc, corpus, engine = _sibling_fixture(
        tmp_path / "b", "SIZE = 64\n", _ANCHOR, reviewer=_NOBODY_TOML + 'review_notes = "a pass"\n'
    )
    rc = main(["--scorecard", str(sc), "--corpus", str(corpus), "--root", str(engine)])
    assert rc == 0, capsys.readouterr().err


def test_an_exception_entry_for_a_structured_cell_is_stale() -> None:
    cell = _graded("1.1.1", reviewed_by=ReviewedBy(reviewer="a", ref="abcdef0", date="2026-09-24"))
    assert audit_reviewers([cell], {"1.1.1": "x"}).stale == (
        ("1.1.1", "cell now records a reviewer"),
    )


def test_status_counts_structured_and_no_value_reviewed_by(tmp_path: Path) -> None:
    body = "".join(
        f'[[cell]]\nid = "{cid}"\nlevel = 1\nverdict = "pass"\n{extra}'
        for cid, extra in (
            ("1.1.1", _STRUCTURED),
            ("1.1.2", _FIXTURE_REVIEWER),
            ("1.1.3", _STRUCTURED),
            ("1.1.4", 'reviewed_by = " "\n'),
            ("1.1.5", ""),
        )
    )
    text = "\n".join(status_lines(load_scorecard(_scorecard_file(tmp_path, body))))
    assert (
        "reviewed_by form over 5 cells: 3 structured (reviewer, ref, date), 2 with no value. "
        "A legacy plain string is refused at load (BACKLOG #2168)" in text
    ), text
    assert "legacy free text" not in text, text


def test_status_prints_the_form_line_at_zero() -> None:
    text = "\n".join(status_lines([]))
    assert "reviewed_by form over 0 cells: 0 structured (reviewer, ref, date), 0 with no" in text


def test_render_prints_a_structured_reviewer_as_reviewer_ref_date() -> None:
    """The ref is cut to nine characters, `unrecorded` is never cut, and a pipe is escaped."""
    cells = [
        Cell(
            id="1.1.1",
            level=1,
            verdict="partial",
            reviewed_by=ReviewedBy(reviewer="pass|a", ref="0123456789abcdef", date="2026-09-24"),
        ),
        Cell(
            id="1.1.2",
            level=1,
            verdict="partial",
            reviewed_by=ReviewedBy(reviewer="unrecorded", ref="unrecorded", date="unrecorded"),
        ),
        Cell(id="1.1.3", level=1, verdict="partial", reviewed_by=" "),
        Cell(id="1.1.4", level=1, verdict="partial"),
    ]
    out = render_current(cells, anchor_sha="x")
    rows = {line.split(" | ")[0]: line for line in out.splitlines() if line.startswith("| 1.")}
    assert "| pass\\|a, 012345678, 2026-09-24 |" in rows["| 1.1.1"]
    assert "| unrecorded, unrecorded, unrecorded |" in rows["| 1.1.2"]
    assert "| unrecorded (blank) |" in rows["| 1.1.3"]
    assert "| unrecorded |" in rows["| 1.1.4"]
    assert all(r.replace("\\|", "").count("|") == 7 for r in rows.values())
