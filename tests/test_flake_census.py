# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge-queue flake census, ``scripts/ci/flake_census.py`` (BACKLOG #4773).

No network: every payload below is fabricated in the shape the Actions API returns, and the census
is driven through a fake :class:`Source`.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "flake_census.py"


def _load() -> Any:
    """Import the script by path -- ``scripts/`` is not a package."""
    spec = importlib.util.spec_from_file_location("flake_census", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["flake_census"] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

_FLAKY = "tests/test_b20021_dr_key_hop.py::test_restore_verify_resolves_a_slow_key_off_the_loop"


def _run(
    run_id: int,
    *,
    event: str = "merge_group",
    pr: int = 100,
    conclusion: str = "failure",
    sha: str = "a" * 40,
    branch: str | None = None,
    created: str = "2026-11-29T10:00:00Z",
) -> dict[str, object]:
    if branch is None:
        branch = f"gh-readonly-queue/main/pr-{pr}-{sha}" if event == "merge_group" else "main"
    return {
        "id": run_id,
        "event": event,
        "status": "completed",
        "conclusion": conclusion,
        "head_sha": sha,
        "head_branch": branch,
        "created_at": created,
    }


def _job(job_id: int, name: str, step: str = "Tests (pytest)") -> dict[str, object]:
    return {
        "id": job_id,
        "name": name,
        "conclusion": "failure",
        "steps": [
            {"name": "Set up job", "conclusion": "success"},
            {"name": step, "conclusion": "failure"},
        ],
    }


_GATE = _job(9, "CI gate", "Fail -- a gated leg FAILED")


class FakeSource:
    def __init__(
        self,
        runs: list[dict[str, object]],
        jobs: dict[int, list[dict[str, object]]],
        logs: dict[int, str | None],
        files: dict[int, frozenset[str] | None],
    ) -> None:
        self._runs, self._jobs, self._logs, self._files = runs, jobs, logs, files
        self.notes: dict[int, list[str] | None] = {}

    def annotations(self, job_id: int) -> list[str] | None:
        return self.notes.get(job_id, [])

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
        found = [r for r in self._runs if r["event"] == event]
        return found, len(found)

    def jobs(self, run_id: int) -> list[dict[str, object]]:
        return self._jobs.get(run_id, [])

    def log(self, job_id: int) -> str | None:
        return self._logs.get(job_id)

    def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None:
        raw = run.get("id")
        return self._files.get(raw, frozenset()) if isinstance(raw, int) else None


def _raw(*lines: str) -> str:
    return "\n".join(f"2026-11-29T10:01:02.1234567Z {line}" for line in lines)


def _log(*lines: str) -> str:
    """A job log whose ``lines`` sit inside pytest's short test summary block."""
    return _raw(
        "=========================== short test summary info ============================",
        *lines,
        "============ 1 failed, 900 passed in 312.04s (0:05:12) ============",
    )


def _ids(*lines: str) -> list[str]:
    return list(mod.parse_failed_ids(_log(*lines)))


# --- log parsing --------------------------------------------------------------------------------


def test_failed_and_error_lines_are_parsed_once_each_with_their_parameters() -> None:
    log = _raw(
        "collected 900 items",
        "FAILED tests/test_quoted.py::test_in_captured_output - not in the summary",
        "\x1b[1m=== short test summary info ===\x1b[0m",
        f"FAILED {_FLAKY} - AssertionError: slow",
        "FAILED tests/test_x.py::test_p[case one-2] - assert 0 == 1",
        "ERROR tests/test_y.py::TestK::test_m - RuntimeError",
        "\x1b[31mFAILED\x1b[0m tests/test_z.py::test_colour",
        f"FAILED {_FLAKY} - AssertionError: slow",  # the retry pass repeats it
        "FAILED to start something unrelated",
        "==== 4 failed in 3.00s ====",
        "FAILED tests/test_after.py::test_past_the_summary",
        "[gw3] node down: worker 'gw3' crashed while running 'tests/test_w.py::test_crash[a]'",
    )
    assert mod.parse_failed_ids(log) == [
        _FLAKY,
        "tests/test_x.py::test_p[case one-2]",
        "tests/test_y.py::TestK::test_m",
        "tests/test_z.py::test_colour",
        "tests/test_w.py::test_crash[a]",
    ]


def test_a_quiet_runs_bare_stats_line_closes_the_summary() -> None:
    log = _raw(
        "=========================== short test summary info ============================",
        f"FAILED {_FLAKY} - slow",
        "1 failed, 900 passed in 312.04s (0:05:12)",
        "FAILED tests/test_later_step.py::test_z - printed by a later step",
    )
    assert mod.parse_failed_ids(log) == [_FLAKY]


def test_a_quoted_crash_line_is_not_a_crash() -> None:
    quoted = "    \"worker 'gw3' crashed while running 'tests/test_w.py::test_crash[a]'\","
    indented = "    worker 'gw1' crashed while running 'tests/test_q.py::test_quoted'"
    assert mod.parse_failed_ids(_raw(quoted, indented)) == []


def test_a_collection_error_is_read_as_its_file() -> None:
    log = _log("ERROR tests/test_x.py - ImportError: x", "ERROR tests/test_y.py")
    assert mod.parse_failed_ids(log) == ["tests/test_x.py", "tests/test_y.py"]
    assert mod.group_key("tests/test_x.py") == ("tests/test_x.py", "")
    assert mod.touches(frozenset({"tests/test_x.py"}), "tests/test_x.py")


@pytest.mark.parametrize("stats", ["2 warnings, 1 error in 3.01s", "no tests ran in 0.20s"])
def test_any_stats_line_closes_the_summary(stats: str) -> None:
    log = _raw(
        "=== short test summary info ===",
        "ERROR tests/test_a.py - ImportError",
        stats,
        "FAILED tests/test_later.py::t - printed by a later step",
    )
    assert mod.parse_failed_ids(log) == ["tests/test_a.py"]


def test_group_key_strips_the_parameter_suffix() -> None:
    assert mod.group_key("tests/test_x.py::test_p[a-1]") == ("tests/test_x.py::test_p", "[a-1]")
    assert mod.group_key(_FLAKY) == (_FLAKY, "")


# --- one run ------------------------------------------------------------------------------------


def test_the_rollup_and_advisory_jobs_are_not_blamed_beside_a_failed_leg() -> None:
    leg = _job(1, "test shard 2 (ubuntu-latest, py3.14)")
    advisory = _job(2, "timing quarantine (ubuntu-latest)")
    assert mod.blamed_jobs([_GATE, advisory, leg]) == [leg]


def test_a_red_run_with_only_a_cancelled_leg_is_keyed_by_that_leg() -> None:
    timed_out = _job(1, "test shard 3 (windows-2025, py3.14)") | {"conclusion": "cancelled"}
    timed_out["steps"] = [{"name": "Tests (pytest)", "conclusion": "cancelled"}]
    found = mod.failures_for_run(_run(1), [_GATE, timed_out], {1: None}, frozenset())
    assert [f.key for f in found] == ["[no test id] Tests (pytest) (job cancelled)"]


def test_a_cancelled_leg_beside_a_failed_leg_is_kept() -> None:
    failed = _job(1, "test shard 1 (ubuntu-latest, py3.14)")
    hung = _job(2, "test shard 3 (ubuntu-latest, py3.14)") | {"conclusion": "cancelled"}
    assert mod.blamed_jobs([failed, hung, _GATE]) == [failed, hung]


def test_a_row_with_no_test_id_is_never_untouched() -> None:
    source = FakeSource(
        [_run(1, pr=1), _run(2, pr=2)],
        {1: [_job(10, "ide build", "Compile")], 2: [_job(20, "ide build", "Compile")]},
        {10: _raw("error"), 20: _raw("error")},
        {},
    )
    census = mod.run_census(source, "x", frozenset())
    (row,) = census.rows
    assert (row.failures, row.untouched, row.candidate) == (2, 0, False)


def test_a_killed_pytest_step_is_noted_not_called_parser_drift() -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _raw("killed")}, {})
    census = mod.run_census(source, "x", frozenset())
    assert (census.counts.pytest_unparsed, census.counts.pytest_unreported) == (0, 1)
    text = mod.render(census, 10)
    assert "1 failed or cancelled pytest step(s) ended without summarising a failure" in text
    assert "moved past the parser" not in text


def test_a_reported_failure_the_parser_cannot_read_is_parser_drift() -> None:
    log = _raw("=== short test summary info ===", "FAILED: tests/test_x.py::t (a new format)")
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: log}, {})
    census = mod.run_census(source, "x", frozenset())
    assert (census.counts.pytest_unparsed, census.counts.pytest_unreported) == (1, 0)
    assert "moved past the parser" in mod.render(census, 10)


def test_a_skipped_only_summary_before_a_non_pytest_failure_is_neither_drift_nor_hang() -> None:
    log = _raw(
        "=== short test summary info ===",
        "SKIPPED [1] tests/test_s.py:3: no server",
        "1 passed, 1 skipped in 2.00s",
        "::error::the pin check failed",
    )
    source = FakeSource([_run(1)], {1: [_job(10, "sql server", "Check the pin")]}, {10: log}, {})
    census = mod.run_census(source, "x", frozenset())
    assert (census.counts.pytest_unparsed, census.counts.pytest_unreported) == (0, 0)


def test_a_red_run_with_no_jobs_makes_the_census_incomplete() -> None:
    census = mod.run_census(FakeSource([_run(1)], {1: []}, {}, {}), "x", frozenset())
    assert (census.counts.runs_unread, census.incomplete_check_failed) == (1, True)


def test_text_inside_a_summary_entry_does_not_close_the_block() -> None:
    log = _log(
        f"FAILED {_FLAKY} - AssertionError: got", "2 errors were logged", "FAILED tests/t.py::b"
    )
    assert mod.parse_failed_ids(log) == [_FLAKY, "tests/t.py::b"]


def test_a_red_run_with_no_readable_log_makes_the_census_incomplete(
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: None}, {})
    assert mod.main(["--since", "1d"], source=source) == 3
    out = capsys.readouterr().out
    assert "INCOMPLETE: 1 red run(s) where a check that sets INCOMPLETE failed" in out
    assert "WARNING: 1 job log(s) could not be read" in out


def test_a_red_run_with_only_the_rollup_failed_is_still_a_row() -> None:
    found = mod.failures_for_run(_run(1), [_GATE], {9: []}, frozenset())
    assert [(f.key, f.job) for f in found] == [
        ("[no test id] Fail -- a gated leg FAILED", "CI gate")
    ]


def test_a_job_with_no_test_id_is_kept_under_its_failing_step() -> None:
    run = _run(1)
    jobs = [
        _job(1, "web console tests (windows-2025)", "Step margin -- web console suite"),
        _job(2, "ide build", "Compile"),
        _GATE,
    ]
    found = mod.failures_for_run(run, jobs, {1: [], 2: None}, frozenset())
    assert [(f.key, f.job, f.has_test_id) for f in found] == [
        (
            "[no test id] Step margin -- web console suite",
            "web console tests (windows-2025)",
            False,
        ),
        ("[no test id] Compile (log unreadable)", "ide build", False),
    ]


def test_touched_means_the_test_file_is_in_the_change() -> None:
    run = _run(1)
    jobs = [_job(1, "test (ubuntu-latest, 3.14, 1)")]
    ids = {1: _ids(f"FAILED {_FLAKY}", "FAILED tests/test_other.py::test_o")}
    found = mod.failures_for_run(run, jobs, ids, frozenset({mod.file_of(_FLAKY)}))
    assert {f.key: f.touched for f in found} == {_FLAKY: True, "tests/test_other.py::test_o": False}


def test_a_windows_node_id_groups_and_matches_with_its_linux_form() -> None:
    windows = "tests\\test_x.py::test_p[a\\b]"
    (parsed,) = mod.parse_failed_ids(_log(f"FAILED {windows} - boom"))
    assert parsed == "tests/test_x.py::test_p[a\\b]"  # the parameter part is left alone
    assert mod.touches(frozenset({"tests/test_x.py"}), windows)
    assert mod.file_of(windows) == "tests/test_x.py"
    runs = [_run(1, pr=1), _run(2, pr=2)]
    jobs = {1: [_job(10, "test (windows-2025)")], 2: [_job(20, "test (ubuntu-latest)")]}
    logs: dict[int, str | None] = {
        10: _log(f"FAILED {windows} - boom"),
        20: _log("FAILED tests/test_x.py::test_p[c] - boom"),
    }
    files: dict[int, frozenset[str] | None] = {1: frozenset({"tests/test_x.py"})}
    (row,) = mod.run_census(FakeSource(runs, jobs, logs, files), "x", frozenset()).rows
    assert (row.key, row.failures, row.untouched) == ("tests/test_x.py::test_p", 2, 1)


def test_a_web_console_id_matches_its_file_under_the_package() -> None:
    changed = frozenset({"packaging/messagefoundry-webconsole/tests/test_authz.py"})
    assert mod.touches(changed, "tests/test_authz.py::test_a")
    assert not mod.touches(changed, "tests/test_z_authz.py::test_a")


def test_an_unreadable_change_counts_as_touched() -> None:
    found = mod.failures_for_run(_run(1), [_job(1, "test")], {1: [_FLAKY]}, changed=None)
    assert [f.touched for f in found] == [True]


def test_the_change_is_the_pr_in_the_queue_and_the_commit_on_main() -> None:
    assert mod.change_of(_run(1, pr=321)) == "PR 321"
    assert mod.change_of(_run(1, event="push", sha="b" * 40)) == "b" * 10
    merged = _run(1, event="push") | {"head_commit": {"message": "Fix a thing (#321)\n\nbody"}}
    assert mod.change_of(merged) == "PR 321"
    nightly = _run(1, event="schedule", branch="main") | {"head_commit": {"message": "X (#321)"}}
    assert mod.change_of(nightly) == "PR 321"


def test_a_prs_queue_run_and_its_merged_commit_are_one_change() -> None:
    push = _run(2, event="push", sha="c" * 40) | {"head_commit": {"message": "Subject (#100)"}}
    census = _census([_run(1, pr=100), push])
    (row,) = census.rows
    assert (row.failures, len(row.changes), row.candidate) == (2, 1, False)


# --- the window ---------------------------------------------------------------------------------


def _census(runs: list[dict[str, object]], quarantined: frozenset[str] = frozenset()) -> Any:
    jobs: dict[int, list[dict[str, object]]] = {}
    logs: dict[int, str | None] = {}
    for run in runs:
        raw = run["id"]
        assert isinstance(raw, int)
        if run["conclusion"] == "failure":
            jobs[raw] = [_job(raw * 10, "test (ubuntu-latest, 3.14, 1)"), _GATE]
            logs[raw * 10] = _log(f"FAILED {_FLAKY}")
    source = FakeSource(runs, jobs, logs, {})
    return mod.run_census(source, "2026-11-27T00:00:00Z", quarantined)


def test_one_change_is_not_a_candidate_even_when_it_failed_twice() -> None:
    census = _census([_run(1, pr=100), _run(2, pr=100, created="2026-11-29T11:00:00Z")])
    (row,) = census.rows
    assert (row.key, row.failures, row.untouched, row.candidate) == (_FLAKY, 2, 2, False)


def test_two_distinct_changes_make_a_candidate() -> None:
    census = _census([_run(1, pr=100), _run(2, event="push", sha="c" * 40)])
    (row,) = census.rows
    assert row.candidate
    assert row.events == {"merge_group", "push"}
    assert (row.first_seen, row.last_seen) == ("2026-11-29T10:00:00Z", "2026-11-29T10:00:00Z")


def test_a_touched_failure_does_not_count_toward_candidacy() -> None:
    runs = [_run(1, pr=100), _run(2, pr=200)]
    jobs = {r: [_job(r * 10, "test")] for r in (1, 2)}
    logs: dict[int, str | None] = {10: _log(f"FAILED {_FLAKY}"), 20: _log(f"FAILED {_FLAKY}")}
    files: dict[int, frozenset[str] | None] = {1: frozenset({mod.file_of(_FLAKY)})}
    census = mod.run_census(FakeSource(runs, jobs, logs, files), "x", frozenset())
    (row,) = census.rows
    assert (row.failures, row.untouched, row.candidate) == (2, 1, False)


def test_quarantine_is_cross_referenced_and_a_quarantined_candidate_is_not_listed_again() -> None:
    census = _census([_run(1, pr=100), _run(2, pr=200)], quarantined=frozenset({_FLAKY}))
    (row,) = census.rows
    assert row.quarantined and row.candidate
    assert "candidates not in this checkout's quarantine list: 0" in mod.render(census, 10)


def test_counts_rate_and_excluded_runs() -> None:
    runs = [
        _run(1, pr=100),
        _run(2, pr=101, conclusion="success"),
        _run(3, pr=102, conclusion="cancelled"),
        _run(4, event="push", conclusion="success"),
        _run(5, event="push", branch="feature/x"),  # a push off main is not counted
        _run(6, event="schedule", conclusion="success", branch="main"),
        _run(7, pr=103, conclusion="startup_failure"),
    ]
    census = _census(runs)
    assert census.counts.total == {"merge_group": 4, "push": 1, "schedule": 1}
    assert census.counts.failed == {"merge_group": 1}
    assert census.counts.cancelled == {"merge_group": 1}
    assert census.counts.other == {"merge_group": 1}
    assert census.counts.rate == pytest.approx(1 / 4)
    text = mod.render(census, 10)
    assert "other 1" in text
    assert "red-run rate 25.0% of succeeded+failed" in text
    assert mod.ATTRIBUTION_RULE in text


def test_json_output_and_truncation_warning(capsys: pytest.CaptureFixture[str]) -> None:
    class Truncating(FakeSource):
        def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
            found, total = super().runs(event, since)
            return found, total + (5 if event == "merge_group" else 0)

    runs = [_run(1, pr=100)]
    source = Truncating(runs, {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    census = mod.run_census(source, "x", frozenset())
    payload = census.as_json()
    assert payload["truncated"] == {"merge_group": {"kept": 1, "total": 6}}
    assert payload["rows"][0]["key"] == _FLAKY
    json.dumps(payload)
    text = mod.render(census, 10)
    assert "TRUNCATED" in text
    assert (
        "WARNING: TRUNCATED -- merge_group: the first page's total was 6, but 1 entry(ies) were "
        "kept; narrow --since"
    ) in text
    assert "1 event query(ies) are marked TRUNCATED" in text
    assert census.incomplete_check_failed is True
    assert payload["incomplete_check_failed"] is True
    assert "INCOMPLETE:" in text
    code, main_payload = _json_main(capsys, source)
    assert (code, main_payload["incomplete_check_failed"]) == (3, True)


def test_main_prints_and_exits_zero_with_a_fake_source(capsys: pytest.CaptureFixture[str]) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    assert mod.main(["--since", "2026-11-27", "--json"], source=source) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rows"][0]["key"] == _FLAKY
    assert payload["notice"] == mod.NOTICE and payload["notice"].startswith("Leads only.")
    assert "red_run_rate" in payload["runs"] and "failure_rate" not in payload["runs"]


def test_the_text_report_prints_the_leads_only_notice(capsys: pytest.CaptureFixture[str]) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    assert mod.main(["--since", "2026-11-27"], source=source) == 0
    out = capsys.readouterr().out
    assert f"NOTICE: {mod.NOTICE}" in out
    assert "They don't show that every failed job or failure was read." in out
    assert "only the rules in tests/timing_quarantine.txt decide that" in out
    assert f"rule: {mod.QUAR_RULE}" in out
    assert "untouched, and fails (JSON: failures), count RUNS" in out
    assert "totals include cancelled and other runs" in out


def test_a_failed_query_fails_closed(capsys: pytest.CaptureFixture[str]) -> None:
    class Broken(FakeSource):
        def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
            raise RuntimeError("gh api failed")

    assert mod.main(["--since", "1d"], source=Broken([], {}, {}, {})) == 2
    assert capsys.readouterr().out == ""


def test_the_quarantine_is_read_as_the_tests_own_reader_reads_it() -> None:
    # Compared with the reader rather than pinned to an entry, because the quarantine's exit rule
    # removes entries in the change that fixes them.
    from tests import _timing_quarantine

    assert mod.load_quarantine() == _timing_quarantine.node_ids()


def test_the_stdlib_fallback_reads_the_documented_format() -> None:
    text = "\ufeff# comment\n\ntests/test_a.py::test_x  reason #1\r\n  tests/test_b.py::K::m  #2\n"
    assert mod.fallback_quarantine_ids(text) == {"tests/test_a.py::test_x", "tests/test_b.py::K::m"}


@pytest.mark.parametrize("argv", [["--since", "7D"], ["--since", "100000000d"], ["--limit", "-1"]])
def test_a_bad_argument_is_a_usage_error(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        mod.main(argv, source=FakeSource([], {}, {}, {}))
    assert exited.value.code == 2


def test_the_advisory_and_fail_fast_premises_hold_in_ci_yml() -> None:
    """``_ADVISORY_JOBS`` and the "every matrix is fail-fast: false" premise are ci.yml facts.

    If a job gains job-level ``continue-on-error``, or a matrix turns fail-fast on, the census
    would blame an advisory job, or blame a sibling that fail-fast stopped because another leg
    failed. This goes red
    first. Any value other than absent or ``false`` counts as advisory, an expression included:
    ``continue-on-error: ${{ matrix.experimental }}`` makes some legs unable to fail the run.
    """
    from tests._workflow_contexts import jobs_of

    jobs = jobs_of("ci.yml")
    advisory = {
        mod._bare({"name": job.get("name", key)})
        for key, job in jobs.items()
        if job.get("continue-on-error") not in (None, False)
    }
    assert advisory == set(mod._ADVISORY_JOBS)
    fail_fast = {
        key: job["strategy"].get("fail-fast")
        for key, job in jobs.items()
        if isinstance(job.get("strategy"), dict) and "matrix" in job["strategy"]
    }
    assert fail_fast, "no matrix job found: the reader is not reading ci.yml"
    assert set(fail_fast.values()) == {False}, fail_fast


# --- the live source, with gh replaced --------------------------------------------------------


class FakeGh(mod.Gh):  # type: ignore[misc, name-defined]  # loaded by path: Gh is Any to mypy
    def __init__(self, replies: dict[str, object]) -> None:
        super().__init__("o/r")
        self.replies = replies
        self.calls: list[str] = []

    def _call(self, path: str, *, raw: bool = False) -> object:
        self.calls.append(path)
        for prefix, reply in self.replies.items():
            if path.startswith(prefix):
                if isinstance(reply, Exception):
                    raise reply
                return reply
        raise AssertionError(path)


def test_a_failed_change_read_is_none_and_read_once() -> None:
    """flake_census's own reader keeps its contract: a failed read is None, cached per path."""
    gh = FakeGh({"repos/o/r/commits/": RuntimeError("HTTP 404")})
    assert gh.file_entries("repos/o/r/commits/abc") is None
    assert gh.file_entries("repos/o/r/commits/abc") is None
    assert gh.calls == ["repos/o/r/commits/abc"]


def test_an_unread_change_is_counted_and_warned() -> None:
    logs: dict[int, str | None] = {10: _log(f"FAILED {_FLAKY}")}
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, logs, {1: None})
    census = mod.run_census(source, "x", frozenset())
    assert census.counts.change_unread == 1
    assert census.rows[0].untouched == 0
    assert "1 red run(s) had an unknown change" in mod.render(census, 10)


def test_runs_are_paged_deduplicated_by_id_and_stop_at_the_total() -> None:
    first = [{"id": n, "status": "in_progress"} for n in range(100)]
    # The list moved by one between pages, and run 99 completed meanwhile.
    second = [{"id": 99, "status": "completed"}, {"id": 100, "status": "completed"}]

    class Paged(FakeGh):
        def _call(self, path: str, *, raw: bool = False) -> object:
            self.calls.append(path)
            page = first if path.endswith("page=1") else second
            # A run created between the reads raises page two's count; it sits on page one.
            return {"total_count": 101 if page is first else 102, "workflow_runs": page}

    gh = Paged({})
    runs, total = gh.runs("push", "2026-11-27T00:00:00Z")
    assert (len(runs), total, len(gh.calls)) == (101, 101, 2)
    assert {r["id"]: r["status"] for r in runs}[99] == "completed"  # the newer copy is kept
    assert "event=push&branch=main" in gh.calls[0]

    # One page of three runs with no id and a total of 3: all three share one entry.
    no_ids = FakeGh(
        {"repos/o/r/actions/": {"total_count": 3, "workflow_runs": [{}, {}, {"status": "x"}]}}
    )
    kept, no_id_total = no_ids.runs("push", "2026-11-27T00:00:00Z")
    assert (len(kept), no_id_total) == (1, 3)


def test_the_change_is_a_compare_in_the_queue_and_a_commit_otherwise_read_once() -> None:
    files = {"files": [{"filename": "tests/test_a.py"}]}
    gh = FakeGh({"repos/o/r/compare/main...": files, "repos/o/r/commits/": files})
    queued = _run(1, pr=7, sha="d" * 40)
    assert gh.changed_files(queued) == frozenset({"tests/test_a.py"})
    assert gh.changed_files(queued | {"id": 2}) == frozenset({"tests/test_a.py"})
    assert gh.changed_files(_run(3, event="push", sha="e" * 40)) == frozenset({"tests/test_a.py"})
    assert gh.calls == [f"repos/o/r/compare/main...{'d' * 40}", f"repos/o/r/commits/{'e' * 40}"]


@pytest.mark.parametrize(
    "reply",
    [
        [],
        "not json object",
        {"total_count": 1},
        {"jobs": [], "workflow_runs": [], "total_count": "1"},
        {"jobs": {}, "workflow_runs": {}, "total_count": 1},
        {"jobs": [], "workflow_runs": [], "total_count": True},
    ],
)
def test_a_malformed_runs_or_jobs_reply_is_a_failed_query(reply: object) -> None:
    gh = FakeGh({"repos/o/r/actions/": reply})
    with pytest.raises(RuntimeError, match="malformed"):
        gh.runs("push", "x")
    with pytest.raises(RuntimeError, match="malformed"):
        gh.jobs(1)


def test_a_malformed_runs_reply_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.main(["--since", "1d"], source=FakeGh({"repos/o/r/actions/": {}})) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "a query failed" in captured.err and "malformed workflow_runs reply" in captured.err


def test_a_malformed_later_page_or_item_is_a_failed_query() -> None:
    class Later(FakeGh):
        def _call(self, path: str, *, raw: bool = False) -> object:
            if path.endswith("page=1"):
                return {"total_count": 150, "jobs": [{"id": n} for n in range(100)]}
            return {"total_count": 150}

    with pytest.raises(RuntimeError, match="page=2"):
        Later({}).jobs(1)
    bad_item = FakeGh({"repos/o/r/actions/": {"total_count": 2, "jobs": [{"id": 1}, "x"]}})
    with pytest.raises(RuntimeError, match="an item is not an object"):
        bad_item.jobs(1)


def test_a_valid_empty_reply_is_an_empty_page() -> None:
    gh = FakeGh({"repos/o/r/actions/": {"total_count": 0, "workflow_runs": [], "jobs": []}})
    assert gh.runs("push", "x") == ([], 0)
    assert gh.jobs(1) == []


def test_jobs_are_paged_to_their_total() -> None:
    class Paged(FakeGh):
        def _call(self, path: str, *, raw: bool = False) -> object:
            self.calls.append(path)
            jobs = [{"id": n} for n in range(100)] if path.endswith("page=1") else [{"id": 100}]
            return {"total_count": 101, "jobs": jobs}

    gh = Paged({})
    assert len(gh.jobs(1)) == 101
    assert len(gh.calls) == 2


def test_a_cut_off_or_unreadable_change_reads_as_unknown() -> None:
    full = {"files": [{"filename": f"f{n}.py"} for n in range(mod.FILES_PAGE_CAP)]}
    assert FakeGh({"repos/o/r/commits/": full}).changed_files(_run(1, event="push")) is None
    behind = {"status": "behind", "files": []}
    assert FakeGh({"repos/o/r/compare/": behind}).changed_files(_run(1)) is None
    broken = FakeGh({"repos/o/r/commits/": RuntimeError("rate limited")})
    assert broken.changed_files(_run(1, event="push")) is None
    assert FakeGh({"repos/o/r/actions/jobs/": RuntimeError("410")}).log(5) is None


def test_parse_since_accepts_relative_and_absolute() -> None:
    now = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    assert mod.parse_since("3d", now) == "2026-11-27T12:00:00Z"
    assert mod.parse_since("6h", now) == "2026-11-30T06:00:00Z"
    assert mod.parse_since("2026-11-25", now) == "2026-11-25T00:00:00Z"


def test_the_change_is_not_read_when_no_log_named_a_test() -> None:
    class Counting(FakeSource):
        reads = 0

        def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None:
            Counting.reads += 1
            return super().changed_files(run)

    jobs = {1: [_job(10, "ide build", "Compile")], 2: [_job(20, "test")]}
    logs: dict[int, str | None] = {10: _log("error TS2304"), 20: _log(f"FAILED {_FLAKY}")}
    mod.run_census(Counting([_run(1, pr=1), _run(2, pr=2)], jobs, logs, {}), "x", frozenset())
    assert Counting.reads == 1


# --- the Lander's final hold on PR 3503 ---------------------------------------------------------


def test_a_jobs_list_shorter_than_its_first_total_is_a_failed_query() -> None:
    class Short(FakeGh):
        def _call(self, path: str, *, raw: bool = False) -> object:
            return {"total_count": 5, "jobs": [{"id": 1}, {"id": 2}]}

    with pytest.raises(RuntimeError, match="jobs"):
        Short({}).jobs(1)


def test_an_unreadable_failed_leg_makes_the_census_incomplete() -> None:
    failed = _job(10, "test shard 1 (ubuntu-latest, py3.14)")
    cancelled = _job(11, "test shard 2 (ubuntu-latest, py3.14)") | {"conclusion": "cancelled"}
    source = FakeSource([_run(1)], {1: [failed, cancelled]}, {10: None, 11: _raw("ok")}, {})
    census = mod.run_census(source, "x", frozenset())
    assert census.incomplete_check_failed is True


def test_an_unreadable_cancelled_leg_alone_is_only_a_warning() -> None:
    failed = _job(10, "test shard 1 (ubuntu-latest, py3.14)")
    cancelled = _job(11, "test shard 2 (ubuntu-latest, py3.14)") | {"conclusion": "cancelled"}
    logs: dict[int, str | None] = {10: _log(f"FAILED {_FLAKY}"), 11: None}
    census = mod.run_census(
        FakeSource([_run(1)], {1: [failed, cancelled]}, logs, {}), "x", frozenset()
    )
    assert (census.incomplete_check_failed, census.counts.logs_unread) == (False, 1)


def test_an_empty_log_is_unreadable() -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: ""}, {})
    census = mod.run_census(source, "x", frozenset())
    assert (census.counts.logs_unread, census.incomplete_check_failed) == (1, True)


def _json_main(
    capsys: pytest.CaptureFixture[str], source: FakeSource, *extra: str
) -> tuple[int, dict[str, Any]]:
    code = mod.main(["--since", "1d", "--json", *extra], source=source)
    return code, json.loads(capsys.readouterr().out)


def test_json_no_incomplete_check_failing_is_false_and_exit_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    code, payload = _json_main(capsys, source)
    assert (code, payload["incomplete_check_failed"]) == (0, False)


def test_json_one_incomplete_check_failing_is_true_and_exit_three(
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: None}, {})
    code, payload = _json_main(capsys, source)
    assert (code, payload["incomplete_check_failed"]) == (3, True)


def test_only_pytest_unparsed_leaves_it_false_with_the_count_and_warning(
    capsys: pytest.CaptureFixture[str],
) -> None:
    log = _raw("=== short test summary info ===", "FAILED: tests/test_x.py::t (a new format)")
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: log}, {})
    code, payload = _json_main(capsys, source)
    assert (code, payload["incomplete_check_failed"]) == (0, False)
    assert payload["runs"]["pytest_unparsed"] == 1
    assert mod.main(["--since", "1d"], source=source) == 0
    assert "moved past the parser" in capsys.readouterr().out


def test_the_json_drops_both_old_names_and_its_rules_name_the_json_keys(
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    _, payload = _json_main(capsys, source)
    assert "complete" not in payload and "no_known_gap" not in payload
    assert payload["quar_rule"] == mod.QUAR_RULE
    assert payload["quar_rule"].startswith("quar (JSON: quarantined) = listed in")
    assert payload["count_rule"] == mod.COUNT_RULE
    assert "fails (JSON: failures)" in payload["count_rule"]


def test_a_window_with_no_completed_runs_is_incomplete(capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.main(["--since", "1d"], source=FakeSource([], {}, {}, {})) == 3
    assert "no completed runs" in capsys.readouterr().out


def test_an_unparsed_queue_ref_reads_as_an_unknown_change() -> None:
    files = {"files": [{"filename": "tests/test_a.py"}]}
    gh = FakeGh({"repos/o/r/compare/": files, "repos/o/r/commits/": files})
    assert gh.changed_files(_run(1, branch="gh-readonly-queue/main/not-a-pr-ref")) is None


@pytest.mark.parametrize(
    "entries",
    [[{"filename": "a.py"}, "x"], [{"filename": ""}], [{"status": "added"}], [{"filename": 3}]],
)
def test_a_malformed_file_entry_reads_as_an_unknown_change(entries: list[object]) -> None:
    gh = FakeGh({"repos/o/r/commits/": {"files": entries}})
    assert gh.changed_files(_run(1, event="push")) is None


def test_fails_and_untouched_count_runs_not_jobs_or_parameters() -> None:
    jobs = {1: [_job(10, "test (ubuntu-latest)"), _job(11, "test (windows-2025)")]}
    logs: dict[int, str | None] = {
        10: _log("FAILED tests/test_x.py::t[a]", "FAILED tests/test_x.py::t[b]"),
        11: _log("FAILED tests/test_x.py::t[a]"),
    }
    (row,) = mod.run_census(FakeSource([_run(1)], jobs, logs, {}), "x", frozenset()).rows
    assert (row.failures, row.untouched) == (1, 1)


# --- failure signatures and the gh retry (shared with scripts/ci/queue_evictions.py) ------------


def test_parse_log_records_each_ids_first_signature() -> None:
    parsed = mod.parse_log(
        _log(
            f"FAILED {_FLAKY}[a] - AssertionError: first",
            f"FAILED {_FLAKY}[a] - second",
            "FAILED tests/t.py::u",
        )
        + "\n2026-11-29T10:01:03Z [gw1] node down: worker 'gw1' crashed while running 'tests/c.py::k'"
    )
    assert dict(parsed.signatures) == {
        f"{_FLAKY}[a]": "AssertionError: first",
        "tests/c.py::k": mod.CRASH_SIGNATURE,
    }
    assert parsed.ids == (f"{_FLAKY}[a]", "tests/t.py::u", "tests/c.py::k")


def test_parse_log_keeps_a_parameter_id_that_holds_a_dash_separator() -> None:
    """A parameter id may hold `` - ``; the node id keeps all of it and the message is the rest."""
    parsed = mod.parse_log(
        _log(
            "FAILED tests/t.py::test_x[a - b] - AssertionError: [1] - [2]",
            "FAILED tests/t.py::TestK::test_y[x - y]",
            "FAILED tests/t.py::test_z - boom - again",
            "ERROR tests/c.py - ImportError: no",
            "FAILED tests/t.py::test w - a name with a space falls back",
        )
    )
    assert parsed.ids == (
        "tests/t.py::test_x[a - b]",
        "tests/t.py::TestK::test_y[x - y]",
        "tests/t.py::test_z",
        "tests/c.py",
        "tests/t.py::test w",
    )
    assert dict(parsed.signatures) == {
        "tests/t.py::test_x[a - b]": "AssertionError: [1] - [2]",
        "tests/t.py::test_z": "boom - again",
        "tests/c.py": "ImportError: no",
        "tests/t.py::test w": "a name with a space falls back",
    }


_LOST = (
    "The hosted runner lost communication with the server. Anything in your workflow that "
    "terminates the runner process, starves it for CPU/Memory, or blocks its network access can "
    "cause this error."
)


def test_a_step_with_no_conclusion_names_a_stopped_job_by_what_the_api_states() -> None:
    """A job that stopped leaves the steps from the one running onward with no conclusion. Its
    cause is named only as the annotations or the job's conclusion state it (runs 46960104556 and
    46915060274: a failed job whose runner lost communication), never guessed as a timeout."""
    job = _job(1, "test (ubuntu)")
    job["steps"] = [
        {"name": "Set up", "conclusion": "success"},
        {"name": "Tests (pytest)", "conclusion": None},
        {"name": "Post", "conclusion": None},
    ]
    before = "job stopped before Tests (pytest)"
    assert mod.first_failed_step(job, [_LOST]) == (
        f"{before} (the hosted runner lost communication with the server)"
    )
    assert mod.first_failed_step(job, []) == f"{before} (cause not recorded)"
    assert mod.first_failed_step(job) == f"{before} (cause unread)"
    assert mod.first_failed_step({**job, "conclusion": "timed_out"}, []) == (
        f"{before} (job timed out)"
    )
    cancelled = {**job, "conclusion": "cancelled"}
    assert mod.no_test_id_key(cancelled, None, []) == f"[no test id] {before} (job cancelled)"
    assert mod.stopped(job)
    # A stopped pytest step that printed no summary is still judged as one.
    assert mod.pytest_verdict(job, mod.parse_log("killed")) == mod.UNREPORTED
    job["steps"] = [{"name": "Set up", "conclusion": "success"}]
    assert mod.first_failed_step(job) == "(no failed step recorded)"
    assert not mod.stopped(job)


def test_the_census_reads_a_stopped_jobs_annotations_for_its_row_key() -> None:
    job = _job(5, "test (windows-2025, py3.14)")
    job["steps"] = [{"name": "Tests (pytest)", "conclusion": None}]
    source = FakeSource([_run(1)], {1: [job]}, {5: "runner went away"}, {})
    source.notes[5] = [_LOST]
    keys = {r.key for r in mod.run_census(source, "2026-11-28", frozenset()).rows}
    assert keys == {
        "[no test id] job stopped before Tests (pytest) "
        "(the hosted runner lost communication with the server)"
    }


def _completed(code: int, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["gh"], code, out, err)


def test_gh_retries_a_gateway_error_a_bounded_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    sleeps: list[float] = []
    replies = [_completed(1, err="gh: Bad Gateway (HTTP 502)"), _completed(0, out='{"ok": 1}')]

    def fake_run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return replies.pop(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    gh = mod.Gh("o/r", sleep=sleeps.append)
    assert gh._call("repos/o/r/x") == {"ok": 1}
    assert sleeps == [1.0]

    calls.clear()
    sleeps.clear()
    replies[:] = [_completed(1, err="gh: (HTTP 503)")] * (mod.GH_RETRIES + 1)
    with pytest.raises(RuntimeError):
        gh._call("repos/o/r/x")
    assert len(calls) == mod.GH_RETRIES + 1
    assert sleeps == [float(2**n) for n in range(mod.GH_RETRIES)]

    calls.clear()
    replies[:] = [_completed(1, err="gh: Not Found (HTTP 404)")]
    with pytest.raises(RuntimeError):
        gh._call("repos/o/r/x")
    assert len(calls) == 1


def test_gh_reads_logs_with_escape_sequences_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return _completed(0, out="log text")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    assert mod.Gh("o/r").log(5) == "log text"
    assert seen[0][:3] == ["gh", "api", "--allow-escape-sequences"]
