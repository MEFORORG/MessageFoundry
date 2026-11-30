# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge-queue flake census, ``scripts/ci/flake_census.py`` (BACKLOG #4773).

No network: every payload below is fabricated in the shape the Actions API returns, and the census
is driven through a fake :class:`Source`.
"""

from __future__ import annotations

import importlib.util
import json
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


def _log(*lines: str) -> str:
    return "\n".join(f"2026-11-29T10:01:02.1234567Z {line}" for line in lines)


# --- log parsing --------------------------------------------------------------------------------


def test_failed_and_error_lines_are_parsed_once_each_with_their_parameters() -> None:
    log = _log(
        "collected 900 items",
        f"FAILED {_FLAKY} - AssertionError: slow",
        "FAILED tests/test_x.py::test_p[case one-2] - assert 0 == 1",
        "ERROR tests/test_y.py::TestK::test_m - RuntimeError",
        "\x1b[31mFAILED\x1b[0m tests/test_z.py::test_colour",
        f"FAILED {_FLAKY} - AssertionError: slow",  # the retry pass repeats it
        "[gw3] node down: worker 'gw3' crashed while running 'tests/test_w.py::test_crash[a]'",
        "FAILED to start something unrelated",
    )
    assert mod.parse_failed_ids(log) == [
        _FLAKY,
        "tests/test_x.py::test_p[case one-2]",
        "tests/test_y.py::TestK::test_m",
        "tests/test_z.py::test_colour",
        "tests/test_w.py::test_crash[a]",
    ]


def test_group_key_strips_the_parameter_suffix() -> None:
    assert mod.group_key("tests/test_x.py::test_p[a-1]") == ("tests/test_x.py::test_p", "[a-1]")
    assert mod.group_key(_FLAKY) == (_FLAKY, "")


# --- one run ------------------------------------------------------------------------------------


def test_the_rollup_job_is_never_counted() -> None:
    run = _run(1)
    found = mod.failures_for_run(run, [_GATE], {9: _log(f"FAILED {_FLAKY}")}, frozenset())
    assert found == []


def test_a_job_with_no_test_id_is_kept_under_its_failing_step() -> None:
    run = _run(1)
    jobs = [
        _job(1, "web console tests (windows-2025)", "Step margin -- web console suite"),
        _job(2, "ide build", "Compile"),
        _GATE,
    ]
    found = mod.failures_for_run(run, jobs, {1: _log("405 passed"), 2: None}, frozenset())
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
    log = {1: _log(f"FAILED {_FLAKY}", "FAILED tests/test_other.py::test_o")}
    found = mod.failures_for_run(run, jobs, log, frozenset({mod.file_of(_FLAKY)}))
    assert {f.key: f.touched for f in found} == {_FLAKY: True, "tests/test_other.py::test_o": False}


def test_an_unreadable_change_counts_as_touched() -> None:
    found = mod.failures_for_run(
        _run(1), [_job(1, "test")], {1: _log(f"FAILED {_FLAKY}")}, changed=None
    )
    assert [f.touched for f in found] == [True]


def test_the_change_is_the_pr_in_the_queue_and_the_commit_on_main() -> None:
    assert mod.change_of(_run(1, pr=321)) == "PR 321"
    assert mod.change_of(_run(1, event="push", sha="b" * 40)) == "b" * 10
    merged = _run(1, event="push") | {"head_commit": {"message": "Fix a thing (#321)\n\nbody"}}
    assert mod.change_of(merged) == "PR 321"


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
    assert "candidates not already quarantined: 0" in mod.render(census, 10)


def test_counts_rate_and_excluded_runs() -> None:
    runs = [
        _run(1, pr=100),
        _run(2, pr=101, conclusion="success"),
        _run(3, pr=102, conclusion="cancelled"),
        _run(4, event="push", conclusion="success"),
        _run(5, event="push", branch="feature/x"),  # a push off main is not counted
        _run(6, event="schedule", conclusion="success", branch="main"),
    ]
    census = _census(runs)
    assert census.counts.total == {"merge_group": 3, "push": 1, "schedule": 1}
    assert census.counts.failed == {"merge_group": 1}
    assert census.counts.cancelled == {"merge_group": 1}
    assert census.counts.rate == pytest.approx(1 / 4)
    text = mod.render(census, 10)
    assert "failure rate 25.0% of succeeded+failed" in text
    assert mod.ATTRIBUTION_RULE in text


def test_json_output_and_truncation_warning() -> None:
    class Truncating(FakeSource):
        def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
            found, total = super().runs(event, since)
            return found, total + (5 if event == "merge_group" else 0)

    runs = [_run(1, pr=100)]
    source = Truncating(runs, {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    census = mod.run_census(source, "x", frozenset())
    payload = census.as_json()
    assert payload["truncated"] == {"merge_group": {"returned": 1, "total": 6}}
    assert payload["rows"][0]["key"] == _FLAKY
    json.dumps(payload)
    assert "TRUNCATED" in mod.render(census, 10)


def test_main_prints_and_exits_zero_with_a_fake_source(capsys: pytest.CaptureFixture[str]) -> None:
    source = FakeSource([_run(1)], {1: [_job(10, "test")]}, {10: _log(f"FAILED {_FLAKY}")}, {})
    assert mod.main(["--since", "2026-11-27", "--json"], source=source) == 0
    assert json.loads(capsys.readouterr().out)["rows"][0]["key"] == _FLAKY


def test_a_failed_query_fails_closed(capsys: pytest.CaptureFixture[str]) -> None:
    class Broken(FakeSource):
        def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
            raise RuntimeError("gh api failed")

    assert mod.main(["--since", "1d"], source=Broken([], {}, {}, {})) == 2
    assert capsys.readouterr().out == ""


def test_the_real_quarantine_list_is_read() -> None:
    ids = mod.load_quarantine()
    assert "tests/test_transform_offloop.py::test_slow_handler_does_not_stall_the_loop" in ids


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
