# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge-queue ejection counter, ``scripts/ci/queue_ejections.py`` (BACKLOG #4773).

No network: every payload below is fabricated in the shape the Actions and GraphQL APIs return.
The counter is driven through a fake source, and the live ``Gh`` source through a fake ``runner``
and a ``sleep`` that records instead of waiting, so no assertion here reads the wall clock.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "queue_ejections.py"


def _load() -> Any:
    """Import the script by path -- ``scripts/`` is not a package."""
    spec = importlib.util.spec_from_file_location("queue_ejections", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["queue_ejections"] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

SINCE = datetime(2026, 11, 20, tzinfo=UTC)
UNTIL = datetime(2026, 11, 22, 12, tzinfo=UTC)
_TEST = "tests/test_alpha.py::test_one"
_OTHER = "tests/test_beta.py::test_two"


def _run(
    run_id: int,
    pr: int,
    conclusion: str = "failure",
    created: str = "2026-11-21T10:00:00Z",
    *,
    status: str = "completed",
    branch: str | None = None,
) -> dict[str, object]:
    return {
        "id": run_id,
        "event": "merge_group",
        "status": status,
        "conclusion": conclusion if status == "completed" else None,
        "head_sha": "b" * 40,
        "head_branch": branch or f"gh-readonly-queue/main/pr-{pr}-{'a' * 40}",
        "created_at": created,
    }


def _job(job_id: int, name: str, step: str = "Tests (pytest)", conclusion: str = "failure") -> Any:
    return {
        "id": job_id,
        "name": name,
        "conclusion": conclusion,
        "steps": [
            {"name": "Set up job", "conclusion": "success"},
            {"name": step, "conclusion": conclusion},
        ],
    }


def _log(*ids: str) -> str:
    lines = [
        "=========================== short test summary info ============================",
        *(f"FAILED {node} - AssertionError" for node in ids),
        "============ 1 failed, 900 passed in 312.04s (0:05:12) ============",
    ]
    return "\n".join(f"2026-11-21T10:01:02.1234567Z {line}" for line in lines)


class FakeSource:
    def __init__(
        self,
        runs: list[dict[str, object]],
        removals: dict[int, list[dict[str, object]] | Exception],
        jobs: dict[int, list[dict[str, object]] | Exception] | None = None,
        logs: dict[int, str | None] | None = None,
        files: dict[int, frozenset[str] | None] | None = None,
        totals: dict[str, int] | None = None,
    ) -> None:
        self._runs = runs
        self._removals = removals
        self._jobs = jobs or {}
        self._logs = logs or {}
        self._files = files or {}
        self._totals = totals or {}
        self.created_queries: list[str] = []

    def runs(self, created: str) -> tuple[list[dict[str, object]], int]:
        self.created_queries.append(created)
        lo, _, hi = created.partition("..")
        found = [r for r in self._runs if lo <= str(r["created_at"]) <= hi]
        return found, self._totals.get(created, len(found))

    def removals(self, pr: int) -> list[dict[str, object]]:
        got = self._removals.get(pr, [])
        if isinstance(got, Exception):
            raise got
        return got

    def jobs(self, run_id: int) -> list[dict[str, object]]:
        got = self._jobs.get(run_id, [])
        if isinstance(got, Exception):
            raise got
        return got

    def log(self, job_id: int) -> str | None:
        return self._logs.get(job_id)

    def pr_files(self, pr: int) -> frozenset[str] | None:
        return self._files.get(pr, frozenset())


def _removal(at: str, reason: str | None = "FAILED_CHECKS") -> dict[str, object]:
    return {"createdAt": at, "reason": reason}


# --- escaping untrusted text -----------------------------------------------------------------------


def test_escape_neutralises_terminal_controls_and_non_ascii() -> None:
    out = mod.escape("ok\x1b[31mred\x07\r\nnext \u202e caf\u00e9 back\\slash")
    assert "\x1b" not in out and "\x07" not in out and "\r" not in out and "\n" not in out
    assert "\u202e" not in out and "\u00e9" not in out
    assert out.isascii() and out.isprintable()
    assert "\\x1b" in out and "\\u202e" in out and "back\\\\slash" in out


def test_escape_bounds_length_and_says_so() -> None:
    out = mod.escape("x" * 5000, limit=40)
    assert len(out) < 80 and out.endswith("...(truncated)")


# --- the window -----------------------------------------------------------------------------------


def test_day_slices_cover_the_window_without_gaps() -> None:
    slices = mod.day_slices(SINCE, UNTIL)
    assert slices[0][0] == "2026-11-20T00:00:00Z"
    assert slices[-1][1] == "2026-11-22T12:00:00Z"
    assert len(slices) == 3
    for (_, end), (start, _) in zip(slices, slices[1:], strict=False):
        assert end == start


# --- the live source: retry, pagination, escape-sequence flag --------------------------------------


class FakeRunner:
    """Answers each argv with the next scripted reply for the first matching key."""

    def __init__(self, script: Callable[[list[str]], tuple[int, str, str]]) -> None:
        self.script = script
        self.calls: list[list[str]] = []

    def __call__(self, cmd: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        argv = list(cmd)
        self.calls.append(argv)
        assert kwargs.get("encoding") == "utf-8"
        code, out, err = self.script(argv)
        return subprocess.CompletedProcess(argv, code, out, err)


def _gh(runner: FakeRunner, sleeps: list[float]) -> Any:
    return mod.Gh("o/r", runner=runner, sleep=sleeps.append)


@pytest.mark.parametrize("status", [502, 503, 504])
def test_transient_http_errors_are_retried_then_succeed(status: int) -> None:
    replies = iter(
        [(1, "", f"gh: HTTP {status}: Bad Gateway (https://api.github.com/x)")] * 2
        + [(0, '{"jobs": [], "total_count": 0}', "")]
    )
    runner = FakeRunner(lambda argv: next(replies))
    sleeps: list[float] = []
    assert _gh(runner, sleeps).jobs(5) == []
    assert len(runner.calls) == 3 and len(sleeps) == 2


def test_a_connection_failure_before_any_reply_is_retried() -> None:
    """The first live run met this one on a GraphQL call and, unretried, lost a PR's timeline."""
    replies = iter(
        [(1, "", 'Post "https://api.github.com/graphql": net/http: TLS handshake timeout')]
        + [(0, '{"jobs": [], "total_count": 0}', "")]
    )
    runner = FakeRunner(lambda argv: next(replies))
    sleeps: list[float] = []
    assert _gh(runner, sleeps).jobs(5) == []
    assert len(runner.calls) == 2 and len(sleeps) == 1


def test_transient_errors_stop_at_the_bound() -> None:
    runner = FakeRunner(lambda argv: (1, "", "gh: HTTP 503: Service Unavailable"))
    sleeps: list[float] = []
    with pytest.raises(mod.GhError):
        _gh(runner, sleeps).jobs(5)
    assert len(runner.calls) == mod.ATTEMPTS
    assert len(sleeps) == mod.ATTEMPTS - 1


def test_a_timeout_is_transient_too() -> None:
    calls = {"n": 0}

    def flaky(cmd: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(list(cmd), 180)
        return subprocess.CompletedProcess(list(cmd), 0, '{"jobs": [], "total_count": 0}', "")

    sleeps: list[float] = []
    assert mod.Gh("o/r", runner=flaky, sleep=sleeps.append).jobs(5) == []
    assert calls["n"] == 2 and len(sleeps) == 1


def test_a_non_transient_error_is_not_retried() -> None:
    runner = FakeRunner(lambda argv: (1, "", "gh: Not Found (HTTP 404)"))
    sleeps: list[float] = []
    with pytest.raises(mod.GhError):
        _gh(runner, sleeps).jobs(5)
    assert len(runner.calls) == 1 and sleeps == []


def test_runs_are_paginated_and_deduplicated() -> None:
    def script(argv: list[str]) -> tuple[int, str, str]:
        path = argv[-1]
        page = int(path.rsplit("page=", 1)[1])
        ids = range(1, 101) if page == 1 else range(100, 131)
        runs = [_run(i, 10) for i in ids]
        return 0, json.dumps({"workflow_runs": runs, "total_count": 130}), ""

    runner = FakeRunner(script)
    runs, total = _gh(runner, []).runs("2026-11-20T00:00:00Z..2026-11-21T00:00:00Z")
    assert total == 130 and len(runs) == 130
    assert all("event=merge_group" in c[-1] and "ci.yml" in c[-1] for c in runner.calls)
    assert "created=2026-11-20T00:00:00Z..2026-11-21T00:00:00Z" in runner.calls[0][-1]
    assert len(runner.calls) == 2


def test_removals_follow_the_graphql_cursor() -> None:
    pages: dict[str | None, dict[str, Any]] = {
        None: {"nodes": [_removal("2026-11-21T11:00:00Z")], "next": "CUR1"},
        "CUR1": {"nodes": [_removal("2026-11-21T12:00:00Z", None)], "next": None},
    }

    def script(argv: list[str]) -> tuple[int, str, str]:
        cursor = next((a.split("=", 1)[1] for a in argv if a.startswith("cursor=")), None)
        page = pages[cursor]
        body = {
            "data": {
                "repository": {
                    "pullRequest": {
                        "timelineItems": {
                            "nodes": page["nodes"],
                            "pageInfo": {
                                "hasNextPage": page["next"] is not None,
                                "endCursor": page["next"],
                            },
                        }
                    }
                }
            }
        }
        return 0, json.dumps(body), ""

    runner = FakeRunner(script)
    got = _gh(runner, []).removals(42)
    assert [r["createdAt"] for r in got] == ["2026-11-21T11:00:00Z", "2026-11-21T12:00:00Z"]
    assert all(c[:3] == ["gh", "api", "graphql"] for c in runner.calls)
    assert any("REMOVED_FROM_MERGE_QUEUE_EVENT" in a for a in runner.calls[0])
    assert "number=42" in runner.calls[0]


def test_graphql_errors_raise_rather_than_read_as_no_removals() -> None:
    runner = FakeRunner(lambda argv: (0, json.dumps({"errors": [{"message": "nope"}]}), ""))
    with pytest.raises(mod.GhError):
        _gh(runner, []).removals(42)


def test_logs_are_read_with_escape_sequences_allowed() -> None:
    runner = FakeRunner(lambda argv: (0, "\x1b[31mlog\x1b[0m", ""))
    assert _gh(runner, []).log(7) == "\x1b[31mlog\x1b[0m"
    assert "--allow-escape-sequences" in runner.calls[0]


def test_an_unreadable_log_is_none_not_an_exception() -> None:
    runner = FakeRunner(lambda argv: (1, "", "gh: Gone (HTTP 410)"))
    assert _gh(runner, []).log(7) is None


def test_pr_files_are_paginated_and_a_capped_list_is_unknown() -> None:
    def script(argv: list[str]) -> tuple[int, str, str]:
        page = int(argv[-1].rsplit("page=", 1)[1])
        names = [f"f{page}_{i}.py" for i in range(100 if page == 1 else 3)]
        return 0, json.dumps([{"filename": n} for n in names]), ""

    runner = FakeRunner(script)
    files = _gh(runner, []).pr_files(9)
    assert files is not None and len(files) == 103 and len(runner.calls) == 2

    full = FakeRunner(lambda argv: (0, json.dumps([{"filename": "x"}] * 100), ""))
    assert _gh(full, []).pr_files(9) is None


# --- linking a removal to the run that preceded it -------------------------------------------------


def test_link_takes_the_latest_run_between_the_previous_removal_and_this_one() -> None:
    runs = [
        _run(1, 5, created="2026-11-21T08:00:00Z"),
        _run(2, 5, created="2026-11-21T09:00:00Z"),
        _run(3, 5, created="2026-11-21T13:00:00Z"),
    ]
    assert mod.link_run(runs, "2026-11-21T10:00:00Z", None)["id"] == 2
    # A run created after the removal is never its cause.
    assert mod.link_run(runs, "2026-11-21T08:30:00Z", None)["id"] == 1
    # A run before the PR's previous removal belongs to that removal, not this one.
    assert mod.link_run(runs, "2026-11-21T12:00:00Z", "2026-11-21T10:00:00Z") is None


# --- the counter -----------------------------------------------------------------------------------


def _scenario() -> FakeSource:
    runs = [
        _run(1, 100, "failure", "2026-11-21T10:00:00Z"),
        _run(2, 101, "success", "2026-11-21T10:05:00Z"),
        _run(3, 102, "cancelled", "2026-11-21T10:06:00Z"),
        _run(4, 103, "failure", "2026-11-21T11:00:00Z"),
        _run(5, 104, "failure", "2026-11-21T11:30:00Z"),
        _run(6, 105, status="in_progress", created="2026-11-22T11:00:00Z"),
    ]
    removals: dict[int, list[dict[str, object]] | Exception] = {
        100: [_removal("2026-11-21T10:30:00Z")],
        103: [_removal("2026-11-21T11:40:00Z")],
        104: [_removal("2026-11-21T11:50:00Z")],
        101: [_removal("2026-11-19T09:00:00Z", "MANUAL")],  # before the window
        102: [_removal("2026-11-21T10:10:00Z", "MANUAL")],
        105: RuntimeError("timeline unreadable"),
    }
    jobs: dict[int, list[dict[str, object]] | Exception] = {
        1: [_job(11, "test (ubuntu-latest, 1)"), _job(12, "CI gate", "Fail")],
        4: [_job(41, "test (windows-latest, 2)")],
        5: [_job(51, "lint", "Ruff check")],
    }
    logs: dict[int, str | None] = {11: _log(_TEST, _OTHER), 41: _log(_TEST), 51: None}
    files: dict[int, frozenset[str] | None] = {
        100: frozenset({"tests/test_alpha.py"}),
        103: frozenset({"messagefoundry/x.py"}),
    }
    return FakeSource(runs, removals, jobs, logs, files)


def _report(source: FakeSource | None = None) -> Any:
    return mod.count(source or _scenario(), SINCE, UNTIL)


def test_run_counts_by_conclusion() -> None:
    r = _report()
    assert r.runs_total == 6
    assert dict(r.conclusions) == {"failure": 3, "success": 1, "cancelled": 1}
    assert r.not_completed == 1
    assert r.prs == {100, 101, 102, 103, 104, 105}


def test_removals_by_reason_inside_the_window_only() -> None:
    r = _report()
    assert r.removals_outside_window == 1
    assert dict(r.removals_by_reason()) == {"FAILED_CHECKS": 3, "MANUAL": 1}


def test_an_unreadable_timeline_is_counted_named_and_left_out_of_both_sides() -> None:
    r = _report()
    assert r.unread["timeline"] == ["PR 105"]
    assert 105 not in r.prs_timeline_read
    ejected, read = r.ejected_pr_rate()
    assert (ejected, read) == (4, 5)


def test_a_merge_is_a_removal_but_never_an_ejection() -> None:
    """GitHub records a removal with reason 'merged' when a queued PR merges. The first live run
    counted those as removals of a PR and read 436 of 436 PRs as removed at least once."""
    source = _scenario()
    source._removals[101] = [_removal("2026-11-21T10:20:00Z", "merged")]
    source._removals[106] = [_removal("2026-11-21T10:21:00Z", "MERGED")]
    source._runs.append(_run(7, 106, "success", "2026-11-21T10:15:00Z"))
    r = _report(source)
    assert r.removals_by_reason()["merged"] == 1 and r.removals_by_reason()["MERGED"] == 1
    assert {e.removal.pr for e in r.ejections} == {100, 102, 103, 104}
    assert r.ejection_rate() == (4, 6)
    assert r.ejected_pr_rate() == (4, 6)
    text = mod.render(r, limit=10)
    assert "ejections 4 of 6 removals in the window" in text
    assert "EJECTION PR 101" not in text and "EJECTION PR 106" not in text


def test_each_ejection_names_its_failing_job_step_and_tests() -> None:
    r = _report()
    by_pr = {e.removal.pr: e for e in r.ejections}
    first = by_pr[100]
    assert first.run_id == 1 and first.run_conclusion == "failure"
    # The roll-up is not blamed while a real leg failed.
    assert [j.job for j in first.jobs] == ["test (ubuntu-latest, 1)"]
    assert first.jobs[0].step == "Tests (pytest)"
    assert first.jobs[0].ids == (_TEST, _OTHER)
    assert by_pr[102].run_conclusion == "cancelled" and by_pr[102].jobs == []


def test_cause_label_claims_only_the_pr_diff_evidence() -> None:
    r = _report()
    by_pr = {e.removal.pr: e for e in r.ejections}
    assert by_pr[100].cause == mod.CAUSE_IN_DIFF
    # The test file is not in PR 103's diff: that does NOT prove the PR innocent.
    assert by_pr[103].cause == mod.CAUSE_UNKNOWN
    # No test id at all: unknown.
    assert by_pr[104].cause == mod.CAUSE_UNKNOWN
    assert by_pr[102].cause == mod.CAUSE_UNKNOWN


def test_an_unreadable_log_is_counted_named_and_kept_as_a_row() -> None:
    r = _report()
    assert r.unread["job log"] == ["job 51 (run 5)"]
    keys = [row.key for row in r.ranking()]
    assert "[no test id] lint: Ruff check (log unreadable)" in keys


def test_unreadable_pr_files_make_the_cause_unknown_and_are_counted() -> None:
    source = _scenario()
    source._files[100] = None
    r = _report(source)
    assert {e.removal.pr: e for e in r.ejections}[100].cause == mod.CAUSE_UNKNOWN
    assert r.unread["pr files"] == ["PR 100"]


def test_unreadable_jobs_are_counted_and_named() -> None:
    source = _scenario()
    source._jobs[4] = RuntimeError("jobs gone")
    r = _report(source)
    assert r.unread["jobs"] == ["run 4"]


def test_ranking_counts_each_ejection_once_per_test() -> None:
    ranking = _report().ranking()
    top = ranking[0]
    assert top.key == _TEST and top.ejections == 2 and top.prs == {100, 103}
    assert top.in_diff == 1
    assert [row.key for row in ranking].index(_OTHER) > 0


def test_a_queue_ref_that_does_not_parse_is_counted_and_named() -> None:
    source = _scenario()
    source._runs.append(_run(99, 0, created="2026-11-21T12:00:00Z", branch="not-a-queue-ref"))
    r = _report(source)
    assert r.unread["queue ref"] == ["run 99"]
    assert r.runs_total == 7


def test_a_truncated_slice_is_counted_and_named() -> None:
    source = _scenario()
    first = mod.day_slices(SINCE, UNTIL)[0]
    source._totals[f"{first[0]}..{first[1]}"] = 5000
    r = _report(source)
    assert len(r.unread["runs query truncated"]) == 1


def test_a_removal_with_no_run_before_it_is_kept() -> None:
    source = _scenario()
    source._removals[101] = [_removal("2026-11-21T09:00:00Z", "MERGE_CONFLICT")]
    r = _report(source)
    e = {x.removal.pr: x for x in r.ejections}[101]
    assert e.run_id is None and e.cause == mod.CAUSE_UNKNOWN


# --- rendering and exit codes ----------------------------------------------------------------------


def test_render_names_every_denominator() -> None:
    text = mod.render(_report(), limit=10)
    assert "failed 3 of 5 completed merge_group runs" in text
    assert "4 of 5 PRs whose timeline was read" in text
    assert "UNREAD" in text and "PR 105" in text


def test_render_escapes_untrusted_reason_and_step() -> None:
    source = _scenario()
    source._removals[100] = [_removal("2026-11-21T10:30:00Z", "BAD\x1b[2Jreason")]
    text = mod.render(_report(source), limit=10)
    assert "\x1b" not in text and "BAD\\x1b[2Jreason" in text


def test_main_exits_3_when_anything_was_unread() -> None:
    fixed_now = UNTIL
    code = mod.main(["--since", "2026-11-20"], source=_scenario(), now=fixed_now)
    assert code == 3


def test_main_exits_0_on_a_fully_read_window(capsys: pytest.CaptureFixture[str]) -> None:
    source = FakeSource(
        [_run(1, 100, "success")],
        {100: []},
    )
    assert mod.main(["--since", "2026-11-20", "--json"], source=source, now=UNTIL) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["runs"]["completed"] == 1 and out["unread"] == {}


def test_main_exits_2_when_the_runs_query_fails() -> None:
    class Broken(FakeSource):
        def runs(self, created: str) -> tuple[list[dict[str, object]], int]:
            raise mod.GhError("runs down")

    assert mod.main(["--since", "2026-11-20"], source=Broken([], {}), now=UNTIL) == 2


# --- the Lander's hold on PR 3625 -------------------------------------------------------------------


def _summary(*entries: str) -> str:
    """A job log whose short test summary block holds ``entries`` exactly as given."""
    lines = [
        "=========================== short test summary info ============================",
        *entries,
        "============ 1 failed, 900 passed in 312.04s (0:05:12) ============",
    ]
    return "\n".join(f"2026-11-21T10:01:02.1234567Z {line}" for line in lines)


def _one_failed_ejection(log: str | None) -> FakeSource:
    """One failed run of PR 100, ejected, with one blamed job whose log is ``log``."""
    return FakeSource(
        [_run(1, 100, "failure")],
        {100: [_removal("2026-11-21T10:30:00Z")]},
        {1: [_job(11, "test (ubuntu-latest, 1)")]},
        {11: log},
        {100: frozenset({"tests/test_alpha.py"})},
    )


def test_in_diff_counts_only_a_test_whose_own_file_is_in_the_diff() -> None:
    """Hold item 1. PR 100's ejection failed _TEST, whose file is in its diff, and _OTHER, whose
    file is not. Only _TEST's row may count the ejection as in the diff."""
    rows = {row.key: row for row in _report().ranking()}
    assert rows[_TEST].in_diff == 1
    assert rows[_OTHER].in_diff == 0


def test_a_no_test_id_row_is_never_in_diff() -> None:
    """Hold item 1. A job that named no test shares an ejection whose cause is in-diff; its row
    names no file, so nothing places it in the diff."""
    source = _scenario()
    jobs = source._jobs[1]
    assert isinstance(jobs, list)
    jobs.append(_job(13, "lint (ubuntu-latest)", "Ruff check"))
    source._logs[13] = "2026-11-21T10:01:02.1234567Z error: ruff found 2 problems"
    rows = {row.key: row for row in _report(source).ranking()}
    assert rows["[no test id] lint (ubuntu-latest): Ruff check"].in_diff == 0


def test_a_summary_the_parser_cannot_read_is_unread_and_incomplete() -> None:
    """Hold item 2. pytest reported a failure in its summary, but no entry parses to a test id:
    that is a parser gap, so it is named under UNREAD and the run exits INCOMPLETE."""
    log = _summary("FAILED a garbled entry with no node id")
    r = _report(_one_failed_ejection(log))
    assert r.unread["log unparsed"] == ["job 11 (run 1)"]
    assert "(no test id in log)" not in mod.render(r, limit=10)
    code = mod.main(["--since", "2026-11-20"], source=_one_failed_ejection(log), now=UNTIL)
    assert code == 3


def test_a_log_with_no_summary_stays_a_no_test_id_row() -> None:
    """The asymmetry for hold item 2: a log that never reported a failure is not a parser gap."""
    r = _report(_one_failed_ejection("2026-11-21T10:01:02.1234567Z step killed"))
    assert "log unparsed" not in r.unread
    assert "(no test id in log)" in mod.render(r, limit=10)


def test_an_empty_window_is_not_a_clean_zero() -> None:
    """Hold item 3. No merge_group run read means nothing was measured, not a clean 0 of 0."""
    r = _report(FakeSource([], {}))
    assert r.unread["empty window"]
    assert mod.main(["--since", "2026-11-20"], source=FakeSource([], {}), now=UNTIL) == 3


@pytest.mark.parametrize(
    ("broken", "step"),
    [("log", "job log read"), ("pr_files", "PR files read"), ("runs", "runs query")],
)
def test_an_exit_2_names_the_step_that_failed(
    broken: str, step: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hold item 6. A failure that stops the count names the step it stopped at."""
    source = _one_failed_ejection(_log(_TEST))

    def fail(*args: object) -> Any:
        raise RuntimeError("source broke")

    setattr(source, broken, fail)
    assert mod.main(["--since", "2026-11-20"], source=source, now=UNTIL) == 2
    err = capsys.readouterr().err
    assert step in err
    if broken != "runs":
        assert "runs query" not in err


# --- the Lander's second hold on PR 3625 ------------------------------------------------------------


def test_removals_with_no_merged_reason_at_all_are_incomplete() -> None:
    """Hold 2 item 1. If GitHub renamed the 'merged' reason, every merge would read as an
    ejection. A window that reads removals but not one 'merged' is named under UNREAD."""
    source = FakeSource(
        [_run(1, 100, "success")],
        {100: [_removal("2026-11-21T10:30:00Z", "MERGED_INTO_BASE")]},
    )
    r = _report(source)
    assert r.unread["merged reason"]
    assert mod.main(["--since", "2026-11-20"], source=source, now=UNTIL) == 3


def test_a_window_with_a_merged_removal_passes_the_floor() -> None:
    """The asymmetry for hold 2 item 1: one 'merged' removal is enough, and no removals at all
    is not this gap."""
    merged = FakeSource(
        [_run(1, 100, "success")], {100: [_removal("2026-11-21T10:30:00Z", "merged")]}
    )
    assert "merged reason" not in _report(merged).unread
    assert "merged reason" not in _report(FakeSource([_run(1, 100, "success")], {100: []})).unread


def test_a_run_whose_id_is_not_an_integer_is_unread_and_incomplete() -> None:
    """Hold 2 item 2. A run with an id that is not an integer cannot be read for jobs, and two
    such runs would collapse into one; it is named under UNREAD and the run exits INCOMPLETE."""
    odd = _run(2, 100, "failure", "2026-11-21T10:00:00Z")
    odd["id"] = "x-not-an-int"
    source = FakeSource(
        [_run(1, 101, "success"), odd],
        {
            100: [_removal("2026-11-21T10:30:00Z")],
            101: [_removal("2026-11-21T10:30:00Z", "merged")],
        },
    )
    r = _report(source)
    assert r.unread["run id"]
    assert mod.main(["--since", "2026-11-20"], source=source, now=UNTIL) == 3
