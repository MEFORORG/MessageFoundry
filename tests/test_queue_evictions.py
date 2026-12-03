# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge queue's eviction counter, ``scripts/ci/queue_evictions.py`` (BACKLOG #4773).

No network: every payload below is fabricated in the shape the GitHub APIs return.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "queue_evictions.py"


def _load() -> Any:
    """Import the script by path -- ``scripts/`` is not a package."""
    spec = importlib.util.spec_from_file_location("queue_evictions", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["queue_evictions"] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

SINCE, UNTIL = "2026-11-26T00:00:00Z", "2026-12-03T00:00:00Z"
ENTRIES_SINCE = "2026-11-23T00:00:00Z"
#: A merge after every run and removal the fixtures build.
MERGED_AT = "2026-11-29T12:00:00Z"
_TEST = "tests/test_slow.py::test_bound"


def _run(run_id: int, pr: int, conclusion: str | None = "failure", **extra: object) -> Any:
    sha = f"{run_id:040x}"
    return {
        "id": run_id,
        "event": "merge_group",
        "status": "completed" if conclusion else "in_progress",
        "conclusion": conclusion,
        "head_sha": sha,
        "head_branch": f"gh-readonly-queue/main/pr-{pr}-{sha}",
        "created_at": "2026-11-29T10:00:00Z",
        "html_url": f"https://example.test/runs/{run_id}",
        "path": ".github/workflows/ci.yml",
        "run_attempt": 1,
        **extra,
    }


def _job(
    job_id: int,
    name: str = "test (windows)",
    step: str = "Tests (pytest)",
    conclusion: str = "failure",
) -> dict[str, object]:
    steps = [{"name": step, "conclusion": "failure"}]
    return {"id": job_id, "name": name, "conclusion": conclusion, "steps": steps}


def _log(*lines: str) -> str:
    body = ["=== short test summary info ===", *lines, "=== 1 failed, 9 passed in 3.04s ==="]
    return "\n".join(f"2026-11-29T10:01:02.1234567Z {line}" for line in body)


def _pull(
    number: int,
    *removals: tuple[str, int | None],
    merged_at: str = "",
    added: tuple[str, ...] = ("2026-11-29T09:00:00Z",),
    forced: tuple[str, ...] = (),
    at: str = "2026-11-29T10:40:00Z",
    cut: bool = False,
    merged_sha: str = "e" * 40,
) -> Any:
    found = [
        mod.Removal(number, at, reason, "" if run is None else f"{run:040x}")
        for reason, run in removals
    ]
    if merged_at:
        found.append(mod.Removal(number, merged_at, "merged", merged_sha))
    return mod.Pull(
        number=number,
        updated_at=at,
        merged_at=merged_at,
        head=f"head{number}",
        branch=f"b{number}",
        added=added,
        forced=forced,
        removals=tuple(found),
        cut=cut,
    )


class FakeSource:
    def __init__(
        self,
        runs: list[Any],
        pulls: list[Any],
        logs: dict[int, str | None] | None = None,
        jobs: dict[int, list[Any]] | None = None,
        head_runs: dict[str, Any] | None = None,
        attempts: dict[tuple[int, int], Any] | None = None,
        others: list[Any] | None = None,
    ) -> None:
        self._runs, self._pulls, self._logs = runs, pulls, logs or {}
        self._jobs, self._head_runs, self._others = jobs, head_runs or {}, others or []
        self.total = len(runs)
        self.attempts = attempts or {}
        self.head_reads = 0
        self.by_number: dict[int, Any] = {}

    def runs(self, event: str, since: str, until: str | None = None) -> tuple[list[Any], int]:
        assert (event, since, until) == ("merge_group", SINCE, UNTIL)
        return self._runs, self.total

    def jobs(self, run_id: int) -> list[Any]:
        if self._jobs is None:
            return [_job(run_id * 10), _job(9, "CI gate")]
        return self._jobs[run_id]

    def log(self, job_id: int) -> str | None:
        return self._logs.get(job_id)

    def pulls(self, since: str) -> list[Any]:
        assert since == ENTRIES_SINCE
        return self._pulls

    def pull(self, number: int, since: str) -> Any:
        """A pull request the list lacked: by default it has no queue event in the window."""
        assert since == ENTRIES_SINCE
        reply = self.by_number.get(number, _pull(number))
        if isinstance(reply, Exception):
            raise reply
        return reply

    def runs_at(self, sha: str, event: str, workflow: str | None = None) -> list[Any]:
        if event == "pull_request":
            self.head_reads += 1
            reply = self._head_runs.get(sha, [])
            if isinstance(reply, Exception):
                raise reply
            return list(reply)
        return [r for r in [*self._runs, *self._others] if r["head_sha"] == sha]

    def attempt(self, run_id: int, number: int) -> Any:
        reply = self.attempts[run_id, number]
        if isinstance(reply, Exception):
            raise reply
        return reply


def _read(source: FakeSource) -> Any:
    return mod.read_window(source, SINCE, UNTIL)


def test_counts_rates_and_removal_reasons() -> None:
    runs = [_run(1, 10), _run(2, 11), _run(3, 12, "success"), _run(4, 13, "cancelled")]
    runs.append(_run(5, 14, None))
    pulls = [
        _pull(10, ("failed_checks", 1)),
        _pull(11, ("manual", 2)),
        _pull(12, ("merged", 3)),
        _pull(15, ("merge_conflict", None)),
        _pull(16, ("failed_checks", 1), at="2026-11-25T23:59:59Z"),  # before the window
        _pull(17, ("failed_checks", 1), at="2026-12-03T00:00:01Z"),  # after it
    ]
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}"), 20: _log(f"FAILED {_TEST}")}
    report = _read(FakeSource(runs, pulls, logs))
    counts = mod.summary(report)
    assert counts["runs_by_conclusion"] == {
        "failure": 2,
        "success": 1,
        "cancelled": 1,
        "in_progress": 1,
    }
    assert counts["failed_run_rate"] == {"part": 2, "whole": 3, "rate": 2 / 3}
    assert counts["removals_by_reason"] == {
        "failed_checks": 1,
        "manual": 1,
        "merged": 1,
        "merge_conflict": 1,
    }
    assert counts["eviction_rate"] == {"part": 1, "whole": 2, "rate": 0.5}
    # manual and merge_conflict removals are in neither part of that rate.
    assert (counts["red_runs_read"], counts["red_runs_not_evicted"]) == (2, 1)
    (row,) = report.rows()
    assert (row.key, len(row.evictions), len(row.urls)) == (_TEST, 1, 2)
    assert report.unread == []


def test_the_ranking_counts_a_test_once_per_eviction_and_run() -> None:
    log = _log(f"FAILED {_TEST}[a] - assert 3 < 2", f"FAILED {_TEST}[b] - assert 4 < 2")
    other = _log("FAILED tests/test_other.py::test_x - boom")
    runs = [_run(1, 10), _run(2, 11), _run(3, 12)]
    jobs = {1: [_job(10), _job(11, "test (linux)")], 2: [_job(20)], 3: [_job(30)]}
    logs: dict[int, str | None] = {10: log, 11: log, 20: log, 30: other}
    pulls = [_pull(10, ("failed_checks", 1)), _pull(11, ("failed_checks", 2))]
    rows = _read(FakeSource(runs, pulls, logs, jobs)).rows()
    assert [(r.key, len(r.evictions), len(r.urls)) for r in rows] == [
        (_TEST, 2, 2),
        ("tests/test_other.py::test_x", 0, 1),
    ]
    assert rows[0].message == "assert 3 < 2"
    assert rows[0].urls == ["https://example.test/runs/1", "https://example.test/runs/2"]


def test_an_eviction_by_another_workflow_is_read_at_its_commit() -> None:
    green = _run(1, 10, "success")
    red = _run(2, 10, path=".github/workflows/security.yml", head_sha=green["head_sha"])
    jobs = {2: [_job(20, "audit", "Audit")]}
    logs: dict[int, str | None] = {20: "no summary here"}
    report = _read(FakeSource([green], [_pull(10, ("failed_checks", 1))], logs, jobs, others=[red]))
    (found,) = report.reds
    assert (found.workflow, found.evicted) == ("security.yml", True)
    (row,) = report.rows()
    assert row.key == "[no test id] Audit"
    assert report.unread == []


def test_two_red_workflows_at_one_commit_are_one_eviction() -> None:
    red = _run(1, 10)
    other = _run(2, 10, path=".github/workflows/x.yml", head_sha=red["head_sha"])
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}"), 20: _log(f"FAILED {_TEST}")}
    report = _read(FakeSource([red], [_pull(10, ("failed_checks", 1))], logs, others=[other]))
    (row,) = report.rows()
    assert (len(row.evictions), len(row.urls), sum(row.verdicts.values())) == (1, 2, 1)
    assert sum(mod.eviction_verdicts(report).values()) == 1


# --- nothing is dropped ---------------------------------------------------------------------------


def test_unreadable_logs_jobs_and_commits_are_counted_and_named() -> None:
    runs = [_run(1, 10), _run(2, 11), _run(3, 12)]
    pulls = [
        _pull(10, ("failed_checks", 1)),
        _pull(11, ("failed_checks", 2), ("failed_checks", None)),
        _pull(12, ("failed_checks", 3), cut=True),
    ]
    jobs = {1: [_job(10)], 3: []}
    source = FakeSource(runs, pulls, {10: None}, jobs)

    def jobs_of(run_id: int) -> list[Any]:
        if run_id == 2:
            raise RuntimeError("HTTP 404")
        return jobs[run_id]

    source.jobs = jobs_of  # type: ignore[method-assign]
    source.total = 5
    report = _read(source)
    text = "\n".join(report.unread)
    for part in (
        "3 of 5 were kept",
        "PR 12: its queue timeline was cut off",
        "runs/1: log of job 'test (windows)' unreadable or empty",
        "runs/2: jobs unreadable (HTTP 404)",
        "runs/3: a red run with no failed job",
        "the removal names no commit",
    ):
        assert part in text
    assert len(report.unread) == 6 and report.incomplete
    keys = {r.key: len(r.evictions) for r in report.rows()}
    assert keys == {
        "[no test id] Tests (pytest) (log unreadable)": 1,
        "[jobs unreadable]": 1,
        "[red run with no failed job]": 1,
        "[evicted, runs unreadable]": 1,
    }
    # Every eviction GitHub recorded has a place in the ranking.
    assert sum(keys.values()) == report.removals["failed_checks"] == 4


def test_a_failed_read_at_the_commit_does_not_count_the_eviction_twice() -> None:
    source = FakeSource([_run(1, 10)], [_pull(10, ("failed_checks", 1))])

    def refused(sha: str, event: str, workflow: str | None = None) -> list[Any]:
        raise RuntimeError("HTTP 500")

    source.runs_at = refused  # type: ignore[method-assign]
    source._logs = {10: _log(f"FAILED {_TEST}")}
    report = _read(source)
    assert [(r.key, len(r.evictions)) for r in report.rows()] == [(_TEST, 1)]
    assert "runs unreadable (HTTP 500)" in report.unread[0]


def test_a_summary_the_parser_cannot_read_is_named() -> None:
    logs: dict[int, str | None] = {10: _log("FAILED something new")}
    report = _read(FakeSource([_run(1, 10)], [], logs))
    assert "reported failures the parser could not read" in report.unread[0]


def test_a_pull_request_the_list_lacked_is_read_by_number() -> None:
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}"), 20: _log(f"FAILED {_TEST}")}
    source = FakeSource([_run(1, 10), _run(2, 11)], [], logs)
    source.by_number = {10: _pull(10, ("failed_checks", 1)), 11: RuntimeError("HTTP 404")}
    report = _read(source)
    assert report.removals == {"failed_checks": 1}
    assert report.unread == ["PR 11: queue timeline unreadable (HTTP 404)"]


def test_no_removal_beside_a_green_queue_run_is_not_a_clean_zero() -> None:
    report = _read(FakeSource([_run(1, 10, "success")], []))
    (line,) = report.unread
    assert "no removal was found" in line and report.incomplete


def test_a_removal_reason_nobody_listed_is_named_and_in_no_rate() -> None:
    report = _read(FakeSource([_run(1, 10)], [_pull(10, ("timed_out", 1))], {10: "x"}))
    assert any("for 'timed_out', which this script does not know" in u for u in report.unread)
    assert (report.eviction_rate.part, report.eviction_rate.whole) == (0, 0)


# --- verdicts -------------------------------------------------------------------------------------

_BEFORE = [{"created_at": "2026-11-29T08:00:00Z", "head_branch": "b10"}]


@pytest.mark.parametrize(
    ("pull", "head_runs", "verdict", "evidence"),
    [
        ({}, _BEFORE, "unknown", "has not merged"),
        ({"merged_at": MERGED_AT}, _BEFORE, "same-head-merged", "at the head it was queued with"),
        # The failed group itself merged, or the merge went past the queue: nothing passed.
        (
            {"merged_at": MERGED_AT, "merged_sha": f"{1:040x}"},
            _BEFORE,
            "unknown",
            "through another queue group",
        ),
        (
            {"merged_at": MERGED_AT, "merged_sha": ""},
            _BEFORE,
            "unknown",
            "through another queue group",
        ),
        ({"merged_at": MERGED_AT, "added": ()}, _BEFORE, "unknown", "no queue entry"),
        # The newest events are the ones a cut-off timeline lacks, a force-push among them.
        ({"merged_at": MERGED_AT, "cut": True}, _BEFORE, "unknown", "cut off"),
        (
            {"merged_at": MERGED_AT, "forced": ("2026-11-29T11:00:00Z",)},
            _BEFORE,
            "unknown",
            "force-pushed after",
        ),
        # An entry later than the group's build is the NEXT attempt's, and proves nothing here.
        (
            {"merged_at": MERGED_AT, "added": ("2026-11-29T11:00:00Z",)},
            _BEFORE,
            "unknown",
            "no queue entry",
        ),
        (
            {"merged_at": MERGED_AT},
            [{"created_at": "2026-11-29T11:00:00Z", "head_branch": "b10"}],
            "unknown",
            "a head newer than the one that failed",
        ),
        # The same commit under another branch says nothing about when this branch had it.
        (
            {"merged_at": MERGED_AT},
            [{"created_at": "2026-11-29T08:00:00Z", "head_branch": "stacked"}],
            "unknown",
            "no CI run was found",
        ),
        ({"merged_at": MERGED_AT}, RuntimeError("HTTP 404"), "unknown", "could not be read"),
    ],
)
def test_a_verdict_states_its_evidence(
    pull: dict[str, Any], head_runs: Any, verdict: str, evidence: str
) -> None:
    source = FakeSource(
        [_run(1, 10)],
        [_pull(10, ("failed_checks", 1), **pull)],
        {10: _log(f"FAILED {_TEST}")},
        head_runs={"head10": head_runs},
    )
    report = _read(source)
    (red,) = report.reds
    assert red.verdict == verdict
    assert evidence in red.evidence
    assert bool(report.unread) == (isinstance(head_runs, Exception) or "cut" in pull)
    assert report.rows()[0].verdicts == {verdict: 1}


@pytest.mark.parametrize(
    ("attempts", "before", "verdict"),
    [
        (2, {"conclusion": "failure"}, "same-commit-passed"),
        # A re-run proves nothing unless the attempt before it was red.
        (2, {"conclusion": "success"}, "unknown"),
        (2, {"conclusion": "cancelled"}, "unknown"),
        (2, RuntimeError("HTTP 404"), "unknown"),
        (1, {"conclusion": "failure"}, "unknown"),
    ],
)
def test_the_same_commit_verdict_needs_a_red_attempt_then_a_green_one(
    attempts: int, before: Any, verdict: str
) -> None:
    run = _run(1, 10, "success", run_attempt=attempts)
    pulls = [_pull(10, ("failed_checks", 1))]
    report = _read(FakeSource([run], pulls, attempts={(1, 1): before}))
    (red,) = report.reds
    assert (red.verdict, red.gap) == (verdict, "evicted, no red run at its commit")
    assert ("attempt 1 was failure and attempt 2 was success" in red.evidence) == (
        verdict == "same-commit-passed"
    )
    text = "\n".join(report.unread)
    assert ("earlier attempts were not read" in text) == (attempts == 2)
    assert ("attempt 1 unreadable" in text) == isinstance(before, Exception)


@pytest.mark.parametrize("conclusion", [None, "cancelled", "success"])
def test_an_eviction_with_no_red_run_is_named_with_what_its_runs_said(
    conclusion: str | None,
) -> None:
    report = _read(FakeSource([_run(1, 10, conclusion)], [_pull(10, ("failed_checks", 1))]))
    (line,) = report.unread
    assert f"no red run at {1:040x} (ci.yml {conclusion or 'in_progress'})" in line
    assert report.incomplete


def test_a_timed_out_or_cancelled_job_is_read_and_labelled() -> None:
    jobs = {
        1: [
            _job(10, conclusion="timed_out"),
            _job(11, "test (linux)", conclusion="cancelled"),
            _job(9, "CI gate"),
        ]
    }
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}"), 11: "cut short"}
    report = _read(FakeSource([_run(1, 10, "timed_out")], [], logs, jobs))
    assert {r.key for r in report.rows()} == {
        _TEST,
        "[no test id] Tests (pytest) (job cancelled)",
    }
    (line,) = report.unread
    assert "'test (linux)' ended its pytest step with no failure summary" in line


def test_one_step_failing_in_several_jobs_is_one_row() -> None:
    jobs = {1: [_job(10, "a", "Install"), _job(11, "b", "Install")], 2: [_job(20, "c", "Install")]}
    pulls = [_pull(10, ("failed_checks", 1)), _pull(11, ("failed_checks", 2))]
    logs: dict[int, str | None] = {10: "x", 11: "x", 20: "x"}
    report = _read(FakeSource([_run(1, 10), _run(2, 11)], pulls, logs, jobs))
    (row,) = report.rows()
    assert (row.key, len(row.evictions), len(row.urls)) == ("[no test id] Install", 2, 2)


def test_a_merged_head_is_read_once_per_pull_request() -> None:
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}"), 20: _log(f"FAILED {_TEST}")}
    pulls = [_pull(10, ("failed_checks", 1), ("failed_checks", 2), merged_at=MERGED_AT)]
    failed = {"head10": RuntimeError("HTTP 404")}
    source = FakeSource([_run(1, 10), _run(2, 10)], pulls, logs, head_runs=failed)
    report = _read(source)
    assert (source.head_reads, len(report.unread)) == (1, 1)


def test_a_run_whose_queue_ref_does_not_parse_is_unknown_and_named() -> None:
    logs: dict[int, str | None] = {10: _log(f"FAILED {_TEST}")}
    report = _read(FakeSource([_run(1, 10, head_branch="odd")], [], logs))
    assert report.reds[0].verdict == "unknown"
    assert "does not name a pull request" in report.unread[0]


# --- output ---------------------------------------------------------------------------------------


def _main(source: Any, *argv: str) -> int:
    return int(mod.main(["--since", SINCE, "--until", UNTIL, *argv], source=source))


def test_hostile_log_text_prints_as_one_plain_line(capsys: pytest.CaptureFixture[str]) -> None:
    hostile = f"FAILED {_TEST} - \x1b]0;title\x07 caf\u00e9 \u202e" + "x" * 400
    run = _run(1, 10, path="x/\x1b[2J\u202e.yml", created_at="2026-11-29\x07")
    source = FakeSource([run], [_pull(10, ("failed_checks", 1))], {10: _log(hostile)})
    assert _main(source) == 0
    out = capsys.readouterr().out
    assert all(c == "\n" or " " <= c <= "~" for c in out)
    (line,) = [text for text in out.splitlines() if "message: " in text]
    assert "\\u001b]0;title\\u0007 caf\\u00e9 \\u202e" in line and line.endswith("...")
    assert "eviction rate 1/1 = 100.0%" in out


def test_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert _main(FakeSource([], [])) == 3
    assert "no CI merge-group runs were found" in capsys.readouterr().out

    assert _main(FakeSource([_run(1, 10)], [], {}), "--json") == 3
    document = json.loads(capsys.readouterr().out)
    assert document["incomplete"] is True and document["summary"]["unread"] == 1

    broken = FakeSource([_run(1, 10)], [])

    def refused(since: str) -> list[Any]:
        raise RuntimeError("HTTP 401")

    broken.pulls = refused  # type: ignore[method-assign]
    assert _main(broken) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "a query failed" in captured.err


@pytest.mark.parametrize(
    "argv",
    [["--since", "soon"], ["--since", "1d", "--until", "2d"], ["--repo", "x"], ["--limit", "-1"]],
)
def test_a_bad_argument_is_a_usage_error(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        mod.main(argv, source=FakeSource([], []))
    assert exited.value.code == 2


def test_an_end_in_the_future_is_read_as_now(monkeypatch: pytest.MonkeyPatch) -> None:
    windows: list[tuple[str, str]] = []

    def refused(source: object, since: str, until: str) -> object:
        windows.append((since, until))
        raise RuntimeError("stop")

    monkeypatch.setattr(mod, "read_window", refused)
    argv = ["--since", "2026-11-01", "--until", "2999-01-01"]
    assert mod.main(argv, source=FakeSource([], [])) == 2
    ((since, until),) = windows
    assert since == "2026-11-01T00:00:00Z" and until < "2999"


# --- the live source, with gh replaced ------------------------------------------------------------


def _node(number: int, updated: str, *items: dict[str, object], more: bool = False) -> Any:
    return {
        "number": number,
        "updatedAt": updated,
        "mergedAt": None,
        "headRefOid": "h",
        "headRefName": "b",
        "timelineItems": {"pageInfo": {"hasNextPage": more}, "nodes": list(items)},
    }


def _reply(nodes: list[Any], end: str | None) -> str:
    page = {"pageInfo": {"hasNextPage": end is not None, "endCursor": end}, "nodes": nodes}
    return json.dumps({"data": {"repository": {"pullRequests": page}}})


def test_pulls_are_paged_to_the_window_and_the_front_is_read_again() -> None:
    removed: dict[str, object] = {
        "__typename": "RemovedFromMergeQueueEvent",
        "createdAt": "2026-11-28T00:00:00Z",
        "reason": "failed_checks",
        "beforeCommit": {"oid": "c" * 40},
    }
    first = _reply([_node(1, "2026-12-01T00:00:00Z")], "p2")
    second = _reply([_node(2, "2026-11-01T00:00:00Z", more=True)], "p3")
    # While the pages were read, PR 3 was updated and moved from a later page to the front.
    moved = _reply([_node(3, "2026-12-02T00:00:00Z", removed)], "p2")
    replies = [first, second, moved, _reply([_node(4, "2026-11-30T00:00:00Z")], "p3")]
    calls: list[list[str]] = []

    class Paged(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _gh(self, args: Sequence[str], what: str) -> str:
            calls.append(list(args))
            return replies[len(calls) - 1]

    pulls = Paged("o/r").pulls(SINCE)
    assert sorted(p.number for p in pulls) == [1, 2, 3, 4]
    assert len(calls) == 4
    assert ["after=p2" in c for c in calls] == [False, True, False, True]
    assert "owner=o" in calls[0] and "name=r" in calls[0]
    by_number = {p.number: p for p in pulls}
    assert by_number[2].cut and not by_number[1].cut
    (removal,) = by_number[3].removals
    assert (removal.reason, removal.sha) == ("failed_checks", "c" * 40)


@pytest.mark.parametrize(
    "reply",
    [
        {"data": None},
        {"data": {"repository": {"pullRequests": {"nodes": []}}}},
        {"data": {"repository": {"pullRequests": []}}},
        json.loads(_reply([], "more")),
        json.loads(_reply([_node(1, "")], None)),
        json.loads(_reply([{"number": 1}], None)),
        json.loads(_reply([_node(1, "2026-12-01T00:00:00Z") | {"headRefOid": None}], None)),
        json.loads(
            _reply(
                [
                    _node(
                        1,
                        "2026-12-01T00:00:00Z",
                        {
                            "__typename": "RemovedFromMergeQueueEvent",
                            "createdAt": "2026-11-28T00:00:00Z",
                            "reason": "failed_checks",
                            "beforeCommit": "not an object",
                        },
                    )
                ],
                None,
            )
        ),
    ],
)
def test_a_malformed_graphql_reply_is_a_failed_query(reply: object) -> None:
    class Bad(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _gh(self, args: Sequence[str], what: str) -> str:
            return json.dumps(reply)

    with pytest.raises(RuntimeError, match="malformed"):
        Bad("o/r").pulls(SINCE)


def test_one_pull_request_is_read_by_number() -> None:
    calls: list[list[str]] = []

    class One(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _gh(self, args: Sequence[str], what: str) -> str:
            calls.append(list(args))
            return json.dumps(
                {"data": {"repository": {"pullRequest": _node(7, "2026-12-01T00:00:00Z")}}}
            )

    assert One("o/2048").pull(7, SINCE).number == 7
    assert One(None).pull(7, SINCE).number == 7
    # -F turns an all-digit name into a number, and is needed only for gh's own placeholders.
    for call, flag, name in ((calls[0], "-f", "name=2048"), (calls[1], "-F", "name={repo}")):
        assert call[call.index(name) - 1] == flag
        assert call[call.index("number=7") - 1] == "-F"


def test_runs_at_a_commit_refuses_a_short_list() -> None:
    paths: list[str] = []

    class Short(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _call(self, path: str, *, raw: bool = False) -> object:
            paths.append(path)
            return {"total_count": len(paths), "workflow_runs": [{"id": 1}]}

    gh = Short("o/r")
    assert gh.runs_at("abc", "pull_request", "ci.yml") == [{"id": 1}]
    assert paths[0].startswith("repos/o/r/actions/workflows/ci.yml/runs?event=pull_request&")
    with pytest.raises(RuntimeError, match="read 1 of 2 runs"):
        gh.runs_at("abc", "merge_group")


@pytest.mark.parametrize(
    ("failures", "stderr", "ok"),
    [
        (2, "gh: Server Error (HTTP 502)", True),
        (1, "gh: HTTP 504", True),
        (1, "gh: Something went wrong while executing your query. (timeout)", True),
        (99, "gh: HTTP 502", False),
        (1, "gh: HTTP 404", False),
    ],
)
def test_a_gateway_error_is_retried_and_any_other_is_not(
    failures: int, stderr: str, ok: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    census = mod.census
    calls: list[list[str]] = []
    waits: list[float] = []

    def run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        failed = len(calls) <= failures
        return subprocess.CompletedProcess(cmd, int(failed), "log", stderr if failed else "")

    monkeypatch.setattr(census.subprocess, "run", run)
    monkeypatch.setattr(census.time, "sleep", waits.append)
    gh = mod.QueueGh("o/r")
    if ok:
        assert gh._call("p", raw=True) == "log"
        assert len(calls) == failures + 1
    else:
        with pytest.raises(RuntimeError, match=stderr.rsplit(" ", 1)[-1].strip(")")):
            gh._call("p", raw=True)
        assert len(calls) == (1 if "404" in stderr else len(census.RETRY_WAITS) + 1)
    assert waits == list(census.RETRY_WAITS[: len(calls) - 1])
    assert calls[0] == ["gh", "api", "--allow-escape-sequences", "p"]


@pytest.mark.parametrize("hangs", [1, 2])
def test_a_call_that_never_ends_is_repeated_once(
    hangs: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if len(calls) <= hangs:
            raise subprocess.TimeoutExpired(cmd, 180)
        return subprocess.CompletedProcess(cmd, 0, "log", "")

    monkeypatch.setattr(mod.census.subprocess, "run", run)
    monkeypatch.setattr(mod.census.time, "sleep", lambda _: None)
    if hangs == 1:
        assert mod.QueueGh("o/r")._call("p", raw=True) == "log"
    else:
        with pytest.raises(subprocess.TimeoutExpired):
            mod.QueueGh("o/r")._call("p", raw=True)
    assert len(calls) == 2


def test_an_earlier_attempt_is_read_by_number() -> None:
    class Attempts(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _call(self, path: str, *, raw: bool = False) -> object:
            return {"conclusion": path} if path.endswith("/attempts/1") else []

    gh = Attempts("o/r")
    assert gh.attempt(7, 1) == {"conclusion": "repos/o/r/actions/runs/7/attempts/1"}
    with pytest.raises(RuntimeError, match="malformed"):
        gh.attempt(7, 2)


def test_an_end_date_becomes_a_created_range() -> None:
    paths: list[str] = []

    class Ranged(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path
        def _call(self, path: str, *, raw: bool = False) -> object:
            paths.append(path)
            return {"total_count": 0, "workflow_runs": []}

    Ranged("o/r").runs("merge_group", SINCE, UNTIL)
    Ranged("o/r").runs("merge_group", SINCE)
    assert f"&created={SINCE}..{UNTIL}&" in paths[0]
    assert f"&created=%3E%3D{SINCE}&" in paths[1]
