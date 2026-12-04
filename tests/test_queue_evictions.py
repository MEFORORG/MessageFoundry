# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge-queue eviction counter, ``scripts/ci/queue_evictions.py`` (BACKLOG #4773).

No network: every payload is fabricated in the shape GitHub returns, the report is driven through a
fake source, and the clock is passed in.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime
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
fc = mod._FC

NOW = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
SINCE = "2026-11-26T12:00:00Z"
_TEST = "tests/test_a.py::test_x"
_CHANGE = frozenset({("tests/test_a.py", "", "modified", "b" * 40)})
#: A time in the window after every other event of the scenario.
_LATE = "2026-12-02T20:00:00Z"


def _run(
    run_id: int,
    pr: int,
    sha: str,
    conclusion: str = "failure",
    created: str = "2026-12-01T10:00:00Z",
    status: str = "completed",
) -> dict[str, object]:
    return {
        "id": run_id,
        "event": "merge_group",
        "status": status,
        "conclusion": conclusion,
        "head_sha": sha,
        "head_branch": f"gh-readonly-queue/main/pr-{pr}-{'0' * 40}",
        "created_at": created,
        "html_url": f"https://example.invalid/runs/{run_id}",
    }


def _job(
    job_id: int, name: str = "test (ubuntu)", conclusion: str = "failure"
) -> dict[str, object]:
    return {
        "id": job_id,
        "name": name,
        "conclusion": conclusion,
        "steps": [{"name": "Tests (pytest)", "conclusion": conclusion}],
    }


def _log(*lines: str) -> str:
    body = [
        "=========================== short test summary info ============================",
        *lines,
        "============ 1 failed, 900 passed in 312.04s (0:05:12) ============",
    ]
    return "\n".join(f"2026-12-01T10:01:02.1234567Z {line}" for line in body)


def _added(at: str) -> dict[str, object]:
    return {"__typename": "AddedToMergeQueueEvent", "createdAt": at}


def _removed(at: str, reason: str, sha: str) -> dict[str, object]:
    return {
        "__typename": "RemovedFromMergeQueueEvent",
        "createdAt": at,
        "reason": reason,
        "beforeCommit": {"oid": sha},
    }


class FakeSource:
    def __init__(self) -> None:
        self.window: list[dict[str, object]] = []
        self.total: int | None = None
        self.jobs_by_run: dict[int, list[dict[str, object]] | Exception] = {}
        #: Earlier run attempts, and their jobs, by ``(run id, attempt)``.
        self.attempts: dict[tuple[int, int], dict[str, object] | Exception] = {}
        self.attempt_jobs: dict[tuple[int, int], list[dict[str, object]] | Exception] = {}
        self.logs: dict[int, str | None | Exception] = {}
        self.notes: dict[int, list[str] | None | Exception] = {}
        self.timelines: dict[int, list[dict[str, object]] | Exception] = {}
        self.at_sha: dict[str, list[dict[str, object]] | Exception] = {}
        self.changes: dict[str, frozenset[tuple[str, str, str, str]] | None | Exception] = {}
        self.open: dict[int, frozenset[str] | None] | Exception = {}
        self.runs_error: Exception | None = None
        #: Every commit a runs or change lookup was made at.
        self.looked_up: list[str] = []

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
        if self.runs_error:
            raise self.runs_error
        return self.window, len(self.window) if self.total is None else self.total

    def jobs(self, run_id: int, attempt: int | None = None) -> list[dict[str, object]]:
        if attempt is None:
            return _or_raise(self.jobs_by_run.get(run_id, []))
        return _or_raise(self.attempt_jobs.get((run_id, attempt), []))

    def attempt(self, run_id: int, attempt: int) -> dict[str, object]:
        return _or_raise(self.attempts.get((run_id, attempt), RuntimeError("HTTP 404")))

    def log(self, job_id: int) -> str | None:
        return _or_raise(self.logs.get(job_id))

    def annotations(self, job_id: int) -> list[str] | None:
        return _or_raise(self.notes.get(job_id, []))

    def timeline(self, pr: int) -> Any:
        return mod.parse_timeline(pr, _or_raise(self.timelines.get(pr, [])))

    def runs_at(self, sha: str) -> list[dict[str, object]]:
        self.looked_up.append(sha)
        return _or_raise(self.at_sha.get(sha, []))

    def change(self, sha: str) -> frozenset[tuple[str, str, str, str]] | None:
        self.looked_up.append(sha)
        return _or_raise(self.changes.get(sha))

    def open_pr_files(self) -> dict[int, frozenset[str] | None]:
        return _or_raise(self.open)


def _or_raise[T](value: T | Exception) -> T:
    if isinstance(value, Exception):
        raise value
    return value


def _scenario(src: FakeSource | None = None) -> FakeSource:
    """PR 10 evicted then merged with the same change (merged_unchanged_later); PR 11 evicted and
    never merged (unknown); PR 12 removed by hand at a commit whose only run was cancelled
    (unjoined). Built into ``src`` where one is given."""
    if src is None:
        src = FakeSource()
    src.window = [
        _run(1, 10, "g1"),
        _run(2, 10, "m1", "success", "2026-12-01T12:00:00Z"),
        _run(3, 11, "g2", created="2026-12-02T10:00:00Z"),
        _run(4, 12, "g3", "cancelled"),
        _run(5, 13, "m4", "success"),
        _run(6, 14, "p1", "", status="in_progress"),
    ]
    src.jobs_by_run = {1: [_job(101)], 3: [_job(301, "test (windows)")]}
    src.logs = {
        101: _log(f"FAILED {_TEST}[a] - AssertionError: boom"),
        301: _log(f"FAILED {_TEST}[b] - AssertionError: other"),
    }
    src.timelines = {
        10: [
            _added("2026-12-01T09:00:00Z"),
            _removed("2026-12-01T11:00:00Z", "failed_checks", "g1"),
            _added("2026-12-01T11:30:00Z"),
            _removed("2026-12-01T13:00:00Z", "merged", "m1"),
        ],
        11: [
            _added("2026-12-02T09:00:00Z"),
            _removed("2026-12-02T11:00:00Z", "failed_checks", "g2"),
        ],
        12: [_added("2026-12-01T09:00:00Z"), _removed("2026-12-01T09:30:00Z", "manual", "g3")],
        13: [_added("2026-11-01T09:00:00Z"), _removed("2026-12-01T10:30:00Z", "merged", "m4")],
    }
    src.changes = {"g1": _CHANGE, "m1": _CHANGE, "g2": _CHANGE}
    return src


def _events(src: FakeSource, pr: int) -> list[dict[str, object]]:
    """PR ``pr``'s timeline nodes, to edit in place."""
    nodes = src.timelines[pr]
    assert isinstance(nodes, list)
    return nodes


def _report(src: FakeSource, open_prs: bool = False) -> Any:
    return mod.run_report(src, SINCE, "2026-12-03T12:00:00Z", open_prs)


# --- the report ---------------------------------------------------------------------------------


def test_counts_rates_and_removals_by_reason() -> None:
    report = _report(_scenario())
    data = report.as_json()
    assert data["runs"]["total"] == 5
    assert data["runs"]["failed"] == 2
    assert data["runs"]["succeeded"] == 2
    assert data["runs"]["cancelled"] == 1
    assert data["runs"]["not_completed"] == 1
    assert data["runs"]["failed_rate"] == pytest.approx(2 / 4)
    assert data["runs"]["failed_rate_denominator"] == "succeeded + failed"
    # PR 13's enqueue is before the window, so it is not a queue entry of this window.
    assert data["queue_entries"] == 4
    assert data["removals_by_reason"] == {"failed_checks": 2, "manual": 1, "merged": 2}
    # Only failed_checks removals are evictions; the manual one is set aside.
    assert data["evictions"] == 2
    assert data["evictions_in_rate"] == 2
    assert data["eviction_rate"] == pytest.approx(2 / 4)
    assert data["set_aside"] == {"manual": 1, "merge_conflict": 0}
    assert [e["pr"] for e in data["set_aside_list"]] == [12]
    assert data["suspect"] == ""
    assert data["incomplete"] is False


def test_the_cause_rule_states_its_evidence_or_reads_unknown() -> None:
    report = _report(_scenario())
    by_pr = {e.pr: e for e in report.evictions}
    assert set(by_pr) == {10, 11}
    assert by_pr[10].cause == mod.UNCHANGED_LATER == "merged_unchanged_later"
    assert "the same change merged at m1" in by_pr[10].evidence
    assert "https://example.invalid/runs/2" in by_pr[10].evidence
    assert by_pr[11].cause == mod.UNKNOWN
    assert "has not left the queue as merged" in by_pr[11].evidence
    (manual,) = report.set_aside
    assert (manual.pr, manual.cause, manual.runs) == (12, mod.UNKNOWN, [])
    assert "not an ejection" in manual.evidence
    # Hold fix 2: the label says what the rule shows, and the report says what it does not prove.
    data = report.as_json()
    assert data["evictions_by_cause"] == {"merged_unchanged_later": 1, "unknown": 1}
    text = mod.render(report, 40)
    assert "cause: merged_unchanged_later 1, unknown 1" in text
    assert "the same change later merged through a green queue run" in text
    assert "does not prove the red was not the change's own" in data["cause_rule"]
    assert "not_own" not in text and "not_own" not in json.dumps(data)


def test_a_changed_change_or_an_unpassed_merge_reads_unknown() -> None:
    src = _scenario()
    src.changes["m1"] = frozenset({("tests/test_a.py", "", "modified", "c" * 40)})
    assert _report(src).evictions[0].cause == mod.UNKNOWN
    assert "differs" in _report(src).evictions[0].evidence

    src = _scenario()
    src.window[1]["conclusion"] = "failure"
    src.jobs_by_run[2] = []
    eviction = _report(src).evictions[0]
    assert eviction.cause == mod.UNKNOWN
    assert "no successful" in eviction.evidence

    src = _scenario()
    src.changes["m1"] = None
    assert "could not be compared" in _report(src).evictions[0].evidence


def test_ranking_counts_each_run_once_per_test() -> None:
    src = _scenario()
    # Run 1 fails the same test in two jobs and under two parameters: still one run.
    src.jobs_by_run[1] = [_job(101), _job(102, "test (macos)")]
    src.logs[102] = _log(f"FAILED {_TEST}[c] - AssertionError: boom", f"FAILED {_TEST}[a]")
    rows = {r.key: r for r in _report(src).rows}
    row = rows[_TEST]
    assert len(row.evictions) == 2
    assert len(row.merged_unchanged_later) == 1
    assert row.as_json()["evictions_merged_unchanged_later"] == 1
    assert len(row.runs) == 2
    assert row.signature == "AssertionError: boom"
    assert row.as_json()["eviction_run_urls"] == [
        "https://example.invalid/runs/1",
        "https://example.invalid/runs/3",
    ]


def test_a_failed_job_with_no_test_id_is_kept_as_a_step_row() -> None:
    src = _scenario()
    src.jobs_by_run[3] = [
        _job(301, "load test"),
        _job(302, "web", "cancelled"),
        _job(303, "store"),
    ]
    src.logs[301] = "no summary here"
    src.logs[302] = None
    src.logs[303] = None
    report = _report(src)
    keys = [r.key for r in report.rows]
    # The same keys flake_census gives these jobs, from its own helper.
    assert "[no test id] Tests (pytest)" in keys
    assert "[no test id] Tests (pytest) (job cancelled)" in keys
    assert "[no test id] Tests (pytest) (log unreadable)" in keys
    assert fc.no_test_id_key(_job(1), None) == "[no test id] Tests (pytest) (log unreadable)"
    assert not report.as_json()["unread"]["pytest_unparsed"]


def test_a_summary_the_parser_cannot_read_is_named_as_unread() -> None:
    src = _scenario()
    src.logs[301] = _log("FAILED something the parser cannot place")
    report = _report(src)
    assert report.as_json()["unread"]["pytest_unparsed"] == [
        "https://example.invalid/runs/3 job test (windows)"
    ]
    assert report.incomplete


def test_only_a_joined_ejection_can_read_merged_unchanged_later() -> None:
    """Finding 1: a manual or merge_conflict removal, and a failed_checks one joined to no failed
    run, read unknown even where the same change later merged green."""
    src = _scenario()
    # PR 12's manual removal sits on a commit with a FAILED run, and PR 12 later merges the same
    # change through a green run: still not an ejection, so never classified.
    src.window[3] = _run(4, 12, "g3")
    src.jobs_by_run[4] = [_job(401)]
    src.logs[401] = _log(f"FAILED {_TEST} - boom")
    _events(src, 12).extend([_added("2026-12-01T09:40:00Z"), _removed(_LATE, "merged", "m1")])
    src.changes["g3"] = _CHANGE
    # PR 17's ejection is at a commit whose only run was cancelled; it later merges the same way.
    src.window.append(_run(18, 17, "g7", "cancelled"))
    src.timelines[17] = [
        _added("2026-12-01T09:00:00Z"),
        _removed("2026-12-01T10:00:00Z", "failed_checks", "g7"),
        _added("2026-12-01T10:10:00Z"),
        _removed(_LATE, "merged", "m1"),
    ]
    src.changes["g7"] = _CHANGE
    report = _report(src)
    by_pr = {e.pr: e for e in report.evictions + report.set_aside}
    assert by_pr[12].cause == mod.UNKNOWN
    assert by_pr[17].cause == mod.UNKNOWN
    assert by_pr[17].runs == []
    assert "no failed ci.yml merge_group run" in by_pr[17].unjoined
    assert "not classified" in by_pr[17].evidence
    # Only PR 10's run is an eviction run; PR 12's failed run is a failed run, not an eviction.
    row = next(r for r in report.rows if r.key == _TEST)
    assert sorted(row.eviction_runs) == [1, 3]
    assert 4 in row.runs


def test_the_eviction_rate_draws_both_sides_from_one_population() -> None:
    """Finding 2: an eviction of an entry made before the window is outside the rate, so the rate
    never passes 100 percent, and a zero denominator reads n/a only with no eviction at all."""
    src = FakeSource()
    src.window = [_run(1, 30, "a"), _run(2, 31, "b"), _run(3, 32, "c", "success")]
    src.jobs_by_run = {1: [_job(11)], 2: [_job(21)]}
    src.timelines = {
        30: [
            _added("2026-11-20T00:00:00Z"),
            _removed("2026-12-01T00:00:00Z", "failed_checks", "a"),
        ],
        31: [
            _added("2026-11-20T00:00:00Z"),
            _removed("2026-12-01T00:00:00Z", "failed_checks", "b"),
        ],
        32: [_added("2026-12-01T00:00:00Z"), _removed("2026-12-01T01:00:00Z", "merged", "c")],
    }
    data = _report(src).as_json()
    assert (data["queue_entries"], data["evictions"]) == (1, 2)
    assert (data["evictions_in_rate"], data["evictions_outside_rate"]) == (0, 2)
    assert data["eviction_rate"] == 0.0
    assert [e["entered_at"] for e in data["eviction_list"]] == ["2026-11-20T00:00:00Z"] * 2

    # No entry in the window, yet evictions: the rate is not "n/a (denominator 0)".
    src.timelines[32] = [_added("2026-11-20T00:00:00Z"), _removed(_LATE, "merged", "c")]
    report = _report(src)
    assert report.summary()["eviction_rate"] is None
    text = mod.render(report, 40)
    assert "not computable: no queue entry in the window, yet 2 read" in text
    assert "n/a (denominator 0)" not in text.split("eviction rate", 1)[1].splitlines()[0]

    # Nothing evicted and nothing entered: n/a.
    del src.timelines[30], src.timelines[31]
    assert "= n/a (denominator 0)" in mod.render(_report(src), 40)


def test_a_reason_outside_the_known_set_is_unread_and_no_merge_is_suspect() -> None:
    """Finding 3: an unknown, missing or differently cased reason is UNREAD (exit 3); a window
    with removals and none merged is SUSPECT."""
    src = _scenario()
    _events(src, 11).extend(
        [
            _added("2026-12-02T12:00:00Z"),
            _removed("2026-12-02T13:00:00Z", "MERGED", "x1"),
            _added("2026-12-02T14:00:00Z"),
            _removed("2026-12-02T15:00:00Z", "dequeued", "x2"),
            _added("2026-12-02T16:00:00Z"),
            {"__typename": "RemovedFromMergeQueueEvent", "createdAt": "2026-12-02T17:00:00Z"},
        ]
    )
    report = _report(src)
    unread = report.as_json()["unread"]["removal_reasons_unread"]
    assert len(unread) == 3
    assert any("'MERGED'" in u for u in unread) and any("'(no reason)'" in u for u in unread)
    assert [e.pr for e in report.evictions] == [10, 11]
    assert report.incomplete
    assert mod.main(["--since", "7d"], source=src, now=NOW) == 3

    src = _scenario()
    for pr in (10, 13):
        src.timelines[pr] = [n for n in _events(src, pr) if n.get("reason") != "merged"]
    report = _report(src)
    assert report.suspect == "3 removal(s) read and none with reason merged"
    assert report.incomplete
    assert "SUSPECT: 3 removal(s)" in mod.render(report, 40)


def test_no_lookup_is_made_at_an_empty_group_commit() -> None:
    """Finding 4: an empty group sha is never looked up, and the evidence says so."""
    src = _scenario()
    # A window run with no head_sha, which an "" key would have matched.
    src.window.append({**_run(19, 19, "", "success"), "head_sha": None})
    src.changes[""] = _CHANGE
    _events(src, 10)[-1] = _removed("2026-12-01T13:00:00Z", "merged", "")
    src.timelines[19] = [
        _added("2026-12-01T09:00:00Z"),
        {**_removed("2026-12-01T10:00:00Z", "failed_checks", ""), "beforeCommit": None},
    ]
    by_pr = {e.pr: e for e in _report(src).evictions}
    assert by_pr[10].cause == mod.UNKNOWN
    assert "no group commit" in by_pr[10].evidence
    assert "no group commit" in by_pr[19].evidence
    assert "" not in src.looked_up
    gh = FakeGh([])
    with pytest.raises(RuntimeError):
        gh.runs_at("")
    assert gh.change("") is None
    assert gh.calls == []


def test_a_failed_run_with_no_blamed_job_is_unread() -> None:
    """Finding 5: no jobs, or no failed or cancelled job, leaves nothing read: UNREAD."""
    src = _scenario()
    src.jobs_by_run[3] = []
    src.jobs_by_run[1] = [_job(101, conclusion="success")]
    report = _report(src)
    assert report.as_json()["unread"]["runs_no_blamed_job"] == [
        "https://example.invalid/runs/1",
        "https://example.invalid/runs/3",
    ]
    assert report.incomplete
    assert "no failed or cancelled job to read" in mod.render(report, 40)


def test_pytest_unreported_is_named_and_only_pytest_steps_are_judged() -> None:
    """Finding 6: a failed pytest step with no summary is named as such; a non-pytest step whose
    log holds a summary-shaped line is not called format drift."""
    src = _scenario()
    build = {**_job(301), "steps": [{"name": "Build the IDE", "conclusion": "failure"}]}
    src.jobs_by_run[3] = [build, _job(302)]
    src.logs[301] = _log("FAILED something the parser cannot place")
    src.logs[302] = "pytest was killed before it printed anything"
    report = _report(src)
    data = report.as_json()
    assert data["unread"]["pytest_unparsed"] == []
    assert data["pytest_unreported"] == ["https://example.invalid/runs/3 job test (ubuntu)"]
    assert not report.incomplete
    text = mod.render(report, 40)
    assert "NOTE failed pytest steps whose log held no summary (test unknown): 1" in text
    assert "(pytest ended without a summary)" in text


def test_a_failed_run_with_no_int_id_is_unread_in_the_window_and_the_join() -> None:
    """Finding 7: a failed run whose id is not an int is UNREAD, never dropped."""
    src = _scenario()
    src.window.append({**_run(0, 20, "w"), "id": "x"})
    src.timelines[16] = [
        _added("2026-12-01T07:00:00Z"),
        _removed("2026-12-01T08:00:00Z", "failed_checks", "old"),
    ]
    src.window.append(_run(8, 16, "s", "success"))
    # Started before the 08:00 removal, so the run is one the eviction could join.
    src.at_sha["old"] = [
        {**_run(0, 16, "old", created="2026-12-01T07:30:00Z"), "id": None, "html_url": None}
    ]
    report = _report(src)
    assert report.as_json()["unread"]["failed_runs_no_id"] == [
        "https://example.invalid/runs/0",
        "run id None",
    ]
    eviction = next(e for e in report.evictions if e.pr == 16)
    assert "have no usable id" in eviction.unjoined
    assert report.incomplete


def test_a_read_error_on_one_item_is_one_unread_entry_not_the_end(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Finding 8: a log or change read that raises (gh gone mid-run) is UNREAD; exit 3, not 2."""
    src = _scenario()
    src.logs[301] = FileNotFoundError("gh")
    src.changes["m1"] = OSError("gh gone")
    report = _report(src)
    unread = report.as_json()["unread"]
    assert unread["logs_unread"] == ["https://example.invalid/runs/3 job test (windows)"]
    assert unread["change_reads_unread"] == ["g1 or m1"]
    assert report.evictions[0].cause == mod.UNKNOWN
    assert mod.main(["--since", "7d"], source=src, now=NOW) == 3
    assert "no report" not in capsys.readouterr().err


def test_an_eviction_whose_run_predates_the_window_is_looked_up_and_read() -> None:
    src = _scenario()
    src.timelines[15] = [_removed("2026-12-01T08:00:00Z", "failed_checks", "old")]
    src.window.append(_run(7, 15, "later", "success"))
    src.at_sha["old"] = [_run(70, 15, "old", created="2026-11-20T00:00:00Z")]
    src.jobs_by_run[70] = [_job(701)]
    src.logs[701] = _log("FAILED tests/test_b.py::test_y - boom")
    report = _report(src)
    eviction = next(e for e in report.evictions if e.pr == 15)
    assert [r.run_id for r in eviction.runs] == [70]
    assert "tests/test_b.py::test_y" in {r.key for r in report.rows}


def test_what_could_not_be_read_is_counted_named_and_incomplete() -> None:
    src = _scenario()
    src.timelines[12] = RuntimeError("HTTP 404")
    src.logs[301] = None
    src.jobs_by_run[1] = RuntimeError("jobs gone")
    src.timelines[16] = [_removed("2026-12-01T08:00:00Z", "failed_checks", "lost")]
    src.window.append(_run(8, 16, "x", "success"))
    src.at_sha["lost"] = RuntimeError("HTTP 502")
    src.window.append({**_run(9, 0, "y", "success"), "head_branch": "not-a-queue-ref"})
    src.total = 99
    report = _report(src)
    unread = report.as_json()["unread"]
    assert unread["timelines_unread"] == ["12"]
    assert unread["logs_unread"] == ["https://example.invalid/runs/3 job test (windows)"]
    assert unread["jobs_unread"] == ["https://example.invalid/runs/1"]
    assert unread["commit_lookups_unread"] == ["lost"]
    assert unread["queue_refs_unparsed"] == ["https://example.invalid/runs/9"]
    assert unread["truncated"] == ["(8, 99)"]
    assert report.incomplete
    text = mod.render(report, 40)
    assert "UNREAD timelines unread (PR): 1: 12" in text
    assert "INCOMPLETE" in text
    keys = {r.key for r in report.rows}
    assert "[jobs unreadable]" in keys


def test_open_prs_touching_a_test_file_are_named() -> None:
    src = _scenario()
    src.open = {
        20: frozenset({"tests/test_a.py"}),
        21: frozenset({"docs/x.md"}),
        22: None,
    }
    report = _report(src, open_prs=True)
    row = next(r for r in report.rows if r.key == _TEST)
    assert row.open_prs == [20]
    assert report.open_prs_unread == [22]
    assert report.incomplete

    src.open = RuntimeError("HTTP 500")
    report = _report(src, open_prs=True)
    assert report.open_prs_error == "HTTP 500"
    assert report.incomplete

    # No row names a test, so the open pull requests are not read at all.
    src.logs = {}
    assert _report(src, open_prs=True).open_prs_error == ""


def test_log_text_is_printed_escaped() -> None:
    src = _scenario()
    src.logs[101] = _log(f"FAILED {_TEST}[a] - \x1b]0;title\x07boom — café")
    text = mod.render(_report(src), 40)
    assert "\x1b" not in text and "\x07" not in text
    assert "\\x1b]0;title\\x07boom \\u2014 caf\\xe9" in text
    assert text.isascii()
    assert mod.esc("x" * 200).endswith("...")
    assert len(mod.esc("x" * 200)) == mod.TEXT_LIMIT + 3


# --- main ---------------------------------------------------------------------------------------


def test_main_prints_json_and_exits_0_on_a_clean_read(capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.main(["--since", "7d", "--json"], source=_scenario(), now=NOW) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["since"] == SINCE
    assert data["as_of"] == "2026-12-03T12:00:00Z"
    assert data["rows"][0]["key"] == _TEST


def test_main_exits_3_when_incomplete_and_2_when_the_runs_query_fails(
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = _scenario()
    src.timelines[10] = RuntimeError("gone")
    assert mod.main(["--since", "7d"], source=src, now=NOW) == 3
    src.runs_error = RuntimeError("HTTP 500")
    assert mod.main(["--since", "7d"], source=src, now=NOW) == 2
    assert "no report" in capsys.readouterr().err


# --- parsing ------------------------------------------------------------------------------------


def test_parse_timeline_refuses_a_malformed_item() -> None:
    with pytest.raises(RuntimeError):
        mod.parse_timeline(1, [{"__typename": "RemovedFromMergeQueueEvent"}])
    with pytest.raises(RuntimeError):
        mod.parse_timeline(1, ["x"])
    timeline = mod.parse_timeline(
        1, [{"__typename": "RemovedFromMergeQueueEvent", "createdAt": "t"}, {"__typename": "Other"}]
    )
    assert timeline.removals == (mod.Removal("t", "(no reason)", ""),)


def test_change_set_is_unknown_when_it_cannot_say_two_changes_match() -> None:
    entry = {"filename": "a.py", "status": "modified", "sha": "s"}
    assert mod.change_set([entry]) == frozenset({("a.py", "", "modified", "s")})
    assert mod.change_set(None) is None
    assert mod.change_set([{"filename": "a.py"}]) is None


# --- the live reader, with gh faked -------------------------------------------------------------


class FakeGh(mod.QueueGh):  # type: ignore[misc, name-defined]  # loaded by path: Any to mypy
    def __init__(self, replies: list[object], repo: str | None = "o/r") -> None:
        super().__init__(repo)
        self.replies = replies
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def _call(self, path: str, *, raw: bool = False, args: Any = ()) -> object:
        self.calls.append((path, tuple(args)))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def _page(nodes: list[object], cursor: str | None) -> dict[str, object]:
    info = {"hasNextPage": cursor is not None, "endCursor": cursor}
    items = {"nodes": nodes, "pageInfo": info}
    return {"data": {"repository": {"pullRequest": {"timelineItems": items}}}}


def test_timeline_pages_through_graphql() -> None:
    gh = FakeGh(
        [
            _page([_added("t1")], "c1"),
            _page([_removed("t2", "failed_checks", "g")], None),
        ],
        repo=None,
    )
    timeline = gh.timeline(7)
    assert timeline.enqueued == ("t1",)
    assert timeline.removals == (mod.Removal("t2", "failed_checks", "g"),)
    first, second = gh.calls
    assert first[0] == "graphql"
    assert "owner={owner}" in first[1] and "name={repo}" in first[1] and "number=7" in first[1]
    assert "cursor=c1" in second[1]


def test_a_literal_owner_and_name_go_as_plain_strings() -> None:
    """Finding 10: -F would read "@x" as a file and "true" as a boolean; a literal goes as -f."""
    gh = FakeGh([_page([], None)], repo="o/true")
    gh.timeline(7)
    args = list(gh.calls[0][1])
    assert args[args.index("owner=o") - 1] == "-f"
    assert args[args.index("name=true") - 1] == "-f"
    assert args[args.index("number=7") - 1] == "-F"


def test_timeline_refuses_a_malformed_reply() -> None:
    with pytest.raises(RuntimeError):
        FakeGh([{"data": None}]).timeline(7)
    with pytest.raises(RuntimeError):
        FakeGh([_page([], "")]).timeline(7)


def test_change_and_open_pr_reads() -> None:
    entry = {"filename": "a.py", "status": "added", "sha": "s"}
    gh = FakeGh([{"files": [entry]}])
    assert gh.change("abc") == frozenset({("a.py", "", "added", "s")})
    assert gh.change("abc") == frozenset({("a.py", "", "added", "s")})  # cached: one call
    assert len(gh.calls) == 1
    # flake_census's parser decides what cannot say two changes match: empty, or at the cap.
    assert FakeGh([{"files": []}]).change("abc") is None
    assert FakeGh([{"files": [entry] * fc.FILES_PAGE_CAP}]).change("abc") is None

    renamed = {"filename": "tests/test_new.py", "previous_filename": "tests/test_old.py"}
    gh = FakeGh([[{"number": 4}, {"number": 5}], [renamed], RuntimeError("x")])
    assert gh.open_pr_files() == {4: frozenset({"tests/test_new.py", "tests/test_old.py"}), 5: None}
    assert FakeGh([[{"number": 6}], [{"filename": ""}]]).open_pr_files() == {6: None}

    run = _run(1, 1, "s")
    assert FakeGh([{"total_count": 1, "workflow_runs": [run]}]).runs_at("s") == [run]
    with pytest.raises(RuntimeError):
        FakeGh([{"total_count": 2, "workflow_runs": [_run(1, 1, "s")]}]).runs_at("s")


# --- the positive floor, failed change reads, earlier attempts, stopped jobs ------------------


def test_a_window_with_no_run_or_no_queue_event_is_empty_and_incomplete(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Finding 1: the positive floor. No queue run, or runs whose timelines hold no queue event,
    read nothing the counts could rest on: exit 3 with the reason named, never exit 0."""
    assert mod.main(["--since", "7d"], source=FakeSource(), now=NOW) == 3
    out = capsys.readouterr().out
    assert "EMPTY: no ci.yml merge_group run was read for the window" in out
    assert "INCOMPLETE" in out

    src = _scenario()
    src.timelines = {pr: [] for pr in (10, 11, 12, 13, 14)}
    assert mod.main(["--since", "7d"], source=src, now=NOW) == 3
    out = capsys.readouterr().out
    assert "no timeline read held a queue event" in out

    # An entry made before the window still counts as a queue event read: no false EMPTY.
    src = FakeSource()
    src.window = [_run(1, 40, "z", "success")]
    src.timelines = {40: [_added("2026-11-01T00:00:00Z")]}
    report = _report(src)
    assert report.empty == ""
    assert not report.incomplete


class _GhChanges(FakeSource):
    """The scenario, with change reads made by the live reader against faked ``gh`` replies."""

    def __init__(self, replies: list[object]) -> None:
        super().__init__()
        self.gh = FakeGh(replies)

    def change(self, sha: str) -> frozenset[tuple[str, str, str, str]] | None:
        return self.gh.change(sha)


def test_a_failed_change_read_is_unread_not_an_empty_change() -> None:
    """Finding 2: a change read that fails reaches ``changes_unread`` (exit 3) and is not cached;
    an empty change is still one that cannot be compared, not a failed read."""
    entry = {"filename": "tests/test_a.py", "status": "modified", "sha": "b" * 40}
    report = _report(_scenario(_GhChanges([{"files": [entry]}, RuntimeError("HTTP 502")])))
    assert report.as_json()["unread"]["change_reads_unread"] == ["g1 or m1"]
    assert report.incomplete
    assert report.evictions[0].evidence == "a change read failed"

    gh = FakeGh([RuntimeError("HTTP 404"), {"files": [entry]}])
    with pytest.raises(RuntimeError):
        gh.change("abc")
    assert gh.change("abc") is not None  # the failure was not cached
    assert FakeGh([{"files": []}]).change("abc") is None

    report = _report(_scenario(_GhChanges([{"files": [entry]}, {"files": []}])))
    assert report.changes_unread == []
    assert "could not be compared" in report.evictions[0].evidence


def _re_run_to_green() -> FakeSource:
    """PR 3603's shape: queue run 47196070802 failed on attempt 1, was evicted, then re-run to
    green on attempt 2, so the runs API reads it as succeeded."""
    src = FakeSource()
    run = {**_run(47196070802, 3603, "fdaf"), "conclusion": "success", "run_attempt": 2}
    src.window = [run, _run(5, 50, "m5", "success")]
    src.attempts = {(47196070802, 1): {**run, "conclusion": "failure", "run_attempt": 1}}
    src.attempt_jobs = {(47196070802, 1): [_job(144574754722, "test (windows-2025, py3.14)")]}
    src.logs = {144574754722: _log(f"FAILED {_TEST} - AssertionError: boom")}
    src.timelines = {
        3603: [
            _added("2026-12-01T09:00:00Z"),
            _removed("2026-12-01T11:00:00Z", "failed_checks", "fdaf"),
        ],
        50: [_added("2026-12-01T09:00:00Z"), _removed("2026-12-01T10:00:00Z", "merged", "m5")],
    }
    return src


def test_an_eviction_re_run_to_green_joins_the_failed_attempt() -> None:
    """Finding 3: an earlier attempt that failed is read and joined, with its attempt number."""
    report = _report(_re_run_to_green())
    (eviction,) = report.evictions
    (joined,) = eviction.runs
    assert (joined.run_id, joined.attempt) == (47196070802, 1)
    assert joined.url == "https://example.invalid/runs/47196070802/attempts/1"
    assert eviction.as_json()["run_attempts"] == [1]
    assert eviction.unjoined == ""
    row = next(r for r in report.rows if r.key == _TEST)
    assert row.eviction_runs == {47196070802}
    data = report.as_json()
    assert data["failed_run_list"][0]["attempt"] == 1
    assert not report.incomplete
    assert "/attempts/1 attempt 1" in mod.render(report, 40)

    src = _re_run_to_green()
    src.attempts = {}
    report = _report(src)
    assert report.as_json()["unread"]["run_attempts_unread"] == [
        "https://example.invalid/runs/47196070802/attempts/1"
    ]
    assert "could not be read" in report.evictions[0].unjoined
    assert report.incomplete


def test_a_re_run_started_after_the_removal_is_not_credited_with_it() -> None:
    """Hold fix 1: an attempt that started after the removal could not have caused it. Its failed
    test is a failed run, never an eviction."""
    src = FakeSource()
    other = "tests/test_c.py::test_z"
    latest = {
        **_run(60, 60, "gR", created="2026-12-01T10:00:00Z"),
        "run_attempt": 2,
        "run_started_at": "2026-12-01T12:00:00Z",
    }
    first = {**latest, "run_attempt": 1, "run_started_at": "2026-12-01T10:00:00Z"}
    src.window = [latest, _run(5, 50, "m5", "success")]
    src.attempts = {(60, 1): first}
    src.jobs_by_run = {60: [_job(602)]}
    src.attempt_jobs = {(60, 1): [_job(601)]}
    src.logs = {601: _log(f"FAILED {_TEST} - boom"), 602: _log(f"FAILED {other} - later")}
    src.timelines = {
        60: [
            _added("2026-12-01T09:00:00Z"),
            _removed("2026-12-01T11:00:00Z", "failed_checks", "gR"),
        ],
        50: [_added("2026-12-01T09:00:00Z"), _removed("2026-12-01T10:00:00Z", "merged", "m5")],
    }
    report = _report(src)
    (eviction,) = report.evictions
    assert [(r.run_id, r.attempt) for r in eviction.runs] == [(60, 1)]
    rows = {r.key: r for r in report.rows}
    assert rows[_TEST].as_json()["evictions"] == 1
    assert rows[other].as_json()["evictions"] == 0
    assert rows[other].as_json()["failed_runs"] == 1
    assert not report.incomplete

    # Every failed attempt there started after the removal: unjoined, and it says why.
    src.attempts = {(60, 1): {**first, "conclusion": "success"}}
    (eviction,) = _report(src).evictions
    assert eviction.runs == []
    assert "1 failed attempt(s) started after the removal, not credited" in eviction.unjoined


def test_an_ejection_is_counted_once_however_many_failed_runs_it_joins() -> None:
    """Hold fix 1: one queue entry ejected is one eviction in the ranking, though two runs and a
    re-run at its group commit, all started before the removal, failed the same test."""
    src = FakeSource()
    latest = {**_run(70, 70, "gD"), "run_attempt": 2, "run_started_at": "2026-12-01T10:30:00Z"}
    src.window = [latest, _run(71, 70, "gD"), _run(5, 50, "m5", "success")]
    src.attempts = {(70, 1): {**latest, "run_attempt": 1, "run_started_at": "2026-12-01T10:00:00Z"}}
    src.jobs_by_run = {70: [_job(702)], 71: [_job(711)]}
    src.attempt_jobs = {(70, 1): [_job(701)]}
    src.logs = {j: _log(f"FAILED {_TEST} - boom") for j in (701, 702, 711)}
    src.timelines = {
        70: [
            _added("2026-12-01T09:00:00Z"),
            _removed("2026-12-01T11:00:00Z", "failed_checks", "gD"),
        ],
        50: [_added("2026-12-01T09:00:00Z"), _removed("2026-12-01T10:00:00Z", "merged", "m5")],
    }
    report = _report(src)
    (eviction,) = report.evictions
    assert sorted((r.run_id, r.attempt) for r in eviction.runs) == [(70, 1), (70, 2), (71, 1)]
    row = next(r for r in report.rows if r.key == _TEST)
    assert row.as_json()["evictions"] == 1
    assert row.as_json()["failed_runs"] == 2
    assert report.as_json()["evictions"] == 1


def test_the_live_reader_reads_a_run_attempt_and_its_jobs() -> None:
    gh = FakeGh([{"id": 5, "run_attempt": 1, "conclusion": "failure"}])
    assert gh.attempt(5, 1)["conclusion"] == "failure"
    assert gh.calls[0][0] == "repos/o/r/actions/runs/5/attempts/1"
    with pytest.raises(RuntimeError):
        FakeGh([["not", "an", "object"]]).attempt(5, 1)
    gh = FakeGh([{"total_count": 1, "jobs": [_job(1)]}])
    assert gh.jobs(5, 1) == [_job(1)]
    assert gh.calls[0][0].startswith("repos/o/r/actions/runs/5/attempts/1/jobs?")


def _stopped_job(job_id: int) -> dict[str, object]:
    """Run 46960104556's shape: the job failed, and its steps from pytest onward never ended."""
    return {
        **_job(job_id, "test (windows-2025, py3.14)"),
        "steps": [
            {"name": "Set up job", "conclusion": "success"},
            {"name": "Tests (pytest)", "conclusion": None},
            {"name": "Post Set up uv", "conclusion": None},
        ],
    }


def test_a_stopped_job_is_named_by_the_cause_its_annotations_state() -> None:
    """Finding 4: a runner that lost contact is named as that, never as a timeout or a cancel."""
    src = _scenario()
    src.jobs_by_run[3] = [_stopped_job(301)]
    src.logs[301] = "pytest started and the runner went away"
    src.notes[301] = [
        "The hosted runner lost communication with the server. Anything in your workflow ..."
    ]
    report = _report(src)
    (job,) = next(r for r in report.failed if r.run_id == 3).jobs
    lost = (
        "job stopped before Tests (pytest) (the hosted runner lost communication with the server)"
    )
    assert job.step == lost
    assert job.no_id_key == f"[no test id] {lost}"
    assert job.unreported  # still judged as a pytest step that printed no summary
    assert not report.incomplete

    src.notes[301] = []
    (job,) = next(r for r in _report(src).failed if r.run_id == 3).jobs
    assert job.step == "job stopped before Tests (pytest) (cause not recorded)"

    src.notes[301] = RuntimeError("HTTP 502")
    report = _report(src)
    (job,) = next(r for r in report.failed if r.run_id == 3).jobs
    assert job.step == "job stopped before Tests (pytest) (cause unread)"
    assert report.as_json()["unread"]["annotations_unread"] == [
        "https://example.invalid/runs/3 job test (windows-2025, py3.14)"
    ]
    assert report.incomplete
