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
        self.logs: dict[int, str | None] = {}
        self.timelines: dict[int, list[dict[str, object]] | Exception] = {}
        self.at_sha: dict[str, list[dict[str, object]] | Exception] = {}
        self.changes: dict[str, frozenset[tuple[str, str, str, str]] | None] = {}
        self.open: dict[int, frozenset[str] | None] | Exception = {}
        self.runs_error: Exception | None = None

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
        if self.runs_error:
            raise self.runs_error
        return self.window, len(self.window) if self.total is None else self.total

    def jobs(self, run_id: int) -> list[dict[str, object]]:
        return _or_raise(self.jobs_by_run.get(run_id, []))

    def log(self, job_id: int) -> str | None:
        return self.logs.get(job_id)

    def timeline(self, pr: int) -> Any:
        return mod.parse_timeline(pr, _or_raise(self.timelines.get(pr, [])))

    def runs_at(self, sha: str) -> list[dict[str, object]]:
        return _or_raise(self.at_sha.get(sha, []))

    def change(self, sha: str) -> frozenset[tuple[str, str, str, str]] | None:
        return self.changes.get(sha)

    def open_pr_files(self) -> dict[int, frozenset[str] | None]:
        return _or_raise(self.open)


def _or_raise[T](value: T | Exception) -> T:
    if isinstance(value, Exception):
        raise value
    return value


def _scenario() -> FakeSource:
    """PR 10 evicted then merged with the same change (not_own_change); PR 11 evicted and never
    merged (unknown); PR 12 removed by hand at a commit whose only run was cancelled (unjoined)."""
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
    assert data["evictions"] == 3
    assert data["eviction_rate"] == pytest.approx(3 / 4)
    assert data["eviction_rate_by_reason"] == {"failed_checks": 0.5, "manual": 0.25}
    assert data["incomplete"] is False


def test_the_cause_rule_states_its_evidence_or_reads_unknown() -> None:
    by_pr = {e.pr: e for e in _report(_scenario()).evictions}
    assert by_pr[10].cause == mod.NOT_OWN
    assert "the same change merged at m1" in by_pr[10].evidence
    assert "https://example.invalid/runs/2" in by_pr[10].evidence
    assert by_pr[11].cause == mod.UNKNOWN
    assert "has not left the queue as merged" in by_pr[11].evidence
    assert by_pr[12].cause == mod.UNKNOWN
    assert by_pr[12].runs == []
    assert "no failed ci.yml merge_group run" in by_pr[12].unjoined
    assert "cancelled" in by_pr[12].unjoined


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
    assert len(row.eviction_runs) == 2
    assert len(row.not_own_runs) == 1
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
    assert FakeGh([RuntimeError("HTTP 404")]).change("abc") is None
    # flake_census's reader decides what cannot say two changes match: empty, or at the cap.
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
