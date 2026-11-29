# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``scripts/release/tag_provenance.py``: which tagged commits may release.

vault BACKLOG #2631, limb 2. The script asks the server two questions, and these tests grade the
answer it gives from what the server says. The server itself is not called here; the decision is a
pure function of the readings, and that is what is tested. tests/test_release_pipeline.py section
(12) holds where the workflow runs it.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from scripts.ci.required_contexts import branch_protection_contexts, ruleset_contexts
from scripts.release import tag_provenance as tp
from scripts.release.tag_provenance import Report, WorkflowRun, reports_from, verdict

_REQUIRED = ("CI gate", "cla")


def _check(
    id_: int, name: str, conclusion: str, state: str = "completed", suite: int = 1
) -> Report:
    # One suite by default, so a higher id is a re-run that supersedes; #5591's tests vary it.
    return Report(
        id=id_, context=name, kind="check", state=state, conclusion=conclusion, suite=suite
    )


def _status(id_: int, name: str, state: str) -> Report:
    return Report(id=id_, context=name, kind="status", state=state)


_GREEN = [_check(1, "CI gate", "success"), _status(2, "cla", "success")]


@pytest.mark.parametrize("compare", ["behind", "identical"])
def test_a_commit_on_main_with_every_check_green_passes(compare: str) -> None:
    """POSITIVE CONTROL: each refusal below is evidence only while this passes."""
    assert verdict(compare, _REQUIRED, _GREEN) == []


@pytest.mark.parametrize("conclusion", ["neutral", "skipped"])
def test_the_conclusions_branch_protection_accepts_pass(conclusion: str) -> None:
    reports = [_check(1, "CI gate", conclusion), _status(2, "cla", "success")]
    assert verdict("behind", _REQUIRED, reports) == []


@pytest.mark.parametrize("compare", ["ahead", "diverged", ""])
def test_a_commit_not_on_main_is_refused(compare: str) -> None:
    problems = verdict(compare, _REQUIRED, _GREEN)
    assert len(problems) == 1 and "not on main" in problems[0], problems


@pytest.mark.parametrize(
    ("reports", "needle"),
    [
        ([_check(1, "CI gate", "failure"), _status(2, "cla", "success")], "did not pass"),
        ([_check(1, "CI gate", "cancelled"), _status(2, "cla", "success")], "did not pass"),
        ([_check(1, "CI gate", "", "in_progress"), _status(2, "cla", "success")], "did not pass"),
        ([_check(1, "CI gate", "success"), _status(2, "cla", "pending")], "did not pass"),
        ([_check(1, "CI gate", "success")], "never reported"),
        # The LATEST report decides: a later red overrides an earlier green.
        (
            [_check(1, "CI gate", "success"), _check(5, "CI gate", "failure")]
            + [_status(2, "cla", "success")],
            "did not pass",
        ),
    ],
    ids=["failure", "cancelled", "unfinished", "status-pending", "missing", "later-red"],
)
def test_a_required_context_that_did_not_pass_is_refused(
    reports: list[Report], needle: str
) -> None:
    problems = verdict("behind", _REQUIRED, reports)
    assert len(problems) == 1 and needle in problems[0], problems


def test_a_later_green_overrides_an_earlier_red() -> None:
    """A re-run that passed is the latest report, so it is what counts."""
    reports = [_check(1, "CI gate", "failure"), _check(9, "CI gate", "success")]
    assert verdict("behind", ["CI gate"], reports) == []


def test_an_empty_required_set_is_refused() -> None:
    """A set with nothing in it would pass every commit, so it proves nothing."""
    problems = verdict("behind", [], _GREEN)
    assert len(problems) == 1 and "no required context" in problems[0], problems


def test_a_check_run_and_a_status_of_one_name_are_each_judged_on_their_own_latest() -> None:
    """The two kinds number their ids separately, so a high status id must not hide a red run."""
    reports = [_check(1, "CI gate", "failure"), _status(10_000, "CI gate", "success")]
    problems = verdict("behind", ["CI gate"], reports)
    assert len(problems) == 1 and "check run completed/failure" in problems[0], problems
    assert verdict("behind", ["CI gate"], [_check(2, "CI gate", "success"), *reports]) == []


def test_reports_are_read_from_the_slurped_pages() -> None:
    checks: list[dict[str, Any]] = [
        {"check_runs": [{"id": 3, "name": "CI gate", "status": "completed", "conclusion": None}]},
        {"check_runs": []},
    ]
    statuses = [[{"id": 4, "context": "cla", "state": "success"}]]
    assert reports_from(checks, statuses) == [
        Report(id=3, context="CI gate", kind="check", state="completed", conclusion=""),
        Report(id=4, context="cla", kind="status", state="success"),
    ]


def test_an_absent_branch_protection_list_raises_rather_than_reading_as_empty() -> None:
    assert branch_protection_contexts(
        {"protection": {"required_status_checks": {"contexts": ["a"]}}}
    ) == ["a"]
    with pytest.raises(RuntimeError, match="not an empty required set"):
        branch_protection_contexts({"protection": {}})


def test_ruleset_contexts_are_read_from_every_required_checks_rule() -> None:
    rules = [
        {"type": "pull_request", "parameters": {}},
        {
            "type": "required_status_checks",
            "parameters": {"required_status_checks": [{"context": "x"}, {"context": "y"}]},
        },
    ]
    assert ruleset_contexts(rules) == ["x", "y"]
    assert ruleset_contexts([]) == []


def test_main_refuses_when_the_server_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An API failure must refuse, never pass."""

    def broken(*_args: object) -> tuple[str, list[str], list[Report], list[WorkflowRun]]:
        raise RuntimeError("gh api exited 1: simulated")

    monkeypatch.setattr(tp, "read_server", broken)
    assert tp.main(["--repo", "o/r", "--sha", "abc"]) == 1
    assert "refused" in capsys.readouterr().out


def test_main_unions_the_server_set_with_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A context only the file names is still required, and so is one only the server names."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("# comment\nfrom-file\n", encoding="utf-8")
    reports = [_check(1, "from-server", "success")]
    monkeypatch.setattr(tp, "read_server", lambda *_a: ("behind", ["from-server"], reports, []))
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main(args) == 1
    assert "'from-file' never reported" in capsys.readouterr().out

    reports.append(_check(2, "from-file", "success"))
    assert tp.main(args) == 0


def test_a_server_only_context_that_never_reported_still_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing tells a context added after the merge apart from one a bypass skipped, so the gate
    holds the commit to every server context, and a red one refuses too."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("listed\n", encoding="utf-8")
    reports = [_check(1, "listed", "success"), _check(2, "red", "failure")]
    monkeypatch.setattr(
        tp, "read_server", lambda *_a: ("behind", ["only-server", "red"], reports, [])
    )
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main([*args, "--wait-seconds", "0"]) == 1
    out = capsys.readouterr().out
    assert "'only-server' never reported" in out and "'red' did not pass" in out, out


def test_a_rules_page_that_is_not_a_list_refuses() -> None:
    with pytest.raises(RuntimeError, match="not a list of rule objects"):
        ruleset_contexts(["type"])


def test_main_stops_waiting_when_a_settled_problem_already_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A commit not on main is refused at once, whatever is still running on it."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    monkeypatch.setattr(
        tp,
        "read_server",
        lambda *_a: ("diverged", [], [_check(1, "CI gate", "", "in_progress")], []),
    )
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main(args) == 1
    assert sleeps == []


@pytest.mark.parametrize("flag", [["--poll-seconds", "0"], ["--wait-seconds", "-1"]])
def test_wait_arguments_out_of_range_are_usage_errors(flag: list[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        tp.main(["--repo", "o/r", "--sha", "abc", *flag])
    assert raised.value.code == 2


def test_unfinished_names_only_required_contexts_still_running() -> None:
    reports = [
        _check(1, "CI gate", "", "in_progress"),
        _check(2, "other", "", "queued"),
        _status(3, "cla", "pending"),
        _check(4, "done", "failure"),
    ]
    assert tp.unfinished(["CI gate", "cla", "done"], reports) == ["CI gate", "cla"]
    assert tp.unfinished(["CI gate"], [*reports, _check(9, "CI gate", "success")]) == []


def test_main_waits_for_a_running_check_then_judges_the_finished_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A tag pushed right after a merge meets main's push run still going; it is waited for."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    readings: Iterator[tuple[str, list[str], list[Report], list[WorkflowRun]]] = iter(
        [
            ("behind", [], [_check(1, "CI gate", "", "in_progress")], []),
            ("behind", [], [_check(1, "CI gate", "success")], []),
        ]
    )
    sleeps: list[float] = []
    monkeypatch.setattr(tp, "read_server", lambda *_a: next(readings))
    monkeypatch.setattr(time, "sleep", sleeps.append)
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main([*args, "--poll-seconds", "5"]) == 0
    assert sleeps == [5]


def test_main_refuses_a_check_still_running_at_the_deadline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    monkeypatch.setattr(
        tp,
        "read_server",
        lambda *_a: ("behind", [], [_check(1, "CI gate", "", "in_progress")], []),
    )
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main([*args, "--wait-seconds", "0"]) == 1
    out = capsys.readouterr().out
    assert "in_progress" in out and "gave up after 0s" in out, out


def test_read_server_asks_gh_for_each_endpoint_and_reads_its_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gh arguments and the page shapes, which the tests above replace wholesale."""
    answers: dict[str, Any] = {
        "compare/main...abc?per_page=1": {"status": "behind"},
        "branches/main": {"protection": {"required_status_checks": {"contexts": ["a"]}}},
        "rules/branches/main": [
            [
                {
                    "type": "required_status_checks",
                    "parameters": {"required_status_checks": [{"context": "b"}]},
                }
            ],
            [],
        ],
        "commits/abc/check-runs?filter=all&per_page=100": [
            {"check_runs": [{"id": 1, "name": "a", "status": "completed", "conclusion": "success"}]}
        ],
        "commits/abc/statuses?per_page=100": [[{"id": 2, "context": "b", "state": "success"}]],
        "actions/runs?head_sha=abc&per_page=100": [{"workflow_runs": []}],
    }
    calls: list[list[str]] = []

    def fake(args: list[str]) -> Any:
        calls.append(list(args))
        endpoint = next(a for a in args if a.startswith("repos/"))
        return answers[endpoint.removeprefix("repos/o/r/")]

    monkeypatch.setattr(tp, "gh_api", fake)
    compare, server, reports, runs = tp.read_server("o/r", "abc", "main")
    assert (compare, server) == ("behind", ["a", "b"])
    assert [r.context for r in reports] == ["a", "b"]
    assert runs == []
    paginated = [c[-1] for c in calls if "--paginate" in c]
    assert all("--slurp" in c for c in calls if "--paginate" in c)
    assert len(paginated) == 4, calls
    assert calls[0][1:] == ["--jq", "{status}"], calls[0]


def _run(id_: int, suite: int | None, status: str, conclusion: str | None = None) -> dict[str, Any]:
    run: dict[str, Any] = {"id": id_, "name": "CI gate", "status": status, "conclusion": conclusion}
    if suite is not None:
        run["check_suite"] = {"id": suite}
    return run


def _runs(*runs: dict[str, Any], owners: dict[int, tuple[str, str]] | None = None) -> list[Report]:
    """Reports from check runs, with ``owners`` mapping a suite id to its (workflow id, event)."""
    workflow_runs = [
        {"check_suite_id": suite, "workflow_id": workflow, "event": event}
        for suite, (workflow, event) in (owners or {}).items()
    ]
    return reports_from([{"check_runs": list(runs)}], [], [{"workflow_runs": workflow_runs}])


@pytest.mark.parametrize(
    "runs",
    [
        # A red in one suite, then a green in another: the green does not supersede the red.
        (_run(10, 100, "completed", "failure"), _run(11, 200, "completed", "success")),
        # A run still going in one suite, then a green in another.
        (_run(10, 100, "in_progress"), _run(11, 200, "completed", "success")),
        # No suite named: each run stands alone, so the red is never superseded.
        (_run(10, None, "completed", "failure"), _run(11, None, "completed", "success")),
    ],
    ids=["red-then-green-other-suite", "running-then-green-other-suite", "no-suite-id"],
)
def test_a_green_in_another_suite_does_not_hide_a_red_or_running_run(
    runs: tuple[dict[str, Any], ...],
) -> None:
    """BACKLOG #5591: with no workflow run naming them, only the SAME suite supersedes."""
    problems = verdict("behind", ["CI gate"], _runs(*runs))
    assert len(problems) == 1 and "did not pass" in problems[0], problems


@pytest.mark.parametrize(
    "owners",
    [
        {100: ("1", "merge_group"), 200: ("1", "push")},
        {100: ("1", "push"), 200: ("2", "push")},
    ],
    ids=["same-workflow-other-event", "same-event-other-workflow"],
)
def test_a_green_from_another_workflow_or_event_does_not_hide_a_red(
    owners: dict[int, tuple[str, str]],
) -> None:
    """BACKLOG #5591: the merge-queue run and main's push run are independent reports."""
    reports = _runs(
        _run(10, 100, "completed", "failure"), _run(11, 200, "completed", "success"), owners=owners
    )
    problems = verdict("behind", ["CI gate"], reports)
    assert len(problems) == 1 and "run 10, suite 100" in problems[0], problems


def test_unfinished_sees_a_run_still_going_in_another_suite() -> None:
    reports = _runs(_run(10, 100, "in_progress"), _run(11, 200, "completed", "success"))
    assert tp.unfinished(["CI gate"], reports) == ["CI gate"]


def test_a_rerun_in_the_same_suite_supersedes_the_failed_attempt() -> None:
    """POSITIVE CONTROL for #5591: the documented remedy, re-running the failed job, still works."""
    reports = _runs(
        _run(10, 100, "completed", "failure"),
        _run(11, 200, "completed", "success"),
        _run(12, 100, "completed", "success"),
    )
    assert verdict("behind", ["CI gate"], reports) == []
    assert tp.unfinished(["CI gate"], reports) == []


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch", "issue_comment"])
def test_a_later_run_of_the_same_workflow_on_the_same_event_supersedes(event: str) -> None:
    """The next nightly, a second dispatch, or a later comment run repeats the same test, so a red
    one does not block the commit for good. A cancelled run counts as red until then."""
    owners = {100: ("1", "merge_group"), 300: ("2", event), 400: ("2", event)}
    first = [_run(10, 100, "completed", "success"), _run(11, 300, "completed", "cancelled")]
    problems = verdict("behind", ["CI gate"], _runs(*first, owners=owners))
    assert len(problems) == 1 and f"event {event}" in problems[0], problems
    healed = _runs(*first, _run(12, 400, "completed", "success"), owners=owners)
    assert verdict("behind", ["CI gate"], healed) == []


def test_the_lineage_rule_never_passes_what_the_pre_5591_rule_refused() -> None:
    """The newest run of a context, whatever its lineage, is a latest report under both rules."""
    owners = {100: ("1", "push"), 300: ("2", "issue_comment"), 500: ("3", "other")}
    for suite in (100, 300, 500, 900):
        reports = _runs(
            _run(10, 100, "completed", "success"),
            _run(11, 300, "completed", "success"),
            _run(12, suite, "completed", "failure"),
            owners=owners,
        )
        assert verdict("behind", ["CI gate"], reports), suite


def test_a_failure_names_its_run_suite_and_event() -> None:
    """The remedy is re-running THAT workflow run, so the refusal must say which one it is."""
    problems = verdict(
        "behind",
        ["CI gate"],
        _runs(_run(10, 100, "completed", "failure"), owners={100: ("1", "push")}),
    )
    assert "run 10, suite 100, event push" in problems[0], problems


def test_main_refuses_at_once_on_a_red_suite_waiting_cannot_fix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A run still going in one suite cannot supersede a red in another, so nothing is waited for."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    reports = _runs(_run(10, 100, "completed", "failure"), _run(11, 200, "in_progress"))
    monkeypatch.setattr(tp, "read_server", lambda *_a: ("behind", [], reports, []))
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main(args) == 1
    assert sleeps == []
    assert "completed/failure" in capsys.readouterr().out


def _owned(
    *runs: dict[str, Any], owners: dict[int, tuple[str, str, int, str]]
) -> tuple[list[Report], list[WorkflowRun]]:
    """Reports and workflow runs, with ``owners`` mapping a suite id to its (workflow id, event,
    workflow run id, workflow run status)."""
    pages = [
        {
            "workflow_runs": [
                {
                    "id": run_id,
                    "check_suite_id": suite,
                    "workflow_id": workflow,
                    "event": event,
                    "status": status,
                }
                for suite, (workflow, event, run_id, status) in owners.items()
            ]
        }
    ]
    return reports_from([{"check_runs": list(runs)}], [], pages), tp.runs_from(pages)


def test_a_green_rerun_of_an_older_run_does_not_hide_a_newer_runs_red() -> None:
    """#8240 item 2 (BACKLOG #5591): re-running an older workflow run adds higher check-run ids
    to the older run's suite, so the highest id alone let it supersede a newer run's red."""
    owners = {
        100: ("1", "workflow_dispatch", 7, "completed"),
        200: ("1", "workflow_dispatch", 8, "completed"),
    }
    reports, runs = _owned(
        _run(10, 100, "completed", "failure"),
        _run(11, 200, "completed", "failure"),
        _run(12, 100, "completed", "success"),  # the older run 7, re-run green
        owners=owners,
    )
    problems = verdict("behind", ["CI gate"], reports, runs=runs)
    assert len(problems) == 1 and "run 11, suite 200" in problems[0], problems
    # POSITIVE CONTROL: re-running the newer run itself still heals it.
    healed, runs = _owned(
        _run(10, 100, "completed", "failure"),
        _run(11, 200, "completed", "failure"),
        _run(12, 200, "completed", "success"),
        owners=owners,
    )
    assert verdict("behind", ["CI gate"], healed, runs=runs) == []


def test_a_gated_job_not_yet_started_in_a_running_workflow_run_is_waited_for() -> None:
    """#8240 item 1 (BACKLOG #5591): a ``needs:``-gated job has no check run until it starts, so
    main's push run still going showed nothing, and the merge-queue run's green stood alone."""
    owners = {100: ("1", "merge_group", 7, "completed"), 200: ("1", "push", 8, "in_progress")}
    reports, runs = _owned(_run(10, 100, "completed", "success"), owners=owners)
    assert tp.unfinished(["CI gate"], reports, runs) == ["CI gate"]
    problems = verdict("behind", ["CI gate"], reports, runs=runs)
    assert len(problems) == 1 and "workflow run 8 (suite 200, event push)" in problems[0]
    assert verdict("behind", ["CI gate"], reports, still_running=["CI gate"], runs=runs) == []
    # Once the run has finished, its own report is what is judged.
    owners[200] = ("1", "push", 8, "completed")
    reports, runs = _owned(
        _run(10, 100, "completed", "success"), _run(11, 200, "completed", "failure"), owners=owners
    )
    assert tp.unfinished(["CI gate"], reports, runs) == []
    assert "run 11, suite 200" in verdict("behind", ["CI gate"], reports, runs=runs)[0]


def test_main_waits_for_a_gated_job_then_judges_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through main: the merge-queue green does not release the tag while main's push run, whose
    gated job has not started, is still going; its red, once it lands, refuses."""
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    going = {100: ("1", "merge_group", 7, "completed"), 200: ("1", "push", 8, "in_progress")}
    done = {**going, 200: ("1", "push", 8, "completed")}
    green = _run(10, 100, "completed", "success")
    readings: Iterator[tuple[str, list[str], list[Report], list[WorkflowRun]]] = iter(
        [
            ("behind", [], *_owned(green, owners=going)),
            ("behind", [], *_owned(green, _run(11, 200, "completed", "failure"), owners=done)),
        ]
    )
    sleeps: list[float] = []
    monkeypatch.setattr(tp, "read_server", lambda *_a: next(readings))
    monkeypatch.setattr(time, "sleep", sleeps.append)
    args = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main([*args, "--poll-seconds", "5"]) == 1
    assert sleeps == [5]
    assert "run 11, suite 200" in capsys.readouterr().out


def test_the_newest_run_of_a_lineage_that_dropped_a_context_refuses() -> None:
    """A finished newer run of a workflow and event with no report of a context an older run of
    the same lineage reported has dropped it, so the older green no longer stands."""
    owners = {100: ("1", "schedule", 7, "completed"), 200: ("1", "schedule", 8, "completed")}
    reports, runs = _owned(_run(10, 100, "completed", "success"), owners=owners)
    problems = verdict("behind", ["CI gate"], reports, runs=runs)
    assert len(problems) == 1 and "did not report in workflow run 8" in problems[0], problems


def test_a_finished_run_of_a_lineage_that_never_reported_a_context_is_not_judged() -> None:
    """POSITIVE CONTROL: a push run cancelled before its gated job started says nothing either
    way, so the merge-queue run's green still stands, as it did before."""
    owners = {100: ("1", "merge_group", 7, "completed"), 200: ("1", "push", 8, "completed")}
    reports, runs = _owned(_run(10, 100, "completed", "success"), owners=owners)
    assert verdict("behind", ["CI gate"], reports, runs=runs) == []
    assert tp.unfinished(["CI gate"], reports, runs) == []


def test_a_run_of_another_workflow_is_not_waited_for() -> None:
    """Only a workflow that has reported the context on the commit is expected to report it."""
    owners = {100: ("1", "push", 7, "completed"), 200: ("2", "push", 8, "in_progress")}
    reports, runs = _owned(_run(10, 100, "completed", "success"), owners=owners)
    assert tp.unfinished(["CI gate"], reports, runs) == []
    assert verdict("behind", ["CI gate"], reports, runs=runs) == []


def test_a_rerun_attempt_still_going_is_waited_for_though_its_run_reported_green() -> None:
    """A re-run keeps its run's id and suite, and its gated job has no new check run until it
    starts, so the first attempt's green must not release the tag while the attempt is going."""
    owners = {100: ("1", "merge_group", 7, "completed"), 200: ("1", "push", 8, "in_progress")}
    reports, runs = _owned(
        _run(10, 100, "completed", "success"), _run(11, 200, "completed", "success"), owners=owners
    )
    assert tp.unfinished(["CI gate"], reports, runs) == ["CI gate"]
    problems = verdict("behind", ["CI gate"], reports, runs=runs)
    assert len(problems) == 1 and "may still report in workflow run 8" in problems[0], problems
    assert verdict("behind", ["CI gate"], reports, still_running=["CI gate"], runs=runs) == []


def test_a_rerun_of_the_newest_runs_red_is_waited_for_not_refused_at_once() -> None:
    """The documented remedy: re-run the failed jobs of the run the refusal names. The earlier
    attempt's red keeps the run's id, so the wait must not settle on it."""
    owners = {200: ("1", "push", 8, "in_progress")}
    reports, runs = _owned(_run(11, 200, "completed", "failure"), owners=owners)
    assert tp.unfinished(["CI gate"], reports, runs) == ["CI gate"]
    assert verdict("behind", ["CI gate"], reports, still_running=["CI gate"], runs=runs) == []
    # Judged in full, at the deadline, the red still refuses.
    final = verdict("behind", ["CI gate"], reports, runs=runs)
    assert any("workflow run 8)" in p and "completed/failure" in p for p in final), final


def test_only_the_newest_run_of_a_lineage_is_judged_for_a_missing_report() -> None:
    """A cancelled run with a newer run of its lineage still going is not refused at once: the
    newer run is waited for."""
    owners = {
        100: ("1", "workflow_dispatch", 7, "completed"),
        200: ("1", "workflow_dispatch", 8, "completed"),
        300: ("1", "workflow_dispatch", 9, "in_progress"),
    }
    reports, runs = _owned(_run(10, 100, "completed", "success"), owners=owners)
    assert verdict("behind", ["CI gate"], reports, still_running=["CI gate"], runs=runs) == []
    problems = verdict("behind", ["CI gate"], reports, runs=runs)
    assert len(problems) == 1 and "workflow run 9" in problems[0], problems


def test_a_finished_red_does_not_settle_while_a_newer_run_of_its_lineage_is_going() -> None:
    """The documented remedy, running the workflow again, is waited for rather than refused."""
    owners = {
        100: ("1", "workflow_dispatch", 7, "completed"),
        200: ("1", "workflow_dispatch", 8, "in_progress"),
    }
    reports, runs = _owned(_run(10, 100, "completed", "failure"), owners=owners)
    assert tp.unfinished(["CI gate"], reports, runs) == ["CI gate"]
    assert verdict("behind", ["CI gate"], reports, still_running=["CI gate"], runs=runs) == []
    # Once it ends green, the newer run supersedes the red.
    owners[200] = ("1", "workflow_dispatch", 8, "completed")
    healed, runs = _owned(
        _run(10, 100, "completed", "failure"), _run(11, 200, "completed", "success"), owners=owners
    )
    assert verdict("behind", ["CI gate"], healed, runs=runs) == []


def test_read_server_reads_the_workflow_runs_before_the_check_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run finished at the runs read has all its check runs by the later read."""
    order: list[str] = []

    def fake(args: list[str]) -> Any:
        endpoint = next(a for a in args if a.startswith("repos/"))
        order.append(endpoint)
        if "compare/" in endpoint:
            return {"status": "behind"}
        if endpoint.endswith("/r/branches/main"):
            return {"protection": {"required_status_checks": {"contexts": ["a"]}}}
        if "check-runs" in endpoint:
            return [{"check_runs": []}]
        if "actions/runs" in endpoint:
            return [{"workflow_runs": []}]
        return [[]]

    monkeypatch.setattr(tp, "gh_api", fake)
    tp.read_server("o/r", "abc", "main")
    runs_at = next(i for i, e in enumerate(order) if "actions/runs" in e)
    checks_at = next(i for i, e in enumerate(order) if "check-runs" in e)
    assert runs_at < checks_at, order


def test_a_workflow_run_the_gate_cannot_place_refuses() -> None:
    with pytest.raises(ValueError, match="no id or check suite id"):
        tp.runs_from([{"workflow_runs": [{"id": 1, "status": "in_progress"}]}])
