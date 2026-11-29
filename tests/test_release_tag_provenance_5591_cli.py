# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5591 through the release tag provenance check's command line, on raw API pages.

WHY A SEPARATE MODULE, AND WHY ONLY ``main`` AND ``gh_api``. ``tests/test_release_tag_provenance.py``
builds ``Report`` objects with fields the fix added (``suite``, ``run``), so against the code before
each fix it fails at collection or with a ``TypeError`` and no verdict is ever reached: that shows a
field was missing, not that the gate passed a red commit. These cases replace only the one seam both
sides share, the ``gh api`` call, and hand ``main`` the JSON pages GitHub would return, so they run
on either side and the exit code says which verdict each gives.

The positive control keeps them honest: an all-green commit must release, so a refusal below is the
shape being refused, not the gate refusing everything.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from scripts.release import tag_provenance as tp


def _check(id_: int, suite: int, status: str, conclusion: str | None = None) -> dict[str, Any]:
    return {
        "id": id_,
        "name": "CI gate",
        "status": status,
        "conclusion": conclusion,
        "check_suite": {"id": suite},
    }


def _workflow_run(id_: int, suite: int, event: str, status: str) -> dict[str, Any]:
    return {
        "id": id_,
        "check_suite_id": suite,
        "workflow_id": 1,
        "event": event,
        "status": status,
    }


def _release(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    checks: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
) -> int:
    # Keyed on the path's second segment after the repo: compare, branches, rules, commits (whose
    # last segment says which list) and actions. Either side may add a query string.
    answers: dict[str, Any] = {
        "compare": {"status": "behind"},
        "branches": {"protection": {"required_status_checks": {"contexts": ["CI gate"]}}},
        "rules": [[]],
        "check-runs": [{"check_runs": checks}],
        "statuses": [[]],
        "actions": [{"workflow_runs": runs}],
    }

    def fake(args: list[str]) -> Any:
        path = next(a for a in args if a.startswith("repos/o/r/")).split("?", 1)[0].split("/")
        return answers[path[-1] if path[3] == "commits" else path[3]]

    monkeypatch.setattr(tp, "gh_api", fake)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("CI gate\n", encoding="utf-8")
    code = tp.main(
        ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts), "--wait-seconds", "0"]
    )
    out = capsys.readouterr().out
    # A refusal must be the verdict's, never a fake that failed to answer an endpoint.
    assert "could not read" not in out, out
    assert ("the release is refused" in out) == (code == 1), out
    return code


def test_control_an_all_green_commit_releases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    checks = [_check(10, 100, "completed", "success")]
    runs = [_workflow_run(7, 100, "push", "completed")]
    assert _release(monkeypatch, tmp_path, checks, runs, capsys) == 0


@pytest.mark.parametrize("first", ["failure", None], ids=["red", "still-running"])
def test_a_green_in_another_suite_does_not_hide_a_red_or_running_run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    first: str | None,
) -> None:
    """The row's own claim: the highest id per name alone let a later green in another suite
    supersede an earlier red or still-running run."""
    checks = [
        _check(10, 100, "completed" if first else "in_progress", first),
        _check(11, 200, "completed", "success"),
    ]
    assert _release(monkeypatch, tmp_path, checks, [], capsys) == 1


def test_a_green_rerun_of_an_older_workflow_run_does_not_hide_a_newer_runs_red(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """#8240 item 2: re-running the older run 7 adds a higher check-run id to its suite."""
    checks = [
        _check(10, 100, "completed", "failure"),
        _check(11, 200, "completed", "failure"),
        _check(12, 100, "completed", "success"),
    ]
    runs = [
        _workflow_run(7, 100, "workflow_dispatch", "completed"),
        _workflow_run(8, 200, "workflow_dispatch", "completed"),
    ]
    assert _release(monkeypatch, tmp_path, checks, runs, capsys) == 1


def test_a_gated_job_not_started_in_a_running_push_run_does_not_release(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """#8240 item 1: main's push run is still going and its ``needs:``-gated ``CI gate`` job has
    no check run yet, so the merge-queue run's green stood alone."""
    checks = [_check(10, 100, "completed", "success")]
    runs = [
        _workflow_run(7, 100, "merge_group", "completed"),
        _workflow_run(8, 200, "push", "in_progress"),
    ]
    assert _release(monkeypatch, tmp_path, checks, runs, capsys) == 1


class _Slept(Exception):
    """Raised from the patched sleep, so the poll loop stops after printing its first wait line."""


@pytest.mark.parametrize(
    "b_in_run_8",
    [None, "success", "failure"],
    ids=["no-check-run", "green-already", "red-awaiting-rerun"],
)
def test_the_wait_line_does_not_call_a_context_with_no_check_run_running(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    b_in_run_8: str | None,
) -> None:
    """Lander hold on PR 3451: ``A`` has a check run still going in push run 8, which is still
    going. ``B`` has a finished green in merge-queue run 7, and in run 8 either no check run, a
    finished green, or a finished red a re-run may supersede. The gate waits on both. The wait line
    named both "still running", which is false of ``B`` in every case."""

    def check(id_: int, name: str, suite: int, status: str, conclusion: str | None) -> Any:
        return {**_check(id_, suite, status, conclusion), "name": name}

    checks = [check(10, "B", 100, "completed", "success"), check(11, "A", 200, "in_progress", None)]
    if b_in_run_8:
        checks.append(check(12, "B", 200, "completed", b_in_run_8))
    answers: dict[str, Any] = {
        "compare": {"status": "behind"},
        "branches": {"protection": {"required_status_checks": {"contexts": ["A", "B"]}}},
        "rules": [[]],
        "check-runs": [{"check_runs": checks}],
        "statuses": [[]],
        "actions": [
            {
                "workflow_runs": [
                    _workflow_run(7, 100, "merge_group", "completed"),
                    _workflow_run(8, 200, "push", "in_progress"),
                ]
            }
        ],
    }

    def fake(args: list[str]) -> Any:
        path = next(a for a in args if a.startswith("repos/o/r/")).split("?", 1)[0].split("/")
        return answers[path[-1] if path[3] == "commits" else path[3]]

    def sleep(_s: float) -> None:
        raise _Slept

    monkeypatch.setattr(tp, "gh_api", fake)
    monkeypatch.setattr(time, "sleep", sleep)
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("A\nB\n", encoding="utf-8")
    with pytest.raises(_Slept):
        tp.main(["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)])
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if x.startswith("waiting for"))
    clauses = line.split(";")
    a_clause = next(c for c in clauses if "'A'" in c)
    b_clause = next(c for c in clauses if "'B'" in c)
    assert a_clause is not b_clause, line
    assert "running" not in b_clause, line
    assert "with no latest report unfinished" in b_clause, line
    assert "workflow run still going" in b_clause, line


def test_the_give_up_line_does_not_call_a_context_with_no_check_run_still_running(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Lander hold on PR 3451, the give-up line: the wait times out while ``A`` has a check run in
    progress in push run 8 and ``B`` has no check run there, only a finished green in merge-queue
    run 7. The give-up line named both "still running", which is false of ``B``."""

    def check(id_: int, name: str, suite: int, status: str, conclusion: str | None) -> Any:
        return {**_check(id_, suite, status, conclusion), "name": name}

    answers: dict[str, Any] = {
        "compare": {"status": "behind"},
        "branches": {"protection": {"required_status_checks": {"contexts": ["A", "B"]}}},
        "rules": [[]],
        "check-runs": [
            {
                "check_runs": [
                    check(10, "B", 100, "completed", "success"),
                    check(11, "A", 200, "in_progress", None),
                ]
            }
        ],
        "statuses": [[]],
        "actions": [
            {
                "workflow_runs": [
                    _workflow_run(7, 100, "merge_group", "completed"),
                    _workflow_run(8, 200, "push", "in_progress"),
                ]
            }
        ],
    }

    def fake(args: list[str]) -> Any:
        path = next(a for a in args if a.startswith("repos/o/r/")).split("?", 1)[0].split("/")
        return answers[path[-1] if path[3] == "commits" else path[3]]

    monkeypatch.setattr(tp, "gh_api", fake)
    contexts = tmp_path / "required-contexts.txt"
    contexts.write_text("A\nB\n", encoding="utf-8")
    argv = ["--repo", "o/r", "--sha", "abc", "--contexts-file", str(contexts)]
    assert tp.main([*argv, "--wait-seconds", "0"]) == 1
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if x.startswith("::error::gave up after"))
    clauses = line.split(";")
    a_clause = next(c for c in clauses if "'A'" in c)
    b_clause = next(c for c in clauses if "'B'" in c)
    assert a_clause is not b_clause, line
    assert "running" not in b_clause, line
    assert "with no latest report unfinished" in b_clause, line
    assert "workflow run still going" in b_clause, line
