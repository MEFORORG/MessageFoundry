# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5447 added closing step 2: the DAST receipt is written before the step summary.

Both sweeps appended the step summary with the verdict before writing the receipt, and a receipt
that could not be written then turned the exit code into 2. The job page read PASS for a run that
had refused to report a result. The receipt is now written first, as could-not-measure, and a
failure there is the verdict the summary shows. The judged receipt is staged beside it before
reporting too, and renamed over it only as the last act before returning, so this run's PASS or
FINDINGS is never in the receipt of a run that exits 2. The log and the summary can still show
PASS for such a run: reporting can raise after the verdict prints, and the last rename can fail
after the summary is written.

No live sweep runs here: ``_run`` is stubbed to hand back a receipt. A receipt path that is a
directory fails the write the way a full or read-only disk would; the other faults are patched in.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

import pytest

from scripts.security import dast_auth_sweep as auth_sweep
from scripts.security import dast_ingress_sweep as ingress_sweep
from tests.test_dast_auth_sweep import _policy as _auth_policy
from tests.test_dast_policy_shape_5443 import _main as _auth_main
from tests.test_dast_policy_shape_5443 import _receipt as _auth_receipt
from tests.test_dast_policy_shape_5443 import _stub_sweep as _stub_auth_sweep

_CNM = "COULD NOT MEASURE (fail closed)"
_UNWRITTEN = f"{_CNM}: the receipt could not be written (judged PASS)"


def test_control_auth_sweep_summary_says_pass_when_the_receipt_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _auth_policy()
    _stub_auth_sweep(monkeypatch, _auth_receipt(policy))
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    assert _auth_main(tmp_path, policy, "--summary", str(summary), "--receipt", str(receipt)) == 0
    assert "\n- PASS\n" in summary.read_text(encoding="utf-8")


def test_auth_sweep_summary_does_not_say_pass_when_the_receipt_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _auth_policy()
    _stub_auth_sweep(monkeypatch, _auth_receipt(policy))
    summary = tmp_path / "summary.md"
    unwritable = tmp_path / "receipt-dir"
    unwritable.mkdir()
    code = _auth_main(tmp_path, policy, "--summary", str(summary), "--receipt", str(unwritable))
    assert code == 2
    text = summary.read_text(encoding="utf-8")
    assert "\n- PASS\n" not in text, text
    assert f"\n- {_UNWRITTEN}\n" in text, text


def _stub_ingress(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(coro: Coroutine[Any, Any, dict[str, Any]]) -> dict[str, Any]:
        coro.close()  # never started: nothing is measured
        return {"findings": []}

    monkeypatch.setattr(ingress_sweep, "load_policy", lambda _path: {})
    monkeypatch.setattr(ingress_sweep, "apply_profile", lambda policy, _profile: policy)
    monkeypatch.setattr(ingress_sweep, "_run", run)
    monkeypatch.setattr(ingress_sweep, "evaluate", lambda _receipt, _policy: (0, []))
    monkeypatch.setattr(
        ingress_sweep, "receipt_lines", lambda _receipt, verdict: [f"## verdict: {verdict}"]
    )


def test_control_ingress_sweep_summary_says_pass_when_the_receipt_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_ingress(monkeypatch)
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    assert ingress_sweep.main(["--summary", str(summary), "--receipt", str(receipt)]) == 0
    assert summary.read_text(encoding="utf-8") == "## verdict: PASS\n"


def test_ingress_sweep_summary_does_not_say_pass_when_the_receipt_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_ingress(monkeypatch)
    summary = tmp_path / "summary.md"
    unwritable = tmp_path / "receipt-dir"
    unwritable.mkdir()
    assert ingress_sweep.main(["--summary", str(summary), "--receipt", str(unwritable)]) == 2
    assert summary.read_text(encoding="utf-8") == f"## verdict: {_UNWRITTEN}\n"


def _boom(**_: object) -> str:
    raise RuntimeError("synthetic reporting crash")


def test_auth_sweep_reporting_crash_after_the_receipt_leaves_it_could_not_measure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The receipt is written before reporting, so a crash while reporting leaves it marked could
    not measure, never PASS beside exit 2, and no summary carrying PASS."""
    policy = _auth_policy()
    _stub_auth_sweep(monkeypatch, _auth_receipt(policy))
    monkeypatch.setattr(auth_sweep, "annotation_level", _boom)
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    assert _auth_main(tmp_path, policy, "--summary", str(summary), "--receipt", str(receipt)) == 2
    assert json.loads(receipt.read_text(encoding="utf-8"))["verdict"] == _CNM
    assert not summary.exists() or "\n- PASS\n" not in summary.read_text(encoding="utf-8")


def test_ingress_sweep_reporting_crash_after_the_receipt_leaves_it_could_not_measure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same for the ingress sweep, where the crash was a traceback to exit 1, the FINDINGS
    code, beside a receipt already on disk."""
    _stub_ingress(monkeypatch)
    monkeypatch.setattr(ingress_sweep, "annotation_level", _boom)
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    assert ingress_sweep.main(["--summary", str(summary), "--receipt", str(receipt)]) == 2
    assert json.loads(receipt.read_text(encoding="utf-8"))["verdict"] == _CNM
    assert not summary.exists()


def test_auth_sweep_judging_crash_still_shows_could_not_measure_in_the_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _auth_policy()
    _stub_auth_sweep(monkeypatch, _auth_receipt(policy))

    def broken(*_: object) -> tuple[int, list[str]]:
        raise KeyError("synthetic")

    monkeypatch.setattr(auth_sweep, "evaluate", broken)
    summary = tmp_path / "summary.md"
    assert _auth_main(tmp_path, policy, "--summary", str(summary)) == 2
    assert f"\n- {_CNM}\n" in summary.read_text(encoding="utf-8")


def test_a_canary_with_an_unwritten_receipt_keeps_its_findings_as_notices(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The receipt write moved ahead of reporting; its failure exits 2 with its own error, and the
    canary's expected findings stay notices, as they were when they were printed before the write."""
    policy = _auth_policy()
    receipt = _auth_receipt(policy)
    receipt.update(canary="bfla", bfla_violations=19, write_bfla_violations=52)
    receipt["findings"] = [
        {
            "pass_name": "bfla",
            "method": "GET",
            "path": "/synthetic",
            "observed_status": 200,
            "expected": "403",
        }
    ]
    _stub_auth_sweep(monkeypatch, receipt)
    unwritable = tmp_path / "receipt-dir"
    unwritable.mkdir()
    args = ("--canary", "bfla", "--receipt", str(unwritable))
    assert _auth_main(tmp_path, policy, *args) == 2
    err = capsys.readouterr().err
    assert "::notice::dast_auth_sweep:" in err, err
    assert f"::error::dast_auth_sweep: could not write {unwritable}" in err, err


def test_a_judging_crash_with_an_unwritten_receipt_names_no_judgment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Judging crashed, so nothing was judged: the summary appends the write failure to the
    could-not-measure verdict rather than claiming a "(judged ...)" verdict."""
    policy = _auth_policy()
    _stub_auth_sweep(monkeypatch, _auth_receipt(policy))

    def crashed(*_: object) -> tuple[int, list[str]]:
        raise ValueError("synthetic judging failure")

    monkeypatch.setattr(auth_sweep, "evaluate", crashed)
    summary = tmp_path / "out.md"
    blocked = tmp_path / "blocked-receipt"
    blocked.mkdir()
    code = _auth_main(tmp_path, policy, "--summary", str(summary), "--receipt", str(blocked))
    assert code == 2
    text = summary.read_text(encoding="utf-8")
    assert f"\n- {_CNM}: the receipt could not be written\n" in text, text
    assert "(judged" not in text, text


def test_an_ingress_could_not_measure_with_an_unwritten_receipt_names_no_judgment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_ingress(monkeypatch)
    monkeypatch.setattr(ingress_sweep, "evaluate", lambda _receipt, _policy: (2, ["synthetic"]))
    summary = tmp_path / "out.md"
    blocked = tmp_path / "blocked-receipt"
    blocked.mkdir()
    assert ingress_sweep.main(["--summary", str(summary), "--receipt", str(blocked)]) == 2
    assert summary.read_text(encoding="utf-8") == (
        f"## verdict: {_CNM}: the receipt could not be written\n"
    )


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        ("PASS", f"{_CNM}: the receipt could not be written (judged PASS)"),
        ("FINDINGS", f"{_CNM}: the receipt could not be written (judged FINDINGS)"),
        (_CNM, f"{_CNM}: the receipt could not be written"),
    ],
)
def test_only_a_pass_or_findings_judgment_is_named(verdict: str, expected: str) -> None:
    assert auth_sweep._unwritten_receipt_verdict(verdict) == expected


# Every failure point after judging, driven for both sweeps. Each run is judged PASS, so the
# invariant is that a run exiting 2 leaves no receipt of THIS run carrying "PASS" at an uploaded
# name. An earlier run's receipt that cannot be removed is the one exception, named for discarding.

_REAL_WRITE_TEXT = Path.write_text
_REAL_OPEN = Path.open
_REAL_REPLACE = os.replace


def _encode_error() -> UnicodeEncodeError:
    return UnicodeEncodeError("utf-8", "\udcfe", 0, 1, "synthetic: surrogates not allowed")


def _run_sweep(sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *extra: str) -> int:
    if sweep == "auth":
        policy = _auth_policy()
        _stub_auth_sweep(monkeypatch, _auth_receipt(policy))
        return _auth_main(tmp_path, policy, *extra)
    _stub_ingress(monkeypatch)
    return ingress_sweep.main(list(extra))


def _fail_receipt_writes(
    monkeypatch: pytest.MonkeyPatch, receipt: Path, faults: dict[int, BaseException | str]
) -> None:
    """Make the n-th (from 1) write of ``receipt``, or of a file named after it, raise
    ``faults[n]``; the string ``"cut"`` writes all but the last two characters, then raises."""
    calls = 0

    def write_text(self: Path, data: str, *args: Any, **kwargs: Any) -> int:
        nonlocal calls
        if not self.name.startswith(receipt.name):
            return _REAL_WRITE_TEXT(self, data, *args, **kwargs)
        calls += 1
        fault = faults.get(calls)
        if fault == "cut":
            _REAL_WRITE_TEXT(self, data[:-2], *args, **kwargs)
            raise _encode_error()
        if isinstance(fault, BaseException):
            raise fault
        return _REAL_WRITE_TEXT(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write_text)


def _receipt_files_with_pass(tmp_path: Path, receipt: Path) -> list[str]:
    """The files named after ``receipt`` that carry PASS, staging files (``.partial``) aside: a
    test below pins that dast.yml uploads none of those."""
    return [
        path.name
        for path in tmp_path.iterdir()
        if path.name.startswith(receipt.name)
        and not path.name.endswith(".partial")
        and '"PASS"' in path.read_text(encoding="utf-8")
    ]


def _cannot_unlink(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    def unlink(self: Path, missing_ok: bool = False) -> None:
        raise exc

    monkeypatch.setattr(Path, "unlink", unlink)


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
@pytest.mark.parametrize("first_failing_write", [2, 3])
def test_a_summary_crash_with_every_later_write_failing_leaves_no_pass_receipt(
    sweep: str, first_failing_write: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The review's state: the summary write raises a non-OSError, and every receipt write from
    the given one on, and every removal, fails. The receipt was written as could-not-measure, so
    nothing has to be rewritten or removed."""
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"

    def open_(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == summary:
            raise _encode_error()
        return _REAL_OPEN(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_)
    faults: dict[int, BaseException | str] = {
        n: OSError("synthetic") for n in range(first_failing_write, 9)
    }
    _fail_receipt_writes(monkeypatch, receipt, faults)
    _cannot_unlink(monkeypatch, PermissionError("synthetic: cannot remove"))
    args = ("--summary", str(summary), "--receipt", str(receipt))
    assert _run_sweep(sweep, tmp_path, monkeypatch, *args) == 2
    assert json.loads(receipt.read_text(encoding="utf-8"))["verdict"] == _CNM
    assert _receipt_files_with_pass(tmp_path, receipt) == []


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_cut_off_first_write_leaves_no_pass_receipt(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    _fail_receipt_writes(monkeypatch, receipt, {1: "cut"})
    args = ("--summary", str(summary), "--receipt", str(receipt))
    assert _run_sweep(sweep, tmp_path, monkeypatch, *args) == 2
    assert not receipt.exists()
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(receipt.name)) == []
    assert _UNWRITTEN in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_failed_first_write_removes_an_earlier_runs_pass_receipt(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipt = tmp_path / "receipt.json"
    receipt.write_text('{"verdict": "PASS", "run": "an earlier one"}\n', encoding="utf-8")
    _fail_receipt_writes(monkeypatch, receipt, {1: OSError("synthetic: disk full")})
    assert _run_sweep(sweep, tmp_path, monkeypatch, "--receipt", str(receipt)) == 2
    assert not receipt.exists()


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_an_earlier_receipt_that_cannot_be_removed_is_named_for_discarding(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The one state that leaves a PASS receipt beside exit 2, and it is not this run's: the
    first write and the removal of the earlier run's receipt both fail."""
    receipt = tmp_path / "receipt.json"
    receipt.write_text('{"verdict": "PASS", "run": "an earlier one"}\n', encoding="utf-8")
    _fail_receipt_writes(monkeypatch, receipt, {1: OSError("synthetic: disk full")})
    _cannot_unlink(monkeypatch, PermissionError("synthetic: held open"))
    assert _run_sweep(sweep, tmp_path, monkeypatch, "--receipt", str(receipt)) == 2
    err = capsys.readouterr().err
    assert f"could not remove {receipt}" in err, err
    assert "it is not this run's receipt, so discard it" in err, err


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_receipt_path_with_no_name_exits_2(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--receipt .`` has an empty name, so building its staging name raises ValueError; that
    must exit 2 like any other unwritable receipt, never 1."""
    monkeypatch.chdir(tmp_path)
    summary = tmp_path / "summary.md"
    args = ("--summary", str(summary), "--receipt", ".")
    assert _run_sweep(sweep, tmp_path, monkeypatch, *args) == 2
    assert _UNWRITTEN in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_directory_at_the_receipt_path_is_not_named_for_discarding(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A directory is no earlier receipt: the sweep neither removes it nor says to discard it."""
    blocked = tmp_path / "receipt-dir"
    blocked.mkdir()
    assert _run_sweep(sweep, tmp_path, monkeypatch, "--receipt", str(blocked)) == 2
    err = capsys.readouterr().err
    assert "discard" not in err, err
    assert blocked.is_dir()


_UPLOAD_KEY = re.compile(r"^\s*[\w-]+:")


def _upload_globs(text: str) -> list[str]:
    """The entries of every ``path: |`` block in a workflow, comment lines skipped."""
    globs: list[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() != "path: |":
            continue
        for entry in lines[i + 1 :]:
            if not entry.strip() or _UPLOAD_KEY.match(entry):
                break
            if not entry.strip().startswith("#"):
                globs.append(entry.strip())
    return globs


_RECEIPT_NAMES = (
    "dast-auth-receipt.json",
    "canary-bfla.json",
    "dast-ingress-receipt.json",
    "ingress-canary-x.json",
)


def _uploaded_staging_files(globs: list[str]) -> list[str]:
    return [
        staged
        for name in _RECEIPT_NAMES
        for staged in (f"{name}.partial", f"{name}.judged.partial")
        if any(fnmatch.fnmatch(staged, g) for g in globs)
    ]


def test_dast_yml_uploads_no_staging_file() -> None:
    """A staging file left by a failed removal can hold this run's PASS; the upload globs must not
    match it. Every globbed receipt name ends in .json, and the staging names end in .partial."""
    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "dast.yml"
    globs = _upload_globs(workflow.read_text(encoding="utf-8"))
    for name in _RECEIPT_NAMES:  # positive control: every receipt is still uploaded
        assert any(fnmatch.fnmatch(name, g) for g in globs), (name, globs)
    assert not any(g.startswith("#") for g in globs), globs
    assert _uploaded_staging_files(globs) == [], globs


def test_control_a_widened_glob_would_upload_a_staging_file() -> None:
    """Negative control: the check above fires on a glob that matches the staging names."""
    widened = (
        "      path: |\n        dast-auth-receipt.json\n        ingress-canary-*\n      if: x\n"
    )
    globs = _upload_globs(widened)
    assert globs == ["dast-auth-receipt.json", "ingress-canary-*"], globs
    assert _uploaded_staging_files(globs) == [
        "ingress-canary-x.json.partial",
        "ingress-canary-x.json.judged.partial",
    ]


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_non_oserror_on_the_first_write_exits_2(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 1 is the FINDINGS code the canary loop reads as a detection, so a write that raises
    anything must exit 2."""
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    _fail_receipt_writes(monkeypatch, receipt, {1: RuntimeError("synthetic")})
    args = ("--summary", str(summary), "--receipt", str(receipt))
    assert _run_sweep(sweep, tmp_path, monkeypatch, *args) == 2
    assert not receipt.exists()
    assert _UNWRITTEN in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
def test_a_failed_judged_write_is_reported_before_the_summary(
    sweep: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The judged receipt is written to its staging file before reporting, so a write failure
    there is the verdict the summary shows; the receipt keeps could-not-measure."""
    summary = tmp_path / "summary.md"
    receipt = tmp_path / "receipt.json"
    _fail_receipt_writes(monkeypatch, receipt, {2: _encode_error()})
    args = ("--summary", str(summary), "--receipt", str(receipt))
    assert _run_sweep(sweep, tmp_path, monkeypatch, *args) == 2
    assert json.loads(receipt.read_text(encoding="utf-8"))["verdict"] == _CNM
    text = summary.read_text(encoding="utf-8")
    assert _UNWRITTEN not in text, text  # the receipt WAS written; it reads could-not-measure
    unrecorded = "the receipt reads could-not-measure; the judged verdict was not recorded"
    assert f"{_CNM}: {unrecorded} (judged PASS)" in text, text
    assert not (tmp_path / f"{receipt.name}.judged.partial").exists()


@pytest.mark.parametrize("sweep", ["auth", "ingress"])
@pytest.mark.parametrize("fault", ["replace", "replace-and-unlink"])
def test_a_failed_last_rename_exits_2_and_the_receipt_reads_could_not_measure(
    sweep: str, fault: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the rename of the staged judged receipt runs after the summary. When it fails, after
    the summary already showed PASS, the run exits 2 and the receipt keeps could-not-measure. A
    staging file left behind by a failed removal matches none of the names dast.yml uploads."""
    receipt = tmp_path / "receipt.json"
    replaces = 0

    def replace(src: Any, dst: Any) -> None:
        nonlocal replaces
        replaces += 1
        if replaces == 2:
            raise PermissionError("synthetic: cannot replace")
        _REAL_REPLACE(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    if fault == "replace-and-unlink":
        _cannot_unlink(monkeypatch, _encode_error())
    assert _run_sweep(sweep, tmp_path, monkeypatch, "--receipt", str(receipt)) == 2
    assert json.loads(receipt.read_text(encoding="utf-8"))["verdict"] == _CNM
    staged = tmp_path / f"{receipt.name}.judged.partial"
    assert staged.exists() == (fault == "replace-and-unlink")
