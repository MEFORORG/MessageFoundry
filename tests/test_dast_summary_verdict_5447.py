# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5447 added closing step 2: a DAST step summary never says PASS on a run that exits 2.

Both sweeps appended the step summary with the verdict before writing the receipt, and a receipt
that could not be written then turned the exit code into 2. The job page read PASS for a run that
had refused to report a result. The receipt is now written first, and a failure there is the
verdict the summary shows.

No live sweep runs here: ``_run`` is stubbed to hand back a receipt, and the receipt path is a
directory, so writing it fails the way a full or read-only disk would.
"""

from __future__ import annotations

import json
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


def test_auth_sweep_reporting_crash_after_the_receipt_rewrites_its_verdict(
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


def test_ingress_sweep_reporting_crash_after_the_receipt_rewrites_its_verdict(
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
