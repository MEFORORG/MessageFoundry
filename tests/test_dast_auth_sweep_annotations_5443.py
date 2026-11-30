# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5443 item 1 (S28-81): every annotation the DAST auth sweep prints is one line.

A GitHub workflow command ends at the first line break, so an exception message carrying one would
cut the annotation short and put the rest on stderr as raw lines, where a line that itself starts
``::`` is read as a NEW workflow command. Every ``::error::``, ``::warning::`` and ``::notice::``
the sweep prints to stderr now escapes its value the way GitHub's toolkit does (``%`` to ``%25``,
CR to ``%0D``, LF to ``%0A``). The receipt lines ``_emit`` prints to stdout are not covered here.

The same item names ``_run`` as a leading-underscore helper imported cross-module by the ingress
sweep; it is now the public :func:`run_coroutine`.

No live sweep runs here: the sweep coroutine is stubbed out, so the only input is the text under test.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from scripts.security import dast_auth_sweep as sweep
from scripts.security import dast_ingress_sweep as ingress
from scripts.security.dast_target import DastTargetUnusable
from tests.test_dast_auth_sweep import _policy
from tests.test_dast_policy_shape_5443 import _receipt

_FORGED = "line one\n::notice::forged\r\nline three %0A"
_INGRESS = Path(sweep.__file__).with_name("dast_ingress_sweep.py")


def _assert_one_annotation(stderr: str, level: str) -> None:
    lines = stderr.splitlines()
    # Exactly one line, and it is the sweep's own annotation: the forged text did not open a second.
    assert len(lines) == 1, lines
    assert lines[0].startswith(f"::{level}::{sweep._PREFIX}: "), lines
    # The value survives, escaped rather than dropped, and a literal %0A in it is not decoded as LF.
    assert "line one%0A::notice::forged%0D%0Aline three %250A" in lines[0], lines


def _stub_sweep(monkeypatch: pytest.MonkeyPatch, *, raises: BaseException | None = None) -> None:
    async def run_sweep(policy: dict[str, Any], *, canary: str | None = None) -> dict[str, Any]:
        if raises is not None:
            raise raises
        return _receipt(policy)

    monkeypatch.setattr(sweep, "run_sweep", run_sweep)


def _main() -> int:
    return sweep.main(["--policy", str(sweep.DEFAULT_POLICY)])


@pytest.mark.parametrize(
    "exc",
    [
        pytest.param(DastTargetUnusable(_FORGED), id="target-unusable"),
        pytest.param(sweep.PolicyError(_FORGED), id="policy-error-during-sweep"),
        pytest.param(RuntimeError(_FORGED), id="sweep-crash"),
    ],
)
def test_a_sweep_failure_message_is_one_annotation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: BaseException
) -> None:
    _stub_sweep(monkeypatch, raises=exc)
    assert _main() == 2
    _assert_one_annotation(capsys.readouterr().err, "error")


def test_a_policy_load_failure_is_one_annotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def load(_path: Path) -> dict[str, Any]:
        raise sweep.PolicyError(_FORGED)

    monkeypatch.setattr(sweep, "load_policy", load)
    assert sweep.main(["--policy", str(tmp_path / "absent.json")]) == 2
    _assert_one_annotation(capsys.readouterr().err, "error")


def test_a_judging_failure_is_one_annotation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def evaluate(_receipt: dict[str, Any], _policy: dict[str, Any]) -> tuple[int, list[str]]:
        raise RuntimeError(_FORGED)

    _stub_sweep(monkeypatch)
    monkeypatch.setattr(sweep, "evaluate", evaluate)
    assert _main() == 2
    _assert_one_annotation(capsys.readouterr().err, "error")


@pytest.mark.parametrize(("canary", "level"), [(None, "error"), ("bfla", "notice")])
def test_a_finding_with_a_line_break_is_one_annotation(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    canary: str | None,
    level: str,
) -> None:
    # evaluate's findings interpolate route paths, statuses and exception text; whatever it returns,
    # each finding must stay one annotation.
    monkeypatch.setattr(sweep, "evaluate", lambda _receipt, _policy: (1, [_FORGED]))
    monkeypatch.setattr(sweep, "receipt_lines", lambda *_args: [])
    policy = _policy()
    assert sweep._report(_receipt(policy), policy, canary, None) == 1
    _assert_one_annotation(capsys.readouterr().err, level)


def test_a_summary_write_failure_is_one_annotation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A directory cannot be opened for append, so the OSError path runs. Only the f-string's
    # rendering of the path is forged; the path opened is still the real directory.
    target = tmp_path / "summary"
    target.mkdir()

    class _Forged(type(target)):  # type: ignore[misc]
        def __format__(self, _spec: str) -> str:
            return _FORGED

    sweep._emit([], _Forged(target))
    _assert_one_annotation(capsys.readouterr().err, "warning")


def test_the_ingress_sweep_imports_no_private_name_from_the_auth_sweep() -> None:
    tree = ast.parse(_INGRESS.read_text(encoding="utf-8"))
    imported = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "scripts.security.dast_auth_sweep"
        for alias in node.names
    ]
    assert imported, "the ingress sweep no longer imports from the auth sweep; re-read this test"
    assert [name for name in imported if name.startswith("_")] == [], imported


def test_a_receipt_write_failure_is_one_annotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The receipt write raises an OSError whose text is forged.
    real_write_text = Path.write_text

    def write_text(self: Path, *args: Any, **kwargs: Any) -> int:
        if self.name == "receipt.json":
            raise OSError(_FORGED)
        return real_write_text(self, *args, **kwargs)

    _stub_sweep(monkeypatch)
    monkeypatch.setattr(Path, "write_text", write_text)
    code = sweep.main(
        ["--policy", str(sweep.DEFAULT_POLICY), "--receipt", str(tmp_path / "receipt.json")]
    )
    assert code == 2
    stderr = capsys.readouterr().err
    # The judged run's own findings may precede it; the receipt failure is the last line.
    _assert_one_annotation(stderr.splitlines()[-1], "error")


def test_the_auth_sweep_prints_no_workflow_command_outside_annotate() -> None:
    """Every ``::<level>::`` the sweep prints goes through :func:`annotate`, so none is unescaped."""
    tree = ast.parse(Path(sweep.__file__).read_text(encoding="utf-8"))
    annotate_def = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "annotate"
    )
    inside = {id(node) for node in ast.walk(annotate_def)}
    prints = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
        and node.args
    ]

    def is_workflow_command(node: ast.Call) -> bool:
        return ast.unparse(node.args[0]).lstrip("f").lstrip("'\"").startswith("::")

    # Positive control: the predicate must match the one print that IS a workflow command, the one
    # inside annotate(), or an empty result below would prove only that the predicate is blind.
    assert prints
    assert [node for node in prints if id(node) in inside and is_workflow_command(node)]
    raw = [node.lineno for node in prints if id(node) not in inside and is_workflow_command(node)]
    assert raw == [], f"raw workflow-command prints at lines {raw}; route them through annotate()"


def _raw_workflow_command_prints(source: str) -> list[int]:
    """Lines of ``source`` that print a ``::<level>::`` workflow command outside ``annotate()``."""
    tree = ast.parse(source)
    inside = {
        id(inner)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "annotate"
        for inner in ast.walk(node)
    }
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
        and node.args
        and id(node) not in inside
        and ast.unparse(node.args[0]).lstrip("f").lstrip("'\"").startswith("::")
    ]


def test_the_ingress_sweep_prints_no_raw_workflow_command() -> None:
    """S28-81 in the ingress sweep: every annotation it prints goes through the auth sweep's
    :func:`annotate`, imported rather than copied, so none carries an unescaped value."""
    # Positive control: the scan finds the raw prints the ingress sweep carried before the fix.
    planted = 'def main():\n    print(f"::error::x {exc}")\n    print(f"::{level}::{m}")\n'
    assert _raw_workflow_command_prints(planted) == [2, 3]
    source = _INGRESS.read_text(encoding="utf-8")
    tree = ast.parse(source)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "annotate"
    ]
    # Six sites call it today; fewer means an annotation went missing or moved out of reach.
    assert len(calls) >= 6, f"the ingress sweep calls annotate() {len(calls)} times"
    raw = _raw_workflow_command_prints(source)
    assert raw == [], f"raw workflow-command prints at lines {raw}; route them through annotate()"

    def own_escapes(module: ast.Module) -> list[str]:
        return [
            node.name
            for node in ast.walk(module)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            and node.name in {"annotate", "workflow_value"}
        ]

    assert own_escapes(ast.parse(planted.replace("def main", "def workflow_value"))), "blind check"
    assert own_escapes(tree) == [], "the ingress sweep defines its own escape; import the auth one"


@pytest.mark.parametrize(
    "exc",
    [
        pytest.param(RuntimeError(_FORGED), id="unexpected-error"),
        pytest.param(ingress.PolicyError(_FORGED), id="policy-error"),
    ],
)
def test_an_ingress_sweep_failure_is_one_annotation(
    exc: BaseException, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def run_sweep(policy: dict[str, Any], **_: Any) -> dict[str, Any]:
        raise exc

    monkeypatch.setattr(ingress, "run_sweep", run_sweep)
    assert ingress.main(["--policy", str(ingress.DEFAULT_POLICY)]) == 2
    line = _assert_one_ingress_annotation(capsys.readouterr().err)
    assert "line one%0A::notice::forged%0D%0Aline three %250A" in line, line


def test_an_ingress_judging_failure_of_any_kind_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A mis-shaped nested policy key raises AttributeError in evaluate(); that must exit 2 with
    one annotation, not escape as a traceback, which exits 1, the FINDINGS code."""

    async def run_sweep(policy: dict[str, Any], **_: Any) -> dict[str, Any]:
        return {}

    def evaluate(receipt: dict[str, Any], policy: dict[str, Any]) -> tuple[int, list[str]]:
        raise AttributeError(_FORGED)

    monkeypatch.setattr(ingress, "run_sweep", run_sweep)
    monkeypatch.setattr(ingress, "evaluate", evaluate)
    assert ingress.main(["--policy", str(ingress.DEFAULT_POLICY)]) == 2
    # This arm prints the exception's repr, so the line break arrives as a literal backslash-n.
    line = _assert_one_ingress_annotation(capsys.readouterr().err)
    assert "AttributeError(" in line, line


def _assert_one_ingress_annotation(stderr: str) -> str:
    lines = stderr.splitlines()
    assert len(lines) == 1, lines
    assert lines[0].startswith(f"::error::{ingress._PREFIX}: "), lines
    return lines[0]
