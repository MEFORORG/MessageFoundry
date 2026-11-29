# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5879's added steps on the Codex bridge: a PermissionRequest deny is never replaced by a
later allow, a malformed SessionStart entry keeps the other hooks' context, a hook timeout must be a
positive number, a taskkill fault still kills the child, find_bash never searches a drive root,
and a wrongly shaped or non-positive outer timeout falls back to the default. Disposable sources
only."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SESSION_START = {"session_id": "x", "hook_event_name": "SessionStart", "source": "startup"}
_PRE_TOOL = {"session_id": "x", "hook_event_name": "PreToolUse", "tool_name": "Bash"}


@pytest.fixture
def bridge():
    spec = importlib.util.spec_from_file_location("codex_bridge", ROOT / "scripts/codex/bridge.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _settings(root: Path, event: str, groups: list[object]) -> None:
    (root / ".claude").mkdir(exist_ok=True)
    (root / ".claude/settings.json").write_text(
        json.dumps({"hooks": {event: groups}}), encoding="utf-8"
    )


def _py(source: str, **extra: object) -> dict:
    return {"type": "command", "command": sys.executable, "args": ["-c", source], **extra}


def _context(text: str) -> dict:
    out = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}
    return _py(f"print({json.dumps(out)!r})")


def _decision(behavior: object) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": behavior}}


# --- Step 1: the fail-open deny override in merge_output -----------------------------------


@pytest.mark.parametrize(
    "first,later",
    [
        ({"behavior": "deny", "message": "no"}, {"behavior": "allow"}),
        ({"behavior": "deny"}, {"behavior": "allow", "updatedInput": {"command": "x"}}),
        ({"behavior": "surprise"}, {"behavior": "allow"}),
        ("not-an-object", {"behavior": "allow"}),
    ],
    ids=["deny-then-allow", "deny-then-allow-with-input", "unknown-then-allow", "malformed"],
)
def test_a_later_allow_never_replaces_an_earlier_decision(bridge, first, later):
    result: dict = {}
    bridge.merge_output(result, _decision(first))
    bridge.merge_output(result, _decision(later))
    assert result["hookSpecificOutput"]["decision"] == first


def test_a_later_deny_replaces_an_earlier_allow(bridge):
    result: dict = {}
    bridge.merge_output(result, _decision({"behavior": "allow"}))
    bridge.merge_output(result, _decision({"behavior": "deny", "message": "no"}))
    assert result["hookSpecificOutput"]["decision"] == {"behavior": "deny", "message": "no"}


@pytest.mark.parametrize(
    "first,later",
    [
        ({"behavior": "allow"}, {"behavior": "allow", "updatedInput": {"command": "safe"}}),
        ({"behavior": "deny"}, {"behavior": "deny", "message": "stop", "interrupt": True}),
    ],
    ids=["allow-allow", "deny-deny"],
)
def test_on_a_tie_the_later_decision_wins_whole(bridge, first, later):
    result: dict = {}
    bridge.merge_output(result, _decision(first))
    bridge.merge_output(result, _decision(later))
    assert result["hookSpecificOutput"]["decision"] == later


@pytest.mark.parametrize("unknown", ["Deny", "block", "", ["deny"]], ids=repr)
def test_an_unknown_permission_decision_is_emitted_as_ask(bridge, unknown):
    result: dict = {}
    bridge.merge_output(result, {"hookSpecificOutput": {"permissionDecision": unknown}})
    assert result["hookSpecificOutput"]["permissionDecision"] == "ask"
    bridge.merge_output(result, {"hookSpecificOutput": {"permissionDecision": "allow"}})
    assert result["hookSpecificOutput"]["permissionDecision"] == "ask"
    bridge.merge_output(result, {"hookSpecificOutput": {"permissionDecision": "deny"}})
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_an_allow_alone_is_kept(bridge):
    """Positive control: the ranking does not drop a decision no other hook contests."""
    result: dict = {}
    bridge.merge_output(result, {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}})
    bridge.merge_output(result, _decision({"behavior": "allow"}))
    assert result["hookSpecificOutput"]["decision"] == {"behavior": "allow"}


def test_dispatch_keeps_the_earlier_deny(bridge, tmp_path):
    payload = {"session_id": "x", "hook_event_name": "PermissionRequest", "tool_name": "Bash"}
    hooks = [
        _py(f"print({json.dumps(_decision({'behavior': 'deny'}))!r})"),
        _py(f"print({json.dumps(_decision({'behavior': 'allow'}))!r})"),
    ]
    _settings(tmp_path, "PermissionRequest", [{"hooks": hooks}])
    result = bridge.dispatch(tmp_path, payload)
    assert result["hookSpecificOutput"]["decision"] == {"behavior": "deny"}


# --- Step 2: SessionStart escapes ---------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "prompt", "prompt": "x"},
        {"type": "command", "command": "true", "async": True},
        {"type": "command"},
        "not-a-hook",
        _py("pass", timeout="soon"),
    ],
    ids=["prompt-type", "async", "no-command", "not-an-object", "string-timeout"],
)
def test_a_malformed_session_start_entry_keeps_the_other_context(bridge, tmp_path, bad):
    _settings(tmp_path, "SessionStart", [{"hooks": [_context("earlier"), bad, _context("later")]}])
    result = bridge.dispatch(tmp_path, _SESSION_START)
    context = result["hookSpecificOutput"]["additionalContext"]
    assert "Read CLAUDE.md now" in context
    assert "earlier" in context
    assert "later" in context
    assert "SessionStart hook" in result["systemMessage"]


@pytest.mark.parametrize(
    "group",
    [{"matcher": "(", "hooks": [_context("x")]}, {"hooks": 5}, "not-a-group"],
    ids=["bad-regex", "hooks-not-a-list", "not-an-object"],
)
def test_a_malformed_session_start_group_keeps_the_other_context(bridge, tmp_path, group):
    _settings(tmp_path, "SessionStart", [{"hooks": [_context("earlier")]}, group])
    result = bridge.dispatch(tmp_path, _SESSION_START)
    assert "earlier" in result["hookSpecificOutput"]["additionalContext"]
    assert "malformed" in result["systemMessage"]


@pytest.mark.parametrize(
    "printed",
    [
        {"systemMessage": [1]},
        {"hookSpecificOutput": "x"},
        {"hookSpecificOutput": {"additionalContext": 5}},
    ],
    ids=["list-message", "output-not-an-object", "context-not-text"],
)
def test_a_wrongly_typed_session_start_output_keeps_the_other_context(bridge, tmp_path, printed):
    bad = _py(f"print({json.dumps(printed)!r})")
    _settings(tmp_path, "SessionStart", [{"hooks": [_context("earlier"), bad, _context("later")]}])
    result = bridge.dispatch(tmp_path, _SESSION_START)
    context = result["hookSpecificOutput"]["additionalContext"]
    assert "earlier" in context
    assert "later" in context
    assert "SessionStart hook" in result["systemMessage"]


@pytest.mark.parametrize(
    "hooks",
    [{"SessionStart": 5}, ["SessionStart"], 5, [1], [[1]]],
    ids=["event-int", "list", "int", "list-of-int", "list-of-list"],
)
def test_a_malformed_session_start_hook_list_keeps_the_bridge_context(bridge, tmp_path, hooks):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text(json.dumps({"hooks": hooks}), "utf-8")
    result = bridge.dispatch(tmp_path, _SESSION_START)
    assert "Read CLAUDE.md now" in result["hookSpecificOutput"]["additionalContext"]
    assert "malformed" in result["systemMessage"]


def test_a_huge_session_start_timeout_keeps_the_other_context(bridge, tmp_path):
    # JSON hands back an int too large for a float.
    (tmp_path / ".claude").mkdir()
    text = json.dumps({"hooks": {"SessionStart": [{"hooks": [_context("earlier"), _py("pass")]}]}})
    text = text.replace(
        '"args": ["-c", "pass"]', '"args": ["-c", "pass"], "timeout": 1' + "0" * 400
    )
    (tmp_path / ".claude/settings.json").write_text(text, "utf-8")
    result = bridge.dispatch(tmp_path, _SESSION_START)
    assert "earlier" in result["hookSpecificOutput"]["additionalContext"]
    assert "positive finite number" in result["systemMessage"]


def test_a_malformed_entry_elsewhere_still_raises(bridge, tmp_path):
    _settings(tmp_path, "PreToolUse", [{"hooks": [{"type": "prompt", "prompt": "x"}]}])
    with pytest.raises(ValueError, match="transport"):
        bridge.dispatch(tmp_path, _PRE_TOOL)
    _settings(tmp_path, "PreToolUse", [{"matcher": "(", "hooks": []}])
    with pytest.raises(re.error):
        bridge.dispatch(tmp_path, _PRE_TOOL)


# --- Step 3: hook timeouts ----------------------------------------------------------------


@pytest.mark.parametrize("bad", [0, -1, True, "30", float("inf")], ids=str)
def test_a_hook_timeout_that_is_not_a_positive_number_is_refused(bridge, tmp_path, bad):
    hook = _py("pass")
    hook["timeout"] = bad
    _settings(tmp_path, "PreToolUse", [{"hooks": [hook]}])
    with pytest.raises(ValueError, match="positive finite number"):
        bridge.dispatch(tmp_path, _PRE_TOOL)


def test_a_positive_fractional_hook_timeout_runs(bridge, tmp_path):
    _settings(tmp_path, "PreToolUse", [{"hooks": [_py("pass", timeout=5.5)]}])
    assert bridge.dispatch(tmp_path, _PRE_TOOL) == {}


# --- Step 4: a taskkill fault must not skip the kill ------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="taskkill runs only on Windows")
def test_a_taskkill_fault_still_kills_the_child_and_keeps_the_timeout(
    bridge, tmp_path, monkeypatch
):
    real_run = subprocess.run

    def failing_run(argv, *args, **kwargs):
        if argv and argv[0] == "taskkill":
            raise FileNotFoundError("taskkill missing")
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(bridge.subprocess, "run", failing_run)
    killed: list[int] = []
    real_kill = subprocess.Popen.kill

    def recording_kill(self):
        killed.append(self.pid)
        real_kill(self)

    monkeypatch.setattr(subprocess.Popen, "kill", recording_kill)
    argv = [sys.executable, "-c", "import time; time.sleep(30)"]
    with pytest.raises(subprocess.TimeoutExpired):
        bridge.run_hook(argv, {}, tmp_path, dict(bridge.os.environ), 0.5)
    assert killed


# --- Step 5: find_bash never searches a drive root --------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="the drive-root walk is a Windows path")
def test_find_bash_never_tries_the_drive_root(bridge, monkeypatch):
    drive = Path(sys.executable).anchor
    git = Path(drive) / "Git" / "cmd" / "git.exe"
    tried: list[Path] = []

    def which(name: str) -> str | None:
        return str(git) if name == "git" else None

    def is_file(self: Path) -> bool:
        tried.append(self)
        return False

    monkeypatch.delenv("CLAUDE_CODE_GIT_BASH_PATH", raising=False)
    monkeypatch.setattr(bridge.shutil, "which", which)
    monkeypatch.setattr(bridge.Path, "resolve", lambda self, strict=False: self)
    monkeypatch.setattr(bridge.Path, "is_file", is_file)
    with pytest.raises(FileNotFoundError):
        bridge.find_bash()
    assert Path(drive, "Git", "bin", "bash.exe") in tried
    assert all(path.parent.parent != Path(drive) for path in tried if path.name == "bash.exe")
    assert Path(drive, "bin", "bash.exe") not in tried
    assert Path(drive, "usr", "bin", "bash.exe") not in tried


# --- Step 6: outer_timeout's TypeError and non-positive caps ----------------------------


def _codex_config(root: Path, text: str) -> None:
    (root / ".codex").mkdir(exist_ok=True)
    (root / ".codex/config.toml").write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    "text",
    [
        "hooks = { PreToolUse = 5 }\n",
        "[[hooks.PreToolUse]]\nhooks = 5\n",
    ],
    ids=["event-not-a-list", "hooks-not-a-list"],
)
def test_a_wrongly_typed_codex_config_falls_back_to_the_default(bridge, tmp_path, text):
    _codex_config(tmp_path, text)
    assert bridge.outer_timeout(tmp_path, "PreToolUse") == bridge.DEFAULT_OUTER_TIMEOUT


@pytest.mark.parametrize(
    "value",
    ["0", "-5", "inf", "nan", '"30"', "1" + "0" * 400],
    ids=["zero", "negative", "inf", "nan", "string", "huge-int"],
)
def test_a_non_positive_outer_timeout_is_ignored(bridge, tmp_path, value, capsys):
    entry = (
        '[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = "command"\n'
        'command = "pwsh scripts/codex/invoke.ps1 hook"\ntimeout = {}\n'
    )
    _codex_config(tmp_path, entry.format(value) + entry.format(40))
    assert bridge.outer_timeout(tmp_path, "PreToolUse") == 40.0
    assert "that entry is ignored" in capsys.readouterr().err


def test_output_nested_too_deep_keeps_the_other_context(bridge, tmp_path):
    deep = _py("print('[' * 200000)")
    _settings(tmp_path, "SessionStart", [{"hooks": [_context("earlier"), deep, _context("later")]}])
    result = bridge.dispatch(tmp_path, _SESSION_START)
    context = result["hookSpecificOutput"]["additionalContext"]
    assert "earlier" in context
    assert "later" in context


def test_a_huge_outer_timeout_is_clamped(bridge, tmp_path):
    entry = (
        '[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = "command"\n'
        'command = "pwsh scripts/codex/invoke.ps1 hook"\ntimeout = 1e300\n'
    )
    _codex_config(tmp_path, entry)
    assert bridge.outer_timeout(tmp_path, "PreToolUse") == bridge.MAX_TIMEOUT
