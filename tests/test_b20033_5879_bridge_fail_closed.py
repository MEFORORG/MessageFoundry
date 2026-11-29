# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5879, the Codex bridge failing closed: a present but falsy or wrongly typed hooks value
raises outside SessionStart, and an unrecognised permissionDecision is emitted as deny. Disposable
sources only."""

from __future__ import annotations

import importlib.util
import json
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


def _write(root: Path, config: object) -> None:
    (root / ".claude").mkdir(exist_ok=True)
    (root / ".claude/settings.json").write_text(json.dumps(config), encoding="utf-8")


# --- A present but falsy or wrongly typed hooks value is not "no hooks" ------------------------

_FALSY = [None, False, 0, [], ""]


@pytest.mark.parametrize("value", _FALSY, ids=repr)
def test_a_falsy_hooks_value_raises_outside_session_start(bridge, tmp_path, value):
    _write(tmp_path, {"hooks": value})
    with pytest.raises(TypeError, match="hooks is not an object"):
        bridge.dispatch(tmp_path, _PRE_TOOL)


@pytest.mark.parametrize("value", [None, False, 0, {}, "", 5, {"matcher": "Bash"}], ids=repr)
def test_a_falsy_or_wrongly_typed_event_value_raises_outside_session_start(bridge, tmp_path, value):
    _write(tmp_path, {"hooks": {"PreToolUse": value}})
    with pytest.raises(TypeError, match="PreToolUse is not a list"):
        bridge.dispatch(tmp_path, _PRE_TOOL)


def test_an_absent_key_is_no_hooks(bridge, tmp_path):
    """Positive control: only an absent key means no hooks."""
    _write(tmp_path, {})
    assert bridge.dispatch(tmp_path, _PRE_TOOL) == {}
    _write(tmp_path, {"hooks": {}})
    assert bridge.dispatch(tmp_path, _PRE_TOOL) == {}
    _write(tmp_path, {"hooks": {"PreToolUse": []}})
    assert bridge.dispatch(tmp_path, _PRE_TOOL) == {}


@pytest.mark.parametrize(
    "config",
    [{"hooks": None}, {"hooks": False}, {"hooks": {"SessionStart": None}}],
    ids=["hooks-null", "hooks-false", "event-null"],
)
def test_a_falsy_session_start_value_is_reported_and_keeps_the_context(bridge, tmp_path, config):
    _write(tmp_path, config)
    result = bridge.dispatch(tmp_path, _SESSION_START)
    assert "Read CLAUDE.md now" in result["hookSpecificOutput"]["additionalContext"]
    assert "malformed" in result["systemMessage"]


# --- An unrecognised permissionDecision is emitted as deny --------------------------------------


def _permission(decision: object, **extra: object) -> dict:
    return {"hookSpecificOutput": {"permissionDecision": decision, **extra}}


@pytest.mark.parametrize("unknown", ["Deny", "block", "", ["deny"], {"x": 1}], ids=repr)
def test_an_unknown_permission_decision_is_emitted_as_deny(bridge, unknown):
    result: dict = {}
    bridge.merge_output(result, _permission(unknown))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert result["hookSpecificOutput"]["permissionDecisionReason"]
    bridge.merge_output(result, _permission("allow", updatedInput={"command": "x"}))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("earlier", ["allow", "ask"])
def test_an_unknown_decision_after_a_weaker_one_is_deny(bridge, earlier):
    result: dict = {}
    bridge.merge_output(result, _permission(earlier, permissionDecisionReason="fine"))
    bridge.merge_output(result, _permission("block"))
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] != "fine"


def test_an_unknown_decision_keeps_its_own_reason(bridge):
    result: dict = {}
    bridge.merge_output(result, _permission("block", permissionDecisionReason="mine"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == "mine"


def test_a_known_decision_is_kept_as_it_is(bridge):
    """Positive control: deny still beats allow, and a lone allow or ask is passed on."""
    for decision in ("allow", "ask", "deny"):
        result: dict = {}
        bridge.merge_output(result, _permission(decision))
        assert result["hookSpecificOutput"]["permissionDecision"] == decision
    result = {}
    bridge.merge_output(result, _permission("allow"))
    bridge.merge_output(result, _permission("deny"))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
