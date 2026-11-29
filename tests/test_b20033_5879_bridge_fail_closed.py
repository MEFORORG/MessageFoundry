# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5879's fixes on the Codex bridge: a present but falsy or wrongly typed hooks value
raises outside SessionStart (an exit 2 that docs/CODEX.md's known gap covers, not a deny), an unrecognised permissionDecision is emitted as deny, and output that
cannot be re-serialised is that hook's malformed output. Disposable sources only."""

from __future__ import annotations

import importlib.util
import json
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


def _write(root: Path, config: object) -> None:
    (root / ".claude").mkdir(exist_ok=True)
    (root / ".claude/settings.json").write_text(json.dumps(config), encoding="utf-8")


# --- A present but falsy or wrongly typed hooks value is not "no hooks" ------------------------

_FALSY: list[object] = [None, False, 0, [], ""]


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


@pytest.mark.parametrize("value", [None, {}, "", 5], ids=repr)
def test_a_wrongly_typed_group_hooks_value_raises_outside_session_start(bridge, tmp_path, value):
    _write(tmp_path, {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": value}]}})
    with pytest.raises(TypeError, match="hooks is not a list"):
        bridge.dispatch(tmp_path, _PRE_TOOL)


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


def test_a_later_real_deny_reason_replaces_the_bridge_reason(bridge):
    result: dict = {}
    bridge.merge_output(result, _permission("block"))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason="use a worktree"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == "use a worktree"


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


# --- Output that parses but cannot be re-serialised is that hook's malformed output -------------


def _deep(depth: int = 200_000) -> list:
    """A value json.dumps cannot write. Built directly, because the depth at which json.loads still
    succeeds and json.dumps already fails depends on the C stack."""
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


def _hook(marker: str) -> dict:
    return {"type": "command", "command": sys.executable, "args": ["-c", "pass"], "marker": marker}


def _patched(bridge, monkeypatch, event: str) -> None:
    def fake(root, hook, payload, env, event_name, deadline):
        if hook["marker"] == "deep":
            return {"hookSpecificOutput": {"hookEventName": event, "updatedInput": _deep()}}
        return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": hook["marker"]}}

    monkeypatch.setattr(bridge, "_hook_update", fake)


def test_unserialisable_session_start_output_keeps_the_other_context(bridge, tmp_path, monkeypatch):
    _patched(bridge, monkeypatch, "SessionStart")
    hooks = [_hook("earlier"), _hook("deep"), _hook("later")]
    _write(tmp_path, {"hooks": {"SessionStart": [{"hooks": hooks}]}})
    result = bridge.dispatch(tmp_path, _SESSION_START)
    json.dumps(result)
    context = result["hookSpecificOutput"]["additionalContext"]
    assert "earlier" in context
    assert "later" in context
    assert "re-serialise" in result["systemMessage"]


def test_unserialisable_output_elsewhere_raises(bridge, tmp_path, monkeypatch):
    _patched(bridge, monkeypatch, "PreToolUse")
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [_hook("earlier"), _hook("deep")]}]}})
    with pytest.raises(ValueError, match="re-serialise") as caught:
        bridge.dispatch(tmp_path, _PRE_TOOL)
    assert "[[" not in str(caught.value)


def test_a_deep_value_main_never_prints_does_not_refuse_the_hook(bridge, tmp_path, monkeypatch):
    """A deep malformed permissionDecision is replaced by deny, and an unknown top-level key is not
    merged, so neither reaches main's json.dumps and neither refuses the hook."""

    def fake(root, hook, payload, env, event_name, deadline):
        if hook["marker"] == "deep-decision":
            return {"hookSpecificOutput": {"permissionDecision": _deep()}}
        if hook["marker"] == "deep-key":
            return {"suppressOutput": _deep()}
        return {"hookSpecificOutput": {"permissionDecision": "allow"}}

    monkeypatch.setattr(bridge, "_hook_update", fake)
    hooks = [_hook("allow"), _hook("deep-decision"), _hook("deep-key")]
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": hooks}]}})
    result = bridge.dispatch(tmp_path, _PRE_TOOL)
    assert json.loads(json.dumps(result))["hookSpecificOutput"]["permissionDecision"] == "deny"


# --- A timeout or transport fault names the setting, never its raw value ------------------------

_RAW = "RAW-SETTING-a5e0"


@pytest.mark.parametrize(
    "extra,setting",
    [
        ({"timeout": _RAW}, "timeout"),
        ({"type": _RAW}, "type"),
        ({"async": _RAW}, "async"),
        ({"args": None, "shell": _RAW}, "shell"),
    ],
    ids=["timeout", "type", "async", "shell"],
)
def test_a_setting_fault_names_the_setting_not_its_value(bridge, tmp_path, extra, setting):
    # A None in extra removes that key: shell is read only for a hook with no args.
    hook = {key: value for key, value in {**_hook("x"), **extra}.items() if value is not None}
    _write(tmp_path, {"hooks": {"SessionStart": [{"hooks": [hook]}]}})
    message = bridge.dispatch(tmp_path, _SESSION_START)["systemMessage"]
    assert _RAW not in message
    assert setting in message
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [hook]}]}})
    with pytest.raises(ValueError) as caught:
        bridge.dispatch(tmp_path, _PRE_TOOL)
    assert _RAW not in str(caught.value)
    assert setting in str(caught.value)
